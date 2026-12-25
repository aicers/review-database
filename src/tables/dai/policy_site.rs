//! The site of a time series generation policy: the check of a policy save,
//! and what a write of the site table does to the policies.
//!
//! A policy counts *items*. For each of its sensors they are every channel of
//! the sensor that any site lists, and one more item for all its other
//! channels together, which is in the site of the sensor itself. The policy
//! counts those in its site.
//!
//! A site write judges each policy of the customer by the items the policy
//! counts under the site table before and after the write, both taking the
//! listed channels of either table, so that they have the same items. Both
//! tables are as stored, changes scheduled for the next 5-minute boundary
//! included.

use std::collections::{BTreeMap, HashMap};

use anyhow::Result;

use super::{Assignment, Dai, DaiSite, SiteGroups, Txn};
use crate::{ChannelMember, TimeSeriesGenerationPolicy, TimeSeriesGenerationPolicyError};

/// What creating or updating a site would do to the time series generation
/// policies of its customer.
///
/// What a policy counts are, for each of its sensors, the channels of the
/// sensor that the policy's site lists and, as one more item, all the channels
/// no site lists together, if the sensor itself is in the site. A write judges
/// every policy of the customer, a draft or not, by that before and after it.
/// Before is the site table just before the write, scheduled changes included,
/// with the policy's latest site. The first rule that applies decides:
///
/// 1. The policy's site has the same items as before: nothing happens to the
///    policy, and it is in none of the lists.
/// 2. Another site has after the write exactly the items the policy counted:
///    the policy follows to that site, from the next 5-minute boundary on.
/// 3. A sensor of the policy is no longer in the policy's site and has no listed
///    channel in it: the policy blocks the write.
/// 4. Otherwise the policy stays as it is and counts more or fewer channels.
///
/// Each list is ordered by the policy id.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DaiSiteWriteCheck {
    /// The policies that would follow their records to another site.
    pub following: Vec<DaiFollowingPolicy>,
    /// The id and name of each policy that would keep its site and count more
    /// or fewer channels from then on.
    pub count_changing: Vec<(u32, String)>,
    /// The id and name of each policy that would block the write. If there is
    /// one, the write is refused and changes no policy.
    pub blocking: Vec<(u32, String)>,
}

/// A policy that would follow its records to another site.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiFollowingPolicy {
    /// The id of the policy.
    pub id: u32,
    /// The name of the policy.
    pub name: String,
    /// The site the policy would get.
    pub site: DaiFollowedSite,
}

/// The site a policy would follow its records to.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DaiFollowedSite {
    /// The stored site of the token.
    Stored(String),
    /// The site being created, which has no token yet.
    Created,
}

/// What a site write does to a policy.
#[derive(Debug, Eq, PartialEq)]
enum Effect<'a> {
    /// The policy counts the same items at its site.
    Unchanged,
    /// The policy's site becomes the one of the token, which has after the
    /// write exactly the items the policy counted before.
    Follow(&'a str),
    /// The policy cannot keep its site, so the write is refused.
    Block,
    /// The policy keeps its site and counts other items.
    CountChange,
}

/// The policies a site write affects, each list ordered by id.
#[derive(Debug, Default)]
pub(super) struct PolicyEffects {
    /// The id and name of each policy that follows, and its new site.
    pub(super) following: Vec<(u32, String, String)>,
    /// The id and name of each policy that counts other items.
    pub(super) count_changing: Vec<(u32, String)>,
    /// The id and name of each policy that blocks the write.
    pub(super) blocking: Vec<(u32, String)>,
}

impl PolicyEffects {
    /// Returns the effects as a caller sees them, `created` being the token
    /// drawn for a site that is not stored.
    pub(super) fn into_check(self, created: Option<&str>) -> DaiSiteWriteCheck {
        DaiSiteWriteCheck {
            following: self
                .following
                .into_iter()
                .map(|(id, name, site)| DaiFollowingPolicy {
                    id,
                    name,
                    site: if created == Some(site.as_str()) {
                        DaiFollowedSite::Created
                    } else {
                        DaiFollowedSite::Stored(site)
                    },
                })
                .collect(),
            count_changing: self.count_changing,
            blocking: self.blocking,
        }
    }
}

/// Returns whether `site` can be the site of a policy as far as `sensor` is
/// concerned: whether the sensor or a listed channel of it is in the site.
fn holds(assignment: &Assignment<'_>, site: &str, sensor: &str) -> bool {
    sites_of(assignment, sensor).any(|of_sensor| of_sensor == site)
}

/// Returns the site of `sensor` and those of its listed channels, which can
/// repeat.
fn sites_of<'a>(assignment: &Assignment<'a>, sensor: &str) -> impl Iterator<Item = &'a str> {
    std::iter::once(assignment.site(sensor)).chain(
        assignment
            .channels
            .get(sensor)
            .into_iter()
            .flatten()
            .map(|(_, site)| *site),
    )
}

/// Returns the site before and after a write of each item of `sensor`.
fn items<'a>(
    before: &Assignment<'a>,
    after: &Assignment<'a>,
    sensor: &str,
) -> Vec<(&'a str, &'a str)> {
    let rest = (before.site(sensor), after.site(sensor));
    // A channel a table does not list is in the site of the sensor there.
    let mut channels: HashMap<&ChannelMember, (&str, &str)> = HashMap::new();
    for (channel, site) in before.channels.get(sensor).into_iter().flatten() {
        channels.entry(channel).or_insert(rest).0 = site;
    }
    for (channel, site) in after.channels.get(sensor).into_iter().flatten() {
        channels.entry(channel).or_insert(rest).1 = site;
    }
    std::iter::once(rest)
        .chain(channels.into_values())
        .collect()
}

/// Judges a policy of the site `site` reading `sensors` by the site table
/// before and after a write.
fn judge<'a>(
    before: &Assignment<'a>,
    after: &Assignment<'a>,
    site: &str,
    sensors: &[String],
) -> Effect<'a> {
    let items: Vec<(&str, &str)> = sensors
        .iter()
        .flat_map(|sensor| items(before, after, sensor))
        .collect();
    let counted_are_those_now_in = |other: &str| {
        items
            .iter()
            .all(|(old, new)| (*old == site) == (*new == other))
    };
    if counted_are_those_now_in(site) {
        return Effect::Unchanged;
    }
    // If one site has all the counted items, it is that of any of them.
    let target = items
        .iter()
        .find_map(|(old, new)| (*old == site).then_some(*new));
    if let Some(target) = target
        && counted_are_those_now_in(target)
    {
        return Effect::Follow(target);
    }
    if sensors.iter().all(|sensor| holds(after, site, sensor)) {
        Effect::CountChange
    } else {
        Effect::Block
    }
}

/// Returns the site of a policy of the customer reading `sensors`, given the
/// customer's sites: `given` if the policy can have it, or, with none given,
/// the only site the sensors and all their listed channels are in.
fn choose_site(
    customer_id: u32,
    sites: &[DaiSite],
    sensors: &[String],
    given: Option<&str>,
) -> Result<String, TimeSeriesGenerationPolicyError> {
    let assignment = Assignment::new(sites);
    if let Some(given) = given {
        let site = given.to_string();
        if !sites.iter().any(|stored| stored.token == given) {
            return Err(TimeSeriesGenerationPolicyError::UnknownSite { customer_id, site });
        }
        let outside: Vec<String> = sensors
            .iter()
            .filter(|sensor| !holds(&assignment, given, sensor))
            .cloned()
            .collect();
        if !outside.is_empty() {
            return Err(TimeSeriesGenerationPolicyError::SensorsNotInSite {
                customer_id,
                site,
                sensors: outside,
            });
        }
        return Ok(site);
    }
    let mut groups: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for sensor in sensors {
        for site in sites_of(&assignment, sensor) {
            let group = groups.entry(site).or_default();
            if group.last() != Some(sensor) {
                group.push(sensor.clone());
            }
        }
    }
    let mut tokens = groups.keys();
    if let (Some(only), None) = (tokens.next(), tokens.next()) {
        return Ok((*only).to_string());
    }
    let sites: SiteGroups = groups
        .into_iter()
        .map(|(site, sensors)| (site.to_string(), sensors))
        .collect();
    Err(TimeSeriesGenerationPolicyError::SiteRequired { customer_id, sites })
}

impl Dai<'_> {
    /// Returns, within `txn`, the site of a policy of the customer being saved
    /// that reads `sensors`: `given`, checked, or the only one possible if
    /// none is given. The site table counts as stored, scheduled changes
    /// included.
    ///
    /// The customer's default site is created if it has no stored site. The
    /// caller has called [`lock_customer`](Self::lock_customer) in `txn`
    /// before.
    ///
    /// # Errors
    ///
    /// Returns a [`TimeSeriesGenerationPolicyError`] inside the error:
    /// `UnknownSite` if `given` is no site of the customer;
    /// `SensorsNotInSite` if a sensor is not in it and has no listed channel
    /// in it; `SiteRequired` if none is given and there are several.
    pub(crate) fn policy_site(
        &self,
        txn: &Txn<'_>,
        customer_id: u32,
        sensors: &[String],
        given: Option<&str>,
    ) -> Result<String> {
        let mut sites = self.sites_in(txn, customer_id)?;
        self.ensure_default_site_in(txn, customer_id, &mut sites)?;
        let site = choose_site(customer_id, &sites, sensors, given);
        #[cfg(test)]
        super::run_after_checks_hook(self.db);
        Ok(site?)
    }

    /// Judges every policy of the customer, as `txn` sees them, by the site
    /// table before and after a write.
    pub(super) fn policy_effects(
        &self,
        txn: &Txn<'_>,
        customer_id: u32,
        before: &[DaiSite],
        after: &[DaiSite],
    ) -> Result<PolicyEffects> {
        let (before, after) = (Assignment::new(before), Assignment::new(after));
        let mut effects = PolicyEffects::default();
        for policy in self.customer_policies(txn, customer_id)? {
            let (id, name) = (policy.id, policy.name);
            match judge(&before, &after, &policy.site, &policy.sensors) {
                Effect::Unchanged => {}
                Effect::Follow(site) => effects.following.push((id, name, site.to_string())),
                Effect::Block => effects.blocking.push((id, name)),
                Effect::CountChange => effects.count_changing.push((id, name)),
            }
        }
        Ok(effects)
    }

    /// Returns the id and name of every policy of the customer whose site is
    /// `token` in the history row in effect at `now` or in a later one,
    /// ordered by id.
    pub(super) fn policies_of_site(
        &self,
        txn: &Txn<'_>,
        customer_id: u32,
        token: &str,
        now: i64,
    ) -> Result<Vec<(u32, String)>> {
        Ok(self
            .customer_policies(txn, customer_id)?
            .into_iter()
            .filter(|policy| policy.has_site_from(token, now))
            .map(|policy| (policy.id, policy.name))
            .collect())
    }

    /// Returns the policies of the customer as `txn` sees them, ordered by id.
    fn customer_policies(
        &self,
        txn: &Txn<'_>,
        customer_id: u32,
    ) -> Result<Vec<TimeSeriesGenerationPolicy>> {
        let mut policies = self.policies()?.scan(txn)?;
        policies.retain(|policy| policy.customer_id == customer_id);
        policies.sort_unstable_by_key(|policy| policy.id);
        Ok(policies)
    }
}
