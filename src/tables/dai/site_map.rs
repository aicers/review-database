//! The site map of a customer: its sensor site histories, the site histories of
//! its time series generation policies and the times in which a sensor was not
//! the customer's, as the one value `review-protocol` defines for whoever
//! decides the site of a record.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    iter,
};

use anyhow::{Context, Result};
use review_protocol::types::{self as protocol, SiteMap};

use super::{Dai, SensorSite, cursor::DAY, sensor_only};
use crate::{
    SensorCustomerTable, TimeSeriesGenerationPolicy, tables::sensor_customer::SensorHistory,
};

/// The time before "now" from which on a site map holds every change of a site:
/// 30 days. Of the time before it, a map holds only the sites in effect at its
/// end. The closed periods are not limited by it.
const SITE_MAP_RANGE: i64 = 30 * DAY;

impl Dai<'_> {
    /// Returns the site map of the customer at the time `now`, as
    /// [`Store::dai_site_map`](crate::Store::dai_site_map) describes.
    pub(crate) fn site_map(&self, customer: u32, now: i64) -> Result<SiteMap> {
        self.site_map_with(customer, now, || ())
    }

    /// Returns the site map as [`Self::site_map`] does, calling `before_read`
    /// after the snapshot is taken, before the read of each table.
    pub(super) fn site_map_with(
        &self,
        customer: u32,
        now: i64,
        before_read: impl Fn(),
    ) -> Result<SiteMap> {
        let cutoff = now.saturating_sub(SITE_MAP_RANGE);
        // A site write can move a sensor and a policy together, and a node
        // write a sensor and its customer, so all is read as of one moment.
        let snapshot = self.db.snapshot();

        before_read();
        let sites = self.sites_in(&snapshot, customer)?;
        // Every customer with a stored site has a default site.
        let Some(default_site) = sites
            .iter()
            .find(|site| site.is_default)
            .map(|site| site.token.clone())
        else {
            return Ok(SiteMap::default());
        };
        before_read();
        let given = self.nodes()?.sensor_names_in_snapshot(&snapshot)?;
        before_read();
        let customers = SensorCustomerTable::open(self.db)
            .context("the sensor customers table must exist")?
            .histories(&snapshot)?;
        before_read();
        let mut histories = self.sensor_histories(&snapshot, customer)?;
        before_read();
        let policies = self.policies()?.scan_in_snapshot(&snapshot)?;

        // Whether each name a node gives is given by nodes of the customer only.
        let mut only_own: HashMap<&str, bool> = HashMap::new();
        for (owner, name) in &given {
            let is_own = *owner == customer;
            only_own
                .entry(name)
                .and_modify(|only| *only &= is_own)
                .or_insert(is_own);
        }
        let of_nodes = given
            .iter()
            .filter(|(owner, _)| *owner == customer)
            .map(|(_, name)| name);
        let of_sites = sites.iter().flat_map(|site| {
            let of_channels = site.channels.iter().map(|channel| &channel.sensor);
            site.sensors.iter().chain(of_channels)
        });
        let of_entries = customers
            .iter()
            .filter(|(_, history)| history.latest_customer() == Some(customer))
            .map(|(name, _)| name);
        for name in of_nodes.chain(of_sites).chain(of_entries) {
            if !histories.contains_key(name) {
                histories.insert(name.clone(), Vec::new());
            }
        }
        let sensors: Vec<_> = histories
            .into_iter()
            .filter(|(name, _)| {
                only_own.get(name.as_str()).copied().unwrap_or_else(|| {
                    customers
                        .get(name)
                        .is_none_or(|history| history.latest_customer() == Some(customer))
                })
            })
            .map(|(sensor, history)| protocol::SensorSites {
                sensor,
                rows: rows_from(history, cutoff, || sensor_only(&default_site))
                    .map(|(from, assignment)| sensor_row(from, assignment))
                    .collect(),
            })
            .collect();

        let mut policies: Vec<_> = policies
            .into_iter()
            .filter(|policy| policy.customer_id == customer)
            .map(|policy| policy_sites(policy, cutoff))
            .collect();
        policies.sort_unstable_by_key(|policy| policy.id);

        Ok(SiteMap {
            default_site: Some(default_site),
            closed_periods: closed_periods(&customers, &sensors, customer),
            sensors,
            policies,
        })
    }
}

/// Returns the closed periods of a map of `customer` that lists `sensors`: those
/// of each of these and of each sensor the customer has lost, by the customers
/// each sensor name had. They are sorted by sensor and then by start.
fn closed_periods(
    customers: &BTreeMap<String, SensorHistory>,
    sensors: &[protocol::SensorSites],
    customer: u32,
) -> Vec<protocol::SensorClosedPeriod> {
    let listed: HashSet<&str> = sensors.iter().map(|entry| entry.sensor.as_str()).collect();
    // The names are in order, and so are the periods of each.
    customers
        .iter()
        .filter(|(name, history)| {
            let is_lost = || history.names(customer) && history.latest_customer() != Some(customer);
            listed.contains(name.as_str()) || is_lost()
        })
        .flat_map(|(name, history)| {
            history.closed_periods(customer).into_iter().map(|period| {
                protocol::SensorClosedPeriod {
                    sensor: name.clone(),
                    start: period.start,
                    end: period.end,
                }
            })
        })
        .collect()
}

/// Returns the row of `assignment`, effective at `from`. The channels keep their
/// stored order, which is that of a map.
fn sensor_row(from: i64, assignment: SensorSite) -> protocol::SensorSiteRow {
    protocol::SensorSiteRow {
        from,
        site: assignment.site,
        channels: assignment
            .channels
            .into_iter()
            .map(|channel| protocol::ChannelSite {
                input_port: channel.input_port,
                channel_vlan: channel.channel_vlan,
                site: channel.site,
            })
            .collect(),
    }
}

/// Returns the rows of `policy` in a map with the cutoff `cutoff`.
fn policy_sites(policy: TimeSeriesGenerationPolicy, cutoff: i64) -> protocol::PolicySites {
    let history = policy
        .site_history
        .into_iter()
        .map(|row| (row.effective_time, row.site))
        .collect();
    protocol::PolicySites {
        id: policy.id,
        // The history of a policy starts at `i64::MIN`, so it always has a row
        // at or before the cutoff.
        rows: rows_from(history, cutoff, || policy.site)
            .map(|(from, site)| protocol::PolicySiteRow { from, site })
            .collect(),
    }
}

/// Returns the rows a map with the cutoff `cutoff` holds of `history`, values
/// each with its effective time, in time order: a base row at `i64::MIN` with
/// the value in effect at the cutoff, or `initial` if there is none, and then
/// every row effective after the cutoff.
fn rows_from<T>(
    mut history: Vec<(i64, T)>,
    cutoff: i64,
    initial: impl FnOnce() -> T,
) -> impl Iterator<Item = (i64, T)> {
    let later = history.split_off(history.partition_point(|(time, _)| *time <= cutoff));
    let base = history.pop().map_or_else(initial, |(_, value)| value);
    iter::once((i64::MIN, base)).chain(later)
}
