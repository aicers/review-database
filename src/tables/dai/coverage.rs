//! The coverage of device identification (DAI): the share of a site's active
//! IP addresses that resolve to a device, its daily counts and its alert.
//!
//! Two column families hold it:
//!
//! - `dai coverage daily`, keyed by (customer, UTC date, site): the number
//!   of IPs in each group at the last evaluation of the date;
//! - `dai coverage state`, keyed by (customer, site): how many evaluations
//!   in a row found the coverage below the threshold, and since when the
//!   alert is open. A site with neither has no row.
//!
//! # The count
//!
//! The *active IPs* of a site at a time are its `dai ip activity` rows last
//! seen within the 24 hours up to it. Each is in one group of
//! [`DaiCoverageCounts`], the first that applies of: declared shared now;
//! with a device binding in effect at its last seen time; fixed to a device
//! now; with an account binding in effect at its last seen time; any other.
//! Shared and account-only IPs are not expected to resolve to a device, so
//! the coverage leaves them out.
//!
//! # The visibility of an `IPv6` network
//!
//! Sensors see neither the `DHCPv6` leases nor the neighbor discovery of a
//! network behind a router, so its addresses stay unresolved, however many there
//! are. The *visibility* of a /64 of a site ([`DaiIpv6Visibility`]) tells
//! whether sensors see such evidence there. It is decided from the groups of
//! the active IPs of the /64 each time it is needed, and stored nowhere, by one
//! rule for all that use it, that of [`NetworkVisibility::of`].
//!
//! Only the `IPv6` addresses of a visible /64 are resolved or unresolved. Those
//! of any other, resolved or not, count in
//! [`ipv6_not_visible`](DaiCoverageCounts::ipv6_not_visible) instead, which the
//! coverage leaves out too, and
//! [`Store::dai_ipv6_networks`](crate::Store::dai_ipv6_networks) lists their
//! networks. Shared and account-only IPs keep their groups everywhere.
//!
//! # Concurrency
//!
//! An evaluation increments the customer's `dai site policy guard` row like
//! a write of its configuration, although it writes none. Reading the row
//! would make an evaluation see a settings save or a site removal that
//! commits first, but not the other way round: the save would delete the
//! states it found and leave one the evaluation adds meanwhile. With both
//! writing the row, whichever commits second runs again. The transaction
//! that ends a customer's deletion reads the row for update too.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, HashMap},
    net::{IpAddr, Ipv6Addr},
};

use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use review_protocol::types::DaiObservationKind;
use serde::{Deserialize, Serialize};

use super::{
    Dai, DaiRead, DaiSettings, KeyReader, KeyWriter, Snapshot, Txn,
    change_feed::{FeedChange, is_learning},
    cursor::{DAY, date_of},
    customer_key,
    device::{BindingRow, FixedIpRow, address_key, decode_address_key, decode_binding_key},
    kind_from_number,
    observation::ActivityRow,
    radius::RadiusAccountRow,
    shared_ip::SharedIpRow,
    site_key,
    view::in_effect_at,
};

/// The most subnets one
/// [`Store::dai_coverage_subnets`](crate::Store::dai_coverage_subnets) call
/// returns.
pub const DAI_COVERAGE_MAX_SUBNETS: usize = 256;
/// The most networks one
/// [`Store::dai_ipv6_networks`](crate::Store::dai_ipv6_networks) call returns.
pub const DAI_IPV6_NETWORKS_MAX: usize = 256;
/// The highest threshold, in percent.
pub(super) const MAX_PERCENT: u8 = 100;
/// The default threshold, in percent.
pub(super) const DEFAULT_ALERT_PERCENT: u8 = 50;
/// How long after its last sighting an IP is active: 24 hours.
const ACTIVE_AGE: i64 = DAY;
/// The number of UTC dates daily counts are kept for, today included.
const DAILY_DATES: i32 = 30;
/// The least base an evaluation moves the alert with.
const MIN_ALERT_BASE: u64 = 20;
/// The evaluations in a row below the threshold that open the alert.
const LOW_EVALUATIONS: u8 = 3;
/// How many percentage points above the threshold the alert closes.
const RECOVERY_MARGIN: u8 = 5;
/// The prefix length of an `IPv4` subnet.
const V4_SUBNET_LEN: u8 = 24;
/// The prefix length of an `IPv6` subnet.
const V6_SUBNET_LEN: u8 = 64;
/// The bytes of an `IPv6` address that follow its /64 network.
const V6_HOST_BYTES: usize = 8;

/// The number of active IPs in each group; every active IP is in one.
///
/// It is stored by position: a field is added at the end only, and read by
/// `decode` as 0 from a row stored before.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaiCoverageCounts {
    /// Resolved by a device binding DHCP opened.
    pub dhcp: u64,
    /// Resolved by a device binding `DHCPv6` opened.
    pub dhcpv6: u64,
    /// Resolved by a device binding ARP opened.
    pub arp: u64,
    /// Resolved by a device binding RADIUS opened.
    pub radius: u64,
    /// Resolved only because an operator fixed the IP to a device.
    pub fixed: u64,
    /// Declared shared by an operator; left out of the coverage.
    pub shared: u64,
    /// With an account binding only, such as an address of a VPN pool; left
    /// out of the coverage.
    pub account_only: u64,
    /// Resolved to neither a device nor an account.
    pub unresolved: u64,
    /// Resolved by a device binding a report of an endpoint opened.
    // Added after release 0.99.1.
    pub endpoint_report: u64,
    /// Resolved by a device binding neighbor discovery (`IPv6`) opened.
    // Added after release 0.104.0.
    pub ndp: u64,
    /// `IPv6` addresses in a /64 that is not
    /// [`Visible`](DaiIpv6Visibility::Visible), resolved or not, but neither
    /// shared nor account only; left out of the coverage. The fields for the
    /// resolved and the unresolved IPs have none of them.
    // Added after release 0.105.0.
    pub ipv6_not_visible: u64,
}

impl DaiCoverageCounts {
    /// Decodes a stored value, also one of release 0.105.0 or earlier, which has
    /// no count of the `IPv6` addresses in networks that are not visible, one of
    /// release 0.104.0 or earlier, which has none of the IPs resolved by neighbor
    /// discovery either, and one of release 0.99.1 or earlier, which has none of
    /// those resolved by reports either. What is missing is 0.
    ///
    /// An older form ends where a newer one has its next field, and a count of 0
    /// is one zero byte.
    fn decode(value: &[u8]) -> Result<Self> {
        super::super::deserialize(value).or_else(|error| {
            [&[0][..], &[0, 0], &[0, 0, 0]]
                .into_iter()
                .find_map(|missing| super::super::deserialize(&[value, missing].concat()).ok())
                .ok_or(error)
        })
    }

    /// Returns the number of IPs that resolve to a device: the sum of
    /// `dhcp`, `dhcpv6`, `arp`, `ndp`, `radius`, `endpoint_report` and `fixed`.
    #[must_use]
    pub fn resolved(&self) -> u64 {
        self.dhcp
            + self.dhcpv6
            + self.arp
            + self.ndp
            + self.radius
            + self.endpoint_report
            + self.fixed
    }

    /// Returns the number of IPs the coverage is a share of: the resolved
    /// and the unresolved ones, without the shared and account-only ones and
    /// the `IPv6` addresses in networks that are not visible.
    #[must_use]
    pub fn base(&self) -> u64 {
        self.resolved() + self.unresolved
    }

    /// Returns the coverage: the share of the base that is resolved, as a
    /// whole percent rounded down, or `None` if the base is 0.
    #[must_use]
    pub fn percent(&self) -> Option<u8> {
        let percent = (u128::from(self.resolved()) * u128::from(MAX_PERCENT))
            .checked_div(u128::from(self.base()))?;
        // The resolved IPs are part of the base, so it is at most 100.
        u8::try_from(percent).ok()
    }

    fn add(&mut self, group: Group) {
        let count = match group {
            Group::Dhcp => &mut self.dhcp,
            Group::Dhcpv6 => &mut self.dhcpv6,
            Group::Arp => &mut self.arp,
            Group::Ndp => &mut self.ndp,
            Group::Radius => &mut self.radius,
            Group::EndpointReport => &mut self.endpoint_report,
            Group::Fixed => &mut self.fixed,
            Group::Shared => &mut self.shared,
            Group::AccountOnly => &mut self.account_only,
            Group::Unresolved => &mut self.unresolved,
        };
        *count += 1;
    }

    /// Adds every count of `other`.
    fn add_all(&mut self, other: &Self) {
        let Self {
            dhcp,
            dhcpv6,
            arp,
            radius,
            fixed,
            shared,
            account_only,
            unresolved,
            endpoint_report,
            ndp,
            ipv6_not_visible,
        } = other;
        self.dhcp += dhcp;
        self.dhcpv6 += dhcpv6;
        self.arp += arp;
        self.radius += radius;
        self.fixed += fixed;
        self.shared += shared;
        self.account_only += account_only;
        self.unresolved += unresolved;
        self.endpoint_report += endpoint_report;
        self.ndp += ndp;
        self.ipv6_not_visible += ipv6_not_visible;
    }
}

/// Whether sensors see which devices have the addresses of an `IPv6` /64
/// network of a site, by the network's active IPs: those last seen in the 24
/// hours up to the time of the read.
///
/// Those that are neither declared shared, nor account only, nor resolved by a
/// report of an endpoint or only by a fixed IP decide it, by how many of them
/// are *bound*: had, when they were last seen, a device binding that `DHCPv6` or
/// neighbor discovery opened.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DaiIpv6Visibility {
    /// At least one is bound, and at least half are.
    Visible,
    /// At least one is bound, but less than half are.
    Partial,
    /// None is bound, also if there is none to decide it.
    None,
}

/// An `IPv6` network of a site with active IPs that is not visible, as
/// [`Store::dai_ipv6_networks`](crate::Store::dai_ipv6_networks) returns it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiIpv6Network {
    /// The site token.
    pub site: String,
    /// The /64 network.
    pub network: IpNet,
    /// [`Partial`](DaiIpv6Visibility::Partial) or
    /// [`None`](DaiIpv6Visibility::None).
    pub visibility: DaiIpv6Visibility,
    /// The active IPs that decide the visibility: those neither declared
    /// shared, nor account only, nor resolved by a report of an endpoint or
    /// only by a fixed IP.
    pub active_count: u64,
    /// Those of them bound by `DHCPv6` or neighbor discovery when they were
    /// last seen.
    pub bound_count: u64,
}

/// The visibility of an `IPv6` /64 with the counts that decide it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct NetworkVisibility {
    visibility: DaiIpv6Visibility,
    active_count: u64,
    bound_count: u64,
}

impl NetworkVisibility {
    /// Returns the visibility of the /64 whose active IPs are `groups`, each in
    /// the group it has by itself.
    fn of(groups: &DaiCoverageCounts) -> Self {
        let bound_count = groups.dhcpv6 + groups.ndp;
        let active_count =
            bound_count + groups.dhcp + groups.arp + groups.radius + groups.unresolved;
        let visibility = if bound_count == 0 {
            DaiIpv6Visibility::None
        } else if bound_count >= active_count - bound_count {
            DaiIpv6Visibility::Visible
        } else {
            DaiIpv6Visibility::Partial
        };
        Self {
            visibility,
            active_count,
            bound_count,
        }
    }
}

/// The coverage of a customer's sites, as
/// [`Store::dai_coverage`](crate::Store::dai_coverage) returns it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiCoverage {
    /// The customer's threshold, a whole percent from 0 to 100; 0 while the
    /// alert is turned off.
    pub threshold: u8,
    /// Each site the customer has, in token order.
    pub sites: Vec<DaiSiteCoverage>,
}

/// The coverage of a site.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiSiteCoverage {
    /// The site token.
    pub site: String,
    /// The counts at the time of the read;
    /// [`percent`](DaiCoverageCounts::percent) gives the coverage.
    pub counts: DaiCoverageCounts,
    /// When the evaluation that opened the site's alert ran, in nanoseconds
    /// since the UNIX epoch; `None` while the alert is closed.
    pub low_since: Option<i64>,
    /// The stored counts of the last 30 UTC dates, today included, oldest
    /// first. A date without an evaluation is left out.
    pub days: Vec<DaiCoverageDay>,
}

/// The stored counts of a site on a date.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaiCoverageDay {
    /// The date, days since the UNIX epoch in UTC.
    pub date: i32,
    /// The counts at the last evaluation of the date.
    pub counts: DaiCoverageCounts,
}

/// The coverage of a subnet of a site.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaiSubnetCoverage {
    /// A /24 `IPv4` or /64 `IPv6` network.
    pub network: IpNet,
    /// The counts of the site's active IPs in the network. An `IPv6` network
    /// is visible, so none is in
    /// [`ipv6_not_visible`](DaiCoverageCounts::ipv6_not_visible).
    pub counts: DaiCoverageCounts,
}

/// The group an active IP counts in.
#[derive(Clone, Copy)]
enum Group {
    Dhcp,
    Dhcpv6,
    Arp,
    Ndp,
    Radius,
    EndpointReport,
    Fixed,
    Shared,
    AccountOnly,
    Unresolved,
}

/// The stored value of a `dai coverage state` row.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct CoverageState {
    /// The evaluations in a row that found the coverage below the threshold,
    /// while the alert is closed; the number that opened it while it is open.
    pub(super) low_evaluations: u8,
    /// When the alert opened; `None` while it is closed.
    pub(super) low_since: Option<i64>,
}

/// What an evaluation does to the alert of a site.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AlertStep {
    /// The state stays as it is.
    Keep,
    /// The alert stays closed with this many evaluations in a row below the
    /// threshold.
    Count(u8),
    Open,
    Close,
}

impl CoverageState {
    /// Returns what an evaluation that finds `counts` does with `threshold`,
    /// which is above 0.
    fn step(self, counts: &DaiCoverageCounts, threshold: u8) -> AlertStep {
        let Some(percent) = counts.percent().filter(|_| counts.base() >= MIN_ALERT_BASE) else {
            return AlertStep::Keep;
        };
        if self.low_since.is_some() {
            let recovered = threshold.saturating_add(RECOVERY_MARGIN).min(MAX_PERCENT);
            return if percent >= recovered {
                AlertStep::Close
            } else {
                AlertStep::Keep
            };
        }
        if percent >= threshold {
            return if self.low_evaluations == 0 {
                AlertStep::Keep
            } else {
                AlertStep::Count(0)
            };
        }
        let low_evaluations = self.low_evaluations.saturating_add(1);
        if low_evaluations >= LOW_EVALUATIONS {
            AlertStep::Open
        } else {
            AlertStep::Count(low_evaluations)
        }
    }
}

pub(super) fn daily_key(customer: u32, date: i32, site: &str) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .date(date)
        .str(site)
        .finish()
}

/// Returns the start of the keys of the customer's daily rows of `date`.
fn daily_date_key(customer: u32, date: i32) -> Vec<u8> {
    KeyWriter::default().u32(customer).date(date).finish()
}

/// Decodes the key of a `dai coverage daily` row into its date and site.
pub(super) fn decode_daily_key(key: &[u8]) -> Result<(i32, String)> {
    let mut reader = KeyReader::new(key);
    reader.u32()?;
    let date = reader.date()?;
    let site = reader.str()?;
    reader.finish()?;
    Ok((date, site))
}

/// Returns the group of an IP with the device binding `binding`.
fn binding_group(binding: &BindingRow) -> Result<Group> {
    Ok(match kind_from_number(binding.evidence_kind) {
        Some(DaiObservationKind::DhcpLease) => Group::Dhcp,
        Some(DaiObservationKind::Dhcpv6Lease) => Group::Dhcpv6,
        Some(DaiObservationKind::ArpPair) => Group::Arp,
        Some(DaiObservationKind::NeighborDiscovery) => Group::Ndp,
        Some(DaiObservationKind::RadiusSession) => Group::Radius,
        Some(DaiObservationKind::EndpointReport) => Group::EndpointReport,
        _ => bail!(
            "observation kind {} opens no DAI binding",
            binding.evidence_kind
        ),
    })
}

/// Returns the subnet the coverage of `ip` counts in: its /24 or /64.
pub(super) fn subnet_of(ip: IpAddr) -> Result<IpNet> {
    let len = match ip {
        IpAddr::V4(_) => V4_SUBNET_LEN,
        IpAddr::V6(_) => V6_SUBNET_LEN,
    };
    Ok(IpNet::new(ip, len)
        .with_context(|| format!("taking the /{len} network of {ip}"))?
        .trunc())
}

/// Returns whether the coverage leaves `network` out: whether it is an `IPv6`
/// network that is not visible, where `groups` are its active IPs, each in the
/// group it has by itself.
fn is_not_visible(network: &IpNet, groups: &DaiCoverageCounts) -> bool {
    matches!(network, IpNet::V6(_))
        && NetworkVisibility::of(groups).visibility != DaiIpv6Visibility::Visible
}

impl Dai<'_> {
    /// Returns the subnets of the active IPs at `now` whose address keys start
    /// with `prefix`, that of a site or of a network in it, as `snapshot` holds
    /// them. Each has the counts of its IPs in the group each has by itself,
    /// whatever the visibility of the network.
    fn subnet_groups(
        &self,
        snapshot: &Snapshot<'_>,
        prefix: &[u8],
        now: i64,
    ) -> Result<BTreeMap<IpNet, DaiCoverageCounts>> {
        let active = now.saturating_sub(ACTIVE_AGE)..=now;
        let mut subnets: BTreeMap<IpNet, DaiCoverageCounts> = BTreeMap::new();
        for (key, value) in Self::scan(&self.ip_activity, snapshot, prefix)? {
            let activity: ActivityRow = super::super::deserialize(&value)?;
            if !active.contains(&activity.last_seen) {
                continue;
            }
            let (customer, site, ip) = decode_address_key(&key)?;
            let group = self.ip_group(snapshot, customer, &site, ip, activity.last_seen, now)?;
            subnets.entry(subnet_of(ip)?).or_default().add(group);
        }
        Ok(subnets)
    }

    /// Returns the visibility at `now` of the `IPv6` /64 of `ip` at the
    /// customer's `site` as `snapshot` holds it, or `None` if the network has no
    /// active IP.
    pub(super) fn ipv6_visibility(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        site: &str,
        ip: Ipv6Addr,
        now: i64,
    ) -> Result<Option<DaiIpv6Visibility>> {
        // An address key ends with the address.
        let mut prefix = address_key(customer, site, ip.into());
        prefix.truncate(prefix.len().saturating_sub(V6_HOST_BYTES));
        Ok(self
            .subnet_groups(snapshot, &prefix, now)?
            .values()
            .next()
            .map(|groups| NetworkVisibility::of(groups).visibility))
    }

    /// Returns the group of the active IP `ip` last seen at `last_seen`.
    fn ip_group(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        site: &str,
        ip: IpAddr,
        last_seen: i64,
        now: i64,
    ) -> Result<Group> {
        let key = address_key(customer, site, ip);
        if Self::value_in::<SharedIpRow>(snapshot, &self.shared_ips, &key)?
            .is_some_and(|row| row.declared_at <= now)
        {
            return Ok(Group::Shared);
        }
        // Bindings of one address do not overlap; of two that do, the later
        // start is the one in effect, as for a resolution.
        if let Some((_, binding)) = self
            .address_bindings(snapshot, customer, site, ip)?
            .iter()
            .rev()
            .find(|(start, binding)| in_effect_at(*start, binding, last_seen))
        {
            return binding_group(binding);
        }
        if Self::value_in::<FixedIpRow>(snapshot, &self.fixed_ips, &key)?.is_some() {
            return Ok(Group::Fixed);
        }
        for (key, value) in Self::scan(&self.account_bindings, snapshot, &key)? {
            // An account binding has the key of a device binding.
            let (_, _, _, start) = decode_binding_key(&key)?;
            let binding: RadiusAccountRow = super::super::deserialize(&value)?;
            if (start..binding.effective_end()).contains(&last_seen) {
                return Ok(Group::AccountOnly);
            }
        }
        Ok(Group::Unresolved)
    }

    /// Returns the counts of the customer's `site` at `now` as `snapshot`
    /// holds them.
    fn site_counts(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        site: &str,
        now: i64,
    ) -> Result<DaiCoverageCounts> {
        let mut counts = DaiCoverageCounts::default();
        for (network, groups) in self.subnet_groups(snapshot, &site_key(customer, site), now)? {
            if is_not_visible(&network, &groups) {
                counts.shared += groups.shared;
                counts.account_only += groups.account_only;
                counts.ipv6_not_visible += groups.base();
            } else {
                counts.add_all(&groups);
            }
        }
        Ok(counts)
    }

    /// Counts the coverage of each of the customer's sites at `now` and
    /// moves their alerts, as
    /// [`Store::evaluate_dai_coverage`](crate::Store::evaluate_dai_coverage)
    /// describes.
    pub(crate) fn evaluate_coverage(&self, customer: u32, now: i64) -> Result<()> {
        let date = date_of(now)?;
        self.write_if(|txn| {
            self.lock_customer(txn, customer)?;
            let settings = self.stored_settings(txn, customer)?.unwrap_or_default();
            if !settings.device_account_identification {
                return Ok(((), false));
            }
            // Taken after the guard is read, so a configuration write it
            // does not hold makes this transaction conflict.
            let snapshot = self.db.snapshot();
            let threshold = settings.coverage_alert_percent;
            let alerting = threshold > 0 && !is_learning(&settings, now);
            let mut changes = Vec::new();
            for site in self.sites_in(&snapshot, customer)? {
                let counts = self.site_counts(&snapshot, customer, &site.token, now)?;
                Self::put_row(
                    txn,
                    &self.coverage_daily,
                    &daily_key(customer, date, &site.token),
                    &counts,
                )?;
                if alerting {
                    changes.extend(
                        self.move_alert(txn, customer, site.token, &counts, threshold, now)?,
                    );
                }
            }
            self.append_changes(txn, customer, now, now, changes)?;
            #[cfg(test)]
            super::run_before_commit_hook(self.db);
            Ok(((), true))
        })
    }

    /// Moves, within `txn`, the alert of the customer's `site` after an
    /// evaluation at `now` that found `counts`, and returns the change of the
    /// feed that makes, if any.
    fn move_alert(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        site: String,
        counts: &DaiCoverageCounts,
        threshold: u8,
        now: i64,
    ) -> Result<Option<FeedChange>> {
        let Some(percent) = counts.percent() else {
            return Ok(None);
        };
        let key = site_key(customer, &site);
        let state: CoverageState =
            Self::get_row(txn, &self.coverage_state, &key)?.unwrap_or_default();
        let (next, change) = match state.step(counts, threshold) {
            AlertStep::Keep => return Ok(None),
            AlertStep::Count(low_evaluations) => (
                CoverageState {
                    low_evaluations,
                    low_since: None,
                },
                None,
            ),
            AlertStep::Open => (
                CoverageState {
                    low_evaluations: LOW_EVALUATIONS,
                    low_since: Some(now),
                },
                Some(FeedChange::CoverageLow {
                    site,
                    percent,
                    threshold,
                }),
            ),
            AlertStep::Close => (
                CoverageState::default(),
                Some(FeedChange::CoverageRecovered {
                    site,
                    percent,
                    threshold,
                }),
            ),
        };
        if next == CoverageState::default() {
            Self::delete_row(txn, &self.coverage_state, &key)?;
        } else {
            Self::put_row(txn, &self.coverage_state, &key, &next)?;
        }
        Ok(change)
    }

    /// Deletes, within `txn`, the alert state of every site of the customer,
    /// whose guard `txn` has incremented.
    pub(super) fn reset_coverage_alerts(&self, txn: &Txn<'_>, customer: u32) -> Result<()> {
        for (key, _) in Self::scan(&self.coverage_state, txn, &customer_key(customer))? {
            Self::delete_row(txn, &self.coverage_state, &key)?;
        }
        Ok(())
    }

    /// Returns the coverage of the customer's sites at `now`, as
    /// [`Store::dai_coverage`](crate::Store::dai_coverage) describes.
    pub(crate) fn coverage(&self, customer: u32, now: i64) -> Result<DaiCoverage> {
        let today = date_of(now)?;
        let snapshot = self.db.snapshot();
        let settings: DaiSettings =
            Self::value_in(&snapshot, &self.settings, &customer_key(customer))?.unwrap_or_default();
        let mut days: HashMap<String, Vec<DaiCoverageDay>> = HashMap::new();
        let mut opts = rocksdb::ReadOptions::default();
        opts.set_iterate_range(
            daily_date_key(customer, today - DAILY_DATES + 1)..daily_date_key(customer, today + 1),
        );
        for entry in snapshot.iter_rows(&self.coverage_daily, opts, rocksdb::IteratorMode::Start) {
            let (key, value) = entry.context("cannot read the DAI daily coverage")?;
            let (date, site) = decode_daily_key(&key)?;
            days.entry(site).or_default().push(DaiCoverageDay {
                date,
                counts: DaiCoverageCounts::decode(&value)?,
            });
        }
        let sites = self
            .sites_in(&snapshot, customer)?
            .into_iter()
            .map(|site| {
                let state: Option<CoverageState> = Self::value_in(
                    &snapshot,
                    &self.coverage_state,
                    &site_key(customer, &site.token),
                )?;
                Ok(DaiSiteCoverage {
                    counts: self.site_counts(&snapshot, customer, &site.token, now)?,
                    low_since: state.and_then(|state| state.low_since),
                    days: days.remove(&site.token).unwrap_or_default(),
                    site: site.token,
                })
            })
            .collect::<Result<_>>()?;
        Ok(DaiCoverage {
            threshold: settings.coverage_alert_percent,
            sites,
        })
    }

    /// Returns the coverage of the subnets of the customer's `site` at
    /// `now`, as
    /// [`Store::dai_coverage_subnets`](crate::Store::dai_coverage_subnets)
    /// describes. The subnets without a coverage percentage are included,
    /// after all the others, so the limit cuts them first. The `IPv6` ones that
    /// are not visible are not.
    pub(crate) fn coverage_subnets(
        &self,
        customer: u32,
        site: &str,
        now: i64,
    ) -> Result<Vec<DaiSubnetCoverage>> {
        let snapshot = self.db.snapshot();
        if !self.is_stored_site(&snapshot, customer, site)? {
            return Ok(Vec::new());
        }
        let mut subnets: Vec<DaiSubnetCoverage> = self
            .subnet_groups(&snapshot, &site_key(customer, site), now)?
            .into_iter()
            .filter(|(network, groups)| !is_not_visible(network, groups))
            .map(|(network, counts)| DaiSubnetCoverage { network, counts })
            .collect();
        subnets.sort_unstable_by_key(|subnet| {
            let percent = subnet.counts.percent();
            (
                // `None` sorts before any percentage by itself.
                percent.is_none(),
                percent,
                Reverse(subnet.counts.base()),
                subnet.network,
            )
        });
        subnets.truncate(DAI_COVERAGE_MAX_SUBNETS);
        Ok(subnets)
    }

    /// Returns the `IPv6` networks of the customer's `site` with active IPs at
    /// `now` that are not visible, as
    /// [`Store::dai_ipv6_networks`](crate::Store::dai_ipv6_networks) describes.
    pub(crate) fn ipv6_networks(
        &self,
        customer: u32,
        site: &str,
        now: i64,
    ) -> Result<Vec<DaiIpv6Network>> {
        let snapshot = self.db.snapshot();
        if !self.is_stored_site(&snapshot, customer, site)? {
            return Ok(Vec::new());
        }
        let mut networks: Vec<(IpNet, NetworkVisibility)> = self
            .subnet_groups(&snapshot, &site_key(customer, site), now)?
            .into_iter()
            .filter(|(network, groups)| is_not_visible(network, groups))
            .map(|(network, groups)| (network, NetworkVisibility::of(&groups)))
            .collect();
        networks.sort_unstable_by_key(|(network, found)| {
            (Reverse(found.active_count - found.bound_count), *network)
        });
        networks.truncate(DAI_IPV6_NETWORKS_MAX);
        Ok(networks
            .into_iter()
            .map(|(network, found)| DaiIpv6Network {
                site: site.to_string(),
                network,
                visibility: found.visibility,
                active_count: found.active_count,
                bound_count: found.bound_count,
            })
            .collect())
    }

    /// Returns whether the customer has the site `site` as `snapshot` holds it.
    fn is_stored_site(&self, snapshot: &Snapshot<'_>, customer: u32, site: &str) -> Result<bool> {
        Ok(snapshot
            .value(&self.sites, &site_key(customer, site))
            .context("cannot read DAI site")?
            .is_some())
    }

    /// Deletes the daily counts dated 30 days or more before the UTC date of
    /// `now`, those of removed sites included.
    pub(super) fn expire_coverage(&self, now: i64) -> Result<()> {
        let oldest = date_of(now)? - DAILY_DATES + 1;
        self.delete_where(&self.coverage_daily, |key, _| {
            Ok(decode_daily_key(key)?.0 < oldest)
        })
    }
}
