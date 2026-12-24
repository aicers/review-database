//! The addresses endpoints report outside the customer's registered networks,
//! counted per day as evidence of ranges the customer uses but has not
//! registered.
//!
//! `dai host ranges` holds one row ([`HostRangeRow`]) per (customer, UTC date,
//! evidence, range). An address counts, under the conditions
//! [`Store::dai_range_candidates`](crate::Store::dai_range_candidates)
//! documents, when
//!
//! - an observation that names it is applied (see `host_logon`), on the date of
//!   the first seen time of that; or
//! - an interface table with it is stored or confirmed (see `host_state`), on
//!   the date the table is confirmed at then. If an os table that is stored or
//!   confirmed makes a server of the endpoint, the stored interface table counts
//!   then ([`HostTableRanges`]). Nothing in memory decides this, so a restart
//!   counts nothing again.
//!
//! It counts in the transaction of the write that brings it, and nowhere else.
//! `range` reads the rows for the candidates.
//!
//! # Limits
//!
//! A row holds at most [`MAX_ADDRS`] addresses, and a date at most
//! [`MAX_RANGES`] rows of an evidence. The number of those is a counter of
//! its own in `dai counters`, read for update before a row is added: a scan of
//! the rows would not be tracked, and two transactions could both store the
//! last one. Of the addresses left out for that limit only the number is kept:
//! how many times one was, by the same count as in a row.
//!
//! # Concurrency
//!
//! Every row is read for update before it is changed, so of two transactions
//! that count in one row the later conflicts and counts again. The caller has
//! read the customer's settings with its guard, and stores nothing without them,
//! so nothing counts once a deletion of the customer deleted them.
//!
//! No error message or log line here holds an address.

use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    net::IpAddr,
    ops::RangeInclusive,
};

use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use review_protocol::types::{
    DaiHostInterfaceRow, DaiHostLogonPhase, DaiHostLogonWay, DaiHostObservationBody, DaiHostRows,
    DaiHostTable, DaiHostTableId,
};
use rocksdb::{Direction, IteratorMode};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Dai, DaiRangeCandidateEvidence, DaiRead, DaiSettings, KeyReader, KeyWriter, Txn,
    address_site::SiteRules,
    cursor::date_of,
    customer_key,
    endpoint_binding::{SERVER_ROLES, TYPE_VIRTUAL, TYPE_WIFI},
    host::{ObservationRow, within},
    observation::{DaiCounterKind, range_counter_key},
    range::{WINDOW_DAYS, is_private, normalize_subnet},
};
use crate::classification::DaiOsFamily;

/// The most addresses a row holds.
pub(super) const MAX_ADDRS: usize = 256;
/// The most ranges a customer has for a date and evidence.
pub(super) const MAX_RANGES: u64 = 1_000;
/// The number of days after today a counted date may be: the clock of an
/// endpoint can be wrong, and retention would keep a later one.
const MAX_DAYS_AHEAD: i64 = 1;
/// The type of an interface whose addresses count, besides [`TYPE_WIFI`] and,
/// on the default route, [`TYPE_VIRTUAL`].
const TYPE_ETHERNET: &str = "ethernet";

/// Where an address in `dai host ranges` was seen.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum HostRangeEvidence {
    /// It is the client of a ticket in the log of a domain controller.
    DcLog,
    /// It is the remote address of a logon.
    Logon,
    /// It is in the interface table of a server.
    HostState,
}

impl HostRangeEvidence {
    const ALL: [Self; 3] = [Self::DcLog, Self::Logon, Self::HostState];

    /// Returns the byte a key holds for the evidence.
    pub(super) fn number(self) -> u8 {
        match self {
            Self::DcLog => 1,
            Self::Logon => 2,
            Self::HostState => 3,
        }
    }

    /// Returns the evidence of `number`, a byte of a key.
    pub(super) fn from_number(number: u8) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|evidence| evidence.number() == number)
            .with_context(|| format!("no DAI host range evidence has number {number}"))
    }
}

impl From<HostRangeEvidence> for DaiRangeCandidateEvidence {
    fn from(evidence: HostRangeEvidence) -> Self {
        match evidence {
            HostRangeEvidence::DcLog => Self::DcLog,
            HostRangeEvidence::Logon => Self::Logon,
            HostRangeEvidence::HostState => Self::HostState,
        }
    }
}

/// What identifies a `dai host ranges` row of a customer.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct HostRangeKey {
    pub(super) date: i32,
    pub(super) evidence: HostRangeEvidence,
    /// The range, a network address.
    pub(super) range: IpNet,
}

impl HostRangeKey {
    pub(super) fn encode(&self, customer: u32) -> Vec<u8> {
        KeyWriter::default()
            .u32(customer)
            .date(self.date)
            .byte(self.evidence.number())
            .ip_net(self.range)
            .finish()
    }

    /// Decodes the key of a `dai host ranges` row, whose customer is left out.
    pub(super) fn decode(key: &[u8]) -> Result<Self> {
        let mut reader = KeyReader::new(key);
        reader.u32()?;
        let decoded = Self {
            date: reader.date()?,
            evidence: HostRangeEvidence::from_number(reader.byte()?)?,
            range: reader.ip_net()?,
        };
        reader.finish()?;
        Ok(decoded)
    }
}

/// The stored value of a `dai host ranges` row.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct HostRangeRow {
    /// The distinct addresses, at most [`MAX_ADDRS`].
    pub(super) addrs: BTreeSet<IpAddr>,
    /// Whether an address was left out of `addrs` for that limit.
    pub(super) addrs_left_out: bool,
    /// How often addresses were counted: the `count` of each observation, and one
    /// for each time an interface table counted.
    pub(super) count: u64,
    /// The tokens of the sites decided for the addresses, when they counted.
    pub(super) sites: BTreeSet<String>,
    /// Whether the site of an address was unknown when it counted.
    pub(super) site_unknown: bool,
}

impl HostRangeRow {
    /// Adds an address at `site`, or at an unknown one for `None`.
    fn add(&mut self, addr: IpAddr, site: Option<&str>) {
        if self.addrs.len() < MAX_ADDRS {
            self.addrs.insert(addr);
        } else if !self.addrs.contains(&addr) {
            self.addrs_left_out = true;
        }
        match site {
            Some(site) if self.sites.contains(site) => {}
            Some(site) => {
                self.sites.insert(site.to_string());
            }
            None => self.site_unknown = true,
        }
    }
}

/// What the host evidence of some dates says of one range.
#[derive(Debug, Default)]
pub(super) struct HostRange {
    /// The dates each evidence has the range on.
    pub(super) dates: BTreeMap<DaiRangeCandidateEvidence, BTreeSet<i32>>,
    /// The largest number of addresses of one evidence on one date.
    pub(super) seen_addrs: u64,
    /// Whether a row with that number has left out an address.
    pub(super) seen_addrs_at_least: bool,
    pub(super) sites: BTreeSet<String>,
    pub(super) site_unknown: bool,
}

/// Returns the range of `ip` in a network with `prefix_len`: that network, or its
/// /24 (`IPv6` /64) at `ip` if it is longer. Without a length, or with one that
/// is 0 or too long for the address, it is the /24 or /64.
fn range_of(ip: IpAddr, prefix_len: Option<u8>) -> IpNet {
    let network = prefix_len
        .filter(|len| *len > 0)
        .and_then(|len| IpNet::new(ip, len).ok())
        .unwrap_or_else(|| IpNet::from(ip));
    normalize_subnet(network)
}

/// Returns whether `ip` can be the address of a host in a network, be it a
/// registered one or not.
fn is_host_address(ip: IpAddr) -> bool {
    let is_special = ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || match ip {
            IpAddr::V4(ip) => ip.is_link_local() || ip.is_broadcast(),
            IpAddr::V6(ip) => ip.is_unicast_link_local(),
        };
    !is_special
}

/// Returns the remote address of `body` that counts as evidence of its range, if
/// it is that of a logon: of a remote session or an SSH one that starts, or of a
/// logon over the network.
pub(super) fn logon_address(body: &DaiHostObservationBody) -> Option<IpAddr> {
    let DaiHostObservationBody::Logon {
        way,
        phase,
        remote_ip,
        ..
    } = body
    else {
        return None;
    };
    let counts = match way {
        DaiHostLogonWay::Remote | DaiHostLogonWay::Ssh => *phase == DaiHostLogonPhase::Start,
        DaiHostLogonWay::Network => true,
        DaiHostLogonWay::Console => false,
    };
    remote_ip.filter(|_| counts)
}

/// Returns whether the address in `row`, a row of an interface table, counts if
/// the endpoint is a server.
fn is_counted_interface(row: &DaiHostInterfaceRow) -> bool {
    match row.r#type.as_deref() {
        Some(TYPE_ETHERNET | TYPE_WIFI) => true,
        Some(TYPE_VIRTUAL) => row.default_route == Some(true),
        _ => false,
    }
}

/// The rows of `dai host ranges` one transaction counts in.
///
/// They are read once each and written by [`finish`](Self::finish).
pub(super) struct HostRanges<'a> {
    dai: &'a Dai<'a>,
    txn: &'a Txn<'a>,
    customer: u32,
    /// The dates that count.
    dates: RangeInclusive<i64>,
    /// The rows counted in, `None` for a range left out for the limit.
    rows: BTreeMap<HostRangeKey, Option<HostRangeRow>>,
}

impl<'a> HostRanges<'a> {
    pub(super) fn new(dai: &'a Dai<'a>, txn: &'a Txn<'a>, customer: u32, now: i64) -> Result<Self> {
        let today = i64::from(date_of(now)?);
        Ok(Self {
            dai,
            txn,
            customer,
            dates: today - i64::from(WINDOW_DAYS)..=today + MAX_DAYS_AHEAD,
            rows: BTreeMap::new(),
        })
    }

    /// Counts `ip`, which the observation `row` of `endpoint` names as
    /// `evidence`, unless it does not count.
    pub(super) fn count_observed(
        &mut self,
        rules: &SiteRules,
        endpoint: Uuid,
        evidence: HostRangeEvidence,
        ip: IpAddr,
        row: &ObservationRow,
    ) -> Result<()> {
        // A public address of a logon is that of an administrator on the
        // internet, and its range one of a provider.
        let is_left_out = evidence == HostRangeEvidence::Logon && !is_private(&IpNet::from(ip));
        if is_left_out || !counts_outside(rules, ip) {
            return Ok(());
        }
        let key = HostRangeKey {
            date: date_of(row.first_seen)?,
            evidence,
            range: range_of(ip, None),
        };
        self.count(
            rules,
            endpoint,
            key,
            &BTreeSet::from([ip]),
            row.count.into(),
        )
    }

    /// Counts the addresses that count in `rows`, the interface table of the
    /// server `endpoint` confirmed at `confirmed_at`.
    fn count_table(
        &mut self,
        rules: &SiteRules,
        endpoint: Uuid,
        rows: &[DaiHostInterfaceRow],
        confirmed_at: i64,
    ) -> Result<()> {
        let date = date_of(confirmed_at)?;
        let mut ranges: BTreeMap<IpNet, BTreeSet<IpAddr>> = BTreeMap::new();
        for row in rows.iter().filter(|row| is_counted_interface(row)) {
            if let Some(ip) = row.address
                && counts_outside(rules, ip)
            {
                let range = range_of(ip, row.prefix_len);
                ranges.entry(range).or_default().insert(ip);
            }
        }
        for (range, addrs) in ranges {
            let key = HostRangeKey {
                date,
                evidence: HostRangeEvidence::HostState,
                range,
            };
            self.count(rules, endpoint, key, &addrs, 1)?;
        }
        Ok(())
    }

    /// Counts `addrs`, which `endpoint` reported, `times` times in the row `key`,
    /// unless its date does not count.
    fn count(
        &mut self,
        rules: &SiteRules,
        endpoint: Uuid,
        key: HostRangeKey,
        addrs: &BTreeSet<IpAddr>,
        times: u64,
    ) -> Result<()> {
        if !self.dates.contains(&i64::from(key.date)) {
            return Ok(());
        }
        let (dai, txn, customer) = (self.dai, self.txn, self.customer);
        let row = match self.rows.entry(key) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(dai.host_range_in(txn, customer, &key)?),
        };
        if let Some(row) = row {
            row.count = row.count.saturating_add(times);
            for &addr in addrs {
                row.add(addr, rules.record_site_anywhere(endpoint, addr));
            }
            return Ok(());
        }
        let left_out = range_counter_key(
            customer,
            DaiCounterKind::HostRangeAddressesLeftOut,
            key.date,
            key.evidence,
        );
        let stored: u64 = Dai::get_row(txn, &dai.counters, &left_out)?.unwrap_or_default();
        let added = u64::try_from(addrs.len())?.saturating_mul(times);
        let count = stored.saturating_add(added);
        Dai::put_row(txn, &dai.counters, &left_out, &count)
    }

    /// Writes the rows.
    pub(super) fn finish(self) -> Result<()> {
        for (key, row) in &self.rows {
            if let Some(row) = row {
                let key = key.encode(self.customer);
                Dai::put_row(self.txn, &self.dai.host_ranges, &key, row)?;
            }
        }
        Ok(())
    }
}

/// Returns whether `ip` is the address of a host outside the customer's
/// registered networks.
fn counts_outside(rules: &SiteRules, ip: IpAddr) -> bool {
    is_host_address(ip) && !rules.is_registered(ip)
}

/// What the os and interface tables one transaction stores or confirms at one time
/// count.
pub(super) struct HostTableRanges<'a> {
    ranges: HostRanges<'a>,
    /// What decides the sites, read when first needed.
    rules: Option<SiteRules>,
    now: i64,
}

impl<'a> HostTableRanges<'a> {
    pub(super) fn new(dai: &'a Dai<'a>, txn: &'a Txn<'a>, customer: u32, now: i64) -> Result<Self> {
        Ok(Self {
            ranges: HostRanges::new(dai, txn, customer, now)?,
            rules: None,
            now,
        })
    }

    /// Returns what [`after`](Self::after) needs to know of the endpoint of the
    /// table `id` from before the table is written: whether it is a server, if that
    /// goes by this table.
    pub(super) fn before(&self, id: DaiHostTableId) -> Result<bool> {
        Ok(id.table == DaiHostTable::Os && self.has_server_role(id.endpoint)?)
    }

    /// Counts what the table `id`, now stored or confirmed, brings: an interface
    /// table itself, and an os table the interface table of an endpoint that it
    /// makes a server and that was none before, by `was_server`.
    pub(super) fn after(&mut self, id: DaiHostTableId, was_server: bool) -> Result<()> {
        let counts = match id.table {
            DaiHostTable::Interface => true,
            DaiHostTable::Os => !was_server && self.has_server_role(id.endpoint)?,
            _ => false,
        };
        if counts {
            self.count_interfaces(id.endpoint)?;
        }
        Ok(())
    }

    /// Writes what was counted.
    pub(super) fn finish(self) -> Result<()> {
        self.ranges.finish()
    }

    /// Returns whether `endpoint` is a Windows one whose usable os table gives it
    /// the role of a server.
    ///
    /// The row of the endpoint and the head of the table are read for update.
    fn has_server_role(&self, endpoint: Uuid) -> Result<bool> {
        let HostRanges {
            dai, txn, customer, ..
        } = self.ranges;
        let role = dai.usable_domain_role(txn, (customer, endpoint), self.now)?;
        Ok(
            role.is_some_and(|role| SERVER_ROLES.contains(&role.as_str()))
                && dai.enrolled_os_family(txn, customer, endpoint)? == Some(DaiOsFamily::Windows),
        )
    }

    /// Counts the stored interface table of `endpoint`, if it is usable and the
    /// endpoint is a server.
    ///
    /// Its head is read for update, as is what tells a server, so of the storage of
    /// the two tables at the same time the later sees the earlier.
    fn count_interfaces(&mut self, endpoint: Uuid) -> Result<()> {
        let HostRanges {
            dai, txn, customer, ..
        } = self.ranges;
        let id = DaiHostTableId {
            endpoint,
            table: DaiHostTable::Interface,
        };
        let Some(head) = dai.host_table_head_in(txn, customer, id)? else {
            return Ok(());
        };
        let row = dai.endpoint_in(txn, customer, endpoint)?;
        if !row.is_usable(head.confirmed_at, self.now) {
            return Ok(());
        }
        let family = dai.enrolled_os_family(txn, customer, endpoint)?;
        let may_be_server = match family {
            Some(DaiOsFamily::Windows) => self.has_server_role(endpoint)?,
            // A partial table without a `wifi` row may only lack it.
            Some(DaiOsFamily::Linux) => !head.partial,
            _ => false,
        };
        if !may_be_server {
            return Ok(());
        }
        let DaiHostRows::Interface(rows) = dai.host_table_rows(txn, customer, id)? else {
            bail!("the interface table of an endpoint has rows of another one");
        };
        let is_wifi = |row: &DaiHostInterfaceRow| row.r#type.as_deref() == Some(TYPE_WIFI);
        if family == Some(DaiOsFamily::Linux) && rows.iter().any(is_wifi) {
            return Ok(());
        }
        let rules = dai.site_rules_once(txn, customer, &mut self.rules)?;
        self.ranges
            .count_table(rules, endpoint, &rows, head.confirmed_at)
    }
}

impl Dai<'_> {
    /// Returns the row `key` of the customer, read for update within `txn`, or a
    /// new one, which counts as stored from then on. Returns `None` if there is
    /// none and its date and evidence have as many as they can.
    fn host_range_in(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        key: &HostRangeKey,
    ) -> Result<Option<HostRangeRow>> {
        let stored = Self::get_row(txn, &self.host_ranges, &key.encode(customer))?;
        if stored.is_some() {
            return Ok(stored);
        }
        let kind = DaiCounterKind::HostRanges;
        let counter = range_counter_key(customer, kind, key.date, key.evidence);
        let count: u64 = Self::get_row(txn, &self.counters, &counter)?.unwrap_or_default();
        if count >= MAX_RANGES {
            return Ok(None);
        }
        Self::put_row(txn, &self.counters, &counter, &(count + 1))?;
        Ok(Some(HostRangeRow::default()))
    }

    /// Returns what the customer's host evidence on `dates` says of each range, as
    /// `reader` sees it: nothing while device identification is off.
    pub(super) fn host_ranges_on(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        dates: &RangeInclusive<i64>,
    ) -> Result<BTreeMap<IpNet, HostRange>> {
        let mut ranges: BTreeMap<IpNet, HostRange> = BTreeMap::new();
        let prefix = customer_key(customer);
        let settings: Option<DaiSettings> = Self::value_in(reader, &self.settings, &prefix)?;
        if !settings.is_some_and(|settings| settings.device_account_identification) {
            return Ok(ranges);
        }
        let first = i32::try_from(*dates.start()).context("a range date is out of range")?;
        let from = KeyWriter::default().u32(customer).date(first).finish();
        // The rows of the dates can be large together, so one is held at a time.
        for entry in reader.iter_rows(
            &self.host_ranges,
            within(&prefix),
            IteratorMode::From(&from, Direction::Forward),
        ) {
            let (key, value) = entry.context("cannot read DAI host ranges")?;
            let key = HostRangeKey::decode(&key)?;
            if !dates.contains(&i64::from(key.date)) {
                break;
            }
            let row: HostRangeRow = super::super::deserialize(&value)?;
            let range = ranges.entry(key.range).or_default();
            range
                .dates
                .entry(key.evidence.into())
                .or_default()
                .insert(key.date);
            let seen_addrs = u64::try_from(row.addrs.len())?;
            if seen_addrs > range.seen_addrs {
                range.seen_addrs = seen_addrs;
                range.seen_addrs_at_least = row.addrs_left_out;
            } else if seen_addrs == range.seen_addrs {
                range.seen_addrs_at_least |= row.addrs_left_out;
            }
            range.sites.extend(row.sites);
            range.site_unknown |= row.site_unknown;
        }
        Ok(ranges)
    }

    /// Deletes the rows dated more than 14 days before the date of `now`, which no
    /// read uses. How many a date had is kept as long as the other counters.
    pub(super) fn expire_host_ranges(&self, now: i64) -> Result<()> {
        let oldest = i64::from(date_of(now)?) - i64::from(WINDOW_DAYS);
        self.delete_where(&self.host_ranges, |key, _| {
            Ok(i64::from(HostRangeKey::decode(key)?.date) < oldest)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn a_range_is_never_longer_than_a_block() {
        for (addr, len, range) in [
            ("10.1.2.3", Some(8), "10.0.0.0/8"),
            ("10.1.2.3", Some(16), "10.1.0.0/16"),
            ("10.1.2.3", Some(24), "10.1.2.0/24"),
            ("10.1.2.3", Some(28), "10.1.2.0/24"),
            ("10.1.2.3", Some(32), "10.1.2.0/24"),
            ("10.1.2.3", Some(0), "10.1.2.0/24"),
            ("10.1.2.3", Some(33), "10.1.2.0/24"),
            ("10.1.2.3", None, "10.1.2.0/24"),
            ("fd00:1:2:3::4", Some(48), "fd00:1:2::/48"),
            ("fd00:1:2:3::4", Some(64), "fd00:1:2:3::/64"),
            ("fd00:1:2:3::4", Some(128), "fd00:1:2:3::/64"),
            ("fd00:1:2:3::4", Some(129), "fd00:1:2:3::/64"),
            ("fd00:1:2:3::4", Some(0), "fd00:1:2:3::/64"),
            ("fd00:1:2:3::4", None, "fd00:1:2:3::/64"),
        ] {
            assert_eq!(range_of(ip(addr), len).to_string(), range, "{addr} {len:?}");
        }
    }

    #[test]
    fn special_addresses_are_no_hosts() {
        for addr in [
            "0.0.0.0",
            "127.0.0.1",
            "169.254.1.2",
            "224.0.0.251",
            "255.255.255.255",
            "::",
            "::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!is_host_address(ip(addr)), "{addr}");
        }
        for addr in [
            "10.0.0.1",
            "100.64.0.1",
            "8.8.8.8",
            "fd00::1",
            "2001:db8::1",
        ] {
            assert!(is_host_address(ip(addr)), "{addr}");
        }
    }

    #[test]
    fn every_evidence_reads_back_from_its_number() {
        for evidence in HostRangeEvidence::ALL {
            let number = evidence.number();
            assert_eq!(HostRangeEvidence::from_number(number).unwrap(), evidence);
        }
        assert!(HostRangeEvidence::from_number(0).is_err());
    }
}
