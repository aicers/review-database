//! The site of an address an endpoint reports, and the addresses whose site
//! is unknown.
//!
//! What a sensor observes has the site of the sensor or of the channel it
//! names. An endpoint has none: a laptop moves between sites, and a server's
//! log names clients of other sites. Two rules decide the site instead, one for an address in a server's
//! record ([`SiteRules::record_site`]) and one for an endpoint's own address
//! ([`Dai::own_address_site`]). Both keep no state, so what they answer
//! follows the network-to-site table and the sensor evidence as they are at
//! the call.
//!
//! An address neither gives a site is not evidence. The caller records it
//! ([`Dai::record_unknown_site`]) in `dai unknown site addresses`, one row per
//! (customer, source, address) holding the time of the latest such decision,
//! so that the host collection status can show an operator which networks the
//! table lacks. An address outside the customer's internal networks is not
//! evidence either, but nothing is unknown about it, and it is not recorded.
//! Whether it is evidence of an unregistered range is decided by `host_range`,
//! which takes its site from the first rule without the check that it is internal
//! ([`SiteRules::record_site_anywhere`]).

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use anyhow::{Context, Result};
use ipnet::IpNet;
use review_protocol::types::{DaiObservationBody, DaiObservationKind};
use rocksdb::{Direction, IteratorMode};
use uuid::Uuid;

use super::{
    Dai, DaiNetworkSites, DaiRead, FIVE_MINUTES, KeyReader, KeyWriter, Txn,
    cursor::DAY,
    customer_key,
    device::{
        BindingRow, EvidenceRow, Identifier, IdentifierKind, address_key, evidence_key_prefix,
        valid_mac,
    },
    host::within,
    host_evidence::REPORT_STEP,
    kind_from_number,
    observed::mac_text,
    view::{in_effect_at, sites_in_use},
};
use crate::{EXCLUSIVE, HostNetworkGroup, OwnedNetworkTable};

/// The most networks the host collection status lists for each source of
/// addresses without a site.
pub const DAI_UNKNOWN_SITE_MAX_NETWORKS: usize = 100;
/// The time before a report in which a sensor has just seen an address: 1
/// hour.
const JUST_SEEN_AGE: i64 = 12 * FIVE_MINUTES;
/// The time after its latest recording an address is counted and kept: 24
/// hours.
const UNKNOWN_SITE_AGE: i64 = DAY;
/// The prefix lengths of the networks the addresses are counted by.
const COUNTED_PREFIX_V4: u8 = 24;
const COUNTED_PREFIX_V6: u8 = 64;

/// The number of addresses of a network whose site is unknown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaiUnknownSiteNetwork {
    /// The network, a /24, or a /64 for `IPv6`.
    pub network: IpNet,
    /// The number of its distinct addresses recorded in the 24 hours before
    /// "now".
    pub addresses: usize,
}

/// Where an address whose site is unknown came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AddressSource {
    /// It is an endpoint's own address.
    Endpoint,
    /// It is in a server's record, such as the client of a logon.
    ServerRecord,
}

impl AddressSource {
    /// Returns the byte a key holds for the source.
    fn number(self) -> u8 {
        match self {
            Self::Endpoint => 0,
            Self::ServerRecord => 1,
        }
    }
}

/// What a rule decides of an address.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum AddressSite {
    /// The address is at the site of this token.
    Site(String),
    /// The address is internal, but its site cannot be decided.
    Unknown,
    /// The address is in none of the customer's internal networks.
    NotInternal,
}

impl From<Option<&str>> for AddressSite {
    fn from(site: Option<&str>) -> Self {
        site.map_or(Self::Unknown, |site| Self::Site(site.to_string()))
    }
}

/// What the rules decide a customer's addresses by, as one transaction reads
/// it.
pub(super) struct SiteRules {
    customer: u32,
    /// The tokens of the stored sites.
    sites: Vec<String>,
    multi_site: bool,
    /// The one site in use of a customer that is not multi-site.
    single_site: Option<String>,
    internal: Vec<HostNetworkGroup>,
    /// All networks of the customer, of whatever type.
    registered: HostNetworkGroup,
    table: DaiNetworkSites,
}

impl SiteRules {
    /// Returns whether the customer is multi-site.
    pub(super) fn is_multi_site(&self) -> bool {
        self.multi_site
    }

    /// Returns the tokens of the stored sites.
    pub(super) fn sites(&self) -> &[String] {
        &self.sites
    }

    pub(super) fn is_internal(&self, ip: IpAddr) -> bool {
        self.internal.iter().any(|group| group.contains(ip))
    }

    /// Returns whether `ip` is in a network of the customer, an IP range of one or
    /// one of its single hosts, of whatever type: in the `registered` group of
    /// [`dai_network_digest`](super::dai_network_digest).
    pub(super) fn is_registered(&self, ip: IpAddr) -> bool {
        self.registered.contains(ip)
    }

    /// Decides the site of `ip`, an address in a record that `endpoint`
    /// produced: the one site in use, else the site the network-to-site table
    /// gives for `endpoint`.
    pub(super) fn record_site(&self, endpoint: Uuid, ip: IpAddr) -> AddressSite {
        if !self.is_internal(ip) {
            return AddressSite::NotInternal;
        }
        self.record_site_anywhere(endpoint, ip).into()
    }

    /// Returns the site [`record_site`](Self::record_site) decides by, whether
    /// or not `ip` is internal, or `None` if it is unknown.
    pub(super) fn record_site_anywhere(&self, endpoint: Uuid, ip: IpAddr) -> Option<&str> {
        self.single_site
            .as_deref()
            .or_else(|| self.table.site_of(endpoint, ip))
    }

    /// Returns the one stored site `selected` selects, or `None` if it selects
    /// none or more than one.
    fn only_site(&self, mut selected: impl FnMut(&str) -> Result<bool>) -> Result<Option<&str>> {
        let mut only = None;
        for site in &self.sites {
            if selected(site)? {
                if only.is_some() {
                    return Ok(None);
                }
                only = Some(site.as_str());
            }
        }
        Ok(only)
    }
}

/// Returns the MAC of the host that has the address of an evidence row of
/// `body`, if the body carries a valid one.
pub(super) fn evidence_mac(body: &DaiObservationBody) -> Option<String> {
    match body {
        DaiObservationBody::DhcpLease { chaddr, .. } => valid_mac(chaddr),
        DaiObservationBody::ArpPair { mac, .. }
        | DaiObservationBody::NeighborDiscovery { mac, .. } => Some(mac_text(*mac)),
        DaiObservationBody::RadiusSession { calling_mac, .. } => calling_mac.map(mac_text),
        DaiObservationBody::Dhcpv6Lease { duid_mac, .. } => duid_mac.map(mac_text),
        // Of the other kinds, those stored as evidence carry no MAC.
        _ => None,
    }
}

/// Returns whether `binding`, starting at `start`, tells the site of its
/// address at `time` for an endpoint with `macs`: it is in effect then, one of
/// `macs` started it, and it is of O27, or of O1 or O31 with a lease that has
/// not ended by `time`.
///
/// A binding outlives its device's stay by the inactivity time, which is why
/// a lease that has ended, or that the server gave without a time, tells
/// nothing. Nor does one of O31 whose device neighbor discovery showed: that is
/// no more than an O37 tells.
fn tells_site(start: i64, binding: &BindingRow, macs: &BTreeSet<String>, time: i64) -> bool {
    let counts = match kind_from_number(binding.evidence_kind) {
        Some(DaiObservationKind::DhcpLease | DaiObservationKind::Dhcpv6Lease) => {
            !binding.device_by_ndp && binding.lease_end.is_some_and(|end| time <= end)
        }
        Some(DaiObservationKind::RadiusSession) => true,
        _ => false,
    };
    let Identifier { kind, value } = &binding.evidence_identifier;
    counts
        && in_effect_at(start, binding, time)
        && *kind == IdentifierKind::Mac
        && macs.contains(value)
}

fn unknown_site_prefix(customer: u32, source: AddressSource) -> KeyWriter {
    KeyWriter::default().u32(customer).byte(source.number())
}

/// Returns the network the address of a `dai unknown site addresses` key is
/// counted in.
fn counted_network(key: &[u8]) -> Result<IpNet> {
    let mut reader = KeyReader::new(key);
    reader.u32()?;
    reader.byte()?;
    let ip = reader.ip()?;
    reader.finish()?;
    let prefix = match ip {
        IpAddr::V4(_) => COUNTED_PREFIX_V4,
        IpAddr::V6(_) => COUNTED_PREFIX_V6,
    };
    Ok(IpNet::new(ip, prefix)?.trunc())
}

impl Dai<'_> {
    /// Reads, within `txn`, what decides the site of an address the customer's
    /// endpoints report.
    ///
    /// It reads the customer's guard for update, without incrementing it, so
    /// `txn` conflicts with a change of the sites or the network-to-site table
    /// and with the customer's deletion.
    pub(super) fn site_rules_in(&self, txn: &Txn<'_>, customer: u32) -> Result<SiteRules> {
        txn.get_for_update_cf(self.guard.cf, customer_key(customer), EXCLUSIVE)
            .context("cannot read the DAI site policy guard")?;
        let sites = self.sites_in(txn, customer)?;
        let sensors = self.customer_sensors(txn, customer, &sites, &[])?;
        let (multi_site, single_site) = sites_in_use(&sites, &sensors);
        let networks = OwnedNetworkTable::open(self.db)
            .context("customer network table must be present")?
            .get_with(txn, customer)?;
        let (internal, registered) = networks.map_or_else(
            || (Vec::new(), HostNetworkGroup::default()),
            |set| (set.internal_groups(), set.merged_group()),
        );
        Ok(SiteRules {
            customer,
            sites: sites.into_iter().map(|site| site.token).collect(),
            multi_site,
            single_site,
            internal,
            registered,
            table: self.network_sites_in(txn, customer)?,
        })
    }

    /// Returns the rules in `read`, or, the first time, those that
    /// [`site_rules_in`](Self::site_rules_in) reads.
    pub(super) fn site_rules_once<'r>(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        read: &'r mut Option<SiteRules>,
    ) -> Result<&'r SiteRules> {
        Ok(match read {
            Some(rules) => rules,
            none => none.insert(self.site_rules_in(txn, customer)?),
        })
    }

    /// Decides, within `txn`, the site of `ip`, which `endpoint` with the MAC
    /// addresses `macs` reported as its own at `time`, by the first of these
    /// that gives one:
    ///
    /// 1. the site where a sensor just saw it: sensor evidence at `ip` that
    ///    carries one of `macs`, first seen at or before `time` and last seen
    ///    at or after 1 hour before it, if all of it is at one site. An "ARP
    ///    exclusion end" row is no observation and does not count, while
    ///    evidence that led to no binding does;
    /// 2. the one site in use;
    /// 3. the site of the bindings of `ip` in effect at `time` that one of
    ///    `macs` started, if all of them are at one site. Only O1 and O31
    ///    bindings up to their lease end and O27 bindings count, and none whose
    ///    device neighbor discovery showed;
    /// 4. the site the network-to-site table gives for `endpoint`.
    ///
    /// Evidence and bindings count at the customer's stored sites only. `macs`
    /// are in the form of the identifiers, and all identify a host.
    ///
    /// It reads the IP state of `ip` at each site for update, so `txn`
    /// conflicts with a change of the evidence or the bindings it decides
    /// from.
    pub(super) fn own_address_site(
        &self,
        txn: &Txn<'_>,
        rules: &SiteRules,
        endpoint: Uuid,
        macs: &BTreeSet<String>,
        ip: IpAddr,
        time: i64,
    ) -> Result<AddressSite> {
        if !rules.is_internal(ip) {
            return Ok(AddressSite::NotInternal);
        }
        let customer = rules.customer;
        if !macs.is_empty() {
            for site in &rules.sites {
                self.lock_ip_state(txn, customer, site, ip)?;
            }
            let just_seen = rules
                .only_site(|site| self.has_just_seen(txn, macs, (customer, site, ip), time))?;
            if just_seen.is_some() {
                return Ok(just_seen.into());
            }
        }
        if rules.single_site.is_some() {
            return Ok(rules.single_site.as_deref().into());
        }
        if !macs.is_empty() {
            let bound = rules.only_site(|site| {
                Ok(self
                    .bindings_in(txn, customer, site, ip)?
                    .iter()
                    .any(|(start, binding)| tells_site(*start, binding, macs, time)))
            })?;
            if bound.is_some() {
                return Ok(bound.into());
            }
        }
        Ok(rules.table.site_of(endpoint, ip).into())
    }

    /// Returns whether a sensor has just seen, at `time`, one of `macs` at the
    /// (customer, site, IP) `address`.
    ///
    /// An address can have months of evidence, ordered by its last seen time.
    /// The scan starts at the first that can count and reads none before it.
    fn has_just_seen(
        &self,
        txn: &Txn<'_>,
        macs: &BTreeSet<String>,
        (customer, site, ip): (u32, &str, IpAddr),
        time: i64,
    ) -> Result<bool> {
        let since = evidence_key_prefix(customer, site, ip, time.saturating_sub(JUST_SEEN_AGE));
        for entry in txn.iter_rows(
            &self.evidence,
            within(&address_key(customer, site, ip)),
            IteratorMode::From(&since, Direction::Forward),
        ) {
            let (_, value) = entry.context("cannot read DAI evidence")?;
            let row: EvidenceRow = super::super::deserialize(&value)?;
            if row.exclusion_end.is_none()
                && row.first_seen <= time
                && evidence_mac(&row.body).is_some_and(|mac| macs.contains(&mac))
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Records, within `txn`, that the site of `ip` from `source` was unknown
    /// by `rules` at `now`, the time of the decision.
    ///
    /// Nothing is recorded of an address that is not internal, nor for a
    /// customer without a stored site: one whose DAI was never configured, or
    /// whose deletion removed the sites and removes the recorded addresses
    /// after them.
    pub(super) fn record_unknown_site(
        &self,
        txn: &Txn<'_>,
        rules: &SiteRules,
        source: AddressSource,
        ip: IpAddr,
        now: i64,
    ) -> Result<()> {
        if rules.sites.is_empty() || !rules.is_internal(ip) {
            return Ok(());
        }
        let key = unknown_site_prefix(rules.customer, source).ip(ip).finish();
        let stored: Option<i64> = Self::get_row(txn, &self.unknown_site_addresses, &key)?;
        if stored.is_none_or(|time| time < now) {
            Self::put_row(txn, &self.unknown_site_addresses, &key, &now)?;
        }
        Ok(())
    }

    /// Records, within `txn`, that the site of `ip`, an endpoint's own address,
    /// was unknown by `rules` at `now`, as
    /// [`record_unknown_site`](Self::record_unknown_site) does, unless that was
    /// recorded in the 15 minutes before: an endpoint reports its addresses
    /// every five. Returns whether it did.
    pub(super) fn record_unknown_own_address(
        &self,
        txn: &Txn<'_>,
        rules: &SiteRules,
        ip: IpAddr,
        now: i64,
    ) -> Result<bool> {
        let source = AddressSource::Endpoint;
        let key = unknown_site_prefix(rules.customer, source).ip(ip).finish();
        let stored: Option<i64> = Self::get_row(txn, &self.unknown_site_addresses, &key)?;
        if stored.is_some_and(|time| now.saturating_sub(time) <= REPORT_STEP) {
            return Ok(false);
        }
        self.record_unknown_site(txn, rules, source, ip, now)?;
        Ok(true)
    }

    /// Returns the networks of the customer's addresses from `source` recorded
    /// in the 24 hours before `now`, those with the most addresses first and
    /// then in network order, at most [`DAI_UNKNOWN_SITE_MAX_NETWORKS`].
    pub(super) fn unknown_site_networks(
        &self,
        reader: &impl DaiRead,
        customer: u32,
        source: AddressSource,
        now: i64,
    ) -> Result<Vec<DaiUnknownSiteNetwork>> {
        let recent = now.saturating_sub(UNKNOWN_SITE_AGE)..=now;
        let mut counts: BTreeMap<IpNet, usize> = BTreeMap::new();
        for entry in reader.iter_rows(
            &self.unknown_site_addresses,
            within(&unknown_site_prefix(customer, source).finish()),
            IteratorMode::Start,
        ) {
            let (key, value) = entry.context("cannot read DAI addresses without a site")?;
            if recent.contains(&super::super::deserialize(&value)?) {
                *counts.entry(counted_network(&key)?).or_default() += 1;
            }
        }
        let mut networks: Vec<DaiUnknownSiteNetwork> = counts
            .into_iter()
            .map(|(network, addresses)| DaiUnknownSiteNetwork { network, addresses })
            .collect();
        networks.sort_unstable_by(|a, b| {
            b.addresses
                .cmp(&a.addresses)
                .then_with(|| a.network.cmp(&b.network))
        });
        networks.truncate(DAI_UNKNOWN_SITE_MAX_NETWORKS);
        Ok(networks)
    }

    /// Deletes the addresses last recorded more than 24 hours before `now`.
    pub(super) fn expire_unknown_site_addresses(&self, now: i64) -> Result<()> {
        let oldest = now.saturating_sub(UNKNOWN_SITE_AGE);
        self.delete_where(&self.unknown_site_addresses, |_, value| {
            Ok(super::super::deserialize::<i64>(value)? < oldest)
        })
    }
}
