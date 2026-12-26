//! Which endpoint was using a MAC that endpoints of several devices reported,
//! as a docking station or a USB network adapter that is passed around.
//!
//! *Evidence* here is a stored observation that carries a MAC: an O1, an O20, an
//! O27 other than of a VPN, an O31 of an address whose DUID holds a MAC, or an O37.
//! When it is first applied, [`Dai::choose_endpoint`] gives it a result, a
//! [`MacChoice`], which is stored in its row. Everything that uses the evidence
//! afterwards goes by that result, since the addresses it was decided from are
//! deleted after 30 days. Only the processing of endpoints chooses again, for the
//! evidence of the last hour (see `apply::choice`). An O31 keeps its result too, but
//! goes by it only if the MAC in its DUID decided its device, and not if an endpoint the
//! DUID was linked to or an O37 did (see `lease`). In the last case it stores the result
//! of the O37 as well.
//!
//! An endpoint *has* a MAC at a time by [`mac_times`], and counts for the device
//! it was on then. A MAC is *shared* at a time if the endpoints that have it then
//! are on at least two devices.
//!
//! # Concurrency
//!
//! The scans of the reported MACs and addresses are not tracked. What makes a
//! choice conflict with a transaction that adds what it should have seen are rows
//! read for update before the scan that such a transaction writes:
//!
//! - the identifier row of the MAC, which whoever has an endpoint report a MAC
//!   anew writes ([`Dai::record_host_macs`]);
//! - the identifier row of each endpoint that has the MAC, which whoever changes
//!   its device writes;
//! - the row of its latest report, which each store of a report writes with the
//!   periods of its addresses.
//!
//! So evidence applied at the same time as such a transaction either sees what
//! that wrote, or was committed before, and then the processing of the endpoint
//! finds the evidence.
//!
//! No error message or log line here holds a MAC.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use anyhow::Result;
use review_protocol::types::DaiObservationBody;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Dai, DaiEndpointAddress, DaiRead, Txn,
    address_site::evidence_mac,
    auto_merge::PERIOD_MARGIN,
    device::{EvidenceRow, Identifier, IdentifierRow, OrderKey, identifier_key},
    endpoint::{ReportRow, endpoint_key},
    host_evidence::mac_times,
    observation::IdHash,
    radius::{RadiusSession, is_vpn, session_prefix},
};

/// Whose evidence that carries a MAC is.
///
/// It is stored by position: a result is added at the end only.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) enum MacChoice {
    /// The MAC was not shared at the time of the evidence, which is of the
    /// device that holds the MAC.
    NotShared,
    /// The MAC was shared, and this endpoint was using it: the evidence is of
    /// the device the endpoint was on then.
    Endpoint(Uuid),
    /// The MAC was shared, and which endpoint was using it cannot be told. The
    /// evidence is of the device that holds the MAC, with low certainty.
    Undecided,
}

impl MacChoice {
    /// Returns whether the MAC was shared at the time of the evidence.
    pub(crate) fn is_shared(self) -> bool {
        self != Self::NotShared
    }
}

/// What an endpoint is chosen for: the MAC, the address and the time of some
/// evidence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Subject {
    pub(super) mac: String,
    pub(super) ip: IpAddr,
    pub(super) time: i64,
}

impl Subject {
    /// Returns that of an observation of `body` first seen at `first_seen`, or
    /// `None` if it has no result of its own: it is no evidence that carries a
    /// MAC, or an O27 without an address.
    pub(super) fn of(body: &DaiObservationBody, first_seen: i64) -> Option<Self> {
        let ip = match body {
            DaiObservationBody::DhcpLease { ip, .. }
            | DaiObservationBody::ArpPair { ip, .. }
            | DaiObservationBody::NeighborDiscovery { ip, .. }
            | DaiObservationBody::Dhcpv6Lease {
                ip,
                prefix_len: None,
                ..
            } => *ip,
            DaiObservationBody::RadiusSession { framed_ip, .. } if !is_vpn(body) => (*framed_ip)?,
            _ => return None,
        };
        Some(Self {
            mac: evidence_mac(body)?,
            ip,
            time: OrderKey::time_of(body, first_seen),
        })
    }
}

/// An endpoint that had the MAC of some evidence at its time and reported its
/// address around it.
#[derive(Clone, Debug)]
struct Candidate {
    endpoint: Uuid,
    /// The device it was on then.
    device: Option<Uuid>,
    /// The periods of the address that, widened by 10 minutes on both sides,
    /// contain the time.
    periods: Vec<DaiEndpointAddress>,
}

/// Returns whether `period`, widened by 10 minutes on both sides, contains
/// `time`.
fn is_around(period: &DaiEndpointAddress, time: i64) -> bool {
    (period.first_seen.saturating_sub(PERIOD_MARGIN)
        ..=period.last_seen.saturating_add(PERIOD_MARGIN))
        .contains(&time)
}

/// Returns the only key of `periods` with a period that contains `time`. If no
/// period does, returns the one whose period started first after `time`, unless
/// several did at once.
fn using_at<K: Copy + Ord>(periods: &BTreeMap<K, Vec<DaiEndpointAddress>>, time: i64) -> Option<K> {
    let mut containing = periods
        .iter()
        .filter(|(_, periods)| {
            periods
                .iter()
                .any(|period| (period.first_seen..=period.last_seen).contains(&time))
        })
        .map(|(key, _)| *key);
    if let Some(key) = containing.next() {
        return containing.next().is_none().then_some(key);
    }
    let mut started: Vec<(i64, K)> = periods
        .iter()
        .filter_map(|(key, periods)| {
            let starts = periods.iter().map(|period| period.first_seen);
            Some((starts.filter(|start| *start > time).min()?, *key))
        })
        .collect();
    started.sort_unstable();
    match started.as_slice() {
        [(first, _), (second, _), ..] if first == second => None,
        [(_, key), ..] => Some(*key),
        [] => None,
    }
}

/// Chooses the endpoint that was using a shared MAC at `time` among
/// `candidates`, those on one device counting as one.
fn choose(candidates: Vec<Candidate>, time: i64) -> MacChoice {
    // One without a device counts for itself.
    let mut devices: BTreeMap<(Option<Uuid>, Option<Uuid>), Vec<DaiEndpointAddress>> =
        BTreeMap::new();
    for candidate in &candidates {
        let alone = candidate.device.is_none().then_some(candidate.endpoint);
        devices
            .entry((candidate.device, alone))
            .or_default()
            .extend(&candidate.periods);
    }
    let mut keys = devices.keys();
    let chosen = match (keys.next(), keys.next()) {
        (Some(only), None) => Some(*only),
        _ => using_at(&devices, time),
    };
    let Some((Some(device), _)) = chosen else {
        return MacChoice::Undecided;
    };
    let endpoints: BTreeMap<Uuid, Vec<DaiEndpointAddress>> = candidates
        .into_iter()
        .filter(|candidate| candidate.device == Some(device))
        .map(|candidate| (candidate.endpoint, candidate.periods))
        .collect();
    using_at(&endpoints, time)
        .or_else(|| endpoints.keys().next().copied())
        .map_or(MacChoice::Undecided, MacChoice::Endpoint)
}

impl Dai<'_> {
    /// Returns the endpoints that had `mac` at `time`, each with the device it
    /// was on then, reading for update within `txn` what tells so.
    fn endpoints_having(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        mac: &str,
        time: i64,
    ) -> Result<Vec<(Uuid, Option<Uuid>)>> {
        // Before the scan: see the module documentation.
        self.identifier_in(txn, customer, &Identifier::mac(mac))?;
        let mut having: Vec<Uuid> = Vec::new();
        for (endpoint, row) in self.mac_rows(txn, customer, mac)? {
            let (from, until) = mac_times(row.first, row.last);
            if (from..=until).contains(&time) {
                having.push(endpoint);
            }
        }
        if having.len() < 2 {
            // Not shared, whatever device it is on.
            return Ok(having
                .into_iter()
                .map(|endpoint| (endpoint, None))
                .collect());
        }
        having
            .into_iter()
            .map(|endpoint| {
                let id = Identifier::endpoint(endpoint);
                let held = self.identifier_in(txn, customer, &id)?;
                Ok((endpoint, held.and_then(|row| row.owner_at(time))))
            })
            .collect()
    }

    /// Returns whether `mac` is shared at `time`.
    pub(super) fn is_mac_shared(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        mac: &str,
        time: i64,
    ) -> Result<bool> {
        Ok(is_shared(&self.endpoints_having(txn, customer, mac, time)?))
    }

    /// Chooses, within `txn`, the endpoint that was using the MAC of `subject`
    /// at its time.
    ///
    /// It reads rows of the endpoints that reported the MAC only, and none of
    /// their addresses if the MAC is not shared.
    pub(super) fn choose_endpoint(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        subject: &Subject,
    ) -> Result<MacChoice> {
        let time = subject.time;
        let having = self.endpoints_having(txn, customer, &subject.mac, time)?;
        if !is_shared(&having) {
            return Ok(MacChoice::NotShared);
        }
        let mut candidates = Vec::new();
        for (endpoint, device) in having {
            if self
                .endpoint_in(txn, customer, endpoint)?
                .key_duplicated_until
                .is_some_and(|until| time < until)
            {
                continue;
            }
            // Before the scan: see the module documentation.
            let key = endpoint_key(customer, endpoint);
            Self::get_row::<ReportRow>(txn, &self.endpoint_reports, &key)?;
            let mut periods = self.address_periods_of(txn, customer, endpoint, subject.ip)?;
            periods.retain(|period| is_around(period, time));
            if !periods.is_empty() {
                candidates.push(Candidate {
                    endpoint,
                    device,
                    periods,
                });
            }
        }
        Ok(choose(candidates, time))
    }

    /// Returns the result that the evidence row `row` at `site`, whose identifier
    /// hash is `hash`, goes by: its own or, for an O27 without an address, that
    /// of the record of its session it follows.
    pub(super) fn choice_in(
        &self,
        reader: &(impl DaiRead + ?Sized),
        (customer, site): (u32, &str),
        row: &EvidenceRow,
        hash: &IdHash,
    ) -> Result<Option<MacChoice>> {
        let follows = matches!(
            row.body,
            DaiObservationBody::RadiusSession {
                framed_ip: None,
                ..
            }
        ) && !is_vpn(&row.body);
        if follows && let Some(prefix) = session_prefix(customer, site, &row.body) {
            for (_, value) in Self::scan(&self.radius_sessions, reader, &prefix)? {
                let session: RadiusSession = super::super::deserialize(&value)?;
                if let Some(choice) = session.choice_of(hash, row.slot_start) {
                    return Ok(Some(choice));
                }
            }
        }
        Ok(row.choice)
    }

    /// Returns the device of the evidence that carries `mac` with the result
    /// `choice` at `time`, as `reader` sees it, the holder of the MAC being that
    /// at `held_at`.
    pub(super) fn evidence_device_in(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        (choice, mac): (Option<MacChoice>, &str),
        (time, held_at): (i64, i64),
    ) -> Result<Option<Uuid>> {
        let (id, time) = match choice {
            Some(MacChoice::Endpoint(endpoint)) => (Identifier::endpoint(endpoint), time),
            _ => (Identifier::mac(mac), held_at),
        };
        let key = identifier_key(customer, &id);
        let held: Option<IdentifierRow> = Self::value_in(reader, &self.identifiers, &key)?;
        Ok(held.and_then(|row| row.owner_at(time)))
    }
}

/// Returns whether `having`, the endpoints that have a MAC, are on at least two
/// devices.
fn is_shared(having: &[(Uuid, Option<Uuid>)]) -> bool {
    let devices: BTreeSet<Uuid> = having.iter().filter_map(|(_, device)| *device).collect();
    devices.len() > 1
}
