//! Merging two devices without an operator, because an endpoint tells that
//! they are one machine.
//!
//! An endpoint on the device E reports a MAC address that another device D
//! holds. [`Dai::assess`] decides what follows from ten conditions, which
//! [`Store::process_dai_endpoints`](crate::Store::process_dai_endpoints)
//! documents. A pair that meets them all is queued (`dai merge queue`), one
//! that fails another than the first and the seventh becomes a duplicate
//! candidate, and [`Dai::merge_queued`] merges the queued ones, each checked
//! again in the transaction that merges it.
//!
//! # Tables
//!
//! Both are keyed by (customer, smaller device id, larger device id):
//!
//! - `dai merge queue`: the pairs to merge, with when each was queued, the
//!   endpoint and the MAC ([`QueueRow`]);
//! - `dai merge blocks`: the pairs an operator split, which are never merged
//!   here. The rows have no value and no age limit.
//!
//! # Concurrency
//!
//! An assessment reads for update the rows of both devices, the MACs, the
//! conflicts and pairs that name them, the endpoint's row, and the IP state of
//! each address whose evidence it compares, so a merge, a split, an import, a
//! dismissal or an observation of the MAC racing it conflicts. A transaction
//! that adds a pair also writes the rows of both devices (see
//! [`Dai::lock_device`]), which a merge reads for update before it scans the
//! pairs.
//!
//! No error message or log line here holds a MAC, a name or an account.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use anyhow::{Context, Result};
use rocksdb::{Direction, IteratorMode};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Dai, DaiDeviceContextEdit, DaiEndpointAddress, DaiRead, FIVE_MINUTES, Txn,
    address_site::evidence_mac,
    conflict::ConflictRow,
    context::merged_context,
    cursor::DAY,
    customer_key,
    device::{
        Activity, ChangeReason, DeviceRow, EvidenceRow, Identifier, IdentifierKind, NameSource,
        Verdict, address_key, decode_evidence_key, evidence_key_prefix,
    },
    duplicate_candidate::DevicePair,
    endpoint::{EndpointRow, decode_address, endpoint_key},
    host::within,
    host_mac::host_mac_key,
    operator::MergeCause,
};
use crate::classification::{DaiDeviceType, DaiOperatorClassification};

/// The number of queued pairs a caller has one
/// [`Store::merge_dai_queued_devices`](crate::Store::merge_dai_queued_devices)
/// call handle, unless it has reason for another.
pub const DAI_MERGE_DEFAULT_MAX_COUNT: usize = 10;
/// How long before "now" evidence was last seen at most to be compared with the
/// addresses of an endpoint: 7 days.
const EVIDENCE_AGE: i64 = 7 * DAY;
/// By how much a period in which an endpoint reported an address is widened on
/// both sides: 10 minutes.
pub(super) const PERIOD_MARGIN: i64 = 10 * 60 * 1_000_000_000;
/// The number of merges recorded for the endpoints of a device in
/// [`MERGES_AGE`] from which on it is merged no more.
const MAX_MERGES: usize = 4;
/// How long before "now" a merge counts: 30 days.
const MERGES_AGE: i64 = 30 * DAY;
/// The kinds of identifiers of which two devices of one machine have the same
/// ones, if both have any. The operator asset id is a field of its own.
const AGREEING_KINDS: [IdentifierKind; 3] = [
    IdentifierKind::MachineAccount,
    IdentifierKind::MachineIdHash,
    IdentifierKind::Smbios,
];

/// What a call that merges queued devices did.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DaiMergeRun {
    /// The number of pairs merged.
    pub merged: usize,
    /// The number of the customer's pairs still queued.
    pub left: usize,
}

/// The stored value of a `dai merge queue` row.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct QueueRow {
    pub(super) queued_at: i64,
    /// The endpoint, on one of the two devices, that led to it.
    pub(super) endpoint: Uuid,
    /// The MAC of the other device that it reported.
    pub(super) mac: String,
}

/// What an endpoint's tables say of a device that holds a MAC of it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Fit {
    /// All conditions hold, and evidence that carries this MAC shows it.
    Fits { mac: String },
    /// The MAC does not tell that the two are one, or an operator decided
    /// already: nothing follows.
    Unrelated,
    /// Nothing the sensors saw lately tells yet; `otherwise` says whether all
    /// other conditions hold.
    Undecided { otherwise: bool },
    /// Another condition fails.
    Unfit,
}

/// An endpoint whose tables are held against the devices of its MACs.
pub(super) struct Claimant {
    pub(super) endpoint: Uuid,
    pub(super) row: EndpointRow,
    /// Its device, E; `None` if it has none, which counts as one without any
    /// values.
    pub(super) device: Option<Uuid>,
}

/// What the evidence of the last days that carries some MACs shows of the
/// addresses an endpoint reported.
struct Evidence {
    /// A MAC seen at an address when the endpoint reported that.
    matching: Option<String>,
    /// Whether one was seen at an address of the device when the endpoint
    /// reported others and not that.
    contradicting: bool,
}

/// One observation of a MAC: which one, and from when to when.
pub(super) struct Sighting {
    pub(super) mac: String,
    pub(super) first: i64,
    pub(super) last: i64,
}

/// Returns whether the period `address` was reported in, widened by `margin` on
/// both sides, overlaps `seen`.
fn overlaps(address: &DaiEndpointAddress, margin: i64, seen: &Sighting) -> bool {
    address.first_seen.saturating_sub(margin) <= seen.last
        && seen.first <= address.last_seen.saturating_add(margin)
}

/// Returns whether only one of `a` and `b` has a value, or both have the same.
fn agree<T: PartialEq>(a: Option<&T>, b: Option<&T>) -> bool {
    a.is_none() || b.is_none() || a == b
}

/// Returns whether only one of `a` and `b` has any value, or both the same.
fn sets_agree<T: Ord>(a: &BTreeSet<T>, b: &BTreeSet<T>) -> bool {
    a.is_empty() || b.is_empty() || a == b
}

/// Returns whether a device of the row `row` is ignored or hidden.
fn is_set_aside(row: &DeviceRow) -> bool {
    row.verdict == Verdict::Ignored || row.activity == Activity::Hidden
}

/// Returns whether what an operator set of the two classifications agrees field
/// by field.
fn classifications_agree(a: &DaiOperatorClassification, b: &DaiOperatorClassification) -> bool {
    agree(a.device_type.as_ref(), b.device_type.as_ref())
        && agree(a.os_family.as_ref(), b.os_family.as_ref())
        && agree(a.os_name.as_ref(), b.os_name.as_ref())
        && agree(a.os_version.as_ref(), b.os_version.as_ref())
        && agree(a.vendor.as_ref(), b.vendor.as_ref())
        && sets_agree(&a.add_roles, &b.add_roles)
        && sets_agree(&a.remove_roles, &b.remove_roles)
}

/// Returns whether the identifiers of `a` and `b` that tell one machine from
/// another agree.
fn identifiers_agree(a: &DeviceRow, b: &DeviceRow) -> bool {
    let of = |row: &DeviceRow, kind| -> BTreeSet<Identifier> {
        row.identifiers
            .iter()
            .filter(|id| id.kind == kind)
            .cloned()
            .collect()
    };
    agree(a.operator_asset_id.as_ref(), b.operator_asset_id.as_ref())
        && AGREEING_KINDS
            .into_iter()
            .all(|kind| sets_agree(&of(a, kind), &of(b, kind)))
}

/// Returns whether each value an operator can set is set on only one of `a` and
/// `b`, or is the same on both, and their tags together are within the limit.
///
/// The merge itself takes over the classification as an operator's does: the OS
/// fields only all together (see `DaiOperatorClassification::absorb`).
fn operator_values_agree(a: &DeviceRow, b: &DeviceRow) -> bool {
    let names = |row: &DeviceRow| -> BTreeSet<String> {
        row.names
            .iter()
            .filter(|name| name.source == NameSource::Operator)
            .map(|name| name.value.clone())
            .collect()
    };
    sets_agree(&names(a), &names(b))
        && classifications_agree(&a.operator_classification, &b.operator_classification)
        && merged_context(&[a, b], &DaiDeviceContextEdit::default()).is_ok()
}

impl Dai<'_> {
    // ---- The conditions ----

    /// Returns, within `txn` at `now`, what `claimant`, an endpoint, says of
    /// `other`, another device than its own, which holds the MACs `held` of its
    /// usable interface table.
    pub(super) fn assess(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        claimant: &Claimant,
        other: Uuid,
        held: &[String],
        now: i64,
    ) -> Result<Fit> {
        let Some(other_row) = self.device_in(txn, customer, other)? else {
            return Ok(Fit::Unrelated);
        };
        let own = match claimant.device {
            Some(device) => self
                .device_in(txn, customer, device)?
                .map(|row| (device, row)),
            None => None,
        };
        let own_endpoints = match &own {
            Some((_, row)) => row.endpoints()?,
            None => Vec::new(),
        };
        let mut telling = BTreeSet::new();
        for mac in held {
            if self.is_sole_reporter(txn, customer, mac, claimant.endpoint, &own_endpoints, now)? {
                telling.insert(mac.clone());
            }
        }
        if telling.is_empty() || claimant.row.placed_by_operator {
            return Ok(Fit::Unrelated);
        }
        if let Some((device, row)) = &own {
            let Some(pair) = DevicePair::new(*device, other) else {
                return Ok(Fit::Unrelated);
            };
            if is_set_aside(row)
                || is_set_aside(&other_row)
                || Self::get_row::<()>(txn, &self.merge_blocks, &pair.key(customer))?.is_some()
                || self.is_dismissed_pair(txn, customer, pair)?
            {
                return Ok(Fit::Unrelated);
            }
        }

        let device_row = own.as_ref().map(|(_, row)| row);
        let otherwise = other_row.endpoints()?.is_empty()
            && self.reported_all(txn, customer, claimant.endpoint, &other_row)?
            && device_row.is_none_or(|row| {
                identifiers_agree(row, &other_row) && operator_values_agree(row, &other_row)
            })
            && !self.is_in_conflict(txn, customer, claimant.device, other)?
            && self.is_computer(txn, customer, other)?
            && self.has_merges_left(txn, customer, claimant, &own_endpoints, now)?;
        let evidence = self.compare_evidence(txn, customer, claimant, other, &telling, now)?;
        Ok(match evidence {
            Evidence {
                contradicting: true,
                ..
            } => Fit::Unfit,
            Evidence { matching: None, .. } => Fit::Undecided { otherwise },
            Evidence {
                matching: Some(mac),
                ..
            } if otherwise => Fit::Fits { mac },
            Evidence { .. } => Fit::Unfit,
        })
    }

    /// Returns whether `endpoint` reported every MAC of the device `row`.
    fn reported_all(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
        row: &DeviceRow,
    ) -> Result<bool> {
        for id in &row.identifiers {
            if id.kind == IdentifierKind::Mac {
                let key = host_mac_key(customer, &id.value, endpoint);
                let reported = txn
                    .get_for_update_cf(self.host_macs.cf, key, super::EXCLUSIVE)
                    .context("cannot read DAI tables")?;
                if reported.is_none() {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// Returns whether a conflict that is not dismissed names `device`, if
    /// there is one, or `other`, reading each that does for update.
    fn is_in_conflict(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        device: Option<Uuid>,
        other: Uuid,
    ) -> Result<bool> {
        let names = |row: &ConflictRow| {
            row.devices.contains(&other)
                || device.is_some_and(|device| row.devices.contains(&device))
        };
        for (key, value) in Self::scan(&self.conflicts, txn, &customer_key(customer))? {
            if names(&super::super::deserialize(&value)?)
                && Self::get_row::<ConflictRow>(txn, &self.conflicts, &key)?
                    .is_some_and(|row| names(&row) && row.lowers_certainty())
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Returns whether `device` has no type, or that of a machine an endpoint
    /// runs on.
    fn is_computer(&self, txn: &Txn<'_>, customer: u32, device: Uuid) -> Result<bool> {
        let classification = self
            .lock_classification(txn, customer, device)?
            .unwrap_or_default();
        Ok(matches!(
            classification.device_type.value(),
            None | Some(DaiDeviceType::Workstation | DaiDeviceType::Server)
        ))
    }

    /// Returns whether fewer merges than [`MAX_MERGES`] of the last 30 days are
    /// recorded for `claimant` and `own_endpoints`, those of its device.
    fn has_merges_left(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        claimant: &Claimant,
        own_endpoints: &[Uuid],
        now: i64,
    ) -> Result<bool> {
        let oldest = now.saturating_sub(MERGES_AGE);
        let endpoints: BTreeSet<Uuid> = own_endpoints
            .iter()
            .copied()
            .chain([claimant.endpoint])
            .collect();
        let mut merges = 0;
        for endpoint in endpoints {
            let row = self.endpoint_in(txn, customer, endpoint)?;
            merges += row.merges.iter().filter(|time| **time >= oldest).count();
        }
        Ok(merges < MAX_MERGES)
    }

    /// Compares the evidence last seen in the 7 days up to `now` that carries
    /// one of `macs`, which `other` holds, with the addresses `claimant`
    /// reported.
    ///
    /// The span of a binding is never compared, as it stays open long after a
    /// cable is unplugged. Evidence counts whether or not it led to one, but not
    /// if it is from before the end of the time the endpoint's key last counted
    /// as duplicated.
    fn compare_evidence(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        claimant: &Claimant,
        other: Uuid,
        macs: &BTreeSet<String>,
        now: i64,
    ) -> Result<Evidence> {
        let since = now.saturating_sub(EVIDENCE_AGE);
        let after = claimant.row.key_duplicated_until.unwrap_or(i64::MIN);
        let mut reported: BTreeMap<IpAddr, Vec<DaiEndpointAddress>> = BTreeMap::new();
        let prefix = endpoint_key(customer, claimant.endpoint);
        for (key, value) in Self::scan(&self.endpoint_addresses, txn, &prefix)? {
            let period = decode_address(&key, &value)?;
            // Evidence last seen at `since` was first seen in the same slot.
            let oldest = since.saturating_sub(FIVE_MINUTES);
            if period.last_seen.saturating_add(PERIOD_MARGIN) >= oldest {
                reported.entry(period.ip).or_default().push(period);
            }
        }
        let was_reported = |ip: IpAddr, seen: &Sighting| {
            reported
                .get(&ip)
                .is_some_and(|periods| periods.iter().any(|p| overlaps(p, PERIOD_MARGIN, seen)))
        };

        let mut evidence = Evidence {
            matching: None,
            contradicting: false,
        };
        let sites = self.sites_in(txn, customer)?;
        'sites: for site in &sites {
            for &ip in reported.keys() {
                let seen = self.sightings(txn, (customer, &site.token, ip), macs, since, after)?;
                if let Some(seen) = seen.into_iter().find(|seen| was_reported(ip, seen)) {
                    evidence.matching = Some(seen.mac);
                    break 'sites;
                }
            }
        }
        let mut bound: BTreeMap<(String, IpAddr), BTreeSet<String>> = BTreeMap::new();
        for (site, ip, _, binding) in self.device_bindings_in(txn, customer, other)? {
            let Identifier { kind, value } = binding.evidence_identifier;
            if kind == IdentifierKind::Mac && macs.contains(&value) {
                bound.entry((site, ip)).or_default().insert(value);
            }
        }
        for ((site, ip), started_by) in bound {
            let seen = self.sightings(txn, (customer, &site, ip), &started_by, since, after)?;
            evidence.contradicting = seen.iter().any(|seen| {
                !was_reported(ip, seen)
                    && reported.iter().any(|(at, periods)| {
                        *at != ip && periods.iter().any(|p| overlaps(p, 0, seen))
                    })
            });
            if evidence.contradicting {
                break;
            }
        }
        Ok(evidence)
    }

    /// Returns the sightings of `macs` at the (customer, site, IP) `address`
    /// last seen at `since` or later and first at `after` or later, reading the
    /// IP state of the address for update within `txn`.
    ///
    /// An address can have months of evidence, ordered by its last seen time.
    /// None last seen before `since` is read.
    pub(super) fn sightings(
        &self,
        txn: &Txn<'_>,
        (customer, site, ip): (u32, &str, IpAddr),
        macs: &BTreeSet<String>,
        since: i64,
        after: i64,
    ) -> Result<Vec<Sighting>> {
        self.lock_ip_state(txn, customer, site, ip)?;
        let from = evidence_key_prefix(customer, site, ip, since);
        let mut sightings = Vec::new();
        for entry in txn.iter_rows(
            &self.evidence,
            within(&address_key(customer, site, ip)),
            IteratorMode::From(&from, Direction::Forward),
        ) {
            let (key, value) = entry.context("cannot read DAI evidence")?;
            let row: EvidenceRow = super::super::deserialize(&value)?;
            if row.exclusion_end.is_some() || row.first_seen < after {
                continue;
            }
            if let Some(mac) = evidence_mac(&row.body).filter(|mac| macs.contains(mac)) {
                sightings.push(Sighting {
                    mac,
                    first: row.first_seen,
                    last: decode_evidence_key(&key)?.last_seen,
                });
            }
        }
        Ok(sightings)
    }

    // ---- The queue ----

    /// Returns whether `pair` is queued, reading its row for update within `txn`,
    /// or will be once [`settle_pair`](Self::settle_pair) has done what follows
    /// from `fit`, what `endpoint` found of it, if it found anything.
    pub(super) fn will_be_queued(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        pair: DevicePair,
        endpoint: Uuid,
        fit: Option<&Fit>,
    ) -> Result<bool> {
        let queued: Option<QueueRow> = Self::get_row(txn, &self.merge_queue, &pair.key(customer))?;
        Ok(match fit {
            Some(Fit::Fits { .. }) => true,
            Some(Fit::Unfit) => queued.is_some_and(|row| row.endpoint != endpoint),
            _ => queued.is_some(),
        })
    }

    /// Does within `txn` at `now` what follows from `fit`, which `endpoint` on
    /// one device of `pair` gave.
    ///
    /// A pair another endpoint queued is left to the merge, which checks it
    /// again: two endpoints of one device would otherwise queue it and take it
    /// out in turn.
    pub(super) fn settle_pair(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        pair: DevicePair,
        endpoint: Uuid,
        fit: Fit,
        now: i64,
    ) -> Result<()> {
        let key = pair.key(customer);
        match fit {
            Fit::Fits { mac } => {
                if Self::get_row::<QueueRow>(txn, &self.merge_queue, &key)?.is_none() {
                    let row = QueueRow {
                        queued_at: now,
                        endpoint,
                        mac,
                    };
                    Self::put_row(txn, &self.merge_queue, &key, &row)?;
                    for device in pair.devices() {
                        self.lock_device(txn, customer, device)?;
                    }
                }
                self.drop_open_candidate(txn, customer, pair)
            }
            Fit::Unfit => {
                if let Some(row) = Self::get_row::<QueueRow>(txn, &self.merge_queue, &key)? {
                    if row.endpoint != endpoint {
                        return Ok(());
                    }
                    Self::delete_row(txn, &self.merge_queue, &key)?;
                }
                self.raise_same_endpoint(txn, customer, pair, now)
            }
            Fit::Unrelated | Fit::Undecided { .. } => Ok(()),
        }
    }

    /// Returns the customer's queued pairs as `reader` holds them, the one
    /// queued first first.
    pub(super) fn queued_pairs(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
    ) -> Result<Vec<(i64, DevicePair)>> {
        let mut pairs = Self::scan(&self.merge_queue, reader, &customer_key(customer))?
            .into_iter()
            .map(|(key, value)| {
                let row: QueueRow = super::super::deserialize(&value)?;
                Ok((row.queued_at, DevicePair::decode(&key)?))
            })
            .collect::<Result<Vec<_>>>()?;
        pairs.sort_unstable();
        Ok(pairs)
    }

    /// Returns the number of the customer's queued pairs.
    pub(super) fn count_queued_pairs(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
    ) -> Result<usize> {
        Ok(Self::scan(&self.merge_queue, reader, &customer_key(customer))?.len())
    }

    /// Merges up to `max_count` of the customer's queued pairs at `now`, as
    /// [`Store::merge_dai_queued_devices`](crate::Store::merge_dai_queued_devices)
    /// describes.
    pub(crate) fn merge_queued(
        &self,
        customer: u32,
        max_count: usize,
        now: i64,
    ) -> Result<DaiMergeRun> {
        let mut merged = 0;
        for _ in 0..max_count {
            // Read again each time: a merge renames the devices of the others.
            let queued = self.queued_pairs(&self.db.snapshot(), customer)?;
            let Some(&(_, pair)) = queued.first() else {
                break;
            };
            let done = self.write_operation(|txn| self.merge_pair(txn, customer, pair, now))?;
            match done {
                Some(true) => merged += 1,
                Some(false) => {}
                None => break,
            }
        }
        Ok(DaiMergeRun {
            merged,
            left: self.count_queued_pairs(&self.db.snapshot(), customer)?,
        })
    }

    /// Takes `pair` off the queue within `txn` at `now`, merging its devices if
    /// all conditions still hold, and returns whether it did, or `None`, doing
    /// nothing, if the customer has device identification off.
    fn merge_pair(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        pair: DevicePair,
        now: i64,
    ) -> Result<Option<bool>> {
        if !self
            .host_settings(txn, customer)?
            .device_account_identification
        {
            return Ok(None);
        }
        let key = pair.key(customer);
        let Some(queued) = Self::get_row::<QueueRow>(txn, &self.merge_queue, &key)? else {
            return Ok(Some(false));
        };
        let endpoint = queued.endpoint;
        let fit = self.assess_pair(txn, customer, pair, endpoint, now)?;
        let Fit::Fits { mac } = fit else {
            Self::delete_row(txn, &self.merge_queue, &key)?;
            self.settle_pair(txn, customer, pair, endpoint, fit, now)?;
            return Ok(Some(false));
        };
        let mut devices = Vec::with_capacity(2);
        for device in pair.devices() {
            let row = self
                .device_in(txn, customer, device)?
                .context("a queued DAI device has no row")?;
            devices.push((row.created, device));
        }
        devices.sort_unstable();
        let [(_, survivor), (_, absorbed)] = devices[..] else {
            anyhow::bail!("a pair of DAI devices is not two devices");
        };
        let reason = ChangeReason { endpoint, mac };
        self.merge_attempt(
            txn,
            customer,
            survivor,
            &[absorbed],
            &DaiDeviceContextEdit::default(),
            MergeCause::Automatic(reason),
            now,
        )?;
        let oldest = now.saturating_sub(MERGES_AGE);
        self.record_automatic_merge(txn, customer, endpoint, now, oldest)?;
        Ok(Some(true))
    }

    /// Returns, within `txn` at `now`, what the usable interface table of
    /// `endpoint` says of the other device of `pair` than its own: that it is
    /// unrelated if the endpoint is on neither, or none of its MACs on the other
    /// one.
    pub(super) fn assess_pair(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        pair: DevicePair,
        endpoint: Uuid,
        now: i64,
    ) -> Result<Fit> {
        let Some(device) = self.device_of_endpoint(txn, customer, endpoint)? else {
            return Ok(Fit::Unrelated);
        };
        let Some(other) = pair.other(device) else {
            return Ok(Fit::Unrelated);
        };
        let row = self.endpoint_in(txn, customer, endpoint)?;
        let mut held = Vec::new();
        for mac in self
            .usable_macs(txn, customer, endpoint, &row, now)?
            .into_keys()
        {
            let id = Identifier::mac(&mac);
            if self
                .identifier_in(txn, customer, &id)?
                .is_some_and(|row| row.device == Some(other))
            {
                held.push(mac);
            }
        }
        let claimant = Claimant {
            endpoint,
            row,
            device: Some(device),
        };
        self.assess(txn, customer, &claimant, other, &held, now)
    }

    // ---- Merges, splits and retention ----

    /// Records within `txn` that an operator split `new` from `original`: the
    /// two are never merged here again.
    ///
    /// The caller writes the rows of both devices.
    pub(super) fn block_pair(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        original: Uuid,
        new: Uuid,
    ) -> Result<()> {
        let pair = DevicePair::new(original, new).context("a split leaves two devices")?;
        Self::put_row(txn, &self.merge_blocks, &pair.key(customer), &())
    }

    /// Makes, within the transaction `txn` of a merge, every queued and blocked
    /// pair that names a device of `absorbed` name `survivor`, and deletes those
    /// that become one device. Of two queued pairs that become one, the one
    /// queued first is kept.
    ///
    /// The merge has read the rows of the devices for update.
    pub(super) fn merge_pairs(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        absorbed: &BTreeSet<Uuid>,
        survivor: Uuid,
    ) -> Result<()> {
        let prefix = customer_key(customer);
        for (key, _) in Self::scan(&self.merge_queue, txn, &prefix)? {
            let pair = DevicePair::decode(&key)?;
            if !pair.names_any(absorbed) {
                continue;
            }
            let Some(moved) = Self::get_row::<QueueRow>(txn, &self.merge_queue, &key)? else {
                continue;
            };
            Self::delete_row(txn, &self.merge_queue, &key)?;
            if let Some(target) = pair.renamed(absorbed, survivor) {
                let key = target.key(customer);
                let kept: Option<QueueRow> = Self::get_row(txn, &self.merge_queue, &key)?;
                if kept.is_none_or(|kept| moved.queued_at < kept.queued_at) {
                    Self::put_row(txn, &self.merge_queue, &key, &moved)?;
                }
            }
        }
        for (key, _) in Self::scan(&self.merge_blocks, txn, &prefix)? {
            let pair = DevicePair::decode(&key)?;
            if pair.names_any(absorbed)
                && Self::get_row::<()>(txn, &self.merge_blocks, &key)?.is_some()
            {
                Self::delete_row(txn, &self.merge_blocks, &key)?;
                if let Some(target) = pair.renamed(absorbed, survivor) {
                    Self::put_row(txn, &self.merge_blocks, &target.key(customer), &())?;
                }
            }
        }
        Ok(())
    }

    /// Deletes the queued and blocked pairs of which a device no longer exists.
    pub(super) fn retain_pairs(&self) -> Result<()> {
        for map in [&self.merge_queue, &self.merge_blocks] {
            for chunk in self
                .scan_keys(map, &[])?
                .chunks(super::ROWS_PER_TRANSACTION)
            {
                self.write(|txn| {
                    for key in chunk {
                        let customer = super::KeyReader::new(key).u32()?;
                        for device in DevicePair::decode(key)?.devices() {
                            if self.device_in(txn, customer, device)?.is_none() {
                                Self::delete_row(txn, map, key)?;
                            }
                        }
                    }
                    Ok(())
                })?;
            }
        }
        Ok(())
    }
}
