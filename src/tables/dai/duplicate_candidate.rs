//! The pairs of a customer's devices that may be the same one, for an
//! operator to merge or to dismiss.
//!
//! A device that changes its network card, or uses a wired and a wireless
//! one, becomes two devices. `dai duplicate candidates` holds the pairs that
//! may be such a device, keyed by (customer, smaller device id, larger device
//! id). A run ([`Dai::find_duplicate_candidates`]) finds them by their names, and by
//! the `DHCPv6` leases of one DUID (see `duid_sighting`). The processing of an
//! endpoint raises those the endpoint tells are one machine, but which do not meet
//! the conditions of a merge without an operator (see `auto_merge`). Any candidate
//! is merged by an operator only, as cloned images and common names would otherwise
//! make one device of many. A run first queues the pairs of endpoints that meet all
//! conditions by then, each in its own transaction, which are candidates no more.
//!
//! # Concurrency
//!
//! A run computes what to change from one snapshot and writes it in one
//! transaction. That may take long for a customer with many devices, and
//! observations write its devices all the time, so the transaction does not
//! conflict with everything the run read. It checks what a write between the
//! two could have made wrong, and the run starts over if it finds any of it:
//!
//! - the customer's pairs are no longer those computed from, as a dismissal, a
//!   merge, retention or another run changed them. All of them count, not only
//!   those to change: the limit is on their number, and another run may have
//!   seen later devices;
//! - a device of a row to change was merged since, be it the survivor, whose
//!   rows a merge may have joined with others and left as they were.
//!
//! It also takes the customer's guard, as another run, a merge and the last
//! transaction of a customer deletion do before they scan the pairs, so a
//! pair it adds after such a scan makes the scanning transaction conflict.
//! Every other write of the devices changes no pair, so it might as well have
//! come after the run, and so might the processing of an endpoint that raises a
//! pair after the run read them.
//!
//! No device name, identifier value or DUID is stored here or part of an error.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, HashMap, btree_map, hash_map},
};

use anyhow::{Context, Result};
use rocksdb::IteratorMode;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use super::{
    Dai, DaiDeviceName, DaiFeedDevice, DaiIdentifier, DaiPage, DaiPageRequest, DaiRead,
    DaiSettings, KeyReader, KeyWriter, Snapshot, Txn,
    change_feed::feed_device,
    context::caseless_key,
    cursor::DAY,
    customer_key,
    device::{
        Activity, BindingRow, ChangeEntry, ChangeKind, DeviceName, DeviceRow, IdentifierKind,
        NameSource, Verdict, change_key, decode_device_key, device_key,
    },
    device_read::page,
    host_mac::REPORTED_AGE,
    observed::{ObservedRow, fingerprint_prefix},
    unknown_fingerprints::identity,
};
use crate::classification::DaiOsFamily;

/// The most devices of a customer that have a name for the name to pair them.
const MAX_NAME_DEVICES: usize = 3;
/// The most open pairs a run leaves per customer.
const MAX_OPEN_PAIRS: usize = 1_000;
/// How long before a read two devices seen together still count as such.
const SEEN_TOGETHER_AGE: i64 = 30 * DAY;
/// The age after its dismissal after which a dismissed pair is deleted.
const DISMISSED_AGE: i64 = 365 * DAY;
/// What an mDNS name is compared without.
const MDNS_SUFFIX: &str = ".local";

/// The operator review state of a duplicate candidate.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DaiDuplicateCandidateState {
    Open,
    Dismissed,
}

/// What suggests that two devices are the same one.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DaiDuplicateEvidence {
    /// They share a name that at most three devices of the customer have.
    SameName,
    /// They share a DHCP fingerprint too; it never makes a candidate alone.
    SameFingerprint,
    /// An endpoint on one of them reported a MAC address the other one holds,
    /// but the two may not be merged without an operator.
    SameEndpoint,
    /// The `DHCPv6` leases of one client id (DUID) showed both in the last 30 days: one
    /// was seen using the address of a lease of the other, or neighbor discovery
    /// decided different leases for each.
    // Last: the rows are stored by position.
    SameDhcpv6Lease,
}

/// A page key of the duplicate candidates: the time first raised, latest
/// first, then the smaller and the larger device id.
pub type DaiDuplicateCandidatePageKey = (Reverse<i64>, Uuid, Uuid);

/// Two devices of a customer that may be the same one.
///
/// The evidence, times and state are as the last run or operator operation
/// left them; everything else is as of the read, so a pair may have nothing
/// in common any more until the next run deletes it.
#[derive(Clone, Debug, PartialEq)]
pub struct DaiDuplicateCandidate {
    /// The device with the smaller id.
    pub first: DaiDuplicateDevice,
    /// The device with the larger id.
    pub second: DaiDuplicateDevice,
    pub evidence: BTreeSet<DaiDuplicateEvidence>,
    /// The time of the run, or of the processing of the endpoint, that first
    /// raised the pair, in nanoseconds since the UNIX epoch.
    pub first_raised: i64,
    pub state: DaiDuplicateCandidateState,
    /// The time of the first dismissal, in nanoseconds since the UNIX epoch.
    pub dismissed_at: Option<i64>,
    /// The names both devices have, common ones included, ordered by the
    /// compared form.
    pub shared_names: Vec<DaiSharedName>,
    /// The DHCP fingerprints both devices have, ordered by hash.
    pub shared_fingerprints: Vec<DaiSharedFingerprint>,
    /// Whether some moment of the 30 days up to the read lies in an observed
    /// span of both devices: from the start of a binding to its last strong
    /// evidence, or to its end if that is earlier.
    ///
    /// Two devices in use at the same time are seen together. The old and
    /// the new network card of one device are not, although the address of
    /// the old one stays bound for a while.
    pub seen_together: bool,
}

/// A device of a duplicate candidate, with the strong identifiers that tell
/// it from the other one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiDuplicateDevice {
    /// The id, representative name and current addresses.
    pub device: DaiFeedDevice,
    /// The MACs, machine accounts and operator asset id, in the order they
    /// were added.
    pub identifiers: Vec<DaiIdentifier>,
}

/// A name both devices of a duplicate candidate have from DHCP, mDNS or
/// NBNS.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiSharedName {
    /// The form names are compared in: case-folded, and for an mDNS name
    /// without a trailing `.local`.
    pub name: String,
    /// The first device's names of this form, as stored.
    pub first: Vec<DaiDeviceName>,
    /// The second device's names of this form, as stored.
    pub second: Vec<DaiDeviceName>,
}

/// A DHCP fingerprint both devices of a duplicate candidate have, whatever
/// their MACs.
#[derive(Clone, Debug, PartialEq)]
pub struct DaiSharedFingerprint {
    /// The hash and the value of
    /// [`DaiUnknownFingerprint`](crate::DaiUnknownFingerprint).
    pub fingerprint_hash: String,
    /// The requested parameters and the vendor class.
    pub fingerprint: serde_json::Value,
}

/// A refusal to dismiss a duplicate candidate.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum DaiDuplicateCandidateError {
    /// The two ids name no stored pair of the customer.
    #[error("no duplicate candidate exists of the two devices")]
    NotFound,
    /// Both ids name the same device, directly or as an alias.
    #[error("both ids name the same device")]
    SameDevice,
}

#[cfg(test)]
thread_local! {
    /// A hook the tests run once, in the thread that set it, in the next run
    /// that changes a pair, after it computed what to change and before its
    /// transaction starts.
    static COMPUTED: std::cell::RefCell<Option<super::TestHook>> =
        const { std::cell::RefCell::new(None) };
    /// A hook the tests run once, in the thread that set it, right before the
    /// transaction of the next run that changes a pair commits.
    static BEFORE_COMMIT: std::cell::RefCell<Option<super::TestHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(super) fn set_computed_hook(hook: super::TestHook) {
    COMPUTED.with(|cell| *cell.borrow_mut() = Some(hook));
}

#[cfg(test)]
pub(super) fn set_before_commit_hook(hook: super::TestHook) {
    BEFORE_COMMIT.with(|cell| *cell.borrow_mut() = Some(hook));
}

/// Two different devices, the smaller id first.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct DevicePair {
    smaller: Uuid,
    larger: Uuid,
}

impl DevicePair {
    /// Returns the pair of `a` and `b` in either order, or `None` if they are
    /// one device.
    pub(super) fn new(a: Uuid, b: Uuid) -> Option<Self> {
        (a != b).then(|| Self {
            smaller: a.min(b),
            larger: a.max(b),
        })
    }

    pub(super) fn devices(self) -> [Uuid; 2] {
        [self.smaller, self.larger]
    }

    /// Returns the other device than `device`, or `None` if that is neither.
    pub(super) fn other(self, device: Uuid) -> Option<Uuid> {
        if device == self.smaller {
            Some(self.larger)
        } else {
            (device == self.larger).then_some(self.smaller)
        }
    }

    pub(super) fn names_any(self, devices: &BTreeSet<Uuid>) -> bool {
        self.devices().iter().any(|device| devices.contains(device))
    }

    /// Returns the pair with `survivor` in place of each device of `absorbed`,
    /// or `None` if that is one device.
    pub(super) fn renamed(self, absorbed: &BTreeSet<Uuid>, survivor: Uuid) -> Option<Self> {
        let [a, b] = self.devices().map(|device| {
            if absorbed.contains(&device) {
                survivor
            } else {
                device
            }
        });
        Self::new(a, b)
    }

    pub(super) fn key(self, customer: u32) -> Vec<u8> {
        KeyWriter::default()
            .u32(customer)
            .uuid(self.smaller)
            .uuid(self.larger)
            .finish()
    }

    pub(super) fn decode(key: &[u8]) -> Result<Self> {
        let mut reader = KeyReader::new(key);
        reader.u32()?;
        let (smaller, larger) = (reader.uuid()?, reader.uuid()?);
        reader.finish()?;
        Ok(Self { smaller, larger })
    }
}

/// The stored value of a `dai duplicate candidates` row.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct CandidateRow {
    evidence: BTreeSet<DaiDuplicateEvidence>,
    first_raised: i64,
    state: DaiDuplicateCandidateState,
    dismissed_at: Option<i64>,
}

impl CandidateRow {
    fn is_dismissed(&self) -> bool {
        self.state == DaiDuplicateCandidateState::Dismissed
    }

    fn is_open_by_endpoint(&self) -> bool {
        !self.is_dismissed() && self.evidence.contains(&DaiDuplicateEvidence::SameEndpoint)
    }

    /// Returns the row that stands for both when a merge makes one pair of
    /// two: a dismissed one before an open one, then the later dismissal,
    /// then the earlier raised.
    fn joined(self, other: Self) -> Self {
        let rank = |row: &Self| {
            (
                row.is_dismissed(),
                row.dismissed_at,
                Reverse(row.first_raised),
            )
        };
        if rank(&other) > rank(&self) {
            other
        } else {
            self
        }
    }
}

/// What a run needs of each device of the customer.
struct Scanned {
    version: u64,
    last_seen: Option<i64>,
    /// Whether it can be in a pair: it is neither ignored nor hidden.
    eligible: bool,
}

/// Returns whether both devices of `pair` are among `devices` and can be in a pair.
fn are_eligible(pair: DevicePair, devices: &HashMap<Uuid, Scanned>) -> bool {
    let mut both = pair.devices().into_iter();
    both.all(|device| devices.get(&device).is_some_and(|scanned| scanned.eligible))
}

/// The rows a run changes, and the state they were computed from.
struct RunChanges {
    /// Every pair of the customer.
    stored: BTreeMap<DevicePair, CandidateRow>,
    /// Each pair with its row before and after, `None` for no row.
    rows: Vec<(DevicePair, Option<CandidateRow>, Option<CandidateRow>)>,
    /// The version of each device of those pairs, `None` for one without a
    /// row.
    versions: BTreeMap<Uuid, Option<u64>>,
}

/// One device of a pair, as a read compares it.
struct Side {
    device: DaiDuplicateDevice,
    names: BTreeMap<String, Vec<DaiDeviceName>>,
    fingerprints: BTreeMap<String, serde_json::Value>,
    /// The first and last moment of each observed span.
    spans: Vec<(i64, i64)>,
}

/// Returns the form `name` is compared in, or `None` if it does not count: it
/// is of another source than DHCP, mDNS and NBNS, or empty in that form.
fn compared_name(name: &DeviceName) -> Option<String> {
    let mut key = match name.source {
        NameSource::Dhcp | NameSource::Mdns | NameSource::Nbns => caseless_key(&name.value),
        NameSource::DnsQuery
        | NameSource::DnsCanonical
        | NameSource::DnsPtr
        | NameSource::Llmnr
        | NameSource::Operator
        | NameSource::Host => return None,
    };
    if name.source == NameSource::Mdns && key.ends_with(MDNS_SUFFIX) {
        key.truncate(key.len() - MDNS_SUFFIX.len());
    }
    (!key.is_empty()).then_some(key)
}

/// Returns the first and last moment of the observed span of `binding`,
/// starting at `start`.
///
/// A binding holds its address up to its end, exclusive, so an address that
/// passes from one device to another at one instant is not a moment of both.
fn observed_span(start: i64, binding: &BindingRow) -> (i64, i64) {
    let last = match binding.end {
        Some(end) if !binding.end_estimated || binding.exclusion_close => {
            binding.last_strong.min(end.saturating_sub(1))
        }
        _ => binding.last_strong,
    };
    (start, last)
}

/// Returns whether some moment of `[from, to]` is in a span of both.
fn overlap(first: &[(i64, i64)], second: &[(i64, i64)], from: i64, to: i64) -> bool {
    first.iter().any(|a| {
        second
            .iter()
            .any(|b| from.max(a.0).max(b.0) <= to.min(a.1).min(b.1))
    })
}

impl Dai<'_> {
    /// Finds the duplicate candidates of the customer at `now`, as
    /// [`Store::find_dai_duplicate_candidates`](crate::Store::find_dai_duplicate_candidates)
    /// describes.
    pub(crate) fn find_duplicate_candidates(&self, customer: u32, now: i64) -> Result<()> {
        self.queue_fitting_candidates(customer, now)?;
        while !self.try_duplicate_run(customer, now)? {}
        Ok(())
    }

    /// Queues each open pair an endpoint raised that meets all conditions of a
    /// merge by now (see `auto_merge`), deleting the candidate, each in its own
    /// transaction.
    fn queue_fitting_candidates(&self, customer: u32, now: i64) -> Result<()> {
        for (pair, row) in self.duplicate_rows(&self.db.snapshot(), customer)? {
            if !row.is_open_by_endpoint() {
                continue;
            }
            self.write_if(|txn| {
                let on = self
                    .host_settings(txn, customer)?
                    .device_account_identification;
                let row: Option<CandidateRow> =
                    Self::get_row(txn, &self.duplicate_candidates, &pair.key(customer))?;
                if !on || !row.is_some_and(|row| row.is_open_by_endpoint()) {
                    return Ok(((), false));
                }
                let mut endpoints = BTreeSet::new();
                for device in pair.devices() {
                    if let Some(row) = self.device_in(txn, customer, device)? {
                        endpoints.extend(row.endpoints()?);
                    }
                }
                let queued = self.queue_if_it_fits(txn, customer, pair, &endpoints, now)?;
                Ok(((), queued))
            })?;
        }
        Ok(())
    }

    /// Returns whether an operator dismissed `pair`, whose row is read for
    /// update within `txn`.
    pub(super) fn is_dismissed_pair(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        pair: DevicePair,
    ) -> Result<bool> {
        let row: Option<CandidateRow> =
            Self::get_row(txn, &self.duplicate_candidates, &pair.key(customer))?;
        Ok(row.is_some_and(|row| row.is_dismissed()))
    }

    /// Deletes `pair` within `txn` if it is an open candidate.
    pub(super) fn drop_open_candidate(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        pair: DevicePair,
    ) -> Result<()> {
        let key = pair.key(customer);
        let row: Option<CandidateRow> = Self::get_row(txn, &self.duplicate_candidates, &key)?;
        if row.is_some_and(|row| !row.is_dismissed()) {
            Self::delete_row(txn, &self.duplicate_candidates, &key)?;
        }
        Ok(())
    }

    /// Makes `pair` an open candidate raised at `now` within `txn` because of an
    /// endpoint, or adds that to its evidence. One that was dismissed stays as
    /// it is.
    pub(super) fn raise_same_endpoint(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        pair: DevicePair,
        now: i64,
    ) -> Result<()> {
        let key = pair.key(customer);
        let stored: Option<CandidateRow> = Self::get_row(txn, &self.duplicate_candidates, &key)?;
        let new = stored.is_none();
        let mut row = stored.unwrap_or_else(|| CandidateRow {
            evidence: BTreeSet::new(),
            first_raised: now,
            state: DaiDuplicateCandidateState::Open,
            dismissed_at: None,
        });
        if row.is_dismissed() || !row.evidence.insert(DaiDuplicateEvidence::SameEndpoint) {
            return Ok(());
        }
        Self::put_row(txn, &self.duplicate_candidates, &key, &row)?;
        if new {
            // A merge finds the pairs of a device by an untracked scan.
            for device in pair.devices() {
                self.lock_device(txn, customer, device)?;
            }
        }
        Ok(())
    }

    /// Runs once, and returns `false`, having written nothing, if what it
    /// computed no longer held when it was to be written.
    fn try_duplicate_run(&self, customer: u32, now: i64) -> Result<bool> {
        let enabled = |settings: Option<DaiSettings>| {
            settings.is_some_and(|settings| settings.device_account_identification)
        };
        let snapshot = self.db.snapshot();
        if !enabled(Self::value_in(
            &snapshot,
            &self.settings,
            &customer_key(customer),
        )?) {
            return Ok(true);
        }
        let changes = self.duplicate_changes(&snapshot, customer, now)?;
        drop(snapshot);
        if changes.rows.is_empty() {
            return Ok(true);
        }
        #[cfg(test)]
        if let Some(hook) = COMPUTED.with(|cell| cell.borrow_mut().take()) {
            hook(self.db);
        }
        self.write_if(|txn| {
            // Gone if the customer was deleted meanwhile.
            if !enabled(self.stored_settings(txn, customer)?) {
                return Ok((true, false));
            }
            // Before the checks, so a merge committing after them conflicts.
            self.lock_customer(txn, customer)?;
            if self.duplicate_rows(txn, customer)? != changes.stored {
                return Ok((false, false));
            }
            // For update, as a dismissal does not take the guard.
            for (pair, before, _) in &changes.rows {
                let key = pair.key(customer);
                let stored: Option<CandidateRow> =
                    Self::get_row(txn, &self.duplicate_candidates, &key)?;
                if stored != *before {
                    return Ok((false, false));
                }
            }
            for (&device, &version) in &changes.versions {
                if self.merged_since(txn, customer, device, version)? {
                    return Ok((false, false));
                }
            }
            for (pair, _, after) in &changes.rows {
                let key = pair.key(customer);
                match after {
                    Some(row) => Self::put_row(txn, &self.duplicate_candidates, &key, row)?,
                    None => Self::delete_row(txn, &self.duplicate_candidates, &key)?,
                }
            }
            #[cfg(test)]
            if let Some(hook) = BEFORE_COMMIT.with(|cell| cell.borrow_mut().take()) {
                hook(self.db);
            }
            Ok((true, true))
        })
    }

    /// Returns whether a merge absorbed `device`, or absorbed another one
    /// into it, since it was of `version`, `None` for no row.
    ///
    /// The caller holds the customer's guard, which every merge takes.
    fn merged_since(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        device: Uuid,
        version: Option<u64>,
    ) -> Result<bool> {
        let row: Option<DeviceRow> =
            Self::value_in(txn, &self.devices, &device_key(customer, device))?;
        let (Some(before), Some(row)) = (version, &row) else {
            return Ok(version.is_some() || row.is_some());
        };
        for version in before.saturating_add(1)..=row.version {
            let entry = txn
                .value(&self.changes, &change_key(customer, device, version))
                .context("cannot read DAI tables")?
                .map(|value| ChangeEntry::decode(&value))
                .transpose()?;
            if entry.is_none_or(|entry| entry.kind == ChangeKind::Merged) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Returns what a run at `now` changes in the pairs `snapshot` holds.
    #[allow(clippy::too_many_lines)] // Each kind of evidence, in turn.
    fn duplicate_changes(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        now: i64,
    ) -> Result<RunChanges> {
        let (devices, named) = self.pairs_by_name(snapshot, customer)?;
        let stored = self.duplicate_rows(snapshot, customer)?;
        let (dismissed, mut open): (BTreeMap<_, _>, BTreeMap<_, _>) = stored
            .clone()
            .into_iter()
            .partition(|(_, row)| row.is_dismissed());

        let mut families: HashMap<Uuid, Option<DaiOsFamily>> = HashMap::new();
        let mut found: BTreeMap<DevicePair, BTreeSet<DaiDuplicateEvidence>> = BTreeMap::new();
        for pair in named {
            // A dismissed pair is neither raised again nor counted.
            if dismissed.contains_key(&pair) {
                continue;
            }
            let [smaller, larger] = pair.devices().map(|device| {
                if let Some(family) = families.get(&device) {
                    return Ok(*family);
                }
                let family = self
                    .classification_in(snapshot, customer, device)?
                    .os_family
                    .value()
                    .copied();
                families.insert(device, family);
                anyhow::Ok(family)
            });
            let (smaller, larger) = (smaller?, larger?);
            if smaller.is_some() && larger.is_some() && smaller != larger {
                continue;
            }
            found.insert(pair, BTreeSet::from([DaiDuplicateEvidence::SameName]));
        }
        for pair in self.pairs_of_endpoints(snapshot, customer, &devices, &open, now)? {
            found
                .entry(pair)
                .or_default()
                .insert(DaiDuplicateEvidence::SameEndpoint);
        }
        for pair in self.pairs_by_lease(snapshot, customer, now)? {
            if are_eligible(pair, &devices) && !dismissed.contains_key(&pair) {
                let evidence = found.entry(pair).or_default();
                evidence.insert(DaiDuplicateEvidence::SameDhcpv6Lease);
            }
        }
        let mut candidates = Vec::with_capacity(found.len());
        for (pair, evidence) in found {
            let last_seen = pair
                .devices()
                .iter()
                .filter_map(|device| devices.get(device)?.last_seen)
                .max();
            candidates.push((Reverse(last_seen), pair, evidence));
        }
        candidates.sort_unstable();
        candidates.truncate(MAX_OPEN_PAIRS);

        let mut fingerprints: HashMap<Uuid, BTreeSet<String>> = HashMap::new();
        let mut changes = RunChanges {
            stored,
            rows: Vec::new(),
            versions: BTreeMap::new(),
        };
        for (_, pair, mut evidence) in candidates {
            let named = evidence.contains(&DaiDuplicateEvidence::SameName);
            for device in pair.devices().into_iter().filter(|_| named) {
                if let hash_map::Entry::Vacant(entry) = fingerprints.entry(device) {
                    let row: Option<DeviceRow> =
                        Self::value_in(snapshot, &self.devices, &device_key(customer, device))?;
                    let held = match row {
                        Some(row) => self.dhcp_identities(snapshot, customer, &row)?,
                        None => BTreeMap::new(),
                    };
                    entry.insert(held.into_keys().collect());
                }
            }
            if named
                && let (Some(a), Some(b)) = (
                    fingerprints.get(&pair.smaller),
                    fingerprints.get(&pair.larger),
                )
                && !a.is_disjoint(b)
            {
                evidence.insert(DaiDuplicateEvidence::SameFingerprint);
            }
            let before = open.remove(&pair);
            if before.as_ref().is_some_and(|row| row.evidence == evidence) {
                continue;
            }
            let after = CandidateRow {
                evidence,
                first_raised: before.as_ref().map_or(now, |row| row.first_raised),
                state: DaiDuplicateCandidateState::Open,
                dismissed_at: None,
            };
            changes.rows.push((pair, before, Some(after)));
        }
        // Open ones that no longer are candidates, or are over the limit.
        for (pair, row) in open {
            changes.rows.push((pair, Some(row), None));
        }
        for (pair, ..) in &changes.rows {
            for device in pair.devices() {
                let version = devices.get(&device).map(|scanned| scanned.version);
                changes.versions.insert(device, version);
            }
        }
        Ok(changes)
    }

    /// Returns those of `open`, the open pairs, that an endpoint raised and whose
    /// reason still lasts at `now`, neither of their devices, among `devices`,
    /// being ignored or hidden.
    fn pairs_of_endpoints(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        devices: &HashMap<Uuid, Scanned>,
        open: &BTreeMap<DevicePair, CandidateRow>,
        now: i64,
    ) -> Result<Vec<DevicePair>> {
        let mut lasting = Vec::new();
        for (&pair, row) in open {
            if are_eligible(pair, devices)
                && row.is_open_by_endpoint()
                && self.is_still_same_endpoint(snapshot, customer, pair, now)?
            {
                lasting.push(pair);
            }
        }
        Ok(lasting)
    }

    /// Returns whether one device of `pair` still holds a MAC that an endpoint
    /// of the other lately reported at `now`, and no endpoint of a third one.
    fn is_still_same_endpoint(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        pair: DevicePair,
        now: i64,
    ) -> Result<bool> {
        let oldest = now.saturating_sub(REPORTED_AGE);
        let row = |device| -> Result<Option<DeviceRow>> {
            Self::value_in(snapshot, &self.devices, &device_key(customer, device))
        };
        let (Some(smaller), Some(larger)) = (row(pair.smaller)?, row(pair.larger)?) else {
            return Ok(false);
        };
        for (holder, other) in [(&smaller, &larger), (&larger, &smaller)] {
            let own = other.endpoints()?;
            if own.is_empty() {
                continue;
            }
            for id in &holder.identifiers {
                if id.kind != IdentifierKind::Mac {
                    continue;
                }
                let mac = &id.value;
                let reporters = self.mac_reporters(snapshot, customer, mac)?;
                for &endpoint in &own {
                    if reporters.get(&endpoint).is_some_and(|last| *last >= oldest)
                        && self.is_sole_reporter(snapshot, customer, mac, endpoint, &own, now)?
                    {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    /// Returns every device of the customer, and the pairs of eligible ones
    /// that share a name few enough devices have.
    fn pairs_by_name(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
    ) -> Result<(HashMap<Uuid, Scanned>, BTreeSet<DevicePair>)> {
        let mut devices = HashMap::new();
        let mut holders: HashMap<String, Vec<Uuid>> = HashMap::new();
        let mut opts = rocksdb::ReadOptions::default();
        opts.set_iterate_range(rocksdb::PrefixRange(customer_key(customer)));
        for entry in snapshot.iter_rows(&self.devices, opts, IteratorMode::Start) {
            let (key, value) = entry.context("cannot read DAI devices")?;
            let (_, device) = decode_device_key(&key)?;
            let row: DeviceRow = super::super::deserialize(&value)?;
            let names: BTreeSet<String> = row.names.iter().filter_map(compared_name).collect();
            for name in names {
                let holders = holders.entry(name).or_default();
                // One more than the limit tells a common name.
                if holders.len() <= MAX_NAME_DEVICES {
                    holders.push(device);
                }
            }
            devices.insert(
                device,
                Scanned {
                    version: row.version,
                    last_seen: row.last_seen,
                    eligible: row.verdict != Verdict::Ignored && row.activity != Activity::Hidden,
                },
            );
        }
        let mut pairs = BTreeSet::new();
        for mut holders in holders.into_values() {
            if holders.len() > MAX_NAME_DEVICES {
                continue;
            }
            holders.retain(|device| devices.get(device).is_some_and(|scanned| scanned.eligible));
            for (nth, &a) in holders.iter().enumerate() {
                for &b in holders.iter().skip(nth + 1) {
                    pairs.extend(DevicePair::new(a, b));
                }
            }
        }
        Ok((devices, pairs))
    }

    /// Returns the customer's stored pairs as `reader` holds them.
    fn duplicate_rows(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
    ) -> Result<BTreeMap<DevicePair, CandidateRow>> {
        Self::scan(&self.duplicate_candidates, reader, &customer_key(customer))?
            .into_iter()
            .map(|(key, value)| {
                Ok((
                    DevicePair::decode(&key)?,
                    super::super::deserialize(&value)?,
                ))
            })
            .collect()
    }

    /// Returns the open pairs of the customer that an endpoint raised, as `reader`
    /// sees them.
    pub(super) fn open_endpoint_pairs(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
    ) -> Result<Vec<DevicePair>> {
        Ok(self
            .duplicate_rows(reader, customer)?
            .into_iter()
            .filter(|(_, row)| row.is_open_by_endpoint())
            .map(|(pair, _)| pair)
            .collect())
    }

    /// Returns the DHCP fingerprints of the MACs `row` holds, each once
    /// whatever the MAC, by hash.
    fn dhcp_identities(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        row: &DeviceRow,
    ) -> Result<BTreeMap<String, serde_json::Value>> {
        let mut identities = BTreeMap::new();
        for id in &row.identifiers {
            if id.kind != IdentifierKind::Mac {
                continue;
            }
            let prefix = fingerprint_prefix(customer, &id.value);
            for (_, value) in Self::scan(&self.fingerprints, snapshot, &prefix)? {
                let observed: ObservedRow = super::super::deserialize(&value)?;
                if let Some((_, hash, value)) = identity(&observed.body)? {
                    identities.insert(hash, value);
                }
            }
        }
        Ok(identities)
    }

    /// Dismisses the pair of `a` and `b` at `now`, as
    /// [`Store::dismiss_dai_duplicate_candidate`](crate::Store::dismiss_dai_duplicate_candidate)
    /// describes.
    pub(crate) fn dismiss_duplicate_candidate(
        &self,
        customer: u32,
        a: Uuid,
        b: Uuid,
        now: i64,
    ) -> Result<()> {
        self.write_operation(|txn| {
            let a = self
                .resolve_device(txn, customer, a)?
                .ok_or(DaiDuplicateCandidateError::NotFound)?;
            let b = self
                .resolve_device(txn, customer, b)?
                .ok_or(DaiDuplicateCandidateError::NotFound)?;
            let key = DevicePair::new(a, b)
                .ok_or(DaiDuplicateCandidateError::SameDevice)?
                .key(customer);
            let mut row: CandidateRow = Self::get_row(txn, &self.duplicate_candidates, &key)?
                .ok_or(DaiDuplicateCandidateError::NotFound)?;
            if !row.is_dismissed() {
                row.state = DaiDuplicateCandidateState::Dismissed;
                row.dismissed_at = Some(now);
                Self::put_row(txn, &self.duplicate_candidates, &key, &row)?;
            }
            Ok(())
        })
    }

    /// Makes, within the transaction `txn` of a merge, every pair that names
    /// a device of `absorbed` name `survivor`, joining those that become one
    /// pair and deleting those that become one device.
    ///
    /// The merge has taken the customer's guard, so a run adding a pair after
    /// the scan here conflicts with it.
    pub(super) fn merge_duplicate_candidates(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        absorbed: &BTreeSet<Uuid>,
        survivor: Uuid,
    ) -> Result<()> {
        for pair in self.duplicate_rows(txn, customer)?.into_keys() {
            if !pair.names_any(absorbed) {
                continue;
            }
            let key = pair.key(customer);
            let Some(moved) = Self::get_row::<CandidateRow>(txn, &self.duplicate_candidates, &key)?
            else {
                continue;
            };
            Self::delete_row(txn, &self.duplicate_candidates, &key)?;
            let Some(target) = pair.renamed(absorbed, survivor) else {
                continue;
            };
            let key = target.key(customer);
            let row = match Self::get_row(txn, &self.duplicate_candidates, &key)? {
                Some(kept) => moved.joined(kept),
                None => moved,
            };
            Self::put_row(txn, &self.duplicate_candidates, &key, &row)?;
        }
        Ok(())
    }

    /// Deletes the pairs dismissed more than 365 days before `now`.
    pub(super) fn retain_duplicate_candidates(&self, now: i64) -> Result<()> {
        let oldest = now.saturating_sub(DISMISSED_AGE);
        self.delete_where(&self.duplicate_candidates, |_, value| {
            let row: CandidateRow = super::super::deserialize(value)?;
            Ok(row.dismissed_at.is_some_and(|time| time < oldest))
        })
    }

    /// Returns the page `request` selects of the customer's pairs, compared
    /// at `now`, as
    /// [`Store::dai_duplicate_candidates`](crate::Store::dai_duplicate_candidates)
    /// describes.
    pub(crate) fn duplicate_candidate_list(
        &self,
        customer: u32,
        include_dismissed: bool,
        request: &DaiPageRequest<DaiDuplicateCandidatePageKey>,
        now: i64,
    ) -> Result<DaiPage<DaiDuplicateCandidate>> {
        let snapshot = self.db.snapshot();
        #[cfg(test)]
        super::unknown_fingerprints::run_after_read_snapshot_hook(self.db);
        let mut rows: Vec<_> = self
            .duplicate_rows(&snapshot, customer)?
            .into_iter()
            .filter(|(_, row)| include_dismissed || !row.is_dismissed())
            .map(|(pair, row)| {
                let key = (Reverse(row.first_raised), pair.smaller, pair.larger);
                (key, (pair, row))
            })
            .collect();
        rows.sort_unstable_by_key(|(key, _)| *key);
        let selected = page(rows, request);

        let mut sides: BTreeMap<Uuid, Side> = BTreeMap::new();
        let mut rows = Vec::with_capacity(selected.rows.len());
        for (pair, row) in selected.rows {
            for device in pair.devices() {
                if let btree_map::Entry::Vacant(entry) = sides.entry(device) {
                    entry.insert(self.duplicate_side(&snapshot, customer, device, now)?);
                }
            }
            let (Some(first), Some(second)) = (sides.get(&pair.smaller), sides.get(&pair.larger))
            else {
                continue;
            };
            rows.push(compared(row, first, second, now));
        }
        Ok(DaiPage {
            rows,
            has_more: selected.has_more,
            total: selected.total,
        })
    }

    /// Returns what a read at `now` compares of `device`, only its id if it
    /// has no row.
    fn duplicate_side(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        device: Uuid,
        now: i64,
    ) -> Result<Side> {
        let row: Option<DeviceRow> =
            Self::value_in(snapshot, &self.devices, &device_key(customer, device))?;
        let Some(row) = row else {
            return Ok(Side {
                device: DaiDuplicateDevice {
                    device: feed_device(device, None, &[], now),
                    identifiers: Vec::new(),
                },
                names: BTreeMap::new(),
                fingerprints: BTreeMap::new(),
                spans: Vec::new(),
            });
        };
        let bindings = self.device_bindings_in(snapshot, customer, device)?;
        let mut names: BTreeMap<String, Vec<DaiDeviceName>> = BTreeMap::new();
        for name in &row.names {
            if let Some(key) = compared_name(name) {
                names.entry(key).or_default().push(name.into());
            }
        }
        Ok(Side {
            device: DaiDuplicateDevice {
                device: feed_device(device, Some(&row), &bindings, now),
                identifiers: row.identifiers.iter().map(DaiIdentifier::from).collect(),
            },
            names,
            fingerprints: self.dhcp_identities(snapshot, customer, &row)?,
            spans: bindings
                .iter()
                .map(|(_, _, start, binding)| observed_span(*start, binding))
                .collect(),
        })
    }
}

/// Returns the pair of `first` and `second`, stored as `row`, with what is
/// the same and what differs at `now`.
fn compared(row: CandidateRow, first: &Side, second: &Side, now: i64) -> DaiDuplicateCandidate {
    let shared_names = first
        .names
        .iter()
        .filter_map(|(name, held)| {
            Some(DaiSharedName {
                name: name.clone(),
                first: held.clone(),
                second: second.names.get(name)?.clone(),
            })
        })
        .collect();
    let shared_fingerprints = first
        .fingerprints
        .iter()
        .filter(|(hash, _)| second.fingerprints.contains_key(*hash))
        .map(|(hash, value)| DaiSharedFingerprint {
            fingerprint_hash: hash.clone(),
            fingerprint: value.clone(),
        })
        .collect();
    let from = now.saturating_sub(SEEN_TOGETHER_AGE);
    DaiDuplicateCandidate {
        first: first.device.clone(),
        second: second.device.clone(),
        evidence: row.evidence,
        first_raised: row.first_raised,
        state: row.state,
        dismissed_at: row.dismissed_at,
        shared_names,
        shared_fingerprints,
        seen_together: overlap(&first.spans, &second.spans, from, now),
    }
}
