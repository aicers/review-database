//! Which devices the `DHCPv6` leases of a DUID showed, and the duplicate candidates
//! they make.
//!
//! A client often keeps its DUID across its adapters, so that a DUID whose leases show
//! two devices may tell of one machine. `dai duid sightings` holds what that is decided
//! from, and a run (see `duplicate_candidate`) reads nothing else: neither evidence nor
//! bindings. `apply::sighting` derives the rows from the evidence of an address whenever
//! that changes.
//!
//! # Rows
//!
//! A row tells that a lease of the DUID showed a device ([`Sighting`], [`LeaseId`]), and
//! holds the last two different slots in which it did ([`Slots`]). Kept apart are
//!
//! - the [`Reason`]: the lease was decided for the device by step 1 or 2; it was decided
//!   for it by step 3; or, while it was decided for another one by step 1 or 2, the
//!   device was seen as `Claimed` at the address. The last also names the device of the
//!   lease;
//! - the MAC by which it is the device, and whether that, or the MAC in the DUID that
//!   gave the lease its device, was shared (see `mac_choice`);
//! - the lease: its site, address, IAID and the time of its first Reply.
//!
//! # Pairs
//!
//! [`pairs_of`] has the rules, by the slots of the last 30 days. A *disagreement* is
//! another device seen in two slots during one lease, by whatever MACs. It pairs the
//! two. Two devices that step 3 gave different leases are a pair too. A DUID that is
//! connected to [`COMMON_DEVICES`] or more pairs none, as machines installed from one
//! image share a DUID. Rows of shared MACs connect, but pair nothing. A device two DUIDs
//! pair is in no pair at all, as a docking station would be.
//!
//! A device seen in one slot only is not connected yet: anyone on the link can forge one
//! O37.
//!
//! # Size limits
//!
//! A DUID keeps at most [`MAX_DEVICES`] devices, and each [`Sighting`] at most
//! [`MAX_LEASES`] leases ([`limit`]). What tells of nothing yet, a single slot of a
//! disagreement, goes first, then what was last seen longest ago, but never what the
//! observation applied last showed. So
//!
//! - a pair can be missed if the rows kept instead go or shrink later, by a switch, an
//!   exclusion or a merge, or if a disagreement was deleted before its second slot came;
//! - a pair too many can arise only if a device was deleted that would have counted
//!   towards the four.
//!
//! # Concurrency
//!
//! Whoever changes the rows of a DUID first reads for update and deletes a row under the
//! key all of them start with, which is never stored, so that two such transactions
//! conflict. A merge finds the rows of a device by an untracked scan of the customer's,
//! and so does the exclusion of a MAC, so a transaction that adds a row also writes the
//! rows of the devices it names ([`Dai::lock_device`]).
//!
//! No error message or log line here holds a DUID or a MAC.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use anyhow::{Context, Result, bail};
use rocksdb::IteratorMode;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Dai, DaiRead, KeyReader, KeyWriter, Snapshot, Txn, cursor::DAY, customer_key,
    duplicate_candidate::DevicePair,
};

/// How long before "now" a slot counts: 30 days.
const SIGHTING_AGE: i64 = 30 * DAY;
/// The number of devices from which on a DUID that is connected to them pairs none.
const COMMON_DEVICES: usize = 4;
/// The number of slots in which another device is seen during a lease that make a
/// disagreement.
const DISAGREEING_SLOTS: usize = 2;
/// The most devices kept of a DUID.
const MAX_DEVICES: usize = 16;
/// The most leases kept of each [`Sighting`].
const MAX_LEASES: usize = 8;

// ---- Rows ----

/// Why a lease shows a device.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Reason {
    /// Step 1 or 2 decided the lease for it.
    Client,
    /// It was seen as `Claimed` at the address while step 1 or 2 had decided the lease
    /// for `holder`.
    Disagreement { holder: Uuid },
    /// Step 3 decided the lease for it, or it was switched to it.
    Shown,
}

/// What a lease shows of a device.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct Sighting {
    pub(super) device: Uuid,
    pub(super) reason: Reason,
    /// The MAC that tells the device, or `None` if the endpoint the DUID is linked to
    /// does.
    pub(super) mac: Option<[u8; 6]>,
    /// Whether it rests on a MAC several devices shared.
    pub(super) shared: bool,
}

/// A lease of a DUID.
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct LeaseId {
    pub(super) site: String,
    pub(super) ip: IpAddr,
    pub(super) iaid: u32,
    /// The time of its first Reply.
    pub(super) start: i64,
}

impl LeaseId {
    /// Returns whether the two are leases of one client at one address, given that they
    /// are of one DUID.
    fn is_of_client_of(&self, other: &Self) -> bool {
        (&self.site, self.ip, self.iaid) == (&other.site, other.ip, other.iaid)
    }
}

/// The last two different slots of a row, each by its start.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Slots {
    last: i64,
    before: Option<i64>,
}

impl Slots {
    pub(super) fn of(slot: i64) -> Self {
        Self {
            last: slot,
            before: None,
        }
    }

    /// Adds `slot`, which pushes out the earliest of three.
    pub(super) fn add(&mut self, slot: i64) {
        if slot > self.last {
            self.before = Some(self.last);
            self.last = slot;
        } else if slot < self.last {
            self.before = self.before.max(Some(slot));
        }
    }

    pub(super) fn iter(self) -> impl Iterator<Item = i64> {
        self.before.into_iter().chain([self.last])
    }

    /// Returns those of the slots that `kept` keeps, or `None` if it keeps none.
    pub(super) fn filtered(self, kept: impl Fn(i64) -> bool) -> Option<Self> {
        let mut slots = self.iter().filter(|slot| kept(*slot)).map(Self::of);
        let mut first = slots.next()?;
        for other in slots {
            first.add(other.last);
        }
        Some(first)
    }
}

/// The slots of each [`Sighting`] of one lease.
pub(super) type LeaseSightings = BTreeMap<Sighting, Slots>;
/// The rows of one DUID.
type DuidRows = BTreeMap<(Sighting, LeaseId), Slots>;

fn add_slots<K: Ord>(rows: &mut BTreeMap<K, Slots>, key: K, slots: Slots) {
    rows.entry(key)
        .and_modify(|stored| slots.iter().for_each(|slot| stored.add(slot)))
        .or_insert(slots);
}

/// Returns what the key of every row of `duid` starts with.
fn duid_prefix(customer: u32, duid: &[u8]) -> Vec<u8> {
    KeyWriter::default().u32(customer).bytes(duid).finish()
}

fn sighting_key(customer: u32, duid: &[u8], (sighting, lease): &(Sighting, LeaseId)) -> Vec<u8> {
    let writer = KeyWriter::default()
        .u32(customer)
        .bytes(duid)
        .uuid(sighting.device);
    let writer = match sighting.reason {
        Reason::Client => writer.byte(0),
        Reason::Disagreement { holder } => writer.byte(1).uuid(holder),
        Reason::Shown => writer.byte(2),
    };
    let writer = match sighting.mac {
        None => writer.byte(0),
        Some(mac) => writer.byte(1).mac(mac),
    };
    writer
        .byte(u8::from(sighting.shared))
        .str(&lease.site)
        .ip(lease.ip)
        .u32(lease.iaid)
        .i64(lease.start)
        .finish()
}

/// Decodes the key of a row into its DUID and the rest.
pub(super) fn decode_sighting_key(key: &[u8]) -> Result<(Vec<u8>, (Sighting, LeaseId))> {
    let mut reader = KeyReader::new(key);
    reader.u32()?;
    let duid = reader.bytes()?;
    let device = reader.uuid()?;
    let reason = match reader.byte()? {
        0 => Reason::Client,
        1 => Reason::Disagreement {
            holder: reader.uuid()?,
        },
        2 => Reason::Shown,
        other => bail!("invalid reason {other} in the key of a DUID sighting"),
    };
    let mac = if reader.flag()? {
        Some(reader.mac()?)
    } else {
        None
    };
    let sighting = Sighting {
        device,
        reason,
        mac,
        shared: reader.flag()?,
    };
    let lease = LeaseId {
        site: reader.str()?,
        ip: reader.ip()?,
        iaid: reader.u32()?,
        start: reader.i64()?,
    };
    reader.finish()?;
    Ok((duid, (sighting, lease)))
}

// ---- Pairs ----

/// The slots in which a device was seen while a lease was another one's, by whatever
/// MACs: all of them, and those that rest on no shared MAC.
#[derive(Default)]
struct Disagreement {
    slots: BTreeSet<i64>,
    unshared: BTreeSet<i64>,
}

/// Returns when other devices than that of the lease were seen, by `rows`, in however
/// many slots, by the device seen, the device of the lease and the lease.
fn disagreements(rows: &DuidRows) -> BTreeMap<(Uuid, Uuid, &LeaseId), Disagreement> {
    let mut found: BTreeMap<_, Disagreement> = BTreeMap::new();
    for ((sighting, lease), slots) in rows {
        if let Reason::Disagreement { holder } = sighting.reason {
            let seen = found.entry((sighting.device, holder, lease)).or_default();
            seen.slots.extend(slots.iter());
            if !sighting.shared {
                seen.unshared.extend(slots.iter());
            }
        }
    }
    found
}

/// Returns the pairs that the DUID with the rows `rows`, which have only slots that
/// count, makes by itself.
fn pairs_of(rows: &DuidRows) -> BTreeSet<DevicePair> {
    let disagreements = disagreements(rows);
    let mut connected: BTreeSet<Uuid> = rows
        .keys()
        .filter(|(sighting, _)| matches!(sighting.reason, Reason::Client | Reason::Shown))
        .map(|(sighting, _)| sighting.device)
        .collect();
    connected.extend(
        disagreements
            .iter()
            .filter(|(_, seen)| seen.slots.len() >= DISAGREEING_SLOTS)
            .map(|((device, ..), _)| *device),
    );
    if connected.len() >= COMMON_DEVICES {
        return BTreeSet::new();
    }

    let mut pairs: BTreeSet<DevicePair> = disagreements
        .iter()
        .filter(|(_, seen)| seen.unshared.len() >= DISAGREEING_SLOTS)
        .filter_map(|((device, holder, _), _)| DevicePair::new(*device, *holder))
        .collect();
    let mut shown: BTreeMap<Uuid, BTreeSet<&LeaseId>> = BTreeMap::new();
    for (sighting, lease) in rows.keys() {
        if sighting.reason == Reason::Shown && !sighting.shared {
            shown.entry(sighting.device).or_default().insert(lease);
        }
    }
    for (a, of_a) in &shown {
        for (b, of_b) in &shown {
            // One lease each, and not the same one.
            if of_a.union(of_b).nth(1).is_some() {
                pairs.extend(DevicePair::new(*a, *b));
            }
        }
    }
    pairs
}

// ---- Size limits ----

/// Deletes from `rows`, those of one DUID with only slots that count, what is beyond the
/// size limits, sparing those of `recorded`, which one observation showed.
fn limit(rows: &mut DuidRows, recorded: &BTreeSet<(Sighting, LeaseId)>) {
    /// What is kept first: what was just recorded, then what counts, then what was seen
    /// last.
    type Rank = (bool, bool, i64);
    fn ranks(rows: &DuidRows, recorded: &BTreeSet<(Sighting, LeaseId)>) -> Vec<Rank> {
        let disagreements = disagreements(rows);
        rows.iter()
            .map(|(row, slots)| {
                let (sighting, lease) = row;
                let counts = match sighting.reason {
                    Reason::Client | Reason::Shown => true,
                    Reason::Disagreement { holder } => disagreements
                        .get(&(sighting.device, holder, lease))
                        .is_some_and(|seen| seen.slots.len() >= DISAGREEING_SLOTS),
                };
                (recorded.contains(row), counts, slots.last)
            })
            .collect()
    }

    let mut leases: BTreeMap<Sighting, Vec<(Rank, LeaseId)>> = BTreeMap::new();
    for (rank, (sighting, lease)) in ranks(rows, recorded).into_iter().zip(rows.keys()) {
        let of_sighting = leases.entry(*sighting).or_default();
        of_sighting.push((rank, lease.clone()));
    }
    for (sighting, mut of_sighting) in leases {
        of_sighting.sort_unstable_by(|a, b| b.cmp(a));
        for (_, lease) in of_sighting.into_iter().skip(MAX_LEASES) {
            rows.remove(&(sighting, lease));
        }
    }

    let mut devices: BTreeMap<Uuid, Rank> = BTreeMap::new();
    for ((is_recorded, counts, last), (sighting, _)) in
        ranks(rows, recorded).into_iter().zip(rows.keys())
    {
        let of_device = devices
            .entry(sighting.device)
            .or_insert((false, false, i64::MIN));
        *of_device = (
            of_device.0 || is_recorded,
            of_device.1 || counts,
            of_device.2.max(last),
        );
    }
    let mut devices: Vec<(Rank, Uuid)> = devices.into_iter().map(|(id, rank)| (rank, id)).collect();
    devices.sort_unstable_by(|a, b| b.cmp(a));
    let deleted: BTreeSet<Uuid> = devices
        .into_iter()
        .skip(MAX_DEVICES)
        .map(|(_, device)| device)
        .collect();
    rows.retain(|(sighting, _), _| !deleted.contains(&sighting.device));
}

// ---- Writing ----

/// The slots recorded of a lease after its end that stay although the evidence no longer
/// has them in it: its end alone moved to an earlier time.
pub(super) struct Kept {
    /// The first slot of them.
    pub(super) from: i64,
    /// The first slot after them.
    pub(super) until: i64,
    /// The slots from `from` on in which the lease has a Reply, which the evidence tells
    /// of.
    pub(super) replies: BTreeSet<i64>,
    /// The MACs and slots of the O37s of the address whose result was chosen again. If
    /// one of the slots that would stay rests on such an O37, none stays.
    pub(super) chosen_again: BTreeSet<([u8; 6], i64)>,
}

impl Kept {
    fn has(&self, slot: i64) -> bool {
        (self.from..self.until).contains(&slot)
    }

    /// Returns whether a slot that stays may rest on an O37 whose result was chosen again.
    pub(super) fn is_chosen_again(&self) -> bool {
        self.chosen_again.iter().any(|(_, slot)| self.has(*slot))
    }
}

/// What the rows of a lease become.
#[derive(Default)]
pub(super) struct LeaseChange {
    /// What the evidence tells.
    pub(super) rows: LeaseSightings,
    /// What stays of the rows stored.
    pub(super) kept: Option<Kept>,
    /// Whether no evidence of the address is left from before the lease, so that it may
    /// have started earlier than that tells.
    pub(super) is_first: bool,
    /// Those of `rows` that the latest observation applied that has any showed, with its
    /// number.
    pub(super) recorded: Option<(u64, BTreeSet<Sighting>)>,
}

/// Returns when a MAC was last excluded at a site for its many `IPv6` addresses.
pub(super) type LastExclusion<'f> = &'f mut dyn FnMut(&str, [u8; 6]) -> Result<Option<i64>>;

/// Takes the rows of `lease` from `rows` and returns what `kept` says stays of them. An
/// O37 from before an exclusion of its MAC does not, and nothing does if the result of an
/// O37 it rests on was chosen again: moving its slots would not bring back those that were
/// pushed out.
fn take_kept(
    rows: &mut DuidRows,
    lease: &LeaseId,
    kept: Option<&Kept>,
    last_exclusion: LastExclusion<'_>,
) -> Result<LeaseSightings> {
    let taken: Vec<_> = rows.extract_if(.., |(_, of), _| of == lease).collect();
    let mut stays = LeaseSightings::new();
    let Some(kept) = kept else {
        return Ok(stays);
    };
    for ((sighting, _), slots) in taken {
        // The Replies tell of it.
        if sighting.reason == Reason::Client {
            continue;
        }
        let excluded = match sighting.mac {
            Some(mac) => last_exclusion(&lease.site, mac)?,
            None => None,
        };
        let slots = slots.filtered(|slot| {
            kept.has(slot)
                && excluded.is_none_or(|excluded| excluded < slot)
                && !(sighting.reason == Reason::Shown && kept.replies.contains(&slot))
        });
        if let Some(slots) = slots {
            let is_chosen_again = sighting.mac.is_some_and(|mac| {
                let mut slots = slots.iter();
                slots.any(|slot| kept.chosen_again.contains(&(mac, slot)))
            });
            if is_chosen_again {
                return Ok(LeaseSightings::new());
            }
            stays.insert(sighting, slots);
        }
    }
    Ok(stays)
}

impl Dai<'_> {
    /// Returns the rows of `duid` as `reader` sees them.
    fn sightings_of(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        duid: &[u8],
    ) -> Result<DuidRows> {
        Self::scan(&self.duid_sightings, reader, &duid_prefix(customer, duid))?
            .into_iter()
            .map(|(key, value)| {
                let (_, row) = decode_sighting_key(&key)?;
                Ok((row, super::super::deserialize(&value)?))
            })
            .collect()
    }

    /// Returns the rows of `duid` as `txn` sees them, and has it conflict with every
    /// other transaction that changes one.
    fn lock_sightings(&self, txn: &Txn<'_>, customer: u32, duid: &[u8]) -> Result<DuidRows> {
        let guard = duid_prefix(customer, duid);
        Self::get_row::<Slots>(txn, &self.duid_sightings, &guard)?;
        Self::delete_row(txn, &self.duid_sightings, &guard)?;
        self.sightings_of(txn, customer, duid)
    }

    /// Replaces `before`, the rows of `duid`, by `after` within `txn`.
    fn replace_sightings(
        &self,
        txn: &Txn<'_>,
        (customer, duid): (u32, &[u8]),
        before: &DuidRows,
        after: &DuidRows,
    ) -> Result<()> {
        for row in before.keys().filter(|row| !after.contains_key(row)) {
            let key = sighting_key(customer, duid, row);
            Self::delete_row(txn, &self.duid_sightings, &key)?;
        }
        for (row, slots) in after {
            if before.get(row) != Some(slots) {
                let key = sighting_key(customer, duid, row);
                Self::put_row(txn, &self.duid_sightings, &key, slots)?;
            }
        }
        Ok(())
    }

    /// Writes within `txn` at `now` what `changes` says became of leases of `duid`, and
    /// deletes what is beyond the size limits.
    pub(super) fn change_sightings(
        &self,
        txn: &Txn<'_>,
        (customer, duid): (u32, &[u8]),
        changes: BTreeMap<LeaseId, LeaseChange>,
        last_exclusion: LastExclusion<'_>,
        now: i64,
    ) -> Result<()> {
        let before = self.lock_sightings(txn, customer, duid)?;
        let mut after = before.clone();
        // The number of the latest observation, and what it showed.
        let mut latest = (0, BTreeSet::new());
        for (mut lease, mut change) in changes {
            if change.is_first {
                // Retention deleted the evidence of its first Reply.
                let earlier = after
                    .keys()
                    .map(|(_, stored)| stored)
                    .filter(|stored| stored.is_of_client_of(&lease) && stored.start < lease.start)
                    .map(|stored| stored.start)
                    .max();
                if let Some(earlier) = earlier {
                    take_kept(&mut after, &lease, None, last_exclusion)?;
                    lease.start = earlier;
                }
            }
            let kept = take_kept(&mut after, &lease, change.kept.as_ref(), last_exclusion)?;
            // A switch that stays leaves the earlier device nothing in the lease.
            if kept.keys().any(|sighting| {
                sighting.reason == Reason::Shown && !change.rows.contains_key(sighting)
            }) {
                change
                    .rows
                    .retain(|sighting, _| sighting.reason != Reason::Shown);
            }
            if let Some((number, sightings)) = change.recorded {
                if number > latest.0 {
                    latest = (number, BTreeSet::new());
                }
                if number == latest.0 {
                    let rows = sightings.into_iter().map(|it| (it, lease.clone()));
                    latest.1.extend(rows);
                }
            }
            for (sighting, slots) in change.rows.into_iter().chain(kept) {
                add_slots(&mut after, (sighting, lease.clone()), slots);
            }
        }
        let after = Self::counting(after, now, &latest.1);
        self.replace_sightings(txn, (customer, duid), &before, &after)?;
        // A merge and an exclusion find the rows of a device by an untracked scan.
        let mut named = BTreeSet::new();
        for (sighting, _) in after.keys().filter(|row| !before.contains_key(row)) {
            named.insert(sighting.device);
            if let Reason::Disagreement { holder } = sighting.reason {
                named.insert(holder);
            }
        }
        for device in named {
            self.lock_device(txn, customer, device)?;
        }
        Ok(())
    }

    /// Returns `rows`, those of one DUID, with only the slots that count at `now` and
    /// within the size limits, sparing `recorded`.
    fn counting(rows: DuidRows, now: i64, recorded: &BTreeSet<(Sighting, LeaseId)>) -> DuidRows {
        let oldest = now.saturating_sub(SIGHTING_AGE);
        let mut counting: DuidRows = rows
            .into_iter()
            .filter_map(|(row, slots)| Some((row, slots.filtered(|slot| oldest <= slot)?)))
            .collect();
        limit(&mut counting, recorded);
        counting
    }

    /// Returns the leases at `site` of which an O37 of `mac` told something, each with
    /// its DUID, as `txn` sees them.
    pub(super) fn leases_shown_by(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        site: &str,
        mac: [u8; 6],
    ) -> Result<BTreeSet<(LeaseId, Vec<u8>)>> {
        let mut leases = BTreeSet::new();
        for (key, _) in Self::scan(&self.duid_sightings, txn, &customer_key(customer))? {
            let (duid, (sighting, lease)) = decode_sighting_key(&key)?;
            if sighting.reason != Reason::Client && sighting.mac == Some(mac) && lease.site == site
            {
                leases.insert((lease, duid));
            }
        }
        Ok(leases)
    }

    /// Returns the pairs of the customer's devices that the leases of one DUID show to
    /// be one machine at `now`, as the module documentation describes.
    pub(super) fn pairs_by_lease(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        now: i64,
    ) -> Result<BTreeSet<DevicePair>> {
        let oldest = now.saturating_sub(SIGHTING_AGE);
        let mut found = Vec::new();
        let mut current: (Vec<u8>, DuidRows) = Default::default();
        let mut opts = rocksdb::ReadOptions::default();
        opts.set_iterate_range(rocksdb::PrefixRange(customer_key(customer)));
        for entry in snapshot.iter_rows(&self.duid_sightings, opts, IteratorMode::Start) {
            let (key, value) = entry.context("cannot read DAI tables")?;
            let (duid, row) = decode_sighting_key(&key)?;
            if duid != current.0 {
                found.push(pairs_of(&current.1));
                current = (duid, DuidRows::new());
            }
            let slots: Slots = super::super::deserialize(&value)?;
            if let Some(slots) = slots.filtered(|slot| oldest <= slot) {
                current.1.insert(row, slots);
            }
        }
        found.push(pairs_of(&current.1));

        // How many DUIDs pair each device.
        let mut pairing: BTreeMap<Uuid, usize> = BTreeMap::new();
        for pairs in &found {
            let devices: BTreeSet<Uuid> = pairs.iter().flat_map(|pair| pair.devices()).collect();
            for device in devices {
                *pairing.entry(device).or_default() += 1;
            }
        }
        Ok(found
            .into_iter()
            .flatten()
            .filter(|pair| {
                let mut devices = pair.devices().into_iter();
                devices.all(|device| pairing.get(&device) == Some(&1))
            })
            .collect())
    }

    /// Makes, within the transaction `txn` of a merge at `now`, every row that names a
    /// device of `absorbed` name `survivor`, joining those that become one and deleting
    /// the disagreements of devices that became one.
    pub(super) fn merge_duid_sightings(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        absorbed: &BTreeSet<Uuid>,
        survivor: Uuid,
        now: i64,
    ) -> Result<()> {
        let names_any = |sighting: &Sighting| {
            absorbed.contains(&sighting.device)
                || matches!(sighting.reason, Reason::Disagreement { holder } if absorbed.contains(&holder))
        };
        let mut duids = BTreeSet::new();
        for (key, _) in Self::scan(&self.duid_sightings, txn, &customer_key(customer))? {
            let (duid, (sighting, _)) = decode_sighting_key(&key)?;
            if names_any(&sighting) {
                duids.insert(duid);
            }
        }
        let renamed = |device| {
            if absorbed.contains(&device) {
                survivor
            } else {
                device
            }
        };
        for duid in duids {
            let before = self.lock_sightings(txn, customer, &duid)?;
            let mut after = DuidRows::new();
            for ((sighting, lease), slots) in &before {
                let device = renamed(sighting.device);
                let reason = match sighting.reason {
                    Reason::Disagreement { holder } if renamed(holder) == device => continue,
                    Reason::Disagreement { holder } => Reason::Disagreement {
                        holder: renamed(holder),
                    },
                    other => other,
                };
                let sighting = Sighting {
                    device,
                    reason,
                    ..*sighting
                };
                add_slots(&mut after, (sighting, lease.clone()), *slots);
            }
            let after = Self::counting(after, now, &BTreeSet::new());
            self.replace_sightings(txn, (customer, &duid), &before, &after)?;
        }
        Ok(())
    }

    /// Deletes the rows whose last slot is too old to count at `now`.
    pub(super) fn expire_duid_sightings(&self, now: i64) -> Result<()> {
        let oldest = now.saturating_sub(SIGHTING_AGE);
        self.delete_where(&self.duid_sightings, |_, value| {
            Ok(super::super::deserialize::<Slots>(value)?.last < oldest)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Uuid = Uuid::from_u128(1);
    const B: Uuid = Uuid::from_u128(2);
    const C: Uuid = Uuid::from_u128(3);
    const D: Uuid = Uuid::from_u128(4);
    const CLIENT: Reason = Reason::Client;
    const SHOWN: Reason = Reason::Shown;
    /// Seen during a lease of [`A`].
    const SEEN: Reason = Reason::Disagreement { holder: A };

    fn lease(n: i64) -> LeaseId {
        LeaseId {
            site: "site".to_string(),
            ip: "fd00::1".parse().unwrap(),
            iaid: 1,
            start: n,
        }
    }

    fn sighting(device: Uuid, reason: Reason, mac: u8, shared: bool) -> Sighting {
        Sighting {
            device,
            reason,
            mac: Some([2, 0, 0, 0, 0, mac]),
            shared,
        }
    }

    /// Returns a row of the MAC 1, which is not shared, seen in `slots`.
    fn row(device: Uuid, reason: Reason, n: i64, slots: &[i64]) -> ((Sighting, LeaseId), Slots) {
        ((sighting(device, reason, 1, false), lease(n)), of(slots))
    }

    fn of(slots: &[i64]) -> Slots {
        let mut all = slots.iter();
        let mut found = Slots::of(*all.next().unwrap());
        all.for_each(|slot| found.add(*slot));
        found
    }

    fn pairs(rows: &[((Sighting, LeaseId), Slots)]) -> Vec<[Uuid; 2]> {
        let rows: DuidRows = rows.iter().cloned().collect();
        assert_eq!(rows.len(), rows.keys().count());
        pairs_of(&rows)
            .into_iter()
            .map(DevicePair::devices)
            .collect()
    }

    #[test]
    fn the_last_two_different_slots_are_kept_in_any_order() {
        for slots in [[1, 2, 3, 3], [3, 2, 1, 3], [2, 3, 1, 2], [3, 1, 3, 2]] {
            assert_eq!(of(&slots).iter().collect::<Vec<_>>(), [2, 3], "{slots:?}");
        }
        assert_eq!(of(&[5, 5]), Slots::of(5));
        let both = of(&[2, 3]);
        assert_eq!(both.filtered(|slot| slot > 2), Some(Slots::of(3)));
        assert_eq!(both.filtered(|slot| slot < 3), Some(Slots::of(2)));
        assert_eq!(both.filtered(|_| true), Some(both));
        assert_eq!(both.filtered(|_| false), None);
    }

    #[test]
    fn a_key_gives_back_its_parts_and_starts_with_its_duid() {
        let duid = [0, 4, 0, 1, 255];
        for (reason, mac, shared) in [
            (CLIENT, None, false),
            (SEEN, Some([0, 1, 2, 3, 4, 5]), true),
            (SHOWN, Some([0; 6]), false),
        ] {
            let sighting = Sighting {
                device: B,
                reason,
                mac,
                shared,
            };
            let row = (sighting, lease(-7));
            let key = sighting_key(9, &duid, &row);
            let (found, decoded) = decode_sighting_key(&key).unwrap();
            assert!(found == duid && decoded == row);
            assert!(key.starts_with(&duid_prefix(9, &duid)));
            // One DUID that starts with another has none of its rows.
            assert!(!key.starts_with(&duid_prefix(9, &duid[..2])));
        }
    }

    #[test]
    fn a_disagreement_pairs_with_two_slots_of_one_lease() {
        assert_eq!(pairs(&[row(B, SEEN, 1, &[5])]), Vec::<[Uuid; 2]>::new());
        assert_eq!(pairs(&[row(B, SEEN, 1, &[5, 6])]), [[A, B]]);
        // Not split over leases, nor over the devices of the lease.
        let other = Reason::Disagreement { holder: C };
        for second in [row(B, SEEN, 2, &[6]), row(B, other, 1, &[6])] {
            assert_eq!(pairs(&[row(B, SEEN, 1, &[5]), second]).len(), 0);
        }
        // Over MACs, unless one is shared.
        for (shared, expected) in [(false, 1), (true, 0)] {
            for slot in [5, 6] {
                let second = ((sighting(B, SEEN, 2, shared), lease(1)), Slots::of(slot));
                let found = pairs(&[row(B, SEEN, 1, &[5]), second]).len();
                let expected = if slot == 5 { 0 } else { expected };
                assert_eq!(found, expected, "{shared} {slot}");
            }
        }
    }

    #[test]
    fn step_3_pairs_devices_of_different_leases() {
        let one = row(A, SHOWN, 1, &[5]);
        assert_eq!(pairs(&[one.clone(), row(B, SHOWN, 2, &[9])]), [[A, B]]);
        assert_eq!(pairs(&[one.clone(), row(B, SHOWN, 1, &[9])]).len(), 0);
        // One of the two in both leases is enough.
        let again = row(A, SHOWN, 2, &[9]);
        let both = [one.clone(), again, row(B, SHOWN, 1, &[9])];
        assert_eq!(pairs(&both), [[A, B]]);
        // Neither a shared MAC nor another reason counts.
        let shared = ((sighting(B, SHOWN, 2, true), lease(2)), Slots::of(9));
        assert_eq!(pairs(&[one.clone(), shared]).len(), 0);
        for reason in [CLIENT, SEEN] {
            assert_eq!(pairs(&[one.clone(), row(B, reason, 2, &[9])]).len(), 0);
        }
    }

    #[test]
    fn a_duid_of_four_devices_pairs_none() {
        let three = [
            row(A, CLIENT, 1, &[1]),
            row(B, SEEN, 1, &[5, 6]),
            row(C, SHOWN, 2, &[9]),
        ];
        assert_eq!(pairs(&three), [[A, B]]);
        for reason in [CLIENT, SHOWN, SEEN] {
            let mut four = three.to_vec();
            four.push(row(D, reason, 1, &[7]));
            // A single slot of a disagreement connects none.
            assert_eq!(pairs(&four).is_empty(), reason != SEEN);
        }
        let mut four = three.to_vec();
        four.push(((sighting(D, SEEN, 4, true), lease(1)), of(&[7, 8])));
        assert_eq!(pairs(&four).len(), 0, "by a shared MAC");
    }

    #[test]
    fn the_leases_of_a_sighting_are_limited() {
        let limited = |rows: Vec<((Sighting, LeaseId), Slots)>, recorded: &[i64]| -> Vec<i64> {
            let mut rows: DuidRows = rows.into_iter().collect();
            let recorded = recorded
                .iter()
                .map(|n| (sighting(B, SEEN, 1, false), lease(*n)))
                .collect();
            limit(&mut rows, &recorded);
            rows.keys().map(|(_, lease)| lease.start).collect()
        };
        // The one with two slots stays though it is the oldest, and then the latest.
        let mut rows = vec![row(B, SEEN, 0, &[0, 1])];
        rows.extend((1..300).map(|n| row(B, SEEN, n, &[10 * n])));
        let expected: Vec<i64> = [0].into_iter().chain(293..300).collect();
        assert_eq!(limited(rows.clone(), &[]), expected);
        // What was just recorded stays before all others.
        let expected: Vec<i64> = [0, 5].into_iter().chain(294..300).collect();
        assert_eq!(limited(rows, &[5]), expected);
        // Two slots by two MACs count for both rows.
        let mut rows: Vec<_> = (1..=8).map(|n| row(B, SEEN, n, &[10 * n])).collect();
        rows.push(row(B, SEEN, 0, &[0]));
        rows.push(((sighting(B, SEEN, 2, false), lease(0)), Slots::of(1)));
        assert_eq!(limited(rows, &[]), [0, 2, 3, 4, 5, 6, 7, 8, 0]);
        // Those of a shared MAC push out no other.
        let mut rows: Vec<_> = (1..=9)
            .map(|n| ((sighting(B, SHOWN, 1, true), lease(n)), Slots::of(n)))
            .collect();
        rows.push(row(B, SHOWN, 0, &[0]));
        assert_eq!(limited(rows, &[]), [0, 2, 3, 4, 5, 6, 7, 8, 9]);
    }

    #[test]
    fn the_devices_of_a_duid_are_limited() {
        let device = |n: u128| Uuid::from_u128(n + 10);
        let limited = |rows: Vec<((Sighting, LeaseId), Slots)>, recorded: Option<u128>| {
            let recorded = recorded
                .iter()
                .map(|n| (sighting(device(*n), SEEN, 1, false), lease(1)))
                .collect();
            let mut rows: DuidRows = rows.into_iter().collect();
            limit(&mut rows, &recorded);
            rows.keys()
                .map(|(sighting, _)| sighting.device.as_u128() - 10)
                .collect::<BTreeSet<u128>>()
        };
        // Sixteen of a single slot push out no connected one, however old.
        let mut rows: Vec<_> = (1..=16)
            .map(|n| row(device(n), SEEN, 1, &[100 + i64::try_from(n).unwrap()]))
            .collect();
        rows.push(row(device(0), CLIENT, 1, &[1]));
        let expected: BTreeSet<u128> = [0].into_iter().chain(2..=16).collect();
        assert_eq!(limited(rows.clone(), None), expected);
        // But what was just recorded stays.
        let expected: BTreeSet<u128> = [0, 1].into_iter().chain(3..=16).collect();
        assert_eq!(limited(rows, Some(1)), expected);
        let mut rows: Vec<_> = (0..16)
            .map(|n| row(device(n), CLIENT, 1, &[i64::try_from(n).unwrap()]))
            .collect();
        rows.push(row(device(16), SEEN, 1, &[0]));
        assert_eq!(limited(rows.clone(), None), (0..16).collect());
        assert_eq!(limited(rows, Some(16)), (1..=16).collect());
    }
}
