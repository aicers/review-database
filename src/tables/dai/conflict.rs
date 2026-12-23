//! The identifier conflicts of device identification (DAI): the devices
//! that claimed one machine account, or whose endpoints have one hardware
//! identifier, and what an operator made of it.
//!
//! A `dai conflicts` row has the key of the identifier's row in `dai device
//! identifiers`, and an id of its own, by which operators and the change
//! feed name it. Every write of a row reads it for update first or deletes
//! its key, so two writers of one conflict have the result of one after the
//! other. A lookup by id scans the customer's rows, which are few.
//!
//! An observation creates a row, adds a device to it or widens its times
//! ([`Dai::record_conflict`]), and so does the report of an endpoint (see
//! `endpoint`). A merge renames its devices and deletes a row left with one
//! ([`Dai::merge_conflicts`]). An operator decision about who holds the
//! identifier deletes the row ([`Dai::delete_conflict`]), and so does
//! retention, the customer's history period after its last time.
//!
//! A conflict over a machine account names at least two devices. One over a
//! hardware identifier names the devices the endpoints sharing it are on,
//! which is one device if an operator put them together.
//!
//! An earlier form of the row held only the devices and the times. A row
//! stored in it is not converted, and reading it is an error.

use std::{cmp::Reverse, collections::BTreeSet};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Clock, Dai, DaiDeviceError, DaiFeedDevice, DaiIdentifier, DaiPage, DaiPageRequest, Snapshot,
    Txn,
    change_feed::{FeedChange, FeedReader},
    customer_key,
    device::{Identifier, decode_identifier_key, identifier_key},
    device_read::page,
};

/// The version of a new conflict.
const FIRST_VERSION: u64 = 1;

/// What an operator made of an identifier conflict.
///
/// It is stored by position: adding a state is possible only at the end, and
/// none can be removed or moved.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub enum DaiConflictState {
    /// Nobody has looked at it, or a device joined it since.
    Open,
    /// An operator saw it and considers it a real conflict.
    Acknowledged,
    /// An operator considers its cause normal. It lowers no certainty.
    Dismissed,
}

/// An identifier in dispute: a machine account several devices claimed, or a
/// hardware identifier of endpoints that are not one machine.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiConflict {
    /// A random UUID v4. A conflict over the same account that arises after
    /// this one was deleted has another.
    pub id: Uuid,
    /// Raised by each change of the devices or the state, and only then.
    pub version: u64,
    pub identifier: DaiIdentifier,
    /// The holder of the identifier and every device that claimed it, as
    /// they are when the conflict is read, ordered by the ids stored. For a
    /// hardware identifier, the devices of the endpoints that share it: only
    /// one if an operator put two of them on one device.
    pub devices: Vec<DaiFeedDevice>,
    /// The earliest time an observation of the conflict was seen.
    pub first_seen: i64,
    /// The latest time an observation of the conflict was seen.
    pub last_seen: i64,
    pub state: DaiConflictState,
    /// When the state was last set: by an operator, or by the application of
    /// an observation that created the conflict or added a device to it.
    pub state_time: i64,
}

impl DaiConflict {
    /// Returns the conflict's position in the list, to page from.
    #[must_use]
    pub fn key(&self) -> DaiConflictKey {
        DaiConflictKey {
            last_seen: self.last_seen,
            id: self.id,
        }
    }
}

/// The position of a conflict in the list, which it orders: the latest last
/// time first, then the id.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaiConflictKey {
    pub last_seen: i64,
    pub id: Uuid,
}

impl Ord for DaiConflictKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (Reverse(self.last_seen), self.id).cmp(&(Reverse(other.last_seen), other.id))
    }
}

impl PartialOrd for DaiConflictKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// The stored value of a `dai conflicts` row, keyed like the `dai device
/// identifiers` row of the identifier.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct ConflictRow {
    /// The devices involved: the holder of the identifier and every device
    /// that claimed it, or, for a hardware identifier, the devices of the
    /// endpoints that share it. A merge renames them, so each has a `dai
    /// devices` row.
    pub(super) devices: BTreeSet<Uuid>,
    pub(super) first: i64,
    pub(super) last: i64,
    pub(super) id: Uuid,
    /// Raised by each change of `devices` or `state`, and only then.
    pub(super) version: u64,
    pub(super) state: DaiConflictState,
    /// When `state` was last set.
    pub(super) state_time: i64,
}

impl ConflictRow {
    /// Returns whether the conflict lowers the certainty of the answers
    /// naming the holder of its identifier.
    pub(super) fn lowers_certainty(&self) -> bool {
        self.state != DaiConflictState::Dismissed
    }

    fn raise_version(&mut self) {
        self.version = self.version.wrapping_add(1);
    }
}

impl Dai<'_> {
    /// Records within `txn`, at `now`, that the second device of `devices`
    /// claimed `id`, which the first holds, in an observation seen from the
    /// first to the second time of `seen`; or, for a hardware identifier, that
    /// endpoints of the two share it, where the two can be the same device.
    ///
    /// Creates an open conflict, or widens the times of the stored one. If
    /// that lacks one of the devices, it is added and the conflict is open
    /// again. Returns the change for the customer's change feed if it created
    /// the conflict or added a device.
    pub(super) fn record_conflict(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        id: &Identifier,
        devices: [Uuid; 2],
        seen: (i64, i64),
        now: i64,
    ) -> Result<Option<FeedChange>> {
        let (first, last) = seen;
        let key = identifier_key(customer, id);
        let stored: Option<ConflictRow> = Self::get_row(txn, &self.conflicts, &key)?;
        let mut row = match &stored {
            Some(stored) => stored.clone(),
            None => ConflictRow {
                devices: BTreeSet::new(),
                first,
                last,
                id: uuid::Builder::from_random_bytes(rand::random()).into_uuid(),
                version: FIRST_VERSION,
                state: DaiConflictState::Open,
                state_time: now,
            },
        };
        let mut joined = false;
        for device in devices {
            if row.devices.insert(device) {
                // A merge re-points the devices of every conflict naming an
                // absorbed device, found by an untracked scan.
                self.lock_device(txn, customer, device)?;
                joined = true;
            }
        }
        if joined && stored.is_some() {
            row.state = DaiConflictState::Open;
            row.state_time = now;
            row.raise_version();
        }
        row.first = row.first.min(first);
        row.last = row.last.max(last);
        if stored.as_ref() != Some(&row) {
            Self::put_row(txn, &self.conflicts, &key, &row)?;
        }
        Ok(joined.then_some(FeedChange::ConflictOpened {
            conflict: row.id,
            identifier_kind: id.kind,
            devices: row.devices,
        }))
    }

    /// Deletes the conflict over `id`, if there is one, within `txn`.
    ///
    /// An observation recording a conflict over `id` meanwhile conflicts with
    /// `txn`, whether or not there was one.
    pub(super) fn delete_conflict(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        id: &Identifier,
    ) -> Result<()> {
        Self::delete_row(txn, &self.conflicts, &identifier_key(customer, id))
    }

    /// Makes every conflict naming a device of `absorbed` name `survivor`
    /// instead within `txn`, and deletes those left with one device, except
    /// one that named only one before.
    ///
    /// The caller has read the row of each of the devices for update, which
    /// an observation adding one of them to a conflict writes.
    pub(super) fn merge_conflicts(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        absorbed: &BTreeSet<Uuid>,
        survivor: Uuid,
    ) -> Result<()> {
        let named = |row: &ConflictRow| !row.devices.is_disjoint(absorbed);
        for (key, value) in Self::scan(&self.conflicts, txn, &customer_key(customer))? {
            if !named(&super::super::deserialize(&value)?) {
                continue;
            }
            let Some(mut row) =
                Self::get_row::<ConflictRow>(txn, &self.conflicts, &key)?.filter(|row| named(row))
            else {
                continue;
            };
            // A conflict that named one device already, that of two endpoints
            // of it an operator put together, still tells of them.
            let named_one = row.devices.len() == 1;
            row.devices.retain(|device| !absorbed.contains(device));
            row.devices.insert(survivor);
            if named_one || row.devices.len() > 1 {
                row.raise_version();
                Self::put_row(txn, &self.conflicts, &key, &row)?;
            } else {
                Self::delete_row(txn, &self.conflicts, &key)?;
            }
        }
        Ok(())
    }

    /// Sets the state of the conflict `conflict`, whose version the caller
    /// takes for `expected_version`, at the time `clock` gives, as
    /// [`Store::set_dai_conflict_state`](crate::Store::set_dai_conflict_state)
    /// describes, and returns the conflict's version afterwards.
    pub(crate) fn set_conflict_state(
        &self,
        customer: u32,
        conflict: Uuid,
        expected_version: u64,
        state: DaiConflictState,
        clock: &dyn Clock,
    ) -> Result<u64> {
        self.write_operation(|txn| {
            let now = clock.now()?;
            let (key, mut row) = self
                .conflict_in(txn, customer, conflict)?
                .ok_or(DaiDeviceError::UnknownConflict { conflict })?;
            if row.version != expected_version {
                return Err(DaiDeviceError::StaleConflictVersion {
                    stored: row.version,
                }
                .into());
            }
            if row.state != state {
                row.state = state;
                row.state_time = now;
                row.raise_version();
                Self::put_row(txn, &self.conflicts, &key, &row)?;
            }
            Ok(row.version)
        })
    }

    /// Returns the customer's conflict of the id `conflict` with its key,
    /// read for update within `txn`, or `None` if there is none.
    fn conflict_in(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        conflict: Uuid,
    ) -> Result<Option<(Box<[u8]>, ConflictRow)>> {
        for (key, value) in Self::scan(&self.conflicts, txn, &customer_key(customer))? {
            if super::super::deserialize::<ConflictRow>(&value)?.id != conflict {
                continue;
            }
            // It may have been deleted, and another recorded, since the scan.
            return Ok(Self::get_row::<ConflictRow>(txn, &self.conflicts, &key)?
                .filter(|row| row.id == conflict)
                .map(|row| (key, row)));
        }
        Ok(None)
    }

    /// Returns the page `request` selects of the customer's conflicts in one
    /// of `states`, or in any, at `now`, as
    /// [`Store::dai_conflicts`](crate::Store::dai_conflicts) describes.
    pub(crate) fn conflict_list(
        &self,
        customer: u32,
        states: Option<&[DaiConflictState]>,
        request: &DaiPageRequest<DaiConflictKey>,
        now: i64,
    ) -> Result<DaiPage<DaiConflict>> {
        let snapshot = self.db.snapshot();
        #[cfg(test)]
        super::unknown_fingerprints::run_after_read_snapshot_hook(self.db);
        let mut rows = Vec::new();
        for (key, value) in Self::scan(&self.conflicts, &snapshot, &customer_key(customer))? {
            let row: ConflictRow = super::super::deserialize(&value)?;
            if states.is_none_or(|states| states.contains(&row.state)) {
                let position = DaiConflictKey {
                    last_seen: row.last,
                    id: row.id,
                };
                rows.push((position, (key, row)));
            }
        }
        rows.sort_unstable_by_key(|(position, _)| *position);
        let selected = page(rows, request);
        // The devices are needed only for the rows returned on this page.
        let mut devices = FeedReader::new(self, &snapshot, customer, now);
        let rows = selected
            .rows
            .into_iter()
            .map(|(key, row)| {
                let (_, identifier) = decode_identifier_key(&key)?;
                Ok(DaiConflict {
                    id: row.id,
                    version: row.version,
                    identifier: DaiIdentifier::from(&identifier),
                    devices: devices.get_each_once(row.devices)?,
                    first_seen: row.first,
                    last_seen: row.last,
                    state: row.state,
                    state_time: row.state_time,
                })
            })
            .collect::<Result<_>>()?;
        Ok(DaiPage {
            rows,
            has_more: selected.has_more,
            total: selected.total,
        })
    }

    /// Returns the devices named in an open conflict of the customer, as
    /// `snapshot` holds them.
    pub(super) fn openly_conflicting_devices(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
    ) -> Result<BTreeSet<Uuid>> {
        let mut devices = BTreeSet::new();
        for (_, value) in Self::scan(&self.conflicts, snapshot, &customer_key(customer))? {
            let row: ConflictRow = super::super::deserialize(&value)?;
            if row.state == DaiConflictState::Open {
                devices.extend(row.devices);
            }
        }
        Ok(devices)
    }
}
