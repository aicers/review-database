//! What a customer keeps of a sensor it loses.
//!
//! A customer loses a sensor by a write of a node that gives the name to another
//! customer, or closes it. From then on the cursors, the last record time and the
//! pending observations of the sensor decide nothing for it: they are another
//! customer's, or nobody's. What it keeps is written in the transaction of that
//! write, before the state starts anew:
//!
//! - **Gaps.** Its gaps stay, up to the time of the loss. What the sensor had not
//!   delivered by then is never delivered, so it becomes a gap as well: from the
//!   sensor's compared time to the time of the loss, for each gap kind that
//!   counted. An answer for that time so stays an evidence gap if it was one. Of a
//!   sensor that was quiet it is only what it decided: such a gap can name the
//!   sites it counts at.
//! - **The departure**, the time in which the customer had the sensor and its last
//!   record time at the end, and whether that was recent. A quiet sensor decides at
//!   a site only if no other sensor is recent or has a later record. Were the lost
//!   one forgotten, a quiet one that decided nothing until then would turn the
//!   answers for all the time since it fell silent into evidence gaps.
//!
//! Its cut slots are left alone: each names the customer it was stored for, which
//! alone reads it (see `cut_slot`).
//!
//! A removal of the node is no loss, and the customer can add it again. But a sensor
//! that no site lists is known by its node alone, so the state keeps the time of the
//! removal. The sensor counts until then, and if it is lost later, that is where what
//! it had not delivered ends.

use std::{collections::BTreeSet, ops::Range};

use anyhow::Result;
use review_protocol::types::DaiObservationKind;
use rocksdb::IteratorMode;
use serde::{Deserialize, Serialize};

use super::{
    Dai, DaiRead, KINDS, KeyReader, KeyWriter, Map, RawRow, SensorState, Snapshot, Txn,
    customer_key,
    observation::{GapRow, gap_key, subtract},
    sensor_key,
    view::{CustomerView, SensorCollection, gap_kinds, is_recent},
};
use crate::{
    EXCLUSIVE,
    tables::sensor_customer::{LostSensor, SensorHost},
};

/// The stored value of a `dai sensor departures` row.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct DepartureRow {
    /// Since when the customer had the sensor.
    since: i64,
    /// The last received record time of the sensor when it was lost.
    last_record_time: i64,
    /// Whether the sensor was recent when it was lost; see [`is_recent`].
    was_recent: bool,
}

/// A time in which a customer had a sensor that it lost at its end.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Departure {
    pub(super) sensor: String,
    /// The start of the time, included.
    pub(super) since: i64,
    /// The end of the time, excluded.
    pub(super) until: i64,
    /// The last received record time of the sensor at the end.
    last_record_time: i64,
    /// Whether the sensor was recent when it was lost, which can be after the end.
    was_recent: bool,
}

impl Departure {
    /// Returns whether the lost sensor goes before one that is quiet at `now` and
    /// has the last received record time `last`, so that this one decides nothing.
    ///
    /// It does if its record is later, and also, if it was recent, while `last` is
    /// ahead of `now`: a recent sensor goes before every quiet one, and a time
    /// ahead tells of no more recent record.
    pub(super) fn precedes(&self, last: Option<i64>, now: i64) -> bool {
        Some(self.last_record_time) > last
            || (self.was_recent && last.is_some_and(|last| last > now))
    }
}

fn departure_key(customer: u32, sensor: &str, until: i64) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .str(sensor)
        .i64(until)
        .finish()
}

/// Decodes the key of a `dai sensor departures` row into its customer, sensor and
/// end.
pub(super) fn decode_departure_key(key: &[u8]) -> Result<(u32, String, i64)> {
    let mut reader = KeyReader::new(key);
    let customer = reader.u32()?;
    let sensor = reader.str()?;
    let until = reader.i64()?;
    reader.finish()?;
    Ok((customer, sensor, until))
}

/// Reads the values of a transaction for update, so that its commit conflicts
/// with any write of one of them meanwhile.
struct ForUpdate<'a, 'd>(&'a Txn<'d>);

impl DaiRead for ForUpdate<'_, '_> {
    fn iter_rows<'s>(
        &'s self,
        map: &Map<'_>,
        opts: rocksdb::ReadOptions,
        mode: IteratorMode,
    ) -> Box<dyn Iterator<Item = Result<RawRow, rocksdb::Error>> + 's> {
        self.0.iter_rows(map, opts, mode)
    }

    fn value(&self, map: &Map<'_>, key: &[u8]) -> Result<Option<Vec<u8>>, rocksdb::Error> {
        self.0.get_for_update_cf(map.cf, key, EXCLUSIVE)
    }
}

impl Dai<'_> {
    /// Stores, within `txn`, the transaction of the node write by which a customer
    /// loses the sensor `lost`, what the customer keeps of it.
    ///
    /// It reads the state of the sensor, so it comes before that starts anew, and
    /// goes through no observation.
    pub(in crate::tables) fn keep_gaps_of_lost_sensor(
        &self,
        txn: &Txn<'_>,
        lost: &LostSensor,
    ) -> Result<()> {
        let (customer, sensor) = (lost.customer_id, lost.name.as_str());
        // A send that finishes writes the state, so writing it here makes one
        // that commits after this conflict, and it finds the sensor lost.
        let state = Self::get_row::<SensorState>(txn, &self.sensor_state, &sensor_key(sensor))?;
        if let Some(state) = state {
            self.put_sensor_state(txn, sensor, &state)?;
        }
        let settings = self.stored_settings(txn, customer)?.unwrap_or_default();
        // The write is not committed, so this is the state right before it.
        let snapshot = self.db.snapshot();
        let names = self
            .nodes()?
            .readable_sensor_names_with_storage_in_snapshot(&snapshot, customer)?;
        let view = self.customer_view_with(&snapshot, customer, names)?;
        // A storage sensor is none that counts, nor is one that nothing tells of:
        // no node gives it, no site lists it, and no removal is known.
        let counts = view.has_sensor(sensor);
        // The customer may have known the sensor only by channels that left, or by a
        // node that was removed.
        let end = view
            .known_until(sensor)
            .map_or(lost.time, |until| until.min(lost.time));

        let mut missing = Vec::new();
        let mut counted = Vec::new();
        if settings.device_account_identification && counts {
            let gap_kinds = gap_kinds(&settings);
            let collection = self.collection(&ForUpdate(txn), sensor, &settings, &gap_kinds)?;
            if let Some(last_record_time) = collection.last_record_time
                && lost.since < end
            {
                let row = DepartureRow {
                    since: lost.since,
                    last_record_time,
                    was_recent: is_recent(Some(last_record_time), lost.time),
                };
                let key = departure_key(customer, sensor, end);
                Self::put_row(txn, &self.sensor_departures, &key, &row)?;
            }
            missing = self.missing_of(&snapshot, &view, lost, &collection, end)?;
            counted = collection.counted_kinds(&gap_kinds);
        }

        for kind in KINDS {
            let scanned = self.gaps_in(txn, customer, sensor, kind)?;
            let mut stored = self.gaps_for_update(txn, customer, sensor, kind, &scanned)?;
            // Those of a time before are complete.
            stored.retain(|(start, _)| *start >= lost.since);
            // One that doesn't count makes no gap, and this would bring its old ones
            // back.
            let kept: Vec<(i64, i64)> = if counts {
                stored
                    .iter()
                    .map(|(start, stored_end)| (*start, end.min(*stored_end)))
                    .collect()
            } else {
                Vec::new()
            };
            let missing = if counted.contains(&kind) {
                missing.as_slice()
            } else {
                &[]
            };
            let gaps = with_missing(kept, missing);
            if gaps
                .iter()
                .map(|(start, row)| (*start, row.end))
                .eq(stored.iter().copied())
            {
                continue;
            }
            for (start, _) in &stored {
                let key = gap_key(customer, sensor, kind, *start);
                Self::delete_row(txn, &self.sensor_gaps, &key)?;
            }
            for (start, row) in &gaps {
                let key = gap_key(customer, sensor, kind, *start);
                Self::put_row(txn, &self.sensor_gaps, &key, row)?;
            }
        }
        Ok(())
    }

    /// Closes times in saved losses without recording a second loss. A bounded
    /// range leaves a later node's use of a name alone.
    pub(in crate::tables) fn close_sensor_loss_times(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        sensor: &str,
        closed: &Range<i64>,
    ) -> Result<()> {
        if closed.is_empty() {
            return Ok(());
        }
        for kind in KINDS {
            let scanned = self.gaps_in(txn, customer, sensor, kind)?;
            for (start, end) in self.gaps_for_update(txn, customer, sensor, kind, &scanned)? {
                if end <= closed.start || start >= closed.end {
                    continue;
                }
                let key = gap_key(customer, sensor, kind, start);
                let Some(mut row) = Self::get_row::<GapRow>(txn, &self.sensor_gaps, &key)? else {
                    continue;
                };
                Self::delete_row(txn, &self.sensor_gaps, &key)?;
                for (from, to) in subtract(&[(start, end)], closed.start, closed.end) {
                    row.end = to;
                    Self::put_row(
                        txn,
                        &self.sensor_gaps,
                        &gap_key(customer, sensor, kind, from),
                        &row,
                    )?;
                }
            }
        }
        for (key, _) in Self::scan(&self.sensor_departures, txn, &customer_key(customer))? {
            let (_, name, until) = decode_departure_key(&key)?;
            if name != sensor || until <= closed.start {
                continue;
            }
            let Some(row) = Self::get_row::<DepartureRow>(txn, &self.sensor_departures, &key)?
            else {
                continue;
            };
            if row.since >= closed.end {
                continue;
            }
            Self::delete_row(txn, &self.sensor_departures, &key)?;
            for (from, to) in subtract(&[(row.since, until)], closed.start, closed.end) {
                let kept = DepartureRow { since: from, ..row };
                Self::put_row(
                    txn,
                    &self.sensor_departures,
                    &departure_key(customer, sensor, to),
                    &kept,
                )?;
            }
        }
        Ok(())
    }

    /// Notes, within `txn`, the transaction of the node write after which no node
    /// gives the sensor name of `host` any more, the time `now` of the write in the
    /// state of the sensor, if it has one.
    pub(in crate::tables) fn note_sensor_removal(
        &self,
        txn: &Txn<'_>,
        host: &SensorHost,
        now: impl FnOnce() -> Result<i64>,
    ) -> Result<()> {
        let sensor = host.name.as_str();
        let state: Option<SensorState> =
            Self::value_in(&ForUpdate(txn), &self.sensor_state, &sensor_key(sensor))?;
        let Some(mut state) = state else {
            return Ok(());
        };
        // The write is not committed, so this is the role right before it.
        let is_storage = self
            .nodes()?
            .readable_sensor_names_with_storage_in_snapshot(&self.db.snapshot(), host.customer_id)?
            .storage
            .contains(sensor);
        state.removed = if is_storage { None } else { Some(now()?) };
        self.put_sensor_state(txn, sensor, &state)
    }

    /// Takes, within `txn`, the transaction of the node write from which on a node
    /// gives `sensor` again, the time of the last removal out of its state.
    pub(in crate::tables) fn forget_sensor_removal(
        &self,
        txn: &Txn<'_>,
        sensor: &str,
    ) -> Result<()> {
        let state: Option<SensorState> =
            Self::value_in(&ForUpdate(txn), &self.sensor_state, &sensor_key(sensor))?;
        if let Some(mut state) = state.filter(|state| state.removed.is_some()) {
            state.removed = None;
            self.put_sensor_state(txn, sensor, &state)?;
        }
        Ok(())
    }

    /// Returns what `lost`, whose state is `collection`, had not delivered to the
    /// customer of `view` by `end`, where that makes an answer an evidence gap: the
    /// ranges, in order and disjoint, each with the sites it does so at.
    fn missing_of(
        &self,
        snapshot: &Snapshot<'_>,
        view: &CustomerView,
        lost: &LostSensor,
        collection: &SensorCollection,
        end: i64,
    ) -> Result<Vec<(i64, GapRow)>> {
        let Some((compared, _)) = collection.compared else {
            return Ok(Vec::new());
        };
        // The answer at the compared time itself is no evidence gap.
        let start = compared.saturating_add(1).max(lost.since);
        if start >= end {
            return Ok(Vec::new());
        }
        let last_record_time = collection.last_record_time;
        if is_recent(last_record_time, lost.time) {
            return Ok(vec![(start, GapRow::everywhere(end))]);
        }

        // A quiet sensor decides nothing at a site while another one there is not, or
        // has a later record, be it one the customer has or one it lost before.
        let mut later = BTreeSet::new();
        for other in view.sensors().filter(|other| *other != lost.name) {
            let state: Option<SensorState> =
                Self::value_in(snapshot, &self.sensor_state, &sensor_key(other))?;
            let record = state.and_then(|state| state.last_record_time);
            if record > last_record_time || is_recent(record, lost.time) {
                later.insert(other);
            }
        }
        let decides = |site: &str, time: i64| {
            !view
                .sensors_in(site, time)
                .any(|other| later.contains(other))
                && !view.departures.iter().any(|departure| {
                    departure.precedes(last_record_time, lost.time)
                        && view.had_in_site(departure, site, time)
                })
        };
        let mut missing: Vec<(i64, GapRow)> = Vec::new();
        let mut from = start;
        for to in view.changes_between(start, end).into_iter().chain([end]) {
            // Nothing about the sites changes within `[from, to)`.
            let sites = view
                .sites_during(&lost.name, from, from)
                .unwrap_or_default();
            let own: BTreeSet<String> = sites
                .iter()
                .filter(|site| decides(site, from))
                .map(ToString::to_string)
                .collect();
            if !own.is_empty() {
                let sites = (own.len() < sites.len()).then_some(own);
                match missing.last_mut() {
                    Some((_, row)) if row.end == from && row.sites == sites => row.end = to,
                    _ => missing.push((from, GapRow { end: to, sites })),
                }
            }
            from = to;
        }
        Ok(missing)
    }

    /// Returns the departures of the customer as `snapshot` holds them, in the
    /// order of their end.
    pub(super) fn departures_in(
        &self,
        snapshot: &Snapshot<'_, impl rocksdb::DBAccess>,
        customer: u32,
    ) -> Result<Vec<Departure>> {
        let mut departures =
            Self::scan(&self.sensor_departures, snapshot, &customer_key(customer))?
                .into_iter()
                .map(|(key, value)| {
                    let (_, sensor, until) = decode_departure_key(&key)?;
                    let row: DepartureRow = super::super::deserialize(&value)?;
                    Ok(Departure {
                        sensor,
                        since: row.since,
                        until,
                        last_record_time: row.last_record_time,
                        was_recent: row.was_recent,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
        departures.sort_unstable_by_key(|departure| departure.until);
        Ok(departures)
    }

    /// Deletes the gaps and the departures of the customer, of whatever sensor.
    pub(super) fn delete_sensor_gap_rows(&self, customer: u32) -> Result<()> {
        let prefix = customer_key(customer);
        self.delete_prefix(&self.sensor_gaps, &prefix)?;
        self.delete_prefix(&self.sensor_departures, &prefix)
    }
}

impl SensorCollection {
    /// Returns those of `gap_kinds` whose first send has finished.
    fn counted_kinds(&self, gap_kinds: &[DaiObservationKind]) -> Vec<DaiObservationKind> {
        self.cursors
            .iter()
            .map(|(kind, _)| *kind)
            .filter(|kind| gap_kinds.contains(kind) && !self.unsent.contains(kind))
            .collect()
    }
}

/// Returns the gaps `kept` with `missing`, each with its start.
///
/// Those that count at every site are joined where they touch or overlap. One that
/// names sites is only what they leave, so no two gaps overlap. A kept gap that ends
/// at the compared time stays apart from what is missing right after it: neither
/// contains that time, whose answer is no evidence gap.
fn with_missing(mut kept: Vec<(i64, i64)>, missing: &[(i64, GapRow)]) -> Vec<(i64, GapRow)> {
    for (start, row) in missing.iter().filter(|(_, row)| row.sites.is_none()) {
        kept.push((*start, row.end));
    }
    let kept = joined(kept);
    let mut gaps: Vec<(i64, GapRow)> = kept
        .iter()
        .map(|(start, end)| (*start, GapRow::everywhere(*end)))
        .collect();
    for (start, row) in missing.iter().filter(|(_, row)| row.sites.is_some()) {
        let left = kept
            .iter()
            .fold(vec![(*start, row.end)], |left, (start, end)| {
                subtract(&left, *start, *end)
            });
        gaps.extend(left.into_iter().map(|(start, end)| {
            let sites = row.sites.clone();
            (start, GapRow { end, sites })
        }));
    }
    gaps.sort_unstable_by_key(|(start, _)| *start);
    gaps
}

/// Returns the ranges `ranges`, those that touch or overlap joined and the empty
/// ones left out, in order.
fn joined(mut ranges: Vec<(i64, i64)>) -> Vec<(i64, i64)> {
    ranges.retain(|(start, end)| start < end);
    ranges.sort_unstable();
    let mut joined: Vec<(i64, i64)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        match joined.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => joined.push((start, end)),
        }
    }
    joined
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_that_touch_or_overlap_are_joined() {
        assert_eq!(joined(Vec::new()), []);
        assert_eq!(joined(vec![(3, 3), (5, 4)]), []);
        assert_eq!(joined(vec![(4, 6), (0, 2), (2, 3)]), [(0, 3), (4, 6)]);
        assert_eq!(joined(vec![(0, 9), (2, 3), (8, 10)]), [(0, 10)]);
    }

    #[test]
    fn what_is_missing_is_joined_with_what_is_kept() {
        let all = GapRow::everywhere;
        let east = |end| GapRow {
            end,
            sites: Some(BTreeSet::from(["east".to_string()])),
        };
        assert_eq!(with_missing(Vec::new(), &[]), []);
        // Apart, also if only by the compared time 4, touching, and overlapping.
        for end in [3, 4] {
            assert_eq!(
                with_missing(vec![(0, end)], &[(5, all(9))]),
                [(0, all(end)), (5, all(9))]
            );
        }
        for end in [5, 7] {
            assert_eq!(with_missing(vec![(0, end)], &[(5, all(9))]), [(0, all(9))]);
        }
        // One that names a site fills only what the others leave.
        assert_eq!(
            with_missing(vec![(0, 3), (5, 7)], &[(2, east(9))]),
            [(0, all(3)), (3, east(5)), (5, all(7)), (7, east(9))]
        );
        assert_eq!(
            with_missing(Vec::new(), &[(2, east(6)), (6, all(9))]),
            [(2, east(6)), (6, all(9))]
        );
    }
}
