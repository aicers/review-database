//! *Cut slots*: slots of which an agent left observations out.
//!
//! An agent that reaches a limit sends a slot without some of its observations,
//! and says how many it left out in the metadata of the send. Such a send
//! completes the slot as any other. What it left out is kept beside it:
//!
//! - `dai cut slots`, keyed by (customer, sensor, kind, slot start), holds the
//!   numbers of a slot and the `counted_from` of the send they are from;
//! - `dai cut slot notices`, keyed by (customer, sensor, kind), holds when the
//!   change feed last got a change about one.
//!
//! The customer is the one the send was finished for, and nothing else tells whose
//! a row is: not who has the sensor now, nor what the sites list.
//!
//! # Several sends of a slot
//!
//! A later send of a slot adds its observations to what the earlier ones stored,
//! so the one that counted more of the slot, or left out less, tells what is
//! missing: that with the earlier `counted_from`, and of two with the same that
//! with the smaller `left_out` and then the smaller `left_out_one_device`. The
//! numbers of one send stay together, since the smaller of each apart could make
//! two incomplete sends look complete. A send that left nothing out leaves no
//! trace; it only deletes a row whose send counted no more of the slot.
//!
//! # Reads
//!
//! A kind of a sensor can have 288 cut slots a day. So a read finds the sensors and
//! kinds by seeking from one to the next, and then reads only the slots of the
//! times it is about.

use anyhow::{Context, Result};
use review_protocol::types::DaiObservationKind;
use rocksdb::{Direction, IteratorMode};
use serde::{Deserialize, Serialize};

use super::{
    Dai, DaiRead, FIVE_MINUTES, KeyReader, KeyWriter, ROWS_PER_TRANSACTION, Snapshot, Txn,
    change_feed::FeedChange,
    cursor::{DAY, pair_key},
    customer_key,
    host::{after_prefix, within},
    kind_number,
    retention::HistoryStarts,
    view::CustomerView,
};

/// The most entries [`DaiCollectionStatus::cut_slots`](crate::DaiCollectionStatus::cut_slots)
/// has.
pub const DAI_CUT_SLOTS_MAX_ENTRIES: usize = 200;
/// How long ago a slot the collection status lists started at most: 30 days.
const STATUS_AGE: i64 = 30 * DAY;
/// The time within which the change feed gets one change about the cut slots of a
/// sensor and kind: 24 hours.
const NOTICE_AGE: i64 = DAY;

/// Slots of a sensor and kind that follow each other without a break and of which
/// observations were left out, `[start, end)`, all of them with a `left_out` above 0,
/// or all with a `left_out` of 0.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiCutSlots {
    pub sensor: String,
    pub kind: DaiObservationKind,
    /// The start of the first slot.
    pub start: i64,
    /// The end of the last slot, excluded.
    pub end: i64,
    /// How many observations were left out of the slots because of a limit over many
    /// devices or a whole slot. It isn't known which devices they were about.
    pub left_out: u64,
    /// How many were left out only because one device had too many. Those of all
    /// other devices are complete as far as this number goes.
    pub left_out_one_device: u64,
}

/// The stored value of a `dai cut slots` row: the numbers of one send.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct CutSlotRow {
    pub(super) left_out: u64,
    pub(super) left_out_one_device: u64,
    pub(super) counted_from: i64,
}

impl CutSlotRow {
    fn is_cut(self) -> bool {
        self.left_out > 0 || self.left_out_one_device > 0
    }

    /// Returns what orders the sends of a slot: the first one is kept.
    fn rank(self) -> (i64, u64, u64) {
        (self.counted_from, self.left_out, self.left_out_one_device)
    }
}

/// Returns the first bytes of the keys of `dai cut slots` of the customer's
/// (`sensor`, `kind`), which are its key in `dai cut slot notices`.
pub(super) fn customer_pair_key(customer: u32, sensor: &str, kind: DaiObservationKind) -> Vec<u8> {
    [customer_key(customer), pair_key(sensor, kind)].concat()
}

pub(super) fn cut_slot_key(
    customer: u32,
    sensor: &str,
    kind: DaiObservationKind,
    slot_start: i64,
) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .str(sensor)
        .dai_kind(kind)
        .i64(slot_start)
        .finish()
}

/// Decodes the key of a `dai cut slots` row into its customer, sensor, kind and
/// slot start.
pub(super) fn decode_cut_slot_key(key: &[u8]) -> Result<(u32, String, DaiObservationKind, i64)> {
    let mut reader = KeyReader::new(key);
    let customer = reader.u32()?;
    let sensor = reader.str()?;
    let kind = reader.dai_kind()?;
    let slot_start = reader.i64()?;
    reader.finish()?;
    Ok((customer, sensor, kind, slot_start))
}

/// Adds the slot of (`sensor`, `kind`) starting at `start`, whose row is `row`, to
/// `runs`: to the last one if it follows that without a break and agrees with it in
/// whether `left_out` is above 0, else as a new one.
fn push_slot(
    runs: &mut Vec<DaiCutSlots>,
    (sensor, kind): (&str, DaiObservationKind),
    start: i64,
    row: CutSlotRow,
) {
    let end = start.saturating_add(FIVE_MINUTES);
    if let Some(last) = runs.last_mut()
        && last.end == start
        && last.kind == kind
        && last.sensor == sensor
        && (last.left_out > 0) == (row.left_out > 0)
    {
        last.end = end;
        last.left_out = last.left_out.saturating_add(row.left_out);
        last.left_out_one_device = last
            .left_out_one_device
            .saturating_add(row.left_out_one_device);
        return;
    }
    runs.push(DaiCutSlots {
        sensor: sensor.to_string(),
        kind,
        start,
        end,
        left_out: row.left_out,
        left_out_one_device: row.left_out_one_device,
    });
}

impl Dai<'_> {
    /// Records, within `txn`, the transaction that finishes a send at `now`, what the
    /// send left out of the slot starting at `slot_start` of the customer's (`sensor`,
    /// `kind`): `sent`, with both numbers 0 for nothing.
    pub(super) fn record_cut_slot(
        &self,
        txn: &Txn<'_>,
        (customer, sensor, kind): (u32, &str, DaiObservationKind),
        slot_start: i64,
        sent: CutSlotRow,
        now: i64,
    ) -> Result<()> {
        let key = cut_slot_key(customer, sensor, kind, slot_start);
        let stored: Option<CutSlotRow> = Self::get_row(txn, &self.cut_slots, &key)?;
        if !sent.is_cut() {
            if stored.is_some_and(|stored| sent.counted_from <= stored.counted_from) {
                Self::delete_row(txn, &self.cut_slots, &key)?;
            }
            return Ok(());
        }
        let row = stored
            .filter(|stored| stored.rank() <= sent.rank())
            .unwrap_or(sent);
        if stored != Some(row) {
            Self::put_row(txn, &self.cut_slots, &key, &row)?;
        }
        if row.left_out == 0 || stored.is_some_and(|stored| stored.left_out > 0) {
            return Ok(());
        }

        let key = customer_pair_key(customer, sensor, kind);
        // Sends can finish in another order than that of their times.
        let is_noticed = Self::get_row::<i64>(txn, &self.cut_slot_notices, &key)?
            .is_some_and(|last| now.saturating_sub(last).saturating_abs() < NOTICE_AGE);
        if is_noticed {
            return Ok(());
        }
        Self::put_row(txn, &self.cut_slot_notices, &key, &now)?;
        let change = FeedChange::ObservationsLeftOut {
            sensor: sensor.to_string(),
            kind: kind_number(kind),
            slot_start,
            left_out: row.left_out,
        };
        self.append_changes(txn, customer, now, slot_start, vec![change])
    }

    /// Returns the customers, sensors and kinds of the `dai cut slots` rows whose key
    /// starts with `prefix`, as `reader` sees them, in key order.
    ///
    /// It seeks past the slots of each, so it reads one row for each rather than every
    /// row.
    fn cut_slot_pairs(
        &self,
        reader: &impl DaiRead,
        prefix: &[u8],
    ) -> Result<Vec<(u32, String, DaiObservationKind)>> {
        let mut pairs = Vec::new();
        let mut from = Some(prefix.to_vec());
        while let Some(start) = from {
            let mode = IteratorMode::From(&start, Direction::Forward);
            let Some(entry) = reader
                .iter_rows(&self.cut_slots, within(prefix), mode)
                .next()
            else {
                break;
            };
            let (key, _) = entry.context("cannot read DAI cut slots")?;
            let (customer, sensor, kind, _) = decode_cut_slot_key(&key)?;
            from = after_prefix(customer_pair_key(customer, &sensor, kind));
            pairs.push((customer, sensor, kind));
        }
        Ok(pairs)
    }

    /// Returns the sensors and kinds with cut slots of the customer of `view`, in the
    /// order of the sensor and the kind number.
    pub(super) fn customer_cut_pairs(
        &self,
        snapshot: &Snapshot<'_>,
        view: &CustomerView,
    ) -> Result<Vec<(String, DaiObservationKind)>> {
        Ok(self
            .cut_slot_pairs(snapshot, &customer_key(view.customer))?
            .into_iter()
            .map(|(_, sensor, kind)| (sensor, kind))
            .collect())
    }

    /// Returns the cut slots of the customer of `view` that start within `[from, to)`,
    /// of (`sensor`, `kind`), in the order of their start. Those of a storage sensor are
    /// left out.
    fn cut_slots_between(
        &self,
        snapshot: &Snapshot<'_>,
        view: &CustomerView,
        (sensor, kind): (&str, DaiObservationKind),
        (from, to): (i64, i64),
    ) -> Result<Vec<(i64, CutSlotRow)>> {
        let low = cut_slot_key(view.customer, sensor, kind, from);
        let high = cut_slot_key(view.customer, sensor, kind, to);
        let rows = Self::range_where(
            snapshot,
            &self.cut_slots,
            (&low, &high),
            false,
            usize::MAX,
            |_, _| Ok(true),
        )?;
        let mut slots = Vec::with_capacity(rows.len());
        for (key, value) in rows {
            let (_, _, _, start) = decode_cut_slot_key(&key)?;
            if !view.is_storage_at(sensor, start) {
                slots.push((start, super::super::deserialize(&value)?));
            }
        }
        Ok(slots)
    }

    /// Returns the slots of the customer's (`sensor`, `kind`) with a `left_out` above 0
    /// as `reader` sees them, each `[start, end)`, in the order of their start.
    pub(super) fn left_out_ranges(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        sensor: &str,
        kind: DaiObservationKind,
    ) -> Result<Vec<(i64, i64)>> {
        let mut ranges = Vec::new();
        let prefix = customer_pair_key(customer, sensor, kind);
        for (key, value) in Self::scan(&self.cut_slots, reader, &prefix)? {
            if super::super::deserialize::<CutSlotRow>(&value)?.left_out > 0 {
                let (_, _, _, start) = decode_cut_slot_key(&key)?;
                ranges.push((start, start.saturating_add(FIVE_MINUTES)));
            }
        }
        Ok(ranges)
    }

    /// Returns the slots of `pairs`, sensors and kinds of the customer of `view`, that
    /// have a `left_out` above 0, overlap the closed window `[from, to]` and whose
    /// sensor belonged to `site` in the overlap. Those that follow each other are
    /// joined.
    ///
    /// It reads only rows of slots that overlap the window.
    pub(super) fn slots_left_out_at(
        &self,
        snapshot: &Snapshot<'_>,
        view: &CustomerView,
        pairs: &[(String, DaiObservationKind)],
        site: &str,
        (from, to): (i64, i64),
    ) -> Result<Vec<DaiCutSlots>> {
        let past_to = to.saturating_add(1);
        // The earliest start of a slot that holds `from`.
        let first = from.saturating_sub(FIVE_MINUTES - 1);
        let mut runs = Vec::new();
        for (sensor, kind) in pairs {
            if !view.assigned_to_during(sensor, site, from, past_to) {
                continue;
            }
            let pair = (sensor.as_str(), *kind);
            for (start, row) in self.cut_slots_between(snapshot, view, pair, (first, past_to))? {
                let overlap = (
                    start.max(from),
                    start.saturating_add(FIVE_MINUTES).min(past_to),
                );
                if row.left_out > 0 && view.assigned_to_during(sensor, site, overlap.0, overlap.1) {
                    push_slot(&mut runs, pair, start, row);
                }
            }
        }
        Ok(runs)
    }

    /// Returns the cut slots of the customer of `view` that started within the 30 days
    /// up to `now`, joined where they follow each other, as
    /// [`DaiCollectionStatus::cut_slots`](crate::DaiCollectionStatus::cut_slots)
    /// describes, and whether there are more entries than that has.
    pub(super) fn recent_cut_slots(
        &self,
        snapshot: &Snapshot<'_>,
        view: &CustomerView,
        now: i64,
    ) -> Result<(Vec<DaiCutSlots>, bool)> {
        let times = (now.saturating_sub(STATUS_AGE), now.saturating_add(1));
        let mut runs = Vec::new();
        for (sensor, kind) in self.customer_cut_pairs(snapshot, view)? {
            let pair = (sensor.as_str(), kind);
            for (start, row) in self.cut_slots_between(snapshot, view, pair, times)? {
                push_slot(&mut runs, pair, start, row);
            }
        }
        runs.sort_unstable_by(|a, b| {
            b.end
                .cmp(&a.end)
                .then_with(|| a.sensor.cmp(&b.sensor))
                .then_with(|| kind_number(a.kind).cmp(&kind_number(b.kind)))
        });
        let has_more = runs.len() > DAI_CUT_SLOTS_MAX_ENTRIES;
        runs.truncate(DAI_CUT_SLOTS_MAX_ENTRIES);
        Ok((runs, has_more))
    }

    /// Deletes the cut slots that ended before the start of the history period of
    /// their customer, whoever has the sensor now, and the times of the changes about
    /// them that are older than 24 hours at `now`.
    ///
    /// Whether a slot has expired depends on its key alone, and the expired ones come
    /// first of their sensor and kind, so it visits no other row.
    pub(super) fn expire_cut_slots(&self, now: i64, starts: &HistoryStarts) -> Result<()> {
        let snapshot = self.db.snapshot();
        for (customer, sensor, kind) in self.cut_slot_pairs(&snapshot, &[])? {
            let oldest = starts.of(customer).saturating_sub(FIVE_MINUTES);
            let low = customer_pair_key(customer, &sensor, kind);
            let high = cut_slot_key(customer, &sensor, kind, oldest);
            let expired = Self::range_where(
                &snapshot,
                &self.cut_slots,
                (&low, &high),
                false,
                usize::MAX,
                |_, _| Ok(true),
            )?;
            for chunk in expired.chunks(ROWS_PER_TRANSACTION) {
                self.write(|txn| {
                    for (key, _) in chunk {
                        Self::delete_row(txn, &self.cut_slots, key)?;
                    }
                    Ok(())
                })?;
            }
        }
        let oldest = now.saturating_sub(NOTICE_AGE);
        self.delete_where(&self.cut_slot_notices, |_, value| {
            Ok(super::super::deserialize::<i64>(value)? < oldest)
        })
    }

    /// Deletes the customer's cut slots, of whatever sensor, and the times of the
    /// changes about them.
    pub(super) fn delete_cut_slot_rows(&self, customer: u32) -> Result<()> {
        let prefix = customer_key(customer);
        self.delete_prefix(&self.cut_slots, &prefix)?;
        self.delete_prefix(&self.cut_slot_notices, &prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_are_joined_without_a_break_and_with_the_same_reason() {
        let kind = DaiObservationKind::DhcpLease;
        let row = |left_out, left_out_one_device| CutSlotRow {
            left_out,
            left_out_one_device,
            counted_from: 0,
        };
        let mut runs = Vec::new();
        for (sensor, slot, row) in [
            ("a", 0, row(1, 0)),
            ("a", 1, row(2, 5)),
            ("a", 2, row(0, 7)),
            ("a", 4, row(0, 1)),
            ("a", 5, row(u64::MAX, 0)),
            ("a", 6, row(1, 0)),
            ("b", 7, row(1, 0)),
        ] {
            push_slot(&mut runs, (sensor, kind), slot * FIVE_MINUTES, row);
        }
        let found: Vec<_> = runs
            .iter()
            .map(|run| {
                (
                    run.sensor.as_str(),
                    run.start / FIVE_MINUTES,
                    run.end / FIVE_MINUTES,
                    run.left_out,
                    run.left_out_one_device,
                )
            })
            .collect();
        assert_eq!(
            found,
            [
                ("a", 0, 2, 3, 5),
                ("a", 2, 3, 0, 7),
                ("a", 4, 5, 0, 1),
                ("a", 5, 7, u64::MAX, 0),
                ("b", 7, 8, 1, 0),
            ]
        );
    }
}
