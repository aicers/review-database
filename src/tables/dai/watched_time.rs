//! How long a sensor has watched, for the check `DeviceSilent`.
//!
//! A device that is silent and a sensor that wasn't looking give the same picture:
//! nothing is heard. So the check counts only the *watched time* of a sensor since a
//! time: the time from then to the sensor's *watched end*, without the parts in which
//! something is missing.
//!
//! - **The watched end** is the earliest of the sensor's last record time and its
//!   cursors of the kinds that tell what an address sent, [`SENT_KINDS`]. A sensor
//!   without one of them has watched for no time.
//! - **Missing** are the catch-up gaps of the customer of these kinds, its cut slots of
//!   these kinds with a `left_out` above 0, and the *record gaps* of the sensor. A time
//!   that several of them cover counts once.
//!
//! # Record gaps
//!
//! `dai record gaps`, keyed by (sensor, start), holds the end of each time in which a
//! sensor recorded nothing, or in which nobody read what it recorded:
//!
//! - A finished send that moves the last record time of the sensor forward by more than
//!   [`LONGEST_STEP`] leaves one from the old to the new time. The first record time a
//!   sensor gets, also after a move to another customer, leaves none.
//! - Turning device identification on moves the cursors to the present without a
//!   catch-up gap. It leaves a record gap from the watched end to the new cursors,
//!   however short that is.
//!
//! If only the agent stood still, that is a record gap too, although the records were
//! there. It delays a match of the check and never causes one.
//!
//! A row names no customer. The check uses the time of a sensor only if the sensor has
//! been the customer's without a break.

use anyhow::Result;
use review_protocol::types::DaiObservationKind;

use super::{
    Dai, DaiRead, HISTORY_RETENTION_DAYS, KeyReader, KeyWriter, SensorState, Txn,
    cursor::{CursorRow, DAY, pair_key},
    ip_sent::SENT_KINDS,
    sensor_key,
};

/// The most by which the last record time of a sensor moves forward without a record
/// gap: one hour.
const LONGEST_STEP: i64 = 60 * 60 * 1_000_000_000;

/// What a sensor has watched for a customer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct WatchedTime {
    /// The watched end.
    end: i64,
    /// The times in which something is missing, ordered and disjoint, none of them
    /// empty.
    missing: Vec<(i64, i64)>,
}

impl WatchedTime {
    /// Creates that of a sensor with the watched end `end`, where something is missing
    /// in each of `ranges`, `[start, end)`, in any order.
    fn new(end: i64, mut ranges: Vec<(i64, i64)>) -> Self {
        ranges.sort_unstable();
        let mut missing: Vec<(i64, i64)> = Vec::new();
        for (from, to) in ranges {
            if from >= to {
                continue;
            }
            match missing.last_mut() {
                Some(last) if from <= last.1 => last.1 = last.1.max(to),
                _ => missing.push((from, to)),
            }
        }
        Self { end, missing }
    }

    /// Returns how long the sensor has watched since `time`, in nanoseconds.
    pub(super) fn since(&self, time: i64) -> i64 {
        if time >= self.end {
            return 0;
        }
        let first = self.missing.partition_point(|(_, to)| *to <= time);
        self.missing
            .iter()
            .skip(first)
            .take_while(|(from, _)| *from < self.end)
            .fold(self.end.saturating_sub(time), |left, (from, to)| {
                left.saturating_sub(self.end.min(*to).saturating_sub(time.max(*from)))
            })
    }
}

/// Returns the watched end of a sensor, given its last record time and its cursor of
/// each of [`SENT_KINDS`]; `None` if one of them is missing.
pub(super) fn watched_end(
    last_record_time: Option<i64>,
    cursors: impl IntoIterator<Item = Option<i64>>,
) -> Option<i64> {
    cursors
        .into_iter()
        .fold(last_record_time, |end, cursor| Some(end?.min(cursor?)))
}

pub(super) fn record_gap_key(sensor: &str, start: i64) -> Vec<u8> {
    KeyWriter::default().str(sensor).i64(start).finish()
}

/// Decodes the key of a `dai record gaps` row into its start.
fn decode_record_gap_start(key: &[u8]) -> Result<i64> {
    let mut reader = KeyReader::new(key);
    reader.str()?;
    let start = reader.i64()?;
    reader.finish()?;
    Ok(start)
}

impl Dai<'_> {
    /// Stores, within `txn`, the record gap of `sensor` that a move of its last record
    /// time from `stored` to `new` leaves, if it leaves one.
    pub(super) fn record_step(
        &self,
        txn: &Txn<'_>,
        sensor: &str,
        stored: Option<i64>,
        new: Option<i64>,
    ) -> Result<()> {
        match (stored, new) {
            (Some(stored), Some(new)) if new.saturating_sub(stored) > LONGEST_STEP => {
                self.add_record_gap(txn, sensor, stored, new)
            }
            _ => Ok(()),
        }
    }

    /// Stores, within `txn`, the record gap of `sensor`, whose state is `state`, up to
    /// `cursor`, to which its cursors are about to be moved without a catch-up gap.
    ///
    /// It reads the cursors for update, so it comes before they are moved.
    pub(super) fn record_cursor_move(
        &self,
        txn: &Txn<'_>,
        sensor: &str,
        state: &SensorState,
        cursor: i64,
    ) -> Result<()> {
        let mut cursors = Vec::with_capacity(SENT_KINDS.len());
        for kind in SENT_KINDS {
            cursors.push(self.cursor_in(txn, sensor, kind)?.map(|row| row.cursor));
        }
        match watched_end(state.last_record_time, cursors) {
            Some(end) => self.add_record_gap(txn, sensor, end, cursor),
            None => Ok(()),
        }
    }

    /// Stores, within `txn`, the record gap `[start, end)` of `sensor`, unless it is
    /// empty. If there is one with the same start, the later end stays.
    fn add_record_gap(&self, txn: &Txn<'_>, sensor: &str, start: i64, end: i64) -> Result<()> {
        if start >= end {
            return Ok(());
        }
        let key = record_gap_key(sensor, start);
        if Self::get_row::<i64>(txn, &self.record_gaps, &key)?.is_none_or(|stored| stored < end) {
            Self::put_row(txn, &self.record_gaps, &key, &end)?;
        }
        Ok(())
    }

    /// Returns the record gaps of `sensor` as `reader` sees them, in start order.
    pub(super) fn record_gaps_in(
        &self,
        reader: &(impl DaiRead + ?Sized),
        sensor: &str,
    ) -> Result<Vec<(i64, i64)>> {
        Self::scan(&self.record_gaps, reader, &sensor_key(sensor))?
            .into_iter()
            .map(|(key, value)| {
                Ok((
                    decode_record_gap_start(&key)?,
                    super::super::deserialize(&value)?,
                ))
            })
            .collect()
    }

    /// Returns what `sensor` has watched for the customer as `reader` sees it, or
    /// `None` if it has no watched end.
    pub(super) fn watched_time_in(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        sensor: &str,
    ) -> Result<Option<WatchedTime>> {
        let state: SensorState =
            Self::value_in(reader, &self.sensor_state, &sensor_key(sensor))?.unwrap_or_default();
        let cursor_of = |kind: DaiObservationKind| -> Result<Option<i64>> {
            let row: Option<CursorRow> =
                Self::value_in(reader, &self.cursors, &pair_key(sensor, kind))?;
            Ok(row.map(|row| row.cursor))
        };
        let cursors = SENT_KINDS
            .into_iter()
            .map(cursor_of)
            .collect::<Result<Vec<_>>>()?;
        let Some(end) = watched_end(state.last_record_time, cursors) else {
            return Ok(None);
        };
        let mut missing = self.record_gaps_in(reader, sensor)?;
        for kind in SENT_KINDS {
            missing.extend(self.gaps_in(reader, customer, sensor, kind)?);
            missing.extend(self.left_out_ranges(reader, customer, sensor, kind)?);
        }
        Ok(Some(WatchedTime::new(end, missing)))
    }

    /// Deletes the record gaps that ended longer before `now` than the longest history
    /// period a customer can have.
    pub(super) fn expire_record_gaps(&self, now: i64) -> Result<()> {
        let longest = i64::from(*HISTORY_RETENTION_DAYS.end()).saturating_mul(DAY);
        let oldest = now.saturating_sub(longest);
        self.delete_where(&self.record_gaps, |_, value| {
            Ok(super::super::deserialize::<i64>(value)? < oldest)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_several_ranges_cover_is_missing_once() {
        let watched = |ranges: &[(i64, i64)]| WatchedTime::new(100, ranges.to_vec());
        assert_eq!(watched(&[]).since(10), 90);
        assert_eq!(watched(&[(20, 30)]).since(10), 80);
        // Overlapping, one within another, touching, and in any order.
        assert_eq!(watched(&[(40, 60), (20, 50), (25, 30)]).since(10), 50);
        assert_eq!(watched(&[(30, 40), (20, 30), (20, 25)]).since(10), 70);
        // One that begins before the time asked for, and one that ends there.
        assert_eq!(watched(&[(0, 30)]).since(10), 70);
        assert_eq!(watched(&[(0, 10)]).since(10), 90);
        // One that goes on past the end, one that begins there, and an empty one.
        assert_eq!(watched(&[(90, 200)]).since(10), 80);
        assert_eq!(watched(&[(100, 200)]).since(10), 90);
        assert_eq!(watched(&[(50, 50), (60, 55)]).since(10), 90);
        // One that covers everything.
        assert_eq!(watched(&[(0, 200)]).since(10), 0);
        // The end itself, a time after it, and the first there is.
        assert_eq!(watched(&[]).since(100), 0);
        assert_eq!(watched(&[(20, 30)]).since(101), 0);
        assert_eq!(watched(&[]).since(i64::MIN), i64::MAX);
    }

    #[test]
    fn the_watched_end_is_the_earliest_and_needs_every_value() {
        assert_eq!(watched_end(Some(3), [Some(2), Some(1)]), Some(1));
        assert_eq!(watched_end(Some(1), [Some(2), Some(3)]), Some(1));
        assert_eq!(watched_end(Some(3), [Some(1), Some(2)]), Some(1));
        assert_eq!(watched_end(None, [Some(1), Some(2)]), None);
        assert_eq!(watched_end(Some(3), [None, Some(2)]), None);
        assert_eq!(watched_end(Some(3), [Some(1), None]), None);
    }
}
