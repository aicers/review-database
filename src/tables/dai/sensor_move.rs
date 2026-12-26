//! A sensor name that moves to another customer.
//!
//! The rows of device identification keyed by sensor hold no customer, and an
//! agent goes on from where it stopped. So when a sensor name moves to another
//! customer, its state starts anew within the transaction of the node write that
//! moves it: what the sensor saw before the move is traffic of the earlier
//! customer, and must not be read or stored for the new one.
//!
//! The *border* is the start of the first slot that begins at or after the time
//! of the move, so no slot holds records of both customers. The slot the move is
//! in, the UTC day it is in, and all slots and days before them are collected
//! for nobody once the sensor has moved.
//!
//! What a customer that loses a sensor keeps of it, its evidence gaps, is written
//! before that, in the same transaction; see `lost_sensor`.
//!
//! The pending observations and the summaries can be many, so the node write
//! leaves them alone. Each names its customer, and whoever reads one compares it.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use super::{
    Dai, FIVE_MINUTES, KINDS, SensorState, Txn,
    cursor::{CursorRow, DAY, pair_key, slot_floor},
};

/// The last move of a sensor name to another customer.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct SensorMove {
    /// The time of the move, that of the entry `sensor_customers` got for it.
    pub(super) time: i64,
    /// The start of the first slot that begins at or after the time of the move.
    pub(super) border: i64,
}

impl SensorMove {
    /// Returns the move at `time`.
    fn at(time: i64) -> Result<Self> {
        let floor = slot_floor(time)?;
        let border = if floor == time {
            floor
        } else {
            floor
                .checked_add(FIVE_MINUTES)
                .with_context(|| format!("time {time} has no slot after it"))?
        };
        Ok(Self { time, border })
    }
}

impl SensorState {
    /// Returns whether the slot starting at `slot_start` starts before the border
    /// of the last move.
    pub(super) fn is_before_border(&self, slot_start: i64) -> bool {
        self.moved.is_some_and(|moved| slot_start < moved.border)
    }

    /// Returns whether `time` is before the last move.
    pub(super) fn is_before_move(&self, time: i64) -> bool {
        self.moved.is_some_and(|moved| time < moved.time)
    }

    /// Returns whether `date` is the day of the last move or a day before it.
    pub(super) fn is_before_first_day(&self, date: i32) -> bool {
        self.moved
            .is_some_and(|moved| i64::from(date) <= moved.time.div_euclid(DAY))
    }

    /// Returns `time`, or the border of the last move if that is later.
    pub(super) fn not_before_border(&self, time: i64) -> i64 {
        self.moved.map_or(time, |moved| time.max(moved.border))
    }

    /// Returns `time`, or the time of the last move if that is later.
    pub(super) fn not_before_move(&self, time: i64) -> i64 {
        self.moved.map_or(time, |moved| time.max(moved.time))
    }
}

impl Dai<'_> {
    /// Starts the state of `sensor` anew within `txn`, the transaction of the
    /// node write that gives the name to another customer at `time`.
    ///
    /// It stores the move, increments the configuration epoch, sets every existing
    /// cursor row to the border as one that is created there, sets the first
    /// cursor time, if there is one, to `time`, and clears the last record and
    /// store times and the last removal. It reads no observation, and leaves the gaps, each of which
    /// names its customer.
    ///
    /// A store of a part that finishes a send writes the sensor state, and a
    /// creation of a cursor row reads the missing row for update, so either
    /// conflicts with this if it commits meanwhile.
    pub(in crate::tables) fn start_sensor_anew(
        &self,
        txn: &Txn<'_>,
        sensor: &str,
        time: i64,
    ) -> Result<()> {
        let moved = SensorMove::at(time)?;
        let mut state = self.sensor_state_for_update(txn, sensor)?;
        state.epoch = state.epoch.wrapping_add(1);
        state.last_record_time = None;
        state.last_store_time = None;
        state.first_cursor_time = state.first_cursor_time.map(|_| time);
        state.moved = Some(moved);
        state.removed = None;
        self.put_sensor_state(txn, sensor, &state)?;
        for kind in KINDS {
            if self.cursor_in(txn, sensor, kind)?.is_some() {
                self.put_cursor(txn, sensor, kind, &CursorRow::at(moved.border)?)?;
            }
            Self::delete_row(txn, &self.sensor_kind_state, &pair_key(sensor, kind))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_border_is_the_first_slot_start_from_the_move_on() {
        let border = |time| SensorMove::at(time).unwrap().border;
        assert_eq!(border(0), 0);
        assert_eq!(border(1), FIVE_MINUTES);
        assert_eq!(border(FIVE_MINUTES - 1), FIVE_MINUTES);
        assert_eq!(border(FIVE_MINUTES), FIVE_MINUTES);
        assert_eq!(border(-1), 0);
        assert!(SensorMove::at(i64::MAX).is_err());
    }
}
