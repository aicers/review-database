//! The `alert pauses` table.
//!
//! Each row is the pause of a host, by the hostname, with the ID of its excluded
//! period. A pause and its period change in one transaction, which also writes the
//! revision of the pause; see [`alert_setting`](super::alert_setting).

use anyhow::{Context, Result};
use rocksdb::{IteratorMode, OptimisticTransactionDB};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::{
    alert_setting::{AlertSetting, AlertSettingRevision, Revisions, Unit},
    excluded_period::ExcludedPeriodTable,
    senta_endpoint::{KeyReader, KeyWriter},
    txn::{Txn, delete, get_for_update, put, write},
};
use crate::Map;

/// The longest that the alerts of a host can be paused for, in nanoseconds: 24
/// hours.
pub const MAX_ALERT_PAUSE: i64 = 24 * 3_600_000_000_000;

/// A pause of the alerts of a host.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AlertPause {
    /// When the pause starts, in nanoseconds since the Unix epoch, UTC.
    pub start: i64,
    /// The first moment after the pause, in nanoseconds since the Unix epoch, UTC:
    /// after the start, and at most [`MAX_ALERT_PAUSE`] after it.
    pub end: i64,
    /// The reason. It must not be empty or consist of white space only.
    pub reason: String,
}

/// A stored pause of the alerts of a host, as of the time given.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AlertPauseState {
    /// The pause. If it was ended early, its end is that time.
    pub pause: AlertPause,
    /// Whether the pause is in effect: it has started, and its end has not passed.
    pub active: bool,
}

/// A refusal of a write to the pauses. Nothing was written.
///
/// It is returned inside the `anyhow::Error` of the refusing method, so a caller can
/// `downcast_ref` it. A write that is based on an old revision is refused with
/// [`AlertSettingChanged`](crate::AlertSettingChanged) instead, whatever else is
/// wrong with it.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum AlertPauseError {
    /// The end is not after the start.
    #[error("a pause of alerts must end after its start")]
    EndNotAfterStart,
    /// The pause is longer than 24 hours.
    #[error("a pause of alerts must not be longer than 24 hours")]
    TooLong,
    /// The pause has no reason.
    #[error("a pause of alerts needs a reason")]
    NoReason,
    /// The host has no pause to end.
    #[error("the host has no pause of its alerts")]
    NotPaused,
}

#[derive(Debug, Deserialize, Serialize)]
struct Row {
    pause: AlertPause,
    /// The ID of the excluded period of the pause.
    period: [u8; 16],
}

/// The `alert pauses` table: at most one pause for each host.
///
/// All times are in nanoseconds since the Unix epoch, UTC. A pause includes its
/// start and excludes its end. It lasts at most 24 hours and has a reason; anything
/// else is refused with an [`AlertPauseError`]. The start can lie in the past or
/// ahead.
///
/// A pause whose end has passed stays readable, marked as not active, until another
/// one replaces it or the host is
/// [removed](crate::MonitoredHostTable::remove_host).
///
/// # Excluded periods
///
/// The table itself records when a pause was in effect, as an
/// [`ExcludedPeriod`](crate::ExcludedPeriod) of the kind
/// [`AlertsPaused`](crate::ExclusionCause::AlertsPaused), in the transaction that
/// changes the pause. The period starts with the pause. It ends at the earliest of
///
/// * the end set for the pause,
/// * the start of the pause that replaces it,
/// * the time at which it was ended early, and
/// * the time at which the host was removed.
///
/// So the period of a pause that was over by the last three is not changed by them,
/// and a pause that was never in effect leaves none. The caller has nothing to do
/// when a pause runs to its end.
///
/// # Revisions
///
/// The pause of each host has a revision, which every read returns, also if nothing
/// was ever written. **Every write states the revision it is based on**, and is
/// refused with [`AlertSettingChanged`](crate::AlertSettingChanged) if the pause was
/// written since. Every accepted write gives a new revision, and so does removing the
/// host, also if it had no pause. A revision is never used again for the same host.
/// That the end of a pause passes is not a change.
///
/// # Left to the caller
///
/// The caller closes the open alerts of a paused host and opens none during the
/// pause. No method checks who asks, or whether the host exists.
#[derive(Clone)]
pub struct AlertPauseTable<'d> {
    db: &'d OptimisticTransactionDB,
    map: Map<'d>,
    revisions: Revisions<'d>,
    periods: ExcludedPeriodTable<'d>,
}

impl<'d> AlertPauseTable<'d> {
    /// Opens the `alert pauses` table in the database.
    ///
    /// Returns `None` if it, or one that it writes with it, does not exist.
    pub(super) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        Some(Self {
            db,
            map: Map::open(db, super::ALERT_PAUSES)?,
            revisions: Revisions::open(db)?,
            periods: ExcludedPeriodTable::open(db)?,
        })
    }

    /// Returns the pause of `host` as of `now`, or `None` if it has none.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or the stored pause cannot be
    /// decoded.
    pub fn get(&self, host: &str, now: i64) -> Result<AlertSetting<Option<AlertPauseState>>> {
        let snapshot = self.db.snapshot();
        let row = snapshot
            .get_cf(self.map.cf, key(host))
            .with_context(|| format!("cannot read the pause of host {host:?}"))?;
        Ok(AlertSetting {
            value: row
                .map(|row| Ok::<_, anyhow::Error>(state(decode(host, &row)?, now)))
                .transpose()?,
            revision: self.revisions.get(&snapshot, Unit::Pause(host))?,
        })
    }

    /// Returns the pauses of all hosts as of `now`, active or not, in order of the
    /// hostnames.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or a stored pause cannot be
    /// decoded.
    pub fn list(&self, now: i64) -> Result<Vec<(String, AlertSetting<AlertPauseState>)>> {
        let snapshot = self.db.snapshot();
        snapshot
            .iterator_cf(self.map.cf, IteratorMode::Start)
            .map(|row| {
                let (key, row) = row.context("cannot read the pauses")?;
                let mut reader = KeyReader::new(&key);
                let host = reader.str()?;
                reader.finish()?;
                let value = state(decode(&host, &row)?, now);
                let revision = self.revisions.get(&snapshot, Unit::Pause(&host))?;
                Ok((host, AlertSetting { value, revision }))
            })
            .collect()
    }

    /// Pauses the alerts of `host`, based on the revision `based_on`, and returns the
    /// new revision. An earlier pause is replaced, and its period ends at the start
    /// of the new one if it is not over by then.
    ///
    /// # Errors
    ///
    /// Returns [`AlertSettingChanged`](crate::AlertSettingChanged) or an
    /// [`AlertPauseError`], and writes nothing, as [`AlertPauseTable`] describes.
    ///
    /// Returns an error if the stored pause cannot be decoded or the database
    /// operation fails.
    pub fn set(
        &self,
        host: &str,
        pause: &AlertPause,
        based_on: AlertSettingRevision,
    ) -> Result<AlertSettingRevision> {
        write(self.db, |txn| {
            self.revisions.check(txn, Unit::Pause(host), based_on)?;
            check(pause)?;
            self.end_period(txn, host, pause.start)?;
            let row = Row {
                pause: pause.clone(),
                period: self.periods.add_pause(txn, host, pause.start, pause.end)?,
            };
            put(txn, &self.map, &key(host), &super::serialize(&row)?)?;
            self.revisions.renew(txn, Unit::Pause(host))
        })
    }

    /// Ends the pause of `host` early at `time`, based on the revision `based_on`, and
    /// returns the new revision.
    ///
    /// The pause stays readable with `time` as its end. If it has not started by then,
    /// it was never in effect and is removed. If it is over by then, its end stays.
    ///
    /// # Errors
    ///
    /// Returns [`AlertSettingChanged`](crate::AlertSettingChanged) if the pause was
    /// written since that revision, or [`AlertPauseError::NotPaused`] if the host has
    /// none, and writes nothing.
    ///
    /// Returns an error if the stored pause cannot be decoded or the database
    /// operation fails.
    pub fn end_early(
        &self,
        host: &str,
        time: i64,
        based_on: AlertSettingRevision,
    ) -> Result<AlertSettingRevision> {
        write(self.db, |txn| {
            self.revisions.check(txn, Unit::Pause(host), based_on)?;
            let mut row = self
                .end_period(txn, host, time)?
                .ok_or(AlertPauseError::NotPaused)?;
            if time <= row.pause.start {
                delete(txn, &self.map, &key(host))?;
            } else {
                row.pause.end = row.pause.end.min(time);
                put(txn, &self.map, &key(host), &super::serialize(&row)?)?;
            }
            self.revisions.renew(txn, Unit::Pause(host))
        })
    }

    /// Removes, within `txn`, the pause of `host`, which is removed at `time`, and
    /// gives it a new revision, whatever revision it has.
    pub(super) fn forget_host(&self, txn: &Txn<'_>, host: &str, time: i64) -> Result<()> {
        self.end_period(txn, host, time)?;
        delete(txn, &self.map, &key(host))?;
        self.revisions.renew(txn, Unit::Pause(host)).map(drop)
    }

    /// Has, within `txn`, the period of the pause of `host` end at `time` if it does
    /// not end before that, and returns the pause as it is stored.
    fn end_period(&self, txn: &Txn<'_>, host: &str, time: i64) -> Result<Option<Row>> {
        let Some(row) = get_for_update(txn, &self.map, &key(host))? else {
            return Ok(None);
        };
        let row = decode(host, &row)?;
        let times = [row.pause.start, row.pause.end];
        self.periods.end_pause(txn, host, times, row.period, time)?;
        Ok(Some(row))
    }
}

fn check(pause: &AlertPause) -> Result<(), AlertPauseError> {
    if pause.end <= pause.start {
        return Err(AlertPauseError::EndNotAfterStart);
    }
    if pause
        .end
        .checked_sub(pause.start)
        .is_none_or(|length| length > MAX_ALERT_PAUSE)
    {
        return Err(AlertPauseError::TooLong);
    }
    if pause.reason.trim().is_empty() {
        return Err(AlertPauseError::NoReason);
    }
    Ok(())
}

fn state(row: Row, now: i64) -> AlertPauseState {
    let active = (row.pause.start..row.pause.end).contains(&now);
    AlertPauseState {
        pause: row.pause,
        active,
    }
}

fn key(host: &str) -> Vec<u8> {
    KeyWriter::default().str(host).finish()
}

fn decode(host: &str, row: &[u8]) -> Result<Row> {
    super::deserialize(row).with_context(|| format!("cannot decode the pause of host {host:?}"))
}

#[cfg(test)]
mod tests;
