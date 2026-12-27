//! The `excluded periods` table.
//!
//! A period is wholly in its key, and the only value there is belongs to the index
//! of those that are not over:
//!
//! | Key | Value |
//! | --- | --- |
//! | [`PERIODS`], hostname, start, cause, end or none, ID | empty |
//! | [`BY_END`], end, and the first key without its first byte | empty |
//! | [`NOT_OVER`], hostname, cause | the start |
//!
//! The ID is 0 for a period that is not that of a pause, so one that is recorded twice
//! is stored once. That of a pause is random, and a pause that replaces another one
//! takes over its ID. So the periods that the current pause of a host can still end are
//! told apart from those of the pauses before it, also if they cover the same time.
//!
//! [`NOT_OVER`] holds the periods without an end. That of a pause has one from the
//! beginning and is over when that has passed, so only [`BY_END`] tells it.

use std::ops::Range;

use anyhow::{Context, Result, bail};
use rocksdb::{
    IteratorMode, OptimisticTransactionDB, PrefixRange, ReadOptions, SnapshotWithThreadMode,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::{
    alert_pause::MAX_ALERT_PAUSE,
    senta_endpoint::{KeyReader, KeyWriter},
    txn::{Txn, delete, get_for_update, put, write},
};
use crate::Map;

/// The first byte of the keys of each part of the table.
const PERIODS: u8 = 0;
const BY_END: u8 = 1;
const NOT_OVER: u8 = 2;

/// The byte of each cause in a key.
const ALERTS_PAUSED: u8 = 0;
const HOST_NOT_ANSWERING: u8 = 1;
const DATA_STORE_STOPPED: u8 = 2;
const SENSOR_STOPPED: u8 = 3;
const LINK_DOWN: u8 = 4;

/// The most periods one step deletes.
const PERIODS_PER_STEP: usize = 10_000;
/// The most periods deleted in one transaction.
const PERIODS_PER_TRANSACTION: usize = 500;

type Snapshot<'d> = SnapshotWithThreadMode<'d, OptimisticTransactionDB>;
pub(super) type PeriodId = [u8; 16];
/// The ID of a period that is not that of a pause.
const NO_ID: PeriodId = [0; 16];

/// Why the minutes of a period are left out of later calculations, with the target
/// of the period where the kind has one.
#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub enum ExclusionCause {
    /// The alerts of the host were paused.
    AlertsPaused,
    /// The host did not answer.
    HostNotAnswering,
    /// A Data Store of the host had stopped.
    DataStoreStopped {
        /// The key of the Data Store.
        data_store: String,
    },
    /// A sensor of the host had stopped.
    SensorStopped {
        /// The agent key of the sensor.
        sensor: String,
    },
    /// The link of an input port was down.
    LinkDown {
        /// The agent key of the sensor.
        sensor: String,
        /// The name of the input port.
        port: String,
    },
}

/// A period that later calculations leave out for a host.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct ExcludedPeriod {
    /// The hostname.
    pub host: String,
    /// Why the period is left out.
    pub cause: ExclusionCause,
    /// The first moment of the period, in nanoseconds since the Unix epoch, UTC.
    pub start: i64,
    /// The first moment after the period, in nanoseconds since the Unix epoch, UTC,
    /// or `None` if the period is not over. The period of a pause always has one: as
    /// long as that has not passed, the period is not over either.
    pub end: Option<i64>,
}

/// The refusal to start, end or record a period of the kind
/// [`ExclusionCause::AlertsPaused`], which only the changes of the pauses do.
/// Nothing was written.
///
/// It is returned inside the `anyhow::Error` of the refusing method, so a caller can
/// `downcast_ref` it.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("the periods of paused alerts come from the pauses only")]
pub struct PausePeriodRefused;

/// The `excluded periods` table: the times in which the alerts of a host were
/// paused or a larger cause was present.
///
/// All times are in nanoseconds since the Unix epoch, UTC. A period includes its
/// start and excludes its end. Two periods have the same target if they are of the
/// same host and have equal [`ExclusionCause`]s.
///
/// # Periods of pauses
///
/// The periods of the kind [`AlertsPaused`](ExclusionCause::AlertsPaused) come only
/// from the changes of the pauses, which [`AlertPauseTable`](crate::AlertPauseTable)
/// describes. The caller has nothing to do for them, and cannot start, end or record
/// one.
///
/// # Other periods
///
/// The caller [starts](Self::start) and [ends](Self::end) those of every other kind,
/// or [records](Self::record) one that is over in one call. The times can lie in the
/// past. A period whose end is not after its start covers no time and is not kept.
///
/// Such a period is over as soon as it has an end. Removing a host does not end it:
/// the caller finds it with [`not_over`](Self::not_over) and ends it.
///
/// Two periods of one target can overlap, for example if one is recorded over
/// another. A minute is to be left out if any period covers it.
///
/// # Left to the caller
///
/// No method checks who asks. The caller deletes the old periods with
/// [`retention_step`](Self::retention_step).
#[derive(Clone)]
pub struct ExcludedPeriodTable<'d> {
    db: &'d OptimisticTransactionDB,
    map: Map<'d>,
}

impl<'d> ExcludedPeriodTable<'d> {
    /// Opens the `excluded periods` table in the database.
    ///
    /// Returns `None` if it does not exist.
    pub(super) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        Some(Self {
            db,
            map: Map::open(db, super::EXCLUDED_PERIODS)?,
        })
    }

    /// Starts a period of `cause` for `host` at `start`, and returns whether it did.
    /// If one of the same target is not over, nothing changes and it returns
    /// `false`.
    ///
    /// # Errors
    ///
    /// Returns [`PausePeriodRefused`] for a period of a pause, and an error if the
    /// database operation fails.
    pub fn start(&self, host: &str, cause: &ExclusionCause, start: i64) -> Result<bool> {
        refuse_pause(cause)?;
        let not_over = not_over_key(host, cause);
        write(self.db, |txn| {
            if get_for_update(txn, &self.map, &not_over)?.is_some() {
                return Ok(false);
            }
            let start_value = KeyWriter::default().i64(start).finish();
            put(txn, &self.map, &not_over, &start_value)?;
            self.put_period(txn, &period_key(host, cause, start, None, NO_ID), None)?;
            Ok(true)
        })
    }

    /// Ends the period of `cause` for `host` that is not over at `end`, and returns
    /// whether there was one. If `end` is not after its start, the period is
    /// removed.
    ///
    /// # Errors
    ///
    /// Returns [`PausePeriodRefused`] for a period of a pause, and an error if the
    /// database operation fails.
    pub fn end(&self, host: &str, cause: &ExclusionCause, end: i64) -> Result<bool> {
        refuse_pause(cause)?;
        let not_over = not_over_key(host, cause);
        write(self.db, |txn| {
            let Some(start) = get_for_update(txn, &self.map, &not_over)? else {
                return Ok(false);
            };
            let start = decode_start(&start)?;
            delete(txn, &self.map, &not_over)?;
            delete(txn, &self.map, &period_key(host, cause, start, None, NO_ID))?;
            if end > start {
                let key = period_key(host, cause, start, Some(end), NO_ID);
                self.put_period(txn, &key, Some(end))?;
            }
            Ok(true)
        })
    }

    /// Records a period of `cause` for `host` that is already over, from `start`
    /// until before `end`. If `end` is not after `start`, nothing is recorded.
    ///
    /// Recording the same period again changes nothing. A period of the same target
    /// that is not over stays as it is.
    ///
    /// # Errors
    ///
    /// Returns [`PausePeriodRefused`] for a period of a pause, and an error if the
    /// database operation fails.
    pub fn record(&self, host: &str, cause: &ExclusionCause, start: i64, end: i64) -> Result<()> {
        refuse_pause(cause)?;
        if end <= start {
            return Ok(());
        }
        let key = period_key(host, cause, start, Some(end), NO_ID);
        write(self.db, |txn| self.put_period(txn, &key, Some(end)))
    }

    /// Returns the periods of `host`, of every kind, that have a moment in common
    /// with `range`, which includes its start and excludes its end. They are in order
    /// of their starts.
    ///
    /// A period that is not over reaches into any later time. That of a pause that
    /// lies ahead is included if it overlaps the range.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or a stored key cannot be
    /// decoded.
    pub fn of_host(&self, host: &str, range: &Range<i64>) -> Result<Vec<ExcludedPeriod>> {
        if range.is_empty() {
            return Ok(Vec::new());
        }
        let of_host = KeyWriter::default().byte(PERIODS).str(host);
        let mut opts = prefix(&of_host.finish());
        opts.set_iterate_upper_bound(
            KeyWriter::default()
                .byte(PERIODS)
                .str(host)
                .i64(range.end)
                .finish(),
        );
        let mut periods = Vec::new();
        for row in self
            .db
            .iterator_cf_opt(self.map.cf, opts, IteratorMode::Start)
        {
            let period = decode_period(&row.context("cannot read the excluded periods")?.0)?;
            if period.end.is_none_or(|end| end > range.start) {
                periods.push(period);
            }
        }
        Ok(periods)
    }

    /// Returns the periods of all hosts that are not over at `now`, also those of
    /// hosts that were removed, in order of the hostnames and starts.
    ///
    /// These are the periods without an end, and that of each pause whose end is
    /// after `now`, also if it has not started yet.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or a stored key cannot be
    /// decoded.
    pub fn not_over(&self, now: i64) -> Result<Vec<ExcludedPeriod>> {
        let snapshot = self.db.snapshot();
        let mut periods = self.rows(&snapshot, prefix(&[NOT_OVER]), |key, value| {
            let mut reader = KeyReader::new(key);
            reader.byte()?;
            let host = reader.str()?;
            let cause = read_cause(&mut reader)?;
            reader.finish()?;
            Ok(ExcludedPeriod {
                host,
                cause,
                start: decode_start(value)?,
                end: None,
            })
        })?;
        if let Some(first) = now.checked_add(1) {
            let mut opts = prefix(&[BY_END]);
            opts.set_iterate_lower_bound(KeyWriter::default().byte(BY_END).i64(first).finish());
            let ending = self.rows(&snapshot, opts, |key, _| {
                decode_period(&by_end_period(key)?)
            })?;
            periods.extend(
                ending
                    .into_iter()
                    .filter(|period| period.cause == ExclusionCause::AlertsPaused),
            );
        }
        periods.sort_unstable_by(|a, b| {
            (&a.host, a.start, &a.cause).cmp(&(&b.host, b.start, &b.cause))
        });
        Ok(periods)
    }

    /// Makes one step of the deletion of all periods that ended before
    /// `ended_before`, and returns whether none is left.
    ///
    /// The time is in nanoseconds since the Unix epoch, UTC, and not after now. A
    /// period that ended at that time or later stays, and one that is not over is
    /// never deleted. The caller does this periodically, such as with the time 40
    /// days ago, and calls it until it returns `true`.
    ///
    /// A step deletes at most 10,000 periods, so that a caller that shares the store
    /// under a lock holds it for a short time only. Other callers get their turn only
    /// if the caller releases the store between two steps. Nothing has to be kept
    /// between two steps: after an interruption, calling this again finishes the
    /// work.
    ///
    /// # Errors
    ///
    /// Returns an error if a stored key cannot be decoded or the database operation
    /// fails. What the step committed before stays.
    pub fn retention_step(&self, ended_before: i64) -> Result<bool> {
        self.deletion_step(ended_before, PERIODS_PER_STEP)
    }

    /// Makes a step that deletes at most `limit` periods.
    fn deletion_step(&self, ended_before: i64, limit: usize) -> Result<bool> {
        let mut opts = prefix(&[BY_END]);
        let before = KeyWriter::default().byte(BY_END).i64(ended_before);
        opts.set_iterate_upper_bound(before.finish());
        let keys = self
            .db
            .iterator_cf_opt(self.map.cf, opts, IteratorMode::Start)
            .take(limit)
            .map(|row| Ok(row.context("cannot read the excluded periods")?.0))
            .collect::<Result<Vec<_>>>()?;
        for chunk in keys.chunks(PERIODS_PER_TRANSACTION) {
            write(self.db, |txn| {
                for key in chunk {
                    delete(txn, &self.map, key)?;
                    delete(txn, &self.map, &by_end_period(key)?)?;
                }
                Ok(())
            })?;
        }
        Ok(keys.len() < limit)
    }

    /// Adds, within `txn`, the period `id` of a pause of `host`. The caller has
    /// [ended](Self::end_pauses) the earlier ones of the ID at `start`, so no two of an
    /// ID overlap.
    pub(super) fn add_pause(
        &self,
        txn: &Txn<'_>,
        host: &str,
        id: PeriodId,
        start: i64,
        end: i64,
    ) -> Result<()> {
        let key = period_key(host, &ExclusionCause::AlertsPaused, start, Some(end), id);
        self.put_period(txn, &key, Some(end))
    }

    /// Has, within `txn`, every period `id` of a pause of `host` that ends after `time`
    /// end at `time`. One that then covers no time is removed. That can be several, as a
    /// pause goes on until the one that replaces it starts.
    ///
    /// `txn` already conflicts with any other change of the pause of `host`, so no
    /// period is added after this search.
    pub(super) fn end_pauses(
        &self,
        txn: &Txn<'_>,
        host: &str,
        id: PeriodId,
        time: i64,
    ) -> Result<()> {
        let cause = ExclusionCause::AlertsPaused;
        for (start, end) in self.pauses_after(&self.db.snapshot(), host, id, time)? {
            let key = period_key(host, &cause, start, Some(end), id);
            if get_for_update(txn, &self.map, &key)?.is_none() {
                // It was deleted by age since, and does not come back.
                continue;
            }
            delete(txn, &self.map, &key)?;
            delete(txn, &self.map, &by_end_key(&key, end))?;
            if time > start {
                self.add_pause(txn, host, id, start, time)?;
            }
        }
        Ok(())
    }

    /// Returns whether a period `id` of a pause of `host` covers `time` in `snapshot`.
    pub(super) fn is_paused(
        &self,
        snapshot: &Snapshot<'_>,
        host: &str,
        id: PeriodId,
        time: i64,
    ) -> Result<bool> {
        let pauses = self.pauses_after(snapshot, host, id, time)?;
        Ok(pauses.iter().any(|(start, _)| *start <= time))
    }

    /// Returns the start and end of each period `id` of a pause of `host` in `snapshot`
    /// that ends after `time`.
    fn pauses_after(
        &self,
        snapshot: &Snapshot<'_>,
        host: &str,
        id: PeriodId,
        time: i64,
    ) -> Result<Vec<(i64, i64)>> {
        let of_host = || KeyWriter::default().byte(PERIODS).str(host);
        let mut opts = prefix(&of_host().finish());
        // One that starts earlier is over by then.
        let first = time.saturating_sub(MAX_ALERT_PAUSE);
        opts.set_iterate_lower_bound(of_host().i64(first).finish());
        let periods = self.rows(snapshot, opts, |key, _| decode_period_with_id(key))?;
        Ok(periods
            .into_iter()
            .filter(|(period, of)| period.cause == ExclusionCause::AlertsPaused && *of == id)
            .filter_map(|(period, _)| Some((period.start, period.end?)))
            .filter(|(_, end)| *end > time)
            .collect())
    }

    /// Writes, within `txn`, the period with the key `key` that ends at `end`.
    fn put_period(&self, txn: &Txn<'_>, key: &[u8], end: Option<i64>) -> Result<()> {
        if let Some(end) = end {
            put(txn, &self.map, &by_end_key(key, end), &[])?;
        }
        put(txn, &self.map, key, &[])
    }

    fn rows<T>(
        &self,
        snapshot: &Snapshot<'_>,
        opts: ReadOptions,
        decode: impl Fn(&[u8], &[u8]) -> Result<T>,
    ) -> Result<Vec<T>> {
        snapshot
            .iterator_cf_opt(self.map.cf, opts, IteratorMode::Start)
            .map(|row| {
                let (key, value) = row.context("cannot read the excluded periods")?;
                decode(&key, &value)
            })
            .collect()
    }
}

fn refuse_pause(cause: &ExclusionCause) -> Result<(), PausePeriodRefused> {
    if *cause == ExclusionCause::AlertsPaused {
        Err(PausePeriodRefused)
    } else {
        Ok(())
    }
}

/// Returns the options of an iterator over the keys that start with `prefix`.
fn prefix(prefix: &[u8]) -> ReadOptions {
    let mut opts = ReadOptions::default();
    opts.set_iterate_range(PrefixRange(prefix));
    opts
}

fn write_cause(key: KeyWriter, cause: &ExclusionCause) -> KeyWriter {
    match cause {
        ExclusionCause::AlertsPaused => key.byte(ALERTS_PAUSED),
        ExclusionCause::HostNotAnswering => key.byte(HOST_NOT_ANSWERING),
        ExclusionCause::DataStoreStopped { data_store } => {
            key.byte(DATA_STORE_STOPPED).str(data_store)
        }
        ExclusionCause::SensorStopped { sensor } => key.byte(SENSOR_STOPPED).str(sensor),
        ExclusionCause::LinkDown { sensor, port } => key.byte(LINK_DOWN).str(sensor).str(port),
    }
}

fn read_cause(reader: &mut KeyReader<'_>) -> Result<ExclusionCause> {
    Ok(match reader.byte()? {
        ALERTS_PAUSED => ExclusionCause::AlertsPaused,
        HOST_NOT_ANSWERING => ExclusionCause::HostNotAnswering,
        DATA_STORE_STOPPED => ExclusionCause::DataStoreStopped {
            data_store: reader.str()?,
        },
        SENSOR_STOPPED => ExclusionCause::SensorStopped {
            sensor: reader.str()?,
        },
        LINK_DOWN => ExclusionCause::LinkDown {
            sensor: reader.str()?,
            port: reader.str()?,
        },
        other => bail!("invalid cause {other} of an excluded period"),
    })
}

fn period_key(
    host: &str,
    cause: &ExclusionCause,
    start: i64,
    end: Option<i64>,
    id: PeriodId,
) -> Vec<u8> {
    let key = KeyWriter::default().byte(PERIODS).str(host).i64(start);
    let key = write_cause(key, cause);
    match end {
        None => key.byte(0),
        Some(end) => key.byte(1).i64(end),
    }
    .hash(&id)
    .finish()
}

fn decode_period(key: &[u8]) -> Result<ExcludedPeriod> {
    decode_period_with_id(key).map(|(period, _)| period)
}

fn decode_period_with_id(key: &[u8]) -> Result<(ExcludedPeriod, PeriodId)> {
    let mut reader = KeyReader::new(key);
    reader.byte()?;
    let host = reader.str()?;
    let start = reader.i64()?;
    let cause = read_cause(&mut reader)?;
    let end = if reader.flag()? {
        Some(reader.i64()?)
    } else {
        None
    };
    let id = reader.hash()?;
    reader.finish()?;
    let period = ExcludedPeriod {
        host,
        cause,
        start,
        end,
    };
    Ok((period, id))
}

/// Returns the key in the index by end of the period with the key `period`.
fn by_end_key(period: &[u8], end: i64) -> Vec<u8> {
    let mut key = KeyWriter::default().byte(BY_END).i64(end).finish();
    key.extend(period.iter().skip(1));
    key
}

/// Returns the key of the period that the key `by_end` of the index by end stands
/// for.
fn by_end_period(by_end: &[u8]) -> Result<Vec<u8>> {
    let period = by_end
        .get(1 + size_of::<i64>()..)
        .context("a key of the index of the excluded periods is too short")?;
    Ok([&[PERIODS], period].concat())
}

fn not_over_key(host: &str, cause: &ExclusionCause) -> Vec<u8> {
    write_cause(KeyWriter::default().byte(NOT_OVER).str(host), cause).finish()
}

fn decode_start(value: &[u8]) -> Result<i64> {
    let mut reader = KeyReader::new(value);
    let start = reader.i64()?;
    reader.finish()?;
    Ok(start)
}

#[cfg(test)]
mod tests;
