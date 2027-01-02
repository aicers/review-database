//! The deletion of metrics rows, by age and for a customer.
//!
//! Both are runs made step by step, so that a caller that shares the store under
//! a lock can release it between two steps. A run goes through the one-minute
//! rows and then the one-hour rows. A step visits at most
//! [`ROWS_VISITED_PER_STEP`] rows outside any transaction, takes at most
//! [`ROWS_DELETED_PER_STEP`] of them, and deletes these in transactions of at
//! most [`ROWS_PER_TRANSACTION`] rows of one source. Each row is read for update
//! and checked again before it is deleted.
//!
//! The place where the next step goes on is held by the run and not stored. It
//! moves on only after a transaction has committed. Each transaction leaves the
//! tables consistent: what tells repeats apart, the pointer to the row stored
//! last, the marks and, for a customer, the one-hour rows change with the
//! one-minute rows. So a run can stop anywhere, and a new one finds what is left.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result};
use rocksdb::{Direction, IteratorMode, ReadOptions};

use super::{
    HOUR, MetricSource, MetricSourceKind, MetricsTable, SensorMinute, Txn, Verdict, customer_of,
    decode_source, decode_time, delete, get_for_update, hour_of, key_after, mark_key, message_key,
    new_revision, put, split_time_key, time_key, walk, within,
};
use crate::{
    CustomerSensorPart, CustomerSensorPeriods,
    tables::{agent::sensor_hostname, deserialize},
};

/// The most rows one step visits.
const ROWS_VISITED_PER_STEP: usize = 100_000;
/// The most rows one step deletes.
const ROWS_DELETED_PER_STEP: usize = 10_000;
/// The most rows deleted in one transaction.
const ROWS_PER_TRANSACTION: usize = 500;

/// One run of the deletion of metrics rows by age, made step by step.
///
/// [`MetricsTable::retention_step`] makes the next step. Nothing of a run is
/// stored: it can be dropped at any time, and a new one finds what is left. A run
/// is used with one [`Store`](crate::Store) only.
#[derive(Debug)]
pub struct MetricRetentionRun {
    rule: ByAge,
    progress: Progress,
}

impl MetricRetentionRun {
    /// Creates a run that deletes the one-minute rows that ended before
    /// `minutes_before` and the one-hour rows that ended before `hours_before`,
    /// both in nanoseconds since the Unix epoch, UTC.
    #[must_use]
    pub fn new(minutes_before: i64, hours_before: i64) -> Self {
        Self {
            rule: ByAge {
                minutes_before,
                hours_before,
            },
            progress: Progress::default(),
        }
    }

    /// Returns how many sensor minutes this run deleted without decoding their
    /// values, counting only committed deletions, including before an error.
    #[must_use]
    pub fn unreadable_rows_deleted(&self) -> u64 {
        self.progress.unreadable_rows_deleted
    }

    #[cfg(test)]
    pub(super) fn with_limits(mut self, visited: usize, deleted: usize) -> Self {
        self.progress.limits = Limits { visited, deleted };
        self
    }
}

/// One run of the deletion of the metrics rows of a customer, made step by step.
///
/// [`MetricsTable::customer_deletion_step`] makes the next step. Nothing of a run
/// is stored: it can be dropped at any time, and a new one finds what is left. A
/// run is used with one [`Store`](crate::Store) only.
#[derive(Debug)]
pub struct MetricCustomerDeletionRun {
    rule: ForCustomer,
    progress: Progress,
}

impl MetricCustomerDeletionRun {
    /// Creates a run that deletes the rows of the customer `customer_id`, whose
    /// sensors and their periods are `sensors`, as
    /// [`CustomerDataDeletionJob::sensor_periods`](crate::CustomerDataDeletionJob::sensor_periods)
    /// keeps them.
    ///
    /// # Errors
    ///
    /// Returns an error if a sensor name names no host, which none that
    /// [`sensor_name`](crate::sensor_name) made does.
    pub fn new(customer_id: u32, sensors: &[CustomerSensorPeriods]) -> Result<Self> {
        let mut periods: BTreeMap<String, Vec<CustomerSensorPart>> = BTreeMap::new();
        for of in sensors {
            let host = sensor_hostname(&of.sensor)
                .with_context(|| format!("the sensor name {:?} names no host", of.sensor))?;
            periods
                .entry(host.to_string())
                .or_default()
                .extend(&of.periods);
        }
        Ok(Self {
            rule: ForCustomer {
                customer_id,
                periods,
            },
            progress: Progress::default(),
        })
    }

    #[cfg(test)]
    pub(super) fn with_limits(mut self, visited: usize, deleted: usize) -> Self {
        self.progress.limits = Limits { visited, deleted };
        self
    }
}

/// How much a step does at most. Each limit is at least 1.
#[derive(Clone, Copy, Debug)]
struct Limits {
    visited: usize,
    deleted: usize,
}

/// How far a run has come.
#[derive(Debug)]
struct Progress {
    limits: Limits,
    unreadable_rows_deleted: u64,
    /// How often the database had been reopened when the place was set, or
    /// `None` before the first step.
    reopens: Option<u64>,
    place: Place,
}

impl Default for Progress {
    fn default() -> Self {
        Self {
            limits: Limits {
                visited: ROWS_VISITED_PER_STEP,
                deleted: ROWS_DELETED_PER_STEP,
            },
            unreadable_rows_deleted: 0,
            reopens: None,
            place: Place::Minutes(None),
        }
    }
}

/// Where the next step goes on, with the first key not dealt with; `None` for the
/// first of the table.
#[derive(Debug)]
enum Place {
    Minutes(Option<Vec<u8>>),
    Hours(Option<Vec<u8>>),
    Finished,
}

/// Which rows a run deletes.
trait Rule {
    /// Whether the hour of a deleted row is to be computed again from the rows
    /// that are left: its one-hour row goes, and it is marked.
    const RECOMPUTES: bool;

    /// Decides on the one-minute row of `source` with the end time `end`.
    fn minute(&self, source: &MetricSource, end: i64, value: &[u8]) -> Result<Verdict>;

    /// Decides on the one-hour row of `source` that ends at `end`.
    fn hour(&self, source: &MetricSource, end: i64, value: &[u8]) -> Result<Verdict>;
}

/// The deletion by age.
#[derive(Debug)]
struct ByAge {
    minutes_before: i64,
    hours_before: i64,
}

impl Rule for ByAge {
    const RECOMPUTES: bool = false;

    fn minute(&self, _: &MetricSource, end: i64, _: &[u8]) -> Result<Verdict> {
        Ok(before(end, self.minutes_before))
    }

    fn hour(&self, _: &MetricSource, end: i64, _: &[u8]) -> Result<Verdict> {
        Ok(before(end, self.hours_before))
    }
}

/// Takes the rows of each source that ended before `limit`, which are its first.
fn before(end: i64, limit: i64) -> Verdict {
    if end < limit {
        Verdict::Take
    } else {
        Verdict::PassSource
    }
}

/// The deletion for a customer.
#[derive(Debug)]
struct ForCustomer {
    customer_id: u32,
    /// The periods in which the sensors of each host were the customer's, by
    /// hostname.
    periods: BTreeMap<String, Vec<CustomerSensorPart>>,
}

impl ForCustomer {
    /// Decides on a row, taking that of a sensor if its time is in a period of
    /// its host whose end is moved back by `extended`.
    fn decide(
        &self,
        source: &MetricSource,
        time: i64,
        value: &[u8],
        extended: i64,
    ) -> Result<Verdict> {
        if !matches!(source.kind, MetricSourceKind::Sensor(_)) {
            return of_polled_customer(source, value, self.customer_id);
        }
        let mut next = None;
        for period in self.periods.get(&source.host).into_iter().flatten() {
            let period = CustomerSensorPart {
                start: period.start,
                end: period.end.map(|end| end.saturating_add(extended)),
            };
            if period.contains(time) {
                return Ok(Verdict::Take);
            }
            if let Some(start) = period.start.filter(|start| *start > time) {
                next = Some(next.map_or(start, |next: i64| next.min(start)));
            }
        }
        Ok(next.map_or(Verdict::PassSource, Verdict::PassUntil))
    }
}

impl Rule for ForCustomer {
    const RECOMPUTES: bool = true;

    fn minute(&self, source: &MetricSource, end: i64, value: &[u8]) -> Result<Verdict> {
        self.decide(source, end, value, 0)
    }

    fn hour(&self, source: &MetricSource, end: i64, value: &[u8]) -> Result<Verdict> {
        // The times of the hour are those after `end - HOUR` up to `end`. A period
        // from `start` to before `stop` has one of them if `start <= end` and
        // `end - HOUR + 1 < stop`.
        self.decide(source, end, value, HOUR - 1)
    }
}

/// Takes the row `value` of a host or a Data Store if it holds the customer
/// `customer_id`, and passes by the sensors.
pub(super) fn of_polled_customer(
    source: &MetricSource,
    value: &[u8],
    customer_id: u32,
) -> Result<Verdict> {
    if matches!(source.kind, MetricSourceKind::Sensor(_)) {
        return Ok(Verdict::PassSource);
    }
    Ok(if customer_of(value)? == Some(customer_id) {
        Verdict::Take
    } else {
        Verdict::Pass
    })
}

impl MetricsTable<'_> {
    /// Makes the next step of `run`, which deletes rows by age, and returns
    /// whether the run is finished.
    ///
    /// A run deletes every one-minute row and every one-hour row that ended before
    /// the time given for its kind, and none at or after it. The caller makes a
    /// new run periodically, such as with the times 30 days and a year ago, and
    /// calls this until it returns `true`; a further call does nothing and returns
    /// `true` again.
    ///
    /// **The caller settles the marked hours first**, those that ended before the
    /// time for the one-minute rows. Deleting by age marks nothing. If an hour is
    /// still marked, its mark stays as long as it has a one-minute row left, and
    /// goes with the last one: its one-hour row then never comes.
    ///
    /// What tells repeats of a message apart goes with its row if the sensor
    /// minute can be decoded. Otherwise the row is still deleted, and counted
    /// by [`MetricRetentionRun::unreadable_rows_deleted`]. Its repeat record
    /// stays: its key needs the message's timestamps from the value, which can
    /// differ from the row's key, and there is no reverse lookup. This record
    /// is not used for reading or deletion and does not affect new messages;
    /// only that same message is still recognized as a repeat.
    ///
    /// # Steps
    ///
    /// A step visits at most 100,000 rows and deletes at most 10,000, so that a
    /// caller that shares the store under a lock holds it for a short time only.
    /// Other callers get their turn only if the caller releases the store between
    /// two steps. A row that is stored between two steps, and that ended before
    /// the time, can be left to the next run.
    ///
    /// Where the next step goes on is kept in `run` and not stored. If the process
    /// ends, or `run` is dropped, a new run does what is left. A run that finds
    /// the database restored starts from the beginning.
    ///
    /// # Errors
    ///
    /// Returns an error if a stored key or last-stored pointer cannot be decoded,
    /// or a database operation fails. What the step committed before stays, and
    /// the next step of the same run goes on after it.
    pub fn retention_step(&self, run: &mut MetricRetentionRun) -> Result<bool> {
        self.step(&run.rule, &mut run.progress)
    }

    /// Makes the next step of `run`, which deletes the rows of a customer, and
    /// returns whether the run is finished.
    ///
    /// A run deletes the one-minute rows that
    ///
    /// - belong to a sensor and have an end time in a period in which the sensor
    ///   was the customer's, for every sensor of the host that the sensor name
    ///   names. The time before a sensor was registered is that of its first
    ///   customer here, as in [`CustomerSensorPeriods`];
    /// - belong to a host or a Data Store and hold the customer.
    ///
    /// It also deletes the one-hour rows that hold the customer, those of a sensor
    /// whose hour overlaps such a period, and those of every hour from which it
    /// deleted a one-minute row, whoever they hold. An hour that lost a row of
    /// either kind and still has one-minute rows is marked, so that it is computed
    /// again; the mark of one without goes.
    ///
    /// The caller calls this until it returns `true`; a further call does nothing
    /// and returns `true` again. It first stops storing rows of the customer: one
    /// that is stored while the run is made can be missed. A second run finds it,
    /// and changes nothing if there is none.
    ///
    /// The steps, and what becomes of a run that is interrupted, are as in
    /// [`retention_step`](Self::retention_step). An unreadable sensor minute is
    /// deleted too, leaving its repeat record as described there.
    ///
    /// # Errors
    ///
    /// Returns an error if the customer of a host or Data Store row cannot be
    /// decoded, a stored key or last-stored pointer cannot be decoded, or a
    /// database operation fails. What the step committed before stays, and the
    /// next step of the same run goes on after it.
    pub fn customer_deletion_step(&self, run: &mut MetricCustomerDeletionRun) -> Result<bool> {
        self.step(&run.rule, &mut run.progress)
    }

    fn step<R: Rule>(&self, rule: &R, progress: &mut Progress) -> Result<bool> {
        let Progress {
            limits,
            unreadable_rows_deleted,
            reopens,
            place,
        } = progress;
        if matches!(place, Place::Finished) {
            return Ok(true);
        }
        if reopens.replace(self.reopens) != Some(self.reopens) {
            // The first step, or a restored database, to which the place does not
            // apply.
            *place = Place::Minutes(None);
        }
        match place {
            Place::Minutes(from) => {
                let found = walk(
                    self.db
                        .raw_iterator_cf_opt(self.minutes.cf, ReadOptions::default()),
                    from.as_deref(),
                    limits.visited,
                    limits.deleted,
                    |source, end, value| rule.minute(source, end, value),
                )?;
                for (source, keys) in by_source(&found.keys)? {
                    let unreadable =
                        self.write(|txn| self.delete_minutes(txn, rule, source, keys))?;
                    *unreadable_rows_deleted += unreadable;
                    *from = keys.last().map(|key| key_after(key));
                }
                *place = found
                    .rest
                    .map_or(Place::Hours(None), |rest| Place::Minutes(Some(rest)));
            }
            Place::Hours(from) => {
                let found = walk(
                    self.db
                        .raw_iterator_cf_opt(self.hours.cf, ReadOptions::default()),
                    from.as_deref(),
                    limits.visited,
                    limits.deleted,
                    |source, end, value| rule.hour(source, end, value),
                )?;
                for (source, keys) in by_source(&found.keys)? {
                    self.write(|txn| self.delete_hours(txn, rule, source, keys))?;
                    *from = keys.last().map(|key| key_after(key));
                }
                *place = found
                    .rest
                    .map_or(Place::Finished, |rest| Place::Hours(Some(rest)));
            }
            Place::Finished => {}
        }
        Ok(matches!(place, Place::Finished))
    }

    /// Deletes, within `txn`, the one-minute rows with the keys `keys`, all of the
    /// source with the key `source`, that `rule` still takes, with all that goes
    /// with them.
    fn delete_minutes<R: Rule>(
        &self,
        txn: &Txn<'_>,
        rule: &R,
        source: &[u8],
        keys: &[Vec<u8>],
    ) -> Result<u64> {
        let of = decode_source(source)?;
        let last_stored = get_for_update(txn, &self.last_stored, source)?
            .map(|end| decode_time(&end))
            .transpose()?;
        let mut hours = BTreeSet::new();
        let mut unreadable = 0;
        for key in keys {
            let (_, end) = split_time_key(key)?;
            let Some(value) = get_for_update(txn, &self.minutes, key)? else {
                continue;
            };
            if rule.minute(&of, end, &value)? != Verdict::Take {
                continue;
            }
            if matches!(of.kind, MetricSourceKind::Sensor(_)) {
                if let Ok(row) = deserialize::<SensorMinute>(&value) {
                    delete(txn, &self.messages, &message_key(source, &row))?;
                } else {
                    unreadable += 1;
                }
            }
            if last_stored == Some(end) {
                delete(txn, &self.last_stored, source)?;
            }
            delete(txn, &self.minutes, key)?;
            hours.insert(hour_of(end)?);
        }
        hours
            .into_iter()
            .try_for_each(|hour| self.review_hour::<R>(txn, source, hour))?;
        Ok(unreadable)
    }

    /// Deletes, within `txn`, the one-hour rows with the keys `keys`, all of the
    /// source with the key `source`, that `rule` still takes.
    fn delete_hours<R: Rule>(
        &self,
        txn: &Txn<'_>,
        rule: &R,
        source: &[u8],
        keys: &[Vec<u8>],
    ) -> Result<()> {
        let of = decode_source(source)?;
        for key in keys {
            let (_, end) = split_time_key(key)?;
            let Some(value) = get_for_update(txn, &self.hours, key)? else {
                continue;
            };
            if rule.hour(&of, end, &value)? != Verdict::Take {
                continue;
            }
            delete(txn, &self.hours, key)?;
            if R::RECOMPUTES {
                self.review_hour::<R>(txn, source, end)?;
            }
        }
        Ok(())
    }

    /// Brings, within `txn`, the mark of the hour of `source` that ends at `hour`
    /// in line with the one-minute rows it has left after some were deleted. If
    /// the rule wants the hour computed again, its one-hour row goes too.
    ///
    /// The key of the mark is written in any case; see the module documentation of
    /// [`metrics`](super).
    fn review_hour<R: Rule>(&self, txn: &Txn<'_>, source: &[u8], hour: i64) -> Result<()> {
        let mark = mark_key(source, hour);
        // The mark is read for update before the untracked search for rows, so a
        // write of the hour is either seen by that or conflicts.
        let is_marked = get_for_update(txn, &self.marks, &mark)?.is_some();
        if R::RECOMPUTES {
            delete(txn, &self.hours, &time_key(source, hour))?;
        }
        if (R::RECOMPUTES || is_marked) && self.has_minutes(txn, source, hour)? {
            put(txn, &self.marks, &mark, &new_revision())
        } else {
            delete(txn, &self.marks, &mark)
        }
    }

    /// Returns whether `txn` sees a one-minute row of the hour of `source` that
    /// ends at `hour`.
    fn has_minutes(&self, txn: &Txn<'_>, source: &[u8], hour: i64) -> Result<bool> {
        let after = hour.checked_sub(HOUR);
        let Some(opts) = within(source, after, Some(hour)) else {
            return Ok(false);
        };
        // What the transaction itself has written is not held to the bounds, so
        // the search starts at the key.
        let first = time_key(source, after.map_or(i64::MIN, |after| after + 1));
        let mode = IteratorMode::From(&first, Direction::Forward);
        Ok(txn
            .iterator_cf_opt(self.minutes.cf, opts, mode)
            .next()
            .transpose()
            .context("cannot read one-minute rows")?
            .is_some())
    }
}

/// The key of a source and those of some of its rows.
type OfSource<'a> = (&'a [u8], &'a [Vec<u8>]);

/// Splits `keys`, which are in order, into the chunks of the transactions, each of
/// at most [`ROWS_PER_TRANSACTION`] keys of one source, with the key of the source.
fn by_source(keys: &[Vec<u8>]) -> Result<Vec<OfSource<'_>>> {
    let mut chunks = Vec::new();
    let same_source = |a: &Vec<u8>, b: &Vec<u8>| match (split_time_key(a), split_time_key(b)) {
        (Ok((a, _)), Ok((b, _))) => a == b,
        _ => false,
    };
    for of_source in keys.chunk_by(same_source) {
        for chunk in of_source.chunks(ROWS_PER_TRANSACTION) {
            if let Some(first) = chunk.first() {
                chunks.push((split_time_key(first)?.0, chunk));
            }
        }
    }
    Ok(chunks)
}
