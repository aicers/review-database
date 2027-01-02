//! The tables of the metrics of sensors, hosts and Data Stores.
//!
//! Five column families make up one table, [`MetricsTable`]:
//!
//! | Family | Key | Value |
//! | --- | --- | --- |
//! | `metric minutes` | source, end time | the one-minute row |
//! | `metric messages` | source, `process_start`, `end` | empty |
//! | `metric last stored` | source | the end time of the row stored last |
//! | `metric hours` | source, end of the hour | the one-hour row |
//! | `metric marked hours` | end of the hour, source | the revision of the hour |
//!
//! A source is written as its hostname, a byte for its kind and, for a sensor
//! and a Data Store, its key, in the encoding of
//! [`KeyWriter`](super::senta_endpoint::KeyWriter): names end with a terminator,
//! so the key of no source is the beginning of that of another, and times sort
//! as numbers. The kind of a row is that of the source in its key.
//!
//! # Conflicts
//!
//! **Every transaction that stores or deletes a one-minute row, or settles an
//! hour, writes the key of the hour in `metric marked hours`**, also to delete a
//! mark that is not there. So any two of them on one hour of a source conflict,
//! and the one that commits later is decided anew.
//!
//! The value of a mark is its revision, drawn at random by every write that
//! stores or deletes a one-minute row of the hour. Reading an hour returns it,
//! and settling compares it. As it is no counter, a mark that went and came back
//! in between, or one of a restored backup, never passes for the one that was
//! read.

mod delete;
mod row;
#[cfg(test)]
mod tests;

use std::ops::Range;

use anyhow::{Context, Result, bail};
use bincode::Options;
use rocksdb::{
    DBIteratorWithThreadMode, DBRawIteratorWithThreadMode, Direction, IteratorMode,
    OptimisticTransactionDB, PrefixRange, ReadOptions, Transaction,
};

pub use self::{
    delete::{MetricCustomerDeletionRun, MetricRetentionRun},
    row::{
        ChannelHour, DataStoreHour, DataStoreMinute, FilesystemHour, HostHour, HostMinute,
        HourPercent, MetricHour, MetricHourValues, MetricMinute, MetricMinuteValues, MetricSource,
        MetricSourceKind, PolledMinute, PortHour, RecordHour, SensorHour, SensorMinute,
        StorageHour,
    },
};
use super::senta_endpoint::{KeyReader, KeyWriter};
use crate::{EXCLUSIVE, Map};

/// The length of an hour, in nanoseconds.
const HOUR: i64 = 3_600_000_000_000;
/// The length of a time at the end of a key.
const TIME_LEN: usize = size_of::<i64>();

/// The byte of each kind of source in a key.
const HOST: u8 = 0;
const SENSOR: u8 = 1;
const DATA_STORE: u8 = 2;

type Txn<'d> = Transaction<'d, OptimisticTransactionDB>;

/// The revision of a marked hour: see the module documentation.
type Revision = [u8; 16];

/// Returns the end of the UTC hour that a one-minute row with the end time `end`
/// belongs to, or `None` if it is past the last time that can be stored.
///
/// Both are in nanoseconds since the Unix epoch. An hour excludes its start and
/// includes its end, so the minute that ends at 10:00:00 belongs to the hour
/// that ends then.
#[must_use]
pub fn metric_hour_end(end: i64) -> Option<i64> {
    match end.rem_euclid(HOUR) {
        0 => Some(end),
        past => end.checked_add(HOUR - past),
    }
}

/// What became of a one-minute row to store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MetricStoreOutcome {
    /// The row is stored.
    Stored {
        /// Its end time: the one given, or for a sensor the next free nanosecond
        /// if that was taken.
        end: i64,
    },
    /// The row is a repeat of a stored one. Nothing changed.
    Repeat,
}

/// An hour of a source that is marked as one to compute.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct MarkedMetricHour {
    /// The source.
    pub source: MetricSource,
    /// The end of the hour, in nanoseconds since the Unix epoch, UTC.
    pub end: i64,
}

impl MarkedMetricHour {
    /// Returns the times that belong to the hour, as the range, with its start
    /// included and its end excluded, that
    /// [`SensorCustomerTable::owners`](crate::SensorCustomerTable::owners) takes.
    #[must_use]
    pub fn times(&self) -> Range<i64> {
        // One subtraction, so that the first hour there is starts at the first time.
        self.end.saturating_sub(HOUR - 1)..self.end.saturating_add(1)
    }
}

/// A marked hour as it was read, to compute its one-hour row from and to settle
/// it with.
#[derive(Clone, Debug)]
pub struct MetricHourReading {
    hour: MarkedMetricHour,
    minutes: Vec<MetricMinute>,
    revision: Revision,
}

impl MetricHourReading {
    /// Returns the hour.
    #[must_use]
    pub fn hour(&self) -> &MarkedMetricHour {
        &self.hour
    }

    /// Returns all one-minute rows of the hour, at least one, in order of their
    /// end times.
    #[must_use]
    pub fn minutes(&self) -> &[MetricMinute] {
        &self.minutes
    }
}

/// What became of a marked hour to settle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MetricSettleOutcome {
    /// The hour is settled, and its mark is cleared.
    Settled,
    /// A one-minute row of the hour was stored or deleted after the hour was
    /// read. Nothing was written, and the mark stays: the caller reads the hour
    /// again.
    Changed,
    /// The hour is not marked any more, because it was settled or its last
    /// one-minute row was deleted after it was read. Nothing was written, and
    /// nothing is left to do.
    NotMarked,
}

/// The metrics tables, holding one-minute and one-hour values of sensors, hosts
/// and Data Stores.
///
/// This crate stores both kinds of rows, keeps track of the hours to compute and
/// deletes. The caller receives and asks for the values, computes the one-hour
/// rows and decides when to delete.
///
/// All times are in nanoseconds since the Unix epoch, UTC.
///
/// # What identifies a row
///
/// Every row belongs to a [`MetricSource`], which is a host by its hostname and a
/// source on that host, and has an **end time**. The source is a sensor by its
/// agent key, the host itself, or a Data Store by its key. No two rows of the
/// same kind, one-minute or one-hour, have the same source and end time.
///
/// A minute belongs to the UTC hour that contains its end time, where an hour
/// excludes its start and includes its end; see [`metric_hour_end`].
///
/// The rows of a host and of a Data Store hold the customer that the host
/// belonged to at that time, or none. Those of a sensor do not:
/// [`SensorCustomerTable`](crate::SensorCustomerTable) tells it.
///
/// # Repeats
///
/// * Two messages of one sensor with the same
///   [`process_start`](review_protocol::types::SensorMetrics::process_start) and
///   [`end`](review_protocol::types::SensorMetrics::end) are the same message,
///   whatever end time the caller gives them and whatever else differs. The
///   second is a repeat, as long as the row of the first is stored: once that is
///   deleted, the message is stored again like a new one. So the caller does not
///   store a message older than the time before which it deletes.
///   An unreadable sensor minute leaves its repeat record behind when deleted;
///   see [`retention_step`](Self::retention_step).
/// * A different message never replaces a stored one. If its end time is taken, it
///   gets the next free nanosecond, which after a whole hour belongs to the next
///   one.
/// * For a host or a Data Store, a second row with the same end time is a repeat,
///   whatever it holds.
///
/// A repeat changes nothing and marks nothing, and the caller is told by
/// [`MetricStoreOutcome::Repeat`]. This also holds if both are stored at the same
/// time.
///
/// # Hours to compute
///
/// The caller computes an hour when it is over, and again when a late row arrives
/// for it. The table keeps track of that with marks, which outlast a restart:
///
/// 1. Storing a one-minute row marks its hour, in the same transaction.
/// 2. [`marked_hours`](Self::marked_hours) lists the marked hours that ended at
///    or before a given time.
/// 3. [`read_marked_hour`](Self::read_marked_hour) reads the one-minute rows of a
///    marked hour.
/// 4. [`settle_hour`](Self::settle_hour) stores the one-hour row computed from
///    them, or removes an earlier one, and clears the mark. If a one-minute row
///    of the hour was stored or deleted since it was read, it writes nothing, and
///    the caller starts again with step 3.
///
/// So an hour that has one-minute rows is either marked or was settled from
/// exactly these rows, apart from rows deleted by age, which marks nothing.
///
/// [`MetricHourValues`] and the types in it state how each one-hour value is
/// formed.
///
/// ## An hour in which the owner changed gets no row
///
/// **The caller settles an hour without a row if the owner of its source changed
/// in it.** The owner is a customer or none, and none counts as an owner of its
/// own: an hour in which a host without a customer got one, or lost its customer,
/// has no one-hour row either. Otherwise a customer would see values from a time
/// when only administrators may see them. This crate does not check it.
///
/// * For a host and a Data Store, the customers in the one-minute rows of the
///   hour tell it: the owner changed if they are not all the same.
/// * For a sensor, [`SensorCustomerTable::owners`] tells it for the whole hour,
///   [`MarkedMetricHour::times`], whichever minutes have rows: the owner changed
///   if there is more than one part. It goes by the [sensor
///   name](crate::sensor_name) of the host, which all sensors on the host share.
///   Closed time and the time before the name was registered have no owner, as in
///   [`SensorCustomerParts`](crate::SensorCustomerParts). So the hour in which a
///   sensor was registered has no one-hour row. Only the deletion for a customer
///   counts the time before the registration as that of the first customer, as
///   [`CustomerSensorPeriods`](crate::CustomerSensorPeriods) does.
///
/// The one-minute rows of such an hour stay as they are.
///
/// # Left to the caller
///
/// * **Settling before deleting.** Before it deletes one-minute rows by age, the
///   caller settles the marked hours that ended before that time. A mark goes
///   with the last one-minute row of its hour, and an hour that lost only some of
///   them would be computed from the rest.
/// * **Changes of an owner after an hour was settled.** A change that is recorded
///   later than its time does not mark an hour.
/// * **Stopping first.** Before it deletes the data of a customer, the caller
///   stops storing rows of that customer and of its sensors' time. A row that
///   arrives while the deletion runs can be missed; a second run finds it.
/// * **Who may see a row.** No method checks who asks. A one-minute row of a
///   sensor is that of the customer that
///   [`SensorCustomerTable`](crate::SensorCustomerTable) names for its end time.
/// * **The clock of a sensor.** The caller gives the end time of a sensor's row
///   and corrects it if the sensor's clock is wrong.
///
/// # Backups
///
/// A backup holds the rows and the marks. After a restore, the hours marked at
/// the time of the backup are marked again, and a reading from before the restore
/// settles an hour only if its one-minute rows are still those that were read.
///
/// [`SensorCustomerTable::owners`]: crate::SensorCustomerTable::owners
#[derive(Clone)]
pub struct MetricsTable<'d> {
    db: &'d OptimisticTransactionDB,
    minutes: Map<'d>,
    messages: Map<'d>,
    last_stored: Map<'d>,
    hours: Map<'d>,
    marks: Map<'d>,
    /// How often the database had been reopened; see
    /// [`StateDb::reopens`](super::StateDb::reopens).
    reopens: u64,
}

impl<'d> MetricsTable<'d> {
    /// Opens the metrics tables in the database, which has been reopened
    /// `reopens` times.
    ///
    /// Returns `None` if one of them does not exist.
    pub(super) fn open(db: &'d OptimisticTransactionDB, reopens: u64) -> Option<Self> {
        Some(Self {
            db,
            minutes: Map::open(db, super::METRIC_MINUTES)?,
            messages: Map::open(db, super::METRIC_MESSAGES)?,
            last_stored: Map::open(db, super::METRIC_LAST_STORED)?,
            hours: Map::open(db, super::METRIC_HOURS)?,
            marks: Map::open(db, super::METRIC_MARKED_HOURS)?,
            reopens,
        })
    }

    /// Stores the one-minute row of the sensor with the agent key `sensor` on
    /// `host`, and marks its hour.
    ///
    /// `end` is the end time of the row. It is normally `end` of the metrics, but
    /// the caller corrects it if the sensor's clock is wrong. If a different
    /// message has it, the row gets the next free nanosecond, which the outcome
    /// tells.
    ///
    /// A message that is stored already, by its `process_start` and `end`, is a
    /// repeat; see [`MetricsTable`].
    ///
    /// # Errors
    ///
    /// Returns an error, and stores nothing, if the end time is so late that its
    /// hour does not end within the times that can be stored, or if the database
    /// operation fails.
    pub fn store_sensor_minute(
        &self,
        host: &str,
        sensor: &str,
        end: i64,
        row: &SensorMinute,
    ) -> Result<MetricStoreOutcome> {
        let source = source_key(host, SENSOR, Some(sensor));
        let message = message_key(&source, row);
        let value = super::serialize(row)?;
        self.write(|txn| {
            if get_for_update(txn, &self.messages, &message)?.is_some() {
                return Ok(MetricStoreOutcome::Repeat);
            }
            let mut end = end;
            while get_for_update(txn, &self.minutes, &time_key(&source, end))?.is_some() {
                end = end
                    .checked_add(1)
                    .context("no end time is left for the metrics of a sensor")?;
            }
            put(txn, &self.messages, &message, &[])?;
            self.put_minute(txn, &source, end, &value)?;
            Ok(MetricStoreOutcome::Stored { end })
        })
    }

    /// Stores the one-minute rows `rows` of any number of hosts and Data Stores,
    /// all or none, and marks their hours.
    ///
    /// The outcomes are in the order of the rows. A row whose source has one with
    /// the same end time, stored or earlier in `rows`, is a repeat and does not
    /// keep the others from being stored.
    ///
    /// # Errors
    ///
    /// Returns an error, and stores none of the rows, if an end time is so late
    /// that its hour does not end within the times that can be stored, or if the
    /// database operation fails.
    pub fn store_polled_minutes(&self, rows: &[PolledMinute]) -> Result<Vec<MetricStoreOutcome>> {
        let rows = rows
            .iter()
            .map(|row| {
                Ok(match row {
                    PolledMinute::Host { host, end, values } => (
                        source_key(host, HOST, None),
                        *end,
                        super::serialize(values)?,
                    ),
                    PolledMinute::DataStore {
                        host,
                        key,
                        end,
                        values,
                    } => (
                        source_key(host, DATA_STORE, Some(key)),
                        *end,
                        super::serialize(values)?,
                    ),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        self.write(|txn| {
            rows.iter()
                .map(|(source, end, value)| {
                    if get_for_update(txn, &self.minutes, &time_key(source, *end))?.is_some() {
                        return Ok(MetricStoreOutcome::Repeat);
                    }
                    self.put_minute(txn, source, *end, value)?;
                    Ok(MetricStoreOutcome::Stored { end: *end })
                })
                .collect()
        })
    }

    /// Writes, within `txn`, the one-minute row of `source` with the end time
    /// `end`, which has none yet, and all that goes with it for every kind of
    /// source.
    fn put_minute(&self, txn: &Txn<'_>, source: &[u8], end: i64, value: &[u8]) -> Result<()> {
        let hour = hour_of(end)?;
        put(txn, &self.minutes, &time_key(source, end), value)?;
        put(txn, &self.last_stored, source, &time_value(end))?;
        put(txn, &self.marks, &mark_key(source, hour), &new_revision())
    }

    /// Returns the marked hours that ended at or before `until`, at most `limit`
    /// of them, over all sources.
    ///
    /// They are in order of their ends, and those with the same end in order of
    /// their sources. With `after`, the list starts after that hour, whether or
    /// not it is still marked. So a caller that goes on after the last hour of
    /// each list comes to all of them, also if some can never be settled.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or a stored key cannot be
    /// decoded.
    pub fn marked_hours(
        &self,
        until: i64,
        after: Option<&MarkedMetricHour>,
        limit: usize,
    ) -> Result<Vec<MarkedMetricHour>> {
        let from = after.map_or_else(Vec::new, |hour| {
            key_after(&mark_key(&key_of(&hour.source), hour.end))
        });
        let mut opts = ReadOptions::default();
        if let Some(end) = until.checked_add(1) {
            let end = KeyWriter::default().i64(end).finish();
            if from >= end {
                return Ok(Vec::new());
            }
            opts.set_iterate_upper_bound(end);
        }
        opts.set_iterate_lower_bound(from);
        self.db
            .iterator_cf_opt(self.marks.cf, opts, IteratorMode::Start)
            .take(limit)
            .map(|entry| {
                let (key, _) = entry.context("cannot read the marked hours")?;
                decode_mark_key(&key)
            })
            .collect()
    }

    /// Reads the one-minute rows of the marked hour `hour`, as of one moment, to
    /// settle it with. Returns `None` if the hour is not marked.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or a stored row cannot be
    /// decoded.
    pub fn read_marked_hour(&self, hour: &MarkedMetricHour) -> Result<Option<MetricHourReading>> {
        let source = key_of(&hour.source);
        // The mark and the rows are read as of one moment.
        let snapshot = self.db.snapshot();
        let Some(revision) = snapshot
            .get_cf(self.marks.cf, mark_key(&source, hour.end))
            .context("cannot read a marked hour")?
        else {
            return Ok(None);
        };
        let revision = decode_revision(&revision)?;
        let Some(opts) = within(&source, hour.end.checked_sub(HOUR), Some(hour.end)) else {
            return Ok(None);
        };
        let minutes = decode_minutes(
            &hour.source,
            snapshot.iterator_cf_opt(self.minutes.cf, opts, IteratorMode::Start),
        )?;
        Ok(Some(MetricHourReading {
            hour: hour.clone(),
            minutes,
            revision,
        }))
    }

    /// Settles the hour that `reading` read: with `row`, stores it as the
    /// one-hour row in place of an earlier one, and without, removes an earlier
    /// one. Either clears the mark.
    ///
    /// The caller settles an hour without a row if the owner of the source
    /// changed in it; see [`MetricsTable`].
    ///
    /// Nothing is written if a one-minute row of the hour was stored or deleted
    /// after it was read, or if the hour is not marked any more, which the outcome
    /// tells.
    ///
    /// # Errors
    ///
    /// Returns an error, and writes nothing, if `row` is that of another kind of
    /// source, or if the database operation fails.
    pub fn settle_hour(
        &self,
        reading: &MetricHourReading,
        row: Option<&MetricHourValues>,
    ) -> Result<MetricSettleOutcome> {
        let MarkedMetricHour { source, end } = &reading.hour;
        let value = row
            .map(|row| match (&source.kind, row) {
                (MetricSourceKind::Sensor(_), MetricHourValues::Sensor(row)) => {
                    super::serialize(row)
                }
                (MetricSourceKind::Host, MetricHourValues::Host(row)) => super::serialize(row),
                (MetricSourceKind::DataStore(_), MetricHourValues::DataStore(row)) => {
                    super::serialize(row)
                }
                _ => bail!("a one-hour row is of another kind than its source {source:?}"),
            })
            .transpose()?;
        let source = key_of(source);
        let mark = mark_key(&source, *end);
        let key = time_key(&source, *end);
        self.write(|txn| {
            let Some(revision) = get_for_update(txn, &self.marks, &mark)? else {
                return Ok(MetricSettleOutcome::NotMarked);
            };
            if revision != reading.revision {
                return Ok(MetricSettleOutcome::Changed);
            }
            match &value {
                Some(value) => put(txn, &self.hours, &key, value)?,
                None => delete(txn, &self.hours, &key)?,
            }
            delete(txn, &self.marks, &mark)?;
            Ok(MetricSettleOutcome::Settled)
        })
    }

    /// Returns the one-minute rows of `source` whose end time is after `after`
    /// and not after `until`, in order of their end times, or in the opposite
    /// order with [`Direction::Reverse`], and at most `limit` of them.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or a stored row cannot be
    /// decoded.
    pub fn minutes(
        &self,
        source: &MetricSource,
        after: i64,
        until: i64,
        direction: Direction,
        limit: Option<usize>,
    ) -> Result<Vec<MetricMinute>> {
        self.rows(&self.minutes, source, Some(after), Some(until), direction)
            .map_or_else(
                || Ok(Vec::new()),
                |rows| decode_minutes(source, rows.take(limit.unwrap_or(usize::MAX))),
            )
    }

    /// Returns the one-minute row of `source` with the latest end time, or `None`
    /// if it has no row.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or the stored row cannot be
    /// decoded.
    pub fn latest_minute(&self, source: &MetricSource) -> Result<Option<MetricMinute>> {
        self.latest_minute_until(source, i64::MAX)
    }

    /// Returns the one-minute row of `source` with the latest end time at or
    /// before `time`, or `None` if it has none.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or the stored row cannot be
    /// decoded.
    pub fn latest_minute_until(
        &self,
        source: &MetricSource,
        time: i64,
    ) -> Result<Option<MetricMinute>> {
        let rows = self.rows(&self.minutes, source, None, Some(time), Direction::Reverse);
        rows.map_or_else(
            || Ok(None),
            |rows| Ok(decode_minutes(source, rows.take(1))?.pop()),
        )
    }

    /// Returns the one-minute row of `source` that was stored last, whatever its
    /// end time.
    ///
    /// It differs from [`latest_minute`](Self::latest_minute) after a clock was
    /// set back. A repeat was not stored and does not change it. Once the row is
    /// deleted, there is `None` until another is stored, also if the source has
    /// rows that were stored earlier.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or the stored row cannot be
    /// decoded.
    pub fn last_stored_minute(&self, source: &MetricSource) -> Result<Option<MetricMinute>> {
        let key = key_of(source);
        // The pointer and the row are read as of one moment.
        let snapshot = self.db.snapshot();
        let Some(end) = snapshot
            .get_cf(self.last_stored.cf, &key)
            .context("cannot read which metrics were stored last")?
        else {
            return Ok(None);
        };
        let end = decode_time(&end)?;
        snapshot
            .get_cf(self.minutes.cf, time_key(&key, end))
            .context("cannot read the metrics stored last")?
            .map(|value| decode_minute(source, end, &value))
            .transpose()
    }

    /// Returns the sources that have one-minute rows, of all hosts or of `host`
    /// only, in order.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or a stored key cannot be
    /// decoded.
    pub fn minute_sources(&self, host: Option<&str>) -> Result<Vec<MetricSource>> {
        self.sources(&self.minutes, host)
    }

    /// Returns the one-hour rows of `source` whose end is after `after` and not
    /// after `until`, as [`minutes`](Self::minutes) returns the one-minute rows.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or a stored row cannot be
    /// decoded.
    pub fn hours(
        &self,
        source: &MetricSource,
        after: i64,
        until: i64,
        direction: Direction,
        limit: Option<usize>,
    ) -> Result<Vec<MetricHour>> {
        self.rows(&self.hours, source, Some(after), Some(until), direction)
            .map_or_else(
                || Ok(Vec::new()),
                |rows| decode_hours(source, rows.take(limit.unwrap_or(usize::MAX))),
            )
    }

    /// Returns the one-hour row of `source` with the latest end, or `None` if it
    /// has no row.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or the stored row cannot be
    /// decoded.
    pub fn latest_hour(&self, source: &MetricSource) -> Result<Option<MetricHour>> {
        self.latest_hour_until(source, i64::MAX)
    }

    /// Returns the one-hour row of `source` with the latest end at or before
    /// `time`, or `None` if it has none.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or the stored row cannot be
    /// decoded.
    pub fn latest_hour_until(
        &self,
        source: &MetricSource,
        time: i64,
    ) -> Result<Option<MetricHour>> {
        let rows = self.rows(&self.hours, source, None, Some(time), Direction::Reverse);
        rows.map_or_else(
            || Ok(None),
            |rows| Ok(decode_hours(source, rows.take(1))?.pop()),
        )
    }

    /// Returns the sources that have one-hour rows, of all hosts or of `host`
    /// only, in order.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or a stored key cannot be
    /// decoded.
    pub fn hour_sources(&self, host: Option<&str>) -> Result<Vec<MetricSource>> {
        self.sources(&self.hours, host)
    }

    /// Returns whether a one-minute or a one-hour row of a host or a Data Store
    /// holds the customer `customer_id`.
    ///
    /// It finds the data of a customer whose nodes are gone. The rows of sensors
    /// hold no customer and are not searched. If none holds the customer, all rows
    /// of hosts and Data Stores are read, so this can take a while.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or a stored row cannot be
    /// decoded.
    pub fn holds_customer(&self, customer_id: u32) -> Result<bool> {
        // Both tables are read as of one moment: a row can be settled into the hours
        // and leave the minutes in between.
        let snapshot = self.db.snapshot();
        // The hours are searched first, as there are far fewer.
        for map in [&self.hours, &self.minutes] {
            let rows = snapshot.raw_iterator_cf_opt(map.cf, ReadOptions::default());
            let found = walk(rows, None, usize::MAX, 1, |source, _, value| {
                delete::of_polled_customer(source, value, customer_id)
            })?;
            if !found.keys.is_empty() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Runs `attempt` in an optimistic transaction and commits it, retrying from
    /// the start on a commit conflict.
    fn write<T>(&self, mut attempt: impl FnMut(&Txn<'_>) -> Result<T>) -> Result<T> {
        crate::util::retry_on_contention(|| {
            let txn = self.db.transaction();
            let value = attempt(&txn)?;
            #[cfg(test)]
            tests::run_before_commit(self);
            txn.commit().context("failed to commit metrics")?;
            Ok(value)
        })
    }

    /// Returns an iterator over the rows of `source` in `map` whose time is after
    /// `after` and not after `until`, or `None` if there can be none.
    fn rows(
        &self,
        map: &Map<'d>,
        source: &MetricSource,
        after: Option<i64>,
        until: Option<i64>,
        direction: Direction,
    ) -> Option<DBIteratorWithThreadMode<'d, OptimisticTransactionDB>> {
        let opts = within(&key_of(source), after, until)?;
        let mode = match direction {
            Direction::Forward => IteratorMode::Start,
            Direction::Reverse => IteratorMode::End,
        };
        Some(self.db.iterator_cf_opt(map.cf, opts, mode))
    }

    /// Returns the sources that have rows in `map`, reading one row of each.
    fn sources(&self, map: &Map<'_>, host: Option<&str>) -> Result<Vec<MetricSource>> {
        let mut opts = ReadOptions::default();
        if let Some(host) = host {
            opts.set_iterate_range(PrefixRange(KeyWriter::default().str(host).finish()));
        }
        let mut sources = Vec::new();
        let mut rows = self.db.raw_iterator_cf_opt(map.cf, opts);
        rows.seek_to_first();
        while let Some(key) = rows.key() {
            let (source, _) = split_time_key(key)?;
            let next = after_source(source);
            sources.push(decode_source(source)?);
            rows.seek(next);
        }
        rows.status().context("cannot read the metrics tables")?;
        Ok(sources)
    }
}

/// Goes through the rows of a table in key order, from the key `from` on or from
/// the first, and returns the keys of those that `select` takes, until it has
/// visited `visited` rows or taken `taken`.
fn walk(
    mut rows: DBRawIteratorWithThreadMode<'_, OptimisticTransactionDB>,
    from: Option<&[u8]>,
    visited: usize,
    taken: usize,
    mut select: impl FnMut(&MetricSource, i64, &[u8]) -> Result<Verdict>,
) -> Result<Walked> {
    match from {
        Some(from) => rows.seek(from),
        None => rows.seek_to_first(),
    }
    let mut keys = Vec::new();
    // The source of the row before, which most rows share.
    let mut current: Option<(Vec<u8>, MetricSource)> = None;
    let mut count = 0;
    while let Some((key, value)) = rows.item() {
        if count == visited || keys.len() == taken {
            return Ok(Walked {
                rest: Some(key.to_vec()),
                keys,
            });
        }
        count += 1;
        let (source, time) = split_time_key(key)?;
        let of = match current.take() {
            Some(current) if current.0 == source => current,
            _ => (source.to_vec(), decode_source(source)?),
        };
        let verdict = select(&of.1, time, value)?;
        match verdict {
            Verdict::Take => {
                keys.push(key.to_vec());
                rows.next();
            }
            Verdict::Pass => rows.next(),
            Verdict::PassUntil(time) => rows.seek(time_key(&of.0, time)),
            Verdict::PassSource => rows.seek(after_source(&of.0)),
        }
        current = Some(of);
    }
    rows.status().context("cannot read the metrics tables")?;
    Ok(Walked { keys, rest: None })
}

/// What [`walk`] does with a row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Verdict {
    /// Takes the row and goes on with the next.
    Take,
    /// Leaves the row and goes on with the next.
    Pass,
    /// Leaves the row and goes on with the first of its source at or after this
    /// later time.
    PassUntil(i64),
    /// Leaves the row and goes on with the next source.
    PassSource,
}

/// What [`walk`] found.
struct Walked {
    /// The keys of the rows taken, in order.
    keys: Vec<Vec<u8>>,
    /// The key of the first row not visited, or `None` at the end of the table.
    rest: Option<Vec<u8>>,
}

/// Returns the key of a source.
fn source_key(host: &str, kind: u8, key: Option<&str>) -> Vec<u8> {
    let writer = KeyWriter::default().str(host).byte(kind);
    match key {
        Some(key) => writer.str(key),
        None => writer,
    }
    .finish()
}

/// Returns the key of `source`.
fn key_of(source: &MetricSource) -> Vec<u8> {
    match &source.kind {
        MetricSourceKind::Host => source_key(&source.host, HOST, None),
        MetricSourceKind::Sensor(key) => source_key(&source.host, SENSOR, Some(key)),
        MetricSourceKind::DataStore(key) => source_key(&source.host, DATA_STORE, Some(key)),
    }
}

/// Reads the source that [`source_key`] wrote.
fn read_source(reader: &mut KeyReader<'_>) -> Result<MetricSource> {
    let host = reader.str()?;
    let kind = match reader.byte()? {
        HOST => MetricSourceKind::Host,
        SENSOR => MetricSourceKind::Sensor(reader.str()?),
        DATA_STORE => MetricSourceKind::DataStore(reader.str()?),
        other => bail!("invalid kind {other} of a metrics source"),
    };
    Ok(MetricSource { host, kind })
}

fn decode_source(key: &[u8]) -> Result<MetricSource> {
    let mut reader = KeyReader::new(key);
    let source = read_source(&mut reader)?;
    reader.finish()?;
    Ok(source)
}

/// Returns the key of a row of the source with the key `source`.
fn time_key(source: &[u8], time: i64) -> Vec<u8> {
    [source, &time_value(time)].concat()
}

/// Returns the bytes of a time, which sort as the times do.
fn time_value(time: i64) -> Vec<u8> {
    KeyWriter::default().i64(time).finish()
}

fn decode_time(bytes: &[u8]) -> Result<i64> {
    let mut reader = KeyReader::new(bytes);
    let time = reader.i64()?;
    reader.finish()?;
    Ok(time)
}

/// Splits a key that [`time_key`] made into that of the source and the time.
fn split_time_key(key: &[u8]) -> Result<(&[u8], i64)> {
    let (source, time) = key
        .len()
        .checked_sub(TIME_LEN)
        .and_then(|at| key.split_at_checked(at))
        .context("the key of a metrics row is too short")?;
    Ok((source, decode_time(time)?))
}

/// Returns the key of the message of a sensor, whose own key is `source`.
fn message_key(source: &[u8], row: &SensorMinute) -> Vec<u8> {
    let message = KeyWriter::default()
        .i64(row.metrics.process_start)
        .i64(row.metrics.end)
        .finish();
    [source, &message].concat()
}

/// Returns the key of the mark of the hour of `source` that ends at `end`.
fn mark_key(source: &[u8], end: i64) -> Vec<u8> {
    [&time_value(end), source].concat()
}

fn decode_mark_key(key: &[u8]) -> Result<MarkedMetricHour> {
    let mut reader = KeyReader::new(key);
    let end = reader.i64()?;
    let source = read_source(&mut reader)?;
    reader.finish()?;
    Ok(MarkedMetricHour { source, end })
}

/// Returns the first key after `key`.
fn key_after(key: &[u8]) -> Vec<u8> {
    [key, &[0]].concat()
}

/// Returns a key after every row of the source with the key `source` and before
/// those of the next one.
fn after_source(source: &[u8]) -> Vec<u8> {
    [source, &[u8::MAX; TIME_LEN + 1]].concat()
}

/// Returns the options of an iterator over the rows of the source with the key
/// `source` whose time is after `after` and not after `until`, or `None` if no
/// time is.
fn within(source: &[u8], after: Option<i64>, until: Option<i64>) -> Option<ReadOptions> {
    let first = match after {
        Some(after) => after.checked_add(1)?,
        None => i64::MIN,
    };
    let last = until.unwrap_or(i64::MAX);
    if first > last {
        return None;
    }
    let mut opts = ReadOptions::default();
    opts.set_iterate_lower_bound(time_key(source, first));
    opts.set_iterate_upper_bound(key_after(&time_key(source, last)));
    Some(opts)
}

/// Returns the end of the hour of the end time `end`.
fn hour_of(end: i64) -> Result<i64> {
    metric_hour_end(end).with_context(|| format!("the hour of the end time {end} has no end"))
}

fn new_revision() -> Revision {
    rand::random()
}

fn decode_revision(value: &[u8]) -> Result<Revision> {
    Revision::try_from(value).context("invalid revision of a marked hour")
}

/// Returns the customer in the stored row `value` of a host or a Data Store. It
/// is the first field of each of them.
fn customer_of(value: &[u8]) -> Result<Option<u32>> {
    bincode::DefaultOptions::new()
        .allow_trailing_bytes()
        .deserialize(value)
        .context("cannot read the customer of a metrics row")
}

fn decode_minute(source: &MetricSource, end: i64, value: &[u8]) -> Result<MetricMinute> {
    let values = match &source.kind {
        MetricSourceKind::Sensor(_) => super::deserialize(value).map(MetricMinuteValues::Sensor),
        MetricSourceKind::Host => super::deserialize(value).map(MetricMinuteValues::Host),
        MetricSourceKind::DataStore(_) => {
            super::deserialize(value).map(MetricMinuteValues::DataStore)
        }
    }
    .with_context(|| format!("cannot decode the one-minute row of {source:?} at {end}"))?;
    Ok(MetricMinute { end, values })
}

fn decode_hour(source: &MetricSource, end: i64, value: &[u8]) -> Result<MetricHour> {
    let values = match &source.kind {
        MetricSourceKind::Sensor(_) => super::deserialize(value).map(MetricHourValues::Sensor),
        MetricSourceKind::Host => super::deserialize(value).map(MetricHourValues::Host),
        MetricSourceKind::DataStore(_) => {
            super::deserialize(value).map(MetricHourValues::DataStore)
        }
    }
    .with_context(|| format!("cannot decode the one-hour row of {source:?} at {end}"))?;
    Ok(MetricHour { end, values })
}

/// A key and a value as an iterator returns them.
type RawRow = (Box<[u8]>, Box<[u8]>);

fn decode_minutes(
    source: &MetricSource,
    rows: impl Iterator<Item = Result<RawRow, rocksdb::Error>>,
) -> Result<Vec<MetricMinute>> {
    rows.map(|row| {
        let (key, value) = row.context("cannot read one-minute rows")?;
        decode_minute(source, split_time_key(&key)?.1, &value)
    })
    .collect()
}

fn decode_hours(
    source: &MetricSource,
    rows: impl Iterator<Item = Result<RawRow, rocksdb::Error>>,
) -> Result<Vec<MetricHour>> {
    rows.map(|row| {
        let (key, value) = row.context("cannot read one-hour rows")?;
        decode_hour(source, split_time_key(&key)?.1, &value)
    })
    .collect()
}

/// Reads, within `txn`, the value of `key`, so that `txn` conflicts with any
/// other write of the key, also if there is none.
fn get_for_update(txn: &Txn<'_>, map: &Map<'_>, key: &[u8]) -> Result<Option<Vec<u8>>> {
    txn.get_for_update_cf(map.cf, key, EXCLUSIVE)
        .context("cannot read the metrics tables")
}

fn put(txn: &Txn<'_>, map: &Map<'_>, key: &[u8], value: &[u8]) -> Result<()> {
    txn.put_cf(map.cf, key, value)
        .context("cannot write the metrics tables")
}

fn delete(txn: &Txn<'_>, map: &Map<'_>, key: &[u8]) -> Result<()> {
    txn.delete_cf(map.cf, key)
        .context("cannot delete from the metrics tables")
}
