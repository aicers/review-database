//! The retention of the DAI observation tables, and their part of a
//! customer's deletion.
//!
//! Retention scans each table outside any transaction and then removes or
//! folds what it found in transactions of at most
//! [`ROWS_PER_TRANSACTION`](super::ROWS_PER_TRANSACTION) rows, each row read
//! for update and checked again before it is changed, so a row a concurrent
//! write changed in between is decided from its new value.
//!
//! How long the history of a customer is kept is a setting of the customer.
//! A run reads the settings of every customer once, at its start, into
//! [`HistoryStarts`], and decides every row of the history by it.
//!
//! # Steps
//!
//! A run is made step by step, so that a caller that shares the store under a
//! lock can release it between two steps; other callers get their turn only if
//! it does. [`DaiRetentionRun`] holds the time of the run, the periods and the
//! [`Place`] where the next step goes on, and none of it is stored. A step
//! belongs to one rule:
//!
//! - Folding deals with one sensor and kind in a step, at most
//!   [`OBSERVATIONS_PER_STEP`] rows of it. The sensors and kinds are those of
//!   `dai cursors`: storing an observation requires the cursor row of its
//!   sensor and kind, and the deletion of a customer's data removes the cursor
//!   row only together with the last observation of it, so one that is cut short
//!   leaves no observation that a run does not find. The old rows of a sensor
//!   and kind are the first of it, and the search for them is bounded on both
//!   sides, so it visits no other row, nor the markers `RocksDB` keeps for the
//!   rows deleted of other sensors and kinds.
//! - Deleting the expired summaries visits at most
//!   [`SUMMARIES_VISITED_PER_STEP`] rows in a step and deletes at most
//!   [`SUMMARIES_DELETED_PER_STEP`]. Deleting the expired rows of `dai ip sent`
//!   is bounded the same way, by [`SENT_VISITED_PER_STEP`] and
//!   [`SENT_DELETED_PER_STEP`].
//! - Every other rule is one step.
//!
//! The place moves on only after a transaction has committed, so a step that
//! failed leaves what it committed, and the next one repeats at most the
//! transaction that failed and the search after it.
//!
//! Anything can happen between two steps. `dai observations` and `dai
//! observation summaries` are read only where observations are stored, folded
//! and deleted, so a run that is half done changes no other answer. Folding a
//! row and deleting it are one transaction, as is storing an observation of an
//! old slot into its summary together with the row of the slot, so what was
//! stored for a slot is always in exactly one of the two tables. A row that is
//! gone when its turn comes is passed over. A run that finds the database
//! reopened, as a restore leaves it, starts from the beginning.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::{Context, Result};
use review_protocol::types::DaiObservationKind;
use rocksdb::{IteratorMode, ReadOptions};

use super::{
    CustomerSensors, Dai, DaiSettings, KeyReader, KeyWriter, ROWS_PER_TRANSACTION, RawRow, Txn,
    cursor::{CursorRow, DAY, RECENT_DAYS, date_of, decode_pair_key, pair_key},
    customer_key,
    lost_sensor::decode_departure_key,
    observation::{
        ActivityRow, DaiCounterKind, GapRow, ObservationRow, PER_SLOT_AGE, SeenRow, SendRow,
        decode_counter_key, decode_observation_key, decode_pending_key, summary_key,
    },
    sensor_key,
};
use crate::{CustomerDataDeletionJob, CustomerSensorPart, Map, Table};

/// The age after which a pending observation is deleted unapplied, and a
/// re-extract mark removed: 30 days.
const RECENT_AGE: i64 = 30 * DAY;
/// The age after which a send is deleted, finished or not: one day.
const SEND_AGE: i64 = DAY;
/// The most old observations one step of a run folds.
const OBSERVATIONS_PER_STEP: usize = 25_000;
/// The most observation summaries one step of a run visits.
const SUMMARIES_VISITED_PER_STEP: usize = 200_000;
/// The most expired observation summaries one step of a run deletes.
const SUMMARIES_DELETED_PER_STEP: usize = 50_000;
/// The most rows of `dai ip sent` one step of a run visits.
const SENT_VISITED_PER_STEP: usize = 100_000;
/// The most expired rows of `dai ip sent` one step of a run deletes.
const SENT_DELETED_PER_STEP: usize = 10_000;

/// One run of retention, made step by step.
///
/// [`Store::apply_dai_retention_step`](crate::Store::apply_dai_retention_step)
/// makes the next step and describes the rules. The run holds its time, the
/// history periods it read in its first step and the place where the next step
/// goes on. Nothing of it is stored: a run can be dropped at any time, and a
/// new one finds what is left.
///
/// A run is used with one [`Store`](crate::Store) only.
#[derive(Debug)]
pub struct DaiRetentionRun {
    /// The time the rules are applied at, in every step.
    now: i64,
    limits: StepLimits,
    /// What the first step read; `None` before it.
    begun: Option<Begun>,
    place: Place,
}

impl DaiRetentionRun {
    /// Creates a run that applies the rules at the time `now`, in nanoseconds
    /// since the UNIX epoch, in every step.
    #[must_use]
    pub fn new(now: i64) -> Self {
        Self::with_limits(now, StepLimits::default())
    }

    /// Creates a run at the time `now` whose steps keep to `limits`.
    pub(super) fn with_limits(now: i64, limits: StepLimits) -> Self {
        Self {
            now,
            limits,
            begun: None,
            place: Place::default(),
        }
    }

    /// Returns the rule the next step belongs to.
    #[cfg(test)]
    pub(super) fn place(&self) -> &Place {
        &self.place
    }
}

/// How much a step of a run does at most. Each limit is at least 1.
#[derive(Clone, Copy, Debug)]
pub(super) struct StepLimits {
    /// The old observations folded.
    pub(super) folded: usize,
    /// The expired summaries looked for.
    pub(super) summaries: ExpiryLimits,
    /// The expired rows of `dai ip sent` looked for.
    pub(super) sent: ExpiryLimits,
}

impl Default for StepLimits {
    fn default() -> Self {
        Self {
            folded: OBSERVATIONS_PER_STEP,
            summaries: ExpiryLimits {
                visited: SUMMARIES_VISITED_PER_STEP,
                deleted: SUMMARIES_DELETED_PER_STEP,
            },
            sent: ExpiryLimits {
                visited: SENT_VISITED_PER_STEP,
                deleted: SENT_DELETED_PER_STEP,
            },
        }
    }
}

/// How many rows a deletion of expired rows visits and deletes at most.
#[derive(Clone, Copy, Debug)]
pub(super) struct ExpiryLimits {
    pub(super) visited: usize,
    pub(super) deleted: usize,
}

/// What a run holds from its first step on.
#[derive(Debug)]
struct Begun {
    /// How often the database had been reopened; see
    /// [`StateDb::reopens`](crate::tables::StateDb::reopens).
    reopens: u64,
    starts: HistoryStarts,
}

/// The rule the next step of a run belongs to, in the order the rules are
/// applied in, and where in it the step goes on.
#[derive(Debug)]
pub(super) enum Place {
    Observations(FoldPlace),
    Pending,
    Sends,
    Marks,
    /// The expired summaries, with the first key not visited yet; `None` before
    /// the first.
    Summaries(Option<Vec<u8>>),
    IpActivity,
    /// The expired rows of `dai ip sent`, with the first key not visited yet; `None`
    /// before the first.
    IpSent(Option<Vec<u8>>),
    RecordGaps,
    Gaps,
    HostRows,
    Counters,
    RangeRows,
    ActiveQueries,
    Coverage,
    Devices,
    Netbios,
    Radius,
    Accounts,
    /// Every rule is applied.
    Finished,
}

impl Default for Place {
    fn default() -> Self {
        Self::Observations(FoldPlace::default())
    }
}

/// Where a run goes on folding the old observations.
#[derive(Debug, Default)]
pub(super) struct FoldPlace {
    /// The key in `dai cursors` of the sensor and kind dealt with last; `None`
    /// before the first.
    pair: Option<Box<[u8]>>,
    /// The first key that an old observation of `pair` not folded yet can have;
    /// `None` once all are folded.
    from: Option<Vec<u8>>,
}

/// Returns the first key after `key`.
fn key_after(key: &[u8]) -> Vec<u8> {
    [key, &[0]].concat()
}

/// The start of the history period of each customer in one retention run: a
/// row of the history whose time is before its customer's has expired.
#[derive(Debug)]
pub(super) struct HistoryStarts {
    /// That of the default settings, for a customer without stored ones and
    /// for a sensor without a customer.
    default: i64,
    /// Those of the customers with stored settings.
    customers: HashMap<u32, i64>,
}

impl HistoryStarts {
    /// Returns the start of the history period of `customer`.
    pub(super) fn of(&self, customer: u32) -> i64 {
        self.customers
            .get(&customer)
            .copied()
            .unwrap_or(self.default)
    }

    /// Returns the start of the history period of the customer that `key`,
    /// the key of a row keyed by customer, starts with.
    pub(super) fn of_key(&self, key: &[u8]) -> Result<i64> {
        Ok(self.of(KeyReader::new(key).u32()?))
    }

    /// Returns the start of the history period of the customer `sensors`
    /// gives the sensor that `key`, the key of a row keyed by sensor, starts
    /// with, or the default one if it gives none.
    fn of_sensor_key(&self, sensors: &CustomerSensors, key: &[u8]) -> Result<i64> {
        let sensor = KeyReader::new(key).str()?;
        Ok(sensors
            .customer(&sensor)
            .map_or(self.default, |customer| self.of(customer)))
    }
}

impl Dai<'_> {
    /// Makes the next step of `run` and returns whether the run is finished, as
    /// [`Store::apply_dai_retention_step`](crate::Store::apply_dai_retention_step)
    /// describes. `reopens` is how often the database has been reopened.
    #[allow(clippy::too_many_lines)] // Every rule, in the order they are applied.
    pub(crate) fn retention_step(&self, run: &mut DaiRetentionRun, reopens: u64) -> Result<bool> {
        if matches!(run.place, Place::Finished) {
            return Ok(true);
        }
        let now = run.now;
        let begun = match run.begun.take() {
            Some(begun) if begun.reopens == reopens => begun,
            _ => {
                // The first step, or a restored database, to which neither the
                // periods nor the place applies.
                run.place = Place::default();
                Begun {
                    reopens,
                    starts: self.history_starts(now)?,
                }
            }
        };
        let starts = &run.begun.insert(begun).starts;
        run.place = match &mut run.place {
            Place::Observations(place) => {
                if !self.fold_next_observations(now, run.limits.folded, place)? {
                    return Ok(false);
                }
                Place::Pending
            }
            Place::Pending => {
                self.expire_pending(now)?;
                Place::Sends
            }
            Place::Sends => {
                self.expire_sends(now)?;
                Place::Marks
            }
            Place::Marks => {
                self.expire_marks(now)?;
                Place::Summaries(None)
            }
            Place::Summaries(from) => {
                let last_seen =
                    |value: &[u8]| Ok(super::super::deserialize::<SeenRow>(value)?.last_seen);
                let limits = run.limits.summaries;
                if !self.delete_expired_of_sensors(
                    &self.summaries,
                    starts,
                    last_seen,
                    limits,
                    from,
                )? {
                    return Ok(false);
                }
                Place::IpActivity
            }
            Place::IpActivity => {
                self.delete_expired(&self.ip_activity, starts, |value| {
                    Ok(super::super::deserialize::<ActivityRow>(value)?.last_seen)
                })?;
                Place::IpSent(None)
            }
            Place::IpSent(from) => {
                if !self.delete_next_where(
                    &self.ip_sent,
                    run.limits.sent,
                    from,
                    |_| Ok(()),
                    |(), key, value| {
                        Ok(super::super::deserialize::<i64>(value)? < starts.of_key(key)?)
                    },
                )? {
                    return Ok(false);
                }
                Place::RecordGaps
            }
            Place::RecordGaps => {
                self.expire_record_gaps(now)?;
                Place::Gaps
            }
            Place::Gaps => {
                self.expire_sensor_gaps(starts)?;
                self.expire_cut_slots(now, starts)?;
                Place::HostRows
            }
            Place::HostRows => {
                self.apply_host_retention(now, starts)?;
                Place::Counters
            }
            Place::Counters => {
                self.expire_counters(now)?;
                Place::RangeRows
            }
            Place::RangeRows => {
                self.expire_range_rows(now)?;
                Place::ActiveQueries
            }
            Place::ActiveQueries => {
                self.apply_active_query_retention(now, starts)?;
                Place::Coverage
            }
            Place::Coverage => {
                self.expire_coverage(now)?;
                Place::Devices
            }
            Place::Devices => {
                self.apply_device_retention(now, starts)?;
                Place::Netbios
            }
            Place::Netbios => {
                self.apply_netbios_retention(now, starts)?;
                Place::Radius
            }
            Place::Radius => {
                self.apply_radius_retention(now, starts)?;
                Place::Accounts
            }
            Place::Accounts => {
                self.apply_account_retention(now, starts)?;
                Place::Finished
            }
            Place::Finished => Place::Finished,
        };
        Ok(matches!(run.place, Place::Finished))
    }

    /// Makes a whole run at the time `now`, for the tests.
    #[cfg(test)]
    pub(crate) fn apply_whole_retention(&self, now: i64) -> Result<()> {
        let mut run = DaiRetentionRun::new(now);
        while !self.retention_step(&mut run, 0)? {}
        Ok(())
    }

    /// Reads the start of the history period of every customer at `now`.
    pub(super) fn history_starts(&self, now: i64) -> Result<HistoryStarts> {
        let mut customers = HashMap::new();
        for (key, value) in self.scan_rows(&self.settings, &[], |_, _| Ok(true))? {
            let mut reader = KeyReader::new(&key);
            let customer = reader.u32()?;
            reader.finish()?;
            let settings: DaiSettings = super::super::deserialize(&value)
                .with_context(|| format!("cannot read the DAI settings of customer {customer}"))?;
            customers.insert(customer, settings.history_start(now));
        }
        Ok(HistoryStarts {
            default: DaiSettings::default().history_start(now),
            customers,
        })
    }

    /// Deletes every row of `map`, a table keyed by customer, whose time,
    /// which `time` reads from its value, is before the start of its
    /// customer's history period.
    pub(super) fn delete_expired(
        &self,
        map: &Map<'_>,
        starts: &HistoryStarts,
        time: impl Fn(&[u8]) -> Result<i64>,
    ) -> Result<()> {
        self.delete_where(map, |key, value| Ok(time(value)? < starts.of_key(key)?))
    }

    /// Deletes the rows of `map`, a table keyed by sensor, whose time, which
    /// `time` reads from its value, is before the start of the history
    /// period of the sensor's current customer, from the key `from` on, or from
    /// the first row without one, until `limits` are reached.
    ///
    /// Returns whether it came to the end of the table. If it did not, or if it
    /// fails, `from` is where to go on.
    ///
    /// The customer is decided again in the transaction that deletes a row,
    /// so a sensor that moved since the scan follows its new customer.
    fn delete_expired_of_sensors(
        &self,
        map: &Map<'_>,
        starts: &HistoryStarts,
        time: impl Fn(&[u8]) -> Result<i64>,
        limits: ExpiryLimits,
        from: &mut Option<Vec<u8>>,
    ) -> Result<bool> {
        self.delete_next_where(
            map,
            limits,
            from,
            |txn| self.customer_sensors_in(txn),
            |sensors, key, value| Ok(time(value)? < starts.of_sensor_key(sensors, key)?),
        )
    }

    /// Deletes the rows of `map` that `expired` selects, from the key `from` on, or from
    /// the first row without one, until `limits` are reached.
    ///
    /// `expired` is given what `known` reads, once for the scan and again in each
    /// transaction, where each row is read for update and checked again before it is
    /// deleted.
    ///
    /// Returns whether it came to the end of the table. If it did not, or if it
    /// fails, `from` is where to go on.
    fn delete_next_where<K>(
        &self,
        map: &Map<'_>,
        limits: ExpiryLimits,
        from: &mut Option<Vec<u8>>,
        known: impl Fn(&Txn<'_>) -> Result<K>,
        expired: impl Fn(&K, &[u8], &[u8]) -> Result<bool>,
    ) -> Result<bool> {
        let known_now = self.read(&known)?;
        let mut opts = ReadOptions::default();
        if let Some(from) = from.as_deref() {
            opts.set_iterate_lower_bound(from);
        }
        // The values, which can be large, are not kept.
        let mut keys = Vec::new();
        let mut visited = 0;
        let mut rest = None;
        for entry in self.db.iterator_cf_opt(map.cf, opts, IteratorMode::Start) {
            let (key, value) = entry.context("cannot read DAI tables")?;
            visited += 1;
            let is_expired = expired(&known_now, &key, &value)?;
            let after = key_after(&key);
            if is_expired {
                keys.push(key);
            }
            if visited == limits.visited || keys.len() == limits.deleted {
                rest = Some(after);
                break;
            }
        }
        #[cfg(test)]
        run_sensor_rows_scanned_hook(self.db);
        for chunk in keys.chunks(ROWS_PER_TRANSACTION) {
            self.write(|txn| {
                let known = known(txn)?;
                for key in chunk {
                    Self::delete_if(txn, map, key, |key, value| expired(&known, key, value))?;
                }
                Ok(())
            })?;
            *from = chunk.last().map(|key| key_after(key));
        }
        let is_end = rest.is_none();
        if !is_end {
            *from = rest;
        }
        Ok(is_end)
    }

    /// Deletes the gaps, and the times in which customers had sensors they lost,
    /// that ended before the start of the history period of their customer,
    /// whoever has the sensor now.
    fn expire_sensor_gaps(&self, starts: &HistoryStarts) -> Result<()> {
        self.delete_expired(&self.sensor_gaps, starts, |value| {
            Ok(super::super::deserialize::<GapRow>(value)?.end)
        })?;
        self.delete_where(&self.sensor_departures, |key, _| {
            let (customer, _, until) = decode_departure_key(key)?;
            Ok(until < starts.of(customer))
        })
    }

    /// Deletes every row of `map` that `expired` selects, each read for
    /// update and checked again in the transaction that deletes it.
    pub(super) fn delete_where(
        &self,
        map: &Map<'_>,
        expired: impl Fn(&[u8], &[u8]) -> Result<bool>,
    ) -> Result<()> {
        let rows = self.scan_rows(map, &[], |key, value| expired(key, value))?;
        for chunk in rows.chunks(ROWS_PER_TRANSACTION) {
            self.write(|txn| {
                for (key, _) in chunk {
                    Self::delete_if(txn, map, key, &expired)?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Deletes, within `txn`, the row of `map` stored under `key`, read for
    /// update, if there is one and `expired` selects it.
    fn delete_if(
        txn: &Txn<'_>,
        map: &Map<'_>,
        key: &[u8],
        expired: impl Fn(&[u8], &[u8]) -> Result<bool>,
    ) -> Result<()> {
        if let Some(value) = txn
            .get_for_update_cf(map.cf, key, crate::EXCLUSIVE)
            .map_err(anyhow::Error::from)?
            && expired(key, &value)?
        {
            Self::delete_row(txn, map, key)?;
        }
        Ok(())
    }

    /// Deletes the counters dated more than 30 days before the date of `now`,
    /// and the per-day account creation tallies, each read only on its own day,
    /// of the days before it.
    fn expire_counters(&self, now: i64) -> Result<()> {
        let today = date_of(now)?;
        let oldest = i64::from(today) - i64::from(RECENT_DAYS);
        self.delete_where(&self.counters, |key, _| {
            let (_, counter, date, _) = decode_counter_key(key)?;
            Ok(i64::from(date) < oldest
                || (DaiCounterKind::is_creation_tally(counter) && date < today))
        })
    }

    /// Folds at most `max` of the per-slot observations of one sensor and kind
    /// whose slot started more than 7 days before `now`, going on at `place`:
    /// with the rest of the sensor and kind there, or with the next one.
    ///
    /// Returns whether no sensor and kind was left. `place` moves on with each
    /// transaction committed.
    fn fold_next_observations(&self, now: i64, max: usize, place: &mut FoldPlace) -> Result<bool> {
        let (pair, from) = match (&place.pair, &place.from) {
            (Some(pair), Some(from)) => (pair.clone(), from.clone()),
            (last, _) => {
                let Some(next) = self.pair_after(last.as_deref())? else {
                    return Ok(true);
                };
                let from = next.to_vec();
                (next, from)
            }
        };
        let keys = self.old_observations(&pair, &from, now, max)?;
        let is_last = keys.len() < max;
        place.pair = Some(pair);
        place.from = Some(from);
        for chunk in keys.chunks(ROWS_PER_TRANSACTION) {
            self.fold_observations(chunk)?;
            if let Some(last) = chunk.last() {
                place.from = Some(key_after(last));
            }
        }
        if is_last {
            place.from = None;
        }
        Ok(false)
    }

    /// Returns the key of the row of `dai cursors` after the one of the key
    /// `last`, or of the first row, or `None` if there is none.
    fn pair_after(&self, last: Option<&[u8]>) -> Result<Option<Box<[u8]>>> {
        let mut opts = ReadOptions::default();
        if let Some(last) = last {
            opts.set_iterate_lower_bound(key_after(last));
        }
        self.db
            .iterator_cf_opt(self.cursors.cf, opts, IteratorMode::Start)
            .next()
            .map(|entry| entry.map(|(key, _)| key))
            .transpose()
            .context("cannot read DAI cursors")
    }

    /// Returns the keys, in order and at most `max`, of the per-slot
    /// observations of the sensor and kind `pair` whose slot started more than 7
    /// days before `now`, from the key `from` on.
    ///
    /// These rows come first of their sensor and kind. Both ends are bounds of
    /// the iterator, so it visits no other row, and none of the markers of
    /// deleted rows that `RocksDB` keeps outside of them.
    pub(super) fn old_observations(
        &self,
        pair: &[u8],
        from: &[u8],
        now: i64,
        max: usize,
    ) -> Result<Vec<Box<[u8]>>> {
        let oldest = now.saturating_sub(PER_SLOT_AGE);
        let end = [pair, &KeyWriter::default().i64(oldest).finish()].concat();
        let mut opts = ReadOptions::default();
        opts.set_iterate_lower_bound(from);
        opts.set_iterate_upper_bound(end);
        self.db
            .iterator_cf_opt(self.observations.cf, opts, IteratorMode::Start)
            .take(max)
            .map(|entry| {
                #[cfg(test)]
                OBSERVATIONS_VISITED.with(|count| count.set(count.get() + 1));
                entry
                    .map(|(key, _)| key)
                    .context("cannot read DAI observations")
            })
            .collect()
    }

    /// Folds, in one transaction, the per-slot observations stored under `keys`
    /// into the summaries, each into that of its channel, deleting them. One
    /// that is gone is passed over.
    ///
    /// Rows of two customers are never merged: a row replaces a summary of
    /// another customer, except that one of an earlier customer is dropped if
    /// the summary is of the customer the sensor has now.
    fn fold_observations(&self, keys: &[Box<[u8]>]) -> Result<()> {
        self.write(|txn| {
            let sensors = self.customer_sensors_in(txn)?;
            for key in keys {
                let Some(row) = Self::get_row::<ObservationRow>(txn, &self.observations, key)?
                else {
                    continue;
                };
                let (sensor, kind, _, hash, channel) = decode_observation_key(key)?;
                let summary = summary_key(&sensor, kind, &hash, channel.as_ref());
                let folded = match Self::get_row::<SeenRow>(txn, &self.summaries, &summary)? {
                    Some(stored) if stored.customer_id == row.customer_id => {
                        stored.widened(&row.body, row.first_seen, row.last_seen)
                    }
                    Some(stored) if sensors.customer(&sensor) == Some(stored.customer_id) => stored,
                    _ => SeenRow {
                        customer_id: row.customer_id,
                        body: row.body,
                        first_seen: row.first_seen,
                        last_seen: row.last_seen,
                    },
                };
                Self::put_row(txn, &self.summaries, &summary, &folded)?;
                Self::delete_row(txn, &self.observations, key)?;
            }
            Ok(())
        })
    }

    /// Deletes the pending observations whose slot started more than 30
    /// days before `now`, adding each to the "not applied" counter of its
    /// own customer, and recomputes the earliest pending slot of each
    /// (sensor, kind) it deleted from and the sensor's resolver point, if it
    /// has one, in one transaction per sensor.
    fn expire_pending(&self, now: i64) -> Result<()> {
        let oldest = now.saturating_sub(RECENT_AGE);
        let rows = self.scan_rows(&self.pending, &[], |key, _| {
            let (_, slot_start, _, _, _) = decode_pending_key(key)?;
            Ok(slot_start < oldest)
        })?;
        for (sensor, keys) in pending_by_sensor(rows)? {
            for chunk in keys.chunks(ROWS_PER_TRANSACTION) {
                self.write(|txn| {
                    for (customer, deleted) in
                        self.delete_pending_rows(txn, &sensor, chunk, |_| true)?
                    {
                        self.add_counter(txn, customer, DaiCounterKind::NotApplied, now, deleted)?;
                    }
                    self.refresh_resolver_point(txn, &sensor)
                })?;
            }
        }
        Ok(())
    }

    /// Deletes received pending rows selected by the frozen moves and repairs their cursors.
    pub(in crate::tables) fn release_pending(
        &self,
        tx: &Txn<'_>,
        moves: &[super::super::confirmation_release::Move],
        received: &BTreeSet<Vec<u8>>,
    ) -> Result<()> {
        let names: BTreeSet<_> = moves.iter().map(|moved| moved.sensor.as_str()).collect();
        let mut keys_by_sensor: BTreeMap<String, Vec<Box<[u8]>>> = BTreeMap::new();
        for key in received {
            let (sensor, ..) = decode_pending_key(key)?;
            if names.contains(sensor.as_str()) {
                keys_by_sensor
                    .entry(sensor)
                    .or_default()
                    .push(key.clone().into_boxed_slice());
            }
        }
        for moved in moves {
            if let Some(keys) = keys_by_sensor.get(&moved.sensor) {
                self.delete_pending_rows(tx, &moved.sensor, keys, |row| {
                    row.customer_id == moved.customer && row.last_seen >= moved.time
                })?;
            }
            self.refresh_resolver_point(tx, &moved.sensor)?;
        }
        Ok(())
    }

    /// Deletes, within `txn`, those of the pending rows `keys` of `sensor` that
    /// `selected` selects, each read for update, and recomputes the earliest
    /// pending slot of each kind it deleted from. Returns how many rows of each
    /// customer it deleted.
    fn delete_pending_rows(
        &self,
        txn: &Txn<'_>,
        sensor: &str,
        keys: &[Box<[u8]>],
        selected: impl Fn(&SeenRow) -> bool,
    ) -> Result<BTreeMap<u32, u64>> {
        let mut deleted: BTreeMap<u32, u64> = BTreeMap::new();
        let mut kinds = BTreeSet::new();
        for key in keys {
            let Some(row) =
                Self::get_row::<SeenRow>(txn, &self.pending, key)?.filter(|row| selected(row))
            else {
                continue;
            };
            let (_, _, kind, _, _) = decode_pending_key(key)?;
            Self::delete_row(txn, &self.pending, key)?;
            super::super::confirmation_release::removed_pending(self.db, txn, key)?;
            *deleted.entry(row.customer_id).or_default() += 1;
            kinds.insert(super::kind_number(kind));
        }
        self.recompute_earliest_pending_of(txn, sensor, kinds)?;
        Ok(deleted)
    }

    /// Writes, within `txn`, the resolver point of `sensor` as it is now, if it
    /// has one.
    fn refresh_resolver_point(&self, txn: &Txn<'_>, sensor: &str) -> Result<()> {
        let point = super::device::resolver_point_key(sensor);
        if Self::get_row::<Option<i64>>(txn, &self.resolver_points, &point)?.is_some() {
            self.write_resolver_point(txn, sensor)?;
        }
        Ok(())
    }

    /// Sets, within `txn`, the earliest pending slot of (`sensor`, `kind`)
    /// to the earliest slot start among its pending rows as `txn` sees them,
    /// or removes it if there is none.
    ///
    /// The earliest pending row is read for update before the untracked scan
    /// of the pending rows, so a store that adds a pending row after that
    /// read, and so writes the earliest pending row, conflicts with `txn`;
    /// one that committed before it is seen by the scan.
    pub(super) fn recompute_earliest_pending(
        &self,
        txn: &Txn<'_>,
        sensor: &str,
        kind: DaiObservationKind,
    ) -> Result<()> {
        let key = pair_key(sensor, kind);
        Self::get_row::<i64>(txn, &self.earliest_pending, &key)?;
        let mut earliest = None;
        for (pending, _) in Self::scan(&self.pending, txn, &sensor_key(sensor))? {
            let (_, slot_start, row_kind, _, _) = decode_pending_key(&pending)?;
            if row_kind == kind {
                earliest = Some(slot_start);
                break;
            }
        }
        #[cfg(test)]
        super::run_pending_scanned_hook(self.db);
        match earliest {
            Some(slot_start) => Self::put_row(txn, &self.earliest_pending, &key, &slot_start),
            None => Self::delete_row(txn, &self.earliest_pending, &key),
        }
    }

    /// Deletes the sends created more than one day before `now`, finished
    /// or not, with their staged parts.
    fn expire_sends(&self, now: i64) -> Result<()> {
        let oldest = now.saturating_sub(SEND_AGE);
        let expired = |value: &[u8]| -> Result<bool> {
            Ok(super::super::deserialize::<SendRow>(value)?.created < oldest)
        };
        let rows = self.scan_rows(&self.slot_sends, &[], |_, value| expired(value))?;
        for chunk in rows.chunks(ROWS_PER_TRANSACTION) {
            self.write(|txn| {
                for (key, _) in chunk {
                    let Some(row) = Self::get_row::<SendRow>(txn, &self.slot_sends, key)? else {
                        continue;
                    };
                    if row.created >= oldest {
                        continue;
                    }
                    for (part, _) in Self::scan(&self.send_parts, txn, key)? {
                        Self::delete_row(txn, &self.send_parts, &part)?;
                    }
                    Self::delete_row(txn, &self.slot_sends, key)?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Removes from every cursor row the re-extract marks whose slot
    /// started more than 30 days before `now`.
    fn expire_marks(&self, now: i64) -> Result<()> {
        let oldest = now.saturating_sub(RECENT_AGE);
        let has_old = |row: &CursorRow| row.marks.keys().next().is_some_and(|s| *s < oldest);
        let rows = self.scan_rows(&self.cursors, &[], |_, value| {
            Ok(has_old(&super::super::deserialize(value)?))
        })?;
        for chunk in rows.chunks(ROWS_PER_TRANSACTION) {
            self.write(|txn| {
                for (key, _) in chunk {
                    let Some(mut row) = Self::get_row::<CursorRow>(txn, &self.cursors, key)? else {
                        continue;
                    };
                    if has_old(&row) {
                        row.marks.retain(|slot_start, _| *slot_start >= oldest);
                        Self::put_row(txn, &self.cursors, key, &row)?;
                    }
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    // ---- Customer deletion ----

    /// Deletes the sensor-keyed observation rows and the record gaps of `names`, the
    /// names the deletion owns, with their resolver points after their pending rows,
    /// then their range days, then the sends of the sensors in the customer's deletion
    /// job that began while the customer had them, and then the late subnets,
    /// observations, summaries, pending observations and receipts of the customer
    /// that are left, of whatever sensor.
    pub(super) fn delete_observation_rows(
        &self,
        customer_id: u32,
        names: &BTreeSet<String>,
    ) -> Result<()> {
        let maps = [
            &self.slot_sends,
            &self.send_parts,
            &self.sensor_kind_receipts,
            &self.summaries,
            &self.record_gaps,
        ];
        for name in names {
            self.delete_observations_and_cursors(name)?;
            let prefix = sensor_key(name);
            for map in maps {
                self.delete_prefix(map, &prefix)?;
            }
            self.delete_pending_of(name)?;
            self.delete_resolver_point(name)?;
        }
        self.delete_range_days(customer_id, names)?;
        self.delete_sends_of_job(customer_id, names)?;
        self.delete_observations_naming(customer_id)?;
        self.delete_receipts_naming(customer_id)
    }

    /// Deletes the per-slot observations of `sensor`, and then its cursor rows,
    /// each in one transaction with what was stored of its kind meanwhile.
    ///
    /// Retention finds the observations by the cursor rows, so none may be left
    /// without its own, also if the deletion is cut short. A store writes the
    /// cursor row it needs. The row is read for update before the untracked scan
    /// of the observations, so a store that commits after that read conflicts,
    /// and the scan sees what one before it stored.
    fn delete_observations_and_cursors(&self, sensor: &str) -> Result<()> {
        let prefix = sensor_key(sensor);
        self.delete_prefix(&self.observations, &prefix)?;
        for pair in self.scan_keys(&self.cursors, &prefix)? {
            self.write(|txn| {
                txn.get_for_update_cf(self.cursors.cf, &pair, crate::EXCLUSIVE)
                    .context("cannot read DAI cursors")?;
                for (key, _) in Self::scan(&self.observations, txn, &pair)? {
                    Self::delete_row(txn, &self.observations, &key)?;
                }
                #[cfg(test)]
                super::run_prefix_hook(self.db, &self.cursors, super::PrefixStep::Listed);
                Self::delete_row(txn, &self.cursors, &pair)
            })?;
        }
        Ok(())
    }

    /// Deletes the sends of the sensors in the deletion job of the customer that
    /// are not among `names`, whose sends are all deleted already. Without a job
    /// it deletes none.
    ///
    /// A sensor the customer still has by its last period, and that no node gives
    /// to another customer, loses all its sends. Of any other, which can have
    /// sends of another customer, only the unfinished ones that began in a period
    /// of the customer are deleted, each with its parts.
    ///
    /// The periods of an unfinished job are right. Once it is finished, the sensor
    /// can have been given to another customer, so a period without an end tells
    /// nothing any more. One with an end stays right. A finished job with a period
    /// without an end does not become unfinished again.
    fn delete_sends_of_job(&self, customer_id: u32, names: &BTreeSet<String>) -> Result<()> {
        let Some(job) = Table::<CustomerDataDeletionJob>::open(self.db)
            .context("the customer deletion job table does not exist")?
            .get(customer_id)?
        else {
            return Ok(());
        };
        let unfinished = job.is_unfinished();
        let of_others: BTreeSet<String> = self
            .read(|txn| self.nodes()?.sensor_names_in_transaction(txn))?
            .into_iter()
            .filter(|(customer, _)| *customer != customer_id)
            .map(|(_, name)| name)
            .collect();
        for of_sensor in job.sensor_periods {
            let name = of_sensor.sensor;
            if names.contains(&name) {
                continue;
            }
            let mut periods = of_sensor.periods;
            periods.retain(|period| unfinished || period.end.is_some());
            let still_has = periods.last().is_some_and(|period| period.end.is_none());
            if still_has && !of_others.contains(&name) {
                let prefix = sensor_key(&name);
                self.delete_prefix(&self.slot_sends, &prefix)?;
                self.delete_prefix(&self.send_parts, &prefix)?;
            } else {
                self.delete_unfinished_sends(&name, &periods)?;
            }
        }
        Ok(())
    }

    /// Deletes the unfinished sends of `sensor` that began in one of `periods`,
    /// with their parts. Each is read for update and checked again in the
    /// transaction that deletes it, so a part stored meanwhile goes too, and a
    /// send finished meanwhile stays.
    fn delete_unfinished_sends(&self, sensor: &str, periods: &[CustomerSensorPart]) -> Result<()> {
        let selected = |row: &SendRow| {
            !row.finished && periods.iter().any(|period| period.contains(row.created))
        };
        let rows = self.scan_rows(&self.slot_sends, &sensor_key(sensor), |_, value| {
            Ok(selected(&super::super::deserialize(value)?))
        })?;
        #[cfg(test)]
        run_sensor_rows_scanned_hook(self.db);
        for chunk in rows.chunks(ROWS_PER_TRANSACTION) {
            self.write(|txn| {
                for (key, _) in chunk {
                    if let Some(row) = Self::get_row::<SendRow>(txn, &self.slot_sends, key)?
                        && selected(&row)
                    {
                        self.discard_send(txn, key, &row)?;
                    }
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Deletes the observations, summaries and pending observations of the
    /// customer of every sensor, recomputing the earliest pending slots and the
    /// resolver point, if it has one, of each sensor it deletes pending ones of.
    ///
    /// A sensor that moved to another customer leaves such rows behind, and no
    /// list of the customer's sensors has to name it. An observation left would
    /// become a summary of the customer once retention folds it.
    fn delete_observations_naming(&self, customer_id: u32) -> Result<()> {
        self.delete_where(&self.observations, |_, value| {
            Ok(super::super::deserialize::<ObservationRow>(value)?.customer_id == customer_id)
        })?;
        self.delete_where(&self.summaries, |_, value| {
            Ok(super::super::deserialize::<SeenRow>(value)?.customer_id == customer_id)
        })?;
        let rows = self.scan_rows(&self.pending, &[], |_, value| {
            Ok(super::super::deserialize::<SeenRow>(value)?.customer_id == customer_id)
        })?;
        for (sensor, keys) in pending_by_sensor(rows)? {
            for chunk in keys.chunks(ROWS_PER_TRANSACTION) {
                self.write(|txn| {
                    self.delete_pending_rows(txn, &sensor, chunk, |row| {
                        row.customer_id == customer_id
                    })?;
                    self.refresh_resolver_point(txn, &sensor)
                })?;
            }
        }
        Ok(())
    }

    /// Deletes the pending observations of `sensor` and its earliest
    /// pending rows.
    ///
    /// Each transaction that deletes pending rows recomputes the earliest
    /// pending slot of every (sensor, kind) it deleted from, so the earliest
    /// pending rows stay correct between the transactions and after an
    /// interrupted call; the last one recomputes those of the kinds that
    /// still have an earliest pending row.
    fn delete_pending_of(&self, sensor: &str) -> Result<()> {
        let prefix = sensor_key(sensor);
        let keys = self.scan_keys(&self.pending, &prefix)?;
        for chunk in keys.chunks(ROWS_PER_TRANSACTION) {
            self.write(|txn| self.delete_pending_rows(txn, sensor, chunk, |_| true))?;
        }
        let mut kinds = BTreeSet::new();
        for (key, _) in self.scan_rows(&self.earliest_pending, &prefix, |_, _| Ok(true))? {
            let (_, kind) = decode_pair_key(&key)?;
            kinds.insert(super::kind_number(kind));
        }
        if kinds.is_empty() {
            return Ok(());
        }
        self.write(|txn| self.recompute_earliest_pending_of(txn, sensor, kinds.clone()))
    }

    /// Recomputes, within `txn`, the earliest pending slot of (`sensor`,
    /// kind) for each kind number in `kinds`.
    fn recompute_earliest_pending_of(
        &self,
        txn: &Txn<'_>,
        sensor: &str,
        kinds: BTreeSet<u8>,
    ) -> Result<()> {
        for number in kinds {
            if let Some(kind) = super::kind_from_number(number) {
                self.recompute_earliest_pending(txn, sensor, kind)?;
            }
        }
        Ok(())
    }

    /// Deletes the customer's address activity, what its addresses sent, range blocks,
    /// range subnets and ignored ranges. Its counters go with its accounts.
    pub(super) fn delete_customer_observation_rows(&self, customer_id: u32) -> Result<()> {
        let prefix = customer_key(customer_id);
        self.delete_prefix(&self.ip_activity, &prefix)?;
        self.delete_prefix(&self.ip_sent, &prefix)?;
        self.delete_prefix(&self.range_blocks, &prefix)?;
        self.delete_prefix(&self.range_subnets, &prefix)?;
        self.delete_prefix(&self.range_ignores, &prefix)
    }
}

/// Returns the keys of the pending rows `rows` by sensor.
fn pending_by_sensor(rows: Vec<RawRow>) -> Result<BTreeMap<String, Vec<Box<[u8]>>>> {
    let mut by_sensor: BTreeMap<String, Vec<Box<[u8]>>> = BTreeMap::new();
    for (key, _) in rows {
        let (sensor, ..) = decode_pending_key(&key)?;
        by_sensor.entry(sensor).or_default().push(key);
    }
    Ok(by_sensor)
}

#[cfg(test)]
thread_local! {
    /// How many rows the searches for old observations visited in this thread.
    pub(super) static OBSERVATIONS_VISITED: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
    /// A hook the tests run once, in the thread that set it, in the next
    /// expiry made in bounded parts or deletion of unfinished sends in that
    /// thread, right after its scan and before the transactions that delete rows.
    static SENSOR_ROWS_SCANNED: std::cell::RefCell<Option<super::TestHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Sets the hook the next expiry made in bounded parts, or deletion of
/// unfinished sends, in this thread runs after its scan.
#[cfg(test)]
pub(super) fn set_sensor_rows_scanned_hook(hook: super::TestHook) {
    SENSOR_ROWS_SCANNED.with(|cell| *cell.borrow_mut() = Some(hook));
}

/// Runs, and clears, the sensor-rows-scanned hook set in this thread, if any.
#[cfg(test)]
fn run_sensor_rows_scanned_hook(db: &rocksdb::OptimisticTransactionDB) {
    if let Some(hook) = SENSOR_ROWS_SCANNED.with(|cell| cell.borrow_mut().take()) {
        hook(db);
    }
}
