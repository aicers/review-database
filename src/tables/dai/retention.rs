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

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::{Context, Result};
use review_protocol::types::DaiObservationKind;

use super::{
    CustomerSensors, Dai, DaiSettings, KeyReader, ROWS_PER_TRANSACTION, RawRow, Txn,
    cursor::{CursorRow, DAY, RECENT_DAYS, date_of, decode_pair_key, pair_key},
    customer_key,
    observation::{
        ActivityRow, DaiCounterKind, ObservationRow, PER_SLOT_AGE, SeenRow, SendRow,
        decode_counter_key, decode_observation_key, decode_pending_key, summary_key,
    },
    sensor_key,
};
use crate::Map;

/// The age after which a pending observation is deleted unapplied, and a
/// re-extract mark removed: 30 days.
const RECENT_AGE: i64 = 30 * DAY;
/// The age after which a send is deleted, finished or not: one day.
const SEND_AGE: i64 = DAY;

/// The start of the history period of each customer in one retention run: a
/// row of the history whose time is before its customer's has expired.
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
    /// Applies the retention rules at the time `now`, as
    /// [`Store::apply_dai_retention`](crate::Store::apply_dai_retention)
    /// describes.
    pub(crate) fn apply_retention(&self, now: i64) -> Result<()> {
        let starts = self.history_starts(now)?;
        self.fold_observations(now)?;
        self.expire_pending(now)?;
        self.expire_sends(now)?;
        self.expire_marks(now)?;
        self.delete_expired_of_sensors(&self.summaries, &starts, |value| {
            Ok(super::super::deserialize::<SeenRow>(value)?.last_seen)
        })?;
        self.delete_expired(&self.ip_activity, &starts, |value| {
            Ok(super::super::deserialize::<ActivityRow>(value)?.last_seen)
        })?;
        self.delete_expired_of_sensors(&self.catchup_gaps, &starts, |value| {
            super::super::deserialize::<i64>(value)
        })?;
        self.apply_host_retention(now, &starts)?;
        let today = date_of(now)?;
        let oldest_counter = i64::from(today) - i64::from(RECENT_DAYS);
        // A per-day account creation tally is read only on its own day.
        self.delete_where(&self.counters, |key, _| {
            let (_, counter, date, _) = decode_counter_key(key)?;
            Ok(i64::from(date) < oldest_counter
                || (DaiCounterKind::is_creation_tally(counter) && date < today))
        })?;
        self.expire_range_rows(now)?;
        self.apply_active_query_retention(now, &starts)?;
        self.expire_coverage(now)?;
        self.apply_device_retention(now, &starts)?;
        self.apply_netbios_retention(now, &starts)?;
        self.apply_radius_retention(now, &starts)?;
        self.apply_account_retention(now, &starts)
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

    /// Deletes every row of `map`, a table keyed by sensor, whose time, which
    /// `time` reads from its value, is before the start of the history
    /// period of the sensor's current customer.
    ///
    /// The customer is decided again in the transaction that deletes a row,
    /// so a sensor that moved since the scan follows its new customer.
    fn delete_expired_of_sensors(
        &self,
        map: &Map<'_>,
        starts: &HistoryStarts,
        time: impl Fn(&[u8]) -> Result<i64>,
    ) -> Result<()> {
        let expired = |sensors: &CustomerSensors, key: &[u8], value: &[u8]| -> Result<bool> {
            Ok(time(value)? < starts.of_sensor_key(sensors, key)?)
        };
        let sensors = self.read(|txn| self.customer_sensors_in(txn))?;
        let rows = self.scan_rows(map, &[], |key, value| expired(&sensors, key, value))?;
        #[cfg(test)]
        run_sensor_rows_scanned_hook(self.db);
        for chunk in rows.chunks(ROWS_PER_TRANSACTION) {
            self.write(|txn| {
                let sensors = self.customer_sensors_in(txn)?;
                for (key, _) in chunk {
                    Self::delete_if(txn, map, key, |key, value| expired(&sensors, key, value))?;
                }
                Ok(())
            })?;
        }
        Ok(())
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

    /// Folds the per-slot observations whose slot started more than 7 days
    /// before `now` into the summaries, each into that of its channel, deleting
    /// them; each row's summary write and deletion are one transaction.
    ///
    /// Rows of two customers are never merged: a row replaces a summary of
    /// another customer, except that one of an earlier customer is dropped if
    /// the summary is of the customer the sensor has now.
    fn fold_observations(&self, now: i64) -> Result<()> {
        let oldest = now.saturating_sub(PER_SLOT_AGE);
        let old = |key: &[u8]| -> Result<bool> {
            let (_, _, slot_start, _, _) = decode_observation_key(key)?;
            Ok(slot_start < oldest)
        };
        let rows = self.scan_rows(&self.observations, &[], |key, _| old(key))?;
        for chunk in rows.chunks(ROWS_PER_TRANSACTION) {
            self.write(|txn| {
                let sensors = self.customer_sensors_in(txn)?;
                for (key, _) in chunk {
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
                        Some(stored) if sensors.customer(&sensor) == Some(stored.customer_id) => {
                            stored
                        }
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
            })?;
        }
        Ok(())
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

    /// Deletes the sensor-keyed observation rows of `names`, the names the
    /// deletion owns, with their resolver points after their pending rows, then
    /// their range days, and then the late subnets, observations, summaries and
    /// pending observations of the customer that are left, of whatever sensor.
    pub(super) fn delete_observation_rows(
        &self,
        customer_id: u32,
        names: &BTreeSet<String>,
    ) -> Result<()> {
        let maps = [
            &self.cursors,
            &self.slot_sends,
            &self.send_parts,
            &self.catchup_gaps,
            &self.sensor_kind_state,
            &self.observations,
            &self.summaries,
        ];
        for name in names {
            let prefix = sensor_key(name);
            for map in maps {
                self.delete_prefix(map, &prefix)?;
            }
            self.delete_pending_of(name)?;
            self.delete_resolver_point(name)?;
        }
        self.delete_range_days(customer_id, names)?;
        self.delete_observations_naming(customer_id)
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

    /// Deletes the customer's address activity, range blocks, range subnets and
    /// ignored ranges. Its counters go with its accounts.
    pub(super) fn delete_customer_observation_rows(&self, customer_id: u32) -> Result<()> {
        let prefix = customer_key(customer_id);
        self.delete_prefix(&self.ip_activity, &prefix)?;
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
    /// A hook the tests run once, in the thread that set it, in the next
    /// expiry of a table keyed by sensor in that thread, right after its scan
    /// and before the transactions that delete rows.
    static SENSOR_ROWS_SCANNED: std::cell::RefCell<Option<super::TestHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Sets the hook the next expiry of a table keyed by sensor in this thread
/// runs after its scan.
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
