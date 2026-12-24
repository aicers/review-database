//! Bringing the stored classifications of devices to the applied
//! classification pack, after an apply replaced the one they came from.
//!
//! `dai classification recompute` holds one row, under a fixed key: the
//! version applied last and how far each customer has come. An apply writes
//! it anew in its own transaction, turning device identification on for a
//! customer clears that customer's progress, and a caller polls
//! [`recompute_step`](Dai::recompute_step) for each customer left.
//!
//! # Concurrency
//!
//! Each device is computed in a transaction of its own, which reads the row
//! for update, so it conflicts with an apply, and computes as every other
//! writer does, so it conflicts with an observation, an operator operation
//! or a merge of the device.
//!
//! A step writes its progress at its end, unless the progress it started
//! from was cleared or moved meanwhile. A clearing can leave the row as the
//! step found it, with no progress, and an apply and a rollback the same
//! target, so the row counts the clearings. Losing the progress of a step
//! costs little: the next one skips the devices it computed.

use std::{collections::BTreeMap, sync::Arc};

use anyhow::{Context, Result, ensure};
use jiff::Timestamp;
use rocksdb::IteratorMode;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Dai, DaiRead, DaiSettings, KeyReader, Snapshot, Txn,
    classify::Classifier,
    customer_key,
    device::{ChangeSource, DeviceEdits, DeviceRow, decode_device_key, device_key},
};
use crate::classification::{ClassificationTables, Matcher, PackVersion};

/// The key of the one row of `dai classification recompute`.
pub(crate) const RECOMPUTE_KEY: &[u8] = b"recompute";
/// The most devices one step handles.
const DEVICES_PER_STEP: usize = 100;

/// The stored value of the `dai classification recompute` row.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct RecomputeRow {
    /// The version applied last, which every device is brought to.
    target: PackVersion,
    /// When it was applied.
    started_at: Timestamp,
    /// How often progress, of one customer or of all, was cleared.
    clearings: u64,
    /// How far each customer has come; one without an entry has not started.
    customers: BTreeMap<u32, Progress>,
}

/// How far the recompute of a customer has come.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
struct Progress {
    /// The last device finished, in id order.
    last: Option<Uuid>,
    /// Whether every device is finished.
    finished: bool,
}

impl RecomputeRow {
    /// Returns the row of a recompute to `target`, applied at `started_at`,
    /// that replaces that of `previous`, with no progress.
    pub(crate) fn start(
        previous: Option<&Self>,
        target: PackVersion,
        started_at: Timestamp,
    ) -> Self {
        Self {
            target,
            started_at,
            clearings: previous.map_or(0, |row| row.clearings.wrapping_add(1)),
            customers: BTreeMap::new(),
        }
    }

    fn progress(&self, customer: u32) -> Progress {
        self.customers.get(&customer).copied().unwrap_or_default()
    }
}

/// How far bringing the devices to the applied classification pack has come.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaiRecomputeState {
    /// The version the devices are brought to: the one applied last.
    pub target: PackVersion,
    /// The caller's time of the apply.
    pub started_at: Timestamp,
    /// The number of customers with device identification on.
    pub customers: usize,
    /// How many of those are finished.
    pub finished_customers: usize,
}

#[cfg(test)]
thread_local! {
    /// A hook the tests run once, in the thread that set it, in the next
    /// recompute step in that thread, after its devices and before it writes
    /// its progress.
    static BEFORE_PROGRESS: std::cell::RefCell<Option<super::TestHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Sets the hook the next recompute step in this thread runs before it
/// writes its progress.
#[cfg(test)]
pub(super) fn set_before_progress_hook(hook: super::TestHook) {
    BEFORE_PROGRESS.with(|cell| *cell.borrow_mut() = Some(hook));
}

impl Dai<'_> {
    /// Returns the recompute `txn` sees, or `None` if there is nothing to
    /// recompute for the customer: it has device identification off or no
    /// pack was applied yet. Both rows are read for update.
    fn recompute_of(&self, txn: &Txn<'_>, customer: u32) -> Result<Option<RecomputeRow>> {
        let settings = self.stored_settings(txn, customer)?;
        if !settings.is_some_and(|settings| settings.device_account_identification) {
            return Ok(None);
        }
        Self::get_row(txn, &self.recompute, RECOMPUTE_KEY)
    }

    /// Clears, within `txn`, the progress of a customer whose device
    /// identification is turned on.
    pub(super) fn restart_recompute(&self, txn: &Txn<'_>, customer: u32) -> Result<()> {
        let row: Option<RecomputeRow> = Self::get_row(txn, &self.recompute, RECOMPUTE_KEY)?;
        if let Some(mut row) = row {
            row.customers.remove(&customer);
            row.clearings = row.clearings.wrapping_add(1);
            Self::put_row(txn, &self.recompute, RECOMPUTE_KEY, &row)?;
        }
        Ok(())
    }

    /// Removes, within `txn`, the progress of a deleted customer.
    ///
    /// A step under way writes none after that: it finds the customer's
    /// settings gone, which the caller deletes in the same transaction.
    pub(super) fn remove_recompute(&self, txn: &Txn<'_>, customer: u32) -> Result<()> {
        let row: Option<RecomputeRow> = Self::get_row(txn, &self.recompute, RECOMPUTE_KEY)?;
        if let Some(mut row) = row
            && row.customers.remove(&customer).is_some()
        {
            Self::put_row(txn, &self.recompute, RECOMPUTE_KEY, &row)?;
        }
        Ok(())
    }

    /// Returns the recompute and the customers with device identification on,
    /// in id order, as `snapshot` holds them, or `None` before the first
    /// apply.
    fn recompute_in(&self, snapshot: &Snapshot<'_>) -> Result<Option<(RecomputeRow, Vec<u32>)>> {
        let Some(row) = Self::value_in(snapshot, &self.recompute, RECOMPUTE_KEY)? else {
            return Ok(None);
        };
        Ok(Some((row, self.identification_customers_in(snapshot)?)))
    }

    /// Returns the customers with device identification on, in id order, as
    /// `snapshot` holds them.
    fn identification_customers_in(&self, snapshot: &Snapshot<'_>) -> Result<Vec<u32>> {
        let mut customers = Vec::new();
        for (key, value) in Self::scan(&self.settings, snapshot, &[])? {
            let settings: DaiSettings = super::super::deserialize(&value)?;
            if settings.device_account_identification {
                customers.push(KeyReader::new(&key).u32()?);
            }
        }
        Ok(customers)
    }

    /// Returns the customers with device identification on, as
    /// [`Store::dai_identification_customers`](crate::Store::dai_identification_customers)
    /// describes.
    pub(crate) fn identification_customers(&self) -> Result<Vec<u32>> {
        self.identification_customers_in(&self.db.snapshot())
    }

    /// Returns the state of the recompute, as
    /// [`Store::dai_recompute_state`](crate::Store::dai_recompute_state)
    /// describes.
    pub(crate) fn recompute_state(&self) -> Result<Option<DaiRecomputeState>> {
        let found = self.recompute_in(&self.db.snapshot())?;
        Ok(found.map(|(row, customers)| DaiRecomputeState {
            target: row.target,
            started_at: row.started_at,
            customers: customers.len(),
            finished_customers: customers
                .iter()
                .filter(|customer| row.progress(**customer).finished)
                .count(),
        }))
    }

    /// Returns the customers the recompute has left, as
    /// [`Store::dai_recompute_customers`](crate::Store::dai_recompute_customers)
    /// describes.
    pub(crate) fn recompute_customers(&self) -> Result<Vec<u32>> {
        let found = self.recompute_in(&self.db.snapshot())?;
        Ok(found.map_or_else(Vec::new, |(row, mut customers)| {
            customers.retain(|customer| !row.progress(*customer).finished);
            customers
        }))
    }

    /// Continues the recompute of the customer by one step at `now`, as
    /// [`Store::recompute_dai_customer`](crate::Store::recompute_dai_customer)
    /// describes, and returns whether nothing is left to do for it.
    pub(crate) fn recompute_step(&self, customer: u32, now: i64) -> Result<bool> {
        let Some(begun) = self.read(|txn| self.recompute_of(txn, customer))? else {
            return Ok(true);
        };
        let before = begun.progress(customer);
        if before.finished {
            return Ok(true);
        }
        let mut devices = self.devices_after(customer, before.last, DEVICES_PER_STEP + 1)?;
        let finished = devices.len() <= DEVICES_PER_STEP;
        devices.truncate(DEVICES_PER_STEP);
        for device in &devices {
            if !self.recompute_device(customer, *device, &begun, now)? {
                // The write below finds the same reason and stores nothing.
                break;
            }
        }
        #[cfg(test)]
        if let Some(hook) = BEFORE_PROGRESS.with(|cell| cell.borrow_mut().take()) {
            hook(self.db);
        }
        let after = Progress {
            last: devices.last().copied().or(before.last),
            finished,
        };
        self.write_if(|txn| {
            let Some(mut row) = self.recompute_of(txn, customer)? else {
                return Ok((true, false));
            };
            let stored = row.progress(customer);
            if row.clearings != begun.clearings || stored != before {
                return Ok((stored.finished, false));
            }
            row.customers.insert(customer, after);
            Self::put_row(txn, &self.recompute, RECOMPUTE_KEY, &row)?;
            Ok((after.finished, true))
        })
    }

    /// Returns the first `limit` devices of the customer, in id order, after
    /// `last`.
    fn devices_after(&self, customer: u32, last: Option<Uuid>, limit: usize) -> Result<Vec<Uuid>> {
        let prefix = customer_key(customer);
        let from = last.map_or_else(|| prefix.clone(), |last| device_key(customer, last));
        let mut opts = rocksdb::ReadOptions::default();
        opts.set_iterate_range(rocksdb::PrefixRange(prefix));
        let mode = IteratorMode::From(&from, rocksdb::Direction::Forward);
        self.db
            .iterator_cf_opt(self.devices.cf, opts, mode)
            .map(|entry| {
                let (key, _) = entry.context("cannot read DAI devices")?;
                decode_device_key(&key).map(|(_, device)| device)
            })
            .filter(|device| !matches!(device, Ok(device) if Some(*device) == last))
            .take(limit)
            .collect()
    }

    /// Brings `device` to the target of `begun` in one transaction at `now`,
    /// and returns `false`, writing nothing, if the progress was cleared
    /// since `begun` was read or the customer's device identification is off.
    fn recompute_device(
        &self,
        customer: u32,
        device: Uuid,
        begun: &RecomputeRow,
        now: i64,
    ) -> Result<bool> {
        self.write_operation(|txn| {
            let current = self.recompute_of(txn, customer)?;
            if current.is_none_or(|row| row.clearings != begun.clearings) {
                return Ok(false);
            }
            let mut edits = DeviceEdits::default();
            let Some(edit) = edits.get(self, txn, customer, device)? else {
                return Ok(true);
            };
            edit.mark_inputs_changed();
            let stored = self.lock_classification(txn, customer, device)?;
            let from = stored.and_then(|stored| stored.pack_version);
            let to = begun.target;
            if from == Some(to) {
                return Ok(true);
            }
            // They differ only when the applied pack could not be loaded, or
            // in an attempt an apply races, which does not commit.
            let classifier = Classifier::new(now);
            ensure!(
                classifier.tables(self, txn)?.version() == Some(to),
                "the in-memory tables are not those of classification pack {to}"
            );
            let source = ChangeSource::RuleRecompute { from, to };
            edits.flush(self, txn, customer, source, now, &classifier)?;
            Ok(true)
        })
    }

    /// Returns how many devices of the customer `tables` would give a
    /// classification with another value, grade or origin than the stored
    /// one, as one snapshot holds them, with the host state tables usable at
    /// `now`.
    pub(crate) fn count_changed_devices(
        &self,
        customer: u32,
        tables: Arc<ClassificationTables>,
        now: i64,
    ) -> Result<u64> {
        let matcher = Matcher::new(tables);
        let snapshot = self.db.snapshot();
        let mut opts = rocksdb::ReadOptions::default();
        opts.set_iterate_range(rocksdb::PrefixRange(customer_key(customer)));
        let mut changed = 0;
        for entry in snapshot.iter_rows(&self.devices, opts, IteratorMode::Start) {
            let (key, value) = entry.context("cannot read DAI devices")?;
            let (_, device) = decode_device_key(&key)?;
            let row: DeviceRow = super::super::deserialize(&value)?;
            let stored = self.classification_in(&snapshot, customer, device)?;
            let staged = self.classify_with(&matcher, &snapshot, customer, device, &row, now)?;
            changed += u64::from(!staged.result.has_values_of(&stored));
        }
        Ok(changed)
    }
}
