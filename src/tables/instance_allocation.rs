//! The `instance_allocation` table.
//!
//! A host may run several instances of one module, and every one of them needs
//! a number that no other instance of the same module on that host holds. This
//! table is that allocator's state: one row per allocated number, keyed
//! `(host, component, instance)`, carrying the idempotency key of the attempt
//! that allocated it.
//!
//! # Existence means taken
//!
//! The row has no state column and no released marker. A number is taken
//! exactly while a row for it exists, so the uniqueness the allocator needs is
//! the row's own key: this crate is RocksDB, which has no partial index and no
//! way to say "unique among the rows that are not released", and a released
//! row left behind would make its number permanently unusable. Release is
//! therefore a delete.
//!
//! # Writing
//!
//! Existence being the whole invariant is also why nothing may write a row
//! directly. A number is taken only after a conflict-detecting read has
//! established that it was free, and a blind put would take one without that
//! read. `Table::allocate_with_transaction` is the only function that creates
//! one.
//!
//! Neither half of a number's life has a public entry point here, and for the
//! same reason in both directions: a number is taken by the write that records
//! the operation taking it, and given back by the write that justifies giving
//! it back, and by nothing else. So both live on the other side, in
//! `Table<'_, OperationAttempt>`:
//! [`allocate_instance`](Table::allocate_instance) takes a number and writes
//! the attempt that owns it in one transaction — with the address rows keyed
//! on that number, where the install names any — and every writer of an
//! `operation_attempt` row releases what the row it stores gives back, in that
//! row's own transaction. No entry point takes a number without recording the
//! attempt that holds it, and none records a terminal attempt without giving
//! back what it held, so the half states the schema forbids — a number held by
//! an attempt that was never written, given back with no record justifying it,
//! or a record with the number still held — cannot be reached by choosing the
//! wrong call.
//!
//! Nor by re-driving one. A release names its row by the owning attempt's
//! `(host, target, instance)`, so a re-drive that moved the row to another
//! triple while its number stood would carry that number's only release away
//! with it. Such a write is refused rather than allowed to strand it, which is
//! what [`holds_number_for`](Table::holds_number_for) is asked.
//!
//! That a row cannot be written or deleted directly is enforced by the
//! compiler rather than by convention: the generic write API on [`Table`] is
//! bounded by [`UniqueKey`](crate::UniqueKey) and [`Value`](super::Value), and
//! [`InstanceAllocation`] implements neither, so `put`, `insert`,
//! `update_with_transaction` and `delete_with_transaction` do not exist for
//! this table at all.
//!
//! Reading is unrestricted. The column family holds these rows and nothing
//! else — no index key space is reserved in it — so the generic
//! [`Iterable`](crate::Iterable) API stays available, and a prefix scan over
//! `(host, component)` is what the allocator itself reads. Outside the crate
//! the rows are reachable, read-only, through
//! [`Store::instance_allocation_map`](crate::Store::instance_allocation_map).

use std::collections::BTreeSet;

use anyhow::{Context, Result, bail};
use rocksdb::{Direction, OptimisticTransactionDB, Transaction};
use serde::{Deserialize, Serialize};

use super::key_segment::{push_segment, take_segment};
use super::{OperationAction, OperationAttempt, OperationOutcome};
use crate::{EXCLUSIVE, Iterable, Map, Table, types::FromKeyValue};

/// The smallest instance number the allocator hands out.
const MIN_INSTANCE: u32 = 1;

/// The largest instance number the allocator hands out.
///
/// The ceiling is a contract rather than a tuning knob: a registration
/// identity pins the instance to a three-digit zero-padded segment, and a
/// four-digit number would not fit the shape every certificate and registry
/// entry is composed from. The allocator refuses at `1000` instead of wrapping.
const MAX_INSTANCE: u32 = 999;

const KEY_SEGMENT_CONTEXT: &str = "instance allocation key segment";

/// An instance number allocated to a module on a host.
///
/// # Identity
///
/// The row is keyed by `(host, component, instance)`, and the key is the whole
/// of the uniqueness: a second row for a number already held cannot exist,
/// because it would be the same key. The pair leads the key so that every
/// number allocated for one `(host, component)` is one prefix scan away, which
/// is what the smallest-free selection reads, and the number is encoded big
/// endian so that the scan yields the numbers in ascending order.
///
/// # Core components have no row
///
/// Only the five modules are multi-instance. A core component — `review`,
/// `aice-web-next`, `roxyd` or `bootroot` — has no instance dimension at all,
/// so it takes no number here and its attempts record `instance = None`. A
/// second install of one is refused by the single row per `(component, host)`
/// in [`CoreComponent`](super::CoreComponent), not given another number.
///
/// [`allocate_instance`](Table::allocate_instance) refuses a number to any of
/// the four by package-id, with no registry row required, so the first install
/// of one on a fresh store is refused as firmly as the second; it refuses one
/// for a pair that registry already holds; and it refuses one for anything but
/// an install naming a component, since an update and a removal concern an
/// instance that has its number already and an onboarding names no component
/// at all.
///
/// # Writing
///
/// A row is written by the allocator alone. A record that implements
/// [`UniqueKey`](crate::UniqueKey) is admitted to the generic write API:
///
/// ```
/// fn generic_write_api<R: review_database::UniqueKey>() {}
/// generic_write_api::<review_database::TorExitNode>();
/// ```
///
/// An `InstanceAllocation` is not, which is what stops a caller from taking a
/// number without the conflict-detecting read that makes two concurrent
/// installs pick different ones:
///
/// ```compile_fail
/// fn generic_write_api<R: review_database::UniqueKey>() {}
/// generic_write_api::<review_database::InstanceAllocation>();
/// ```
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct InstanceAllocation {
    /// The host the instance runs on.
    pub host: String,
    /// The canonical package-id of the module the number belongs to.
    pub component: String,
    /// The allocated number, between 1 and 999.
    pub instance: u32,
    /// The idempotency key of the attempt that allocated the number.
    ///
    /// This is what lets a re-driven attempt recognize its own allocation
    /// instead of taking a second number, and what ties the row to the record
    /// whose write releases it. Never empty.
    pub idempotency_key: String,
}

impl FromKeyValue for InstanceAllocation {
    fn from_key_value(key: &[u8], value: &[u8]) -> Result<Self> {
        let (host, component, instance) = decode_key(key)?;
        let idempotency_key = std::str::from_utf8(value)
            .context("an instance allocation holds an invalid idempotency key")?;
        if idempotency_key.is_empty() {
            bail!("an instance allocation must name the attempt that owns it");
        }

        Ok(Self {
            host,
            component,
            instance,
            idempotency_key: idempotency_key.to_string(),
        })
    }
}

/// Why a write releases the resources an attempt names.
///
/// The two differ in whose row they delete, and collapsing them would be
/// wrong in both directions: an update that failed does not tear down the
/// instance it was updating, and a removal deletes a number the install
/// attempt — not the removal — allocated.
///
/// The instance row and the port rows keyed on it are released together, by
/// the same write and on the same three occasions, so this decision is taken
/// once here and read by both: writing it twice is how the two would drift
/// apart again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Release {
    /// The attempt that allocated the number did not reach a running
    /// instance, so it gives its own row back. A row owned by another attempt
    /// is left alone.
    OwnedByTheAttempt,
    /// The instance itself is gone, so its row goes whoever allocated it.
    ConfirmedRemoval,
}

/// Why storing `attempt` releases the number it names, or `None` if it does
/// not.
///
/// A release rides one of three writes, and each of them is terminal and owes
/// no cleanup: the write recording an attempt that **did not succeed** —
/// failed, cancelled, rolled back, or expired and finalized as failed by the
/// sweep — the `cleanup_state` **discharge**, and the **confirmed removal**. A
/// terminal **success** is deliberately not one of them — an install that
/// succeeded is owed its number for as long as the instance exists, and
/// releasing it would hand it to the next install while the instance is still
/// running.
pub(super) fn release_of(attempt: &OperationAttempt) -> Option<Release> {
    if attempt.instance.is_none() || !attempt.is_terminal() || attempt.cleanup_state.is_some() {
        return None;
    }
    let succeeded = attempt.outcome == Some(OperationOutcome::Succeeded);
    match (attempt.action, succeeded) {
        (OperationAction::Remove, true) => Some(Release::ConfirmedRemoval),
        (_, true) => None,
        (_, false) => Some(Release::OwnedByTheAttempt),
    }
}

/// The key space of one `(host, component)` pair.
///
/// Every number allocated for the pair sorts under this prefix, and nothing
/// else does, so the smallest-free scan reads exactly the rows it has to.
fn pair_prefix(host: &str, component: &str) -> Result<Vec<u8>> {
    let mut key = Vec::new();
    push_segment(&mut key, host, KEY_SEGMENT_CONTEXT)?;
    push_segment(&mut key, component, KEY_SEGMENT_CONTEXT)?;
    Ok(key)
}

/// The key of one allocated number.
fn row_key(host: &str, component: &str, instance: u32) -> Result<Vec<u8>> {
    let mut key = pair_prefix(host, component)?;
    key.extend_from_slice(&instance.to_be_bytes());
    Ok(key)
}

/// Decodes the `(host, component, instance)` triple [`row_key`] wrote.
fn decode_key(bytes: &[u8]) -> Result<(String, String, u32)> {
    const KEY_CONTEXT: &str = "an instance allocation key";

    let (host, rest) = take_segment(bytes, KEY_CONTEXT)?;
    let (component, rest) = take_segment(rest, KEY_CONTEXT)?;
    let instance = <[u8; 4]>::try_from(rest)
        .ok()
        .map(u32::from_be_bytes)
        .context("an instance allocation key is missing its number")?;
    Ok((host, component, instance))
}

/// What went wrong while allocating an instance number.
#[derive(Debug, thiserror::Error)]
pub enum InstanceAllocationError {
    /// Every number in `1..=999` is taken for the pair.
    ///
    /// The ceiling is fixed by the three-digit segment a registration identity
    /// carries, not by a deployment setting, so there is no wrap and no reuse
    /// of a number whose row still exists.
    #[error("every instance number is taken for component {component} on host {host}")]
    InstanceNumbersExhausted { component: String, host: String },
    /// The database read or write failed, or a stored row was invalid.
    #[error(transparent)]
    Database(#[from] anyhow::Error),
}

/// Functions for the `instance_allocation` table.
impl<'d> Table<'d, InstanceAllocation> {
    /// Opens the `instance_allocation` table in the database.
    ///
    /// Returns `None` if the table does not exist.
    pub(super) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        Map::open(db, super::INSTANCE_ALLOCATIONS).map(Table::new)
    }

    /// Returns the row for `(host, component, instance)`, or `None` if the
    /// number is free.
    ///
    /// # Errors
    ///
    /// Returns an error if the stored row is invalid or the database operation
    /// fails.
    pub fn get(
        &self,
        host: &str,
        component: &str,
        instance: u32,
    ) -> Result<Option<InstanceAllocation>> {
        let key = row_key(host, component, instance)?;
        let Some(value) = self.map.get(&key)? else {
            return Ok(None);
        };
        Ok(Some(InstanceAllocation::from_key_value(
            &key,
            value.as_ref(),
        )?))
    }

    /// Returns every number allocated for `(host, component)`, in ascending
    /// order.
    ///
    /// # Errors
    ///
    /// Returns an error if a stored row is invalid or the database operation
    /// fails.
    pub fn allocated(&self, host: &str, component: &str) -> Result<Vec<InstanceAllocation>> {
        let prefix = pair_prefix(host, component)?;
        self.rows_under(&prefix)
    }

    /// Returns the row `idempotency_key` allocated for `(host, component)`, or
    /// `None` if that attempt holds no number for the pair.
    ///
    /// This is how a re-driven attempt recognizes its own allocation instead
    /// of taking a second number.
    ///
    /// # Errors
    ///
    /// Returns an error if a stored row is invalid or the database operation
    /// fails.
    pub fn allocated_by(
        &self,
        host: &str,
        component: &str,
        idempotency_key: &str,
    ) -> Result<Option<InstanceAllocation>> {
        Ok(self
            .allocated(host, component)?
            .into_iter()
            .find(|row| row.idempotency_key == idempotency_key))
    }

    /// Allocates the smallest free number for `(host, component)` within
    /// `txn`, and returns it, or returns the number `idempotency_key` already
    /// holds for the pair.
    ///
    /// A re-driven attempt is given its own number back rather than a second
    /// one: that is what the owning key on the row is for. The row is read for
    /// update before it is trusted, so a release that committed since the scan
    /// is not mistaken for a live allocation, and the read is registered for
    /// conflict detection — one committing while this transaction is open
    /// fails the commit rather than leaving the caller holding a number that
    /// was given away. Two drives of one attempt running at the same time are
    /// serialized by the `operation_attempt` row they both write, which is one
    /// row per idempotency key: the loser's commit fails and its re-run finds
    /// the allocation the winner made.
    ///
    /// The number is the smallest free `u32` in `1..=999`, found by a prefix
    /// scan over the rows of the pair. Smallest-free rather than monotonic,
    /// because a number is reused once its instance is torn down and a counter
    /// would drift upward forever while the reused numbers sat free; the scan
    /// is affordable precisely because the count is small.
    ///
    /// The scan alone does **not** serialize two concurrent allocations — both
    /// would read the same free number and both would write it — so the
    /// candidate is read with `get_for_update` before it is written. Locking
    /// an absent key orders the writers: one commits and the other's commit
    /// fails, and the loser picks a different number when the caller re-runs
    /// the transaction.
    ///
    /// Deliberately not public, and there is no self-committing allocation at
    /// all: a number taken by a transaction of its own is held by nothing if
    /// the process stops before the attempt is recorded, and nothing would
    /// ever give it back, because a release is justified by the very record
    /// that was never written. The number and the attempt that owns it land
    /// together or not at all, which is what
    /// [`Table::allocate_instance`] does; the port
    /// rows keyed on the number join the same transaction.
    ///
    /// # Errors
    ///
    /// Returns [`InstanceAllocationError::InstanceNumbersExhausted`] if every
    /// number in `1..=999` is taken for the pair, or
    /// [`InstanceAllocationError::Database`] if `idempotency_key` is empty or
    /// the database operation fails.
    pub(super) fn allocate_with_transaction(
        &self,
        host: &str,
        component: &str,
        idempotency_key: &str,
        txn: &Transaction<'_, OptimisticTransactionDB>,
    ) -> Result<u32, InstanceAllocationError> {
        if idempotency_key.is_empty() {
            return Err(anyhow::anyhow!(
                "an instance allocation must name the attempt that owns it"
            )
            .into());
        }
        let rows = self
            .allocated(host, component)
            .map_err(InstanceAllocationError::Database)?;

        // A re-drive holds the number it already took: the row naming it is
        // returned instead of a second one being allocated. The scan ran
        // outside the transaction, so the row is read for update before it is
        // believed — one released since is someone else's to take.
        if let Some(row) = rows
            .iter()
            .find(|row| row.idempotency_key == idempotency_key)
        {
            let key = row_key(host, component, row.instance)?;
            if txn
                .get_for_update_cf(self.map.cf, &key, EXCLUSIVE)
                .context("cannot read the instance allocation")?
                .as_deref()
                == Some(idempotency_key.as_bytes())
            {
                return Ok(row.instance);
            }
        }

        let taken: BTreeSet<u32> = rows.into_iter().map(|row| row.instance).collect();

        for instance in MIN_INSTANCE..=MAX_INSTANCE {
            if taken.contains(&instance) {
                continue;
            }
            let key = row_key(host, component, instance)?;
            // The scan above ran outside the transaction, so a number it read
            // as free may have been taken by a transaction that committed
            // since — including by this very attempt, re-driven. The locking
            // read is what decides, and it also orders this write against a
            // concurrent one for the same number.
            if let Some(owner) = txn
                .get_for_update_cf(self.map.cf, &key, EXCLUSIVE)
                .context("cannot read the instance allocation")?
            {
                if owner.as_slice() == idempotency_key.as_bytes() {
                    return Ok(instance);
                }
                continue;
            }
            self.map
                .put_with_transaction(&key, idempotency_key.as_bytes(), txn)?;
            return Ok(instance);
        }

        Err(InstanceAllocationError::InstanceNumbersExhausted {
            component: component.to_string(),
            host: host.to_string(),
        })
    }

    /// Releases the number held for `(host, component, instance)` within
    /// `txn`.
    ///
    /// Releasing a number that is already free is not an error, so a re-driven
    /// cleanup need not check first.
    ///
    /// There is deliberately no public release, and none that commits on its
    /// own. A release is only ever justified by a record — an attempt that
    /// ended owing nothing, a discharge, a confirmed removal — and it has to
    /// land in the same transaction as that record, or a crash between the two
    /// leaves a number held by an attempt with nothing left to revisit it, or
    /// given back with nothing recording why. `release_for_attempt` is the
    /// only caller, and it runs from every writer of an `operation_attempt`
    /// row rather than from one a caller has to select.
    /// This stays crate-visible for the composed transaction that the address
    /// rows keyed on the same number join.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub(crate) fn release_with_transaction(
        &self,
        host: &str,
        component: &str,
        instance: u32,
        txn: &Transaction<'_, OptimisticTransactionDB>,
    ) -> Result<()> {
        self.map
            .delete_with_transaction(&row_key(host, component, instance)?, txn)
    }

    /// Deletes the row `attempt` releases, if it releases one.
    ///
    /// Three writes release a number, and each of them is terminal and owes no
    /// cleanup: the one recording an attempt that **did not succeed** —
    /// failed, cancelled, rolled back, or expired and finalized as failed by
    /// `Table<'_, OperationAttempt>::sweep_expired` — the `cleanup_state`
    /// **discharge**, and the **confirmed removal**. A terminal **success** is
    /// not one of them: the number is owed to the instance for as long as it
    /// exists.
    ///
    /// The first two release the row **the attempt itself allocated**, so an
    /// update that failed does not release the number of the instance it was
    /// updating. A confirmed removal releases the row whichever attempt
    /// allocated it, because the instance it belongs to is gone.
    ///
    /// The delete rides the write that justifies it because "the number stays
    /// held" is not a safe crash answer on its own: an attempt that is
    /// terminal and owes no cleanup has nothing left that would revisit it, so
    /// a lost delete is a permanent leak rather than a pause. Either both land
    /// or neither does, and a re-drive then finds the work still owed.
    ///
    /// Releasing a number that is already free is not an error, so a re-driven
    /// terminal write need not check first.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub(super) fn release_for_attempt(
        &self,
        attempt: &OperationAttempt,
        txn: &Transaction<'_, OptimisticTransactionDB>,
    ) -> Result<()> {
        let (Some(instance), Some(release)) = (attempt.instance, release_of(attempt)) else {
            return Ok(());
        };
        let key = row_key(&attempt.host, &attempt.target, instance)?;
        let Some(owner) = txn
            .get_for_update_cf(self.map.cf, &key, EXCLUSIVE)
            .context("cannot read the instance allocation")?
        else {
            return Ok(());
        };
        if release == Release::OwnedByTheAttempt
            && owner.as_slice() != attempt.idempotency_key.as_bytes()
        {
            return Ok(());
        }
        self.release_with_transaction(&attempt.host, &attempt.target, instance, txn)
    }

    /// Returns whether the number `attempt` names is held by `attempt` itself.
    ///
    /// A number is only ever released through the row that owns it, which
    /// [`release_for_attempt`](Table::release_for_attempt) finds by the
    /// attempt's `(host, target, instance)`. That is why a writer asks this
    /// before letting a re-drive change that triple: an attempt still holding
    /// its number is the only record that can give it back, so a row moved off
    /// the triple takes the number's one release with it.
    ///
    /// The read is a `get_for_update`, so the answer orders the write it
    /// guards against a release committing beside it rather than merely
    /// preceding one.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub(super) fn holds_number_for(
        &self,
        attempt: &OperationAttempt,
        txn: &Transaction<'_, OptimisticTransactionDB>,
    ) -> Result<bool> {
        let Some(instance) = attempt.instance else {
            return Ok(false);
        };
        let key = row_key(&attempt.host, &attempt.target, instance)?;
        Ok(txn
            .get_for_update_cf(self.map.cf, &key, EXCLUSIVE)
            .context("cannot read the instance allocation")?
            .as_deref()
            == Some(attempt.idempotency_key.as_bytes()))
    }

    /// Reads every row under `prefix`, in key order.
    fn rows_under(&self, prefix: &[u8]) -> Result<Vec<InstanceAllocation>> {
        self.prefix_iter(Direction::Forward, None, prefix)
            .collect::<Result<Vec<_>>>()
            .context("cannot read the instance allocations")
    }
}

#[cfg(test)]
mod tests;
