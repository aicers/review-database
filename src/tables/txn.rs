//! Optimistic transactions over several tables, as the tables of the alerts and
//! of their settings use them.

use anyhow::{Context, Result};
use rocksdb::{OptimisticTransactionDB, OptimisticTransactionOptions, Transaction, WriteOptions};

use crate::{EXCLUSIVE, Map};

pub(super) type Txn<'d> = Transaction<'d, OptimisticTransactionDB>;

/// Runs `attempt` in an optimistic transaction on `db` and commits it, retrying
/// from the start on a conflict with another write. An error of `attempt` ends
/// the operation with nothing written.
pub(super) fn write<T>(
    db: &OptimisticTransactionDB,
    attempt: impl FnMut(&Txn<'_>) -> Result<T>,
) -> Result<T> {
    write_opt(db, &WriteOptions::default(), attempt)
}

/// Does what [`write`] does, committing with `options`.
pub(super) fn write_opt<T>(
    db: &OptimisticTransactionDB,
    options: &WriteOptions,
    mut attempt: impl FnMut(&Txn<'_>) -> Result<T>,
) -> Result<T> {
    crate::util::retry_on_contention(|| {
        let txn = db.transaction_opt(options, &OptimisticTransactionOptions::default());
        let value = attempt(&txn)?;
        #[cfg(test)]
        hook::run_before_commit(db);
        txn.commit().context("cannot commit the transaction")?;
        Ok(value)
    })
}

/// Reads, within `txn`, the value of `key`, so that `txn` conflicts with any
/// other write of the key, also if there is none.
pub(super) fn get_for_update(txn: &Txn<'_>, map: &Map<'_>, key: &[u8]) -> Result<Option<Vec<u8>>> {
    txn.get_for_update_cf(map.cf, key, EXCLUSIVE)
        .context("cannot read a row for update")
}

pub(super) fn put(txn: &Txn<'_>, map: &Map<'_>, key: &[u8], value: &[u8]) -> Result<()> {
    txn.put_cf(map.cf, key, value).context("cannot write a row")
}

pub(super) fn delete(txn: &Txn<'_>, map: &Map<'_>, key: &[u8]) -> Result<()> {
    txn.delete_cf(map.cf, key).context("cannot delete a row")
}

/// What tests run in place of another writer.
#[cfg(test)]
pub(super) mod hook {
    use std::cell::RefCell;

    use rocksdb::OptimisticTransactionDB;

    type Hook = Box<dyn FnOnce(&OptimisticTransactionDB)>;

    thread_local! {
        static BEFORE_COMMIT: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Runs the hook of this thread, if there is one, once.
    pub(super) fn run_before_commit(db: &OptimisticTransactionDB) {
        // It is taken first, so that a write of the hook does not run it again.
        if let Some(hook) = BEFORE_COMMIT.take() {
            hook(db);
        }
    }

    /// Has `hook` run before the next commit of this thread, as another writer
    /// would.
    pub(in crate::tables) fn before_next_commit(
        hook: impl FnOnce(&OptimisticTransactionDB) + 'static,
    ) {
        BEFORE_COMMIT.set(Some(Box::new(hook)));
    }

    pub(in crate::tables) fn assert_ran() {
        assert!(BEFORE_COMMIT.take().is_none(), "the hook did not run");
    }
}
