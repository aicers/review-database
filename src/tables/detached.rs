//! Long reads of the database that hold no guard of the store.

use std::{
    ops::Deref,
    sync::{
        Arc, Condvar, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};

use rocksdb::OptimisticTransactionDB;

/// The [`DetachedDb`]s of a [`StateDb`](super::StateDb), which a restore waits
/// for before it closes the database.
#[derive(Debug, Default)]
pub(super) struct DetachedReads {
    count: Mutex<usize>,
    ended: Condvar,
    interrupted: AtomicBool,
}

impl DetachedReads {
    fn count(&self) -> MutexGuard<'_, usize> {
        // Nothing panics while holding the lock.
        self.count.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits for handles without interrupting them. The caller excludes new handles.
    pub(super) fn wait(&self) {
        drop(
            self.ended
                .wait_while(self.count(), |count| *count > 0)
                .unwrap_or_else(PoisonError::into_inner),
        );
    }

    /// Asks every reader to stop, and returns once all of them have dropped
    /// their handles. The caller keeps new ones from being made meanwhile.
    pub(super) fn interrupt(&self) {
        self.interrupted.store(true, Ordering::Relaxed);
        let count = self
            .ended
            .wait_while(self.count(), |count| *count > 0)
            .unwrap_or_else(PoisonError::into_inner);
        self.interrupted.store(false, Ordering::Relaxed);
        drop(count);
    }
}

/// The open database, usable without a guard of the store.
///
/// A restore cannot close the database before the handle is dropped, and holds
/// the write lock of the store while it waits. Export handles check
/// [`is_interrupted`](Self::is_interrupted) often; backup handles instead run
/// to completion. Neither takes a guard of the store.
pub(crate) struct DetachedDb {
    /// `None` only while the handle is dropped.
    db: Option<Arc<OptimisticTransactionDB>>,
    reads: Arc<DetachedReads>,
}

impl DetachedDb {
    pub(super) fn new(db: Arc<OptimisticTransactionDB>, reads: Arc<DetachedReads>) -> Self {
        *reads.count() += 1;
        Self {
            db: Some(db),
            reads,
        }
    }

    /// Returns whether a restore waits for the handle to be dropped.
    pub(crate) fn is_interrupted(&self) -> bool {
        self.reads.interrupted.load(Ordering::Relaxed)
    }
}

impl Deref for DetachedDb {
    type Target = OptimisticTransactionDB;

    fn deref(&self) -> &Self::Target {
        self.db
            .as_ref()
            .expect("only `drop` takes the database out of the handle")
    }
}

impl Drop for DetachedDb {
    fn drop(&mut self) {
        // The database goes first: whoever waits for the count closes it then.
        self.db = None;
        *self.reads.count() -= 1;
        self.reads.ended.notify_all();
    }
}
