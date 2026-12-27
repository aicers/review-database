//! What the tests of the alerts and of their settings share.

use std::{path::Path, sync::Barrier};

use anyhow::Result;
use rocksdb::IteratorMode;

use crate::{
    Store,
    test::{DbGuard, acquire_db_permit},
};

pub(super) const SECOND: i64 = 1_000_000_000;
pub(super) const HOUR: i64 = 3_600 * SECOND;

/// The tables of the alerts, their settings and what goes with them.
const FAMILIES: [&str; 11] = [
    super::ALERTS,
    super::ALERT_EVENTS,
    super::ALERT_INDEXES,
    super::ALERT_PAUSES,
    super::ALERT_SETTING_REVISIONS,
    super::ALERT_THRESHOLDS,
    super::EXCLUDED_PERIODS,
    super::HOST_COMPONENTS,
    super::UNREGISTERED_HOSTS,
    super::WATCHED_CHANNELS,
    super::META,
];

/// A table with a key and a value in it.
type Row = (&'static str, Box<[u8]>, Box<[u8]>);

pub(super) struct TestStore {
    /// `None` only while it is reopened.
    store: Option<Store>,
    data: tempfile::TempDir,
    backup: tempfile::TempDir,
    _permit: DbGuard<'static>,
}

impl TestStore {
    pub(super) fn new() -> Self {
        let permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        Self {
            store: Some(open(data.path(), backup.path())),
            data,
            backup,
            _permit: permit,
        }
    }

    pub(super) fn store(&self) -> &Store {
        self.store.as_ref().unwrap()
    }

    pub(super) fn reopen(&mut self) {
        self.store = None;
        self.store = Some(open(self.data.path(), self.backup.path()));
    }

    pub(super) fn back_up(&mut self) {
        self.store.as_mut().unwrap().backup(true, 1).unwrap();
    }

    pub(super) fn restore(&mut self) {
        let store = self.store.as_mut().unwrap();
        store.restore_from_latest_backup().unwrap();
    }

    /// Every key and value of the tables.
    pub(super) fn dump(&self) -> Vec<Row> {
        let db = self.store().states.db();
        FAMILIES
            .into_iter()
            .flat_map(|name| {
                db.iterator_cf(db.cf_handle(name).unwrap(), IteratorMode::Start)
                    .map(move |row| {
                        let (key, value) = row.unwrap();
                        (name, key, value)
                    })
            })
            .collect()
    }

    /// Asserts that `write` is refused with `expected` and changes nothing.
    pub(super) fn assert_refused<T, E>(&self, expected: &E, write: impl FnOnce(&Store) -> Result<T>)
    where
        T: std::fmt::Debug,
        E: std::error::Error + PartialEq + Send + Sync + 'static,
    {
        let before = self.dump();
        let error = write(self.store()).unwrap_err();
        assert_eq!(error.downcast_ref::<E>(), Some(expected), "{error:#}");
        assert_eq!(self.dump(), before);
    }
}

fn open(data: &Path, backup: &Path) -> Store {
    Store::new(data, backup, None).unwrap()
}

/// Runs `writes` at the same time and returns their results.
pub(super) fn race<T: Send, const N: usize>(
    writes: [Box<dyn FnOnce() -> Result<T> + Send + '_>; N],
) -> [Result<T>; N] {
    let barrier = Barrier::new(N);
    std::thread::scope(|scope| {
        writes
            .map(|write| {
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    write()
                })
            })
            .map(|handle| handle.join().unwrap())
    })
}

/// Asserts that exactly one of two writes succeeded, and returns what it returned
/// and the refusal of the other.
pub(super) fn one_succeeded<T, E>(results: [Result<T>; 2]) -> (T, E)
where
    T: std::fmt::Debug,
    E: std::error::Error + Clone + Send + Sync + 'static,
{
    match results {
        [Ok(value), Err(error)] | [Err(error), Ok(value)] => {
            (value, error.downcast_ref::<E>().unwrap().clone())
        }
        other => panic!("not exactly one succeeded: {other:?}"),
    }
}
