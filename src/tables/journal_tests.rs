//! Tests of the journals (WAL) of the database: how much of them is kept, and
//! what becomes of them in a restore.

use std::{
    cell::Cell,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    thread,
    time::{Duration, Instant},
};

use rocksdb::IteratorMode;
use tempfile::TempDir;

use super::{INDICATOR_LIST_ARCHIVES, MAX_TOTAL_WAL_SIZE};
use crate::{DEFAULT_STATES, Store, backup, test::acquire_db_permit};

/// The lowered limit for the journals.
const LIMIT: u64 = 1024 * 1024;
/// The size of a value of the busy table.
const VALUE_LEN: usize = 4096;
/// A number of rows of the busy table that take the journals to eight times the
/// limit.
const MANY: u32 = 2048;
/// A number of rows of the busy table that takes a quarter of the limit.
const PART: u32 = 64;
/// The key of the one row of the quiet table.
const QUIET: &str = "quiet";

thread_local! {
    static LOWERED: Cell<Option<u64>> = const { Cell::new(None) };
}

/// Returns the limit that a test of this thread has set.
pub(super) fn lowered_limit() -> Option<u64> {
    LOWERED.get()
}

struct Fixture {
    data: TempDir,
    backup: TempDir,
}

impl Fixture {
    fn new() -> Self {
        Self {
            data: tempfile::tempdir().unwrap(),
            backup: tempfile::tempdir().unwrap(),
        }
    }

    fn open(&self) -> Arc<RwLock<Store>> {
        let store = Store::new(self.data.path(), self.backup.path(), None).unwrap();
        Arc::new(RwLock::new(store))
    }

    fn states(&self) -> PathBuf {
        self.data.path().join(DEFAULT_STATES)
    }
}

/// Returns the size of all journals in the database directory `states`.
fn journals(states: &Path) -> u64 {
    fs::read_dir(states)
        .unwrap()
        .map(Result::unwrap)
        .filter(|entry| entry.path().extension().is_some_and(|name| name == "log"))
        // A journal can be deleted between the listing and here.
        .filter_map(|entry| entry.metadata().ok())
        .map(|metadata| metadata.len())
        .sum()
}

/// Waits until the journals in `states` take less than `size` together.
fn await_journals_below(states: &Path, size: u64) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let left = journals(states);
        if left < size {
            return;
        }
        assert!(Instant::now() < deadline, "{left} bytes of journals stay");
        thread::yield_now();
    }
}

/// Writes the rows `rows` to the busy table, each in a write of its own.
fn put_busy(store: &RwLock<Store>, rows: std::ops::Range<u32>) {
    let store = store.read().unwrap();
    let db = store.states.db();
    let cf = db.cf_handle(INDICATOR_LIST_ARCHIVES).unwrap();
    for row in rows {
        db.put_cf(cf, row.to_be_bytes(), [7; VALUE_LEN]).unwrap();
    }
}

/// Returns the keys of the busy table.
fn busy(store: &RwLock<Store>) -> Vec<u32> {
    let store = store.read().unwrap();
    let db = store.states.db();
    let cf = db.cf_handle(INDICATOR_LIST_ARCHIVES).unwrap();
    db.iterator_cf(cf, IteratorMode::Start)
        .map(|row| u32::from_be_bytes((*row.unwrap().0).try_into().unwrap()))
        .collect()
}

fn put_quiet(store: &RwLock<Store>, value: &str) {
    let store = store.read().unwrap();
    store.config_map().init(QUIET, value).unwrap();
}

fn quiet(store: &RwLock<Store>) -> Option<String> {
    let store = store.read().unwrap();
    store.config_map().current(QUIET).unwrap()
}

/// Returns the limit for the journals that the open database in `states` has.
fn limit_in_use(states: &Path) -> u64 {
    let options = fs::read_dir(states)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            let name = path.file_name().unwrap().to_str().unwrap();
            name.starts_with("OPTIONS-") && path.extension().is_none()
        })
        .max()
        .unwrap();
    fs::read_to_string(options)
        .unwrap()
        .lines()
        .find_map(|line| line.trim().strip_prefix("max_total_wal_size="))
        .unwrap()
        .parse()
        .unwrap()
}

#[test]
fn the_limit_is_set_at_an_open_and_after_a_restore() {
    let _permit = acquire_db_permit();
    let f = Fixture::new();
    let store = f.open();
    assert_eq!(limit_in_use(&f.states()), MAX_TOTAL_WAL_SIZE);
    backup::create(&store, false, 1).unwrap();
    for id in [None, Some(1)] {
        backup::restore(&store, id).unwrap();
        assert_eq!(limit_in_use(&f.states()), MAX_TOTAL_WAL_SIZE);
    }
}

/// A row of a quiet table holds the oldest journal. The limit has it written out,
/// and nothing is lost, also in a database that a restore reopened.
#[test]
fn journals_stay_near_the_limit_and_no_row_is_lost() {
    let _permit = acquire_db_permit();
    LOWERED.set(Some(LIMIT));
    let written = u64::from(MANY) * VALUE_LEN as u64;
    assert!(written >= 8 * LIMIT);
    for is_restored in [false, true] {
        let f = Fixture::new();
        let store = f.open();
        if is_restored {
            backup::create(&store, false, 1).unwrap();
            backup::restore(&store, None).unwrap();
        }
        put_quiet(&store, "1");
        // RocksDB writes the tables out and deletes the journals in the background,
        // so each part of the rows waits until the journals are small again.
        for start in (0..MANY).step_by(PART as usize) {
            put_busy(&store, start..start + PART);
            await_journals_below(&f.states(), 2 * LIMIT);
        }
        drop(store);

        let store = f.open();
        assert_eq!(quiet(&store).as_deref(), Some("1"));
        assert!(busy(&store).into_iter().eq(0..MANY));
    }
    LOWERED.set(None);
}

/// Some journals from after the backup are deleted by the time of the restore and
/// some are not. None of the changes in them comes back.
#[test]
fn a_restore_leaves_no_change_from_after_the_backup() {
    let _permit = acquire_db_permit();
    LOWERED.set(Some(LIMIT));
    for flush in [false, true] {
        for id in [None, Some(1)] {
            let f = Fixture::new();
            let store = f.open();
            put_busy(&store, 0..10);
            backup::create(&store, flush, 1).unwrap();
            put_quiet(&store, "1");
            put_busy(&store, 5..MANY);
            backup::restore(&store, id).unwrap();
            assert!(busy(&store).into_iter().eq(0..10), "flush {flush}, {id:?}");
            assert_eq!(quiet(&store), None, "flush {flush}, {id:?}");
        }
    }
    LOWERED.set(None);
}

/// A backup with the tables written out holds next to nothing of the journals,
/// and one without holds them. Both hold every row.
#[test]
fn a_backup_with_flush_holds_no_journals_of_note() {
    let _permit = acquire_db_permit();
    for flush in [false, true] {
        let f = Fixture::new();
        let store = f.open();
        put_busy(&store, 0..MANY);
        backup::create(&store, flush, 1).unwrap();
        let private = f.backup.path().join(DEFAULT_STATES).join("private/1");
        let written = u64::from(MANY) * VALUE_LEN as u64;
        if flush {
            assert!(journals(&private) < written / 8);
        } else {
            assert!(journals(&private) >= written);
        }
        backup::restore(&store, None).unwrap();
        assert!(busy(&store).into_iter().eq(0..MANY));
    }
}
