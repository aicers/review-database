//! The restore record: whether the store was restored from a backup, and
//! whether it is in confirmation mode since.
//!
//! The record is a single value of the `meta` map rather than a column family
//! of its own, so a store or a backup made before the record existed has the
//! same column families and simply reads as having none.

use anyhow::{Context, Result};
use jiff::Timestamp;
use rocksdb::{OptimisticTransactionDB, WriteOptions};
use serde::{Deserialize, Serialize};

use super::{META, RESTORE_RECORD, txn};
use crate::{Map, timestamp::ts_nanoseconds_exact};

pub(super) const ARRIVAL_BOUNDARY: &[u8] = b"restore event arrival boundary";

/// The record of a store that was restored from a backup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreRecord {
    /// When the store was restored.
    #[serde(with = "ts_nanoseconds_exact")]
    pub restored_at: Timestamp,
    /// When the restored data was taken, which is the time of the backup. It
    /// may be later than `restored_at`, as the clocks of two servers may
    /// differ.
    #[serde(with = "ts_nanoseconds_exact")]
    pub backup_taken_at: Timestamp,
    /// Whether confirmation mode is on.
    pub confirmation_mode: bool,
}

/// Stores a record with the two times and confirmation mode on, replacing any
/// earlier one. The record is on disk when this returns.
pub(crate) fn write(
    db: &OptimisticTransactionDB,
    restored_at: Timestamp,
    backup_taken_at: Timestamp,
    arrival_boundary: Option<i64>,
) -> Result<()> {
    let value = super::serialize(&RestoreRecord {
        restored_at,
        backup_taken_at,
        confirmation_mode: true,
    })?;
    let meta = meta(db)?;
    txn::write_opt(db, &synced(), |tx| {
        txn::get_for_update(tx, &meta, RESTORE_RECORD)?;
        super::sensor_confirmation::clear_answers(db, tx)?;
        super::confirmation_release::new_restore(db, tx)?;
        txn::put(
            tx,
            &meta,
            ARRIVAL_BOUNDARY,
            &super::serialize(&arrival_boundary)?,
        )?;
        txn::put(tx, &meta, RESTORE_RECORD, &value)
    })
    .context("cannot write the restore record")
}

/// Returns the stored record, or `None` if there is none.
pub(crate) fn read(db: &OptimisticTransactionDB) -> Result<Option<RestoreRecord>> {
    db.get_cf(meta(db)?.cf, RESTORE_RECORD)
        .context("cannot read the restore record")?
        .map(|value| decode(&value))
        .transpose()
}

fn decode(value: &[u8]) -> Result<RestoreRecord> {
    super::deserialize(value).context("cannot decode the restore record")
}

fn meta(db: &OptimisticTransactionDB) -> Result<Map<'_>> {
    Map::open(db, META).with_context(|| format!("the column family \"{META}\" is missing"))
}

/// Returns the options of a write that is on disk when it returns, so that a
/// power failure loses neither a restore nor its release.
fn synced() -> WriteOptions {
    let mut options = WriteOptions::default();
    options.set_sync(true);
    options
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::{
        Store,
        test::{DbGuard, acquire_db_permit},
    };

    struct TestStore {
        store: Option<Store>,
        dirs: [TempDir; 2],
        _permit: DbGuard<'static>,
    }

    impl TestStore {
        fn new() -> Self {
            let permit = acquire_db_permit();
            let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
            let mut store = Self {
                store: None,
                dirs,
                _permit: permit,
            };
            store.reopen();
            store
        }

        fn reopen(&mut self) {
            self.store = None;
            let [data, backup] = &self.dirs;
            crate::migrate_data_dir(data.path(), backup.path(), None).unwrap();
            self.store = Some(Store::new(data.path(), backup.path(), None).unwrap());
        }

        fn store(&self) -> &Store {
            self.store.as_ref().unwrap()
        }

        fn db(&self) -> &OptimisticTransactionDB {
            self.store().states.db()
        }

        /// Asserts what a read returns, now and after the store is reopened.
        #[track_caller]
        fn assert_record(&mut self, expected: Option<&RestoreRecord>) {
            assert_eq!(self.store().restore_record().unwrap().as_ref(), expected);
            self.reopen();
            assert_eq!(self.store().restore_record().unwrap().as_ref(), expected);
        }
    }

    fn time(text: &str) -> Timestamp {
        text.parse().unwrap()
    }

    fn record(restored_at: Timestamp, backup_taken_at: Timestamp, on: bool) -> RestoreRecord {
        RestoreRecord {
            restored_at,
            backup_taken_at,
            confirmation_mode: on,
        }
    }

    #[test]
    fn a_written_record_reads_back_exactly_with_the_mode_on() {
        let mut test = TestStore::new();
        for (restored_at, backup_taken_at) in [
            (
                time("2026-12-24T01:02:03.123456789Z"),
                time("2026-12-23T00:00:00.000000001Z"),
            ),
            // The backup was taken by a server whose clock is ahead.
            (time("2026-12-24T00:00:00Z"), time("2026-12-25T00:00:00Z")),
            // Outside the range of 64-bit nanoseconds, and before 1970.
            (Timestamp::MAX, Timestamp::MIN),
            (time("1969-12-31T23:59:59.5Z"), Timestamp::UNIX_EPOCH),
        ] {
            test.store()
                .record_restore(restored_at, backup_taken_at)
                .unwrap();
            test.assert_record(Some(&record(restored_at, backup_taken_at, true)));
        }
    }

    #[test]
    fn a_missing_arrival_boundary_refuses_release_without_changes() {
        let mut test = TestStore::new();
        let restored = Timestamp::UNIX_EPOCH;
        test.store().record_restore(restored, restored).unwrap();
        let db = test.db();
        db.delete_cf(meta(db).unwrap().cf, ARRIVAL_BOUNDARY)
            .unwrap();
        test.reopen();
        let before: Vec<_> = test
            .db()
            .iterator_cf(meta(test.db()).unwrap().cf, rocksdb::IteratorMode::Start)
            .collect::<Result<_, _>>()
            .unwrap();
        for _ in 0..2 {
            let error = test.store().release_confirmation_mode().unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("damaged restore record: missing event arrival boundary"),
                "{error:#}"
            );
            let after: Vec<_> = test
                .db()
                .iterator_cf(meta(test.db()).unwrap().cf, rocksdb::IteratorMode::Start)
                .collect::<Result<_, _>>()
                .unwrap();
            assert_eq!(before, after);
            test.assert_record(Some(&record(restored, restored, true)));
        }
    }

    #[test]
    fn a_boundary_with_no_arrivals_is_valid() {
        let mut test = TestStore::new();
        let restored = Timestamp::UNIX_EPOCH;
        test.store().record_restore(restored, restored).unwrap();
        let boundary = test
            .db()
            .get_cf(meta(test.db()).unwrap().cf, ARRIVAL_BOUNDARY)
            .unwrap()
            .unwrap();
        assert_eq!(
            super::super::deserialize::<Option<i64>>(&boundary).unwrap(),
            None
        );
        test.reopen();
        test.store().release_confirmation_mode().unwrap();
        test.assert_record(Some(&record(restored, restored, false)));
    }

    #[test]
    fn a_release_keeps_the_times_and_can_be_repeated() {
        let mut test = TestStore::new();
        let (restored_at, taken_at) =
            (time("2026-12-24T01:02:03.4Z"), time("2026-12-23T00:00:00Z"));
        test.store().record_restore(restored_at, taken_at).unwrap();
        let released = record(restored_at, taken_at, false);

        test.store().release_confirmation_mode().unwrap();
        test.assert_record(Some(&released));
        test.store().release_confirmation_mode().unwrap();
        test.assert_record(Some(&released));

        // A write over the released record turns the mode on again.
        let (restored_at, taken_at) = (time("2027-01-02T00:00:00Z"), time("2027-01-01T00:00:00Z"));
        test.store().record_restore(restored_at, taken_at).unwrap();
        test.assert_record(Some(&record(restored_at, taken_at, true)));
    }

    #[test]
    fn a_store_that_was_never_restored_has_no_record() {
        let mut test = TestStore::new();
        test.assert_record(None);
        test.store().release_confirmation_mode().unwrap();
        test.assert_record(None);
        let meta = meta(test.db()).unwrap();
        assert_eq!(test.db().get_cf(meta.cf, RESTORE_RECORD).unwrap(), None);
    }

    #[test]
    fn a_damaged_record_is_an_error() {
        let test = TestStore::new();
        let valid =
            super::super::serialize(&record(Timestamp::UNIX_EPOCH, Timestamp::UNIX_EPOCH, false))
                .unwrap();
        let truncated = valid[..valid.len() - 1].to_vec();
        let trailing = [&valid[..], &[0]].concat();
        let mut bad_flag = valid.clone();
        *bad_flag.last_mut().unwrap() = 2;
        for damaged in [Vec::new(), truncated, trailing, bad_flag] {
            let meta = meta(test.db()).unwrap();
            test.db().put_cf(meta.cf, RESTORE_RECORD, &damaged).unwrap();
            assert!(test.store().restore_record().is_err(), "{damaged:?}");
            assert!(
                test.store().release_confirmation_mode().is_err(),
                "{damaged:?}"
            );
            // The refused release has left the value alone.
            assert_eq!(
                test.db().get_cf(meta.cf, RESTORE_RECORD).unwrap(),
                Some(damaged)
            );
        }
    }

    /// A release that meets a write of another restore does not bring back the
    /// times that write replaced.
    #[test]
    fn a_release_keeps_the_times_of_a_concurrent_write() {
        let test = TestStore::new();
        let old = time("2026-12-01T00:00:00Z");
        let new = time("2026-12-24T00:00:00Z");
        test.store().record_restore(old, old).unwrap();
        txn::hook::before_next_commit(move |db| write(db, new, new, None).unwrap());
        test.store().release_confirmation_mode().unwrap();
        txn::hook::assert_ran();
        assert_eq!(
            test.store().restore_record().unwrap(),
            Some(record(new, new, false))
        );
    }
}
