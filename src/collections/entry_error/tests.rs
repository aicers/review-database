use anyhow::{Context, Result};
use bincode::Options;
use jiff::Timestamp;
use rocksdb::{IteratorMode, OptimisticTransactionDB};

use super::EntryError;
use crate::{
    HostNetworkGroup, Network, NetworkUpdate, Store, TrustedDomain, TrustedUserAgent,
    collections::{
        Indexed, IndexedMap, IndexedSet, KeyIndex, KeyIndexEntry, Map, OLD_VALUE_MISMATCH,
    },
    tables::{HookPoint, set_hook},
    test::{DbGuard, acquire_db_permit},
    util::is_contention,
};

const CF: &str = "test";

/// A key and a value.
type Pair = (&'static [u8], &'static [u8]);
/// A key, its old value and its new one.
type Update = (&'static [u8], &'static [u8], &'static [u8]);
/// A stored row.
type Row = (Box<[u8]>, Box<[u8]>);
type Txn<'a> = rocksdb::Transaction<'a, OptimisticTransactionDB>;

struct Fixture {
    db: OptimisticTransactionDB,
    _dir: tempfile::TempDir,
    _permit: DbGuard<'static>,
}

impl Fixture {
    fn new() -> Self {
        let permit = acquire_db_permit();
        let dir = tempfile::tempdir().unwrap();
        let mut options = rocksdb::Options::default();
        options.create_if_missing(true);
        options.create_missing_column_families(true);
        let db = OptimisticTransactionDB::open_cf(&options, dir.path(), [CF]).unwrap();
        Self {
            db,
            _dir: dir,
            _permit: permit,
        }
    }

    fn map(&self) -> Map<'_> {
        Map::open(&self.db, CF).unwrap()
    }

    fn indexed(&self) -> IndexedMap<'_> {
        IndexedMap::new(&self.db, CF).unwrap()
    }

    fn rows(&self) -> Vec<Row> {
        let cf = self.db.cf_handle(CF).unwrap();
        self.db
            .iterator_cf(cf, IteratorMode::Start)
            .map(Result::unwrap)
            .collect()
    }

    /// Deletes every row, so that a test can start over without the cost of
    /// another database.
    fn clear(&self) {
        let cf = self.db.cf_handle(CF).unwrap();
        for (key, _) in self.rows() {
            self.db.delete_cf(cf, key).unwrap();
        }
    }

    /// Runs the refused `write` in a transaction, commits the transaction
    /// all the same, and returns the error. Nothing may have been staged.
    fn refused_in_transaction<T: std::fmt::Debug>(
        &self,
        write: impl FnOnce(&Txn<'_>) -> Result<T>,
    ) -> anyhow::Error {
        let before = self.rows();
        let txn = self.db.transaction();
        let error = write(&txn).unwrap_err();
        txn.commit().unwrap();
        assert_eq!(self.rows(), before);
        error
    }

    /// Returns the error of the refused `write`, which may change nothing.
    fn refused<T: std::fmt::Debug>(&self, write: impl FnOnce() -> Result<T>) -> anyhow::Error {
        let before = self.rows();
        let error = write().unwrap_err();
        assert_eq!(self.rows(), before);
        error
    }
}

/// Checks that `error` is the refusal `variant`, that its texts, from the
/// outermost, start with `texts`, and that no form of it holds a key, an ID or
/// a value: those of these tests all have a digit.
fn assert_refusal(error: &anyhow::Error, variant: EntryError, texts: &[&str]) {
    assert_eq!(error.downcast_ref(), Some(&variant), "{error:?}");
    let chain: Vec<_> = error.chain().map(ToString::to_string).collect();
    let (given, rest) = chain.split_at(texts.len());
    assert_eq!(given, texts);
    // Below them there is at most the text of the variant.
    assert!(rest.is_empty() || rest == [variant.to_string()], "{rest:?}");
    // A backtrace, if the environment asks for one, has digits of its own.
    let debug = format!("{error:?}");
    let debug = debug.split("Stack backtrace").next().unwrap();
    // `anyhow` numbers the causes if there are several.
    let debug: String = debug
        .lines()
        .map(|line| {
            line.trim_start()
                .trim_start_matches(|c: char| c.is_ascii_digit())
        })
        .collect();
    for form in [format!("{error:#}"), debug, format!("{variant:?}")] {
        assert!(!form.contains(|c: char| c.is_ascii_digit()), "{form}");
    }
}

fn assert_untyped(error: &anyhow::Error) {
    assert!(error.downcast_ref::<EntryError>().is_none(), "{error:?}");
}

/// Returns an entry of an indexed map, with a fixed creation time so that the
/// rows of two databases compare.
fn entry(key: &str, value: &str) -> Network {
    let mut network = Network::new(
        key.to_string(),
        value.to_string(),
        HostNetworkGroup::default(),
    );
    network.creation_time = Timestamp::UNIX_EPOCH;
    network
}

fn edit(key: &str, value: &str) -> NetworkUpdate {
    NetworkUpdate::new(Some(key.to_string()), Some(value.to_string()), None)
}

/// Returns an update that leaves the key as it is.
fn edit_value(value: &str) -> NetworkUpdate {
    NetworkUpdate::new(None, Some(value.to_string()), None)
}

#[test]
fn a_refusal_without_its_type_keeps_its_texts() {
    let texts =
        |error: &anyhow::Error| -> Vec<String> { error.chain().map(ToString::to_string).collect() };
    for refusal in [
        anyhow::Error::from(EntryError::Taken),
        EntryError::NotFound.reading("no such ID"),
        EntryError::NotFound
            .reading("no such ID")
            .context("cannot remove key"),
    ] {
        let before = texts(&refusal);
        let untyped = EntryError::untyped(refusal);
        assert_untyped(&untyped);
        assert_eq!(texts(&untyped), before);
    }
    let other = EntryError::untyped(std::io::Error::other("disk").into());
    assert!(other.is::<std::io::Error>());
}

#[test]
fn map_insert_refuses_a_taken_key() {
    let f = Fixture::new();
    let map = f.map();
    map.insert(b"key1", b"value1").unwrap();

    let error = f.refused(|| map.insert(b"key1", b"value2"));
    assert_refusal(&error, EntryError::Taken, &["key already exists"]);
    let error =
        f.refused_in_transaction(|txn| map.insert_with_transaction(b"key1", b"value2", txn));
    assert_refusal(&error, EntryError::Taken, &["key already exists"]);

    let txn = f.db.transaction();
    map.insert_with_transaction(b"key2", b"value2", &txn)
        .unwrap();
    // The transaction's own insert counts too.
    let error = map
        .insert_with_transaction(b"key2", b"value3", &txn)
        .unwrap_err();
    assert_refusal(&error, EntryError::Taken, &["key already exists"]);
    txn.commit().unwrap();
    assert_eq!(f.rows().len(), 2);
}

#[test]
fn map_update_refuses_a_missing_changed_or_taken_entry() {
    let f = Fixture::new();
    let map = f.map();
    map.insert(b"key1", b"value1").unwrap();
    map.insert(b"key2", b"value2").unwrap();

    let cases: [(Pair, Pair, EntryError, &str); 6] = [
        // The old entry is looked at before the new key.
        (
            (b"key3", b"value3"),
            (b"key3", b"value4"),
            EntryError::NotFound,
            "no such entry",
        ),
        (
            (b"key3", b"value3"),
            (b"key2", b"value4"),
            EntryError::NotFound,
            "no such entry",
        ),
        (
            (b"key1", b"value9"),
            (b"key1", b"value4"),
            EntryError::Changed,
            OLD_VALUE_MISMATCH,
        ),
        (
            (b"key1", b"value9"),
            (b"key2", b"value4"),
            EntryError::Changed,
            OLD_VALUE_MISMATCH,
        ),
        (
            (b"key1", b"value1"),
            (b"key2", b"value4"),
            EntryError::Taken,
            "new key already exists",
        ),
        (
            (b"key1", b"value1"),
            (b"key2", b"value2"),
            EntryError::Taken,
            "new key already exists",
        ),
    ];
    for (old, new, variant, text) in cases {
        let error = f.refused(|| map.update(old, new));
        assert_refusal(&error, variant, &[text]);
        let error =
            f.refused_in_transaction(|txn| map.update_with_transaction(old, new, txn, |_| Ok(())));
        assert_refusal(&error, variant, &[text]);
    }

    map.update((b"key1", b"value1"), (b"key3", b"value3"))
        .unwrap();
    map.update((b"key2", b"value2"), (b"key2", b"value4"))
        .unwrap();
    let expected: [Pair; 2] = [(b"key2", b"value4"), (b"key3", b"value3")];
    assert_eq!(
        f.rows()
            .iter()
            .map(|(key, value)| (key.as_ref(), value.as_ref()))
            .collect::<Vec<_>>(),
        expected
    );
}

#[test]
fn map_writes_of_several_entries_are_refused_as_a_whole() {
    let f = Fixture::new();
    let map = f.map();
    map.insert_multi(&[(b"key1", b"value1"), (b"key2", b"value2")])
        .unwrap();

    let inserts: [&[(&[u8], &[u8])]; 3] = [
        &[(b"key1", b"x"), (b"key3", b"x")],
        &[(b"key3", b"x"), (b"key2", b"x")],
        // A key given twice.
        &[(b"key3", b"x"), (b"key3", b"x")],
    ];
    for insert in inserts {
        let error = f.refused(|| map.insert_multi(insert));
        assert_refusal(&error, EntryError::Taken, &["key already exists"]);
    }

    let updates: [(&[Update], EntryError, &str); 4] = [
        (
            &[(b"key1", b"value1", b"x"), (b"key3", b"value3", b"x")],
            EntryError::NotFound,
            "no such entry",
        ),
        (
            &[(b"key1", b"value1", b"x"), (b"key2", b"value3", b"x")],
            EntryError::Changed,
            OLD_VALUE_MISMATCH,
        ),
        // The first refused one decides.
        (
            &[(b"key2", b"value3", b"x"), (b"key3", b"value3", b"x")],
            EntryError::Changed,
            OLD_VALUE_MISMATCH,
        ),
        (
            &[(b"key3", b"value3", b"x"), (b"key2", b"value3", b"x")],
            EntryError::NotFound,
            "no such entry",
        ),
    ];
    for (update, variant, text) in updates {
        let error = f.refused(|| map.update_compare_multi(update, |_| Ok(())));
        assert_refusal(&error, variant, &[text]);
    }

    // The second update of a key sees the first.
    map.update_compare_multi(
        &[
            (b"key1", b"value1", b"value3"),
            (b"key2", b"value2", b"value4"),
            (b"key1", b"value3", b"value5"),
        ],
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(map.get(b"key1").unwrap().unwrap().as_ref(), b"value5");
    assert_eq!(map.get(b"key2").unwrap().unwrap().as_ref(), b"value4");
}

/// Of two writes at the same time, the one that loses is refused as it is if
/// it comes second, wherever in it the other commits.
#[test]
#[allow(clippy::too_many_lines)] // One table of cases.
fn the_loser_of_two_map_writes_is_refused_as_the_second() {
    type Write = fn(&Map<'_>) -> Result<()>;

    const KEY_CHANGE: &[HookPoint] = &[HookPoint::KeyChange, HookPoint::EntryCommit];
    const COMMIT: &[HookPoint] = &[HookPoint::EntryCommit];
    const MULTI: &[HookPoint] = &[HookPoint::MultiUpdate];
    let rename: Write = |map| map.update((b"key1", b"value1"), (b"key3", b"value3"));
    let edit: Write = |map| map.update((b"key1", b"value1"), (b"key1", b"value3"));
    let edit_both: Write = |map| {
        map.update_compare_multi(
            &[
                (b"key1", b"value1", b"value3"),
                (b"key2", b"value2", b"value4"),
            ],
            |_| Ok(()),
        )
    };
    let cases: [(&[HookPoint], Write, Write, EntryError); 11] = [
        (
            COMMIT,
            |map| map.insert(b"key3", b"value4"),
            |map| map.insert(b"key3", b"value3"),
            EntryError::Taken,
        ),
        (
            COMMIT,
            |map| map.insert(b"key4", b"value4"),
            |map| map.insert_multi(&[(b"key3", b"value3"), (b"key4", b"value3")]),
            EntryError::Taken,
        ),
        (
            COMMIT,
            |map| map.update((b"key1", b"value1"), (b"key1", b"value4")),
            edit,
            EntryError::Changed,
        ),
        (
            COMMIT,
            |map| map.delete(b"key1"),
            edit,
            EntryError::NotFound,
        ),
        // The new key is taken by the same change of the same entry.
        (KEY_CHANGE, rename, rename, EntryError::NotFound),
        (
            KEY_CHANGE,
            |map| map.insert(b"key3", b"value4"),
            rename,
            EntryError::Taken,
        ),
        (
            KEY_CHANGE,
            |map| map.delete(b"key1"),
            rename,
            EntryError::NotFound,
        ),
        (
            KEY_CHANGE,
            |map| {
                map.put(b"key1", b"value4")?;
                map.insert(b"key3", b"value4")
            },
            rename,
            EntryError::Changed,
        ),
        // The other write changes the entry read first and deletes the next.
        (
            MULTI,
            |map| {
                map.put(b"key1", b"value4")?;
                map.delete(b"key2")
            },
            edit_both,
            EntryError::Changed,
        ),
        (
            MULTI,
            |map| map.delete(b"key2"),
            edit_both,
            EntryError::NotFound,
        ),
        (MULTI, edit_both, edit_both, EntryError::Changed),
    ];
    let f = Fixture::new();
    for (i, (points, winner, loser, variant)) in cases.into_iter().enumerate() {
        for &point in points {
            let set_up = || {
                f.clear();
                f.map().insert(b"key1", b"value1").unwrap();
                f.map().insert(b"key2", b"value2").unwrap();
            };
            set_up();
            winner(&f.map()).unwrap();
            let expected = loser(&f.map()).unwrap_err();
            assert_eq!(expected.downcast_ref(), Some(&variant), "case {i}");
            let rows = f.rows();

            set_up();
            set_hook(point, move |db| {
                winner(&Map::open(db, CF).unwrap()).unwrap();
            });
            let error = loser(&f.map()).unwrap_err();
            assert_eq!(error.downcast_ref(), Some(&variant), "case {i} {point:?}");
            assert_eq!(error.to_string(), expected.to_string());
            assert_eq!(f.rows(), rows);
        }
    }
}

/// A transaction of the caller's that loses is not refused for a mix of two
/// states: it is told to start over, as by a conflict at its commit.
#[test]
fn a_callers_transaction_meets_a_conflict() {
    let f = Fixture::new();
    let map = f.map();
    map.insert(b"key1", b"value1").unwrap();
    set_hook(HookPoint::KeyChange, |db| {
        Map::open(db, CF)
            .unwrap()
            .update((b"key1", b"value1"), (b"key2", b"value2"))
            .unwrap();
    });
    let txn = f.db.transaction();
    let error = map
        .update_with_transaction((b"key1", b"value1"), (b"key2", b"value3"), &txn, |_| Ok(()))
        .unwrap_err();
    assert_untyped(&error);
    assert!(is_contention(&error));

    // The key to change to was free when the transaction read it.
    let txn = f.db.transaction();
    map.update_with_transaction((b"key2", b"value2"), (b"key3", b"value3"), &txn, |_| Ok(()))
        .unwrap();
    map.insert(b"key3", b"value4").unwrap();
    assert!(is_contention(&txn.commit().unwrap_err()));
}

#[test]
fn a_failure_of_the_database_is_untyped() {
    let permit = acquire_db_permit();
    let dir = tempfile::tempdir().unwrap();
    let mut options = rocksdb::Options::default();
    options.create_if_missing(true);
    options.create_missing_column_families(true);
    {
        let db: OptimisticTransactionDB =
            OptimisticTransactionDB::open_cf(&options, dir.path(), [CF]).unwrap();
        let cf = db.cf_handle(CF).unwrap();
        db.put_cf(cf, b"key1", b"value1".repeat(100)).unwrap();
        let before = crate::test::sst_files(dir.path());
        db.flush_cf(cf).unwrap();
        drop(db);
        let after = crate::test::sst_files(dir.path());
        let written: Vec<_> = after.difference(&before).collect();
        assert_eq!(written.len(), 1);
        // The only data block comes first in the file.
        let path = written.first().unwrap();
        let mut bytes = std::fs::read(path).unwrap();
        for byte in bytes.iter_mut().skip(4).take(8) {
            *byte ^= 0xff;
        }
        std::fs::write(path, bytes).unwrap();
    }
    let db = OptimisticTransactionDB::open_cf(&options, dir.path(), [CF]).unwrap();
    let map = Map::open(&db, CF).unwrap();
    for error in [
        map.insert(b"key1", b"x").unwrap_err(),
        map.insert_multi(&[(b"key1", b"x")]).unwrap_err(),
        map.update((b"key1", b"value1"), (b"key1", b"x"))
            .unwrap_err(),
        map.update_compare_multi(&[(b"key1", b"value1", b"x")], |_| Ok(()))
            .unwrap_err(),
    ] {
        assert_untyped(&error);
        assert_eq!(
            error.downcast_ref::<rocksdb::Error>().unwrap().kind(),
            rocksdb::ErrorKind::Corruption
        );
    }
    drop(permit);
}

#[test]
fn indexed_insert_refuses_an_empty_or_taken_key() {
    let f = Fixture::new();
    let map = f.indexed();
    map.insert(entry("key1", "value1")).unwrap();

    for (key, variant, text) in [
        ("", EntryError::Empty, "key shouldn't be empty"),
        ("key1", EntryError::Taken, "key already exists"),
    ] {
        let error = f.refused(|| map.insert(entry(key, "value2")));
        assert_refusal(&error, variant, &[text]);
        let error =
            f.refused_in_transaction(|txn| map.insert_with_transaction(entry(key, "value2"), txn));
        assert_refusal(&error, variant, &[text]);
        let error = f.refused_in_transaction(|txn| {
            map.insert_fresh_with_transaction(entry(key, "value2"), txn)
        });
        assert_refusal(&error, variant, &[text]);
    }
    let Err(error) = map.get_by_key(b"") else {
        panic!("an empty key was read");
    };
    assert_refusal(&error, EntryError::Empty, &["key shouldn't be empty"]);
    assert!(map.get_by_key(b"key2").unwrap().is_none());
    assert_eq!(map.insert(entry("key2", "value2")).unwrap(), 1);
}

#[test]
#[allow(clippy::too_many_lines)] // One table of cases.
fn indexed_update_refuses_what_its_arguments_cause() {
    let f = Fixture::new();
    let map = f.indexed();
    for key in ["key1", "key2", "removed3", "deactivated4"] {
        map.insert(entry(key, "value1")).unwrap();
    }
    map.remove::<Network>(2).unwrap();
    map.deactivate(3).unwrap();

    let cases: [(u32, NetworkUpdate, NetworkUpdate, EntryError, &[&str]); 11] = [
        // The empty key comes first, then the ID, the old entry and the new
        // key.
        (
            9,
            edit("key1", "value9"),
            edit("", "x"),
            EntryError::Empty,
            &["key shouldn't be empty"],
        ),
        (
            9,
            edit("key1", "value1"),
            edit("key5", "x"),
            EntryError::NotFound,
            &["cannot update index", "index out of range"],
        ),
        (
            9,
            edit("key1", "value1"),
            edit("key2", "x"),
            EntryError::NotFound,
            &["cannot update index", "index out of range"],
        ),
        (
            2,
            edit("key1", "value1"),
            edit("key5", "x"),
            EntryError::NotFound,
            &["cannot update index", "no such ID"],
        ),
        (
            3,
            edit("key1", "value1"),
            edit("key5", "x"),
            EntryError::NotFound,
            &["cannot update index", "no such ID"],
        ),
        // Without a new key the index is only read, which has one text.
        (
            9,
            edit_value("value1"),
            edit_value("x"),
            EntryError::NotFound,
            &["no such ID"],
        ),
        (
            2,
            edit_value("value1"),
            edit_value("x"),
            EntryError::NotFound,
            &["no such ID"],
        ),
        (
            0,
            edit("key1", "value9"),
            edit("key2", "x"),
            EntryError::Changed,
            &["entry changed"],
        ),
        (
            0,
            edit_value("value9"),
            edit_value("x"),
            EntryError::Changed,
            &["entry changed"],
        ),
        (
            0,
            edit("key1", "value1"),
            edit("key2", "x"),
            EntryError::Taken,
            &["new key already exists"],
        ),
        (
            0,
            edit_value("value1"),
            edit("key2", "x"),
            EntryError::Taken,
            &["new key already exists"],
        ),
    ];
    for (id, old, new, variant, texts) in cases {
        let error = f.refused(|| map.update(id, &old, &new));
        assert_refusal(&error, variant, texts);
        let error =
            f.refused_in_transaction(|txn| map.update_with_transaction(id, &old, &new, txn));
        assert_refusal(&error, variant, texts);
    }

    map.update(0, &edit("key1", "value1"), &edit("key3", "value3"))
        .unwrap();
    map.update(1, &edit_value("value1"), &edit_value("value2"))
        .unwrap();
    for (id, key, value) in [(0, "key3", "value3"), (1, "key2", "value2")] {
        let stored: Network = map.get_by_id(id).unwrap().unwrap();
        assert_eq!(
            (stored.name.as_str(), stored.description.as_str()),
            (key, value)
        );
    }
}

#[test]
fn indexed_remove_and_deactivate_refuse_a_missing_id() {
    let f = Fixture::new();
    let map = f.indexed();
    for key in ["key1", "key2", "key3", "key4"] {
        map.insert(entry(key, "value1")).unwrap();
    }
    map.remove::<Network>(0).unwrap();
    map.deactivate(1).unwrap();

    for (id, text) in [
        (0, "no such ID"),
        (1, "no such ID"),
        (9, "index out of range"),
        (u32::MAX, "index out of range"),
    ] {
        let texts = ["cannot remove key", text];
        let error = f.refused(|| map.remove::<Network>(id));
        assert_refusal(&error, EntryError::NotFound, &texts);
        let error = f.refused_in_transaction(|txn| map.remove_with_transaction::<Network>(id, txn));
        assert_refusal(&error, EntryError::NotFound, &texts);
        let texts = ["cannot deactivate key", text];
        let error = f.refused(|| map.deactivate(id));
        assert_refusal(&error, EntryError::NotFound, &texts);
        let error = f.refused_in_transaction(|txn| map.deactivate_with_transaction(id, txn));
        assert_refusal(&error, EntryError::NotFound, &texts);
    }
    assert_eq!(map.remove::<Network>(2).unwrap(), b"key3");
    assert_eq!(map.deactivate(3).unwrap(), b"key4");
}

#[test]
fn indexed_set_remove_refuses_a_missing_id() {
    let f = Fixture::new();
    let set = IndexedSet::new(&f.db, CF, b"set").unwrap();
    let id = set.insert(b"key1").unwrap();
    set.remove(id).unwrap();
    for (id, text) in [(id, "no such ID"), (9, "index out of range")] {
        let error = f.refused(|| set.remove(id));
        assert_refusal(&error, EntryError::NotFound, &["cannot remove key", text]);
    }
}

#[test]
fn the_loser_of_two_indexed_writes_is_refused_as_the_second() {
    type Write = fn(&IndexedMap<'_>) -> Result<()>;

    const UPDATE: &[HookPoint] = &[
        HookPoint::IndexedUpdate,
        HookPoint::KeyChange,
        HookPoint::EntryCommit,
    ];
    const UPDATE_VALUE: &[HookPoint] = &[HookPoint::IndexedUpdate, HookPoint::EntryCommit];
    const COMMIT: &[HookPoint] = &[HookPoint::EntryCommit];
    let rename: Write = |map| map.update(0, &edit("key1", "value1"), &edit("key3", "value3"));
    let edit_only: Write = |map| map.update(0, &edit_value("value1"), &edit_value("value3"));
    let remove: Write = |map| map.remove::<Network>(0).map(drop);
    let deactivate: Write = |map| map.deactivate(0).map(drop);
    // The key is another entry's afterwards.
    let replace: Write = |map| {
        map.deactivate(0)?;
        map.insert(entry("key1", "value9")).map(drop)
    };
    let insert: Write = |map| map.insert(entry("key3", "value4")).map(drop);
    let cases: [(&[HookPoint], Write, Write, EntryError); 16] = [
        (COMMIT, insert, insert, EntryError::Taken),
        (UPDATE, rename, rename, EntryError::Changed),
        (UPDATE, insert, rename, EntryError::Taken),
        (UPDATE, remove, rename, EntryError::NotFound),
        (UPDATE, deactivate, rename, EntryError::NotFound),
        (UPDATE, replace, rename, EntryError::NotFound),
        (
            UPDATE,
            |map| {
                map.update(0, &edit_value("value1"), &edit_value("value4"))?;
                map.insert(entry("key3", "value4")).map(drop)
            },
            rename,
            EntryError::Changed,
        ),
        (UPDATE_VALUE, edit_only, edit_only, EntryError::Changed),
        (UPDATE_VALUE, rename, edit_only, EntryError::Changed),
        (UPDATE_VALUE, remove, edit_only, EntryError::NotFound),
        (UPDATE_VALUE, replace, edit_only, EntryError::NotFound),
        (COMMIT, remove, remove, EntryError::NotFound),
        (COMMIT, deactivate, remove, EntryError::NotFound),
        (COMMIT, remove, deactivate, EntryError::NotFound),
        (COMMIT, deactivate, deactivate, EntryError::NotFound),
        (COMMIT, replace, remove, EntryError::NotFound),
    ];
    let f = Fixture::new();
    for (i, (points, winner, loser, variant)) in cases.into_iter().enumerate() {
        for &point in points {
            let set_up = || {
                f.clear();
                f.indexed().insert(entry("key1", "value1")).unwrap();
                f.indexed().insert(entry("key2", "value2")).unwrap();
            };
            set_up();
            winner(&f.indexed()).unwrap();
            let expected = loser(&f.indexed()).unwrap_err();
            assert_eq!(expected.downcast_ref(), Some(&variant), "case {i}");
            let rows = f.rows();

            set_up();
            set_hook(point, move |db| {
                winner(&IndexedMap::new(db, CF).unwrap()).unwrap();
            });
            let error = loser(&f.indexed()).unwrap_err();
            assert_eq!(error.downcast_ref(), Some(&variant), "case {i} {point:?}");
            assert_eq!(error.to_string(), expected.to_string());
            assert_eq!(f.rows(), rows);
        }
    }
}

#[test]
fn a_callers_transaction_on_an_indexed_map_meets_a_conflict() {
    for point in [HookPoint::IndexedUpdate, HookPoint::KeyChange] {
        let f = Fixture::new();
        let map = f.indexed();
        map.insert(entry("key1", "value1")).unwrap();
        set_hook(point, |db| {
            IndexedMap::new(db, CF)
                .unwrap()
                .update(0, &edit("key1", "value1"), &edit("key2", "value2"))
                .unwrap();
        });
        let txn = f.db.transaction();
        let error = map
            .update_with_transaction(0, &edit("key1", "value1"), &edit("key2", "value3"), &txn)
            .unwrap_err();
        assert_untyped(&error);
        assert!(is_contention(&error), "{error:?}");
    }
}

/// An index that does not read, that lists a row that is not there or has a
/// broken free list, and a row that does not decode, are damage.
#[test]
fn a_damaged_indexed_map_is_untyped() {
    let f = Fixture::new();
    let map = f.indexed();
    let cf = f.db.cf_handle(CF).unwrap();
    map.insert(entry("key1", "value1")).unwrap();
    let sound = f.db.get_cf(cf, []).unwrap().unwrap();
    let row = f.db.get_cf(cf, "key1").unwrap().unwrap();
    let old = || edit("key1", "value1");
    let update = |new: &NetworkUpdate| {
        let own = f.refused(|| map.update(0, &old(), new));
        let given =
            f.refused_in_transaction(|txn| map.update_with_transaction(0, &old(), new, txn));
        [own, given]
    };
    let updates = || {
        let mut errors = Vec::from(update(&edit("key2", "x")));
        errors.extend(update(&edit("key1", "x")));
        errors.extend(update(&edit_value("x")));
        errors
    };

    // A row the index lists is missing.
    f.db.delete_cf(cf, "key1").unwrap();
    for error in updates() {
        assert_untyped(&error);
        assert_eq!(error.to_string(), "corrupt index");
    }

    // A row does not decode.
    f.db.put_cf(cf, "key1", [0xff]).unwrap();
    for error in updates() {
        assert_untyped(&error);
        assert_eq!(error.to_string(), "invalid entry in database");
    }
    f.db.put_cf(cf, "key1", &row).unwrap();

    // The index does not read.
    f.db.put_cf(cf, [], [0xff]).unwrap();
    let mut errors = updates();
    errors.push(f.refused(|| map.insert(entry("key2", "x"))));
    errors.push(f.refused(|| map.remove::<Network>(0)));
    errors.push(f.refused(|| map.deactivate(0)));
    for error in errors {
        assert_untyped(&error);
    }

    let put_index = |index: &KeyIndex| {
        let bytes = bincode::DefaultOptions::new().serialize(index).unwrap();
        f.db.put_cf(cf, [], bytes).unwrap();
    };
    // The free list leads to an entry in use, and beyond the index.
    for available in [0, 7] {
        put_index(&KeyIndex {
            keys: vec![KeyIndexEntry::Key(b"key1".to_vec())],
            available,
            inactive: None,
        });
        let error = f.refused(|| map.insert(entry("key2", "x")));
        assert_untyped(&error);
        let error = f.refused_in_transaction(|txn| {
            map.insert_fresh_with_transaction(entry("key2", "x"), txn)
        });
        assert_untyped(&error);
    }
    // The index lists an empty key, which is that of the index itself.
    put_index(&KeyIndex {
        keys: vec![KeyIndexEntry::Key(Vec::new())],
        available: 1,
        inactive: None,
    });
    let mut errors = updates();
    errors.push(f.refused(|| map.remove::<Network>(0)));
    errors.push(f.refused(|| map.deactivate(0)));
    for error in errors {
        assert_untyped(&error);
        assert_eq!(error.to_string(), "corrupt index");
    }

    f.db.put_cf(cf, [], sound).unwrap();
    map.update(0, &old(), &edit("key2", "x")).unwrap();
}

struct StoreFixture {
    store: Store,
    _dirs: (tempfile::TempDir, tempfile::TempDir),
    _permit: DbGuard<'static>,
}

fn setup_store() -> StoreFixture {
    let permit = acquire_db_permit();
    let dirs = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let store = Store::new(dirs.0.path(), dirs.1.path(), None).unwrap();
    StoreFixture {
        store,
        _dirs: dirs,
        _permit: permit,
    }
}

/// An indexed table, through its public methods.
#[test]
fn network_map_returns_the_refusals() {
    let f = setup_store();
    let mut table = f.store.network_map();
    let id = table.insert(entry("name1", "secret5")).unwrap();
    table.put(entry("name2", "secret5")).unwrap();

    assert_refusal(
        &table.insert(entry("name1", "secret5")).unwrap_err(),
        EntryError::Taken,
        &["key already exists"],
    );
    assert_refusal(
        &table.put(entry("", "secret5")).unwrap_err(),
        EntryError::Empty,
        &["key shouldn't be empty"],
    );
    for (id, old, new, variant, texts) in [
        (
            id,
            edit("name1", "secret5"),
            edit("", "x"),
            EntryError::Empty,
            &["key shouldn't be empty"][..],
        ),
        (
            9,
            edit("name1", "secret5"),
            edit("name3", "x"),
            EntryError::NotFound,
            &["cannot update index", "index out of range"],
        ),
        (
            id,
            edit("name1", "secret6"),
            edit("name3", "x"),
            EntryError::Changed,
            &["entry changed"],
        ),
        (
            id,
            edit("name1", "secret5"),
            edit("name2", "x"),
            EntryError::Taken,
            &["new key already exists"],
        ),
    ] {
        assert_refusal(&table.update(id, &old, &new).unwrap_err(), variant, texts);
        let txn = f.store.states.db().transaction();
        let error = table
            .update_with_transaction(id, &old, &new, &txn)
            .unwrap_err();
        assert_refusal(&error, variant, texts);
        let error = Err::<(), _>(error).context("cannot rename").unwrap_err();
        assert_eq!(error.downcast_ref(), Some(&variant));
    }
    assert_refusal(
        &table.remove(9).unwrap_err(),
        EntryError::NotFound,
        &["cannot remove key", "index out of range"],
    );
    assert_refusal(
        &table.deactivate(9).unwrap_err(),
        EntryError::NotFound,
        &["cannot deactivate key", "index out of range"],
    );
    table
        .update(id, &edit("name1", "secret5"), &edit("name3", "x"))
        .unwrap();
    assert_eq!(table.remove(id).unwrap(), b"name3");
}

/// A table of a plain map, through its public methods.
#[test]
fn trusted_domain_map_returns_the_refusals() {
    let f = setup_store();
    let table = f.store.trusted_domain_map();
    let domain = |name: &str, remarks: &str| TrustedDomain {
        name: name.to_string(),
        remarks: remarks.to_string(),
    };
    table.insert(&domain("name1", "secret1")).unwrap();
    table.insert(&domain("name2", "secret2")).unwrap();

    assert_refusal(
        &table.insert(&domain("name1", "x")).unwrap_err(),
        EntryError::Taken,
        &["key already exists"],
    );
    for (old, new, variant, text) in [
        (
            domain("name3", "secret3"),
            domain("name4", "x"),
            EntryError::NotFound,
            "no such entry",
        ),
        (
            domain("name1", "secret3"),
            domain("name4", "x"),
            EntryError::Changed,
            OLD_VALUE_MISMATCH,
        ),
        (
            domain("name1", "secret1"),
            domain("name2", "x"),
            EntryError::Taken,
            "new key already exists",
        ),
    ] {
        assert_refusal(&table.update(&old, &new).unwrap_err(), variant, &[text]);
        let txn = f.store.states.db().transaction();
        let error = table.update_with_transaction(&old, &new, &txn).unwrap_err();
        assert_refusal(&error, variant, &[text]);
    }
    table
        .update(&domain("name1", "secret1"), &domain("name3", "x"))
        .unwrap();

    // A stored row that does not decode is damage, not somebody's change.
    let map = Map::open(f.store.states.db(), crate::tables::TRUSTED_DNS_SERVERS).unwrap();
    map.put(b"name2", &[0xff]).unwrap();
    let (old, new) = (domain("name2", "secret2"), domain("name2", "x"));
    assert_untyped(&table.update(&old, &new).unwrap_err());
    let txn = f.store.states.db().transaction();
    assert_untyped(&table.update_with_transaction(&old, &new, &txn).unwrap_err());
}

#[test]
fn backup_configuration_returns_the_refusals() {
    let f = setup_store();
    let config = crate::BackupConfig::new(7, "02:00:00".to_string(), 10).unwrap();
    let update = crate::BackupConfigUpdate {
        backup_duration: Some(14),
        num_of_backups_to_keep: Some(20),
        ..Default::default()
    };
    assert_refusal(
        &f.store.update_backup_config(&config, &update).unwrap_err(),
        EntryError::NotFound,
        &["no such entry"],
    );
    f.store.init_backup_config(&config).unwrap();
    assert_refusal(
        &f.store.init_backup_config(&config).unwrap_err(),
        EntryError::Taken,
        &["key already exists"],
    );
    let stale = crate::BackupConfig::new(7, "02:00:00".to_string(), 11).unwrap();
    assert_refusal(
        &f.store.update_backup_config(&stale, &update).unwrap_err(),
        EntryError::Changed,
        &[OLD_VALUE_MISMATCH],
    );
    f.store.update_backup_config(&config, &update).unwrap();
}

/// A write whose caller gives no old entry starts over when somebody else
/// writes between its read and its update: it is not told that an entry the
/// caller never gave has changed. If the entry is gone, it is told so.
#[test]
fn a_write_without_an_old_entry_starts_over() {
    let f = setup_store();
    let at = |seconds| Timestamp::from_second(seconds).unwrap();
    let agent = |name: &str, seconds| TrustedUserAgent {
        user_agent: name.to_string(),
        updated_at: at(seconds),
    };
    let table = f.store.trusted_user_agent_map();
    table.insert(&agent("name1", 1)).unwrap();
    set_hook(HookPoint::EntryRead, |db| {
        let map = Map::open(db, crate::tables::TRUSTED_USER_AGENTS).unwrap();
        map.put(b"name1", b"other").unwrap();
    });
    table.update("name1", &agent("name2", 2)).unwrap();
    set_hook(HookPoint::EntryRead, |db| {
        let map = Map::open(db, crate::tables::TRUSTED_USER_AGENTS).unwrap();
        map.delete(b"name2").unwrap();
    });
    let error = table.update("name2", &agent("name3", 3)).unwrap_err();
    assert_eq!(error.downcast_ref(), Some(&EntryError::NotFound));
    assert_eq!(error.to_string(), "name2 doesn't exist in database");

    table.insert(&agent("name1", 1)).unwrap();
    table.insert(&agent("name2", 1)).unwrap();
    let error = table.update("name1", &agent("name2", 2)).unwrap_err();
    assert_refusal(&error, EntryError::Taken, &["new key already exists"]);

    let table = f.store.csv_column_extra_map();
    let id = table.insert(1, None, None, None, None, None).unwrap();
    set_hook(HookPoint::EntryRead, move |db| {
        let map = IndexedMap::new(db, crate::tables::CSV_COLUMN_EXTRAS).unwrap();
        map.remove::<crate::CsvColumnExtraConfig>(id).unwrap();
    });
    let error = table
        .update(id, None, Some(&[true]), None, None, None)
        .unwrap_err();
    assert_eq!(error.downcast_ref(), Some(&EntryError::NotFound));
    assert_eq!(
        error.to_string(),
        format!("csv column extra {id} unavailable")
    );
    let error = {
        table.insert(1, None, None, None, None, None).unwrap();
        table.insert(1, None, None, None, None, None).unwrap_err()
    };
    assert_refusal(&error, EntryError::Taken, &["key already exists"]);
}
