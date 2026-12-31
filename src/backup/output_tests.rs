//! Tests of copies of the store and exports of the endpoint tables.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    os::unix::{
        fs::{MetadataExt, PermissionsExt, symlink},
        process::ExitStatusExt,
    },
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, RwLock, TryLockError,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};

use aws_lc_rs::digest::{SHA256, digest};
use jiff::Timestamp;
use rocksdb::{DB, IteratorMode, Options, checkpoint::Checkpoint};
use serde_json::{Value, json};

use super::{
    CheckError, OutputError, OutputInfo, OutputKind, begin_copy, check_output, create,
    export_endpoint_tables, list,
    output::{
        Output,
        hook::{self, Point},
        mark_line, resolve,
    },
    restore,
};
use crate::{
    ClusteringModelTypeRef, DEFAULT_STATES, Iterable, ModelInstance, ModelOwner, Store,
    TrainedWith, TrainingRead,
    migration::DATABASE_FORMAT_VERSION,
    tables::{
        self, ENDPOINT_TABLES, EndpointTableExport, MAP_NAMES, SENTA_ACTIVE_LIST,
        SENTA_ENDPOINT_COMMANDS, SENTA_ENDPOINT_CUSTOMERS, SENTA_ENDPOINTS,
    },
    test::{DbGuard, acquire_db_permit},
};

const DOCUMENT: &str = include_str!("../../docs/store-copy-format.md");

/// The tables an export has to hold, as the issue asking for it lists them.
const EXPORTED: [&str; 9] = [
    "senta endpoint installs",
    "senta endpoint customers",
    "senta endpoint keyset documents",
    "senta endpoint recovery key documents",
    "senta endpoint address roots",
    "senta endpoint enrollment attempts",
    "senta endpoints",
    "senta endpoint current documents",
    "senta active list",
];

/// Text that compression leaves as it is, to be found in a table file.
const NEEDLE: &[u8] = b"q7Zp1Xv9Lk3Wb5Tn8Rc2Yd6Hf4Gs0Jm";

type Rows = Vec<(Vec<u8>, Vec<u8>)>;

/// The mode, the time of the last change, and the content unless it is a
/// directory.
type Entry = (u32, i64, i64, Option<Vec<u8>>);

struct TestStore {
    store: Arc<RwLock<Store>>,
    /// Holds the data directory `data`, the backup directory `backup`, and
    /// what the test puts beside them.
    root: tempfile::TempDir,
    _permit: DbGuard<'static>,
}

impl TestStore {
    fn new() -> Self {
        let permit = acquire_db_permit();
        let root = tempfile::tempdir().unwrap();
        let store = open(&root.path().join("data"), &root.path().join("backup"));
        Self {
            store,
            root,
            _permit: permit,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn copy(&self, name: &str) -> OutputInfo {
        begin_copy(&self.store, &self.path(name))
            .unwrap()
            .finish()
            .unwrap()
    }

    fn put(&self, table: &str, key: &[u8], value: &[u8]) {
        put(&self.store, &[table], key, value);
    }
}

fn open(data: &Path, backup: &Path) -> Arc<RwLock<Store>> {
    fs::create_dir_all(data).unwrap();
    fs::create_dir_all(backup).unwrap();
    Arc::new(RwLock::new(Store::new(data, backup, None).unwrap()))
}

/// Puts one row into each of `tables` in one transaction.
fn put(store: &RwLock<Store>, tables: &[&str], key: &[u8], value: &[u8]) {
    let store = store.read().unwrap();
    let db = store.states.db();
    let txn = db.transaction();
    for table in tables {
        txn.put_cf(db.cf_handle(table).unwrap(), key, value)
            .unwrap();
    }
    txn.commit().unwrap();
}

fn rows(store: &RwLock<Store>, table: &str) -> Rows {
    let store = store.read().unwrap();
    let db = store.states.db();
    db.iterator_cf(db.cf_handle(table).unwrap(), IteratorMode::Start)
        .map(|row| row.unwrap())
        .map(|(key, value)| (key.into(), value.into()))
        .collect()
}

fn all_rows(store: &RwLock<Store>) -> BTreeMap<&'static str, Rows> {
    MAP_NAMES
        .into_iter()
        .map(|table| (table, rows(store, table)))
        .collect()
}

/// Everything at and below `root`.
fn tree(root: &Path) -> BTreeMap<PathBuf, Entry> {
    let mut found = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        let metadata = fs::symlink_metadata(&path).unwrap();
        let content = if metadata.is_dir() {
            pending.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
            None
        } else if metadata.is_symlink() {
            Some(
                fs::read_link(&path)
                    .unwrap()
                    .into_os_string()
                    .into_encoded_bytes(),
            )
        } else {
            Some(fs::read(&path).unwrap())
        };
        found.insert(
            path,
            (
                metadata.mode(),
                metadata.mtime(),
                metadata.mtime_nsec(),
                content,
            ),
        );
    }
    found
}

/// Copies the directory `from` to `to` without linking anything, so that a
/// test may change it.
fn duplicate(from: &Path, to: &Path) {
    fs::create_dir(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let to = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            duplicate(&entry.path(), &to);
        } else {
            fs::copy(entry.path(), to).unwrap();
        }
    }
}

fn hex(content: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(digest(&SHA256, content).as_ref())
}

fn manifest(output: &Path) -> Value {
    serde_json::from_slice(&fs::read(output.join("manifest.json")).unwrap()).unwrap()
}

/// Replaces the manifest of `output`, and the mark with it.
fn write_manifest(output: &Path, manifest: &Value) {
    let content = serde_json::to_vec(manifest).unwrap();
    fs::write(output.join("finished"), mark_line(&hex(&content))).unwrap();
    fs::write(output.join("manifest.json"), content).unwrap();
}

/// Brings the size and hash the manifest has of `file` up to date.
fn relist(output: &Path, file: &str) {
    let mut manifest = manifest(output);
    let content = fs::read(output.join(file)).unwrap();
    let entry = manifest["files"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|entry| entry["path"] == file)
        .unwrap();
    entry["size"] = json!(content.len());
    entry["sha256"] = json!(hex(&content));
    write_manifest(output, &manifest);
}

/// Puts the copy at `copy` into a new data directory `root`/data, following
/// the steps of the document, and opens it as a store.
fn place(copy: &Path, root: &Path) -> Arc<RwLock<Store>> {
    let info = check_output(copy).unwrap();
    let (data, backup) = (root.join("data"), root.join("backup"));
    fs::create_dir(&data).unwrap();
    fs::create_dir(&backup).unwrap();
    for name in ["states.db", "classifiers", "pretrained"] {
        duplicate(&copy.join(name), &data.join(name));
    }
    for directory in [&data, &backup] {
        fs::write(directory.join("VERSION"), &info.database_format).unwrap();
    }
    {
        let path = data.join("states.db");
        let families = DB::list_cf(&Options::default(), &path).unwrap();
        let db = DB::open_cf(&Options::default(), &path, families).unwrap();
        db.put(b"dai restore pending", b"").unwrap();
    }

    crate::migrate_data_dir(&data, &backup, None).unwrap();
    let store = open(&data, &backup);
    let marker = store
        .read()
        .unwrap()
        .states
        .db()
        .get(b"dai restore pending")
        .unwrap();
    assert_eq!(marker, None, "opening the store runs the restore step");
    store
}

/// A classifier that shows whether it is intact: `n` repeated.
fn classifier(n: u8) -> Vec<u8> {
    vec![n; 5000]
}

fn model(id: i32, name: &str, n: u8) -> crate::model::Model {
    crate::model::Model {
        id,
        name: name.to_string(),
        version: 1,
        kind: "Multifield".to_string(),
        serialized_classifier: classifier(n),
        max_event_id_num: 10,
        raw_event_kind: "http".to_string(),
        classification_id: i64::from(n),
        batch_info: Vec::new(),
        scores: crate::types::ModelScores::default(),
        log_kind: None,
        clustering_model_type: ClusteringModelTypeRef::Custom,
        training_read: TrainingRead::default(),
        detection_model_states: Vec::new(),
        cluster_count_at_training: None,
        sample: None,
    }
}

/// Inserts the model `name`, or gives it the classifier `n`.
fn put_model(store: &RwLock<Store>, name: &str, n: u8) -> u32 {
    let owner = ModelOwner {
        customer_id: 1,
        instance: ModelInstance {
            node_id: 2,
            agent_key: "unsupervised@host-a".to_string(),
        },
    };
    let trained = TrainedWith {
        run_id: u32::from(n),
        definition: "eps = 5.0".to_string(),
        sources: Vec::new(),
    };
    store
        .read()
        .unwrap()
        .replace_model(model(0, name, n), owner, Timestamp::now(), trained)
        .unwrap()
        .id
}

fn damaged_path(result: Result<OutputInfo, CheckError>) -> PathBuf {
    match result {
        Err(CheckError::Damaged { path, .. }) => path,
        other => panic!("not reported as damaged: {other:?}"),
    }
}

/// Clears this thread's hook when a test is done with it.
struct Hooked;

impl Hooked {
    fn new(hook: impl FnMut(Point) + 'static) -> Self {
        hook::set(hook);
        Self
    }
}

impl Drop for Hooked {
    fn drop(&mut self) {
        hook::clear();
    }
}

#[test]
fn a_copy_made_while_others_write_is_consistent() {
    let test = TestStore::new();
    let stop = Arc::new(AtomicBool::new(false));

    // Each transaction puts one key into two tables, and the time is taken once
    // it has been committed.
    let rows_writer = thread::spawn({
        let (store, stop) = (Arc::clone(&test.store), Arc::clone(&stop));
        move || {
            let mut committed = Vec::new();
            for key in 0_u32.. {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                put(
                    &store,
                    &[SENTA_ENDPOINT_CUSTOMERS, SENTA_ENDPOINT_COMMANDS],
                    &key.to_be_bytes(),
                    b"value",
                );
                committed.push((key, Timestamp::now()));
            }
            committed
        }
    });
    let models_writer = thread::spawn({
        let (store, stop) = (Arc::clone(&test.store), Arc::clone(&stop));
        move || {
            for n in (1..=250).cycle() {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let name = format!("model-{}", n % 3);
                let id = put_model(&store, &name, n);
                let store = store.read().unwrap();
                match n % 4 {
                    0 => store.delete_model(&name).unwrap(),
                    1 => {
                        let id = i32::try_from(id).unwrap();
                        store.update_model(model(id, &name, n + 1)).unwrap();
                    }
                    _ => {}
                }
            }
        }
    });

    let infos: Vec<_> = ["first", "second", "third"]
        .into_iter()
        .map(|name| {
            // Let the writers get ahead of each copy.
            let before = rows(&test.store, SENTA_ENDPOINT_COMMANDS).len();
            while rows(&test.store, SENTA_ENDPOINT_COMMANDS).len() < before + 20 {
                thread::yield_now();
            }
            (test.path(name), test.copy(name))
        })
        .collect();
    stop.store(true, Ordering::Relaxed);
    let committed = rows_writer.join().unwrap();
    models_writer.join().unwrap();
    let TestStore {
        store,
        root,
        _permit,
    } = test;
    drop(store);

    for (path, info) in infos {
        let placed = tempfile::tempdir().unwrap();
        let store = place(&path, placed.path());
        let customers = rows(&store, SENTA_ENDPOINT_CUSTOMERS);
        assert_eq!(customers, rows(&store, SENTA_ENDPOINT_COMMANDS));
        let keys: BTreeSet<_> = customers.into_iter().map(|(key, _)| key).collect();
        let due: Vec<_> = committed
            .iter()
            .filter(|(_, at)| *at < info.started_at)
            .collect();
        assert!(due.len() >= 20);
        for (key, _) in due {
            assert!(keys.contains(key.to_be_bytes().as_slice()), "{key}");
        }

        let store = store.read().unwrap();
        for record in store.model_map().iter(rocksdb::Direction::Forward, None) {
            let record = record.unwrap();
            let current = store
                .classifier_fm
                .load_classifier(record.id, record.classifier_generation)
                .unwrap();
            let n = u8::try_from(record.classification_id.unwrap()).unwrap();
            assert_eq!(current, classifier(n));
            if let Some(previous) = record.previous {
                let previous = store
                    .classifier_fm
                    .load_classifier(record.id, previous.classifier_generation)
                    .unwrap();
                assert_eq!(previous, classifier(previous[0]));
            }
        }
    }
    drop(root);
}

#[test]
fn an_empty_store_can_be_copied() {
    let test = TestStore::new();
    assert!(!test.path("data/classifiers").exists());

    let before = Timestamp::now();
    let info = test.copy("copy");

    assert_eq!(info.format_version, 1);
    assert_eq!(info.kind, OutputKind::StoreCopy);
    assert_eq!(info.database_format, DATABASE_FORMAT_VERSION);
    assert!(before <= info.started_at && info.started_at <= Timestamp::now());
    assert_eq!(check_output(&test.path("copy")).unwrap(), info);
    assert!(test.path("copy/classifiers").is_dir());
    assert!(test.path("copy/pretrained").is_dir());
}

#[test]
fn a_copy_holds_classifiers_and_pretrained_models() {
    let test = TestStore::new();
    let id = put_model(&test.store, "model", 1);
    put_model(&test.store, "model", 2);
    let pretrained = test.path("data/pretrained");
    fs::write(pretrained.join("tls-1.tmod"), b"tls").unwrap();
    fs::create_dir_all(pretrained.join("more/empty")).unwrap();
    fs::write(pretrained.join("more/dns-2.tmod"), b"dns").unwrap();
    let shared = format!("classifiers/model_{id}/classifier_2.bin");
    let original = test.path("data").join(&shared);
    fs::set_permissions(&original, fs::Permissions::from_mode(0o640)).unwrap();
    let data_before = tree(&test.path("data/classifiers"));

    test.copy("copy");

    let copy = test.path("copy");
    assert_eq!(fs::metadata(&copy).unwrap().mode() & 0o7777, 0o700);
    let linked = fs::metadata(copy.join(&shared)).unwrap();
    assert_eq!(linked.ino(), fs::metadata(&original).unwrap().ino());
    assert_eq!(linked.mode() & 0o7777, 0o640);
    assert_eq!(tree(&test.path("data/classifiers")), data_before);
    assert_eq!(fs::read(copy.join(&shared)).unwrap(), classifier(2));
    assert_eq!(
        fs::read(copy.join(format!("classifiers/model_{id}/classifier_1.bin"))).unwrap(),
        classifier(1)
    );
    assert_eq!(
        fs::read(copy.join("pretrained/tls-1.tmod")).unwrap(),
        b"tls"
    );
    assert_eq!(
        fs::read(copy.join("pretrained/more/dns-2.tmod")).unwrap(),
        b"dns"
    );
    assert!(copy.join("pretrained/more/empty").is_dir());
    check_output(&copy).unwrap();

    // The table files are linked, not copied.
    let table_files = |directory: PathBuf| -> BTreeSet<u64> {
        fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| entry.path().extension().is_some_and(|e| e == "sst"))
            .map(|entry| entry.metadata().unwrap().ino())
            .collect()
    };
    let copied = table_files(copy.join(DEFAULT_STATES));
    assert!(!copied.is_empty());
    assert!(copied.is_subset(&table_files(test.path("data/states.db"))));
}

#[test]
fn a_link_or_special_file_fails_the_copy() {
    let test = TestStore::new();
    let id = put_model(&test.store, "model", 1);
    let copy = test.path("copy");
    let link = test.path(&format!("data/classifiers/model_{id}/link"));
    let nested = test.path("data/pretrained/nested");
    fs::create_dir(&nested).unwrap();
    let pipe = nested.join("pipe");

    for target in ["/dev/null", "/dev", "missing"] {
        symlink(target, &link).unwrap();
        let error = begin_copy(&test.store, &copy).unwrap_err();
        assert!(
            matches!(&error, OutputError::UnsupportedFile { path } if *path == link),
            "{error:?}"
        );
        assert!(error.to_string().contains(link.to_str().unwrap()));
        assert!(!copy.exists());
        fs::remove_file(&link).unwrap();
    }

    let made = Command::new("mkfifo").arg(&pipe).status().unwrap();
    assert!(made.success());
    let error = begin_copy(&test.store, &copy)
        .unwrap()
        .finish()
        .unwrap_err();
    assert!(
        matches!(&error, OutputError::UnsupportedFile { path } if *path == pipe),
        "{error:?}"
    );
    assert!(!copy.exists());
    fs::remove_file(&pipe).unwrap();

    // The directory itself is not followed either.
    fs::rename(test.path("data/pretrained"), test.path("elsewhere")).unwrap();
    symlink(test.path("elsewhere"), test.path("data/pretrained")).unwrap();
    let error = begin_copy(&test.store, &copy)
        .unwrap()
        .finish()
        .unwrap_err();
    assert!(
        matches!(error, OutputError::UnsupportedFile { .. }),
        "{error:?}"
    );
    assert!(!copy.exists());
}

/// Has `swap` run once, when the first pretrained model is about to be copied,
/// and returns what [`PendingCopy::finish`](super::PendingCopy::finish) does.
fn finish_with_swap(
    test: &TestStore,
    copy: &Path,
    swap: impl FnOnce() + 'static,
) -> Result<OutputInfo, OutputError> {
    let pending = begin_copy(&test.store, copy).unwrap();
    let mut swap = Some(swap);
    let _hooked = Hooked::new(move |point| {
        if point == Point::CopyingPretrained
            && let Some(swap) = swap.take()
        {
            swap();
        }
    });
    pending.finish()
}

#[test]
fn a_link_put_in_place_during_the_copy_is_not_followed() {
    // Files are copied before directories, both in the order of their names.
    // So `a` is the first, and nothing else has been opened yet.
    for replaced in ["b", "nested", "nested/deep"] {
        let test = TestStore::new();
        let copy = test.path("copy");
        for root in ["data/pretrained", "decoy"] {
            fs::create_dir_all(test.path(root).join("nested/deep")).unwrap();
            for file in ["a", "b", "nested/c", "nested/deep/d"] {
                fs::write(test.path(root).join(file), root).unwrap();
            }
        }
        let path = test.path("data/pretrained").join(replaced);
        let (aside, decoy) = (test.path("aside"), test.path("decoy").join(replaced));
        let result = finish_with_swap(&test, &copy, {
            let path = path.clone();
            move || {
                fs::rename(&path, aside).unwrap();
                symlink(decoy, &path).unwrap();
            }
        });
        assert!(
            matches!(&result, Err(OutputError::UnsupportedFile { path: named }) if *named == path),
            "{replaced}: {result:?}"
        );
        assert!(!copy.exists());
    }
}

#[test]
fn a_directory_replaced_while_it_is_copied_is_copied_as_it_was() {
    let test = TestStore::new();
    let copy = test.path("copy");
    for root in ["data/pretrained", "decoy"] {
        let nested = test.path(root).join("nested");
        fs::create_dir_all(&nested).unwrap();
        for file in ["a", "b"] {
            fs::write(nested.join(file), root).unwrap();
        }
    }
    let nested = test.path("data/pretrained/nested");
    let (aside, decoy) = (test.path("aside"), test.path("decoy/nested"));
    finish_with_swap(&test, &copy, move || {
        fs::rename(&nested, aside).unwrap();
        symlink(decoy, &nested).unwrap();
    })
    .unwrap();

    check_output(&copy).unwrap();
    for file in ["a", "b"] {
        assert_eq!(
            fs::read(copy.join("pretrained/nested").join(file)).unwrap(),
            b"data/pretrained"
        );
    }
}

#[test]
fn a_pending_copy_is_removed_when_dropped() {
    let test = TestStore::new();
    let pending = begin_copy(&test.store, &test.path("copy")).unwrap();
    assert!(matches!(
        check_output(&test.path("copy")),
        Err(CheckError::NotFinished { .. })
    ));
    drop(pending);
    assert!(!test.path("copy").exists());
    // The store is as usable as before.
    test.put(SENTA_ENDPOINTS, b"key", b"value");
    test.copy("copy");
}

#[test]
fn a_store_whose_database_is_closed_is_refused() {
    let test = TestStore::new();
    test.put(SENTA_ENDPOINTS, b"key", b"value");
    create(&test.store, true, 3).unwrap();
    // Only the sizes of the files are checked before the database is closed for
    // the restore.
    for entry in fs::read_dir(test.path("backup/states.db/shared_checksum")).unwrap() {
        let path = entry.unwrap().path();
        let size = fs::read(&path).unwrap().len();
        fs::write(path, vec![0; size]).unwrap();
    }
    restore(&test.store, Some(1)).unwrap_err();

    let destination = test.path("output");
    for error in [
        begin_copy(&test.store, &destination).unwrap_err(),
        export_endpoint_tables(&test.store, &destination).unwrap_err(),
    ] {
        assert!(matches!(error, OutputError::StoreClosed), "{error:?}");
        assert!(!destination.exists());
    }
    assert!(!test.store.is_poisoned());
}

#[test]
fn an_existing_destination_is_refused() {
    let test = TestStore::new();
    let existing = test.path("existing");
    fs::create_dir(&existing).unwrap();
    fs::create_dir(existing.join("empty")).unwrap();
    fs::create_dir(existing.join("full")).unwrap();
    fs::write(existing.join("full/finished"), b"content").unwrap();
    fs::write(existing.join("file"), b"content").unwrap();
    symlink("missing", existing.join("link")).unwrap();
    let before = tree(&existing);

    for name in ["empty", "full", "file", "link"] {
        let destination = existing.join(name);
        for error in [
            begin_copy(&test.store, &destination).unwrap_err(),
            export_endpoint_tables(&test.store, &destination).unwrap_err(),
        ] {
            assert!(
                matches!(&error, OutputError::DestinationExists { path } if *path == destination),
                "{error:?}"
            );
        }
    }
    assert_eq!(tree(&existing), before);
}

#[test]
fn a_destination_inside_the_store_is_refused() {
    let test = TestStore::new();
    put_model(&test.store, "model", 1);
    for directory in ["states.db", "classifiers", "pretrained"] {
        let destination = test.path("data").join(directory).join("output");
        for error in [
            begin_copy(&test.store, &destination).unwrap_err(),
            export_endpoint_tables(&test.store, &destination).unwrap_err(),
        ] {
            assert!(
                matches!(error, OutputError::DestinationInsideStore { .. }),
                "{error:?}"
            );
        }
        assert!(!destination.exists());
    }
}

#[test]
fn a_destination_on_another_file_system_is_refused_before_the_lock() {
    let test = TestStore::new();
    // `/dev` is a file system of its own; the refusal comes before anything is
    // created in it.
    let device = |path: &str| fs::metadata(path).unwrap().dev();
    if device("/dev") == device(test.root.path().to_str().unwrap()) {
        eprintln!("not tested: /dev is on the file system of the temporary directory");
        return;
    }

    // Taking the write lock would block for ever.
    let _reader = test.store.read().unwrap();
    let error = begin_copy(&test.store, Path::new("/dev/review-database-copy")).unwrap_err();
    assert!(
        matches!(error, OutputError::OtherFileSystem { .. }),
        "{error:?}"
    );
}

#[test]
fn a_copy_locks_the_store_only_at_its_start() {
    let test = TestStore::new();
    fs::write(test.path("data/pretrained/tls-1.tmod"), b"tls").unwrap();

    let (locked, released) = (Arc::default(), Arc::default());
    let hooked = Hooked::new({
        let store = Arc::clone(&test.store);
        let (locked, released) = (Arc::clone(&locked), Arc::clone(&released));
        move |point| {
            let store = Arc::clone(&store);
            match point {
                Point::CopyLocked => {
                    let blocked = thread::spawn(move || {
                        matches!(store.try_read(), Err(TryLockError::WouldBlock))
                    });
                    AtomicBool::store(&locked, blocked.join().unwrap(), Ordering::Relaxed);
                }
                Point::CopyingPretrained => {
                    thread::spawn(move || {
                        drop(store.write().unwrap());
                        put(&store, &[SENTA_ENDPOINTS], b"late", b"value");
                    })
                    .join()
                    .unwrap();
                    AtomicBool::store(&released, true, Ordering::Relaxed);
                }
                _ => {}
            }
        }
    });
    test.copy("copy");
    drop(hooked);

    assert!(locked.load(Ordering::Relaxed));
    assert!(released.load(Ordering::Relaxed));
    assert_eq!(rows(&test.store, SENTA_ENDPOINTS).len(), 1);
}

/// Reads the rows of an export file the way the document describes it.
fn read_rows(path: &Path) -> Rows {
    fn field(content: &mut &[u8]) -> Vec<u8> {
        let (length, rest) = content.split_first_chunk::<4>().unwrap();
        let length = usize::try_from(u32::from_be_bytes(*length)).unwrap();
        let (field, rest) = rest.split_at(length);
        *content = rest;
        field.to_vec()
    }

    let content = fs::read(path).unwrap();
    let mut content = content.as_slice();
    let mut rows = Vec::new();
    while !content.is_empty() {
        let key = field(&mut content);
        rows.push((key, field(&mut content)));
    }
    rows
}

fn exported(output: &Path) -> BTreeMap<String, Rows> {
    manifest(output)["tables"]
        .as_array()
        .unwrap()
        .iter()
        .map(|table| {
            let rows = read_rows(&output.join(table["file"].as_str().unwrap()));
            assert_eq!(table["rows"], json!(rows.len()));
            (table["name"].as_str().unwrap().to_string(), rows)
        })
        .collect()
}

#[test]
fn an_export_holds_the_nine_tables_as_stored() {
    let test = TestStore::new();
    for table in MAP_NAMES {
        // One of the exported tables stays empty.
        if table != SENTA_ACTIVE_LIST {
            test.put(table, &[0, 0xff, 0], format!("{table}\0\n").as_bytes());
            test.put(table, b"\x01", b"");
            test.put(table, b"\x02long", &vec![7; 100_000]);
        }
    }

    let before = Timestamp::now();
    let info = export_endpoint_tables(&test.store, &test.path("export")).unwrap();

    assert_eq!(info.kind, OutputKind::EndpointExport);
    assert_eq!(info.database_format, DATABASE_FORMAT_VERSION);
    assert!(before <= info.started_at && info.started_at <= Timestamp::now());
    assert_eq!(check_output(&test.path("export")).unwrap(), info);
    assert_eq!(
        fs::metadata(test.path("export")).unwrap().mode() & 0o7777,
        0o700
    );
    let exported = exported(&test.path("export"));
    let expected: BTreeMap<_, _> = EXPORTED
        .into_iter()
        .map(|table| (table.to_string(), rows(&test.store, table)))
        .collect();
    assert_eq!(exported, expected);
    assert_eq!(exported[SENTA_ACTIVE_LIST], Rows::new());
    assert_eq!(exported[SENTA_ENDPOINTS].len(), 3);
}

#[test]
fn an_export_is_of_one_moment_and_blocks_no_writer() {
    let test = TestStore::new();
    put(&test.store, &EXPORTED, b"before", b"value");

    // Between any two tables, another thread commits a row to all of them.
    let hooked = Hooked::new({
        let store = Arc::clone(&test.store);
        let mut n = 0_u8;
        move |point| {
            if point == Point::ExportingTable {
                n += 1;
                let store = Arc::clone(&store);
                thread::spawn(move || put(&store, &EXPORTED, &[n], b"value"))
                    .join()
                    .unwrap();
            }
        }
    });
    export_endpoint_tables(&test.store, &test.path("export")).unwrap();
    drop(hooked);

    assert_eq!(rows(&test.store, SENTA_ENDPOINTS).len(), 1 + EXPORTED.len());
    for (table, rows) in exported(&test.path("export")) {
        assert_eq!(rows, [(b"before".to_vec(), b"value".to_vec())], "{table}");
    }
}

#[test]
fn an_export_does_not_hold_up_the_write_lock_nor_writers_behind_it() {
    let test = TestStore::new();
    put(&test.store, &EXPORTED, b"before", b"value");

    // Before every table, another thread asks for the write lock, and writes
    // once it had it. The first table is also when a copy is started.
    let hooked = Hooked::new({
        let store = Arc::clone(&test.store);
        let copy = test.path("copy");
        let mut n = 0_u8;
        move |point| {
            if point == Point::ExportingTable {
                // With a guard held, waiting for the lock would never end.
                assert!(store.try_write().is_ok(), "the export holds a guard");
                n += 1;
                let (store, copy) = (Arc::clone(&store), copy.clone());
                thread::spawn(move || {
                    if n == 1 {
                        begin_copy(&store, &copy).unwrap().finish().unwrap();
                    }
                    drop(store.write().unwrap());
                    put(&store, &EXPORTED, &[n], b"value");
                })
                .join()
                .unwrap();
            }
        }
    });
    export_endpoint_tables(&test.store, &test.path("export")).unwrap();
    drop(hooked);

    check_output(&test.path("copy")).unwrap();
    assert_eq!(rows(&test.store, SENTA_ENDPOINTS).len(), 1 + EXPORTED.len());
    for (table, rows) in exported(&test.path("export")) {
        assert_eq!(rows, [(b"before".to_vec(), b"value".to_vec())], "{table}");
    }
}

#[test]
fn a_restore_interrupts_an_export() {
    let test = TestStore::new();
    put(&test.store, &EXPORTED, b"backed up", b"value");
    create(&test.store, true, 3).unwrap();
    put(&test.store, &EXPORTED, b"later", b"value");

    let (sender, receiver) = std::sync::mpsc::channel();
    let hooked = Hooked::new({
        let store = Arc::clone(&test.store);
        let mut handle = store.read().unwrap().states.detach();
        move |point| {
            if point == Point::ExportingTable
                && let Some(handle) = handle.take()
            {
                let store = Arc::clone(&store);
                sender
                    .send(thread::spawn(move || restore(&store, Some(1))))
                    .unwrap();
                while !handle.is_interrupted() {
                    thread::yield_now();
                }
            }
        }
    });
    let error = export_endpoint_tables(&test.store, &test.path("export")).unwrap_err();
    drop(hooked);

    assert!(matches!(error, OutputError::Interrupted), "{error:?}");
    assert!(!test.path("export").exists());
    receiver.recv().unwrap().join().unwrap().unwrap();
    assert_eq!(
        rows(&test.store, SENTA_ENDPOINTS),
        [(b"backed up".to_vec(), b"value".to_vec())]
    );
    // The next export is not interrupted.
    export_endpoint_tables(&test.store, &test.path("export")).unwrap();
    assert_eq!(
        exported(&test.path("export"))[SENTA_ENDPOINTS],
        [(b"backed up".to_vec(), b"value".to_vec())]
    );
}

#[test]
fn an_export_made_while_others_write_has_no_transaction_in_part() {
    let test = TestStore::new();
    let stop = Arc::new(AtomicBool::new(false));
    let writer = thread::spawn({
        let (store, stop) = (Arc::clone(&test.store), Arc::clone(&stop));
        move || {
            for key in 0_u32.. {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                put(&store, &EXPORTED, &key.to_be_bytes(), b"value");
            }
        }
    });
    for name in ["first", "second", "third"] {
        while rows(&test.store, SENTA_ENDPOINTS).is_empty() {
            thread::yield_now();
        }
        export_endpoint_tables(&test.store, &test.path(name)).unwrap();
        let exported = exported(&test.path(name));
        assert_ne!(exported[SENTA_ENDPOINTS], Rows::new());
        for rows in exported.values() {
            assert_eq!(*rows, exported[SENTA_ENDPOINTS]);
        }
    }
    stop.store(true, Ordering::Relaxed);
    writer.join().unwrap();
}

/// Tells [`die_while_making_an_output`] the point to die at, and where.
const DIE_AT_ENV: &str = "REVIEW_DATABASE_TEST_DIE_AT";
const DIE_IN_ENV: &str = "REVIEW_DATABASE_TEST_DIE_IN";
const DYING_LINE: &str = "dying-as-asked";

/// Runs only as the child process of
/// [`a_process_that_dies_leaves_no_doubt_about_its_output`].
#[test]
#[ignore = "run as a child process that dies"]
fn die_while_making_an_output() {
    let (Ok(at), Some(root)) = (std::env::var(DIE_AT_ENV), std::env::var_os(DIE_IN_ENV)) else {
        return;
    };
    let root = PathBuf::from(root);
    let store = open(&root.join("data"), &root.join("backup"));
    fs::write(root.join("data/pretrained/tls-1.tmod"), b"tls").unwrap();
    let (output, point) = at.split_once(' ').unwrap();
    let point = point.to_string();
    hook::set(move |reached| {
        if format!("{reached:?}") == point {
            let mut stdout = std::io::stdout();
            writeln!(stdout, "{DYING_LINE}").unwrap();
            stdout.flush().unwrap();
            std::process::abort();
        }
    });
    let destination = root.join("output");
    if output == "copy" {
        begin_copy(&store, &destination).unwrap().finish().unwrap();
    } else {
        export_endpoint_tables(&store, &destination).unwrap();
    }
}

#[test]
fn a_process_that_dies_leaves_no_doubt_about_its_output() {
    let _permit = acquire_db_permit();
    for (at, finished) in [
        ("copy CopyLocked", false),
        ("copy CopyingPretrained", false),
        ("copy BeforeMark", false),
        ("copy AfterMark", true),
        ("export ExportingTable", false),
        ("export BeforeMark", false),
        ("export AfterMark", true),
    ] {
        let root = tempfile::tempdir().unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "backup::output_tests::die_while_making_an_output",
                "--ignored",
                "--nocapture",
            ])
            .env(DIE_AT_ENV, at)
            .env(DIE_IN_ENV, root.path())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&child.stdout);
        assert!(stdout.contains(DYING_LINE), "{at}: {child:?}");
        assert!(child.status.signal().is_some(), "{at}: {child:?}");

        let result = check_output(&root.path().join("output"));
        if finished {
            result.unwrap();
        } else {
            assert!(
                matches!(result, Err(CheckError::NotFinished { .. })),
                "{at}: {result:?}"
            );
        }
    }
}

#[test]
fn the_check_tells_unknown_outputs_apart() {
    let test = TestStore::new();
    let export = test.path("export");
    export_endpoint_tables(&test.store, &export).unwrap();
    let original = manifest(&export);

    let mut changed = original.clone();
    changed["format_version"] = json!(2);
    // Nothing else of such a manifest is looked at.
    changed.as_object_mut().unwrap().remove("files");
    write_manifest(&export, &changed);
    assert!(matches!(
        check_output(&export),
        Err(CheckError::UnknownVersion { found: 2, .. })
    ));

    let mut changed = original.clone();
    changed["kind"] = json!("something-else");
    changed.as_object_mut().unwrap().remove("files");
    write_manifest(&export, &changed);
    assert!(matches!(
        check_output(&export),
        Err(CheckError::UnknownKind { found, .. }) if found == "something-else"
    ));

    write_manifest(&export, &original);
    check_output(&export).unwrap();
    fs::remove_file(export.join("finished")).unwrap();
    assert!(matches!(
        check_output(&export),
        Err(CheckError::NotFinished { .. })
    ));
    assert!(matches!(
        check_output(&test.path("missing")),
        Err(CheckError::Io { .. })
    ));
}

#[test]
fn the_check_accepts_what_a_later_release_may_add() {
    let test = TestStore::new();
    let export = test.path("export");
    let info = export_endpoint_tables(&test.store, &export).unwrap();

    let mut changed = manifest(&export);
    changed["added"] = json!({"a": 1});
    changed["tables"][0]["added"] = json!(1);
    changed["database_format"] = json!("9.1.0");
    let files = changed["files"].as_array_mut().unwrap();
    files.push(json!({"path": "added", "size": 1, "sha256": hex(b"a"), "added": 1}));
    fs::write(export.join("added"), b"a").unwrap();
    write_manifest(&export, &changed);

    let found = check_output(&export).unwrap();
    assert_eq!(found.database_format, "9.1.0");
    assert_eq!(found.started_at, info.started_at);
}

#[test]
fn the_check_finds_damage_in_an_export() {
    let test = TestStore::new();
    test.put(SENTA_ENDPOINTS, b"key", NEEDLE);
    let whole = test.path("whole");
    export_endpoint_tables(&test.store, &whole).unwrap();
    let file = "tables/senta-endpoints.rows";
    let content = fs::read(whole.join(file)).unwrap();

    let damage = |name: &str, change: &dyn Fn(&Path)| {
        let path = test.path(name);
        duplicate(&whole, &path);
        check_output(&path).unwrap();
        change(&path);
        damaged_path(check_output(&path))
            .strip_prefix(&path)
            .unwrap()
            .to_path_buf()
    };
    let truncated = content.get(..content.len() - 1).unwrap();
    let mut flipped = content.clone();
    *flipped.last_mut().unwrap() ^= 1;

    assert_eq!(
        damage("missing", &|path| fs::remove_file(path.join(file)).unwrap()),
        Path::new(file)
    );
    assert_eq!(
        damage("truncated", &|path| fs::write(path.join(file), truncated)
            .unwrap()),
        Path::new(file)
    );
    assert_eq!(
        damage("flipped", &|path| fs::write(path.join(file), &flipped)
            .unwrap()),
        Path::new(file)
    );
    assert_eq!(
        damage("added", &|path| fs::write(path.join("tables/x"), b"")
            .unwrap()),
        Path::new("tables/x")
    );
    assert_eq!(
        damage("link", &|path| {
            fs::remove_file(path.join(file)).unwrap();
            symlink(whole.join(file), path.join(file)).unwrap();
        }),
        Path::new(file)
    );
    assert_eq!(
        damage("no-manifest", &|path| fs::remove_file(
            path.join("manifest.json")
        )
        .unwrap()),
        Path::new("manifest.json")
    );
    assert_eq!(
        damage("changed-manifest", &|path| {
            let changed = fs::read_to_string(path.join("manifest.json"))
                .unwrap()
                .replace("\"started_at\": \"2", "\"started_at\": \"3");
            fs::write(path.join("manifest.json"), changed).unwrap();
        }),
        Path::new("manifest.json")
    );
    // The rows are read even if the hash is that of the damaged file.
    assert_eq!(
        damage("half-a-row", &|path| {
            fs::write(path.join(file), truncated).unwrap();
            relist(path, file);
        }),
        Path::new(file)
    );
}

#[test]
fn the_check_finds_damage_in_a_copy_and_changes_nothing() {
    let test = TestStore::new();
    test.put(SENTA_ENDPOINTS, b"key", NEEDLE);
    put_model(&test.store, "model", 1);
    test.copy("linked");
    // The files of the copy are those of the running store, so a duplicate is
    // damaged instead.
    let copy = test.path("copy");
    duplicate(&test.path("linked"), &copy);
    let before = tree(&copy);
    check_output(&copy).unwrap();
    assert_eq!(tree(&copy), before);

    let restore = |path: &Path| {
        let (_, _, _, content) = &before[path];
        fs::write(path, content.as_ref().unwrap()).unwrap();
    };
    for (path, (_, _, _, content)) in &before {
        let (Some(content), true) = (content, path.starts_with(copy.join(DEFAULT_STATES))) else {
            continue;
        };
        fs::remove_file(path).unwrap();
        assert_eq!(damaged_path(check_output(&copy)), *path);
        if let Some(truncated) = content.len().checked_sub(1) {
            fs::write(path, &content[..truncated]).unwrap();
            assert_eq!(damaged_path(check_output(&copy)), *path);
        }
        restore(path);
    }
    check_output(&copy).unwrap();

    let (table_file, at) = before
        .iter()
        .filter_map(|(path, (_, _, _, content))| Some((path, content.as_ref()?)))
        .filter(|(path, _)| path.extension().is_some_and(|e| e == "sst"))
        .find_map(|(path, content)| {
            let at = content.windows(NEEDLE.len()).position(|w| w == NEEDLE)?;
            Some((path, at))
        })
        .expect("the row is in a table file");
    let mut content = fs::read(table_file).unwrap();
    content[at] ^= 1;
    fs::write(table_file, content).unwrap();
    assert_eq!(damaged_path(check_output(&copy)), *table_file);
    // Damage that is older than the copy has a matching hash in the manifest.
    let relative = table_file.strip_prefix(&copy).unwrap().to_str().unwrap();
    relist(&copy, relative);
    assert_eq!(damaged_path(check_output(&copy)), copy.join(DEFAULT_STATES));

    // The check of the damaged copy has not touched the running store.
    check_output(&test.path("linked")).unwrap();
}

#[test]
fn the_check_accepts_a_database_with_other_column_families() {
    let _permit = acquire_db_permit();
    let root = tempfile::tempdir().unwrap();
    let mut options = Options::default();
    options.create_if_missing(true);
    options.create_missing_column_families(true);
    let families = [tables::MODELS, "a table of another release"];
    let db = DB::open_cf(&options, root.path().join("old.db"), families).unwrap();
    db.put_cf(db.cf_handle(families[1]).unwrap(), b"key", b"value")
        .unwrap();

    let (path, parent) = resolve(&root.path().join("copy")).unwrap();
    let output = Output::create(path.clone(), &parent, &[]).unwrap();
    Checkpoint::new(&db)
        .unwrap()
        .create_checkpoint(path.join(DEFAULT_STATES))
        .unwrap();
    let info = output
        .finish(OutputKind::StoreCopy, Timestamp::now(), None)
        .unwrap();

    assert_eq!(check_output(&path).unwrap(), info);
}

#[test]
fn outputs_leave_the_store_and_its_backups_alone() {
    let test = TestStore::new();
    put_model(&test.store, "model", 1);
    for table in EXPORTED {
        test.put(table, b"key", b"value");
    }
    create(&test.store, false, 3).unwrap();
    let before = all_rows(&test.store);

    test.copy("copy");
    export_endpoint_tables(&test.store, &test.path("export")).unwrap();
    check_output(&test.path("copy")).unwrap();
    check_output(&test.path("export")).unwrap();
    assert_eq!(all_rows(&test.store), before);

    create(&test.store, true, 3).unwrap();
    test.put(SENTA_ENDPOINTS, b"later", b"value");
    let ids: Vec<_> = list(&test.store).unwrap().iter().map(|b| b.id).collect();
    assert_eq!(ids, [1, 2]);
    for id in ids {
        restore(&test.store, Some(id)).unwrap();
        for table in EXPORTED {
            assert_eq!(rows(&test.store, table), before[table]);
        }
    }

    // The store changes and removes its files; the copy keeps its own.
    check_output(&test.path("copy")).unwrap();
    fs::remove_dir_all(test.path("copy")).unwrap();
    for table in EXPORTED {
        assert_eq!(rows(&test.store, table), before[table]);
    }
}

/// Returns the tables about endpoints among `names` that are not declared.
fn undeclared(names: &[&'static str]) -> Vec<&'static str> {
    names
        .iter()
        .copied()
        .filter(|name| {
            let lowercase = name.to_lowercase();
            lowercase.contains("senta") || lowercase.contains("endpoint")
        })
        .filter(|name| !ENDPOINT_TABLES.iter().any(|(table, _)| table == name))
        .collect()
}

#[test]
fn every_endpoint_table_is_declared() {
    let missing = undeclared(&MAP_NAMES);
    assert!(
        missing.is_empty(),
        "declare in ENDPOINT_TABLES whether these tables are exported: {missing:?}"
    );
    assert_eq!(
        undeclared(&[
            "agents",
            "senta endpoints",
            "new senta table",
            "new endpoint table"
        ]),
        ["new senta table", "new endpoint table"]
    );

    let declared: BTreeSet<_> = ENDPOINT_TABLES.iter().map(|(table, _)| *table).collect();
    assert_eq!(declared.len(), ENDPOINT_TABLES.len());
    assert!(declared.is_subset(&MAP_NAMES.into_iter().collect()));
    let exported: BTreeSet<_> = ENDPOINT_TABLES
        .iter()
        .filter(|(_, export)| *export == EndpointTableExport::Exported)
        .map(|(table, _)| *table)
        .collect();
    assert_eq!(exported, EXPORTED.into_iter().collect());
}

/// Returns the paths and types of the fields of `value`, those of all elements
/// of an array together.
fn fields(value: &Value) -> BTreeSet<String> {
    fn add(value: &Value, path: &str, found: &mut BTreeSet<String>) {
        let kind = match value {
            Value::Null => "null",
            Value::Bool(_) => "bool",
            Value::Number(_) => "number",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        };
        found.insert(format!("{path}: {kind}"));
        match value {
            Value::Array(items) => {
                for item in items {
                    add(item, &format!("{path}[]"), found);
                }
            }
            Value::Object(object) => {
                for (key, value) in object {
                    add(value, &format!("{path}.{key}"), found);
                }
            }
            _ => {}
        }
    }
    let mut found = BTreeSet::new();
    add(value, "", &mut found);
    found
}

/// Holds the finished output `path` against what the document says of both
/// kinds, and `example`, the manifest it shows.
fn assert_as_documented(path: &Path, example: &Value, top_level: &[&str]) {
    let content = fs::read(path.join("manifest.json")).unwrap();
    assert_eq!(
        fs::read_to_string(path.join("finished")).unwrap(),
        format!("{}  manifest.json\n", hex(&content))
    );
    let manifest: Value = serde_json::from_slice(&content).unwrap();
    assert_eq!(fields(&manifest), fields(example));
    for field in ["format_version", "kind"] {
        assert_eq!(manifest[field], example[field], "{field}");
    }
    // The document shows one of any release, so that a new database format does
    // not change the description of this one.
    assert_eq!(manifest["database_format"], json!(DATABASE_FORMAT_VERSION));
    let started_at = manifest["started_at"].as_str().unwrap();
    assert!(started_at.ends_with('Z'), "{started_at}");
    started_at.parse::<Timestamp>().unwrap();

    let names: BTreeSet<_> = fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    let expected: BTreeSet<_> = top_level
        .iter()
        .chain(&["finished", "manifest.json"])
        .map(ToString::to_string)
        .collect();
    assert_eq!(names, expected);

    let mut directories = Vec::new();
    let mut files = Vec::new();
    for (found, (_, _, _, content)) in tree(path) {
        let relative = found.strip_prefix(path).unwrap().to_str().unwrap();
        match content {
            Some(content) if !["finished", "manifest.json"].contains(&relative) => {
                files.push(json!({
                    "path": relative,
                    "size": content.len(),
                    "sha256": hex(&content),
                }));
            }
            None if !relative.is_empty() => directories.push(relative.to_string()),
            _ => {}
        }
    }
    directories.sort_unstable();
    files.sort_unstable_by_key(|file| file["path"].as_str().unwrap().to_string());
    assert_eq!(manifest["directories"], json!(directories));
    assert_eq!(manifest["files"], json!(files));
}

#[test]
fn outputs_are_as_documented() {
    let test = TestStore::new();
    let id = put_model(&test.store, "model", 1);
    put(&test.store, &EXPORTED, b"key", b"value");
    test.copy("copy");
    export_endpoint_tables(&test.store, &test.path("export")).unwrap();

    let examples: Vec<Value> = DOCUMENT
        .split("```json\n")
        .skip(1)
        .map(|block| serde_json::from_str(block.split("```").next().unwrap()).unwrap())
        .collect();
    let [copy, export] = examples.as_slice() else {
        panic!("the document shows one manifest of each kind");
    };
    assert_as_documented(
        &test.path("copy"),
        copy,
        &["states.db", "classifiers", "pretrained"],
    );
    assert_as_documented(&test.path("export"), export, &["tables"]);
    assert!(
        test.path(&format!("copy/classifiers/model_{id}/classifier_1.bin"))
            .is_file()
    );
    for rows in exported(&test.path("export")).values() {
        assert_eq!(*rows, [(b"key".to_vec(), b"value".to_vec())]);
    }
}

#[test]
fn the_document_lists_the_declared_tables() {
    let section = DOCUMENT.split("\n### Tables\n").nth(1).unwrap();
    let mut documented = Vec::new();
    let mut declaration = String::new();
    for paragraph in section.split("\n\n").skip(1) {
        if paragraph.trim_start().starts_with("- ") {
            for item in paragraph.trim().lines() {
                let table = item.strip_prefix("- `").unwrap().strip_suffix('`').unwrap();
                documented.push((table.to_string(), declaration.clone()));
            }
        } else {
            declaration = paragraph.split_whitespace().collect::<Vec<_>>().join(" ");
        }
    }
    let declared: Vec<_> = ENDPOINT_TABLES
        .iter()
        .map(|(table, export)| {
            let declaration = match export {
                EndpointTableExport::Exported => "Exported:".to_string(),
                EndpointTableExport::Omitted(reason) => format!("Not exported, because {reason}:"),
            };
            (table.to_string(), declaration)
        })
        .collect();
    assert_eq!(documented, declared);
}
