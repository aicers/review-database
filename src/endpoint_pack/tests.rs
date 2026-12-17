use std::sync::{
    Arc, Barrier,
    atomic::{AtomicUsize, Ordering},
};

use super::*;
use crate::{
    CustomerDataDeletionJob, CustomerDataDeletionService, CustomerDataDeletionServiceResult,
    CustomerDataDeletionStatus, test::acquire_db_permit,
};

thread_local! {
    static BEFORE_COMMIT: std::cell::RefCell<Option<Box<dyn FnMut()>>> = const { std::cell::RefCell::new(None) };
}

pub(super) fn before_commit() {
    BEFORE_COMMIT.with_borrow_mut(|hook| {
        if let Some(hook) = hook {
            hook();
        }
    });
}

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_second(seconds).unwrap()
}
fn hash(bytes: &[u8]) -> [u8; 32] {
    digest(&SHA256, bytes).as_ref().try_into().unwrap()
}
fn source() -> EndpointPackSource {
    EndpointPackSource {
        source: SignatureSource::SigmaHq,
        source_version: "source-1".to_owned(),
        converter_version: "converter-1".to_owned(),
        applied_at: at(2),
    }
}
fn put(store: &Store, customer: u32, bytes: &[u8], seconds: i64) {
    store
        .write_endpoint_pack(customer, hash(bytes), bytes, 3, &[source()], at(seconds))
        .unwrap();
}
fn marker(epoch: u64, version: u64, bytes: Option<&[u8]>) -> EndpointPackMarker {
    EndpointPackMarker {
        recovery_epoch: epoch,
        version,
        pack_sha256: bytes.map(hash),
    }
}
fn job(customer_id: u32, status: CustomerDataDeletionStatus) -> CustomerDataDeletionJob {
    CustomerDataDeletionJob::new(
        customer_id,
        vec![CustomerDataDeletionServiceResult {
            service: CustomerDataDeletionService::Review,
            host_fqdns: Vec::new(),
            status,
            requested_at: 1,
            completed_at: None,
            error: None,
        }],
    )
}
fn dump(store: &Store) -> Vec<(String, Vec<u8>, Vec<u8>)> {
    let db = store.states.db();
    tables::MAP_NAMES
        .into_iter()
        .flat_map(|name| {
            db.iterator_cf(db.cf_handle(name).unwrap(), IteratorMode::Start)
                .map(move |entry| {
                    let (key, value) = entry.unwrap();
                    (name.to_owned(), key.into_vec(), value.into_vec())
                })
        })
        .collect()
}
fn setup() -> (
    crate::test::DbGuard<'static>,
    tempfile::TempDir,
    tempfile::TempDir,
    Store,
) {
    let permit = acquire_db_permit();
    let db = tempfile::tempdir().unwrap();
    let backup = tempfile::tempdir().unwrap();
    let store = Store::new(db.path(), backup.path(), None).unwrap();
    (permit, db, backup, store)
}

#[test]
fn packs_verify_hashes_and_keep_the_first_metadata_and_latest_time() {
    let (_permit, _db, _backup, store) = setup();
    let bytes = b"\0opaque\xffpack";
    let before = dump(&store);
    assert_eq!(
        store
            .write_endpoint_pack(1, [0; 32], bytes, 9, &[], at(1))
            .unwrap_err()
            .downcast_ref::<EndpointPackError>(),
        Some(&EndpointPackError::HashMismatch)
    );
    assert_eq!(dump(&store), before);
    assert_eq!(store.endpoint_pack(1, hash(bytes)).unwrap(), None);
    assert_eq!(store.endpoint_pack_metadata(1, hash(bytes)).unwrap(), None);
    put(&store, 1, bytes, 10);
    let mut expected = EndpointPackMetadata {
        pack_sha256: hash(bytes),
        size: u64::try_from(bytes.len()).unwrap(),
        rule_count: 3,
        sources: vec![source()],
        created_at: at(10),
    };
    assert_eq!(
        store.endpoint_pack(1, hash(bytes)).unwrap().as_deref(),
        Some(bytes.as_slice())
    );
    for time in [1, 20, 15] {
        store
            .write_endpoint_pack(1, hash(bytes), bytes, 999, &[], at(time))
            .unwrap();
        expected.created_at = expected.created_at.max(at(time));
        assert_eq!(
            store.endpoint_pack_metadata(1, hash(bytes)).unwrap(),
            Some(expected.clone())
        );
    }
    put(&store, 2, b"other", 1);
    put(&store, 1, b"another", 1);
    let packs = store.endpoint_packs(1).unwrap();
    assert_eq!(packs.len(), 2);
    assert!(
        packs
            .windows(2)
            .all(|pair| pair[0].pack_sha256 < pair[1].pack_sha256)
    );
    assert!(packs.contains(&expected));
    assert_eq!(store.endpoint_pack(2, hash(bytes)).unwrap(), None);
}

#[test]
fn markers_require_customer_packs_and_only_advance_the_epoch_version_pair() {
    let (_permit, _db, _backup, store) = setup();
    put(&store, 1, b"a", 1);
    put(&store, 2, b"b", 1);
    assert_eq!(store.endpoint_pack_marker(1, "group").unwrap(), None);
    for bytes in [b"missing".as_slice(), b"b"] {
        let before = dump(&store);
        assert_eq!(
            store
                .write_endpoint_pack_marker(1, "group", &marker(1, 1, Some(bytes)))
                .unwrap_err()
                .downcast_ref::<EndpointPackError>(),
            Some(&EndpointPackError::PackNotFound { customer_id: 1 })
        );
        assert_eq!(dump(&store), before);
    }
    let initial = marker(2, 4, Some(b"a"));
    assert!(
        store
            .write_endpoint_pack_marker(1, "group", &initial)
            .unwrap()
    );
    for stale in [marker(1, 99, None), marker(2, 3, None), marker(2, 4, None)] {
        let before = dump(&store);
        assert!(
            !store
                .write_endpoint_pack_marker(1, "group", &stale)
                .unwrap()
        );
        assert_eq!(dump(&store), before);
        assert_eq!(
            store.endpoint_pack_marker(1, "group").unwrap(),
            Some(initial.clone())
        );
    }
    for next in [marker(2, 5, Some(b"a")), marker(3, 0, None)] {
        assert!(store.write_endpoint_pack_marker(1, "group", &next).unwrap());
        assert_eq!(store.endpoint_pack_marker(1, "group").unwrap(), Some(next));
    }
    assert!(
        store
            .write_endpoint_pack_marker(1, "", &marker(0, 0, None))
            .unwrap()
    );
    assert!(
        store
            .write_endpoint_pack_marker(2, "group", &marker(0, 1, Some(b"b")))
            .unwrap()
    );
    assert_eq!(
        store.endpoint_pack_markers(1).unwrap(),
        vec![
            (String::new(), marker(0, 0, None)),
            ("group".to_owned(), marker(3, 0, None))
        ]
    );
    assert!(store.remove_endpoint_pack_marker(1, "group").unwrap());
    assert!(!store.remove_endpoint_pack_marker(1, "group").unwrap());
    assert_eq!(store.endpoint_pack_markers(2).unwrap().len(), 1);
}

#[test]
fn pruning_preserves_every_marked_pack_and_the_cutoff_boundary() {
    let (_permit, _db, _backup, store) = setup();
    for customer in [1, 2] {
        for (bytes, time) in [
            (b"old".as_slice(), 1),
            (b"marked", 1),
            (b"boundary", 10),
            (b"new", 11),
        ] {
            put(&store, customer, bytes, time);
        }
        store
            .write_endpoint_pack_marker(customer, "g", &marker(1, 1, Some(b"marked")))
            .unwrap();
    }
    assert_eq!(store.prune_endpoint_packs(at(10)).unwrap(), 2);
    for customer in [1, 2] {
        assert_eq!(store.endpoint_pack(customer, hash(b"old")).unwrap(), None);
        assert_eq!(
            store
                .endpoint_pack_metadata(customer, hash(b"old"))
                .unwrap(),
            None
        );
        assert_eq!(store.endpoint_packs(customer).unwrap().len(), 3);
        assert!(
            store
                .endpoint_pack(customer, hash(b"marked"))
                .unwrap()
                .is_some()
        );
    }
    store
        .write_endpoint_pack_marker(1, "g", &marker(1, 2, None))
        .unwrap();
    assert_eq!(store.prune_endpoint_packs(at(10)).unwrap(), 1);
    assert_eq!(store.prune_endpoint_packs(at(10)).unwrap(), 0);
}

#[test]
fn deletion_jobs_in_every_state_refuse_all_customer_pack_writes() {
    for status in [
        CustomerDataDeletionStatus::InProgress,
        CustomerDataDeletionStatus::Succeeded,
        CustomerDataDeletionStatus::Failed,
    ] {
        let (_permit, _db, _backup, store) = setup();
        for customer in [1, 2] {
            put(&store, customer, b"a", 1);
            put(&store, customer, b"b", 2);
            store
                .write_endpoint_pack_marker(customer, "g", &marker(1, 1, Some(b"a")))
                .unwrap();
            store
                .write_endpoint_pack_marker(customer, "empty", &marker(1, 1, None))
                .unwrap();
        }
        store
            .create_customer_data_deletion_job(&job(1, status))
            .unwrap();
        let before = dump(&store);
        let refusals = [
            store
                .write_endpoint_pack(1, hash(b"new"), b"new", 0, &[], at(1))
                .map(|()| true),
            store
                .write_endpoint_pack(1, hash(b"a"), b"a", 0, &[], at(5))
                .map(|()| true),
            store.write_endpoint_pack_marker(1, "g", &marker(1, 2, None)),
            store.remove_endpoint_pack_marker(1, "g"),
        ];
        for refusal in refusals {
            assert_eq!(
                refusal.unwrap_err().downcast_ref::<EndpointPackError>(),
                Some(&EndpointPackError::CustomerDeleted { customer_id: 1 })
            );
        }
        assert_eq!(dump(&store), before);
        assert_eq!(store.remove_customer_endpoint_packs(1).unwrap(), (2, 2));
        assert_eq!(
            store.endpoint_packs(1).unwrap(),
            Vec::<EndpointPackMetadata>::new()
        );
        assert_eq!(
            store.endpoint_pack_markers(1).unwrap(),
            Vec::<(String, EndpointPackMarker)>::new()
        );
        assert_eq!(store.endpoint_pack(1, hash(b"a")).unwrap(), None);
        assert_eq!(store.endpoint_packs(2).unwrap().len(), 2);
        assert_eq!(store.endpoint_pack_markers(2).unwrap().len(), 2);
        assert_eq!(store.remove_customer_endpoint_packs(1).unwrap(), (0, 0));
        assert_eq!(store.remove_customer_endpoint_packs(2).unwrap(), (2, 2));
    }
}

/// Commits the inner operation after the outer transaction's reads, before its commit.
fn interleave<T, U: Send>(
    store: &Store,
    outer: impl FnOnce(&Store) -> T,
    inner: impl FnOnce(&Store) -> U + Send,
) -> (T, U, usize) {
    let barrier = Arc::new(Barrier::new(2));
    let attempts = Arc::new(AtomicUsize::new(0));
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            barrier.wait();
            let value = inner(store);
            barrier.wait();
            value
        });
        let barrier = Arc::clone(&barrier);
        let attempts_hook = Arc::clone(&attempts);
        BEFORE_COMMIT.with_borrow_mut(|hook| {
            *hook = Some(Box::new(move || {
                if attempts_hook.fetch_add(1, Ordering::SeqCst) == 0 {
                    barrier.wait();
                    barrier.wait();
                }
            }));
        });
        let value = outer(store);
        BEFORE_COMMIT.with_borrow_mut(|hook| *hook = None);
        (
            value,
            writer.join().unwrap(),
            attempts.load(Ordering::SeqCst),
        )
    })
}

#[test]
fn marker_and_prune_races_are_safe_in_both_commit_orders() {
    let (_permit, _db, _backup, store) = setup();
    put(&store, 1, b"a", 1);
    let (pruned, written, attempts) = interleave(
        &store,
        |s| s.prune_endpoint_packs(at(10)),
        |s| s.write_endpoint_pack_marker(1, "g", &marker(1, 1, Some(b"a"))),
    );
    assert!(written.unwrap());
    assert_eq!(pruned.unwrap(), 0);
    assert_eq!(attempts, 2);
    assert!(store.endpoint_pack(1, hash(b"a")).unwrap().is_some());
    store.remove_endpoint_pack_marker(1, "g").unwrap();
    let (written, pruned, _) = interleave(
        &store,
        |s| s.write_endpoint_pack_marker(1, "g", &marker(1, 2, Some(b"a"))),
        |s| s.prune_endpoint_packs(at(10)),
    );
    assert_eq!(pruned.unwrap(), 1);
    assert_eq!(
        written.unwrap_err().downcast_ref::<EndpointPackError>(),
        Some(&EndpointPackError::PackNotFound { customer_id: 1 })
    );
    assert_eq!(store.endpoint_pack_marker(1, "g").unwrap(), None);
}

#[test]
fn rewriting_a_pack_during_pruning_preserves_the_refreshed_pack() {
    let (_permit, _db, _backup, store) = setup();
    for rewrite_commits_first in [true, false] {
        put(&store, 1, b"a", 1);
        let rewrite =
            |s: &Store| s.write_endpoint_pack(1, hash(b"a"), b"a", 3, &[source()], at(10));
        if rewrite_commits_first {
            let (pruned, written, attempts) =
                interleave(&store, |s| s.prune_endpoint_packs(at(10)), rewrite);
            written.unwrap();
            assert_eq!(pruned.unwrap(), 0);
            assert_eq!(attempts, 2);
        } else {
            let (written, pruned, attempts) =
                interleave(&store, rewrite, |s| s.prune_endpoint_packs(at(10)));
            assert_eq!(pruned.unwrap(), 1);
            written.unwrap();
            assert_eq!(attempts, 2);
        }
        assert_eq!(
            store.endpoint_pack(1, hash(b"a")).unwrap(),
            Some(b"a".to_vec())
        );
        assert_eq!(
            store
                .endpoint_pack_metadata(1, hash(b"a"))
                .unwrap()
                .unwrap()
                .created_at,
            at(10)
        );
        assert_eq!(store.remove_customer_endpoint_packs(1).unwrap(), (1, 0));
    }
}

#[test]
fn a_deletion_job_committed_during_a_pack_or_marker_write_refuses_it() {
    for operation in 0..3 {
        let (_permit, _db, _backup, store) = setup();
        put(&store, 1, b"a", 1);
        store
            .write_endpoint_pack_marker(1, "g", &marker(1, 1, Some(b"a")))
            .unwrap();
        let before_packs = store.endpoint_packs(1).unwrap();
        let before_markers = store.endpoint_pack_markers(1).unwrap();
        let (result, created, _) = interleave(
            &store,
            |s| match operation {
                0 => s
                    .write_endpoint_pack(1, hash(b"b"), b"b", 0, &[], at(10))
                    .map(|()| true),
                1 => s.write_endpoint_pack_marker(1, "g", &marker(1, 2, None)),
                _ => s.remove_endpoint_pack_marker(1, "g"),
            },
            |s| {
                s.create_customer_data_deletion_job(&job(1, CustomerDataDeletionStatus::InProgress))
            },
        );
        created.unwrap();
        assert_eq!(
            result.unwrap_err().downcast_ref::<EndpointPackError>(),
            Some(&EndpointPackError::CustomerDeleted { customer_id: 1 })
        );
        assert_eq!(store.endpoint_packs(1).unwrap(), before_packs);
        assert_eq!(store.endpoint_pack_markers(1).unwrap(), before_markers);
    }
}

#[test]
fn customer_removal_retries_a_scan_when_a_pack_and_marker_are_inserted() {
    let (_permit, _db, _backup, store) = setup();
    put(&store, 1, b"a", 1);
    let (removed, (), attempts) = interleave(
        &store,
        |s| s.remove_customer_endpoint_packs(1),
        |s| {
            put(s, 1, b"b", 2);
            s.write_endpoint_pack_marker(1, "new", &marker(1, 1, Some(b"b")))
                .unwrap();
        },
    );
    assert_eq!(removed.unwrap(), (2, 1));
    assert_eq!(attempts, 2);
    assert_eq!(
        store.endpoint_packs(1).unwrap(),
        Vec::<EndpointPackMetadata>::new()
    );
    assert_eq!(
        store.endpoint_pack_markers(1).unwrap(),
        Vec::<(String, EndpointPackMarker)>::new()
    );
}

#[test]
fn pack_metadata_keeps_the_full_caller_timestamp_range() {
    let (_permit, _db, _backup, store) = setup();
    for (bytes, time) in [
        (b"min".as_slice(), Timestamp::MIN),
        (b"max".as_slice(), Timestamp::MAX),
    ] {
        let sources = [EndpointPackSource {
            applied_at: time,
            ..source()
        }];
        store
            .write_endpoint_pack(1, hash(bytes), bytes, 0, &sources, time)
            .unwrap();
        let metadata = store
            .endpoint_pack_metadata(1, hash(bytes))
            .unwrap()
            .unwrap();
        assert_eq!(metadata.created_at, time);
        assert_eq!(metadata.sources, sources);
    }
}
