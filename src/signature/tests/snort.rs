//! Storage of Snort Community status and refusal of endpoint results.

use review_protocol::types::{DroppedRecordOrigin, DroppedRecords, ScriptContentStatus};

use super::*;

#[test]
fn snort_endpoint_results_are_refused_without_writes() {
    let t = setup_store();
    let store = &t.store;
    let id = ingest(store, SNORT, "same", key(2026, 3, 1, None)).unwrap();
    let result = endpoint_result();
    let before = snapshot(store);
    let error = store
        .complete_signature_conversion(id, "conv-1", b"rules", "summary", Some(&result))
        .unwrap_err();
    assert_eq!(refusal(&error), &SignatureError::InvalidEndpointSource);
    assert_eq!(snapshot(store), before);
    convert(store, id).unwrap();
    let before = snapshot(store);
    let error = reconvert_endpoint(store, id, Some(&result)).unwrap_err();
    assert_eq!(refusal(&error), &SignatureError::InvalidEndpointSource);
    assert_eq!(snapshot(store), before);
}

#[test]
fn snort_status_and_daily_sums_survive_reopen_and_restore() {
    let TestStore {
        _permit,
        mut store,
        _db_dir: db,
        _backup_dir: backup,
    } = setup_store();
    crate::write_version_markers(
        db.path(),
        backup.path(),
        crate::migration::DATABASE_FORMAT_VERSION,
    )
    .unwrap();
    let node = insert_node(&store, "node");
    let hog = instance(node.id, HOG);
    let window = crate::test::utc_nano(2026, 3, 14, 0, 0, 0, 0);
    let mut report = report(vec![
        truncated(DetectionModel::SnortSignature, SNORT, "1000001", window, 3),
        truncated(DetectionModel::SnortSignature, SNORT, "1000001", window, 5),
        truncated(DetectionModel::EtSignature, ET, "1000001", window, 11),
    ]);
    report.loaded.push(LoadedSignatureSet {
        source: SNORT,
        source_version: "2026-12-01".to_owned(),
        converter_version: "conv-1".to_owned(),
        rules: 100,
        failed_compile: 2,
        load_error: None,
    });
    report.dropped_records = vec![DroppedRecords {
        origin: DroppedRecordOrigin::Network,
        queue: "http".to_owned(),
        count: 7,
        last_dropped_at: 123,
    }];
    report.script_content = Some(ScriptContentStatus {
        rate_limited: 1,
        suppressed: 2,
        provider_dropped: 3,
        cut_text: 4,
        cut_binary: 5,
        endpoints: vec![(uuid::Uuid::from_u128(7), 7)],
    });
    for received_at in [at(10), at(20)] {
        store
            .set_signature_status_report(&hog, &report, received_at)
            .unwrap();
    }
    let expected = SignatureStatus {
        report,
        received_at: at(20),
    };
    let check = |store: &Store| {
        assert_eq!(
            store.signature_status(&hog).unwrap().as_ref(),
            Some(&expected)
        );
        assert_eq!(
            store
                .signature_truncation_daily(date(2026, 3, 14), None)
                .unwrap(),
            [
                daily(
                    date(2026, 3, 14),
                    DetectionModel::EtSignature,
                    ET,
                    "1000001",
                    22
                ),
                daily(
                    date(2026, 3, 14),
                    DetectionModel::SnortSignature,
                    SNORT,
                    "1000001",
                    16
                ),
            ]
        );
    };
    check(&store);
    store.backup(true, 1).unwrap();
    drop(store);
    let mut store = Store::new(db.path(), backup.path(), None).unwrap();
    check(&store);
    store
        .set_signature_status_report(&hog, &expected.report, at(30))
        .unwrap();
    store.restore_from_backup(1).unwrap();
    check(&store);
}
