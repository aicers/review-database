//! YARA-Forge source isolation, endpoint exclusion and scan status storage.

use review_protocol::types::YaraScanStatus;

use super::*;

#[test]
fn yara_forge_has_the_whole_lifecycle_on_its_own() {
    source_has_the_whole_lifecycle_on_its_own(YARA);
}

#[test]
fn yara_endpoint_results_are_refused_and_endpoint_view_excludes_the_source() {
    let t = setup_store();
    let store = &t.store;
    let sigma = apply_new(store, SIGMA, "sigma", 1);
    store.set_signature_source_enabled(SIGMA, true).unwrap();
    let revision = store.endpoint_target_revision().unwrap();
    let id = ingest(store, YARA, "same", key(2026, 3, 1, None)).unwrap();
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
    store.apply_signature_version(id, at(10)).unwrap();
    store.set_signature_source_enabled(YARA, true).unwrap();
    assert_eq!(store.endpoint_target_revision().unwrap(), revision);
    let view = store.endpoint_view().unwrap();
    assert_eq!(view.sources.len(), 1);
    assert_eq!(view.sources.first().unwrap().source, SIGMA);
    assert_eq!(view.sources.first().unwrap().version_id, sigma);
}

fn scan_status(count: u64, endpoints: u128) -> YaraScanStatus {
    YaraScanStatus {
        scanned: count,
        dropped_queue_full: count,
        dropped_timeout: count,
        dropped_reload: count,
        dropped_error: count,
        detections_over_cap: count,
        affected: (1..=endpoints)
            .map(|i| (uuid::Uuid::from_u128(i), count))
            .collect(),
        affected_others: (count, count),
    }
}

#[test]
#[allow(clippy::too_many_lines)] // Keeps the report and daily sums together across persistence checks.
fn yara_status_and_daily_sums_survive_reopen_and_restore() {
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
    let window = crate::test::utc_nano(2026, 3, 14, 0, 0, 0, 0);
    let mut expected = Vec::new();
    for (key, yara) in [
        (HOG, Some(scan_status(u64::MAX, 16))),
        (OTHER_HOG, Some(scan_status(0, 0))),
        ("hog-missing", None),
        ("hog-filled", Some(scan_status(17, 3))),
    ] {
        let mut agent = agent(key, AgentKind::SemiSupervised);
        agent.node_id = node.id;
        store.agents_map().put(&agent).unwrap();
        let instance = instance(node.id, key);
        let mut sent = report(vec![
            truncated(
                DetectionModel::YaraSignature,
                YARA,
                "SyntheticRule",
                window,
                3,
            ),
            truncated(
                DetectionModel::YaraSignature,
                YARA,
                "SyntheticRule",
                window,
                5,
            ),
            truncated(DetectionModel::EtSignature, ET, "SyntheticRule", window, 11),
        ]);
        sent.yara = yara;
        sent.loaded.push(LoadedSignatureSet {
            source: YARA,
            source_version: "synthetic-1".to_owned(),
            converter_version: "conv-1".to_owned(),
            rules: 16,
            failed_compile: 2,
            load_error: None,
        });
        store
            .set_signature_status_report(&instance, &sent, at(10))
            .unwrap();
        expected.push((
            instance,
            SignatureStatus {
                report: sent,
                received_at: at(10),
            },
        ));
    }
    let check = |store: &Store| {
        for (instance, status) in &expected {
            assert_eq!(
                store.signature_status(instance).unwrap().as_ref(),
                Some(status)
            );
        }
        let statuses = store.signature_statuses().unwrap();
        assert_eq!(statuses.len(), expected.len());
        for entry in &expected {
            assert!(statuses.contains(entry));
        }
        assert_eq!(
            store
                .signature_truncation_daily(date(2026, 3, 14), None)
                .unwrap(),
            [
                daily(
                    date(2026, 3, 14),
                    DetectionModel::EtSignature,
                    ET,
                    "SyntheticRule",
                    44
                ),
                daily(
                    date(2026, 3, 14),
                    DetectionModel::YaraSignature,
                    YARA,
                    "SyntheticRule",
                    32
                ),
            ]
        );
    };
    check(&store);
    store.backup(true, 1).unwrap();
    drop(store);
    let mut store = Store::new(db.path(), backup.path(), None).unwrap();
    check(&store);
    for (instance, _) in &expected {
        store
            .set_signature_status_report(instance, &report(Vec::new()), at(20))
            .unwrap();
    }
    store.restore_from_backup(1).unwrap();
    check(&store);
}
