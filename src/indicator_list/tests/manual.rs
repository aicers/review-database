//! Manual origins and writer revisions, alongside the existing list behavior.

use super::*;

fn record(store: &Store, id: &str, revision: u64) {
    let ((), raised) = store
        .update_indicator_list(id, |e| {
            e.record_manual_revision(revision)?;
            assert_eq!(e.list().manual_revision(), Some(revision));
            Ok(())
        })
        .unwrap();
    assert_eq!(raised, None);
}

fn manual_version(e: &mut IndicatorListEditor<'_, '_>, sha: u8) -> Result<u64> {
    e.insert_version(&NewIndicatorListVersion {
        origin: IndicatorOrigin::Manual,
        received_address: None,
        ..new_version(sha, 1, &original_of(sha))
    })
}

fn apply_manual(e: &mut IndicatorListEditor<'_, '_>, sha: u8, revision: u64) -> Result<u64> {
    e.record_manual_revision(revision)?;
    let id = manual_version(e, sha)?;
    complete(e, id)?;
    let list = e.list_mut();
    list.previous_version = list.applied_version.replace(id);
    Ok(id)
}

fn all_rows(store: &Store) -> Snapshot {
    let mut rows = snapshot(store);
    let name = tables::INDICATOR_LIST_MANUAL_REVISIONS;
    rows.insert(
        name,
        store
            .states
            .db()
            .iterator_cf(
                store.states.db().cf_handle(name).unwrap(),
                IteratorMode::Start,
            )
            .map(|entry| {
                let (key, value) = entry.unwrap();
                (key.to_vec(), value.to_vec())
            })
            .collect(),
    );
    rows
}

#[test]
fn revisions_are_optional_monotonic_and_independent_of_fields_and_versions() {
    let t = setup_store();
    let store = t.store();
    for id in ["manual", "other"] {
        store
            .insert_indicator_list(&new_list(id, LINE_DEFINITION))
            .unwrap();
        assert_eq!(list_of(store, id).manual_revision(), None);
    }
    let stale = list_of(store, "manual");
    let original_rows = snapshot(store);
    for revision in [0, 0, 3, 3, u64::MAX] {
        record(store, "manual", revision);
        assert_eq!(list_of(store, "manual").manual_revision(), Some(revision));
        // Recording a revision touches no existing table, including the list row.
        assert_eq!(snapshot(store), original_rows);
        let before = all_rows(store);
        record(store, "manual", revision);
        assert_eq!(all_rows(store), before);
    }
    record(store, "other", 2);
    for fields in [stale.fields, list_of(store, "other").fields] {
        edit(store, "manual", |e| {
            *e.list_mut() = fields.clone();
            Ok(())
        });
        assert_eq!(list_of(store, "manual").manual_revision(), Some(u64::MAX));
    }
    let id = edit(store, "manual", |e| apply_manual(e, 1, u64::MAX));
    edit(store, "manual", |e| {
        e.list_mut().applied_version = None;
        Ok(())
    });
    assert!(store.indicator_list_version(id).unwrap().is_none());
    assert_eq!(list_of(store, "manual").manual_revision(), Some(u64::MAX));
    assert_eq!(store.indicator_push_revision().unwrap(), 0);
    store.remove_indicator_list("manual", false).unwrap();
    store
        .insert_indicator_list(&new_list("manual", LINE_DEFINITION))
        .unwrap();
    assert_eq!(list_of(store, "manual").manual_revision(), None);
    assert_eq!(list_of(store, "other").manual_revision(), Some(2));
    let lists = store.indicator_lists().unwrap();
    assert_eq!(lists, [list_of(store, "manual"), list_of(store, "other")]);
}

#[test]
fn two_revisions_in_one_change_read_their_own_writes() {
    let t = setup_store();
    let store = t.store();
    store
        .insert_indicator_list(&new_list("manual", LINE_DEFINITION))
        .unwrap();
    edit(store, "manual", |e| {
        e.record_manual_revision(0)?;
        assert_eq!(e.list().manual_revision(), Some(0));
        e.record_manual_revision(4)?;
        assert_eq!(e.list().manual_revision(), Some(4));
        e.record_manual_revision(4)?;
        let error = e.record_manual_revision(3).unwrap_err();
        assert_eq!(
            refusal(&error),
            &IndicatorListError::StaleManualRevision {
                recorded_revision: 4
            }
        );
        // The caller can handle a refusal and commit the accepted revision.
        Ok(())
    });
    assert_eq!(list_of(store, "manual").manual_revision(), Some(4));
}

#[test]
fn failed_changes_drop_the_revision_and_every_other_edit() {
    let t = setup_store();
    let store = t.store();
    store
        .insert_indicator_list(&new_list("manual", LINE_DEFINITION))
        .unwrap();
    let applied = edit(store, "manual", |e| apply_manual(e, 1, 5));
    apply(store, "manual", applied);
    let before = all_rows(store);
    let error = store
        .update_indicator_list("manual", |e| {
            e.list_mut().name = "changed".to_owned();
            let definition = e.add_definition(CSV_DEFINITION)?;
            let id = e.insert_version(&new_version(2, definition, b"new bytes"))?;
            complete(e, id)?;
            e.list_mut().previous_version = Some(applied);
            e.list_mut().applied_version = Some(id);
            e.raise_push_revision();
            e.record_manual_revision(4)
        })
        .unwrap_err();
    assert_eq!(
        refusal(&error),
        &IndicatorListError::StaleManualRevision {
            recorded_revision: 5
        }
    );
    assert_eq!(all_rows(store), before);

    for id in ["manual", "new"] {
        if id == "new" {
            store
                .insert_indicator_list(&new_list(id, LINE_DEFINITION))
                .unwrap();
        }
        for failure in 0..3 {
            let before = all_rows(store);
            let result: Result<((), Option<u64>)> = store.update_indicator_list(id, |e| {
                apply_manual(e, 3, 6)?;
                e.raise_push_revision();
                match failure {
                    0 => anyhow::bail!("caller refusal after recording revision"),
                    1 => e.list_mut().current_definition_revision = 999,
                    _ => e.list_mut().applied_version = Some(u64::MAX),
                }
                Ok(())
            });
            assert!(result.is_err());
            assert_eq!(all_rows(store), before);
        }
    }
    // A lower revision after a higher one in the same transaction drops both.
    assert!(
        store
            .update_indicator_list("manual", |e| {
                e.record_manual_revision(8)?;
                e.record_manual_revision(7)
            })
            .is_err()
    );
    assert_eq!(list_of(store, "manual").manual_revision(), Some(5));
}

#[test]
fn an_empty_manual_version_can_be_received_parsed_and_applied_in_one_change() {
    let t = setup_store();
    let store = t.store();
    store
        .insert_indicator_list(&new_list("manual", LINE_DEFINITION))
        .unwrap();
    let id = edit(store, "manual", |e| {
        e.record_manual_revision(0)?;
        let id = e.insert_version(&NewIndicatorListVersion {
            origin: IndicatorOrigin::Manual,
            received_address: None,
            ..new_version(0, 1, b"")
        })?;
        e.complete_parse(
            id,
            &IndicatorParseResult {
                rulec_version: "manual",
                summary: b"",
                bundle: b"",
            },
        )?;
        e.list_mut().applied_version = Some(id);
        Ok(id)
    });
    let version = store.indicator_list_version(id).unwrap().unwrap();
    assert_eq!(version.origin, IndicatorOrigin::Manual);
    assert_eq!(version.state, IndicatorVersionState::Applied);
    assert_eq!(store.indicator_list_archive(id).unwrap(), Some(Vec::new()));
    assert_eq!(store.indicator_list_bundle(id).unwrap(), Some(Vec::new()));
    assert_eq!(list_of(store, "manual").manual_revision(), Some(0));
    assert_eq!(store.indicator_push_revision().unwrap(), 0);
    assert_consistent(store, "manual");
}

#[test]
fn earlier_content_can_be_applied_again_with_a_higher_revision() {
    let t = setup_store();
    let store = t.store();
    store
        .insert_indicator_list(&new_list("manual", LINE_DEFINITION))
        .unwrap();
    let a = edit(store, "manual", |e| apply_manual(e, 1, 1));
    let b = edit(store, "manual", |e| apply_manual(e, 2, 2));
    edit(store, "manual", |e| {
        e.record_manual_revision(3)?;
        let found = e.find_version(&[1; 32], 1)?.unwrap();
        assert_eq!(found.id, a);
        e.list_mut().applied_version = Some(a);
        e.list_mut().previous_version = Some(b);
        Ok(())
    });
    assert_eq!(list_of(store, "manual").manual_revision(), Some(3));
    assert_eq!(state_of(store, a), Some(IndicatorVersionState::Applied));
    assert_eq!(state_of(store, b), Some(IndicatorVersionState::Previous));
    assert_consistent(store, "manual");
}

#[test]
fn an_off_list_keeps_new_manual_versions_until_turned_on() {
    let t = setup_store();
    let store = t.store();
    store
        .insert_indicator_list(&NewIndicatorList {
            state: IndicatorListState::Off,
            ..new_list("manual", LINE_DEFINITION)
        })
        .unwrap();
    let first = edit(store, "manual", |e| apply_manual(e, 1, 1));
    let latest_version = edit(store, "manual", |e| apply_manual(e, 2, 2));
    let list = list_of(store, "manual");
    assert_eq!(list.fields.state, IndicatorListState::Off);
    assert_eq!(list.fields.applied_version, Some(latest_version));
    assert_eq!(list.fields.previous_version, Some(first));
    assert_eq!(store.indicator_push_revision().unwrap(), 0);
    let ((), raised) = store
        .update_indicator_list("manual", |e| {
            e.list_mut().state = IndicatorListState::On;
            e.raise_push_revision();
            Ok(())
        })
        .unwrap();
    assert_eq!(raised, Some(1));
    assert_eq!(
        list_of(store, "manual").fields.applied_version,
        Some(latest_version)
    );
    assert_consistent(store, "manual");
}

#[test]
fn concurrent_revisions_keep_the_higher_revision_with_its_version_in_both_commit_orders() {
    let t = setup_store();
    let store = t.store();
    for (first, second) in [(1, 2), (2, 1)] {
        let list_id = format!("manual-{first}");
        store
            .insert_indicator_list(&new_list(&list_id, LINE_DEFINITION))
            .unwrap();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (commit_tx, commit_rx) = std::sync::mpsc::channel();
        let (result, second_id) = std::thread::scope(|scope| {
            let list_id = &list_id;
            let handle = scope.spawn(move || {
                let mut attempted = false;
                store.update_indicator_list(list_id, |e| {
                    let id = apply_manual(e, first, u64::from(first))?;
                    e.raise_push_revision();
                    if !attempted {
                        attempted = true;
                        ready_tx.send(()).unwrap();
                        commit_rx.recv().unwrap();
                    }
                    Ok(id)
                })
            });
            ready_rx.recv().unwrap();
            let second_id = edit(store, list_id, |e| {
                let id = apply_manual(e, second, u64::from(second))?;
                e.raise_push_revision();
                Ok(id)
            });
            commit_tx.send(()).unwrap();
            (handle.join().unwrap(), second_id)
        });
        let expected_id = if first == 2 {
            result.unwrap().0
        } else {
            assert_eq!(
                refusal(&result.unwrap_err()),
                &IndicatorListError::StaleManualRevision {
                    recorded_revision: 2
                }
            );
            second_id
        };
        let list = list_of(store, &list_id);
        assert_eq!(list.manual_revision(), Some(2));
        assert_eq!(list.fields.applied_version, Some(expected_id));
        assert_eq!(
            store.indicator_list_archive(expected_id).unwrap(),
            Some(original_of(2))
        );
        assert_consistent(store, &list_id);
    }
    // One successful change in the first order; two in the second order.
    assert_eq!(store.indicator_push_revision().unwrap(), 3);
}

#[test]
fn all_origins_and_revisions_survive_reopen_and_backup_restore() {
    let mut t = setup_store();
    let mut ids = Vec::new();
    for (list_id, origin) in [
        ("fetch", IndicatorOrigin::Fetch),
        ("upload", IndicatorOrigin::Upload),
        ("manual", IndicatorOrigin::Manual),
    ] {
        let store = t.store();
        store
            .insert_indicator_list(&new_list(list_id, LINE_DEFINITION))
            .unwrap();
        let id = edit(store, list_id, |e| {
            let id = e.insert_version(&NewIndicatorListVersion {
                origin,
                ..new_version(1, 1, &original_of(1))
            })?;
            complete(e, id)?;
            e.list_mut().applied_version = Some(id);
            Ok(id)
        });
        ids.push((id, origin));
    }
    let replacement = edit(t.store(), "manual", |e| apply_manual(e, 2, 0));
    ids.push((replacement, IndicatorOrigin::Manual));
    let failed = edit(t.store(), "manual", |e| manual_version(e, 3));
    edit(t.store(), "manual", |e| {
        e.fail_parse(failed, "invalid manual input")
    });
    ids.push((failed, IndicatorOrigin::Manual));
    for revision in [0, 0, 2, u64::MAX] {
        record(t.store(), "manual", revision);
        let expected = all_rows(t.store());
        t.reopen();
        assert_eq!(all_rows(t.store()), expected);
        assert_eq!(
            list_of(t.store(), "manual").manual_revision(),
            Some(revision)
        );
        assert_eq!(list_of(t.store(), "fetch").manual_revision(), None);
        for &(id, origin) in &ids {
            assert_eq!(
                t.store()
                    .indicator_list_version(id)
                    .unwrap()
                    .unwrap()
                    .origin,
                origin
            );
        }
        let store = Arc::new(RwLock::new(t.store.take().unwrap()));
        crate::backup::create(&store, true, 1).unwrap();
        let backup_id = store
            .read()
            .unwrap()
            .get_backup_info()
            .unwrap()
            .last()
            .unwrap()
            .backup_id;
        store
            .read()
            .unwrap()
            .remove_indicator_list("manual", true)
            .unwrap();
        store
            .write()
            .unwrap()
            .restore_from_backup(backup_id)
            .unwrap();
        let restored = Arc::try_unwrap(store).ok().unwrap().into_inner().unwrap();
        assert_eq!(all_rows(&restored), expected);
        assert_eq!(
            restored
                .indicator_lists()
                .unwrap()
                .iter()
                .find(|list| list.id() == "manual")
                .unwrap()
                .manual_revision(),
            Some(revision)
        );
        for &(id, origin) in &ids {
            assert_eq!(
                restored.indicator_list_version(id).unwrap().unwrap().origin,
                origin
            );
        }
        t.store = Some(restored);
    }
}

#[test]
fn customer_deletion_keeps_the_manual_revision() {
    let t = setup_store();
    let store = t.store();
    fill(store);
    record(store, "feed", 7);
    let before = all_rows(store);
    store
        .create_customer_data_deletion_job(&CustomerDataDeletionJob::new(1, Vec::new()))
        .unwrap();
    store
        .delete_dai_customer(1, &["piglet.node.example".to_owned()])
        .unwrap();
    store.remove_customer_unsupervised_records(1).unwrap();
    store.events().remove_by_customer(1).unwrap();
    assert_eq!(all_rows(store), before);
    assert_eq!(list_of(store, "feed").manual_revision(), Some(7));
}

#[test]
fn existing_origins_keep_their_serialized_discriminants() {
    assert_eq!(serialize(&IndicatorOrigin::Fetch).unwrap(), [0]);
    assert_eq!(serialize(&IndicatorOrigin::Upload).unwrap(), [1]);
}

#[test]
fn malformed_manual_revisions_refuse_reads_and_changes_without_losing_data() {
    let t = setup_store();
    let store = t.store();
    store
        .insert_indicator_list(&new_list("manual", LINE_DEFINITION))
        .unwrap();
    edit(store, "manual", |e| apply_manual(e, 1, 5));
    let db = store.states.db();
    let cf = db
        .cf_handle(tables::INDICATOR_LIST_MANUAL_REVISIONS)
        .unwrap();
    for length in [0, 7, 9] {
        db.put_cf(cf, b"manual", vec![0; length]).unwrap();
        let before = all_rows(store);
        assert!(store.indicator_list("manual").is_err());
        assert!(store.indicator_lists().is_err());
        let mut called = false;
        assert!(
            store
                .update_indicator_list("manual", |e| {
                    called = true;
                    apply_manual(e, 2, 6)?;
                    e.raise_push_revision();
                    Ok(())
                })
                .is_err()
        );
        assert!(!called);
        assert!(store.remove_indicator_list("manual", true).is_err());
        assert_eq!(all_rows(store), before);
    }
}

#[test]
fn a_push_revision_overflow_rolls_back_recording_and_removal() {
    let t = setup_store();
    let store = t.store();
    store
        .insert_indicator_list(&new_list("manual", LINE_DEFINITION))
        .unwrap();
    record(store, "manual", 3);
    put_revision(store, tables::INDICATOR_PUSH_REVISION, u64::MAX);
    let before = all_rows(store);
    let error = store
        .update_indicator_list("manual", |e| {
            apply_manual(e, 1, 4)?;
            e.raise_push_revision();
            Ok(())
        })
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("indicator push revision overflows")
    );
    assert_eq!(all_rows(store), before);
    assert!(store.remove_indicator_list("manual", true).is_err());
    assert_eq!(all_rows(store), before);
}

#[test]
fn a_coupled_change_records_the_manual_revision_in_the_same_transaction() {
    let t = setup_store();
    let store = t.store();
    insert_agentic_list(store);
    store
        .set_signature_source_enabled(AGENTIC_SOURCE, false)
        .unwrap();
    let before = coupled_snapshot(store);
    let error = store
        .set_signature_source_enabled_with_indicator_list::<()>(
            AGENTIC_SOURCE,
            true,
            "agentic",
            |e| {
                e.record_manual_revision(7)?;
                anyhow::bail!("caller refusal")
            },
        )
        .unwrap_err();
    assert_eq!(error.to_string(), "caller refusal");
    assert_eq!(coupled_snapshot(store), before);
    assert_eq!(list_of(store, "agentic").manual_revision(), None);
    let change = store
        .set_signature_source_enabled_with_indicator_list(AGENTIC_SOURCE, true, "agentic", |e| {
            e.record_manual_revision(7)
        })
        .unwrap();
    assert!(change.is_some());
    assert_eq!(list_of(store, "agentic").manual_revision(), Some(7));
}
