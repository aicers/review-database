//! Tests of the conversion attempts of signature source versions, of giving
//! versions up and of discarding a `Converting` one.

use super::*;

const CONV: &str = "conv-2";
const OTHER_CONV: &str = "conv-3";

/// Begins an attempt, returning the count, or `None` if it was refused.
fn begin(store: &Store, id: u64, converter_version: &str) -> Option<u32> {
    match store
        .begin_signature_conversion_attempt(id, converter_version)
        .unwrap()
    {
        SignatureConversionAttempt::Begun { count } => Some(count),
        SignatureConversionAttempt::LimitReached => None,
    }
}

fn give_up(store: &Store, id: u64) -> Option<u64> {
    store
        .give_up_signature_version(id, CONV, "ends the process", at(600))
        .unwrap()
}

/// Returns the reason `id` was given up with for [`CONV`].
fn given_up(store: &Store, id: u64) -> Option<String> {
    store.signature_version_given_up(id, CONV).unwrap()
}

/// Returns whether version `id` has a row of attempts.
fn has_row(store: &Store, id: u64) -> bool {
    let f = store.signature_families();
    f.db.get_cf(f.attempts, id.to_be_bytes()).unwrap().is_some()
}

fn reconvert(store: &Store, id: u64, converter_version: &str) -> Option<u64> {
    store
        .complete_signature_reconversion(
            id,
            &SignatureReconversionSuccess {
                converter_version,
                rule_set: b"reconverted",
                endpoint_target: None,
                summary: "reconverted",
                previous_rule_count: None,
                rule_count: 1,
                time: at(500),
            },
        )
        .unwrap()
}

/// An `Applied`, a `Kept` and a `Staged` version of `source`, in this order.
fn reconvertible(store: &Store, source: SignatureSource) -> [u64; 3] {
    let kept = apply_new(store, source, "kept", 1);
    let applied = apply_new(store, source, "applied", 2);
    [applied, kept, stage(store, source, "staged", 3)]
}

fn converting(store: &Store, source: SignatureSource, digest: &str) -> u64 {
    ingest(store, source, digest, key(2026, 3, 9, None)).unwrap()
}

#[test]
fn a_third_attempt_is_refused_in_every_state_that_takes_one() {
    let t = setup_store();
    let store = &t.store;
    let [applied, kept, staged] = reconvertible(store, ET);
    for id in [converting(store, ET, "new"), applied, kept, staged] {
        assert!(!has_row(store, id));
        assert_eq!(begin(store, id, CONV), Some(1));
        assert_eq!(begin(store, id, CONV), Some(2));
        let before = snapshot(store);
        assert_eq!(begin(store, id, CONV), None);
        assert_eq!(begin(store, id, CONV), None);
        assert_eq!(snapshot(store), before);
    }
    assert_eq!(store.signature_push_revision().unwrap(), 2);
}

#[test]
fn recording_a_result_removes_the_attempts() {
    let t = setup_store();
    let store = &t.store;

    let id = converting(store, ET, "succeeds");
    assert_eq!(begin(store, id, CONV), Some(1));
    assert_eq!(begin(store, id, CONV), Some(2));
    convert(store, id).unwrap();
    assert!(!has_row(store, id));
    assert_eq!(begin(store, id, CONV), Some(1));

    // The row of a staged version goes when another replaces it.
    let next = stage(store, ET, "next", 10);
    assert_eq!(state_of(store, id), Some(SignatureVersionState::Discarded));
    assert!(!has_row(store, id));

    assert_eq!(begin(store, next, CONV), Some(1));
    assert_eq!(begin(store, next, CONV), Some(2));
    reconvert(store, next, CONV);
    assert!(!has_row(store, next));

    assert_eq!(begin(store, next, CONV), Some(1));
    store
        .fail_signature_reconversion(next, CONV, "bad rule", at(700))
        .unwrap();
    assert!(!has_row(store, next));

    let fails = converting(store, ET, "fails");
    assert_eq!(begin(store, fails, CONV), Some(1));
    store.fail_signature_conversion(fails, "bad rule").unwrap();
    assert!(!has_row(store, fails));
}

#[test]
fn withdrawing_takes_back_the_last_attempt_only() {
    let t = setup_store();
    let store = &t.store;
    let id = converting(store, ET, "a");
    let before = snapshot(store);
    assert_eq!(store.withdraw_signature_conversion_attempt(id).unwrap(), 0);
    assert_eq!(snapshot(store), before);

    assert_eq!(begin(store, id, CONV), Some(1));
    assert_eq!(store.withdraw_signature_conversion_attempt(id).unwrap(), 0);
    assert_eq!(snapshot(store), before);

    assert_eq!(begin(store, id, CONV), Some(1));
    assert_eq!(begin(store, id, CONV), Some(2));
    assert_eq!(store.withdraw_signature_conversion_attempt(id).unwrap(), 1);
    assert_eq!(begin(store, id, CONV), Some(2));
    assert_eq!(begin(store, id, CONV), None);
}

#[test]
fn withdrawing_leaves_the_given_up_mark() {
    let t = setup_store();
    let store = &t.store;
    let id = stage(store, ET, "a", 1);
    assert_eq!(begin(store, id, CONV), Some(1));
    give_up(store, id);
    for _ in 0..2 {
        assert_eq!(store.withdraw_signature_conversion_attempt(id).unwrap(), 0);
        assert_eq!(given_up(store, id).as_deref(), Some("ends the process"));
    }
}

#[test]
fn another_converter_version_makes_attempts_and_the_mark_void() {
    let t = setup_store();
    let store = &t.store;
    let id = converting(store, ET, "a");
    assert_eq!(begin(store, id, CONV), Some(1));
    assert_eq!(begin(store, id, CONV), Some(2));
    assert_eq!(begin(store, id, OTHER_CONV), Some(1));
    assert_eq!(begin(store, id, OTHER_CONV), Some(2));
    assert_eq!(begin(store, id, OTHER_CONV), None);

    convert(store, id).unwrap();
    give_up(store, id);
    assert_eq!(
        store.signature_version_given_up(id, OTHER_CONV).unwrap(),
        None
    );
    assert_eq!(begin(store, id, OTHER_CONV), Some(1));
    assert_eq!(given_up(store, id), None);

    // Giving up for one version drops the attempts with another.
    give_up(store, id);
    assert_eq!(begin(store, id, CONV), Some(1));

    // So does a failure with another version, but not one with the same.
    store
        .fail_signature_reconversion(id, CONV, "bad rule", at(700))
        .unwrap();
    assert_eq!(given_up(store, id).as_deref(), Some("ends the process"));
    assert_eq!(begin(store, id, CONV), Some(1));
    store
        .fail_signature_reconversion(id, OTHER_CONV, "bad rule", at(700))
        .unwrap();
    assert!(!has_row(store, id));
}

#[test]
fn attempts_and_the_mark_survive_reopening() {
    let TestStore {
        _permit,
        store,
        _db_dir: db,
        _backup_dir: backup,
    } = setup_store();
    let waiting = converting(&store, SIGMA, "waiting");
    let begun = converting(&store, ET, "begun");
    assert_eq!(begin(&store, begun, CONV), Some(1));
    assert_eq!(begin(&store, begun, CONV), Some(2));
    let staged = stage(&store, ET, "staged", 1);
    give_up(&store, staged);
    let before = snapshot(&store);
    drop(store);

    let store = Store::new(db.path(), backup.path(), None).unwrap();
    assert_eq!(snapshot(&store), before);
    assert_eq!(begin(&store, begun, CONV), None);
    assert_eq!(
        given_up(&store, staged).as_deref(),
        Some("ends the process")
    );
    assert_eq!(begin(&store, waiting, CONV), Some(1));
}

#[test]
fn giving_up_a_converting_version_fails_it() {
    let t = setup_store();
    let store = &t.store;
    let applied = apply_new(store, SIGMA, "applied", 1);
    store.set_signature_source_enabled(SIGMA, true).unwrap();
    let earlier = converting(store, SIGMA, "earlier");
    store.fail_signature_conversion(earlier, "bad").unwrap();
    let id = converting(store, SIGMA, "a");
    begin(store, id, CONV);
    begin(store, id, CONV);
    let source = store.signature_source(SIGMA).unwrap();
    let revisions = (
        store.signature_push_revision().unwrap(),
        store.endpoint_target_revision().unwrap(),
    );

    assert_eq!(give_up(store, id), None);
    let version = store.signature_version(id).unwrap().unwrap();
    assert_eq!(version.state, SignatureVersionState::Failed);
    assert_eq!(version.failure_reason.as_deref(), Some("ends the process"));
    assert_eq!(version.converter_version, None);
    assert_eq!(state_of(store, earlier), None);
    assert!(!has_row(store, id));
    assert_eq!(given_up(store, id), None);
    assert_eq!(store.signature_source(SIGMA).unwrap(), source);
    assert_eq!((source.enabled, source.applied), (true, Some(applied)));
    assert_eq!(
        (
            store.signature_push_revision().unwrap(),
            store.endpoint_target_revision().unwrap(),
        ),
        revisions
    );
    assert_consistent(store, SIGMA);
}

#[test]
fn giving_up_a_converted_version_disables_the_source_only_if_applied() {
    let t = setup_store();
    let store = &t.store;
    for source in [ET, SIGMA] {
        let [applied, kept, staged] = reconvertible(store, source);
        store.set_signature_source_enabled(source, true).unwrap();
        let versions = store.signature_versions_of_source(source).unwrap();
        let slots = store.signature_source(source).unwrap();
        for id in [staged, kept, applied] {
            let revision = store.signature_push_revision().unwrap();
            let endpoint_revision = store.endpoint_target_revision().unwrap();
            begin(store, id, CONV);
            begin(store, id, CONV);

            let disables = id == applied;
            assert_eq!(give_up(store, id), disables.then_some(revision + 1));
            assert_eq!(
                store.signature_push_revision().unwrap(),
                revision + u64::from(disables)
            );
            assert_eq!(
                store.endpoint_target_revision().unwrap(),
                endpoint_revision + u64::from(disables && is_sigma(source))
            );
            assert_eq!(
                store.signature_source(source).unwrap(),
                SignatureSourceState {
                    enabled: !disables,
                    last_reconversion: Some(SignatureReconversion {
                        time: at(600),
                        version_id: id,
                        previous_converter_version: Some("conv-1".to_owned()),
                        attempted_converter_version: CONV.to_owned(),
                        outcome: SignatureReconversionOutcome::Failed {
                            reason: "ends the process".to_owned(),
                        },
                    }),
                    ..slots.clone()
                }
            );
            assert_eq!(
                store.signature_versions_of_source(source).unwrap(),
                versions
            );
            assert_eq!(begin(store, id, CONV), None);
        }
        // The source is disabled by now, so nothing is left to raise.
        assert_eq!(give_up(store, applied), None);

        // The marks outlive the source's record of a later reconversion.
        reconvert(store, staged, CONV);
        assert_eq!(given_up(store, staged), None);
        for id in [kept, applied] {
            assert_eq!(given_up(store, id).as_deref(), Some("ends the process"));
        }
        assert_consistent(store, source);
    }
}

#[test]
fn a_rejected_snapshot_leaves_the_version_not_given_up() {
    let mut t = setup_store();
    let id = apply_new(&t.store, ET, "a", 1);
    t.store.set_signature_source_enabled(ET, true).unwrap();
    begin(&t.store, id, CONV);
    t.store
        .set_signature_snapshot_validator(Some(Box::new(|_, _| anyhow::bail!("refused"))));
    let before = snapshot(&t.store);
    let error = t
        .store
        .give_up_signature_version(id, CONV, "ends the process", at(600))
        .unwrap_err();
    assert!(error.is::<SignatureSnapshotRejection>());
    assert_eq!(snapshot(&t.store), before);
}

#[test]
fn enabling_the_source_on_either_path_clears_its_applied_version_only() {
    let t = setup_store();
    let store = &t.store;
    store
        .insert_indicator_list(&crate::NewIndicatorList {
            id: "list",
            name: "list",
            model: DetectionModel::ThreatFeedMatch,
            score: 0.5,
            prefilled: false,
            state: crate::IndicatorListState::On,
            auto_apply_paused: false,
            definition: b"opaque",
            definition_approved: true,
        })
        .unwrap();
    let [applied, kept, staged] = reconvertible(store, ET);
    let [other, ..] = reconvertible(store, SIGMA);
    give_up(store, other);
    let with_list = |enabled| {
        store
            .set_signature_source_enabled_with_indicator_list(ET, enabled, "list", |_| Ok(()))
            .unwrap()
            .is_some()
    };
    let alone = |enabled| {
        store
            .set_signature_source_enabled(ET, enabled)
            .unwrap()
            .is_some()
    };
    let paths: [&dyn Fn(bool) -> bool; 2] = [&alone, &with_list];
    for set_enabled in paths {
        for id in [applied, kept, staged] {
            begin(store, id, CONV);
            begin(store, id, CONV);
            give_up(store, id);
        }
        // Turning off a source that is off changes nothing.
        assert!(!set_enabled(false));
        assert!(given_up(store, applied).is_some());

        assert!(set_enabled(true));
        assert!(!has_row(store, applied));
        for id in [kept, staged, other] {
            assert!(given_up(store, id).is_some());
        }
        assert_eq!(begin(store, applied, CONV), Some(1));

        // Neither enabling an enabled source nor disabling it clears them.
        assert!(!set_enabled(true));
        assert!(set_enabled(false));
        assert!(has_row(store, applied));
    }

    // A refused change keeps the mark.
    give_up(store, applied);
    let before = snapshot(store);
    assert!(
        store
            .set_signature_source_enabled_with_indicator_list(ET, true, "missing", |_| Ok(()))
            .is_err()
    );
    assert_eq!(snapshot(store), before);
}

#[test]
fn discarding_a_converting_version_leaves_the_staged_one() {
    let t = setup_store();
    let store = &t.store;
    let first = converting(store, ET, "first");
    begin(store, first, CONV);
    store.discard_signature_version(first).unwrap();
    assert_eq!(
        state_of(store, first),
        Some(SignatureVersionState::Discarded)
    );
    assert_eq!(store.signature_archive(first).unwrap(), None);
    assert!(!has_row(store, first));
    assert_eq!(store.signature_source(ET).unwrap().staged, None);
    assert_consistent(store, ET);

    let staged = stage(store, ET, "staged", 1);
    begin(store, staged, CONV);
    let record = store.signature_version(staged).unwrap();
    let second = converting(store, ET, "second");
    store.discard_signature_version(second).unwrap();
    assert_eq!(state_of(store, first), None);
    assert_eq!(
        state_of(store, second),
        Some(SignatureVersionState::Discarded)
    );
    assert_eq!(store.signature_source(ET).unwrap().staged, Some(staged));
    assert_eq!(store.signature_version(staged).unwrap(), record);
    assert_eq!(
        store.signature_rule_set(staged).unwrap(),
        Some(rules_of(staged))
    );
    assert!(has_row(store, staged));
    assert_eq!(store.signature_push_revision().unwrap(), 0);
    assert_consistent(store, ET);
}

#[test]
fn a_result_after_the_discard_is_refused() {
    let t = setup_store();
    let store = &t.store;
    let staged = stage(store, ET, "staged", 1);
    let id = converting(store, ET, "a");
    begin(store, id, CONV);
    store.discard_signature_version(id).unwrap();
    let before = snapshot(store);
    for result in [
        convert(store, id),
        store.fail_signature_conversion(id, "late"),
    ] {
        assert_eq!(
            refusal(&result.unwrap_err()),
            &SignatureError::InvalidState {
                version_id: id,
                state: SignatureVersionState::Discarded,
            }
        );
        assert_eq!(snapshot(store), before);
    }
    assert_eq!(state_of(store, id), Some(SignatureVersionState::Discarded));
    assert_eq!(store.signature_source(ET).unwrap().staged, Some(staged));
}

#[test]
fn a_version_cut_off_the_kept_list_loses_its_attempts() {
    let t = setup_store();
    let store = &t.store;
    let oldest = apply_new(store, ET, "a", 1);
    begin(store, oldest, CONV);
    apply_new(store, ET, "b", 2);
    apply_new(store, ET, "c", 3);
    assert!(has_row(store, oldest));
    apply_new(store, ET, "d", 4);
    assert_eq!(state_of(store, oldest), None);
    assert!(!has_row(store, oldest));
}

#[test]
fn concurrent_attempts_are_counted_one_by_one() {
    let t = setup_store();
    let store = &t.store;
    let id = converting(store, ET, "a");
    let mut counts: Vec<Option<u32>> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..4)
            .map(|_| scope.spawn(|| begin(store, id, CONV)))
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    });
    counts.sort_unstable();
    assert_eq!(counts, [None, None, Some(1), Some(2)]);
}

/// The version record the `0.108.0` release stores for the version `waiting`
/// below.
const RECORD_V0_108: &[u8] = &[
    4, 0, 7, 119, 97, 105, 116, 105, 110, 103, 10, 50, 48, 50, 54, 45, 48, 51, 45, 48, 57, 0, 1, 7,
    110, 105, 103, 104, 116, 108, 121, 0, 0, 1, 27, 104, 116, 116, 112, 115, 58, 47, 47, 114, 117,
    108, 101, 115, 46, 101, 120, 97, 109, 112, 108, 101, 47, 97, 46, 116, 97, 114, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 119, 97,
    105, 116, 105, 110, 103, 253, 0, 208, 237, 144, 46, 0, 0, 0, 0, 0, 0, 0,
];

/// A store of the `0.108.0` release lacks the family of the attempts, and its
/// version records are encoded like [`RECORD_V0_108`].
#[test]
fn a_store_of_the_previous_release_opens_with_its_versions() {
    let TestStore {
        _permit,
        store,
        _db_dir: db,
        _backup_dir: backup,
    } = setup_store();
    let [applied, kept, staged] = reconvertible(&store, ET);
    let waiting = converting(&store, ET, "waiting");
    store.set_signature_source_enabled(ET, true).unwrap();
    let mut before = snapshot(&store);
    let versions = store.signature_versions_of_source(ET).unwrap();
    let source = store.signature_source(ET).unwrap();
    let f = store.signature_families();
    let record = f.get_bytes(f.versions, waiting, "version").unwrap();
    assert_eq!(record.as_deref(), Some(RECORD_V0_108));
    drop(store);
    {
        let path = db.path().join(crate::DEFAULT_STATES);
        let options = rocksdb::Options::default();
        let mut db = rocksdb::DB::open_cf(&options, &path, tables::MAP_NAMES).unwrap();
        db.drop_cf(tables::SIGNATURE_CONVERSION_ATTEMPTS).unwrap();
    }

    let store = Store::new(db.path(), backup.path(), None).unwrap();
    assert_eq!(snapshot(&store), before);
    assert_eq!(store.signature_versions_of_source(ET).unwrap(), versions);
    assert_eq!(store.signature_source(ET).unwrap(), source);
    for id in [applied, kept, staged, waiting] {
        assert_eq!(given_up(&store, id), None);
        assert_eq!(begin(&store, id, CONV), Some(1));
    }
    // Attempts change no other row.
    let mut after = snapshot(&store);
    for rows in [&mut before, &mut after] {
        rows.remove(tables::SIGNATURE_CONVERSION_ATTEMPTS);
    }
    assert_eq!(after, before);
}
