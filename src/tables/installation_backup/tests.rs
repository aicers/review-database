use BackupData::{Evidence, InvestigationAgent};
use BackupKind::{Delta, Set};
use BackupLargeDataAge::{LastComplete, NeverComplete};
use InstallationBackupError::{NotCurrentRun, OtherGeneration, OtherList, Superseded};

use super::*;
use crate::tables::{
    alert_test_store::{HOUR, SECOND, TestStore},
    txn::hook,
};

/// A time that all tests are around.
const T: i64 = 1_800_000_000 * SECOND;
/// The counting start of [`set_up`].
const START: i64 = T - HOUR;

fn setup() -> BackupSetup {
    BackupSetup {
        generation: "g1".to_string(),
        storage: "s1".to_string(),
        installation: "i".to_string(),
        directory: "/backup".to_string(),
        generation_started_at: T - 7,
        recovery_confirmed: true,
    }
}

fn observation(setup: Option<BackupSetup>) -> BackupObservation {
    BackupObservation {
        observed_at: T,
        setup,
        refusal: Some(BackupRefusal::Busy),
        free_bytes: Some(1 << 40),
    }
}

fn missing(host: &str, data: BackupData) -> MissingBackupData {
    MissingBackupData {
        host: host.to_string(),
        data,
    }
}

fn run_id(id: u128) -> Uuid {
    Uuid::from_u128(id)
}

/// A backup of the generation and storage of [`setup`] that lacks nothing and names
/// no large data.
fn completed(kind: BackupKind, number: u64, completed_at: i64) -> NewCompletedBackup {
    NewCompletedBackup {
        run: None,
        storage: "s1".to_string(),
        backup: CompletedBackup {
            list: BackupListRef {
                generation: "g1".to_string(),
                kind,
                number,
                sha256: [u8::try_from(number).unwrap(); 32],
            },
            copying_started_at: completed_at - 5,
            completed_at,
            versions: BTreeMap::from([("release".to_string(), "1.2.3".to_string())]),
            missing: Vec::new(),
            waited_for_large_data: kind == Set,
        },
        large_data: Vec::new(),
        new_large_data_since: 0,
    }
}

fn failure(number: Option<u64>) -> FailedBackup {
    FailedBackup {
        failed_at: T + 9,
        cause: BackupFailureCause::Failed(BackupFailure::StorageFull),
        detail: "no room:\n 0 bytes\u{e9} ".to_string(),
        host: Some("h".to_string()),
        step: Some(BackupStep::KeyStore),
        number,
    }
}

fn backups(test: &TestStore) -> InstallationBackups<'_> {
    test.store().installation_backups()
}

fn state(test: &TestStore) -> InstallationBackupState {
    backups(test).state().unwrap()
}

/// A new store in which backups are observed to be set up.
fn set_up() -> TestStore {
    let test = TestStore::new();
    let observed = observation(Some(setup()));
    backups(&test).observe(&observed, START).unwrap();
    test
}

/// Fills every part of the state and returns what it must be then.
fn fill(test: &TestStore) -> InstallationBackupState {
    let backups = backups(test);
    let mut set = completed(Set, 3, T + 1);
    set.backup.missing = vec![missing("b", Evidence)];
    set.large_data = vec![
        ("b".to_string(), InvestigationAgent),
        ("b".to_string(), Evidence),
        ("a".to_string(), Evidence),
    ];
    set.new_large_data_since = T - 3;
    let delta = completed(Delta, 4, T + 2);
    let refused = FailedBackup {
        cause: BackupFailureCause::Refused(BackupRefusal::InstallationRunning),
        host: None,
        step: None,
        detail: String::new(),
        ..failure(None)
    };
    let number = BackupRunNumber {
        number: 5,
        waits_for_large_data: true,
    };
    backups.complete(&set).unwrap();
    backups.complete(&delta).unwrap();
    backups.fail(Set, None, &failure(Some(1))).unwrap();
    backups.fail(Delta, None, &refused).unwrap();
    backups.start_run(Set, run_id(1), T + 3).unwrap();
    backups.number_run(Set, run_id(1), number).unwrap();
    backups.start_run(Delta, run_id(2), T + 4).unwrap();

    InstallationBackupState {
        observation: Some(observation(Some(setup()))),
        counting_start: Some(START),
        set: BackupsOfKind {
            last_completed: Some(set.backup),
            last_failure: Some(failure(Some(1))),
            run: Some(BackupRun {
                id: run_id(1),
                started_at: T + 3,
                number: Some(number),
            }),
        },
        delta: BackupsOfKind {
            last_completed: Some(delta.backup),
            last_failure: Some(refused),
            run: Some(BackupRun {
                id: run_id(2),
                started_at: T + 4,
                number: None,
            }),
        },
        large_data: vec![
            large("a", Evidence, LastComplete(T + 1)),
            large("b", Evidence, NeverComplete { since: T - 3 }),
            large("b", InvestigationAgent, LastComplete(T + 1)),
        ],
    }
}

fn large(host: &str, data: BackupData, age: BackupLargeDataAge) -> BackupLargeData {
    BackupLargeData {
        host: host.to_string(),
        data,
        age,
    }
}

#[test]
fn a_new_store_has_no_observation() {
    let mut test = TestStore::new();
    assert_eq!(state(&test), InstallationBackupState::default());
    assert_eq!(state(&test).observation, None);
    assert!(!state(&test).is_follow_up_set_due());

    let not_set_up = observation(None);
    backups(&test).observe(&not_set_up, START).unwrap();
    test.reopen();
    assert_eq!(state(&test).observation, Some(not_set_up));
}

/// Each write but a completion works before the first observation, which then drops
/// what they wrote.
#[test]
fn writes_on_a_new_store() {
    let test = TestStore::new();
    let backups = backups(&test);
    test.assert_refused(&OtherGeneration { number: 1 }, |store| {
        let new = completed(Set, 1, T);
        store.installation_backups().complete(&new)
    });
    backups.set_counting_start(T).unwrap();
    backups.start_run(Set, run_id(1), T).unwrap();
    backups.fail(Delta, None, &failure(None)).unwrap();
    let mut expected = InstallationBackupState {
        counting_start: Some(T),
        ..InstallationBackupState::default()
    };
    expected.set.run = Some(BackupRun {
        id: run_id(1),
        started_at: T,
        number: None,
    });
    expected.delta.last_failure = Some(failure(None));
    assert_eq!(state(&test), expected);

    let observed = observation(Some(setup()));
    backups.observe(&observed, START).unwrap();
    let expected = InstallationBackupState {
        observation: Some(observed),
        counting_start: Some(START),
        ..InstallationBackupState::default()
    };
    assert_eq!(state(&test), expected);
}

#[test]
fn every_part_reads_back_also_after_reopening_and_restoring() {
    let mut test = set_up();
    let expected = fill(&test);
    assert_eq!(state(&test), expected);
    assert_eq!(expected.of(Set), &expected.set);
    assert_eq!(expected.of(Delta), &expected.delta);
    test.reopen();
    assert_eq!(state(&test), expected);

    test.back_up();
    let not_set_up = observation(None);
    backups(&test).observe(&not_set_up, T).unwrap();
    assert_ne!(state(&test), expected);
    test.restore();
    assert_eq!(state(&test), expected);
}

#[test]
fn an_observation_of_the_same_generation_and_storage_keeps_the_rest() {
    let test = set_up();
    let mut expected = fill(&test);
    let observed = BackupObservation {
        observed_at: T - 100,
        setup: Some(BackupSetup {
            installation: "other".to_string(),
            directory: "/other".to_string(),
            generation_started_at: 1,
            recovery_confirmed: false,
            ..setup()
        }),
        refusal: None,
        free_bytes: None,
    };
    backups(&test).observe(&observed, T + 100).unwrap();
    expected.observation = Some(observed);
    assert_eq!(state(&test), expected);

    backups(&test).set_counting_start(T + 200).unwrap();
    expected.counting_start = Some(T + 200);
    assert_eq!(state(&test), expected);
}

#[test]
fn another_generation_or_storage_drops_the_rest() {
    let other_generation = BackupSetup {
        generation: "g2".to_string(),
        ..setup()
    };
    let other_storage = BackupSetup {
        storage: "s2".to_string(),
        ..setup()
    };
    for setup in [Some(other_generation), Some(other_storage), None] {
        let test = set_up();
        fill(&test);
        let observed = observation(setup);
        backups(&test).observe(&observed, T + 100).unwrap();
        let expected = InstallationBackupState {
            observation: Some(observed),
            counting_start: Some(T + 100),
            ..InstallationBackupState::default()
        };
        assert_eq!(state(&test), expected);

        // What was made before is late now.
        for kind in [Set, Delta] {
            test.assert_refused(&OtherGeneration { number: 9 }, |store| {
                let new = completed(kind, 9, T);
                store.installation_backups().complete(&new)
            });
        }
    }
}

#[test]
fn a_late_completion_is_refused() {
    let test = set_up();
    fill(&test);
    let refuse = |new: &NewCompletedBackup, error| {
        test.assert_refused(&error, |store| store.installation_backups().complete(new));
    };
    for (kind, last) in [(Set, 3), (Delta, 4)] {
        let mut new = completed(kind, 9, T + 100);
        new.storage = "s2".to_string();
        refuse(&new, OtherGeneration { number: 9 });
        let mut new = completed(kind, 9, T + 100);
        new.backup.list.generation = "g2".to_string();
        refuse(&new, OtherGeneration { number: 9 });

        // The later time does not count.
        let older = completed(kind, last - 1, T + 100);
        let number = last - 1;
        refuse(&older, Superseded { number, last });

        let mut other = completed(kind, last, T + 100);
        other.backup.list.sha256 = [0xff; 32];
        refuse(&other, OtherList { number: last });
    }
}

#[test]
fn a_repeated_completion_changes_nothing() {
    let test = set_up();
    let expected = fill(&test);
    let before = test.dump();
    for of_kind in [&expected.set, &expected.delta] {
        let mut again = NewCompletedBackup {
            // The current run of the kind is not ended either.
            run: Some(of_kind.run.unwrap().id),
            storage: "s1".to_string(),
            backup: of_kind.last_completed.clone().unwrap(),
            large_data: vec![("new".to_string(), Evidence)],
            new_large_data_since: 1,
        };
        backups(&test).complete(&again).unwrap();
        assert_eq!(test.dump(), before);
        again.backup.completed_at += 1;
        backups(&test).complete(&again).unwrap();
        assert_eq!(test.dump(), before);
    }
}

/// The clock of the anchor host was set back.
#[test]
fn a_higher_number_with_an_earlier_time_replaces_the_last() {
    let test = set_up();
    let mut expected = fill(&test);
    for kind in [Set, Delta] {
        let new = completed(kind, 8, T - 1_000);
        backups(&test).complete(&new).unwrap();
        expected.of_mut(kind).last_completed = Some(new.backup);
    }
    // The set names no large data. The runs did not make these backups.
    expected.large_data = Vec::new();
    assert_eq!(state(&test), expected);
}

#[test]
fn a_run_ends_with_its_own_result_only() {
    let number = BackupRunNumber {
        number: 7,
        waits_for_large_data: false,
    };
    for kind in [Set, Delta] {
        let other_kind = if kind == Set { Delta } else { Set };
        for (run, number_of_result, ends) in [
            (Some(run_id(1)), 7, true),
            (None, 7, true),
            (Some(run_id(2)), 7, false),
            (None, 8, false),
        ] {
            for fails in [false, true] {
                let test = set_up();
                let backups = backups(&test);
                for kind in [kind, other_kind] {
                    backups.start_run(kind, run_id(1), T).unwrap();
                    backups.number_run(kind, run_id(1), number).unwrap();
                }
                let started = state(&test);
                if fails {
                    let failure = failure(Some(number_of_result));
                    backups.fail(kind, run, &failure).unwrap();
                    assert_eq!(state(&test).of(kind).last_failure, Some(failure));
                } else {
                    let mut new = completed(kind, number_of_result, T);
                    new.run = run;
                    backups.complete(&new).unwrap();
                    assert_eq!(state(&test).of(kind).last_completed, Some(new.backup));
                }
                let run = started.of(kind).run.filter(|_| !ends);
                assert_eq!(state(&test).of(kind).run, run);
                assert_eq!(state(&test).of(other_kind), started.of(other_kind));
            }
        }
    }

    // Neither the run nor the failure has a number.
    let test = set_up();
    backups(&test).start_run(Set, run_id(1), T).unwrap();
    backups(&test).fail(Set, None, &failure(None)).unwrap();
    assert!(state(&test).set.run.is_some());
    let failed = failure(None);
    backups(&test).fail(Set, Some(run_id(1)), &failed).unwrap();
    assert_eq!(state(&test).set.run, None);
}

#[test]
fn a_new_run_replaces_the_current_one() {
    let test = set_up();
    let backups = backups(&test);
    let number = BackupRunNumber {
        number: 7,
        waits_for_large_data: true,
    };
    let refuse = |kind, run| {
        test.assert_refused(&NotCurrentRun { run }, |store| {
            store.installation_backups().number_run(kind, run, number)
        });
    };
    refuse(Set, run_id(1));
    backups.start_run(Set, run_id(1), T).unwrap();
    backups.number_run(Set, run_id(1), number).unwrap();
    refuse(Delta, run_id(1));

    backups.start_run(Set, run_id(2), T + 1).unwrap();
    let run = BackupRun {
        id: run_id(2),
        started_at: T + 1,
        number: None,
    };
    assert_eq!(state(&test).set.run, Some(run));
    refuse(Set, run_id(1));
    assert_eq!(state(&test).delta, BackupsOfKind::default());
}

#[test]
fn large_data_keeps_the_time_of_the_last_set_that_held_it() {
    let test = set_up();
    let complete =
        |number: u64, large_data: &[(&str, BackupData)], lacks: &[(&str, BackupData)]| {
            let time = i64::try_from(number).unwrap();
            let mut new = completed(Set, number, time);
            new.large_data = large_data
                .iter()
                .map(|(host, data)| ((*host).to_string(), *data))
                .collect();
            new.backup.missing = lacks
                .iter()
                .map(|(host, data)| missing(host, *data))
                .collect();
            new.new_large_data_since = -time;
            backups(&test).complete(&new).unwrap();
            state(&test).large_data
        };
    let (a, b, agent) = (("a", Evidence), ("b", Evidence), ("a", InvestigationAgent));
    let never = |since| NeverComplete { since };

    assert_eq!(
        complete(1, &[a, b], &[b]),
        [
            large("a", Evidence, LastComplete(1)),
            large("b", Evidence, never(-1))
        ]
    );
    // Both are missing several times in a row, and the agent is new.
    for number in [2, 3] {
        assert_eq!(
            complete(number, &[agent, b, a], &[a, b, agent]),
            [
                large("a", Evidence, LastComplete(1)),
                large("a", InvestigationAgent, never(-2)),
                large("b", Evidence, never(-1)),
            ]
        );
    }
    // A delta says nothing about large data.
    let before = state(&test).large_data;
    backups(&test).complete(&completed(Delta, 4, T)).unwrap();
    assert_eq!(state(&test).large_data, before);
    // One is whole again, one is whole for the first time and one is not named.
    assert_eq!(
        complete(5, &[a, b], &[agent]),
        [
            large("a", Evidence, LastComplete(5)),
            large("b", Evidence, LastComplete(5)),
        ]
    );
    // One that comes back is new.
    assert_eq!(
        complete(6, &[agent], &[agent]),
        [large("a", InvestigationAgent, never(-6))]
    );
    assert_eq!(complete(7, &[], &[]), []);
}

#[test]
fn an_age_counts_from_the_last_whole_copy_or_the_given_time() {
    let never = NeverComplete { since: 3 };
    assert_eq!((never.last_complete(), never.counts_from()), (None, 3));
    let last = LastComplete(4);
    assert_eq!((last.last_complete(), last.counts_from()), (Some(4), 4));
}

#[test]
fn a_follow_up_is_due_until_a_set_waited_for_large_data() {
    let mut test = set_up();
    assert!(!state(&test).is_follow_up_set_due());
    let mut without = completed(Set, 1, T);
    without.backup.waited_for_large_data = false;
    backups(&test).complete(&without).unwrap();
    assert!(state(&test).is_follow_up_set_due());

    let run = run_id(1);
    backups(&test).start_run(Set, run, T).unwrap();
    assert!(state(&test).is_follow_up_set_due());
    let failed = failure(Some(2));
    backups(&test).fail(Set, Some(run), &failed).unwrap();
    // The flag has no meaning for a delta, whatever it is.
    let mut delta = completed(Delta, 3, T);
    delta.backup.waited_for_large_data = true;
    backups(&test).complete(&delta).unwrap();
    assert!(state(&test).is_follow_up_set_due());
    test.reopen();
    assert!(state(&test).is_follow_up_set_due());

    backups(&test).complete(&completed(Set, 4, T)).unwrap();
    assert!(!state(&test).is_follow_up_set_due());
    delta.backup.list.number = 5;
    delta.backup.waited_for_large_data = false;
    backups(&test).complete(&delta).unwrap();
    assert!(!state(&test).is_follow_up_set_due());
}

/// A completion that meets a new generation is decided anew.
#[test]
fn a_completion_that_is_overtaken_is_refused() {
    let test = set_up();
    let observed = observation(Some(BackupSetup {
        generation: "g2".to_string(),
        ..setup()
    }));
    hook::before_next_commit(move |db| {
        let other = InstallationBackups::open(db).unwrap();
        other.observe(&observed, T).unwrap();
    });
    let error = backups(&test).complete(&completed(Set, 1, T)).unwrap_err();
    hook::assert_ran();
    assert_eq!(
        error.downcast_ref::<InstallationBackupError>(),
        Some(&OtherGeneration { number: 1 })
    );
    assert_eq!(state(&test).set, BackupsOfKind::default());
}

#[test]
fn a_reader_never_sees_a_part_of_a_write() {
    const SETS: u64 = 200;

    let test = set_up();
    let store = test.store();
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            for number in 1..=SETS {
                let mut new = completed(Set, number, i64::try_from(number).unwrap());
                new.large_data = vec![("h".to_string(), Evidence)];
                store.installation_backups().complete(&new).unwrap();
            }
        });
        loop {
            let is_over = writer.is_finished();
            let state = store.installation_backups().state().unwrap();
            let last = state.set.last_completed.map(|set| set.completed_at);
            let large = state.large_data.first().map(|of| of.age.counts_from());
            assert_eq!(last, large);
            if is_over {
                assert_eq!(last, i64::try_from(SETS).ok());
                break;
            }
        }
    });
}

#[test]
fn a_damaged_state_is_an_error_and_stays() {
    let test = set_up();
    let cf = backups(&test).meta.cf;
    let db = test.store().states.db();
    let row = db.get_cf(cf, INSTALLATION_BACKUP_STATE).unwrap().unwrap();
    let truncated = row[..row.len() - 1].to_vec();
    for damaged in [Vec::new(), truncated, [&row[..], &[0]].concat()] {
        db.put_cf(cf, INSTALLATION_BACKUP_STATE, &damaged).unwrap();
        assert!(backups(&test).state().is_err());
        assert!(backups(&test).set_counting_start(1).is_err());
        let stored = db.get_cf(cf, INSTALLATION_BACKUP_STATE).unwrap();
        assert_eq!(stored, Some(damaged));
    }
}

fn bytes(value: &impl Serialize) -> Vec<u8> {
    crate::tables::serialize(value).unwrap()
}

/// A field that is moved, here or in `review-protocol`, fails this test. No two
/// neighbors of the same type have the same value.
#[test]
fn the_state_is_stored_as_before() {
    let list = |kind, number| BackupListRef {
        generation: "g".to_string(),
        kind,
        number,
        sha256: std::array::from_fn(|at| u8::try_from(at).unwrap()),
    };
    let sha256: Vec<u8> = (0..32).collect();
    let state = InstallationBackupState {
        observation: Some(BackupObservation {
            observed_at: 1,
            setup: Some(BackupSetup {
                generation: "g".to_string(),
                storage: "s".to_string(),
                installation: "i".to_string(),
                directory: "/d".to_string(),
                generation_started_at: 2,
                recovery_confirmed: true,
            }),
            refusal: Some(BackupRefusal::ConfirmationMode),
            free_bytes: Some(3),
        }),
        counting_start: Some(-4),
        set: BackupsOfKind {
            last_completed: Some(CompletedBackup {
                list: list(Set, 5),
                copying_started_at: 6,
                completed_at: 7,
                versions: BTreeMap::from([("k".to_string(), "v".to_string())]),
                missing: vec![missing("h", InvestigationAgent)],
                waited_for_large_data: true,
            }),
            last_failure: Some(FailedBackup {
                failed_at: 8,
                cause: BackupFailureCause::Failed(BackupFailure::TimedOut),
                detail: "d".to_string(),
                host: Some("h".to_string()),
                step: Some(BackupStep::LargeData),
                number: Some(9),
            }),
            run: Some(BackupRun {
                id: run_id(0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10),
                started_at: 10,
                number: Some(BackupRunNumber {
                    number: 11,
                    waits_for_large_data: true,
                }),
            }),
        },
        delta: BackupsOfKind {
            last_completed: Some(CompletedBackup {
                list: list(Delta, 12),
                copying_started_at: 13,
                completed_at: 14,
                versions: BTreeMap::new(),
                missing: Vec::new(),
                waited_for_large_data: false,
            }),
            last_failure: None,
            run: None,
        },
        large_data: vec![
            large("a", Evidence, NeverComplete { since: 15 }),
            large("b", InvestigationAgent, LastComplete(16)),
        ],
    };
    // A signed number is stored with its sign in the lowest bit.
    let expected = [
        // The observation and the counting start.
        &[1, 2, 1][..],
        b"\x01g\x01s\x01i\x02/d",
        &[4, 1, 1, 2, 1, 3],
        &[1, 7],
        // The last set.
        b"\x01\x01g\x00\x05",
        &sha256,
        &[12, 14],
        b"\x01\x01k\x01v",
        b"\x01\x01h\x01",
        &[1],
        // The last failure of a set.
        &[1, 16, 0, 3],
        b"\x01d\x01\x01h",
        &[1, 5, 1, 9],
        // The run of a set.
        &[1, 16],
        &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        &[20, 1, 11, 1],
        // The last delta, without a failure and a run.
        b"\x01\x01g\x01\x0c",
        &sha256,
        &[26, 28, 0, 0, 0],
        &[0, 0],
        // The large data.
        b"\x02\x01a\x00\x00\x1e\x01b\x01\x01\x20",
    ]
    .concat();
    assert_eq!(bytes(&state), expected);
    assert_eq!(decode(Some(&expected)).unwrap(), state);

    assert_eq!(bytes(&InstallationBackupState::default()), [0; 9]);
}

/// A variant that is moved, here or in `review-protocol`, fails this test.
#[test]
fn variants_are_stored_as_before() {
    for (number, kind) in (0..).zip([Set, Delta]) {
        assert_eq!(bytes(&kind), [number]);
    }
    for (number, data) in (0..).zip([Evidence, InvestigationAgent]) {
        assert_eq!(bytes(&data), [number]);
        assert_eq!(backup_data_number(data), number);
    }
    for (number, step) in (0..).zip([
        BackupStep::Data,
        BackupStep::DataBeforeAuthDb,
        BackupStep::DataFromAuthDb,
        BackupStep::KeyStore,
        BackupStep::ManagerData,
        BackupStep::LargeData,
        BackupStep::Delta,
        BackupStep::HostList,
        BackupStep::Complete,
    ]) {
        assert_eq!(bytes(&step), [number]);
    }
    for (number, refusal) in (0..).zip([
        BackupRefusal::NotSetUp,
        BackupRefusal::OtherGeneration,
        BackupRefusal::ConfirmationMode,
        BackupRefusal::RestoreStateUnreadable,
        BackupRefusal::InstallationRunning,
        BackupRefusal::Busy,
        BackupRefusal::NotAnchor,
        BackupRefusal::UnknownRun,
        BackupRefusal::NoKeyLeft,
    ]) {
        assert_eq!(bytes(&refusal), [number]);
        assert_eq!(bytes(&BackupFailureCause::Refused(refusal)), [1, number]);
    }
    for (number, failure) in (0..).zip([
        BackupFailure::StorageNotPrepared,
        BackupFailure::StorageUnavailable,
        BackupFailure::StorageFull,
        BackupFailure::TimedOut,
        BackupFailure::InstallationStarted,
        BackupFailure::Interrupted,
        BackupFailure::VersionChanged,
        BackupFailure::HostUnavailable,
        BackupFailure::Other,
    ]) {
        assert_eq!(bytes(&failure), [number]);
        assert_eq!(bytes(&BackupFailureCause::Failed(failure)), [0, number]);
    }
}
