use super::*;
use crate::{
    Store,
    tables::{
        alert_pause::AlertPause,
        alert_test_store::{SECOND, TestStore, race},
    },
};

/// A time that all tests are around.
const T: i64 = 1_800_000_000 * SECOND;
const ALL: Range<i64> = i64::MIN..i64::MAX;

fn link_down(port: &str) -> ExclusionCause {
    ExclusionCause::LinkDown {
        sensor: "piglet".to_string(),
        port: port.to_string(),
    }
}

/// One cause of every kind that the caller starts, and other targets of these.
fn causes() -> Vec<ExclusionCause> {
    vec![
        ExclusionCause::HostNotAnswering,
        ExclusionCause::DataStoreStopped {
            data_store: "x".to_string(),
        },
        ExclusionCause::SensorStopped {
            sensor: "x".to_string(),
        },
        ExclusionCause::SensorStopped {
            sensor: "y".to_string(),
        },
        link_down("p"),
        link_down("q"),
    ]
}

fn period(host: &str, cause: &ExclusionCause, start: i64, end: Option<i64>) -> ExcludedPeriod {
    ExcludedPeriod {
        host: host.to_string(),
        cause: cause.clone(),
        start,
        end,
    }
}

fn pause(store: &Store, host: &str, start: i64, end: i64) {
    let table = store.alert_pauses_map();
    let pause = AlertPause {
        start,
        end,
        reason: "maintenance".to_string(),
    };
    let revision = table.get(host, 0).unwrap().revision;
    table.set(host, &pause, revision).unwrap();
}

/// Asserts that nothing but the periods returned is stored.
fn assert_consistent(test: &TestStore, periods: usize, not_over: usize) {
    let rows = test.dump();
    let rows = |part: u8| {
        rows.iter()
            .filter(|(name, key, _)| *name == crate::tables::EXCLUDED_PERIODS && key[0] == part)
            .count()
    };
    assert_eq!(rows(PERIODS), periods);
    assert_eq!(rows(NOT_OVER), not_over);
    assert_eq!(rows(BY_END), periods - not_over);
}

#[test]
fn periods_of_every_kind_start_and_end() {
    let mut test = TestStore::new();
    let table = test.store().excluded_periods_map();
    let causes = causes();
    for cause in &causes {
        for host in ["a", "a.b"] {
            assert!(table.start(host, cause, T).unwrap());
            // Another start changes nothing, whatever its time is.
            assert!(!table.start(host, cause, T - 5).unwrap());
            assert!(!table.start(host, cause, T + 5).unwrap());
        }
    }
    let of = |host, end| -> Vec<_> {
        causes
            .iter()
            .map(|cause| period(host, cause, T, end))
            .collect()
    };
    test.reopen();
    let table = test.store().excluded_periods_map();
    assert_eq!(table.of_host("a", &ALL).unwrap(), of("a", None));
    let both = [of("a", None), of("a.b", None)].concat();
    assert_eq!(table.not_over(T + 100).unwrap(), both);
    // A host that is removed keeps its periods, and they are still found.
    test.store()
        .monitored_hosts_map()
        .remove_host("a", T + 1)
        .unwrap();
    assert_eq!(table.not_over(T + 100).unwrap(), both);

    for cause in &causes {
        assert!(table.end("a", cause, T + 10).unwrap());
        assert!(!table.end("a", cause, T + 20).unwrap());
    }
    assert_eq!(table.of_host("a", &ALL).unwrap(), of("a", Some(T + 10)));
    assert_eq!(table.not_over(T).unwrap(), of("a.b", None));
    assert_consistent(&test, 12, 6);
    // A new one can start.
    assert!(table.start("a", &causes[0], T + 30).unwrap());
    assert_eq!(table.of_host("a", &(T + 10..T + 40)).unwrap().len(), 1);
}

#[test]
fn a_period_that_covers_no_time_is_not_kept() {
    let test = TestStore::new();
    let table = test.store().excluded_periods_map();
    let cause = link_down("p");
    for end in [T, T - 1] {
        assert!(table.start("h", &cause, T).unwrap());
        assert!(table.end("h", &cause, end).unwrap());
        table.record("h", &cause, T, end).unwrap();
        assert_consistent(&test, 0, 0);
    }
}

#[test]
fn a_period_that_is_over_is_recorded_in_one_call() {
    let test = TestStore::new();
    let table = test.store().excluded_periods_map();
    let cause = link_down("p");
    table.start("h", &cause, T).unwrap();
    // Twice, and with the start of the one that is not over, which stays.
    for start in [T - 50, T - 50, T] {
        table.record("h", &cause, start, T + 5).unwrap();
    }
    let expected = [
        period("h", &cause, T - 50, Some(T + 5)),
        period("h", &cause, T, None),
        period("h", &cause, T, Some(T + 5)),
    ];
    assert_eq!(table.of_host("h", &ALL).unwrap(), expected);
    assert_eq!(table.not_over(T).unwrap(), expected[1..2]);
    table.end("h", &cause, T + 5).unwrap();
    assert_consistent(&test, 2, 0);
}

#[test]
fn a_range_that_touches_a_period() {
    let test = TestStore::new();
    let table = test.store().excluded_periods_map();
    let [over, open] = [link_down("over"), link_down("open")];
    table.record("h", &over, T + 10, T + 20).unwrap();
    table.start("h", &open, T + 15).unwrap();
    pause(test.store(), "h", T + 12, T + 18);
    let paused = ExclusionCause::AlertsPaused;
    for (start, end, expected) in [
        (0, 10, vec![]),
        (0, 11, vec![&over]),
        (0, 12, vec![&over]),
        (0, 15, vec![&over, &paused]),
        (0, 16, vec![&over, &paused, &open]),
        (17, 18, vec![&over, &paused, &open]),
        (18, 19, vec![&over, &open]),
        (19, 90, vec![&over, &open]),
        (20, 90, vec![&open]),
        (15, 15, vec![]),
        (16, 15, vec![]),
    ] {
        let found = table.of_host("h", &(T + start..T + end)).unwrap();
        let causes: Vec<_> = found.iter().map(|period| &period.cause).collect();
        assert_eq!(causes, expected, "{start}..{end}");
    }
    assert_eq!(table.of_host("g", &ALL).unwrap(), Vec::new());
}

#[test]
fn a_pause_is_not_over_until_its_end() {
    let test = TestStore::new();
    let table = test.store().excluded_periods_map();
    pause(test.store(), "h", T, T + 10);
    // One of another kind is over as soon as it has an end.
    table.record("h", &link_down("p"), T, T + 100).unwrap();
    let paused = [period("h", &ExclusionCause::AlertsPaused, T, Some(T + 10))];
    for now in [T - 1, T, T + 9] {
        assert_eq!(table.not_over(now).unwrap(), paused);
    }
    assert_eq!(table.not_over(T + 10).unwrap(), Vec::new());
    assert_eq!(table.not_over(i64::MAX).unwrap(), Vec::new());
}

#[test]
fn the_period_of_a_pause_is_refused() {
    let test = TestStore::new();
    let cause = ExclusionCause::AlertsPaused;
    pause(test.store(), "h", T, T + 10);
    test.assert_refused(&PausePeriodRefused, |store| {
        store.excluded_periods_map().start("h", &cause, T)
    });
    test.assert_refused(&PausePeriodRefused, |store| {
        store.excluded_periods_map().end("h", &cause, T + 1)
    });
    test.assert_refused(&PausePeriodRefused, |store| {
        store.excluded_periods_map().record("h", &cause, T, T + 1)
    });
}

#[test]
fn one_of_two_concurrent_starts_counts() {
    let test = TestStore::new();
    let store = test.store();
    for round in 0..20 {
        let host = &format!("h{round}");
        let start = |time| {
            Box::new(move || {
                let cause = ExclusionCause::HostNotAnswering;
                store.excluded_periods_map().start(host, &cause, time)
            }) as Box<dyn FnOnce() -> Result<bool> + Send>
        };
        let started = race([start(T), start(T + 1)]).map(Result::unwrap);
        assert_ne!(started[0], started[1]);
        let periods = store.excluded_periods_map().of_host(host, &ALL).unwrap();
        assert_eq!(periods.len(), 1);
        assert_eq!(periods[0].start, if started[0] { T } else { T + 1 });
    }
}

#[test]
fn age_deletes_what_ended_before() {
    let test = TestStore::new();
    let table = test.store().excluded_periods_map();
    let cause = link_down("p");
    for (host, end) in [("a", T - 1), ("b", T), ("c", T + 1)] {
        table.record(host, &cause, T - 20, end).unwrap();
    }
    // Started long ago, and not over.
    table.start("d", &cause, 0).unwrap();
    pause(test.store(), "e", T - 10, T - 1);
    pause(test.store(), "f", T - 10, T + 1);
    let hosts = || -> String {
        let hosts = ["a", "b", "c", "d", "e", "f"].into_iter();
        hosts
            .filter(|host| !table.of_host(host, &ALL).unwrap().is_empty())
            .collect()
    };
    assert!(table.retention_step(T - 1).unwrap());
    assert_eq!(hosts(), "abcdef");
    assert!(table.retention_step(T).unwrap());
    assert_eq!(hosts(), "bcdf");
    assert!(table.retention_step(T + 1).unwrap());
    assert_eq!(hosts(), "cdf");
    assert!(table.retention_step(i64::MAX).unwrap());
    assert_eq!(hosts(), "d");
    assert_consistent(&test, 1, 1);
}

#[test]
fn steps_are_bounded_and_let_others_write() {
    let mut test = TestStore::new();
    let table = test.store().excluded_periods_map();
    let cause = link_down("p");
    for at in 0..1_300 {
        table.record("h", &cause, T + at, T + at + 1).unwrap();
    }
    assert!(!table.deletion_step(i64::MAX, 600).unwrap());
    assert_consistent(&test, 700, 0);
    // The run stops here, and another one goes on after a restart.
    test.reopen();
    let table = test.store().excluded_periods_map();
    assert!(table.start("h", &cause, T).unwrap());
    assert!(!table.deletion_step(i64::MAX, 600).unwrap());
    table.end("h", &cause, T + 5_000).unwrap();
    assert!(table.deletion_step(T + 5_000, 600).unwrap());
    assert_consistent(&test, 1, 0);
}
