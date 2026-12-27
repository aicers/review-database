use std::collections::BTreeSet;

use super::*;
use crate::{
    Store,
    tables::{
        alert_setting::AlertSettingChanged,
        alert_test_store::{SECOND, TestStore, one_succeeded, race},
        excluded_period::ExclusionCause,
        monitored_host::MonitoredHostTable,
        txn::hook,
    },
};

/// A time that all tests are around.
const T: i64 = 1_800_000_000 * SECOND;

fn pause(start: i64, end: i64) -> AlertPause {
    AlertPause {
        start,
        end,
        reason: "maintenance".to_string(),
    }
}

fn revision(store: &Store) -> AlertSettingRevision {
    store.alert_pauses_map().get("h", 0).unwrap().revision
}

fn set(store: &Store, start: i64, end: i64) -> Result<AlertSettingRevision> {
    let table = store.alert_pauses_map();
    table.set("h", &pause(start, end), revision(store))
}

fn end_early(store: &Store, time: i64) -> Result<AlertSettingRevision> {
    store
        .alert_pauses_map()
        .end_early("h", time, revision(store))
}

fn remove(store: &Store, time: i64) {
    store.monitored_hosts_map().remove_host("h", time).unwrap();
}

/// The periods of the host, all of the kind of a pause.
fn periods(store: &Store) -> Vec<(i64, i64)> {
    let table = store.excluded_periods_map();
    let periods = table.of_host("h", &(i64::MIN..i64::MAX)).unwrap();
    periods
        .into_iter()
        .map(|period| {
            assert_eq!(period.cause, ExclusionCause::AlertsPaused);
            (period.start, period.end.unwrap())
        })
        .collect()
}

#[test]
fn a_pause_reads_back_until_it_is_replaced() {
    let mut test = TestStore::new();
    let table = test.store().alert_pauses_map();
    let none = table.get("h", T).unwrap();
    assert_eq!(
        (none.value, none.revision),
        (None, AlertSettingRevision::default())
    );
    assert_eq!(table.list(T).unwrap(), Vec::new());

    let set_at = set(test.store(), T, T + 10).unwrap();
    test.reopen();
    let table = test.store().alert_pauses_map();
    // The end passes without a change of the revision.
    for (now, active) in [
        (T - 1, false),
        (T, true),
        (T + 9, true),
        (T + 10, false),
        (T + MAX_ALERT_PAUSE, false),
    ] {
        let expected = AlertSetting {
            value: AlertPauseState {
                pause: pause(T, T + 10),
                active,
            },
            revision: set_at,
        };
        assert_eq!(
            table.list(now).unwrap(),
            [("h".to_string(), expected.clone())]
        );
        let read = table.get("h", now).unwrap();
        assert_eq!((read.value, read.revision), (Some(expected.value), set_at));
        assert_eq!(table.get("h.b", now).unwrap().value, None);
    }
    set(test.store(), T + 20, T + 30).unwrap();
    let read = table.get("h", T + 20).unwrap().value.unwrap();
    assert_eq!(read.pause, pause(T + 20, T + 30));
    assert!(read.active);
    assert_eq!(periods(test.store()), [(T, T + 10), (T + 20, T + 30)]);
}

#[test]
fn a_pause_that_is_too_long_ends_before_its_start_or_has_no_reason_is_refused() {
    let test = TestStore::new();
    let no_reason = |reason: &str| AlertPause {
        reason: reason.to_string(),
        ..pause(T, T + 1)
    };
    for (pause, expected) in [
        (pause(T, T + MAX_ALERT_PAUSE + 1), AlertPauseError::TooLong),
        (pause(i64::MIN, i64::MAX), AlertPauseError::TooLong),
        (pause(T, T), AlertPauseError::EndNotAfterStart),
        (pause(T, T - 1), AlertPauseError::EndNotAfterStart),
        (no_reason(""), AlertPauseError::NoReason),
        (no_reason(" \n"), AlertPauseError::NoReason),
    ] {
        test.assert_refused(&expected, |store| {
            store.alert_pauses_map().set("h", &pause, revision(store))
        });
    }
    test.assert_refused(&AlertPauseError::NotPaused, |store| end_early(store, T));
    assert_eq!(MAX_ALERT_PAUSE, 86_400 * SECOND);
    set(test.store(), T, T + MAX_ALERT_PAUSE).unwrap();
    set(test.store(), T, T + 1).unwrap();
}

#[test]
fn a_pause_that_was_ended_early_stays_readable_if_it_was_in_effect() {
    let test = TestStore::new();
    let store = test.store();
    let table = store.alert_pauses_map();
    set(store, T, T + 10).unwrap();
    end_early(store, T + 4).unwrap();
    let read = table.get("h", T + 4).unwrap().value.unwrap();
    assert_eq!((read.pause, read.active), (pause(T, T + 4), false));
    assert_eq!(periods(store), [(T, T + 4)]);

    // It is over, so another end changes nothing but the revision.
    let before = revision(store);
    end_early(store, T + 7).unwrap();
    assert_ne!(revision(store), before);
    let read = table.get("h", T + 4).unwrap().value.unwrap();
    assert_eq!(read.pause, pause(T, T + 4));
    assert_eq!(periods(store), [(T, T + 4)]);

    // One that has not started.
    set(store, T + 20, T + 30).unwrap();
    end_early(store, T + 20).unwrap();
    assert_eq!(table.get("h", T + 20).unwrap().value, None);
    assert_eq!(periods(store), [(T, T + 4)]);
}

/// A pause is set, ended early, set again, replaced and removed with its host, all
/// within one minute.
#[test]
fn the_periods_of_pauses_in_one_minute() {
    let mut test = TestStore::new();
    let store = test.store();
    let at = |second: i64| T + second * SECOND;
    set(store, at(0), at(3_600)).unwrap();
    end_early(store, at(10)).unwrap();
    set(store, at(20), at(3_600)).unwrap();
    set(store, at(30), at(7_200)).unwrap();
    assert_eq!(
        periods(store),
        [(at(0), at(10)), (at(20), at(30)), (at(30), at(7_200)),]
    );
    remove(store, at(40));
    let expected = [(at(0), at(10)), (at(20), at(30)), (at(30), at(40))];
    assert_eq!(periods(store), expected);
    remove(store, at(35));
    assert_eq!(periods(store), expected);
    test.reopen();
    assert_eq!(periods(test.store()), expected);
    let none = test
        .store()
        .excluded_periods_map()
        .not_over(at(40))
        .unwrap();
    assert_eq!(none, Vec::new());
}

#[test]
fn a_pause_that_has_passed_keeps_its_period() {
    let test = TestStore::new();
    let store = test.store();
    set(store, T, T + 10).unwrap();
    set(store, T + 50, T + 60).unwrap();
    assert_eq!(periods(store), [(T, T + 10), (T + 50, T + 60)]);
    remove(store, T + 70);
    assert_eq!(periods(store), [(T, T + 10), (T + 50, T + 60)]);
    // One that lies ahead is never in effect if it is replaced or its host removed.
    set(store, T + 100, T + 110).unwrap();
    set(store, T + 90, T + 95).unwrap();
    remove(store, T + 80);
    assert_eq!(periods(store), [(T, T + 10), (T + 50, T + 60)]);
}

/// The period of a pause that was deleted by age does not come back.
#[test]
fn a_period_that_was_deleted_stays_deleted() {
    let test = TestStore::new();
    let store = test.store();
    set(store, T, T + 10).unwrap();
    let table = store.excluded_periods_map();
    assert!(table.retention_step(T + 11).unwrap());
    end_early(store, T + 5).unwrap();
    assert_eq!(periods(store), []);
}

#[test]
fn a_write_on_an_old_revision_is_refused_and_leaves_the_periods() {
    let test = TestStore::new();
    let store = test.store();
    let mut revisions = vec![revision(store)];
    let assert_old_refused = |revisions: &[AlertSettingRevision]| {
        let current = revision(store);
        assert_eq!(revisions.last(), Some(&current));
        for old in &revisions[..revisions.len() - 1] {
            // Also one that is wrong in another way.
            for new in [pause(T + 5, T + 50), pause(T, T)] {
                test.assert_refused(&AlertSettingChanged { current }, |store| {
                    store.alert_pauses_map().set("h", &new, *old)
                });
            }
            test.assert_refused(&AlertSettingChanged { current }, |store| {
                store.alert_pauses_map().end_early("h", T + 1, *old)
            });
        }
    };
    for _ in 0..2 {
        revisions.push(set(store, T, T + 10).unwrap());
        assert_old_refused(&revisions);
        // Another administrator replaces it before it is ended early.
        revisions.push(set(store, T + 2, T + 12).unwrap());
        assert_old_refused(&revisions);
        revisions.push(end_early(store, T + 2).unwrap());
        assert_old_refused(&revisions);
        revisions.push(set(store, T, T + 10).unwrap());
        // The host is removed with a pause, and then without one.
        for _ in 0..2 {
            remove(store, T + 3);
            revisions.push(revision(store));
            assert_old_refused(&revisions);
        }
    }
    let unique: BTreeSet<_> = revisions.iter().map(ToString::to_string).collect();
    assert_eq!(unique.len(), revisions.len());

    hook::before_next_commit(|db| {
        let hosts = MonitoredHostTable::open(db).unwrap();
        hosts.remove_host("h", T).unwrap();
    });
    let before = periods(store);
    let error = set(store, T + 100, T + 110).unwrap_err();
    hook::assert_ran();
    assert!(error.is::<AlertSettingChanged>(), "{error}");
    assert_eq!(periods(store), before);
}

#[test]
fn one_of_two_writes_on_a_revision_succeeds() {
    let test = TestStore::new();
    let store = test.store();
    let table = store.alert_pauses_map();
    for round in 0..20 {
        let start = T + round * 100;
        let based_on = revision(store);
        let write = |end| {
            Box::new(move || {
                let table = store.alert_pauses_map();
                table.set("h", &pause(start, end), based_on)
            }) as Box<dyn FnOnce() -> Result<AlertSettingRevision> + Send>
        };
        let (current, refused): (_, AlertSettingChanged) =
            one_succeeded(race([write(start + 10), write(start + 20)]));
        assert_eq!(refused, AlertSettingChanged { current });
        let AlertSetting { value, revision } = table.get("h", start).unwrap();
        assert_eq!(revision, current);
        let stored = value.unwrap().pause;
        assert_eq!(periods(store).last(), Some(&(stored.start, stored.end)));
        assert_eq!(periods(store).len(), usize::try_from(round).unwrap() + 1);
    }
}

/// Random changes, each at any time around the others, against a plain list of
/// what the documentation says of each pause.
#[test]
fn the_periods_cover_when_a_pause_was_in_effect() {
    for _ in 0..30 {
        let test = TestStore::new();
        let store = test.store();
        let mut effective: Vec<(i64, i64)> = Vec::new();
        // The place in the list of the pause that the host has.
        let mut current: Option<usize> = None;
        for _ in 0..25 {
            let time = T + i64::from(rand::random::<u8>() % 40);
            let length = i64::from(rand::random::<u8>() % 20);
            match rand::random::<u8>() % 5 {
                0 => {
                    let result = end_early(store, time);
                    assert_eq!(result.is_ok(), current.is_some());
                }
                1 => remove(store, time),
                2 => {
                    // A refused change.
                    let wrong = if length % 2 == 0 {
                        set(store, time, time)
                    } else {
                        let stale = "0123456789abcdef0123456789abcdef".parse().unwrap();
                        let table = store.alert_pauses_map();
                        table.set("h", &pause(time, time + 1), stale)
                    };
                    wrong.unwrap_err();
                    continue;
                }
                _ => {
                    if length == 0 {
                        continue;
                    }
                    set(store, time, time + length).unwrap();
                    if let Some(of) = current {
                        effective[of].1 = effective[of].1.min(time);
                    }
                    effective.push((time, time + length));
                    current = Some(effective.len() - 1);
                    assert_covered(store, &effective);
                    continue;
                }
            }
            if let Some(of) = current {
                effective[of].1 = effective[of].1.min(time);
            }
            let is_stored = store.alert_pauses_map().get("h", 0).unwrap().value;
            if is_stored.is_none() {
                current = None;
            }
            assert_covered(store, &effective);
        }
    }
}

fn assert_covered(store: &Store, effective: &[(i64, i64)]) {
    let mut expected: Vec<_> = effective
        .iter()
        .copied()
        .filter(|(start, end)| end > start)
        .collect();
    expected.sort_unstable();
    assert_eq!(periods(store), expected);
}
