//! Tests of the evaluation: baselines, new and ended matches, failures and
//! races, merges, the reads, deletion and restore.

use std::sync::mpsc;

use anyhow::bail;

use super::*;
use crate::{DaiCheckEvaluation, DaiCheckMatch, DaiFeedDevice, DaiPage};

const CRITICAL: Check = Check::CriticalWithoutOwner;
/// The learning period: 7 days.
const LEARNING: i64 = 7 * DAY;

/// Returns a fixture as [`checked`] whose checks were evaluated at `NOW - 1`
/// with no device there.
fn evaluated() -> Fixture {
    let f = checked();
    f.evaluate_checks(NOW - 1);
    f
}

fn set_owner(store: &Store, device: Uuid, owner: &str) {
    let version = store.dai_device(CUSTOMER, device, NOW).unwrap().unwrap();
    let edit = DaiDeviceContextEdit {
        owner: if owner.is_empty() {
            DaiValueChange::Clear
        } else {
            DaiValueChange::Set(owner.to_string())
        },
        ..DaiDeviceContextEdit::default()
    };
    store
        .set_dai_device_context(CUSTOMER, device, version.version, &edit)
        .unwrap();
}

fn merge(store: &Store, survivor: Uuid, others: &[Uuid]) {
    store
        .merge_dai_devices(CUSTOMER, survivor, others, &DaiDeviceContextEdit::default())
        .unwrap();
}

/// Has the next evaluation call `act` with the store at `point`.
fn at(f: &Fixture, point: CheckPoint, act: impl FnOnce(&Store) + 'static) {
    let store = Rc::clone(&f.store);
    set_check_hook(
        point,
        Box::new(move |_| {
            act(&store);
            Ok(())
        }),
    );
}

/// Has the next evaluation fail at `point`.
fn fail_at(point: CheckPoint) {
    set_check_hook(point, Box::new(|_| bail!("stopped")));
}

impl Fixture {
    /// Returns the first match time of each device that matches `check`.
    fn times(&self, check: Check) -> Vec<(Uuid, i64)> {
        self.stored_matches(check)
            .into_iter()
            .map(|(device, row)| (device, row.first_matched_at))
            .collect()
    }

    fn page_of(
        &self,
        check: Check,
        from: Option<DaiCheckMatchKey>,
        direction: DaiPageDirection,
        limit: usize,
    ) -> DaiPage<DaiCheckMatch> {
        let request = DaiPageRequest {
            from,
            direction,
            limit,
        };
        self.store
            .dai_check_matches(CUSTOMER, check, &request, NOW)
            .unwrap()
    }

    fn filtered_by(&self, filter: &DaiDeviceFilter) -> Vec<Uuid> {
        let all = DaiPageRequest {
            from: None,
            direction: DaiPageDirection::Forward,
            limit: 1_000,
        };
        self.store
            .dai_devices(CUSTOMER, filter, &all, NOW)
            .unwrap()
            .rows
            .into_iter()
            .map(|row| row.device)
            .collect()
    }
}

// ---- Baselines and new matches ----

#[test]
fn a_first_evaluation_is_a_baseline_and_later_ones_report_new_devices() {
    let f = checked();
    let devices = f.add_critical([1, 2]);
    f.evaluate_checks(NOW);
    assert_eq!(f.times(CRITICAL), [(devices[0], NOW), (devices[1], NOW)]);
    assert_eq!(f.reported(), []);
    let new = f.add_critical([3])[0];
    f.evaluate_checks(NOW + 1);
    assert_eq!(f.reported(), [(CRITICAL, new)]);
    let row = &f.feed_of(CUSTOMER)[0].1;
    assert_eq!((row.recorded_at, row.observed_at), (NOW + 1, NOW + 1));
    assert_eq!(f.times(CRITICAL).last(), Some(&(new, NOW + 1)));
    // Nothing is new after that.
    let rows = f.rows(MATCHES);
    f.evaluate_checks(NOW + 2);
    assert_eq!(f.rows(MATCHES), rows);
    assert_eq!(f.reported().len(), 1);
    assert_eq!(
        f.evaluation(CRITICAL),
        DaiCheckEvaluation {
            evaluated_at: NOW + 2,
            matches: 3,
            not_judged: BTreeMap::new(),
        }
    );
}

#[test]
fn a_changed_check_alone_is_a_baseline_again() {
    let f = evaluated();
    configure(&f.store, |c| c.eol_os.grade_floor = DaiGradeFloor::High).unwrap();
    let device = f.add_critical([1])[0];
    f.classify_as(device, system("Windows 7", ""));
    f.input(device, Input::Ssdp("Windows 7//high"), NOW);
    f.evaluate_checks(NOW);
    assert_eq!(f.matching(Check::EolOs), [device]);
    assert_eq!(f.matching(CRITICAL), [device]);
    assert_eq!(f.reported(), [(CRITICAL, device)]);
    // A save that changes nothing makes none.
    configure(&f.store, |_| {}).unwrap();
    let new = f.add(2, |_| {});
    f.classify_as(new, system("Windows 7", ""));
    f.input(new, Input::Ssdp("Windows 7//high"), NOW);
    f.evaluate_checks(NOW + 1);
    assert_eq!(f.reported(), [(CRITICAL, device), (Check::EolOs, new)]);
}

#[test]
fn every_evaluation_of_the_learning_period_is_a_baseline() {
    let f = evaluated();
    enable(&f.store, NOW);
    let end = NOW + LEARNING;
    let devices = f.add_critical([1]);
    f.evaluate_checks(end - 1);
    assert_eq!(f.times(CRITICAL), [(devices[0], end - 1)]);
    assert_eq!(f.reported(), []);
    let new = f.add_critical([2])[0];
    f.evaluate_checks(end);
    assert_eq!(f.reported(), [(CRITICAL, new)]);
}

#[test]
fn a_match_that_ends_and_comes_back_is_reported_again() {
    let f = evaluated();
    let device = f.add_critical([1])[0];
    f.evaluate_checks(NOW);
    f.alter(device, |row| row.owner = Some("Kim".to_string()));
    f.evaluate_checks(NOW + 1);
    assert_eq!(f.rows(MATCHES), []);
    assert_eq!(f.reported(), [(CRITICAL, device)]);
    f.alter(device, |row| row.owner = None);
    f.evaluate_checks(NOW + 2);
    assert_eq!(f.times(CRITICAL), [(device, NOW + 2)]);
    assert_eq!(f.reported(), [(CRITICAL, device); 2]);
}

#[test]
fn nothing_happens_with_device_identification_off() {
    let f = evaluated();
    f.add_critical([1]);
    switch(&f.store, false, NOW);
    let state = f.rows(STATE);
    f.evaluate_checks(NOW);
    assert_eq!((f.rows(STATE), f.rows(MATCHES)), (state, vec![]));
    // Nor for a customer without settings.
    f.store.evaluate_dai_checks(OTHER, NOW).unwrap();
    assert_eq!(f.rows_of(STATE, OTHER), []);
}

// ---- Failures ----

#[test]
fn an_evaluation_that_stopped_halfway_is_completed_by_the_next() {
    let f = evaluated();
    let devices = f.add_critical(1..=250);
    let state = f.rows(STATE);
    fail_at(CheckPoint::Written);
    f.store.evaluate_dai_checks(CUSTOMER, NOW).unwrap_err();
    // One transaction wrote 100 devices, and the state is the old one.
    assert_eq!(f.count(MATCHES), 100);
    assert_eq!(f.reported().len(), 100);
    assert_eq!(f.evaluation(CRITICAL).evaluated_at, NOW - 1);
    assert_eq!(f.rows(STATE).len(), state.len());
    f.evaluate_checks(NOW + 1);
    assert_eq!(f.matching(CRITICAL), devices);
    let mut reported: Vec<_> = f.reported().into_iter().map(|(_, d)| d).collect();
    reported.sort_unstable();
    assert_eq!(reported, devices);
    // More than 100 matches also end at once.
    configure(&f.store, |c| c.critical_without_owner.enabled = false).unwrap();
    f.evaluate_checks(NOW + 2);
    assert_eq!(f.rows(MATCHES), []);
}

#[test]
fn a_baseline_that_stopped_halfway_is_one_again() {
    let f = checked();
    f.add_critical(1..=150);
    fail_at(CheckPoint::Written);
    f.store.evaluate_dai_checks(CUSTOMER, NOW).unwrap_err();
    assert_eq!(f.count(MATCHES), 100);
    f.evaluate_checks(NOW + 1);
    assert_eq!(f.count(MATCHES), 150);
    assert_eq!(f.reported(), []);
}

#[test]
fn a_learning_baseline_that_stopped_halfway_is_one_after_the_period() {
    let f = evaluated();
    enable(&f.store, NOW);
    f.add_critical(1..=150);
    let end = NOW + LEARNING;
    fail_at(CheckPoint::Written);
    f.store.evaluate_dai_checks(CUSTOMER, end - 1).unwrap_err();
    assert_eq!(f.count(MATCHES), 100);
    // What the last finished evaluation found still reads as it was.
    let status = &f.store.dai_checks(CUSTOMER, NOW).unwrap().statuses[2];
    assert_eq!(
        status.last_evaluation.as_ref().unwrap().evaluated_at,
        NOW - 1
    );
    f.evaluate_checks(end);
    assert_eq!(f.count(MATCHES), 150);
    assert_eq!(f.reported(), []);
}

#[test]
fn a_learning_baseline_that_stopped_after_ending_matches_is_one_again() {
    let f = evaluated();
    let ended = f.add_critical(1..=100);
    f.evaluate_checks(NOW);
    f.clear_feed();
    enable(&f.store, NOW);
    for device in ended {
        f.alter(device, |row| row.owner = Some("Kim".to_string()));
    }
    let new = f.add_critical(101..=150);
    let end = NOW + LEARNING;
    // The first transaction only deletes matches.
    fail_at(CheckPoint::Written);
    f.store.evaluate_dai_checks(CUSTOMER, end - 1).unwrap_err();
    assert_eq!(f.rows(MATCHES), []);
    f.evaluate_checks(end);
    assert_eq!(f.matching(CRITICAL), new);
    assert_eq!(f.reported(), []);
}

#[test]
fn a_learning_baseline_that_stopped_between_two_checks_is_one_of_both_again() {
    let f = evaluated();
    enable(&f.store, NOW);
    let device = f.add_critical([1])[0];
    let end = NOW + LEARNING;
    // `eol_os` is evaluated and nothing is written for the others yet.
    fail_at(CheckPoint::StateWritten);
    f.store.evaluate_dai_checks(CUSTOMER, end - 1).unwrap_err();
    assert_eq!(f.rows(MATCHES), []);
    let evaluated_at = |check| f.evaluation(check).evaluated_at;
    assert_eq!(
        (evaluated_at(Check::EolOs), evaluated_at(CRITICAL)),
        (end - 1, NOW - 1)
    );
    f.evaluate_checks(end);
    assert_eq!(f.times(CRITICAL), [(device, end)]);
    assert_eq!(f.reported(), []);
    // The finished evaluation ends it.
    let new = f.add_critical([2])[0];
    f.evaluate_checks(end + 1);
    assert_eq!(f.reported(), [(CRITICAL, new)]);
}

// ---- Races ----

#[test]
fn a_baseline_that_failed_stays_unfinished_when_an_older_one_finishes() {
    // In a learning period, and for a check that was never evaluated.
    for learning in [true, false] {
        let f = if learning { evaluated() } else { checked() };
        let end = NOW + LEARNING;
        if learning {
            enable(&f.store, NOW);
        }
        let devices = f.add_critical(1..=150);
        for device in &devices {
            f.alter(*device, |row| row.owner = Some("Kim".to_string()));
        }
        // The first evaluation has its snapshot when the devices lose their
        // owner, and finishes after the second has failed.
        let changed = devices.clone();
        at(&f, CheckPoint::Begun, move |store| {
            for device in changed {
                set_owner(store, device, "");
            }
            fail_at(CheckPoint::Written);
            store.evaluate_dai_checks(CUSTOMER, end - 1).unwrap_err();
        });
        f.evaluate_checks(end - 2);
        assert_eq!(f.count(MATCHES), 100);
        assert_eq!(f.evaluation(CRITICAL).evaluated_at, end - 2);
        f.evaluate_checks(end);
        assert_eq!(f.matching(CRITICAL), devices);
        assert_eq!(f.reported(), [], "{learning}");
        // That one makes up for the failed one.
        let new = f.add_critical([151])[0];
        f.evaluate_checks(end + 1);
        assert_eq!(f.reported(), [(CRITICAL, new)]);
    }
}

/// Sets, or with an empty `owner` clears, the owner of each of `devices`.
fn set_owners(store: &Store, devices: &[Uuid], owner: &str) {
    for &device in devices {
        set_owner(store, device, owner);
    }
}

#[test]
fn a_baseline_another_one_finished_starts_over() {
    // In a learning period, and for a check that was never evaluated.
    for learning in [true, false] {
        let f = if learning { evaluated() } else { checked() };
        let end = NOW + LEARNING;
        if learning {
            enable(&f.store, NOW);
        }
        let devices = f.add_critical(1..=150);
        // The second evaluation sees the mark of the first and no match, and
        // the devices match again when the first goes on, which then fails.
        let changed = devices.clone();
        at(&f, CheckPoint::Marked, move |store| {
            set_owners(store, &changed, "Kim");
            store.evaluate_dai_checks(CUSTOMER, end - 1).unwrap();
            set_owners(store, &changed, "");
            fail_at(CheckPoint::Written);
        });
        f.store.evaluate_dai_checks(CUSTOMER, end - 2).unwrap_err();
        assert_eq!(f.count(MATCHES), 100);
        f.evaluate_checks(end);
        assert_eq!(f.matching(CRITICAL), devices);
        // The first starts over: in the learning period as a baseline, and
        // otherwise as one that reports what is new since the second.
        let mut reported: Vec<_> = f.reported().into_iter().map(|(_, d)| d).collect();
        reported.sort_unstable();
        let expected = if learning { vec![] } else { devices };
        assert_eq!(reported, expected, "{learning}");
    }
}

#[test]
fn a_baseline_that_wrote_since_the_snapshot_of_another_stays_unfinished() {
    // The first evaluation fails before the second finishes, or goes on after.
    for fails in [true, false] {
        let f = checked();
        let devices = f.add_critical(1..=150);
        let (marked, is_marked) = mpsc::channel();
        let (go_on, may_go_on) = mpsc::channel();
        let (written, is_written) = mpsc::channel();
        let (end, may_end) = mpsc::channel::<()>();
        let store: &Store = &f.store;
        std::thread::scope(|scope| {
            let first = scope.spawn(move || {
                set_check_hook(
                    CheckPoint::Marked,
                    Box::new(move |_| {
                        marked.send(())?;
                        Ok(may_go_on.recv()?)
                    }),
                );
                set_check_hook(
                    CheckPoint::Written,
                    Box::new(move |_| {
                        written.send(())?;
                        may_end.recv()?;
                        if fails {
                            bail!("stopped");
                        }
                        Ok(())
                    }),
                );
                store.evaluate_dai_checks(CUSTOMER, NOW)
            });
            is_marked.recv().unwrap();
            set_owners(store, &devices, "Kim");
            // The snapshot of the second has the mark of the first and no
            // device that matches; then the first writes 100 matches.
            let (changed, at_once) = (devices.clone(), end.clone());
            at(&f, CheckPoint::Begun, move |store| {
                set_owners(store, &changed, "");
                go_on.send(()).unwrap();
                is_written.recv().unwrap();
                if fails {
                    at_once.send(()).unwrap();
                }
            });
            f.evaluate_checks(NOW + 1);
            assert_eq!(f.count(MATCHES), 100);
            if !fails {
                end.send(()).unwrap();
            }
            assert_eq!(first.join().unwrap().is_err(), fails);
        });
        assert_eq!(f.count(MATCHES), if fails { 100 } else { 150 });
        f.evaluate_checks(NOW + 2);
        assert_eq!(f.matching(CRITICAL), devices);
        assert_eq!(f.reported(), [], "{fails}");
        let new = f.add_critical([151])[0];
        f.evaluate_checks(NOW + 3);
        assert_eq!(f.reported(), [(CRITICAL, new)]);
    }
}

#[test]
fn an_evaluation_whose_check_became_a_baseline_starts_over_as_one() {
    let f = evaluated();
    enable(&f.store, NOW);
    let end = NOW + LEARNING;
    let devices = f.add_critical(1..=150);
    // The evaluation is past the learning period, and one that is not marks
    // the check and fails before the first writes.
    at(&f, CheckPoint::Marked, move |store| {
        fail_at(CheckPoint::Marked);
        store.evaluate_dai_checks(CUSTOMER, end - 1).unwrap_err();
        fail_at(CheckPoint::Written);
    });
    f.store.evaluate_dai_checks(CUSTOMER, end).unwrap_err();
    assert_eq!(f.count(MATCHES), 100);
    // Its own mark is there beside that of the other.
    assert_eq!(f.check_state(CRITICAL).unwrap().unfinished.len(), 2);
    f.evaluate_checks(end + 1);
    assert_eq!(f.matching(CRITICAL), devices);
    assert_eq!(f.reported(), []);
    assert_eq!(f.check_state(CRITICAL).unwrap().unfinished, BTreeMap::new());
}

#[test]
fn a_baseline_is_finished_by_the_later_of_two_at_once() {
    let f = checked();
    let devices = f.add_critical([1, 2]);
    at(&f, CheckPoint::Written, |store| {
        store.evaluate_dai_checks(CUSTOMER, NOW + 1).unwrap();
    });
    f.evaluate_checks(NOW);
    assert_eq!(f.matching(CRITICAL), devices);
    let new = f.add_critical([3])[0];
    f.evaluate_checks(NOW + 2);
    assert_eq!(f.reported(), [(CRITICAL, new)]);
}

#[test]
fn a_check_cleared_during_an_evaluation_starts_over() {
    // While the evaluation writes, and before it marks its baselines.
    for (point, learning) in [(CheckPoint::Written, false), (CheckPoint::Begun, true)] {
        let f = evaluated();
        let check = Check::EolOs;
        let device = f.add(1, |_| {});
        f.classify_as(device, system("Windows 7", ""));
        f.input(device, Input::Ssdp("Windows 7//high"), NOW);
        let end = NOW + LEARNING;
        if learning {
            enable(&f.store, NOW);
            f.evaluate_checks(NOW);
        }
        at(&f, point, move |store| {
            apply_pack(store, "20261219.1", |pack| pack.eol.clear());
            store.evaluate_dai_checks(CUSTOMER, end - 1).unwrap();
            apply_pack(store, "20261220.1", eol_pack);
        });
        f.evaluate_checks(end - 2);
        // It found the check cleared and is the baseline that follows.
        assert_eq!(f.times(check), [(device, end - 2)], "{point:?}");
        let state = f.check_state(check).unwrap();
        assert_eq!(state.baseline, Some(0));
        assert_eq!(state.evaluation.unwrap().matches, 1);
        let reported = if learning {
            vec![]
        } else {
            vec![(check, device)]
        };
        assert_eq!(f.reported(), reported, "{point:?}");
        f.evaluate_checks(end);
        assert_eq!(f.times(check), [(device, end - 2)], "{point:?}");
        assert_eq!(f.reported(), reported, "{point:?}");
    }
}

#[test]
fn an_unfinished_first_evaluation_reads_as_none() {
    let f = checked();
    f.add_critical([1]);
    fail_at(CheckPoint::Written);
    f.store.evaluate_dai_checks(CUSTOMER, NOW).unwrap_err();
    assert!(f.check_state(CRITICAL).is_some());
    let status = &f.store.dai_checks(CUSTOMER, NOW).unwrap().statuses[2];
    assert_eq!(status.last_evaluation, None);
}

#[test]
fn two_evaluations_at_once_write_and_report_each_match_once() {
    for point in [CheckPoint::Begun, CheckPoint::Committing] {
        let f = evaluated();
        let device = f.add_critical([1])[0];
        at(&f, point, |store| {
            store.evaluate_dai_checks(CUSTOMER, NOW + 5).unwrap();
        });
        f.evaluate_checks(NOW);
        assert_eq!(f.times(CRITICAL), [(device, NOW + 5)]);
        assert_eq!(f.reported(), [(CRITICAL, device)]);
    }
}

#[test]
fn settings_saved_during_an_evaluation_take_effect_in_it() {
    let points = [
        CheckPoint::Begun,
        CheckPoint::Committing,
        CheckPoint::Written,
        CheckPoint::StateWritten,
    ];
    for point in points {
        let f = evaluated();
        let device = f.add_critical([1])[0];
        // A name the new floor makes absent.
        let name = Values {
            name: Some(("Windows 7", MEDIUM)),
            ..Values::default()
        };
        f.classify_as(device, name);
        f.input(device, Input::Ssdp("Windows 7//medium"), NOW);
        at(&f, point, |store| {
            configure(store, |c| {
                c.critical_without_owner.enabled = false;
                c.eol_os.grade_floor = DaiGradeFloor::High;
            })
            .unwrap();
        });
        f.evaluate_checks(NOW);
        assert_eq!(f.rows(MATCHES), [], "{point:?}");
        assert_eq!(f.check_state(CRITICAL), None);
        let state = f.check_state(Check::EolOs).unwrap();
        assert_eq!(state.baseline, Some(1));
        assert_eq!(
            f.evaluation(Check::EolOs).not_judged,
            BTreeMap::from([(NotJudged::OsUnknown, 1)])
        );
    }
}

#[test]
fn settings_saved_after_the_last_state_take_effect_too() {
    let f = evaluated();
    let site = f.first_site();
    configure(&f.store, |c| {
        c.mobile_in_server_range.enabled = true;
        c.mobile_in_server_range.ranges = vec![range(&site, "10.0.0.0/24")];
    })
    .unwrap();
    f.add_critical([1]);
    // The states of `eol_os` and `critical_without_owner` come first.
    for _ in 0..2 {
        at(&f, CheckPoint::StateWritten, |_| {});
    }
    at(&f, CheckPoint::StateWritten, |store| {
        let statuses = store.dai_checks(CUSTOMER, NOW).unwrap().statuses;
        assert!(statuses[3].last_evaluation.is_some());
        configure(store, |c| c.critical_without_owner.enabled = false).unwrap();
    });
    f.evaluate_checks(NOW);
    assert_eq!((f.rows(MATCHES), f.check_state(CRITICAL)), (vec![], None));
}

#[test]
fn turning_a_check_on_during_an_evaluation_starts_it_as_a_baseline() {
    let f = evaluated();
    configure(&f.store, |c| c.critical_without_owner.enabled = false).unwrap();
    f.evaluate_checks(NOW);
    let device = f.add_critical([1])[0];
    // Even one after its last write.
    at(&f, CheckPoint::StateWritten, |store| {
        configure(store, |c| c.critical_without_owner.enabled = true).unwrap();
    });
    f.evaluate_checks(NOW + 1);
    assert_eq!(f.times(CRITICAL), [(device, NOW + 1)]);
    assert_eq!(f.reported(), []);
}

#[test]
fn a_changed_owner_is_judged_before_anything_is_written() {
    for point in [CheckPoint::Begun, CheckPoint::Committing] {
        let f = evaluated();
        let devices = f.add_critical([1, 2]);
        let first = devices[0];
        at(&f, point, move |store| set_owner(store, first, "Kim"));
        f.evaluate_checks(NOW);
        assert_eq!(f.matching(CRITICAL), [devices[1]]);
        assert_eq!(f.reported(), [(CRITICAL, devices[1])]);
        assert_eq!(f.evaluation(CRITICAL).matches, 1);
        // And the other way round: a match about to end holds again.
        f.alter(devices[1], |row| row.owner = Some("Lee".to_string()));
        let second = devices[1];
        at(&f, point, move |store| set_owner(store, second, ""));
        f.evaluate_checks(NOW + 1);
        assert_eq!(f.times(CRITICAL), [(devices[1], NOW)]);
        assert_eq!(f.reported().len(), 1);
    }
}

#[test]
fn identification_turned_off_during_an_evaluation_stops_it() {
    for point in [CheckPoint::Begun, CheckPoint::Committing] {
        let f = evaluated();
        f.add_critical([1]);
        let state = f.check_state(CRITICAL);
        at(&f, point, |store| switch(store, false, NOW));
        f.evaluate_checks(NOW);
        assert_eq!((f.rows(MATCHES), f.check_state(CRITICAL)), (vec![], state));
        assert_eq!(f.reported(), []);
        // Off and on again starts it over, in a new learning period.
        switch(&f.store, true, NOW - LEARNING);
        at(&f, point, |store| enable(store, NOW - LEARNING + 1));
        f.evaluate_checks(NOW);
        assert_eq!(f.count(MATCHES), 1);
        assert_eq!(f.reported(), []);
    }
}

#[test]
fn a_merge_during_an_evaluation_leaves_one_match() {
    for point in [
        CheckPoint::Begun,
        CheckPoint::Committing,
        CheckPoint::Written,
    ] {
        // Two new matches, of which one device is merged into the other.
        let f = evaluated();
        let devices = f.add_critical([1, 2]);
        let (survivor, absorbed) = (devices[1], devices[0]);
        at(&f, point, move |store| merge(store, survivor, &[absorbed]));
        f.evaluate_checks(NOW);
        assert_eq!(f.times(CRITICAL), [(survivor, NOW)], "{point:?}");
        assert_eq!(f.evaluation(CRITICAL).matches, 1);
        let reported = f.reported();
        assert!(reported.contains(&(CRITICAL, survivor)));
        assert_eq!(
            reported.len(),
            if point == CheckPoint::Written { 2 } else { 1 }
        );

        // A device with an older match is merged into one without any.
        let plain = f.add(3, |_| {});
        // Something to write, so that the point is reached.
        f.add_critical([4]);
        at(&f, point, move |store| merge(store, plain, &[survivor]));
        f.evaluate_checks(NOW + 1);
        assert_eq!(f.times(CRITICAL), [(plain, NOW), (uuid(4), NOW + 1)]);
        f.evaluate_checks(NOW + 2);
        assert_eq!(f.times(CRITICAL), [(plain, NOW), (uuid(4), NOW + 1)]);
        assert_eq!(f.reported().len(), reported.len() + 1);
    }
}

#[test]
fn a_merge_while_a_check_is_cleared_leaves_no_match() {
    let f = checked();
    f.add_critical(1..=101);
    f.evaluate_checks(NOW);
    configure(&f.store, |c| c.critical_without_owner.enabled = false).unwrap();
    // The match of the last device moves to one passed already.
    at(&f, CheckPoint::Written, |store| {
        merge(store, uuid(1), &[uuid(101)]);
    });
    f.evaluate_checks(NOW + 1);
    assert_eq!(f.rows(MATCHES), []);
}

#[test]
fn a_deletion_during_an_evaluation_leaves_no_row() {
    for point in [
        CheckPoint::Begun,
        CheckPoint::Committing,
        CheckPoint::Written,
        CheckPoint::StateWritten,
    ] {
        let f = evaluated();
        f.add_critical(1..=150);
        configure(&f.store, |_| {}).unwrap();
        // The same rows of other customers, whose ids are its neighbors.
        for customer in [OTHER, 0x0100, u32::MAX] {
            for family in [SETTINGS, STATE] {
                for (key, value) in f.rows_of(family, CUSTOMER) {
                    let key = [&customer_key(customer), &key[4..]].concat();
                    let db = f.db();
                    db.put_cf(db.cf_handle(family).unwrap(), key, value)
                        .unwrap();
                }
            }
            f.put(
                MATCHES,
                &match_key(customer, CRITICAL, uuid(1)),
                &MatchRow {
                    first_matched_at: 1,
                    reason: DaiCheckReason::CriticalWithoutOwner,
                },
            );
        }
        let others = |family| {
            let mut rows = f.rows(family);
            rows.retain(|(key, _)| !key.starts_with(&customer_key(CUSTOMER)));
            rows
        };
        let families = [SETTINGS, MATCHES, STATE];
        let before = families.map(others);
        at(&f, point, |store| {
            store.delete_dai_customer(CUSTOMER, &[]).unwrap();
        });
        f.evaluate_checks(NOW);
        assert_eq!(families.map(|family| f.rows(family)), before, "{point:?}");
        for family in ["dai change feed", "dai change feed heads"] {
            assert_eq!(f.rows_of(family, CUSTOMER), [], "{point:?}");
        }
        assert!(before.iter().all(|rows| rows.len() >= 3));
    }
}

// ---- Sources ----

#[test]
fn a_check_whose_source_is_gone_starts_over_when_it_is_back() {
    let f = evaluated();
    let check = Check::EolOs;
    let device = f.add(1, |_| {});
    f.classify_as(device, system("Windows 7", ""));
    f.input(device, Input::Ssdp("Windows 7//high"), NOW);
    f.evaluate_checks(NOW);
    assert_eq!(f.reported(), [(check, device)]);
    let status = || f.store.dai_checks(CUSTOMER, NOW).unwrap().statuses[0].clone();
    assert!(status().has_source);

    apply_pack(&f.store, "20261219.1", |pack| pack.eol.clear());
    assert!(!status().has_source);
    // The last evaluation reads as it was until the next one.
    assert!(status().last_evaluation.is_some());
    f.evaluate_checks(NOW + 1);
    assert_eq!((f.matching(check), f.check_state(check)), (vec![], None));
    let gone = status();
    assert!(gone.enabled && !gone.has_source && gone.last_evaluation.is_none());

    apply_pack(&f.store, "20261220.1", eol_pack);
    f.evaluate_checks(NOW + 2);
    assert_eq!(f.times(check), [(device, NOW + 2)]);
    assert_eq!(f.reported().len(), 1);
}

#[test]
fn endpoint_missing_without_recent_reports_has_no_source() {
    let f = evaluated();
    let check = Check::EndpointMissing;
    f.report(ADDR, NOW);
    configure(&f.store, |c| c.endpoint_missing.enabled = true).unwrap();
    let device = f.add(1, |_| {});
    f.classify_as(device, system("Windows 7", ""));
    f.classify_as(
        device,
        Values {
            family: Some((DaiOsFamily::Windows, HIGH)),
            ..Values::default()
        },
    );
    let last = NOW + 30 * DAY;
    f.alter(device, |row| row.last_seen = Some(last));
    f.evaluate_checks(last);
    assert_eq!(f.matching(check), [device]);
    assert!(f.store.dai_checks(CUSTOMER, last).unwrap().statuses[1].has_source);
    assert!(!f.store.dai_checks(CUSTOMER, last + 1).unwrap().statuses[1].has_source);
    f.evaluate_checks(last + 1);
    assert_eq!((f.matching(check), f.check_state(check)), (vec![], None));
}

// ---- Turning off ----

#[test]
fn a_check_that_is_off_is_in_no_read() {
    let f = evaluated();
    let device = f.add_critical([1])[0];
    f.evaluate_checks(NOW);
    let shown = || {
        let filter = DaiDeviceFilter {
            checks: Some(vec![CRITICAL]),
            ..DaiDeviceFilter::default()
        };
        let detail = f.store.dai_device(CUSTOMER, device, NOW).unwrap().unwrap();
        let by_id = f.store.dai_devices_by_id(CUSTOMER, &[device], NOW).unwrap();
        let checks = &by_id[0].1.as_ref().unwrap().checks;
        assert_eq!(*checks, detail.checks);
        let listed = f.filtered_by(&filter).len();
        assert_eq!(listed, checks.len());
        let page = f.page_of(CRITICAL, None, DaiPageDirection::Forward, 10);
        assert_eq!((page.total, page.rows.len()), (listed, listed));
        let status = &f.store.dai_checks(CUSTOMER, NOW).unwrap().statuses[2];
        assert_eq!(status.last_evaluation.is_some(), listed == 1);
        listed == 1
    };
    let turn = |on| configure(&f.store, |c| c.critical_without_owner.enabled = on).unwrap();
    assert!(shown());
    turn(false);
    assert!(!shown());
    // On again before an evaluation: the match keeps its first time.
    turn(true);
    f.evaluate_checks(NOW + 1);
    assert_eq!(f.times(CRITICAL), [(device, NOW)]);
    // On again after one: it starts over.
    turn(false);
    f.evaluate_checks(NOW + 2);
    assert_eq!((f.rows(MATCHES), f.check_state(CRITICAL)), (vec![], None));
    turn(true);
    f.evaluate_checks(NOW + 3);
    assert_eq!(f.times(CRITICAL), [(device, NOW + 3)]);
    assert!(shown());
    // None of it was new but the first match.
    assert_eq!(f.reported(), [(CRITICAL, device)]);
}

// ---- Merges ----

#[test]
fn a_merge_keeps_the_earliest_match_of_each_check() {
    let f = evaluated();
    let devices = f.add_critical([2, 3]);
    f.evaluate_checks(NOW);
    let late = f.add_critical([1, 4]);
    let plain = f.add(5, |_| {});
    f.evaluate_checks(NOW + 1);
    let feed = f.reported();
    // The survivor's is later, then earlier, then there is none.
    merge(&f.store, late[0], &[devices[0]]);
    assert_eq!(
        f.times(CRITICAL),
        [(late[0], NOW), (devices[1], NOW), (late[1], NOW + 1)]
    );
    merge(&f.store, devices[1], &[late[1]]);
    assert_eq!(f.times(CRITICAL), [(late[0], NOW), (devices[1], NOW)]);
    merge(&f.store, plain, &[late[0]]);
    assert_eq!(f.times(CRITICAL), [(devices[1], NOW), (plain, NOW)]);
    // A check that is off is moved too, for when it is on again.
    configure(&f.store, |c| c.critical_without_owner.enabled = false).unwrap();
    merge(&f.store, plain, &[devices[1]]);
    assert_eq!(f.times(CRITICAL), [(plain, NOW)]);
    assert_eq!(f.reported(), feed);
    // The match list follows the survivor.
    configure(&f.store, |c| c.critical_without_owner.enabled = true).unwrap();
    f.evaluate_checks(NOW + 2);
    let page = f.page_of(CRITICAL, None, DaiPageDirection::Forward, 10);
    assert_eq!(page.rows[0].device.device, plain);
}

// ---- Reads ----

#[test]
fn matches_are_paged_latest_first_and_then_by_device() {
    let f = evaluated();
    f.add_critical([5, 3]);
    f.evaluate_checks(NOW);
    let site = f.first_site();
    f.add_critical([4, 1]);
    f.bind_on(uuid(1), &site, ADDR, NOON, None);
    f.alter(uuid(1), |row| {
        row.names = vec![DeviceName {
            value: "printer".to_string(),
            source: NameSource::Dhcp,
            last_seen: NOON,
        }];
    });
    f.evaluate_checks(NOW + 1);
    let keys = |page: &DaiPage<DaiCheckMatch>| -> Vec<(i64, Uuid)> {
        let key = |row: &DaiCheckMatch| (row.first_matched_at - NOW, row.device.device);
        page.rows.iter().map(key).collect()
    };
    let order = [(1, uuid(1)), (1, uuid(4)), (0, uuid(3)), (0, uuid(5))];
    let (forward, backward) = (DaiPageDirection::Forward, DaiPageDirection::Backward);
    let first = f.page_of(CRITICAL, None, forward, 1);
    assert_eq!((keys(&first), first.has_more), (order[..1].to_vec(), true));
    assert_eq!(first.total, 4);
    assert_eq!(
        first.rows[0],
        DaiCheckMatch {
            device: DaiFeedDevice {
                device: uuid(1),
                representative_name: Some("printer".to_string()),
                current_ips: vec![crate::DaiCurrentIp {
                    site,
                    ip: ip(ADDR),
                    start: NOON
                }],
            },
            first_matched_at: NOW + 1,
            reason: DaiCheckReason::CriticalWithoutOwner,
        }
    );
    let key = |(time, device): (i64, Uuid)| {
        Some(DaiCheckMatchKey {
            first_matched_at: NOW + time,
            device,
        })
    };
    let next = f.page_of(CRITICAL, key(order[0]), forward, 2);
    assert_eq!((keys(&next), next.has_more), (order[1..3].to_vec(), true));
    let last = f.page_of(CRITICAL, key(order[2]), forward, 2);
    assert_eq!((keys(&last), last.has_more), (order[3..].to_vec(), false));
    let back = f.page_of(CRITICAL, key(order[3]), backward, 2);
    assert_eq!((keys(&back), back.has_more), (order[1..3].to_vec(), true));
    let end = f.page_of(CRITICAL, None, backward, 10);
    assert_eq!((keys(&end), end.has_more), (order.to_vec(), false));
    assert_eq!(end.total, 4);
    // A check nothing matches, and a customer without settings.
    assert_eq!(f.page_of(Check::EolOs, None, forward, 10).total, 0);
}

#[test]
fn devices_are_filtered_by_the_checks_they_match() {
    let f = evaluated();
    let critical = f.add_critical([1, 2]);
    let old = f.add(3, |row| row.verdict = Verdict::Confirmed);
    f.add(4, |_| {});
    for device in [critical[1], old] {
        f.classify_as(device, system("Windows 7", ""));
        f.input(device, Input::Ssdp("Windows 7//high"), NOW);
    }
    f.evaluate_checks(NOW);
    let by = |checks: &[Check]| DaiDeviceFilter {
        checks: Some(checks.to_vec()),
        ..DaiDeviceFilter::default()
    };
    for check in Check::ALL {
        assert_eq!(f.filtered_by(&by(&[check])), f.matching(check));
    }
    let either = by(&[Check::EolOs, CRITICAL]);
    assert_eq!(f.filtered_by(&either), [critical[0], critical[1], old]);
    assert_eq!(f.filtered_by(&by(&[])), Vec::<Uuid>::new());
    assert_eq!(f.filtered_by(&DaiDeviceFilter::default()).len(), 4);
    assert_eq!(
        f.filtered_by(&DaiDeviceFilter {
            verdicts: Some(vec![crate::DaiVerdict::Confirmed]),
            ..either.clone()
        }),
        [old]
    );
    let row = f.store.dai_devices_by_id(CUSTOMER, &[critical[1]], NOW);
    let checks: Vec<_> = row.unwrap()[0]
        .1
        .as_ref()
        .unwrap()
        .checks
        .iter()
        .copied()
        .collect();
    assert_eq!(checks, [Check::EolOs, CRITICAL]);
    configure(&f.store, |c| c.critical_without_owner.enabled = false).unwrap();
    assert_eq!(f.filtered_by(&either), [critical[1], old]);
}

#[test]
fn the_status_counts_what_the_last_evaluation_found() {
    let f = checked();
    let device = f.add(1, |_| {});
    f.add(2, |_| {});
    f.add(3, |_| {});
    f.classify_as(device, system("Windows 7", ""));
    f.classify_as(uuid(2), system("Ubuntu", ""));
    f.input(device, Input::Ssdp("Windows 7//high"), NOW);
    f.evaluate_checks(NOW);
    let status = f.store.dai_checks(CUSTOMER, NOW).unwrap().statuses[0].clone();
    let found = DaiCheckEvaluation {
        evaluated_at: NOW,
        matches: 1,
        not_judged: BTreeMap::from([(NotJudged::OsUnknown, 1), (NotJudged::VersionUnknown, 1)]),
    };
    assert_eq!(status.last_evaluation, Some(found));
}

#[test]
fn a_restored_store_keeps_its_checks() {
    let mut f = evaluated();
    f.add_critical([1, 2]);
    configure(&f.store, |c| c.eol_os.enabled = false).unwrap();
    f.evaluate_checks(NOW);
    let families = [SETTINGS, MATCHES, STATE];
    let before = families.map(|family| f.rows(family));
    assert!(before.iter().all(|rows| !rows.is_empty()));
    Rc::get_mut(&mut f.store).unwrap().backup(true, 1).unwrap();
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert!(families.iter().all(|family| f.count(family) == 0));
    let store = Rc::get_mut(&mut f.store).unwrap();
    store.restore_from_latest_backup().unwrap();
    assert_eq!(families.map(|family| f.rows(family)), before);
}
