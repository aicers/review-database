//! Tests of the check settings: what a save changes and what it refuses.

use super::*;

fn refusal(result: Result<DaiCheckSettings>) -> DaiCheckError {
    result.unwrap_err().downcast().expect("a refusal")
}

/// Returns the baseline number of each check, in order.
fn baselines(f: &Fixture) -> [u64; 6] {
    let dai = f.dai();
    let row = dai
        .read(|txn| dai.check_settings_in(txn, CUSTOMER))
        .unwrap();
    Check::ALL.map(|check| row.baseline(check))
}

#[test]
fn a_customer_without_settings_has_the_defaults() {
    let f = setup();
    let read = f.store.dai_checks(OTHER, NOW).unwrap();
    assert_eq!(read.settings.revision, 0);
    let checks = &read.settings.checks;
    assert_eq!(*checks, DaiChecks::default());
    let on = Check::ALL.map(|check| checks.is_enabled(check));
    assert_eq!(on, [true, false, true, false, true, true]);
    assert_eq!(checks.eol_os.grade_floor, DaiGradeFloor::Medium);
    assert_eq!(checks.endpoint_missing.days, 7);
    assert_eq!(checks.endpoint_missing.grade_floor, DaiGradeFloor::Medium);
    assert_eq!(checks.mobile_in_server_range.ranges, []);
    assert_eq!(checks.privileged_group_added.days, 7);
    assert_eq!(checks.device_silent.hours, 24);
    assert!(!checks.device_silent.include_servers);
    assert_eq!(checks.device_silent.grade_floor, DaiGradeFloor::Medium);
    assert_eq!(
        checks.mobile_in_server_range.grade_floor,
        DaiGradeFloor::Medium
    );
    let statuses: Vec<_> = read
        .statuses
        .iter()
        .map(|status| (status.check, status.enabled, status.has_source))
        .collect();
    assert_eq!(
        statuses,
        [
            (Check::EolOs, true, false),
            (Check::EndpointMissing, false, false),
            (Check::CriticalWithoutOwner, true, true),
            (Check::MobileInServerRange, false, true),
            (Check::PrivilegedGroupAdded, true, false),
            (Check::DeviceSilent, true, true),
        ]
    );
    assert!(read.statuses.iter().all(|s| s.last_evaluation.is_none()));
    assert_eq!(baselines(&f), [0; 6]);
}

#[test]
fn a_save_raises_the_baseline_of_the_checks_it_changes() {
    let f = checked();
    f.report(ADDR, NOW);
    let site = f.first_site();
    let save = |edit: &dyn Fn(&mut DaiChecks)| configure(&f.store, edit).unwrap().revision;
    // A save without a difference raises the revision only.
    assert_eq!(save(&|_| {}), 1);
    assert_eq!(baselines(&f), [0; 6]);
    assert_eq!(save(&|c| c.eol_os.grade_floor = DaiGradeFloor::High), 2);
    assert_eq!(baselines(&f), [1, 0, 0, 0, 0, 0]);
    // The thresholds of a check that is off count too.
    save(&|c| c.endpoint_missing.days = 8);
    assert_eq!(baselines(&f), [1, 1, 0, 0, 0, 0]);
    save(&|c| {
        c.endpoint_missing.enabled = true;
        c.critical_without_owner.enabled = false;
    });
    assert_eq!(baselines(&f), [1, 2, 1, 0, 0, 0]);
    let networks = ["10.0.0.0/24", "2001:db8::/64"];
    save(&|c| {
        c.mobile_in_server_range.ranges = networks.map(|n| range(&site, n)).to_vec();
    });
    assert_eq!(baselines(&f), [1, 2, 1, 1, 0, 0]);
    // Another order, repeated ranges and host bits are no difference.
    let stored = configure(&f.store, |c| {
        c.mobile_in_server_range.ranges = ["2001:db8::1/64", "10.0.0.7/24", "10.0.0.0/24"]
            .map(|n| range(&site, n))
            .to_vec();
    })
    .unwrap();
    assert_eq!(baselines(&f), [1, 2, 1, 1, 0, 0]);
    assert_eq!(
        stored.checks.mobile_in_server_range.ranges,
        networks.map(|n| range(&site, n))
    );
    assert_eq!(f.store.dai_checks(CUSTOMER, NOW).unwrap().settings, stored);
    save(&|c| c.mobile_in_server_range.ranges.truncate(1));
    assert_eq!(baselines(&f), [1, 2, 1, 2, 0, 0]);
    save(&|c| c.privileged_group_added.days = 8);
    assert_eq!(baselines(&f), [1, 2, 1, 2, 1, 0]);
    save(&|c| c.device_silent.hours = 25);
    save(&|c| c.device_silent.include_servers = true);
    save(&|c| c.device_silent.grade_floor = DaiGradeFloor::High);
    assert_eq!(baselines(&f), [1, 2, 1, 2, 1, 3]);
    assert_eq!(f.rows_of(SETTINGS, OTHER), []);
}

#[test]
fn each_refusal_is_its_own_error_and_changes_nothing() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let other = f.dai().ensure_default_site(OTHER).unwrap();
    assert_eq!(configure(&f.store, |_| {}).unwrap().revision, 1);
    let before = f.rows(SETTINGS);

    let stale = f
        .store
        .set_dai_check_settings(CUSTOMER, 0, &DaiChecks::default());
    assert_eq!(refusal(stale), DaiCheckError::StaleRevision { stored: 1 });
    for days in [0, 31, u32::MAX] {
        assert_eq!(
            refusal(configure(&f.store, |c| c.endpoint_missing.days = days)),
            DaiCheckError::DaysOutOfRange {
                check: Check::EndpointMissing,
                days
            }
        );
        assert_eq!(
            refusal(configure(&f.store, |c| c.privileged_group_added.days = days)),
            DaiCheckError::DaysOutOfRange {
                check: Check::PrivilegedGroupAdded,
                days
            }
        );
    }
    for hours in [0, 721, u32::MAX] {
        assert_eq!(
            refusal(configure(&f.store, |c| c.device_silent.hours = hours)),
            DaiCheckError::HoursOutOfRange { hours }
        );
    }
    let ranges = |site: &str, count: u32| -> Vec<DaiServerRange> {
        (0..count)
            .map(|n| range(site, &format!("10.0.{n}.0/24")))
            .collect()
    };
    assert_eq!(
        refusal(configure(&f.store, |c| {
            c.mobile_in_server_range.ranges = ranges(&site, 101);
        })),
        DaiCheckError::TooManyRanges { count: 101 }
    );
    assert_eq!(
        refusal(configure(&f.store, |c| {
            c.mobile_in_server_range.ranges = ranges(&other, 1);
        })),
        DaiCheckError::UnknownRangeSite {
            site: other.clone()
        }
    );
    assert_eq!(
        refusal(configure(&f.store, |c| c.endpoint_missing.enabled = true)),
        DaiCheckError::NoSource {
            check: Check::EndpointMissing
        }
    );
    assert_eq!(f.rows(SETTINGS), before);

    // The limits themselves, and 100 ranges given twice.
    for days in [1, 30] {
        configure(&f.store, |c| c.endpoint_missing.days = days).unwrap();
    }
    for hours in [1, 720] {
        configure(&f.store, |c| c.device_silent.hours = hours).unwrap();
    }
    let stored = configure(&f.store, |c| {
        let mut twice = ranges(&site, 100);
        twice.extend(ranges(&site, 100));
        c.mobile_in_server_range.ranges = twice;
    })
    .unwrap();
    assert_eq!(stored.checks.mobile_in_server_range.ranges.len(), 100);
}

#[test]
fn a_check_without_a_source_may_stay_on_but_not_be_turned_on() {
    let f = setup();
    // On by default, with no pack applied.
    configure(&f.store, |c| c.eol_os.grade_floor = DaiGradeFloor::High).unwrap();
    configure(&f.store, |c| c.eol_os.enabled = false).unwrap();
    let turn_on = || configure(&f.store, |c| c.eol_os.enabled = true);
    let refused = DaiCheckError::NoSource {
        check: Check::EolOs,
    };
    assert_eq!(refusal(turn_on()), refused);
    // A pack without end-of-support rows is no source.
    apply_pack(&f.store, "20261217.1", |pack| pack.eol.clear());
    assert_eq!(refusal(turn_on()), refused);
    apply_pack(&f.store, PACK, eol_pack);
    turn_on().unwrap();

    // An address reported exactly 30 days ago is one, an older one not.
    let turn_on = || configure(&f.store, |c| c.endpoint_missing.enabled = true);
    let refused = DaiCheckError::NoSource {
        check: Check::EndpointMissing,
    };
    f.report(ADDR, RECENT - DAY);
    assert_eq!(refusal(turn_on()), refused);
    f.report("10.0.0.2", RECENT - 1);
    assert_eq!(refusal(turn_on()), refused);
    f.report("10.0.0.3", RECENT);
    turn_on().unwrap();
    f.clear_reports();
    configure(&f.store, |c| c.endpoint_missing.days = 1).unwrap();
}
