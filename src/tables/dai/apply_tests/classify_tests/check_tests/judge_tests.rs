//! Tests of what each check matches.

use super::*;

/// Inputs of a device, each with its last seen time.
type Seen<'a> = &'a [(Input, i64)];

/// Returns a fixture as [`checked`] with one device, whose stored
/// classification has `values`.
fn with_system(values: Values<'_>) -> (Fixture, Uuid) {
    let f = checked();
    let device = f.add(1, |row| row.identifiers = vec![id(acme(1))]);
    f.classify_as(device, values);
    (f, device)
}

fn eol_reason(name: &str, version: Option<&str>, date: &str) -> DaiCheckReason {
    DaiCheckReason::EolOs {
        os_name: name.to_string(),
        os_version: version.map(str::to_string),
        eol: date.parse().unwrap(),
    }
}

// ---- Common rules ----

#[test]
fn only_active_devices_that_are_not_ignored_match() {
    let f = checked();
    let device = f.add_critical([1])[0];
    let check = Check::CriticalWithoutOwner;
    let edits: [fn(&mut DeviceRow); 3] = [
        |row| row.verdict = Verdict::Ignored,
        |row| row.activity = Activity::Hidden,
        |row| row.activity = Activity::NotSeen,
    ];
    for edit in edits {
        let restore = |row: &mut DeviceRow| {
            row.verdict = Verdict::Confirmed;
            row.activity = Activity::Active;
        };
        f.alter(device, edit);
        assert_eq!(f.first_verdict(check, NOW), "none");
        f.alter(device, restore);
        assert_eq!(f.verdict(check, NOW), "match");
        // A match the device had ends.
        f.alter(device, edit);
        assert_eq!(f.verdict(check, NOW), "none");
        f.alter(device, restore);
    }
    // Such a device is not counted as not judged either.
    f.alter(device, |row| row.verdict = Verdict::Ignored);
    f.evaluate_checks(NOW);
    let state = f.check_state(Check::EolOs).unwrap();
    assert!(state.evaluation.not_judged.is_empty());
    f.alter(device, |row| row.verdict = Verdict::Observed);
    assert_eq!(f.verdict(Check::EolOs, NOW), "os_unknown");
}

#[test]
fn a_value_counts_from_the_floor_or_if_an_operator_set_it() {
    let (f, device) = with_system(Values::default());
    let check = Check::EolOs;
    f.input(device, Input::Ssdp("Windows 7//high"), NOW);
    let of = |family, name| Values {
        family: Some((DaiOsFamily::Windows, family)),
        name: Some(("Windows 7", name)),
        ..Values::default()
    };
    let floors = [
        (
            DaiGradeFloor::Medium,
            [
                (LOW, LOW, "os_unknown"),
                (MEDIUM, LOW, "version_unknown"),
                (LOW, MEDIUM, "match"),
                (HIGH, HIGH, "match"),
                (SET, SET, "match"),
            ],
        ),
        (
            DaiGradeFloor::High,
            [
                (MEDIUM, MEDIUM, "os_unknown"),
                (HIGH, MEDIUM, "version_unknown"),
                (MEDIUM, HIGH, "match"),
                (HIGH, HIGH, "match"),
                (SET, SET, "match"),
            ],
        ),
    ];
    for (floor, cases) in floors {
        configure(&f.store, |checks| checks.eol_os.grade_floor = floor).unwrap();
        for (family, name, expected) in cases {
            f.classify_as(device, of(family, name));
            assert_eq!(
                f.first_verdict(check, NOW),
                expected,
                "{floor:?} {family:?} {name:?}"
            );
        }
    }
    // The evidence has to reach the floor too.
    f.classify_as(device, of(HIGH, HIGH));
    f.clear_inputs();
    f.input(device, Input::Ssdp("Windows 7//medium"), NOW);
    assert_eq!(f.first_verdict(check, NOW), "version_unknown");
    configure(&f.store, |checks| {
        checks.eol_os.grade_floor = DaiGradeFloor::Medium;
    })
    .unwrap();
    assert_eq!(f.first_verdict(check, NOW), "match");
    f.clear_inputs();
    f.input(device, Input::Ssdp("Windows 7//low"), NOW);
    assert_eq!(f.first_verdict(check, NOW), "version_unknown");
}

#[test]
fn a_field_in_conflict_counts_as_absent() {
    let (f, device) = with_system(Values::default());
    // Two names of one family at one grade.
    for name in ["Windows 7", "Windows 10"] {
        let banner = format!("SSH-2.0-{name}//high");
        let body = Body::SoftwareString {
            ip: ip(ADDR),
            side: DaiSide::Server,
            source: DaiSoftwareSource::Ssh,
            text: banner,
        };
        f.bind(device, &f.first_site(), ADDR, NOON - DAY, None);
        observe(&f.store, &body, NOON, NOON);
    }
    assert_eq!(f.stored(device).unwrap().os_name.conflict.len(), 2);
    assert_eq!(f.verdict(Check::EolOs, NOW), "version_unknown");
}

// ---- eol_os ----

#[test]
fn an_os_is_looked_up_by_version_and_then_by_name() {
    let (f, device) = with_system(Values::default());
    let check = Check::EolOs;
    for (name, version) in SYSTEMS {
        let text: &'static str = Box::leak(format!("{name}/{version}/high").into_boxed_str());
        f.input(device, Input::Ssdp(text), NOW);
    }
    let family = |family| Values {
        family: Some((family, HIGH)),
        ..Values::default()
    };
    let low_version = Values {
        version: Some(("9", LOW)),
        ..system("CentOS", "")
    };
    let cases = [
        (Values::default(), "os_unknown", None),
        (family(DaiOsFamily::Linux), "version_unknown", None),
        // A name with rows of versions only, or with none.
        (system("Ubuntu", ""), "version_unknown", None),
        (system("Ubuntu", "24.04"), "version_unknown", None),
        (
            system("CentOS", "7"),
            "match",
            Some(eol_reason("CentOS", Some("7"), "2020-06-30")),
        ),
        (system("CentOS", "9"), "none", None),
        // The row of the name covers a version with no row of its own.
        (
            system("CentOS", "8"),
            "match",
            Some(eol_reason("CentOS", None, "2021-12-31")),
        ),
        (
            system("CentOS", ""),
            "match",
            Some(eol_reason("CentOS", None, "2021-12-31")),
        ),
        // A version below the floor is absent.
        (
            low_version,
            "match",
            Some(eol_reason("CentOS", None, "2021-12-31")),
        ),
        (
            system("Yesterday", ""),
            "match",
            Some(eol_reason("Yesterday", None, "2023-11-13")),
        ),
        (
            system("Today", ""),
            "match",
            Some(eol_reason("Today", None, "2023-11-14")),
        ),
        (system("Tomorrow", ""), "none", None),
    ];
    for (values, expected, reason) in cases {
        f.classify_as(device, values);
        assert_eq!(f.first_verdict(check, NOW), expected, "{:?}", values.name);
        let stored = f.stored_matches(check).remove(&device);
        assert_eq!(stored.map(|row| row.reason), reason);
    }
}

#[test]
fn a_date_comes_with_the_utc_day() {
    let (f, device) = with_system(system("Today", ""));
    f.input(device, Input::Ssdp("Today//high"), TODAY);
    assert_eq!(f.verdict(Check::EolOs, TODAY - 1), "none");
    f.clear_feed();
    // The date passing is what is reported.
    assert_eq!(f.verdict(Check::EolOs, TODAY), "match");
    assert_eq!(f.reported(), [(Check::EolOs, device)]);
}

#[test]
fn a_new_match_needs_an_input_of_the_last_30_days() {
    let (f, device) = with_system(Values::default());
    let check = Check::EolOs;
    let version = [
        Input::Agent(CENTOS_7),
        Input::Ssh("CentOS/7/high"),
        Input::Ssdp("CentOS/7/medium"),
        Input::VendorClass("CentOS/7/high"),
    ];
    let name = [
        Input::Agent(WINDOWS_7),
        Input::Ssh("Windows 7//medium"),
        Input::Ssdp("Windows 7//high"),
        Input::VendorClass("Windows 7//medium"),
    ];
    for (values, inputs) in [
        (system("CentOS", "7"), version),
        (system("Windows 7", ""), name),
    ] {
        f.classify_as(device, values);
        for input in inputs {
            f.clear_inputs();
            assert_eq!(f.first_verdict(check, NOW), "version_unknown");
            f.input(device, input, RECENT - 1);
            assert_eq!(f.first_verdict(check, NOW), "version_unknown", "{input:?}");
            f.input(device, input, RECENT);
            assert_eq!(f.first_verdict(check, NOW), "match", "{input:?}");
            // A device that matches stays without any recent input.
            assert_eq!(f.verdict(check, NOW + 400 * DAY), "match", "{input:?}");
        }
    }
    // The version is given only together with its name.
    f.classify_as(device, system("CentOS", "7"));
    f.clear_inputs();
    f.input(device, Input::Ssdp("CentOS//high"), NOW);
    f.input(device, Input::Ssdp("CentOS/8/high"), NOW);
    f.input(device, Input::Ssdp("Windows 7//high"), NOW);
    f.input(device, Input::Ssdp("CentOS/7/high"), RECENT - 1);
    assert_eq!(f.first_verdict(check, NOW), "version_unknown");
}

#[test]
fn a_recent_windows_10_user_agent_outweighs_user_agents_alone() {
    let (f, device) = with_system(system("Windows 7", ""));
    let check = Check::EolOs;
    let (seven, ten) = (Input::Agent(WINDOWS_7), Input::Agent(WINDOWS_10));
    let banner = Input::Ssh("Windows 7//high");
    let old = RECENT - 1;
    // Each set of inputs, what a first evaluation says, and what one says of
    // a device that matches already.
    let cases: [(Seen<'_>, &str, &str); 10] = [
        (
            &[(seven, old), (ten, NOW)],
            "version_unknown",
            "version_unknown",
        ),
        (&[(seven, NOW)], "match", "match"),
        (
            &[(seven, NOW), (ten, RECENT)],
            "version_unknown",
            "version_unknown",
        ),
        (&[(seven, NOW), (ten, old)], "match", "match"),
        (&[(seven, old), (ten, old)], "version_unknown", "match"),
        (&[(seven, NOW), (banner, NOW), (ten, NOW)], "match", "match"),
        // An old banner is no recent input, but keeps a match.
        (
            &[(seven, NOW), (banner, old), (ten, NOW)],
            "version_unknown",
            "match",
        ),
        (&[(banner, NOW), (ten, NOW)], "match", "match"),
        // With no input that gives the name, a match stays.
        (&[(ten, NOW)], "version_unknown", "match"),
        // A server's text is no user agent.
        (
            &[(seven, NOW), (Input::ServerAgent(WINDOWS_10), NOW)],
            "match",
            "match",
        ),
    ];
    for (inputs, first, again) in cases {
        f.clear_inputs();
        for (input, last_seen) in inputs {
            f.input(device, *input, *last_seen);
        }
        assert_eq!(f.first_verdict(check, NOW), first, "{inputs:?}");
        f.forget();
        f.put(
            MATCHES,
            &match_key(CUSTOMER, check, device),
            &MatchRow {
                first_matched_at: 1,
                reason: eol_reason("Windows 7", None, "2020-01-14"),
            },
        );
        assert_eq!(f.verdict(check, NOW), again, "{inputs:?}");
        let kept = f.stored_matches(check).remove(&device);
        assert!(kept.is_none_or(|row| row.first_matched_at == 1));
    }
    // The same for the row of a version, which the user agent gives too.
    f.classify_as(device, system("CentOS", "7"));
    f.clear_inputs();
    f.input(device, Input::Agent(CENTOS_7), NOW);
    assert_eq!(f.first_verdict(check, NOW), "match");
    f.input(device, ten, NOW);
    assert_eq!(f.verdict(check, NOW), "version_unknown");
    // An input that gives only the name counts beside the one that gives
    // the version.
    f.input(device, Input::Ssh("CentOS//medium"), NOW);
    assert_eq!(f.verdict(check, NOW), "match");
}

#[test]
fn a_value_an_operator_set_needs_no_evidence() {
    let (f, device) = with_system(Values::default());
    let check = Check::EolOs;
    let set_name = Values {
        name: Some(("Windows 7", SET)),
        ..Values::default()
    };
    f.classify_as(device, set_name);
    assert_eq!(f.first_verdict(check, NOW), "match");
    // Nor when it was set on a fingerprint.
    let mut classification = DaiDeviceClassification::from(set_name);
    classification.os_name.inferred.as_mut().unwrap().origin =
        DaiInferenceOrigin::FingerprintOperator;
    f.classify_as(device, classification);
    assert_eq!(f.first_verdict(check, NOW), "match");
    f.input(device, Input::Agent(WINDOWS_10), NOW);
    assert_eq!(f.verdict(check, NOW), "match");

    // It is the deciding value that has to be set.
    let version = |name, version| Values {
        name: Some(("CentOS", name)),
        version: Some(version),
        ..Values::default()
    };
    f.clear_inputs();
    f.classify_as(device, version(SET, ("7", HIGH)));
    assert_eq!(f.first_verdict(check, NOW), "version_unknown");
    f.classify_as(device, version(SET, ("7", SET)));
    assert_eq!(f.first_verdict(check, NOW), "match");
    // A set version with no row leaves the name to decide.
    f.classify_as(device, version(HIGH, ("8", SET)));
    assert_eq!(f.first_verdict(check, NOW), "version_unknown");
    f.classify_as(device, version(SET, ("8", HIGH)));
    assert_eq!(f.first_verdict(check, NOW), "match");
}

#[test]
fn an_operator_sets_a_name_on_the_device_or_on_its_fingerprint() {
    use super::super::super::super::unknown_fingerprints::identity;

    let f = checked();
    let check = Check::EolOs;
    // Only a fingerprint no rule of the pack matches can be given a label.
    let mut body = fingerprint(acme(1));
    if let Body::DhcpFingerprint { param_req_list, .. } = &mut body {
        *param_req_list = vec![1, 3, 6, 15];
    }
    observe(&f.store, &ack(m(0), acme(1)), m(0), NOON);
    observe(&f.store, &body, m(1), NOON);
    let device = f.holder(acme(1));
    assert_eq!(f.verdict(check, NOW), "os_unknown");
    let set = |set: &crate::DaiOperatorClassification| {
        let version = f.device(device).version;
        f.store
            .set_dai_device_classification(CUSTOMER, device, version, set)
            .unwrap();
    };
    set(&override_tests::named("Windows 7"));
    assert_eq!(f.verdict(check, NOW), "match");
    set(&override_tests::none());
    assert_eq!(f.verdict(check, NOW), "os_unknown");
    let (kind, hash, _) = identity(&body).unwrap().unwrap();
    let fields = crate::DaiFingerprintLabelFields {
        os_name: Some("Windows 7".to_string()),
        ..crate::DaiFingerprintLabelFields::default()
    };
    f.store
        .set_dai_fingerprint_label(CUSTOMER, kind, &hash, &fields, "")
        .unwrap();
    assert_eq!(f.verdict(check, NOW), "match");
}

#[test]
fn a_match_by_another_row_is_judged_as_a_new_one_and_keeps_its_time() {
    let (f, device) = with_system(system("CentOS", "7"));
    let check = Check::EolOs;
    f.input(device, Input::Ssdp("CentOS/7/high"), NOW);
    let matched = |time, values| {
        f.classify_as(device, values);
        let verdict = f.verdict(check, time);
        (verdict, f.stored_matches(check).remove(&device))
    };
    let row = |reason| {
        Some(MatchRow {
            first_matched_at: NOW,
            reason,
        })
    };
    let by_version = row(eol_reason("CentOS", Some("7"), "2020-06-30"));
    let by_name = row(eol_reason("CentOS", None, "2021-12-31"));
    let start = || {
        f.forget();
        assert_eq!(
            matched(NOW, system("CentOS", "7")),
            ("match", by_version.clone())
        );
        f.clear_feed();
    };
    start();
    // The row of the name: an input gives it.
    assert_eq!(
        matched(NOW + 1, system("CentOS", "")),
        ("match", by_name.clone())
    );
    // Another one no input gives.
    assert_eq!(
        matched(NOW + 2, system("Windows 7", "")),
        ("version_unknown", None)
    );
    start();
    // The same change with inputs that are too old ends the match.
    f.input(device, Input::Ssdp("CentOS/7/high"), RECENT);
    assert_eq!(
        matched(NOW + 1, system("CentOS", "")),
        ("version_unknown", None)
    );
    f.input(device, Input::Ssdp("CentOS/7/high"), NOW);
    start();
    // No row, and one with a later date.
    assert_eq!(
        matched(NOW + 1, system("Ubuntu", "24.04")),
        ("version_unknown", None)
    );
    start();
    assert_eq!(matched(NOW + 1, system("CentOS", "9")), ("none", None));
    assert_eq!(f.reported(), []);
}

#[test]
fn a_new_pack_changes_the_date_before_the_recompute_reaches_the_device() {
    let (f, device) = with_system(system("CentOS", "7"));
    let check = Check::EolOs;
    f.input(device, Input::Ssdp("CentOS/7/high"), NOW);
    assert_eq!(f.verdict(check, NOW), "match");
    f.input(device, Input::Ssdp("CentOS/7/high"), RECENT - DAY);
    let with_row = |version: &str, id: &str, date: &str| {
        apply_pack(&f.store, version, |pack| {
            eol_pack(pack);
            pack.eol.retain(|row| row.id != "eol-c7");
            pack.eol.push(eol(id, "CentOS", Some("7"), date));
        });
    };
    // A new id and date of the same row: the old evidence is still enough.
    with_row("20261219.1", "eol-new", "2020-07-01");
    assert_eq!(f.verdict(check, NOW + 1), "match");
    assert_eq!(
        f.stored_matches(check)[&device],
        MatchRow {
            first_matched_at: NOW,
            reason: eol_reason("CentOS", Some("7"), "2020-07-01"),
        }
    );
    // The classification is still the one of the old pack.
    let pack_version = f.stored(device).unwrap().pack_version;
    assert_eq!(pack_version, Some(PACK.parse().unwrap()));
    with_row("20261220.1", "eol-new", "2024-07-01");
    assert_eq!(f.verdict(check, NOW + 2), "none");
    f.input(device, Input::Ssdp("CentOS/7/high"), NOW);
    with_row("20261221.1", "eol-new", "2020-07-01");
    f.clear_feed();
    assert_eq!(f.verdict(check, NOW + 3), "match");
    assert_eq!(f.reported(), [(check, device)]);
}

// ---- endpoint_missing ----

const N: i64 = 7 * DAY;
const FROM: i64 = NOW - N;
const MARGIN: i64 = 5 * MINUTE;

/// Returns a fixture with `endpoint_missing` on, a Windows workstation
/// created exactly 7 days ago, and an endpoint at an unrelated address.
fn with_workstation() -> (Fixture, Uuid) {
    let f = checked();
    f.report("192.0.2.200", NOW);
    configure(&f.store, |checks| checks.endpoint_missing.enabled = true).unwrap();
    let device = f.add(1, |row| row.created = FROM);
    f.classify_as(device, workstation());
    (f, device)
}

fn workstation() -> Values<'static> {
    Values {
        kind: Some((DaiDeviceType::Workstation, MEDIUM)),
        family: Some((DaiOsFamily::Windows, MEDIUM)),
        ..Values::default()
    }
}

#[test]
fn endpoint_missing_targets_seen_computers_of_some_age() {
    let (f, device) = with_workstation();
    let check = Check::EndpointMissing;
    assert_eq!(f.verdict(check, NOW), "match");
    assert_eq!(
        f.stored_matches(check)[&device].reason,
        DaiCheckReason::EndpointMissing {
            from: FROM,
            to: NOW
        }
    );
    // The period stays that of the first match.
    assert_eq!(f.verdict(check, NOW + 1), "match");
    assert_eq!(
        f.stored_matches(check)[&device].reason,
        DaiCheckReason::EndpointMissing {
            from: FROM,
            to: NOW
        }
    );

    f.alter(device, |row| row.created = FROM + 1);
    assert_eq!(f.verdict(check, NOW), "none");
    f.alter(device, |row| {
        row.created = FROM;
        row.last_seen = Some(FROM);
    });
    assert_eq!(f.verdict(check, NOW), "match");
    for last_seen in [Some(FROM - 1), None] {
        f.alter(device, |row| row.last_seen = last_seen);
        assert_eq!(f.verdict(check, NOW), "none");
    }
    f.alter(device, |row| row.last_seen = Some(NOW));

    let family = |family, grade| Values {
        family: Some((family, grade)),
        ..workstation()
    };
    let kind = |kind, grade| Values {
        kind: Some((kind, grade)),
        ..workstation()
    };
    let cases = [
        (family(DaiOsFamily::Linux, MEDIUM), "match"),
        (family(DaiOsFamily::Macos, SET), "match"),
        (family(DaiOsFamily::Android, HIGH), "none"),
        (family(DaiOsFamily::Bsd, HIGH), "none"),
        (family(DaiOsFamily::Windows, LOW), "none"),
        (kind(DaiDeviceType::Server, HIGH), "match"),
        (kind(DaiDeviceType::Printer, MEDIUM), "none"),
        // A type below the floor is absent, as none is.
        (kind(DaiDeviceType::Printer, LOW), "match"),
        (
            Values {
                kind: None,
                ..workstation()
            },
            "match",
        ),
        (Values::default(), "none"),
    ];
    for (values, expected) in cases {
        f.classify_as(device, values);
        assert_eq!(f.verdict(check, NOW), expected);
    }
    // At the high floor the family is absent.
    f.classify_as(device, workstation());
    configure(&f.store, |checks| {
        checks.endpoint_missing.grade_floor = DaiGradeFloor::High;
    })
    .unwrap();
    assert_eq!(f.verdict(check, NOW), "none");
}

#[test]
fn an_endpoint_counts_while_the_device_held_its_address() {
    let (f, device) = with_workstation();
    let site = f.first_site();
    let check = Check::EndpointMissing;
    let judged = |start, end, reported| {
        f.clear_bindings();
        f.clear_reports();
        f.report("192.0.2.200", NOW);
        f.bind(device, &site, ADDR, start, end);
        f.report(ADDR, reported);
        f.verdict(check, NOW)
    };
    let start = NOW - DAY;
    let end = NOW - HOUR;
    // The margins around a binding within the period, which is not in effect
    // at its end any more.
    assert_eq!(judged(start, Some(end), start - MARGIN - 1), "match");
    assert_eq!(judged(start, Some(end), start - MARGIN), "none");
    assert_eq!(judged(start, Some(end), end - 1 + MARGIN), "none");
    assert_eq!(judged(start, Some(end), end + MARGIN), "match");
    // One that began before the period counts from its start on.
    assert_eq!(judged(FROM - DAY, None, FROM - MARGIN - 1), "match");
    assert_eq!(judged(FROM - DAY, None, FROM - MARGIN), "none");
    // One that ended before the period does not count at all.
    assert_eq!(judged(FROM - DAY, Some(FROM), FROM), "match");
    assert_eq!(judged(FROM - DAY, Some(FROM + 1), FROM), "none");
    // Nor does one that has not begun.
    assert_eq!(judged(NOW + 1, None, NOW), "match");
    assert_eq!(judged(NOW, None, NOW), "none");

    // An address fixed to the device counts for the whole period.
    f.clear_bindings();
    assert_eq!(f.verdict(check, NOW), "match");
    f.alter(device, |row| {
        row.fixed_ips.insert((site.clone(), ip(ADDR)));
    });
    assert_eq!(f.verdict(check, NOW), "none");
    f.clear_reports();
    f.report("192.0.2.200", NOW);
    f.report(ADDR, FROM - MARGIN - 1);
    assert_eq!(f.verdict(check, NOW), "match");
    f.report(ADDR, FROM - MARGIN);
    assert_eq!(f.verdict(check, NOW), "none");
    // Another customer's endpoint is no source.
    f.clear_reports();
    f.report("192.0.2.200", NOW);
    f.store
        .senta_endpoint_ip_history_map()
        .record(OTHER, uuid(0xe1), &[ip(ADDR)], NOW)
        .unwrap();
    assert_eq!(f.verdict(check, NOW), "match");
}

#[test]
fn an_address_active_at_two_sites_is_ambiguous() {
    let (f, device) = with_workstation();
    let check = Check::EndpointMissing;
    let (site, other) = (f.first_site(), f.other_site());
    f.bind(device, &site, ADDR, FROM, None);
    f.report(ADDR, NOW);
    // Active nowhere, at one site, and at two.
    assert_eq!(f.verdict(check, NOW), "none");
    f.active_at(&site, ADDR, NOW);
    assert_eq!(f.verdict(check, NOW), "none");
    f.active_at(&other, ADDR, RECENT - 1);
    assert_eq!(f.verdict(check, NOW), "none");
    f.active_at(&other, ADDR, RECENT);
    assert_eq!(f.verdict(check, NOW), "site_ambiguous");
    // Another address of the device that is not ambiguous decides, once an
    // endpoint reported it.
    f.bind(device, &site, "10.0.0.2", FROM, None);
    assert_eq!(f.verdict(check, NOW), "site_ambiguous");
    f.report("10.0.0.2", NOW);
    assert_eq!(f.verdict(check, NOW), "none");
    // A match ends when the device is ambiguous.
    f.clear_reports();
    f.report("192.0.2.200", NOW);
    assert_eq!(f.verdict(check, NOW), "match");
    f.report(ADDR, NOW);
    assert_eq!(f.verdict(check, NOW), "site_ambiguous");
}

// ---- critical_without_owner ----

#[test]
fn a_critical_device_matches_until_it_has_an_owner() {
    let f = checked();
    let check = Check::CriticalWithoutOwner;
    let device = f.add(1, |_| {});
    let edit = |edit: DaiDeviceContextEdit| {
        let version = f.device(device).version;
        f.store
            .set_dai_device_context(CUSTOMER, device, version, &edit)
            .unwrap();
        f.verdict(check, NOW)
    };
    let criticality = |value| DaiDeviceContextEdit {
        criticality: DaiValueChange::Set(value),
        ..DaiDeviceContextEdit::default()
    };
    let owner = |owner| DaiDeviceContextEdit {
        owner,
        ..DaiDeviceContextEdit::default()
    };
    assert_eq!(f.verdict(check, NOW), "none");
    assert_eq!(edit(criticality(DaiCriticality::Normal)), "none");
    assert_eq!(edit(criticality(DaiCriticality::Critical)), "match");
    assert_eq!(
        f.stored_matches(check)[&device].reason,
        DaiCheckReason::CriticalWithoutOwner
    );
    assert_eq!(edit(owner(DaiValueChange::Set("Kim".into()))), "none");
    assert_eq!(edit(owner(DaiValueChange::Clear)), "match");
    assert_eq!(edit(criticality(DaiCriticality::Low)), "none");
    // Each new match was reported, an operator's doing or not.
    assert_eq!(f.reported(), [(check, device), (check, device)]);
}

// ---- mobile_in_server_range ----

fn mobile(grade: Option<DaiConfidence>) -> Values<'static> {
    Values {
        kind: Some((DaiDeviceType::Mobile, grade)),
        ..Values::default()
    }
}

#[test]
fn a_mobile_device_matches_in_a_range_of_its_site() {
    let f = checked();
    let check = Check::MobileInServerRange;
    let (site, other) = (f.first_site(), f.other_site());
    let device = f.add(1, |_| {});
    f.classify_as(device, mobile(MEDIUM));
    let ranges = |ranges: &[DaiServerRange]| {
        configure(&f.store, |checks| {
            checks.mobile_in_server_range.enabled = true;
            checks.mobile_in_server_range.ranges = ranges.to_vec();
        })
        .unwrap();
    };
    let reason = |site: &str, addr: &str, network: &str| DaiCheckReason::MobileInServerRange {
        site: site.to_string(),
        ip: ip(addr),
        network: network.parse().unwrap(),
    };
    let stored = || f.stored_matches(check).remove(&device).map(|r| r.reason);
    f.bind(device, &site, "10.0.0.5", NOW - DAY, None);
    // No range, the same network at another site, and at the device's.
    ranges(&[]);
    assert_eq!(f.verdict(check, NOW), "none");
    ranges(&[range(&other, "10.0.0.0/24")]);
    assert_eq!(f.verdict(check, NOW), "none");
    ranges(&[range(&other, "10.0.0.0/24"), range(&site, "10.0.0.0/24")]);
    assert_eq!(f.verdict(check, NOW), "match");
    assert_eq!(stored(), Some(reason(&site, "10.0.0.5", "10.0.0.0/24")));
    // An address outside, and one no longer held.
    ranges(&[range(&site, "10.0.1.0/24")]);
    assert_eq!(f.verdict(check, NOW), "none");
    ranges(&[range(&site, "10.0.0.0/24")]);
    f.clear_bindings();
    f.bind(device, &site, "10.0.0.5", NOW - DAY, Some(NOW));
    assert_eq!(f.verdict(check, NOW), "none");
    assert_eq!(f.first_verdict(check, NOW - 1), "match");
    // Another type, or one below the floor.
    f.clear_bindings();
    f.bind(device, &site, "10.0.0.5", NOW - DAY, None);
    for (values, expected) in [
        (mobile(LOW), "none"),
        (mobile(HIGH), "match"),
        (mobile(SET), "match"),
        (workstation(), "none"),
        (Values::default(), "none"),
    ] {
        f.classify_as(device, values);
        assert_eq!(f.verdict(check, NOW), expected);
    }
    // IPv6.
    f.classify_as(device, mobile(MEDIUM));
    f.clear_bindings();
    f.bind(device, &site, "2001:db8::5", NOW - DAY, None);
    assert_eq!(f.verdict(check, NOW), "none");
    ranges(&[range(&site, "10.0.0.0/24"), range(&site, "2001:db8::/64")]);
    assert_eq!(f.verdict(check, NOW), "match");
    assert_eq!(
        stored(),
        Some(reason(&site, "2001:db8::5", "2001:db8::/64"))
    );
    configure(&f.store, |checks| {
        checks.mobile_in_server_range.grade_floor = DaiGradeFloor::High;
    })
    .unwrap();
    assert_eq!(f.verdict(check, NOW), "none");
}

#[test]
fn the_address_and_range_change_only_when_they_no_longer_match() {
    let f = checked();
    let check = Check::MobileInServerRange;
    let site = f.first_site();
    let device = f.add(1, |_| {});
    f.classify_as(device, mobile(MEDIUM));
    configure(&f.store, |checks| {
        checks.mobile_in_server_range.enabled = true;
        checks.mobile_in_server_range.ranges =
            vec![range(&site, "10.0.0.0/16"), range(&site, "10.0.5.0/24")];
    })
    .unwrap();
    let stored = || {
        let row = f.stored_matches(check).remove(&device).unwrap();
        assert_eq!(row.first_matched_at, NOW);
        match row.reason {
            DaiCheckReason::MobileInServerRange { ip, network, .. } => {
                (ip.to_string(), network.to_string())
            }
            other => panic!("another reason: {other:?}"),
        }
    };
    let pair = |ip: &str, network: &str| (ip.to_string(), network.to_string());
    f.bind(device, &site, "10.0.5.9", NOW - DAY, Some(NOW + 100));
    assert_eq!(f.verdict(check, NOW), "match");
    assert_eq!(stored(), pair("10.0.5.9", "10.0.0.0/16"));
    // An address that sorts before the stored one does not replace it.
    f.bind(device, &site, "10.0.5.1", NOW - DAY, None);
    assert_eq!(f.verdict(check, NOW + 1), "match");
    assert_eq!(stored(), pair("10.0.5.9", "10.0.0.0/16"));
    f.clear_feed();
    // The range goes: the address stays, in the other range.
    configure(&f.store, |checks| {
        checks.mobile_in_server_range.ranges.remove(0);
    })
    .unwrap();
    assert_eq!(f.verdict(check, NOW + 2), "match");
    assert_eq!(stored(), pair("10.0.5.9", "10.0.5.0/24"));
    // The address goes: the device moved within the ranges.
    assert_eq!(f.verdict(check, NOW + 100), "match");
    assert_eq!(stored(), pair("10.0.5.1", "10.0.5.0/24"));
    assert_eq!(f.reported(), []);
}

#[test]
fn a_range_of_a_removed_site_matches_nothing() {
    let f = checked();
    let check = Check::MobileInServerRange;
    let site = f.other_site();
    let device = f.add(1, |_| {});
    f.classify_as(device, mobile(MEDIUM));
    f.bind(device, &site, "10.0.0.5", NOW - DAY, None);
    configure(&f.store, |checks| {
        checks.mobile_in_server_range.enabled = true;
        checks.mobile_in_server_range.ranges = vec![range(&site, "10.0.0.0/24")];
    })
    .unwrap();
    assert_eq!(f.verdict(check, NOW), "match");
    f.dai().remove_site(CUSTOMER, &site, &NOW).unwrap();
    assert_eq!(f.verdict(check, NOW), "none");
    // It does not hinder a save of another check, or of its own.
    let saved = configure(&f.store, |checks| {
        checks.critical_without_owner.enabled = false;
        checks.mobile_in_server_range.grade_floor = DaiGradeFloor::High;
    })
    .unwrap();
    assert_eq!(
        saved.checks.mobile_in_server_range.ranges,
        [range(&site, "10.0.0.0/24")]
    );
    // Once dropped, it cannot come back.
    configure(&f.store, |checks| {
        checks.mobile_in_server_range.ranges.clear();
    })
    .unwrap();
    let error = configure(&f.store, |checks| {
        checks.mobile_in_server_range.ranges = vec![range(&site, "10.0.0.0/24")];
    })
    .unwrap_err();
    assert_eq!(
        error.downcast_ref(),
        Some(&DaiCheckError::UnknownRangeSite { site })
    );
}
