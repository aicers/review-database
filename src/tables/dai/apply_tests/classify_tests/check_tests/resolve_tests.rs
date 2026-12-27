//! Tests of the criticality and the checks of a device in resolve answers.

use super::super::super::super::device::alias_key;
use super::super::super::super::observation::{GapRow, gap_key};
use super::*;
use crate::{
    DaiDeviceListRow, DaiResolveAnswer, DaiResolveOptions, DaiSharedIpEntry, DaiSubjectKind,
};

/// A time no catch-up gap covers.
const CLEAR: i64 = NOON + MINUTE;
/// The start of the catch-up gap [`resolvable`] stores, which is open to
/// [`NOW`].
const GAP: i64 = NOON + 30 * MINUTE;
const PAST: DaiResolveWhen = DaiResolveWhen::At(CLEAR);

/// The time, the window and the evidence gap a device is asked about.
const WHENS: [(DaiResolveWhen, DaiSubjectKind); 3] = [
    (PAST, DaiSubjectKind::Device),
    (
        DaiResolveWhen::Window {
            from: CLEAR,
            to: CLEAR + MINUTE,
        },
        DaiSubjectKind::Device,
    ),
    (DaiResolveWhen::At(GAP), DaiSubjectKind::EvidenceGap),
];

/// Returns a fixture as [`checked`] with a catch-up gap from [`GAP`] on, and
/// its default site.
fn resolvable() -> (Fixture, String) {
    let f = checked();
    let site = f.first_site();
    let key = gap_key(CUSTOMER, A, Kind::DhcpLease, GAP);
    f.put(
        super::super::super::super::super::DAI_SENSOR_GAPS,
        &key,
        &GapRow::everywhere(NOW),
    );
    (f, site)
}

/// Has every check on.
fn all_on(f: &Fixture, site: &str) {
    f.report("10.9.0.1", NOW);
    configure(&f.store, |checks| {
        checks.endpoint_missing.enabled = true;
        checks.mobile_in_server_range.enabled = true;
        checks.mobile_in_server_range.ranges = vec![range(site, "10.9.0.0/24")];
    })
    .unwrap();
}

/// Stores `device` as matching `checks`.
fn matched(f: &Fixture, device: Uuid, checks: &[Check]) {
    for check in checks {
        f.put(
            MATCHES,
            &match_key(CUSTOMER, *check, device),
            &MatchRow {
                first_matched_at: NOON,
                reason: DaiCheckReason::CriticalWithoutOwner,
            },
        );
    }
}

fn listed(f: &Fixture, device: Uuid) -> DaiDeviceListRow {
    let all = DaiPageRequest {
        from: None,
        direction: DaiPageDirection::Forward,
        limit: 100,
    };
    let filter = DaiDeviceFilter::default();
    let page = f.store.dai_devices(CUSTOMER, &filter, &all, NOW).unwrap();
    let row = page.rows.into_iter().find(|row| row.device == device);
    row.expect("the device is listed")
}

fn resolved(f: &Fixture, addr: &str, when: DaiResolveWhen) -> DaiResolveAnswer {
    let item = DaiResolveItem {
        site: None,
        sensors: Vec::new(),
        channels: Vec::new(),
        ip: ip(addr),
        when,
    };
    let answer = |options| {
        f.store
            .dai_resolve(CUSTOMER, std::slice::from_ref(&item), options, NOW)
            .unwrap()
            .remove(0)
            .unwrap()
    };
    let plain = answer(DaiResolveOptions::default());
    // The options have no part in them.
    let full = answer(DaiResolveOptions {
        with_explanation: true,
        with_accounts: true,
        with_past_ips: true,
    });
    assert_eq!(
        (full.criticality, &full.checks),
        (plain.criticality, &plain.checks)
    );
    plain
}

fn checks_of(answer: &DaiResolveAnswer) -> Vec<Check> {
    answer.checks.iter().copied().collect()
}

/// Asserts that `answer` names `device` with what the device list gives.
fn assert_as_listed(f: &Fixture, answer: &DaiResolveAnswer, device: Uuid) {
    let row = listed(f, device);
    assert_eq!(answer.subject, format!("dev:{device}"));
    assert_eq!(answer.criticality, row.criticality);
    assert_eq!(answer.checks, row.checks);
    assert_eq!(answer.classification, Some(row.classification));
}

#[test]
fn a_device_subject_has_the_criticality_and_checks_of_the_device_list() {
    let (f, site) = resolvable();
    all_on(&f, &site);
    let mut reversed = Check::ALL.to_vec();
    // The one no device matches.
    reversed.retain(|check| *check != Check::PrivilegedGroupAdded);
    reversed.reverse();
    for (n, addr, criticality, checks) in [
        (1, "10.0.0.1", None, &[][..]),
        (
            2,
            "10.0.0.2",
            Some(DaiCriticality::Normal),
            &[Check::EolOs][..],
        ),
        (
            3,
            "10.0.0.3",
            Some(DaiCriticality::Low),
            &[Check::MobileInServerRange, Check::EndpointMissing][..],
        ),
        (4, "10.0.0.4", Some(DaiCriticality::Critical), &reversed[..]),
    ] {
        let device = f.add(n, |row| row.criticality = criticality);
        f.bind_on(device, &site, addr, NOON, None);
        matched(&f, device, checks);
        let mut expected = checks.to_vec();
        expected.sort_unstable();
        for (when, kind) in WHENS {
            let answer = resolved(&f, addr, when);
            assert_eq!(answer.kind, kind, "{when:?}");
            assert_eq!(answer.criticality, criticality);
            assert_eq!(checks_of(&answer), expected);
            assert_as_listed(&f, &answer, device);
        }
    }
    let all = resolved(&f, "10.0.0.4", PAST);
    assert_eq!(
        checks_of(&all),
        [
            Check::EolOs,
            Check::EndpointMissing,
            Check::CriticalWithoutOwner,
            Check::MobileInServerRange,
            Check::DeviceSilent
        ]
    );
}

#[test]
fn a_check_turned_off_is_in_no_answer_before_the_next_evaluation() {
    let (f, site) = resolvable();
    let device = f.add_critical([1])[0];
    f.bind_on(device, &site, ADDR, NOON, None);
    f.evaluate_checks(NOW);
    matched(&f, device, &[Check::EolOs]);
    let both = [Check::EolOs, Check::CriticalWithoutOwner];
    assert_eq!(checks_of(&resolved(&f, ADDR, PAST)), both);
    configure(&f.store, |c| c.critical_without_owner.enabled = false).unwrap();
    assert_eq!(f.matching(Check::CriticalWithoutOwner), [device]);
    let answer = resolved(&f, ADDR, PAST);
    assert_eq!(checks_of(&answer), [Check::EolOs]);
    assert_as_listed(&f, &answer, device);
}

#[test]
fn a_fixed_ip_answers_with_the_values_of_its_device() {
    let (f, site) = resolvable();
    let device = f.add_critical([1])[0];
    f.put(
        super::super::super::super::super::DAI_FIXED_IPS,
        &address_key(CUSTOMER, &site, ip(ADDR)),
        &device,
    );
    f.evaluate_checks(NOW);
    for (when, kind) in WHENS {
        let answer = resolved(&f, ADDR, when);
        assert_eq!(answer.kind, kind);
        assert_eq!(checks_of(&answer), [Check::CriticalWithoutOwner]);
        assert_as_listed(&f, &answer, device);
    }
}

#[test]
fn a_past_time_has_the_values_of_now_also_after_a_merge() {
    let (f, site) = resolvable();
    f.applied(A, &Lease::ack(NOON, "10.0.0.1", 1));
    f.applied(A, &Lease::ack(NOON, "10.0.0.2", 2));
    let (absorbed, survivor) = (f.owner(1), f.owner(2));
    f.evaluate_checks(NOW - 1);
    let before = resolved(&f, "10.0.0.1", PAST);
    assert_eq!((before.criticality, checks_of(&before)), (None, vec![]));

    f.alter(survivor, |row| {
        row.criticality = Some(DaiCriticality::Critical);
    });
    f.evaluate_checks(NOW);
    let past = resolved(&f, "10.0.0.2", PAST);
    assert_eq!(past.criticality, Some(DaiCriticality::Critical));
    assert_eq!(checks_of(&past), [Check::CriticalWithoutOwner]);
    assert_as_listed(&f, &past, survivor);
    assert_as_listed(&f, &resolved(&f, "10.0.0.1", PAST), absorbed);

    f.store
        .merge_dai_devices(
            CUSTOMER,
            survivor,
            &[absorbed],
            &DaiDeviceContextEdit::default(),
        )
        .unwrap();
    // A binding that still names an old id is followed too.
    let old = uuid(7);
    f.put(
        super::super::super::super::super::DAI_DEVICE_ALIASES,
        &alias_key(CUSTOMER, old),
        &AliasRow {
            current: survivor,
            time: NOON,
            reason: AliasReason::Merged,
        },
    );
    f.bind_on(old, &site, "10.0.0.7", NOON, None);
    for addr in ["10.0.0.1", "10.0.0.7"] {
        let merged = resolved(&f, addr, PAST);
        assert_eq!(merged.criticality, Some(DaiCriticality::Critical));
        assert_eq!(checks_of(&merged), [Check::CriticalWithoutOwner]);
        assert_as_listed(&f, &merged, survivor);
    }
}

#[test]
fn a_subject_that_is_no_device_has_neither() {
    let (f, site) = resolvable();
    let devices = f.add_critical([1, 2]);
    f.bind_on(devices[0], &site, "10.0.0.1", NOON, Some(CLEAR));
    f.bind_on(devices[1], &site, "10.0.0.1", CLEAR, None);
    f.bind_on(devices[0], &site, "10.0.0.9", NOON, None);
    f.evaluate_checks(NOW);
    assert_eq!(f.matching(Check::CriticalWithoutOwner), devices);
    let entry = DaiSharedIpEntry {
        owner_device: Some(devices[0]),
        site,
        ip: ip("10.0.0.9"),
        memo: String::new(),
    };
    f.store
        .replace_dai_shared_ips(CUSTOMER, 0, &[entry], NOW - 1)
        .unwrap();
    let window = |to| DaiResolveWhen::Window { from: NOON, to };
    let gap = DaiResolveWhen::At(GAP);
    for (addr, when, kind) in [
        ("10.0.0.5", PAST, DaiSubjectKind::Ip),
        ("10.0.0.5", gap, DaiSubjectKind::EvidenceGap),
        ("10.0.0.1", window(CLEAR), DaiSubjectKind::Ambiguous),
        ("10.0.0.1", window(GAP), DaiSubjectKind::EvidenceGap),
        ("10.0.0.9", PAST, DaiSubjectKind::Ip),
        ("10.0.0.9", gap, DaiSubjectKind::EvidenceGap),
    ] {
        let answer = resolved(&f, addr, when);
        assert_eq!(answer.kind, kind, "{addr} {when:?}");
        assert!(answer.subject.starts_with("ip:"), "{}", answer.subject);
        assert_eq!((answer.criticality, checks_of(&answer)), (None, vec![]));
        assert_eq!(answer.classification, None);
        let owner = (addr == "10.0.0.9").then_some(devices[0]);
        assert_eq!(answer.owner_device, owner);
    }
}
