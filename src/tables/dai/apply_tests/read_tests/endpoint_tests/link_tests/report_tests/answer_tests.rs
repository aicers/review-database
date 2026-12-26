//! Tests of what the reads make of the reports: the evidence source and the
//! certainty of an answer, past addresses, the explanation and the coverage.

use super::*;
use crate::{
    DaiCoverageCounts, DaiResolveOptions,
    tables::{
        DAI_CONFLICTS, DAI_COVERAGE_DAILY, DAI_IP_ACTIVITY,
        dai::apply_tests::read_tests::cut_slot_tests::set_cut,
    },
};

/// Returns the answer for [`X`] at `when` as of minute `now`.
fn resolved(w: &World, when: DaiResolveWhen, now: i64) -> DaiResolveAnswer {
    let item = DaiResolveItem {
        when,
        ..at(None, X, 0)
    };
    let options = DaiResolveOptions {
        with_explanation: true,
        with_past_ips: true,
        ..DaiResolveOptions::default()
    };
    w.store
        .dai_resolve(CUSTOMER, &[item], options, m(now))
        .unwrap()
        .remove(0)
        .unwrap()
}

fn is_high(w: &World, time: i64, now: i64) -> bool {
    let answer = resolved(w, DaiResolveWhen::At(m(time)), now);
    answer.certainty.unwrap() == DaiCertainty::High
}

fn is_high_over(w: &World, from: i64, to: i64, now: i64) -> bool {
    let when = DaiResolveWhen::Window {
        from: m(from),
        to: m(to),
    };
    resolved(w, when, now).certainty == Some(DaiCertainty::High)
}

/// Returns an office with a server that reports [`X`] confirmed from minute 0 to
/// `last`, which is stored exactly, and its device.
fn serving(last: i64) -> (World, Uuid) {
    let mut w = office();
    let device = w.server(1, 1, -30);
    for time in (0..last).step_by(60).chain([last]) {
        w.same_nics(1, time);
        w.told(1, X, 0, time);
        w.apply_at(&[1], time);
    }
    assert_eq!(w.rows_at(X), [(1, 0, last, true, None)]);
    (w, device)
}

#[test]
fn an_answer_from_a_report_names_it_as_its_source() {
    let (w, device) = serving(300);
    let answer = resolved(&w, DaiResolveWhen::At(m(100)), 301);
    assert_eq!(answer.subject, format!("dev:{device}"));
    let source = DaiEvidenceSource::Observation(SELF);
    assert_eq!(answer.evidence_sources, [source]);
    let explanation = answer.explanation.unwrap();
    assert_eq!(explanation.bindings.len(), 1);
    assert_eq!(explanation.bindings[0].evidence_kind, Some(SELF));
    assert_eq!(explanation.bindings[0].evidence, []);
    // The evidence rows of an explanation are those of the sensors.
    w.arp(1, X, 99);
    let explanation = resolved(&w, DaiResolveWhen::At(m(100)), 301).explanation;
    let evidence = &explanation.unwrap().bindings[0].evidence;
    assert_eq!((evidence.len(), evidence[0].kind), (1, Kind::ArpPair));
}

#[test]
fn a_server_that_keeps_its_address_is_certain_an_hour_after_its_first_report() {
    let day = 24 * 60;
    let mut w = office();
    let device = w.server(1, 1, -30);
    for time in (0..=3 * day).step_by(15) {
        if time % 120 == 0 {
            w.same_nics(1, time);
        }
        w.told(1, X, 0, time);
        w.apply_at(&[1], time);
    }
    let held = w.held(X);
    assert_eq!((held.len(), held[0].0, held[0].3), (1, 0, device));
    let now = 3 * day + 15;
    assert!(!is_high(&w, 59, now));
    for time in (60..=2 * day).step_by(97).chain([60, 3 * day]) {
        assert!(is_high(&w, time, now), "{time}");
    }
    assert!(is_high_over(&w, 60, 3 * day, now));
    assert!(!is_high_over(&w, 59, 3 * day, now));
}

#[test]
fn the_reports_have_to_reach_an_hour_past_the_answer() {
    // "12:00" is minute 720, and the reports reach to 11:00 or 11:30.
    let (w, _) = serving(660);
    assert!(is_high(&w, 675, 720));
    assert!(!is_high(&w, 630, 720));
    drop(w);
    let (w, _) = serving(690);
    assert!(is_high(&w, 630, 720));

    // On both sides of an hour, with the hour after the answer over.
    drop(w);
    let (w, _) = serving(300);
    assert!(is_high(&w, 240, 400));
    assert!(!is_high(&w, 241, 400));
    // The hour after 241 is over just before, at and just after "now". What was
    // reported at 300 is an hour ago at 360.
    assert!(!is_high(&w, 241, 302));
    assert!(!is_high(&w, 241, 301));
    assert!(is_high(&w, 241, 300));
    assert!(is_high(&w, 300, 359));
    assert!(is_high(&w, 300, 360 - 1));
    // The last report is just an hour ago, and longer.
    assert!(is_high(&w, 310, 360));
    assert!(!is_high(&w, 310, 361));
    // A window counts as a whole.
    assert!(is_high_over(&w, 60, 240, 400));
    assert!(!is_high_over(&w, 60, 241, 400));
    assert!(!is_high_over(&w, 59, 240, 400));
}

#[test]
fn a_gap_of_more_than_an_hour_makes_an_answer_uncertain() {
    for (second, certain) in [(160, true), (161, false)] {
        let (mut w, _) = serving(100);
        w.same_nics(1, second);
        w.told(1, X, second, second);
        w.apply_at(&[1], second);
        for time in [second + 60, second + 120, second + 180] {
            w.same_nics(1, time);
            w.told(1, X, second, time);
            w.apply_at(&[1], time);
        }
        // In the gap a binding is open either way.
        let now = second + 200;
        assert_eq!(is_high(&w, 99, now), certain, "{second}");
        assert_eq!(is_high(&w, second + 10, now), certain);
        assert!(is_high(&w, second + 70, now));
    }
}

#[test]
fn an_unconfirmed_report_makes_no_answer_certain() {
    let mut w = office();
    w.joins(1, &[wired(1, X)], -30);
    w.reports(1, X, 0, 300);
    for time in [0, 100, 200, 290] {
        assert!(!is_high(&w, time, 315), "{time}");
    }
}

#[test]
fn confirmed_reports_make_an_arp_binding_certain() {
    let mut w = office();
    let device = w.joins(1, &[wired(1, X)], -30);
    for time in (0..=300).step_by(5) {
        if time % 30 == 0 {
            w.arp(1, X, time);
        }
        w.told(1, X, 0, time);
        w.apply_at(&[1], time);
    }
    assert_eq!(w.held(X), [(0, 360, Kind::ArpPair, device)]);
    assert!(is_high(&w, 150, 315));
    let answer = resolved(&w, DaiResolveWhen::At(m(150)), 315);
    let source = DaiEvidenceSource::Observation(Kind::ArpPair);
    assert_eq!(answer.evidence_sources, [source]);
    // Not without the reports.
    let dai = w.dai();
    dai.delete_prefix(&dai.host_evidence, &customer_key(CUSTOMER))
        .unwrap();
    assert!(!is_high(&w, 150, 315));
}

/// Reports make no answer certain in a slot of which observations were left out.
#[test]
fn an_answer_from_reports_is_uncertain_in_a_cut_slot() {
    let (w, device) = serving(300);
    for sensor in [A, B] {
        collecting(&w, sensor, m(301));
    }
    set_cut(&w, (A, Kind::DhcpLease), m(150), 1);
    for (time, certainty) in [
        (149, DaiCertainty::High),
        (150, DaiCertainty::Low),
        (154, DaiCertainty::Low),
        (155, DaiCertainty::High),
    ] {
        assert_names(&w, (time, 301), device, certainty);
    }
}

/// Asserts that the answer at minute `time` as of minute `now` names `device`,
/// with no evidence gap, and is of `certainty`.
fn assert_names(w: &World, (time, now): (i64, i64), device: Uuid, certainty: DaiCertainty) {
    let answer = resolved(w, DaiResolveWhen::At(m(time)), now);
    assert_eq!(answer.kind, DaiSubjectKind::Device);
    assert_eq!(answer.subject, format!("dev:{device}"));
    assert_eq!(answer.certainty, Some(certainty));
}

/// Returns `body`, an O31, with the message `msg`.
fn with_msg(msg: DaiDhcpv6Msg, mut body: DaiObservationBody) -> DaiObservationBody {
    if let DaiObservationBody::Dhcpv6Lease { msg: of, .. } = &mut body {
        *of = msg;
    }
    body
}

#[test]
fn evidence_of_another_device_makes_an_answer_uncertain() {
    let inform = Lease {
        msg: DaiDhcpMsg::InformAck,
        ..lease(2, X, 200, 60)
    };
    let release = Lease::release(m(200), X, 2);
    // None of them opens a binding.
    let bodies = [
        (Kind::ArpPair, arp(2, X)),
        (Kind::DhcpLease, inform.body()),
        (Kind::DhcpLease, release.body()),
        // Of a session without any other record.
        (Kind::RadiusSession, session(2, X, 200, DaiAcctStatus::Stop)),
        (
            Kind::Dhcpv6Lease,
            with_msg(DaiDhcpv6Msg::Release, reply(2, X, 200, 3600)),
        ),
        (
            Kind::Dhcpv6Lease,
            with_msg(DaiDhcpv6Msg::Decline, reply(2, X, 200, 3600)),
        ),
        (Kind::Dhcpv6Lease, reply(2, X, 200, 0)),
        // Excluded, and so held by no device.
        (
            Kind::ArpPair,
            DaiObservationBody::ArpPair {
                mac: [0, 0, 0x5e, 0, 1, 7],
                ip: ip(X),
                vlan: None,
                gratuitous: false,
            },
        ),
        (
            Kind::NeighborDiscovery,
            ndp(2, X, DaiNeighborClaim::Claimed),
        ),
        (
            Kind::NeighborDiscovery,
            ndp(2, X, DaiNeighborClaim::Confirmed),
        ),
        (
            Kind::NeighborDiscovery,
            ndp(2, X, DaiNeighborClaim::Tentative),
        ),
    ];
    for (kind, body) in &bodies {
        let (w, device) = serving(600);
        // Gives MAC 2, which no endpoint reports, a device.
        w.applied(A, &lease(2, Y, 0, 86_400));
        assert_ne!(w.owner(2), device);
        assert_names(&w, (200, 601), device, DaiCertainty::High);
        w.observed(A, body, m(200), m(200));
        // It is stored, and does not take the address.
        let stored = [(200, *kind, Some(MacChoice::NotShared))];
        assert_eq!(w.results(X), stored, "{body:?}");
        assert_eq!(w.held(X), [(0, 660, SELF, device)], "{body:?}");
        assert_names(&w, (200, 601), device, DaiCertainty::Low);
        for (time, certain) in [(139, true), (140, false), (260, false), (261, true)] {
            assert_eq!(is_high(&w, time, 601), certain, "{body:?} {time}");
        }
    }
    // Evidence of its own does not.
    let (w, _) = serving(600);
    w.arp(1, X, 200);
    assert!(is_high(&w, 200, 601));
}

#[test]
fn an_answer_before_another_device_takes_the_address_is_uncertain() {
    // The evidence that opens a binding of the other device, by its minutes.
    let cases = [
        (Kind::DhcpLease, vec![(200, lease(2, X, 200, 3600).body())]),
        // Only the second sighting opens one.
        (Kind::ArpPair, vec![(200, arp(2, X)), (210, arp(2, X))]),
        (
            Kind::RadiusSession,
            vec![(200, session(2, X, 200, DaiAcctStatus::Start))],
        ),
        (Kind::Dhcpv6Lease, vec![(200, reply(2, X, 200, 3600))]),
    ];
    for (kind, evidence) in cases {
        let (w, device) = serving(600);
        // Gives MAC 2, which no endpoint reports, a device.
        w.applied(A, &lease(2, Y, 0, 86_400));
        let other = w.owner(2);
        assert_ne!(other, device);
        let reported = w.rows_at(X);
        assert_eq!(w.held(X), [(0, 660, SELF, device)]);
        assert_names(&w, (180, 601), device, DaiCertainty::High);

        let mut stored = Vec::new();
        for (time, body) in &evidence {
            w.observed(A, body, m(*time), m(*time));
            stored.push((*time, kind, Some(MacChoice::NotShared)));
        }
        assert_eq!(w.results(X), stored);
        let (opened, _) = evidence.last().unwrap();
        let held = w.held(X);
        assert_eq!(held[0], (0, *opened, SELF, device), "{held:?}");
        let (start, _, by, holder) = held[1];
        assert_eq!((start, by, holder), (*opened, kind, other), "{held:?}");

        // The reports still cover the answer, and nothing is in conflict.
        assert_eq!(w.rows_at(X), reported);
        assert_eq!(w.count(DAI_CONFLICTS), 0);
        assert_names(&w, (180, 601), device, DaiCertainty::Low);
        // It is the evidence that makes it uncertain, not the binding.
        let dai = w.dai();
        dai.delete_prefix(&dai.evidence, &customer_key(CUSTOMER))
            .unwrap();
        assert_names(&w, (180, 601), device, DaiCertainty::High);
    }
}

#[test]
fn a_confirmed_report_of_another_device_makes_an_answer_uncertain() {
    for confirmed in [false, true] {
        let (mut w, device) = serving(24 * 60 + 60);
        let start = 24 * 60 + 30;
        if confirmed {
            w.os_table(2, "server", "corp.example", "two", m(start));
        }
        w.nics(2, &[fixed(2, X)], start);
        w.alive(2, m(start));
        w.told(2, X, start + 30, start + 30);
        w.apply_at(&[2], start + 30);
        let now = start + 46;
        assert_eq!(w.device_at(X, start + 30), Some(device));
        assert_eq!(is_high(&w, start + 30, now), !confirmed);
        assert_eq!(is_high(&w, start - 30, now), !confirmed);
        assert!(is_high(&w, start - 31, now));
    }
}

#[test]
fn a_conflict_or_an_evidence_gap_leaves_an_answer_uncertain() {
    let (w, device) = serving(300);
    w.put_dispute(&mac_id(1), &[device, id(77)], Open);
    assert!(!is_high(&w, 200, 301));
    w.put_dispute(&mac_id(1), &[device, id(77)], Dismissed);
    assert!(is_high(&w, 200, 301));
    // The sensors are read up to minute 150.
    set_last_record(&w, A, m(300));
    set_cursor(&w, A, Kind::DhcpLease, m(150), true);
    let answer = resolved(&w, DaiResolveWhen::At(m(200)), 301);
    assert_eq!(answer.kind, DaiSubjectKind::EvidenceGap);
    assert_eq!(answer.certainty, Some(DaiCertainty::Low));
    assert!(is_high(&w, 100, 301));
}

#[test]
fn two_sightings_give_the_address_away_and_the_answer_is_uncertain() {
    let (w, _) = serving(300);
    w.arp(2, X, 200);
    w.arp(2, X, 210);
    let answer = resolved(&w, DaiResolveWhen::At(m(220)), 301);
    assert_eq!(answer.subject, format!("dev:{}", w.owner(2)));
    assert_eq!(answer.certainty, Some(DaiCertainty::Low));
}

#[test]
fn past_addresses_include_those_of_reports() {
    let mut w = office();
    let device = w.joins(1, &[wired(1, Y)], -30);
    w.reports(1, Y, 0, 60);
    let end = w.held(Y)[0].1;
    w.applied(A, &lease(1, X, 200, 3600));
    let answer = resolved(&w, DaiResolveWhen::At(m(210)), 211);
    assert_eq!(answer.subject, format!("dev:{device}"));
    let past = answer.past_ips.unwrap();
    assert_eq!(past.len(), 1);
    assert_eq!(
        (past[0].ip, past[0].start, past[0].end),
        (ip(Y), m(0), m(end))
    );
}

// ---- Coverage ----

#[test]
fn addresses_resolved_by_reports_are_a_group_of_the_coverage() {
    let mut w = office();
    w.joins(1, &[wired(1, X)], -30);
    w.reports(1, X, 0, 60);
    w.applied(A, &lease(2, Y, 10, 86_400));
    let site = w.site();
    let addrs = [X, Y, "10.0.0.52"];
    for addr in addrs {
        let row = ActivityRow {
            first_seen: m(30),
            last_seen: m(30),
        };
        let key = address_key(CUSTOMER, &site, ip(addr));
        w.put(DAI_IP_ACTIVITY, &key, &row);
    }
    let expected = DaiCoverageCounts {
        dhcp: 1,
        endpoint_report: 1,
        unresolved: 1,
        ..DaiCoverageCounts::default()
    };
    assert_eq!((expected.resolved(), expected.base()), (2, 3));
    let now = m(61);
    w.store.evaluate_dai_coverage(CUSTOMER, now).unwrap();
    let found = w.store.dai_coverage(CUSTOMER, now).unwrap();
    assert_eq!(found.sites[0].counts, expected);
    assert_eq!(found.sites[0].days.len(), 1);
    assert_eq!(found.sites[0].days[0].counts, expected);
    let subnets = w.store.dai_coverage_subnets(CUSTOMER, &site, now).unwrap();
    assert_eq!(subnets.len(), 1);
    assert_eq!(subnets[0].counts, expected);

    // The counts earlier releases stored, without `ipv6_not_visible`, without
    // `ndp` too, or without `endpoint_report` too, are read as they are.
    let (key, _) = w.rows_of(DAI_COVERAGE_DAILY, CUSTOMER).remove(0);
    let without_reports: [u64; 8] = [1, 2, 3, 4, 5, 6, 7, 300];
    let without_ndp: [u64; 9] = [1, 2, 3, 4, 5, 6, 7, 300, 400];
    let without_not_visible: [u64; 10] = [1, 2, 3, 4, 5, 6, 7, 300, 400, 500];
    let current: [u64; 11] = [1, 2, 3, 4, 5, 6, 7, 300, 400, 500, 600];
    let reads = |endpoint_report, ndp, ipv6_not_visible| {
        let stored = w.rows_of(DAI_COVERAGE_DAILY, CUSTOMER);
        let found = w.store.dai_coverage(CUSTOMER, now).unwrap();
        let expected = DaiCoverageCounts {
            dhcp: 1,
            dhcpv6: 2,
            arp: 3,
            radius: 4,
            fixed: 5,
            shared: 6,
            account_only: 7,
            unresolved: 300,
            endpoint_report,
            ndp,
            ipv6_not_visible,
        };
        assert_eq!(found.sites[0].days[0].counts, expected);
        assert_eq!(w.rows_of(DAI_COVERAGE_DAILY, CUSTOMER), stored);
    };
    w.put(DAI_COVERAGE_DAILY, &key, &without_reports);
    reads(0, 0, 0);
    w.put(DAI_COVERAGE_DAILY, &key, &without_ndp);
    reads(400, 0, 0);
    w.put(DAI_COVERAGE_DAILY, &key, &without_not_visible);
    reads(400, 500, 0);
    w.put(DAI_COVERAGE_DAILY, &key, &current);
    reads(400, 500, 600);
}
