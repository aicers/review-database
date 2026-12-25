//! Tests of what the reads tell of a MAC several devices share: which bindings,
//! answers and identifiers are marked, and when a mark goes.

use super::*;
use crate::{
    DaiSubjectKind,
    tables::{DAI_CURSORS, DAI_FIXED_IPS},
};

const LOW: Option<DaiCertainty> = Some(DaiCertainty::Low);

/// Returns whether the explanation of `answer` marks each binding, by start.
fn explained(answer: &DaiResolveAnswer) -> Vec<bool> {
    let bindings = &answer.explanation.as_ref().unwrap().bindings;
    bindings.iter().map(|it| it.shared_adapter).collect()
}

/// Asserts that every read marks the binding in effect at [`X`] at minute `time`, of
/// `device`, or does not, as `marked` says.
fn assert_marked(w: &World, time: i64, device: Uuid, marked: bool, context: &str) {
    assert_marked_over(w, (time, time), device, marked, context);
}

/// Asserts what [`assert_marked`] does of the one binding in effect at [`X`] over the
/// minutes of `window`, as of the minute after it.
fn assert_marked_over(w: &World, window: (i64, i64), device: Uuid, marked: bool, context: &str) {
    let context = format!("{context} {window:?}");
    let answer = w.answered(X, window, window.1 + 1);
    assert_eq!(answer.devices, [device], "{context}");
    assert_eq!(answer.shared_adapter, marked, "{context}");
    assert_eq!(explained(&answer), [marked], "{context}");
    if marked {
        assert_eq!(answer.certainty, LOW, "{context}");
    }
    let start = answer.explanation.unwrap().bindings[0].start;
    let marks = w.marks_of(device, X);
    assert!(marks.contains(&(minute(start), marked)), "{context}");
}

/// Returns the MACs of `device` that its detail marks as of `now`, having asserted
/// that no other identifier is marked and that the list of the MACs it shares agrees,
/// if it has an endpoint.
fn marked_macs(w: &World, device: Uuid, now: i64) -> Vec<Identifier> {
    let marked: Vec<Identifier> = w
        .detail_at(device, now)
        .identifiers
        .iter()
        .filter(|held| held.shared_adapter)
        .map(|held| (&held.identifier).into())
        .collect();
    assert!(marked.iter().all(|id| id.kind == IdentifierKind::Mac));
    if !w.device(device).endpoints().unwrap().is_empty() {
        let shared = w.store.dai_shared_macs(CUSTOMER, device, now).unwrap();
        let held = w.ids(device);
        let listed: Vec<_> = shared
            .iter()
            .map(|it| Identifier::mac(&it.mac))
            .filter(|id| held.contains(id))
            .collect();
        assert_eq!(marked, listed);
    }
    marked
}

// ---- Bindings and answers ----

#[test]
fn only_what_rests_on_undecided_evidence_is_marked() {
    for kind in BINDING_KINDS {
        let (w, [a, b]) = dock();
        // Evidence at minute 0 is B's, that at 30 and 36 of nobody known, and that at
        // 70 A's. An O20 or O37 has the address of B with its second slot
        // only.
        w.told(2, X, -100, 5);
        w.told(1, X, 60, 100);
        for time in [0, 30, 36, 70] {
            seen_by(&w, A, &evidence_of(kind, DOCK, time), time);
        }
        let results = [0, 30, 36, 70].map(|time| w.result_at(time));
        assert_eq!(results, [chosen(2), Undecided, Undecided, chosen(1)]);
        let context = format!("{kind:?}");
        let expected: &[(i64, bool)] = match kind {
            Kind::ArpPair | Kind::NeighborDiscovery => &[(36, true), (70, false)],
            // A session has a binding of its own.
            Kind::RadiusSession => &[(30, true), (36, true), (70, false)],
            _ => &[(30, true), (70, false)],
        };
        assert_eq!(w.marks_of(a, X), expected, "{context}");
        assert_eq!(w.marks_of(b, X), [(0, false)], "{context}");

        assert_marked(&w, 5, b, false, &context);
        assert_marked(&w, 40, a, true, &context);
        assert_marked(&w, 75, a, false, &context);

        // Over windows: of B alone, of A with one of several bindings marked, of A
        // without, and of both.
        let found = w.answered(X, (1, 20), 90);
        assert_eq!(
            (found.devices.as_slice(), found.shared_adapter),
            (&[b][..], false)
        );
        let found = w.answered(X, (40, 80), 90);
        assert_eq!(
            (found.devices.as_slice(), found.shared_adapter),
            (&[a][..], true)
        );
        assert_eq!(found.certainty, LOW, "{context}");
        assert_eq!(explained(&found), [true, false], "{context}");
        let found = w.answered(X, (72, 80), 90);
        assert_eq!(
            (found.devices.as_slice(), found.shared_adapter),
            (&[a][..], false)
        );
        let found = w.answered(X, (1, 40), 90);
        assert_eq!(found.kind, DaiSubjectKind::Ambiguous, "{context}");
        assert!(!found.shared_adapter, "{context}");
        assert!(explained(&found).contains(&true), "{context}");
    }
}

#[test]
fn an_answer_that_names_no_device_or_rests_on_a_fixed_address_is_not_marked() {
    let (w, [a, b]) = dock();
    w.applied(A, &lease(DOCK, X, 0, 600));
    assert_eq!(w.held(X), [(0, 20, Kind::DhcpLease, a)]);
    let marked = |window, now| {
        let answer = w.answered(X, window, now);
        (answer.kind, answer.shared_adapter)
    };
    assert_eq!(marked((5, 5), 50), (DaiSubjectKind::Device, true));
    assert_eq!(marked((30, 30), 50), (DaiSubjectKind::Ip, false));

    // With the address fixed to the holder of the MAC, and to the other PC.
    let key = address_key(CUSTOMER, &w.site(), ip(X));
    w.put(DAI_FIXED_IPS, &key, &a);
    assert_eq!(marked((30, 30), 50), (DaiSubjectKind::Device, false));
    assert_eq!(marked((5, 30), 50), (DaiSubjectKind::Device, true));
    w.put(DAI_FIXED_IPS, &key, &b);
    assert_eq!(marked((5, 30), 50), (DaiSubjectKind::Ambiguous, false));

    // Evidence gaps that name the device of the binding, that of the fixed address
    // alone, and none.
    set_cursor(&w, A, Kind::DhcpLease, m(2), true);
    set_last_record(&w, A, m(50));
    let gap = DaiSubjectKind::EvidenceGap;
    assert_eq!(marked((5, 5), 50), (gap, true));
    assert_eq!(marked((30, 30), 50), (gap, false));
    assert_eq!(marked((5, 30), 50), (gap, false));
    w.dai().delete_prefix(&w.dai().fixed_ips, &key).unwrap();
    assert_eq!(marked((30, 30), 50), (gap, false));
    let dai = w.dai();
    dai.delete_prefix(&dai.cursors, &[]).unwrap();
    assert_eq!(w.rows(DAI_CURSORS).len(), 0);

    // An address declared shared is that of no device.
    w.share(&[X], 40);
    let answer = w.answered(X, (5, 5), 50);
    assert!(!answer.subject.starts_with("dev:"));
    assert!(!answer.shared_adapter);
}

#[test]
fn a_binding_decided_within_the_hour_loses_its_mark() {
    for kind in BINDING_KINDS {
        for (now, decided) in [(60, true), (61, false)] {
            for recomputed_before in [false, true] {
                let (mut w, [a, b]) = dock();
                w.process(&[1, 2], m(-1));
                seen_by(&w, A, &evidence_of(kind, DOCK, 0), 0);
                let context = format!("{kind:?} {now} {recomputed_before}");
                let assert_all = |w: &World, device, marked| {
                    assert_marked(w, 1, device, marked, &context);
                    assert_marked_over(w, (1, 20), device, marked, &context);
                    assert_eq!(w.marks_of(device, X), [(0, marked)], "{context}");
                };
                assert_all(&w, a, true);
                if recomputed_before {
                    w.recompute_at(X);
                    assert_all(&w, a, true);
                }
                // The report of B arrives.
                w.told(2, X, 5, 58);
                w.process(&[2], m(now));
                assert_eq!(w.result_at(0) == chosen(2), decided, "{context}");
                let device = if decided { b } else { a };
                assert_all(&w, device, !decided);
                assert_eq!(w.marks_of(a, X).contains(&(0, true)), !decided);
                w.recompute_at(X);
                assert_all(&w, device, !decided);
            }
        }
    }
}

#[test]
fn a_marked_binding_keeps_its_mark_while_reports_extend_it() {
    let (mut w, [a, _]) = undecidable();
    w.applied(A, &lease(DOCK, X, 0, 3600));
    assert_eq!(w.held(X), [(0, 120, Kind::DhcpLease, a)]);
    w.same_nics(1, 30);
    w.apply_at(&[1], 40);
    assert_eq!(w.held(X), [(0, 160, Kind::DhcpLease, a)]);
    for time in [0, 119, 150] {
        assert_marked(&w, time, a, true, "extended");
    }
    w.recompute_at(X);
    assert_marked(&w, 150, a, true, "recomputed");
}

// ---- Identifiers ----

#[test]
fn a_mac_that_endpoints_of_several_devices_reported_is_marked() {
    for holder_reports in [true, false] {
        let mut w = office();
        // Unless the first PC does, the device of a lease holds the MAC.
        if !holder_reports {
            w.applied(A, &lease(DOCK, X, -400, 300));
        }
        let first = w.joins(1, &[wired(1, OWN[0])], -300);
        w.nics(1, &[wired(1, OWN[0]), wired(DOCK, X)], -295);
        w.alive(1, m(-290));
        let holder = w.owner(DOCK);
        assert_eq!(holder == first, holder_reports);
        let endpoints = w.device(holder).endpoints().unwrap();
        assert_eq!(endpoints.is_empty(), !holder_reports);
        assert_eq!(marked_macs(&w, holder, m(0)), [], "one reported it");
        // An endpoint without a device does not count.
        w.nics(3, &[wired(DOCK, X)], -260);
        assert_eq!(w.device_of(3), None);
        assert_eq!(marked_macs(&w, holder, m(0)), []);
        let second = w.joins(2, &[wired(2, OWN[1])], -250);
        w.nics(2, &[wired(2, OWN[1]), wired(DOCK, X)], -200);
        w.alive(2, m(-190));
        assert_ne!(second, holder);
        assert_eq!(marked_macs(&w, holder, m(0)), [mac_id(DOCK)]);
        // It is an identifier of its holder only.
        assert_eq!(marked_macs(&w, second, m(0)), []);

        // Until 30 days after the last report of the second one.
        w.same_nics(1, MONTH);
        let last = m(-200) + 30 * DAY;
        assert_eq!(marked_macs(&w, holder, last), [mac_id(DOCK)]);
        assert_eq!(marked_macs(&w, holder, last + 1), []);
    }
}

#[test]
fn a_merge_ends_the_mark_of_the_mac_and_not_that_of_a_binding() {
    for kind in [Kind::DhcpLease, Kind::ArpPair, Kind::RadiusSession] {
        for with_third in [false, true] {
            let (mut w, [a, b]) = undecidable();
            if with_third {
                w.docks(3, -280);
            }
            seen_by(&w, A, &evidence_of(kind, DOCK, 0), 0);
            let context = format!("{kind:?} {with_third}");
            let assert_all = |w: &World, device| {
                assert_marked(w, 5, device, true, &context);
                assert_marked_over(w, (1, 20), device, true, &context);
                assert_eq!(w.marks_of(device, X), [(0, true)], "{context}");
            };
            assert_eq!(marked_macs(&w, a, m(1)), [mac_id(DOCK)], "{context}");
            assert_all(&w, a);
            merge_in(&w.dai(), b, &[a]).unwrap();
            let expected = Vec::from_iter(with_third.then(|| mac_id(DOCK)));
            // An old id names the survivor.
            for device in [a, b] {
                let detail = w.detail_at(device, m(1));
                assert_eq!(detail.device, b, "{context}");
            }
            assert!(w.ids(b).contains(&mac_id(DOCK)), "{context}");
            assert_eq!(marked_macs(&w, b, m(1)), expected, "{context}");
            assert_all(&w, b);
            w.recompute_at(X);
            assert_eq!(marked_macs(&w, b, m(1)), expected, "{context}");
            assert_all(&w, b);
        }
    }
}

#[test]
fn nothing_is_marked_without_endpoints() {
    for kind in BINDING_KINDS {
        let w = office();
        // Not every kind creates the device of a MAC.
        w.applied(A, &lease(DOCK, Y, -10, 86_400));
        for time in [0, 30, 36] {
            seen_by(&w, A, &evidence_of(kind, DOCK, time), time);
        }
        let device = w.owner(DOCK);
        let marks = w.marks_of(device, X);
        assert!(!marks.is_empty(), "{kind:?}");
        assert!(marks.iter().all(|(_, marked)| !marked), "{kind:?}");
        let detail = w.detail_at(device, m(40));
        assert!(detail.identifiers.iter().all(|it| !it.shared_adapter));
        for window in [(1, 1), (40, 40), (1, 40)] {
            let answer = w.answered(X, window, 41);
            assert_eq!(
                (&answer.devices[..], answer.shared_adapter),
                (&[device][..], false)
            );
            assert!(!explained(&answer).contains(&true), "{kind:?}");
        }
    }
}

#[test]
fn a_detail_reads_the_reported_macs_of_its_device_only() {
    let (w, [a, b]) = dock();
    // Rows nothing can read, of a MAC of no device and of that of B.
    let spoil = |mac: u8| {
        let key = host_mac_key(CUSTOMER, &mac_id(mac).value, id(6));
        w.db().put_cf(w.dai().host_macs.cf, &key, []).unwrap();
    };
    spoil(77);
    spoil(2);
    let detail = |device| w.store.dai_device(CUSTOMER, device, m(0));
    assert!(detail(a).is_ok());
    assert!(detail(b).is_err());
}
