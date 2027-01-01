//! Tests that O5 decides no evidence gap, however late it is, where O4 does.

use super::cut_slot_tests::set_cut;
use super::lost_sensor_tests::{LOSS, gaps, give, status_gaps, three};
use super::*;
use crate::DaiCertainty;

/// How the collection of a kind of [`A`] is behind.
#[derive(Clone, Copy, Debug)]
enum Behind {
    Cursor,
    /// A slot waits, and the resolver point is not stored yet.
    Pending,
    /// A slot waits, and the stored resolver point with it.
    PendingAtPoint,
    Skipped,
    Cut,
}

const ALL: [Behind; 5] = [
    Behind::Cursor,
    Behind::Pending,
    Behind::PendingAtPoint,
    Behind::Skipped,
    Behind::Cut,
];

/// A device at 10.0.0.1, with everything delivered up to now and applied.
fn complete() -> Fixture {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &long_ack(m(0), "10.0.0.1", 1));
    for sensor in [A, B] {
        collecting(&f, sensor, NOW);
    }
    f
}

fn hold_back(f: &Fixture, kind: Kind, behind: Behind) {
    match behind {
        Behind::Cursor => set_cursor(f, A, kind, NOON - 5 * HOUR, true),
        Behind::Pending => {
            let db = f.db();
            let points = super::super::super::super::DAI_RESOLVER_POINTS;
            db.delete_cf(db.cf_handle(points).unwrap(), resolver_point_key(A))
                .unwrap();
            set_earliest(f, A, kind, m(10));
        }
        Behind::PendingAtPoint => {
            set_earliest(f, A, kind, m(10));
            set_resolver_point(f, A, Some(m(10)));
        }
        Behind::Skipped => set_gap(f, A, kind, m(10), m(25)),
        Behind::Cut => set_cut(f, (A, kind), m(20), 7),
    }
}

/// The answers at a time and for a window, of a device and of an address alone.
fn answers(f: &Fixture) -> Vec<DaiResolveAnswer> {
    ["10.0.0.1", "10.0.0.50"]
        .into_iter()
        .flat_map(|addr| [at(None, addr, m(22)), window(None, addr, m(15), m(22))])
        .map(|item| answer(f, item))
        .collect()
}

#[test]
fn a_late_o5_changes_no_answer_and_a_late_o4_does() {
    for behind in ALL {
        let f = complete();
        let before = answers(&f);
        let found: Vec<_> = before.iter().map(|a| (a.kind, a.certainty)).collect();
        let (device, plain) = (
            (DaiSubjectKind::Device, Some(DaiCertainty::High)),
            (DaiSubjectKind::Ip, None),
        );
        assert_eq!(found, [device, device, plain, plain]);

        hold_back(&f, Kind::Ntlm, behind);
        assert_eq!(answers(&f), before, "{behind:?}");

        hold_back(&f, Kind::Kerberos, behind);
        for (after, before) in answers(&f).iter().zip(&before) {
            let gap = if matches!(behind, Behind::Cut) && before.kind == DaiSubjectKind::Device {
                // It stays the answer, but not for sure.
                assert_eq!(after.certainty, Some(DaiCertainty::Low));
                DaiSubjectKind::Device
            } else {
                DaiSubjectKind::EvidenceGap
            };
            assert_eq!(after.kind, gap, "{behind:?}");
        }
    }
}

#[test]
fn a_pending_o1_beside_an_older_o5_decides_by_its_own_slot() {
    for behind in [Behind::Pending, Behind::PendingAtPoint] {
        for (kind, compared) in [(Kind::Ntlm, m(20)), (Kind::Kerberos, m(10))] {
            let f = complete();
            hold_back(&f, kind, behind);
            set_earliest(&f, A, Kind::DhcpLease, m(20));
            for (time, is_gap) in [(compared, false), (compared + 1, true)] {
                for item in [
                    at(None, "10.0.0.50", time),
                    window(None, "10.0.0.50", m(5), time),
                ] {
                    let is_found = answer(&f, item).kind == DaiSubjectKind::EvidenceGap;
                    assert_eq!(is_found, is_gap, "{behind:?} {kind:?} {time}");
                }
            }
        }
    }
}

/// As [`Behind::PendingAtPoint`], by an application that stores the point.
#[test]
fn an_o5_that_waits_to_be_applied_makes_no_gap() {
    let f = complete();
    let before = answers(&f);
    f.enqueue(A, &ntlm("10.0.0.1"), m(11), m(11));
    assert_eq!(f.apply(A, m(50)), Some(m(10)));
    assert_eq!(f.resolver_point(A), Some(m(10)));
    assert_eq!(answers(&f), before);
}

#[test]
fn a_sensor_that_moved_with_only_o5_behind_leaves_no_gap() {
    for behind in [Behind::Cursor, Behind::Pending, Behind::PendingAtPoint] {
        for (kind, leaves) in [(Kind::Ntlm, false), (Kind::Kerberos, true)] {
            let (f, _, east) = three(true);
            for sensor in [A, B, C] {
                collecting(&f, sensor, LOSS);
            }
            hold_back(&f, kind, behind);
            let times: Vec<i64> = (11..62).map(m).collect();
            let is_gap = vec![leaves; times.len()];
            assert_eq!(gaps(&f, &east, &times, LOSS), is_gap, "{behind:?} {kind:?}");
            give(&f, "a", OTHER, LOSS);
            assert_eq!(gaps(&f, &east, &times, LOSS), is_gap, "{behind:?} {kind:?}");
            let is_stored = !status_gaps(&f, CUSTOMER, LOSS).is_empty();
            assert_eq!(is_stored, leaves, "{behind:?} {kind:?}");
        }
    }
}

#[test]
fn the_collection_status_lists_o5_but_not_as_an_unsent_pair() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.store.dai_cursors(&[A.to_string()], m(0)).unwrap();
    let read = || {
        let status = f.store.dai_collection_status(CUSTOMER, NOW).unwrap();
        let site = &status.sites[0];
        let receipts: Vec<_> = site.receipts.iter().map(|r| (r.kind, r.time)).collect();
        let cursors = &status.sensors[0].cursors;
        let lag = cursors.iter().find(|c| c.kind == Kind::Ntlm).map(|c| c.lag);
        let is_unsent = site.unsent_pairs.iter().any(|(_, k)| *k == Kind::Ntlm);
        (receipts, lag, is_unsent)
    };
    let receipts = |time| {
        [
            (Kind::DhcpLease, None),
            (Kind::Kerberos, None),
            (Kind::Ntlm, time),
            (Kind::ArpPair, None),
            (Kind::RadiusSession, None),
            (Kind::Dhcpv6Lease, None),
        ]
    };
    assert_eq!(read(), (receipts(None).to_vec(), Some(NOW - m(0)), false));

    send(&f, A, Kind::Ntlm, m(0), m(0), None, m(6));
    set_receipt(&f, A, Kind::Ntlm, CUSTOMER, m(6));
    assert_eq!(
        read(),
        (receipts(Some(m(6))).to_vec(), Some(NOW - m(5)), false)
    );
    // The first send of O5 alone gives the sensor no compared time.
    assert_eq!(compared_cause(&f, at(None, "10.0.0.1", m(60))), None);
}
