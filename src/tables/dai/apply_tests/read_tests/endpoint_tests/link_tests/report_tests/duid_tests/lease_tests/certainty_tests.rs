//! Tests of how certain an answer is that rests on a lease, what the reads show, and
//! what machine accounts do to one.

use super::*;

const HIGH: Option<DaiCertainty> = Some(DaiCertainty::High);
const LOW: Option<DaiCertainty> = Some(DaiCertainty::Low);

/// Returns an office in which the lease of [`V`] from minute 0 on is of the device of
/// MAC 1, by the MAC in the DUID.
fn leased() -> World {
    let mut w = office();
    w.pc(1);
    w.gives(&with_mac(1, 1, V, 0));
    w
}

#[test]
fn another_device_that_claims_the_address_in_two_slots_makes_it_uncertain() {
    // One slot changes nothing, nor do two devices, other claims or the device itself.
    for seen in [
        &[(6, Claimed, 100), (6, Claimed, 104)][..],
        &[(6, Claimed, 100), (7, Claimed, 106)],
        &[(6, Confirmed, 100), (6, Tentative, 106), (6, Claimed, 111)],
        &[(1, Claimed, 100), (1, Claimed, 106)],
        &[(6, Claimed, 100), (6, Claimed, 161)],
    ] {
        let w = leased();
        for &(mac, claim, time) in seen {
            w.seen(mac, claim, time);
        }
        assert_eq!(w.sure_at(V, 0..=300, 400), HIGH, "{seen:?}");
    }
    let w = leased();
    w.seen(6, Claimed, 100);
    w.seen(6, Claimed, 130);
    // From the second one to an hour after the first one.
    for (minutes, expected) in [
        (50..=50, HIGH),
        (129..=129, HIGH),
        (130..=130, LOW),
        (160..=160, LOW),
        (161..=161, HIGH),
        (0..=129, HIGH),
        (0..=130, LOW),
        (140..=150, LOW),
        (160..=300, LOW),
        (161..=300, HIGH),
        (0..=300, LOW),
    ] {
        assert_eq!(w.sure_at(V, minutes.clone(), 400), expected, "{minutes:?}");
    }
    // The binding does not change.
    assert_eq!(w.bound(), [(0, LASTS, V6, 1, false)]);
    let answer = w.answered(V, (140, 140), 400);
    assert_eq!(answer.devices, [w.owner(1)]);
}

#[test]
fn a_slot_before_the_lease_and_a_device_merged_since() {
    // What was seen before the lease counts for the hour too.
    let mut w = office();
    w.pc(1);
    w.seen(6, Claimed, -20);
    w.seen(6, Claimed, -10);
    w.gives(&with_mac(1, 1, V, 0));
    assert_eq!(w.sure_at(V, 40..=40, 200), LOW);
    assert_eq!(w.sure_at(V, 41..=41, 200), HIGH);
    // One device now, it was no other.
    merge_in(&w.dai(), w.owner(1), &[w.owner(6)]).unwrap();
    assert_eq!(w.sure_at(V, 20..=20, 200), HIGH);
}

#[test]
fn excluded_o37s_make_nothing_uncertain() {
    let w = leased();
    for nth in 0..64 {
        let body = ndp(6, &format!("fd00:0:0:2::{nth:x}"), Claimed);
        w.enqueue(A, &body, m(90), m(90));
    }
    w.apply(A, m(90));
    w.seen(6, Claimed, 100);
    w.seen(6, Claimed, 106);
    assert_eq!(w.sure_at(V, 110..=110, 400), HIGH);
}

#[test]
fn both_reads_tell_that_neighbor_discovery_showed_the_device() {
    let mut w = after(&[Reply(1, 0), Seen(5, Claimed, 1)]);
    w.pc(1);
    w.put_link(1, (1, false, 10));
    w.gives(&given(1, V, 60));
    for (mac, minutes, by_ndp) in [(5, (30, 30), true), (1, (90, 90), false)] {
        let answer = w.answered(V, minutes, 100);
        assert_eq!(answer.devices, [w.owner(mac)]);
        assert_eq!(answer.certainty, if by_ndp { LOW } else { HIGH });
        let bindings = answer.explanation.unwrap().bindings;
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0].device_by_ndp, by_ndp);
        assert_eq!(bindings[0].evidence_kind, Some(V6));
        let history = w.detail_at(w.owner(mac), m(100)).ip_history;
        let marks: Vec<bool> = history
            .iter()
            .filter(|it| it.ip == ip(V))
            .map(|it| it.device_by_ndp)
            .collect();
        assert_eq!(marks, [by_ndp]);
    }
}

#[test]
fn confirmed_reports_make_a_lease_neighbor_discovery_found_certain() {
    // MAC 1 is that of the PC of endpoint 1, which reports the address or does not.
    for reports in [true, false] {
        let mut w = office();
        w.pc(1);
        w.gives(&with_mac(1, LOST, V, 0));
        w.seen(1, Claimed, 1);
        assert_eq!(w.by(0), By::Ndp(1));
        for time in (0..=400).step_by(20) {
            w.seen(1, Confirmed, time + 2);
            if reports {
                w.told(1, V, 1, time + 3);
                w.apply_at(&[1], time + 3);
            }
        }
        let bound = w.bound();
        assert!(bound[0].4, "{bound:?}");
        assert_eq!(w.device_at(V, 200), Some(w.owner(1)));
        let expected = if reports { HIGH } else { LOW };
        assert_eq!(w.sure_at(V, 200..=200, 500), expected);
    }
}

#[test]
fn a_reply_whose_decision_an_exclusion_ended_shows_no_device() {
    // Whatever its DUID holds: the MAC in that did not decide it.
    for mac in [None, Some(LOST)] {
        let mut w = office();
        w.pc(1);
        // The reports would link the DUID otherwise.
        w.put_link(1, (1, true, 0));
        for time in (0..=400).step_by(20) {
            if time % 200 == 0 && time < 400 {
                w.gives(&o31(DaiDhcpv6Msg::Reply, 1, mac, V, time));
                w.seen(1, Claimed, time + 1);
            }
            if time == 200 {
                exclusion_tests::exclude(&w, 1, 100);
            }
            // Excluded, they still confirm the reports.
            w.seen(1, Confirmed, time + 2);
            w.told(1, V, 1, time + 3);
            w.apply_at(&[1], time + 3);
        }
        assert_eq!([0, 200].map(|time| w.by(time)), [By::Ndp(1); 2]);
        assert_eq!(w.bound()[0], shown(0, 100, 1));
        assert_eq!(w.device_at(V, 230), Some(w.owner(1)));
        assert_eq!(w.sure_at(V, 230..=230, 500), HIGH, "{mac:?}");
    }
}

#[test]
fn an_empty_reply_shows_no_device_whatever_its_duid_holds() {
    for mac in [None, Some(LOST)] {
        let mut w = office();
        w.pc(1);
        // The reports would link the DUID otherwise.
        w.put_link(1, (1, true, 0));
        for time in (0..=400).step_by(20) {
            // Too far apart to show the device of the lease.
            if time % 80 == 0 {
                w.seen(1, Confirmed, time);
            }
            w.told(1, V, 1, time + 3);
            w.apply_at(&[1], time + 3);
        }
        let sure = || w.sure_at(V, 230..=230, 500);
        assert_eq!(sure(), HIGH, "{mac:?}");
        w.gives(&o31(DaiDhcpv6Msg::Reply, 1, mac, V, 200));
        assert_eq!(w.by(200), By::Nothing);
        assert_eq!(w.device_at(V, 230), Some(w.owner(1)));
        assert_eq!(sure(), HIGH, "{mac:?}");
        // Nor once a device has the MAC, also at the time of the Reply.
        w.applied(A, &lease(LOST, Y, 190, 86_400));
        assert_eq!(w.by(200), By::Nothing);
        assert_eq!(sure(), HIGH, "{mac:?}");
    }
}

#[test]
fn a_verified_o4_neither_attaches_to_a_lease_neighbor_discovery_found_nor_extends_it() {
    let w = after(&[Reply(1, 0), Seen(5, Claimed, 1)]);
    let bound = w.bound();
    w.observed(A, &verified(V, "host5$"), m(10), m(12));
    assert_eq!(w.bound(), bound);
    let device = w.device(w.owner(5));
    assert_eq!(device.identifiers, [mac_id(5)]);
    assert_eq!(device.last_seen, Some(m(12)));
    w.stays();
    // It does to one the client id told.
    drop(w);
    let w = leased();
    w.observed(A, &verified(V, "host1$"), m(10), m(12));
    assert_eq!(w.bound(), [(0, 12 + LASTS, V6, 1, false)]);
    assert_eq!(
        w.holder(&account_id("HOST1$@CORP.EXAMPLE")),
        Some(w.owner(1))
    );
}

#[test]
fn the_other_binding_evidence_replaces_a_lease_neighbor_discovery_found() {
    let w = after(&[Reply(1, 0), Seen(5, Claimed, 1)]);
    w.applied(A, &lease(5, V, 30, 86_400));
    assert_eq!(w.held(V)[0].1, 30, "also of the same device");
    assert_eq!(w.held(V)[1].2, Kind::DhcpLease);
    w.stays();
}
