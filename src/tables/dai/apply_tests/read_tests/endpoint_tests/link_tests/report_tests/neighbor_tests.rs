//! Tests of O37 (neighbor discovery) with the reports of endpoints: what each does to
//! the binding of the other, and what they make of an answer.

use super::*;

/// The address the tests are about.
const V: &str = "fd00::50";
const NDP: Kind = Kind::NeighborDiscovery;
const CLAIMED: DaiNeighborClaim = DaiNeighborClaim::Claimed;
const TENTATIVE: DaiNeighborClaim = DaiNeighborClaim::Tentative;

/// Applies an O37 of MAC `mac` at [`V`] with `claim` at minute `time`.
fn seen(w: &World, mac: u8, claim: DaiNeighborClaim, time: i64) {
    w.observed(A, &ndp(mac, V, claim), m(time), m(time));
}

/// Returns an office in which endpoint 1 is on a device with the MAC 1 and [`V`].
fn with_endpoint() -> (World, Uuid) {
    let mut w = office();
    let device = w.joins(1, &[wired(1, V)], 0);
    (w, device)
}

#[test]
fn each_claim_confirms_a_report() {
    for claim in CLAIMS {
        for late in [false, true] {
            let (mut w, _) = with_endpoint();
            if !late {
                seen(&w, 1, claim, 25);
            }
            w.told(1, V, 10, 30);
            w.apply_at(&[1], 30);
            assert_eq!(w.rows_at(V), [(1, 30, 30, !late, None)], "{claim:?}");
            if late {
                seen(&w, 1, claim, 25);
                assert_eq!(w.rows_at(V), [(1, 30, 30, true, None)], "{claim:?}");
            }
        }
    }
}

#[test]
fn a_confirmed_report_extends_an_o37_binding_of_its_device() {
    for claim in [CLAIMED, TENTATIVE] {
        for confirmed in [true, false] {
            let (mut w, device) = with_endpoint();
            seen(&w, 1, claim, 10);
            assert_eq!(w.held(V), [(10, 70, NDP, device)]);
            if !confirmed {
                // Without the MAC nothing confirms the report.
                let dai = w.dai();
                dai.delete_prefix(&dai.host_macs, &customer_key(CUSTOMER))
                    .unwrap();
            }
            w.told(1, V, 10, 30);
            w.apply_at(&[1], 30);
            let end = if confirmed { 90 } else { 70 };
            assert_eq!(w.held(V), [(10, end, NDP, device)], "{claim:?}");
            // Only a `Claimed` or a `Confirmed` removes the mark.
            let row = w.binding(V, m(10));
            assert_eq!(row.tentative, claim == TENTATIVE);
            assert_eq!(w.unused(), 0);
            w.assert_recomputes(V);
        }
    }
}

#[test]
fn a_report_is_not_used_while_an_o37_gives_the_address_to_another() {
    for claim in [CLAIMED, TENTATIVE] {
        let (mut w, _) = with_endpoint();
        seen(&w, 2, claim, 10);
        let held = [(10, 70, NDP, w.owner(2))];
        assert_eq!(w.held(V), held);
        w.told(1, V, 10, 30);
        w.apply_at(&[1], 30);
        assert_eq!(w.held(V), held, "{claim:?}");
        assert_eq!(w.rows_at(V), [(1, 30, 30, false, None)]);
        assert_eq!(w.unused(), 1);
        w.recompute_at(V);
        assert_eq!(w.held(V), held);
    }
}

#[test]
fn only_claimed_replaces_the_self_report_binding_of_its_device() {
    for claim in CLAIMS {
        let (mut w, device) = with_endpoint();
        w.reports(1, V, 10, 40);
        assert_eq!(w.held(V), [(10, 90, SELF, device)]);
        for time in [45, 51] {
            seen(&w, 1, claim, time);
        }
        if claim == CLAIMED {
            let held = [(10, 45, SELF, device), (45, 111, NDP, device)];
            assert_eq!(w.held(V), held);
        } else {
            assert_eq!(w.held(V), [(10, 90, SELF, device)], "{claim:?}");
        }
        assert_eq!(w.device(device).last_seen, Some(m(51)));
        w.assert_recomputes(V);
    }
}

#[test]
fn only_claimed_in_two_slots_takes_an_address_a_report_holds() {
    for claim in CLAIMS {
        let (mut w, device) = with_endpoint();
        w.reports(1, V, 10, 40);
        seen(&w, 2, claim, 45);
        assert_eq!(w.held(V), [(10, 90, SELF, device)], "{claim:?}");
        seen(&w, 2, claim, 51);
        if claim == CLAIMED {
            let held = [(10, 51, SELF, device), (51, 111, NDP, w.owner(2))];
            assert_eq!(w.held(V), held);
        } else {
            assert_eq!(w.held(V), [(10, 90, SELF, device)], "{claim:?}");
        }
        // Where a report starts before, the candidate plays no part.
        assert_eq!(w.count(crate::tables::DAI_ARP_IPS), 0);
        w.assert_recomputes(V);

        // An O37 of the bound device in between counts, whatever it says.
        drop(w);
        let (mut w, device) = with_endpoint();
        w.reports(1, V, 10, 40);
        seen(&w, 2, CLAIMED, 45);
        seen(&w, 1, claim, 48);
        seen(&w, 2, CLAIMED, 51);
        assert_eq!(w.device_at(V, 51), Some(device), "{claim:?}");
        w.assert_recomputes(V);
        assert_eq!(w.device_at(V, 51), Some(device), "{claim:?}");
    }
}

#[test]
fn only_claimed_counts_toward_taking_an_address_a_report_holds() {
    for claim in [DaiNeighborClaim::Confirmed, TENTATIVE] {
        let (mut w, device) = with_endpoint();
        w.reports(1, V, 10, 40);
        seen(&w, 2, claim, 45);
        seen(&w, 2, CLAIMED, 51);
        assert_eq!(w.held(V), [(10, 90, SELF, device)], "{claim:?}");
        seen(&w, 2, CLAIMED, 56);
        let held = [(10, 56, SELF, device), (56, 116, NDP, w.owner(2))];
        assert_eq!(w.held(V), held, "{claim:?}");
        w.assert_recomputes(V);
    }
}

#[test]
fn the_rows_decide_anew_whether_a_confirmed_opens_a_binding() {
    // A report of another endpoint, which no longer holds the address, starts before.
    let (mut w, _) = with_endpoint();
    w.reports(1, V, 10, 20);
    for time in [100, 106] {
        seen(&w, 2, DaiNeighborClaim::Confirmed, time);
    }
    let held = [
        (10, 80, SELF, w.device_of(1).unwrap()),
        (106, 166, NDP, w.owner(2)),
    ];
    assert_eq!(w.held(V)[1..], held[1..]);
    // A late one makes the first of the two open it, and is recorded.
    seen(&w, 2, DaiNeighborClaim::Confirmed, 95);
    assert_eq!(w.held(V)[1..], [(100, 166, NDP, w.owner(2))]);
    let opened = |w: &World| {
        let rows = w.rows_of(DAI_EVIDENCE, CUSTOMER);
        let mut opened: Vec<_> = rows
            .iter()
            .map(|(_, value)| deserialize::<EvidenceRow>(value).unwrap())
            .filter_map(|row| match row.arp {
                Some(ArpDecision::Confirmed { opened }) => Some((minute(row.first_seen), opened)),
                _ => None,
            })
            .collect();
        opened.sort_unstable();
        opened
    };
    assert_eq!(opened(&w), [(95, false), (100, true), (106, false)]);
    w.assert_recomputes(V);
    assert_eq!(opened(&w), [(95, false), (100, true), (106, false)]);
}

#[test]
fn confirmed_reports_make_an_answer_from_an_o37_binding_certain() {
    for claim in CLAIMS {
        let (mut w, device) = with_endpoint();
        seen(&w, 1, CLAIMED, 0);
        for time in (0..=300).step_by(5) {
            if time % 30 == 0 {
                seen(&w, 1, claim, time);
            }
            w.told(1, V, 0, time);
            w.apply_at(&[1], time);
        }
        assert_eq!(w.held(V), [(0, 360, NDP, device)]);
        let answer = w.answered(V, (150, 150), 315);
        assert_eq!(answer.certainty, Some(DaiCertainty::High), "{claim:?}");
        let source = DaiEvidenceSource::Observation(NDP);
        assert_eq!(answer.evidence_sources, [source]);
        // Not without the reports.
        let dai = w.dai();
        dai.delete_prefix(&dai.host_evidence, &customer_key(CUSTOMER))
            .unwrap();
        let answer = w.answered(V, (150, 150), 315);
        assert_eq!(answer.certainty, Some(DaiCertainty::Low), "{claim:?}");
    }
}
