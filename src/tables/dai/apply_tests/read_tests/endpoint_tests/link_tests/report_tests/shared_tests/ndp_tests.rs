//! Tests of O37 with a MAC that endpoints of several devices reported.

use super::{super::super::super::super::super::super::apply::ndp::NDP_EXCLUSION_IPS, *};

/// Applies an O37 of the docking station at [`X`] with `claim` at minute `time`.
fn docked(w: &World, claim: DaiNeighborClaim, time: i64) {
    seen_by(w, A, &ndp(DOCK, X, claim), time);
}

/// Returns the start and end of each binding at [`X`] in minutes, with its device and
/// whether it is marked as resting on a shared MAC and as tentative.
fn marked(w: &World) -> Vec<(i64, i64, Uuid, bool, bool)> {
    w.held(X)
        .into_iter()
        .map(|(start, end, kind, device)| {
            assert_eq!(kind, Kind::NeighborDiscovery);
            let row = w.binding(X, m(start));
            (start, end, device, row.shared_mac, row.tentative)
        })
        .collect()
}

/// Asserts that a recomputation from the start of each binding at [`X`] on, and all the
/// others of [`World::assert_keeps`], change nothing.
fn assert_keeps(w: &mut World) {
    let before = marked(w);
    for &(start, ..) in &before {
        for time in [m(start), m(start) + 1] {
            w.recompute_from(X, time);
            assert_eq!(marked(w), before, "from {time}");
        }
    }
    w.assert_keeps(X);
    assert_eq!(marked(w), before);
}

#[test]
fn each_claim_goes_to_the_pc_that_uses_the_docking_station() {
    for claim in CLAIMS {
        let (mut w, [a, b]) = dock();
        w.told(1, X, -100, -2);
        w.told(2, X, 3, 500);
        for time in [-60, -55, 10, 15] {
            docked(&w, claim, time);
        }
        let results = [-60, -55, 10, 15].map(|time| w.result_at(time));
        assert_eq!(results, [chosen(1), chosen(1), chosen(2), chosen(2)]);
        // A `Confirmed` alone binds in the second slot only.
        let (from_a, from_b) = match claim {
            DaiNeighborClaim::Confirmed => (-55, 15),
            _ => (-60, 10),
        };
        let tentative = claim == DaiNeighborClaim::Tentative;
        let expected = [
            (from_a, 5, a, false, tentative),
            (from_b, 75, b, false, tentative),
        ];
        assert_eq!(marked(&w), expected, "{claim:?}");
        assert_eq!(w.row_at(from_b).endpoint, Some(id(2)));
        assert_keeps(&mut w);
    }
}

#[test]
fn the_pc_is_chosen_again_for_each_claim_when_its_report_arrives_later() {
    for claim in CLAIMS {
        let (mut w, [a, b]) = dock();
        w.process(&[1, 2], m(-1));
        for time in [0, 6] {
            docked(&w, claim, time);
        }
        let start = if claim == DaiNeighborClaim::Confirmed {
            6
        } else {
            0
        };
        let tentative = claim == DaiNeighborClaim::Tentative;
        // Nobody known, so that it is of the holder of the MAC.
        assert_eq!(marked(&w), [(start, 66, a, true, tentative)], "{claim:?}");
        w.told(2, X, 5, 40);
        w.process(&[2], m(45));
        assert_eq!([0, 6].map(|time| w.result_at(time)), [chosen(2); 2]);
        // The report, applied at minute 30, extends the binding.
        assert_eq!(marked(&w), [(start, 90, b, false, tentative)], "{claim:?}");
        assert_keeps(&mut w);
    }
}

#[test]
fn an_o37_with_another_mark_opens_a_binding_of_its_own() {
    let tentative = DaiNeighborClaim::Tentative;
    for first in [DaiNeighborClaim::Claimed, tentative] {
        for claim in CLAIMS {
            let (mut w, [a, _]) = dock();
            // Decided at minute 0 and 50, and not at 30 and 33.
            w.told(1, X, -200, 200);
            w.told(2, X, 25, 35);
            docked(&w, first, 0);
            for time in [30, 33, 50] {
                docked(&w, claim, time);
            }
            // After a `Tentative` it is tentative only if the closed one was.
            let stays = first == tentative && claim == tentative;
            let expected = [
                (0, 30, a, false, first == tentative),
                (30, 50, a, true, stays),
                (50, 110, a, false, stays),
            ];
            assert_eq!(marked(&w), expected, "{first:?} {claim:?}");
            assert_keeps(&mut w);
        }
    }
}

#[test]
fn a_binding_the_rows_decided_outlives_the_retention_of_what_opened_it() {
    let tentative = DaiNeighborClaim::Tentative;
    let day = 24 * 60;
    // One opened by a second answer, and a check that replaced a binding with another
    // mark, which was not tentative.
    for claim in [DaiNeighborClaim::Confirmed, tentative] {
        let (w, [a, _]) = dock();
        w.update_settings(|update| {
            update.no_lease_inactivity_secs = 86_400;
            update.history_retention_days = Some(90);
        });
        w.told(1, X, -200, 200 * day);
        if claim == tentative {
            w.told(2, X, -5, 5);
            docked(&w, DaiNeighborClaim::Claimed, 0);
        } else {
            docked(&w, claim, 0);
        }
        docked(&w, claim, 20);
        for nth in 1..=120 {
            docked(&w, claim, 20 + 1200 * nth);
        }
        let held = (20, 20 + 1200 * 120 + day, a, false, false);
        assert_eq!(marked(&w).last(), Some(&held), "{claim:?}");
        w.retention(m(98 * day));
        assert_eq!(marked(&w), [held], "{claim:?}");
        // Late evidence of another device has the address recomputed each time.
        for time in [21, 50 * day, 97 * day] {
            w.enqueue(A, &ndp(3, X, tentative), m(time), m(time));
            let slot = slot_floor(m(time)).unwrap();
            let max = DAI_APPLY_DEFAULT_MAX_COUNT;
            w.store.apply_dai_slot(A, slot, max, m(98 * day)).unwrap();
            assert_eq!(marked(&w), [held], "{claim:?} {time}");
        }
    }
}

#[test]
fn an_exclusion_closes_the_binding_of_the_pc_that_used_the_mac() {
    let (mut w, [_, b]) = dock();
    w.told(2, X, -50, 60);
    docked(&w, DaiNeighborClaim::Claimed, 0);
    for nth in 1..NDP_EXCLUSION_IPS {
        let addr = format!("fd00::1:{nth:x}");
        w.enqueue(A, &ndp(DOCK, &addr, DaiNeighborClaim::Claimed), m(5), m(5));
    }
    w.apply(A, m(5));
    assert_eq!(marked(&w), [(0, 5, b, false, false)]);
    docked(&w, DaiNeighborClaim::Confirmed, 10);
    assert_eq!(w.result_at(10), chosen(2));
    assert_eq!(marked(&w), [(0, 5, b, false, false)]);
    assert_keeps(&mut w);
}
