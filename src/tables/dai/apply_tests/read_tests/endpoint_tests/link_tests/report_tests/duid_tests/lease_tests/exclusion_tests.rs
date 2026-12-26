//! Tests of the exclusion of a MAC that decided the device of a lease.

use std::ops::Range;

use super::super::super::super::super::super::super::super::apply::ndp::NDP_EXCLUSION_IPS;
use super::*;
use crate::tables::DAI_NDP_EXCLUSIONS;

/// Applies O37s of MAC `mac` at the other addresses `which` at minute `time`, each seen
/// by `sensor` and on `vlan`.
fn sweep_in(
    dai: &Dai<'_>,
    (sensor, vlan): (&str, Option<u16>),
    mac: u8,
    which: Range<usize>,
    time: i64,
) {
    let slot = slot_floor(m(time)).unwrap();
    for nth in which {
        let mut body = ndp(mac, &format!("fd00:0:0:2::{nth:x}"), Claimed);
        if let DaiObservationBody::NeighborDiscovery { vlan: on, .. } = &mut body {
            *on = vlan;
        }
        enqueue_in(dai, sensor, slot, &body, m(time), m(time));
    }
    dai.apply_slot(sensor, slot, DAI_APPLY_DEFAULT_MAX_COUNT, NOON)
        .unwrap();
}

/// Has MAC `mac` excluded at minute `time` by its O37s at other addresses alone.
pub(super) fn exclude(w: &World, mac: u8, time: i64) {
    sweep_in(&w.dai(), (A, None), mac, 0..NDP_EXCLUSION_IPS, time);
}

#[test]
fn the_sixty_fourth_address_ends_the_lease_binding() {
    let w = after(&[Reply(1, 0), Seen(5, Claimed, 1)]);
    // The lease is one of the addresses.
    let others = NDP_EXCLUSION_IPS - 1;
    sweep_in(&w.dai(), (A, None), 5, 0..others - 1, 20);
    assert_eq!(w.bound(), [shown(0, LASTS, 5)]);
    sweep_in(&w.dai(), (A, None), 5, others - 1..others, 30);
    assert_eq!(w.bound(), [shown(0, 30, 5)]);
    let row = w.binding(V, m(0));
    assert_eq!((row.end_estimated, row.exclusion_close), (true, true));
    w.stays();
    // Neither a renewal nor a recomputation opens it again, also once the MAC is below
    // the limit.
    for time in [40, 700, 1400] {
        w.gives(&given(1, V, time));
        assert_eq!(w.by(time), By::Nothing, "{time}");
        assert_eq!(w.bound(), [shown(0, 30, 5)], "{time}");
        w.stays();
    }
    let below = 30 + 24 * 60 + 60;
    w.gives(&given(1, V, below));
    assert_eq!(w.by(below), By::Nothing);
    // A new O37 of it decides the Replies since.
    w.seen(5, Claimed, below + 10);
    let steps = [0, 40, 700, 1400, below].map(|time| w.by(time));
    assert_eq!(steps, [By::Ndp(5); 5]);
    assert_eq!(
        w.bound(),
        [shown(0, 30, 5), shown(40, below + LASTS, 5)],
        "from the first empty one on"
    );
    w.stays();
}

#[test]
fn an_o37_from_before_an_exclusion_fills_the_replies_before_it_only() {
    // At 10:30 the MAC has no binding at the address, and its O37 of 10:02 comes later.
    let w = after(&[Reply(1, 0), Reply(1, 60)]);
    exclude(&w, 5, 30);
    assert_eq!(w.count(DAI_NDP_EXCLUSIONS), 1);
    w.seen(5, Claimed, 2);
    assert_eq!([0, 60].map(|t| w.by(t)), [By::Ndp(5), By::Nothing]);
    assert_eq!(w.bound(), [shown(0, 30, 5)]);
    w.stays();
    // Applied before the Replies, it decides the same.
    drop(w);
    let w = after(&[Seen(5, Claimed, 2)]);
    sweep_in(&w.dai(), (A, None), 5, 0..NDP_EXCLUSION_IPS - 1, 30);
    w.all_happen(&[Reply(1, 0), Reply(1, 60)]);
    assert_eq!([0, 60].map(|t| w.by(t)), [By::Ndp(5), By::Nothing]);
    assert_eq!(w.bound(), [shown(0, 30, 5)]);
    w.stays();
}

#[test]
fn an_exclusion_applied_after_a_later_reply_leaves_its_row_and_ends_the_binding() {
    let w = after(&[Reply(1, 0), Seen(5, Claimed, 1), Reply(1, 60)]);
    assert_eq!(w.bound(), [shown(0, 60 + LASTS, 5)]);
    exclude(&w, 5, 30);
    assert_eq!([0, 60].map(|t| w.by(t)), [By::Ndp(5); 2]);
    assert_eq!(w.bound(), [shown(0, 30, 5)]);
    w.stays();
    // A late Reply from before it is bound, one after it is not.
    w.gives(&given(1, V, 20));
    assert_eq!((w.by(20), w.bound()), (By::Ndp(5), vec![shown(0, 30, 5)]));
    w.gives(&given(1, V, 40));
    assert_eq!((w.by(40), w.bound()), (By::Nothing, vec![shown(0, 30, 5)]));
    w.stays();
    // The next one is decided anew, by what was seen after the last decided Reply.
    w.seen(6, Claimed, 50);
    assert_eq!(w.by(40), By::Ndp(6));
    w.gives(&given(1, V, 90));
    assert_eq!(w.by(90), By::Nothing);
    w.stays();
}

#[test]
fn an_exclusion_after_the_binding_was_interrupted_ends_what_rests_on_it() {
    // Another device's lease interrupts the binding, which then starts again.
    let w = after(&[Reply(1, 0), Seen(5, Claimed, 1), Reply(1, 60), Reply(2, 10)]);
    assert_eq!(w.bound(), [shown(0, 10, 5), shown(60, 60 + LASTS, 5)]);
    exclude(&w, 5, 30);
    assert_eq!(w.bound(), [shown(0, 10, 5)]);
    w.stays();
}

#[test]
fn an_exclusion_counts_on_any_vlan_and_at_its_site_only() {
    for (vlan, elsewhere) in [(Some(7), false), (None, true)] {
        let w = after(&[Reply(1, 0), Seen(5, Claimed, 1)]);
        let sensor = if elsewhere {
            w.dai()
                .create_site(CUSTOMER, "east", &[B.to_string()], &[], &(NOON - DAY))
                .unwrap();
            B
        } else {
            A
        };
        sweep_in(&w.dai(), (sensor, vlan), 5, 0..NDP_EXCLUSION_IPS, 30);
        assert_eq!(w.count(DAI_NDP_EXCLUSIONS), 1);
        let end = if elsewhere { LASTS } else { 30 };
        assert_eq!(w.bound(), [shown(0, end, 5)], "{vlan:?} {elsewhere}");
        w.gives(&given(1, V, 60));
        let expected = if elsewhere { By::Ndp(5) } else { By::Nothing };
        assert_eq!(w.by(60), expected, "{vlan:?} {elsewhere}");
        w.stays();
    }
}

#[test]
fn an_exclusion_leaves_leases_found_otherwise_and_o37s_after_it() {
    let mut w = office();
    w.pc(5);
    w.gives(&with_mac(1, 5, V, 0));
    exclude(&w, 5, 30);
    assert_eq!(w.bound(), [(0, LASTS, V6, 5, false)]);
    w.forget();
    // Excluded O37s are skipped, those of another MAC are not.
    drop(w);
    let w = after(&[]);
    exclude(&w, 5, -10);
    w.all_happen(&[Reply(1, 0), Seen(5, Claimed, 3), Seen(6, Tentative, 4)]);
    assert_eq!(w.by(0), By::Ndp(6));
    w.stays();
}

#[test]
fn an_exclusion_that_retention_forgot_still_ends_what_it_ended() {
    let day = 24 * 60;
    let w = office();
    w.update_settings(|update| {
        update.no_lease_inactivity_secs = 86_400;
        update.history_retention_days = Some(90);
    });
    w.all_happen(&[Reply(1, 0), Seen(5, Claimed, 1), Reply(1, 60)]);
    exclude(&w, 5, 30);
    // Another device has the address for longer than the history, from between the
    // exclusion and the second Reply on.
    for nth in 0..=120 {
        w.seen(6, Claimed, 40 + 1200 * nth);
    }
    let held = (40, 40 + 1200 * 120 + day, NDP, 6, false);
    assert_eq!(w.bound(), [shown(0, 30, 5), held]);
    let now = m(99 * day);
    w.retention(now);
    assert_eq!((w.bound(), w.count(DAI_NDP_EXCLUSIONS)), (vec![held], 0));
    assert_eq!(w.by(60), By::Ndp(5), "the row is still there");
    let (site, dai) = (w.site(), w.dai());
    dai.write(|txn| {
        let stored = dai.bindings_in(txn, CUSTOMER, &site, ip(V))?;
        let mut current = Bindings(stored.clone(), Vec::new());
        let at = (site.as_str(), ip(V));
        dai.replay_bindings(txn, CUSTOMER, at, &mut current, i64::MIN, now)?;
        assert_eq!(current.0, stored);
        Ok(())
    })
    .unwrap();
}

#[test]
fn an_exclusion_and_a_reply_at_the_same_time_do_not_miss_each_other() {
    // The Reply renews a binding of the MAC, or opens the first one there that is in
    // effect when the MAC is excluded: its O37 binding ended before that.
    for renews in [false, true] {
        for reply_first in [false, true] {
            let w = office();
            w.seen(5, Claimed, 24);
            if renews {
                w.happens(Reply(1, 22));
            }
            // One O37 is left to the limit, so that the exclusion writes nothing of the
            // device.
            let others = NDP_EXCLUSION_IPS - 2;
            sweep_in(&w.dai(), (A, None), 5, 0..others, 89);
            let time = if renews { 100 } else { 22 };
            let reply = move |dai: &Dai<'_>| {
                arrive_in(dai, B, &given(1, V, time), m(101));
            };
            let excludes = move |dai: &Dai<'_>| {
                sweep_in(dai, (A, None), 5, others..others + 1, 90);
            };
            if reply_first {
                set_before_apply_commit_hook(Box::new(move |db| reply(&open_dai(db))));
                excludes(&w.dai());
            } else {
                set_before_apply_commit_hook(Box::new(move |db| excludes(&open_dai(db))));
                reply(&w.dai());
            }
            let context = format!("{renews} {reply_first}");
            assert_eq!(w.count(DAI_NDP_EXCLUSIONS), 1, "{context}");
            assert_eq!(w.by(22), By::Ndp(5), "{context}");
            assert_eq!(w.bound(), [shown(22, 90, 5)], "{context}");
            w.stays();
        }
    }
}
