//! Tests of the order of the steps: what a link, a device with the MAC in the DUID, an
//! overlap and a detachment make of a lease that goes on, and MACs several devices
//! share.

use super::*;

/// Returns an office in which the PC of endpoint 1, whose device holds MAC 1, exists and
/// the DUID 1 has no link.
fn with_pc() -> World {
    let mut w = office();
    w.pc(1);
    w
}

#[test]
fn a_linked_endpoint_goes_before_neighbor_discovery() {
    let w = with_pc();
    w.put_link(1, (1, false, 0));
    w.seen(6, Claimed, 1);
    w.gives(&given(1, V, 0));
    assert_eq!(
        (w.by(0), w.bound()),
        (By::Duid, vec![(0, LASTS, V6, 1, false)])
    );
    // It does not switch that either.
    w.seen(6, Claimed, 6);
    w.seen(6, Claimed, 11);
    assert_eq!(w.bound(), [(0, LASTS, V6, 1, false)]);
    w.stays();
}

#[test]
fn a_link_made_during_a_lease_counts_from_the_next_reply_on() {
    // For the device neighbor discovery showed too: the time before stays uncertain.
    for mac in [1, 6] {
        let w = with_pc();
        w.all_happen(&[Reply(1, 0), Seen(mac, Claimed, 1)]);
        w.put_link(1, (1, false, 10));
        assert_eq!(w.bound(), [shown(0, LASTS, mac)]);
        w.stays();
        w.gives(&given(1, V, 60));
        assert_eq!([0, 60].map(|t| w.by(t)), [By::Ndp(mac), By::Duid]);
        let expected = [shown(0, 60, mac), (60, 60 + LASTS, V6, 1, false)];
        assert_eq!(w.bound(), expected);
        assert_eq!(w.sure_at(V, 30..=30, 100), Some(DaiCertainty::Low));
        assert_eq!(w.sure_at(V, 90..=90, 100), Some(DaiCertainty::High));
        w.stays();
        // A late one between two decided ones takes the earlier decision over.
        w.gives(&given(1, V, 40));
        assert_eq!((w.by(40), w.bound()), (By::Ndp(mac), expected.to_vec()));
        w.stays();
    }
}

#[test]
fn the_address_of_a_lease_neighbor_discovery_found_links_the_duid() {
    for late in [false, true] {
        let mut w = with_pc();
        w.told(1, V, 5, 20);
        if late {
            w.process(&[1], m(40));
        }
        w.arrives(&given(1, V, 0), if late { 41 } else { 1 });
        w.seen(1, Claimed, 1);
        assert_eq!(w.by(0), By::Ndp(1));
        assert_eq!(w.count(DAI_LATE_DHCPV6_REPLIES), usize::from(late));
        w.settles(&[1], m(42));
        assert_eq!(w.link(1), Some((1, false, 20)), "{late}");
        w.gives(&given(1, V, 60));
        assert_eq!(w.by(60), By::Duid);
        w.stays();
    }
}

#[test]
fn a_device_that_gets_the_mac_later_prevents_no_link_of_a_reply_by_neighbor_discovery() {
    let mut w = with_pc();
    w.gives(&with_mac(1, LOST, V, 0));
    w.seen(1, Claimed, 1);
    // The first device to get the MAC counts for the time before too.
    w.applied(A, &lease(LOST, Y, 10, 86_400));
    assert_eq!(w.by(0), By::Ndp(1));
    w.told(1, V, 5, 20);
    w.settles(&[1], m(42));
    assert_eq!(w.link(1), Some((1, false, 20)));
    w.stays();
}

#[test]
fn a_late_reply_that_takes_neighbor_discovery_over_leaves_a_sign_whoever_has_the_mac() {
    let mut w = with_pc();
    w.gives(&with_mac(1, LOST, V, 0));
    w.seen(1, Claimed, 1);
    w.gives(&with_mac(1, LOST, V, 130));
    w.applied(A, &lease(LOST, Y, 10, 86_400));
    // More than two hours after the first Reply, and before the second.
    w.told(1, V, 125, 125);
    w.settles(&[1], m(150));
    assert_eq!(w.link(1), None);
    assert_eq!(w.count(DAI_LATE_DHCPV6_REPLIES), 0);
    w.arrives(&with_mac(1, LOST, V, 30), 151);
    assert_eq!([0, 30, 130].map(|t| w.by(t)), [By::Ndp(1); 3]);
    assert_eq!(w.count(DAI_LATE_DHCPV6_REPLIES), 1);
    w.settles(&[1], m(152));
    assert_eq!(w.link(1), Some((1, false, 125)));
    w.stays();
}

#[test]
fn an_empty_reply_that_neighbor_discovery_decides_late_links_whoever_has_the_mac() {
    let mut w = with_pc();
    w.gives(&with_mac(1, LOST, V, 0));
    w.applied(A, &lease(LOST, Y, 10, 86_400));
    w.told(1, V, 5, 20);
    w.settles(&[1], m(42));
    // While it is empty it goes by the MAC.
    assert_eq!((w.by(0), w.link(1)), (By::Nothing, None));
    assert_eq!(w.count(DAI_LATE_DHCPV6_REPLIES), 0);
    w.enqueue(A, &ndp(1, V, Claimed), m(1), m(1));
    w.dai()
        .apply_slot(A, m(0), DAI_APPLY_DEFAULT_MAX_COUNT, m(43))
        .unwrap();
    assert_eq!(w.by(0), By::Ndp(1));
    assert_eq!(w.count(DAI_LATE_DHCPV6_REPLIES), 1);
    w.settles(&[1], m(44));
    assert_eq!(w.link(1), Some((1, false, 20)));
    w.stays();
}

#[test]
fn a_reply_that_takes_a_link_over_uses_it() {
    let day = 24 * 60;
    let w = with_pc();
    w.put_link(1, (1, false, 0));
    w.gives(&with_mac(1, LOST, V, 0));
    // A device gets the MAC meanwhile, which a lease by a link does not follow.
    w.applied(A, &lease(LOST, Y, 10, 86_400));
    w.gives(&with_mac(1, LOST, V, day + 5));
    assert_eq!((w.by(day + 5), w.held(V).len()), (By::Duid, 1));
    assert_eq!(w.link(1), Some((1, false, day + 5)));
    w.stays();
    // Late, it leaves a sign as one without a device by its MAC.
    assert_eq!(w.count(DAI_LATE_DHCPV6_REPLIES), 0);
    w.arrives(&with_mac(1, LOST, V, day + 6), day + 60);
    assert_eq!(w.count(DAI_LATE_DHCPV6_REPLIES), 1);
}

#[test]
fn a_link_that_changed_is_not_taken_over() {
    for (link, step) in [((1, true, 10), By::Nothing), ((2, false, 10), By::Duid)] {
        let mut w = with_pc();
        w.joins(2, &[wired(2, V2)], -50);
        w.put_link(1, (1, false, 0));
        w.gives(&given(1, V, 0));
        w.put_link(1, link);
        w.gives(&given(1, V, 60));
        assert_eq!(w.by(60), step);
        // The time before stays, up to the inactivity if nothing takes its place.
        let first = if step == By::Nothing { LASTS } else { 60 };
        assert_eq!(w.bound()[0], (0, first, V6, 1, false));
        w.stays();
        // A late Reply between a decided and an empty one is not decided by the old
        // link, one between two decided ones is.
        let before = w.bound();
        w.gives(&given(1, V, 30));
        let late = if step == By::Nothing {
            By::Nothing
        } else {
            By::Duid
        };
        assert_eq!((w.by(30), w.bound()), (late, before.clone()));
        assert_eq!(w.device_at(V, 45), w.device_at(V, 10));
        w.stays();
        if step == By::Nothing {
            // An O37 decides the empty ones only.
            w.seen(6, Claimed, 70);
            assert_eq!(
                [0, 30, 60].map(|t| w.by(t)),
                [By::Duid, By::Ndp(6), By::Ndp(6)]
            );
            assert_eq!(w.bound()[0], (0, 30, V6, 1, false));
            w.stays();
            // Between two decided ones.
            w.gives(&given(1, V, 20));
            assert_eq!(w.by(20), By::Duid);
            assert_eq!(w.bound()[0], (0, 30, V6, 1, false));
            w.stays();
        }
    }
}

#[test]
fn a_lease_that_changes_its_device_lasts_as_its_new_binding_does() {
    // The Reply with the new link lasts for an hour only, and arrives last or not.
    for in_order in [true, false] {
        let mut w = with_pc();
        w.joins(2, &[wired(2, V2)], -50);
        w.put_link(1, (1, false, 0));
        w.gives(&given(1, V, 0));
        w.put_link(1, (2, false, 10));
        let short = |time| with_lifetime(given(1, V, time), 3600);
        w.gives(&short(60));
        w.gives(&short(if in_order { 70 } else { 50 }));
        let (starts, ends) = if in_order { (60, 190) } else { (60, 180) };
        let expected = [(0, starts, V6, 1, false), (starts, ends, V6, 2, false)];
        assert_eq!(w.bound(), expected, "{in_order}");
        w.stays();
        // The lease ended too: an O37 after it does not decide the next one.
        w.seen(6, Claimed, ends + 5);
        w.put_link(1, (2, true, 10));
        w.gives(&given(1, V, ends + 90));
        assert_eq!(w.by(ends + 90), By::Nothing, "{in_order}");
        assert_eq!(w.bound()[..2], expected, "{in_order}");
        w.stays();
    }
}

#[test]
fn a_binding_that_starts_anew_lasts_as_its_own_first_reply_says() {
    let mut w = office();
    w.pc(1);
    w.gives(&with_mac(1, 1, V, 0));
    // Another device has the address in between.
    w.applied(A, &lease(5, V, 30, 86_400));
    w.gives(&with_lifetime(with_mac(1, 1, V, 60), 3600));
    assert_eq!(
        w.bound(),
        [
            (0, 30, V6, 1, false),
            (30, 60, Kind::DhcpLease, 5, false),
            (60, 180, V6, 1, false)
        ]
    );
    w.stays();
}

#[test]
fn an_o37_from_early_in_a_long_lease_does_not_decide_it_anew() {
    for (time, decides) in [(30, false), (60, false), (61, true), (90, true)] {
        let w = with_pc();
        w.put_link(1, (1, false, 0));
        w.gives(&given(1, V, 0));
        w.gives(&given(1, V, 60));
        w.seen(6, Claimed, time);
        w.put_link(1, (1, true, 0));
        w.gives(&given(1, V, 120));
        let expected = if decides { By::Ndp(6) } else { By::Nothing };
        assert_eq!(w.by(120), expected, "{time}");
        let first = if decides { 120 } else { 60 + LASTS };
        assert_eq!(w.bound()[0], (0, first, V6, 1, false), "{time}");
        w.stays();
    }
    // Of several, those before the Reply can have switched the device since.
    let w = with_pc();
    w.put_link(1, (1, false, 0));
    w.gives(&given(1, V, 0));
    for (mac, time) in [(6, 10), (7, 20), (7, 30)] {
        w.seen(mac, Claimed, time);
    }
    w.put_link(1, (1, true, 0));
    w.gives(&given(1, V, 60));
    assert_eq!(w.by(60), By::Ndp(7));
    w.stays();
}

#[test]
fn a_decision_without_a_device_any_more_is_not_taken_over() {
    let start = |later: bool| {
        let w = with_pc();
        w.put_link(1, (1, false, 0));
        w.gives(&given(1, V, 0));
        let dai = w.dai();
        dai.write(|txn| {
            let mut row = dai.identifier_in(txn, CUSTOMER, &endpoint_id(1))?.unwrap();
            row.release(m(30));
            dai.put_identifier(txn, CUSTOMER, &endpoint_id(1), &row)
        })
        .unwrap();
        w.seen(6, Claimed, 40);
        if later {
            w.gives(&given(1, V, 90));
        }
        w
    };
    // The steps decide the next one, by neighbor discovery too.
    let w = start(true);
    assert_eq!([0, 90].map(|t| w.by(t)), [By::Duid, By::Ndp(6)]);
    w.stays();
    // With a decided one after it, a late one is decided by the first two only.
    w.gives(&given(1, V, 60));
    assert_eq!(w.by(60), By::Nothing);
    w.stays();
    drop(w);
    let w = start(false);
    w.gives(&given(1, V, 60));
    assert_eq!(w.by(60), By::Ndp(6));
}

#[test]
fn a_late_reply_after_an_empty_one_is_decided_by_the_first_two_steps() {
    for linked in [false, true] {
        let w = with_pc();
        w.gives(&given(1, V, 0));
        w.put_link(1, (1, false, 20));
        w.gives(&given(1, V, 60));
        assert_eq!([0, 60].map(|t| w.by(t)), [By::Nothing, By::Duid]);
        if !linked {
            w.unlink();
        }
        w.gives(&given(1, V, 30));
        let expected = if linked { By::Duid } else { By::Nothing };
        assert_eq!(w.by(30), expected);
        let start = if linked { 30 } else { 60 };
        assert_eq!(w.bound(), [(start, 60 + LASTS, V6, 1, false)]);
        w.stays();
    }
}

#[test]
fn a_lease_by_the_mac_stays_one_when_the_duid_is_linked() {
    let mut w = office();
    w.pc(1);
    w.pc(2);
    w.gives(&with_mac(1, 1, V, 0));
    w.put_link(1, (2, false, 0));
    w.gives(&with_mac(1, 1, V, 60));
    assert_eq!([0, 60].map(|t| w.by(t)), [By::Mac; 2]);
    assert_eq!(w.bound(), [(0, 60 + LASTS, V6, 1, false)]);
}

// ---- MACs several devices share ----

/// Returns an office in which the PCs of endpoints 2 and 3, whose devices are returned,
/// both had the docking station, whose MAC the first one holds.
fn with_dock() -> (World, [Uuid; 2]) {
    let mut w = office();
    let devices = [2, 3].map(|n: u8| {
        w.joins(
            n.into(),
            &[wired(n, Y), wired(DOCK, X)],
            -300 + i64::from(n),
        )
    });
    w.alive(2, m(-280));
    assert_ne!(devices[0], devices[1]);
    (w, devices)
}

#[test]
fn a_docking_station_shows_the_pc_that_uses_it() {
    for report_first in [true, false] {
        let (mut w, [holder, user]) = with_dock();
        w.process(&[2, 3], m(-1));
        if report_first {
            w.told(3, V, 0, 20);
        }
        w.all_happen(&[Reply(1, 0), Seen(DOCK, Claimed, 5), Reply(1, 10)]);
        let row = w.binding(V, m(0));
        if !report_first {
            // Nobody known, so that it is of the holder of the MAC, in doubt.
            assert_eq!((row.device, row.shared_mac), (holder, true));
            w.stays();
            w.told(3, V, 0, 20);
            w.process(&[3], m(25));
        }
        let row = w.binding(V, m(0));
        assert_eq!(
            (row.device, row.shared_mac),
            (user, false),
            "{report_first}"
        );
        assert_eq!((row.endpoint, row.device_by_ndp), (Some(id(3)), true));
        assert_eq!(row.evidence_identifier, mac_id(DOCK));
        assert_eq!(w.held(V).iter().filter(|it| it.2 == V6).count(), 1);
        for time in [0, 10] {
            let evidence = w.evidence_at(V, time);
            let step = evidence.ndp_step().unwrap();
            assert_eq!(step.choice, MacChoice::Endpoint(id(3)), "{time}");
            assert_eq!(step.slot_start, m(5));
            assert!(evidence.has_shared_mac());
        }
        w.stays();
        w.process(&[2, 3], m(25));
        w.stays();
    }
}

#[test]
fn a_switch_that_choosing_again_finds_changes_the_replies_after_it() {
    let (mut w, [holder, user]) = with_dock();
    w.process(&[2, 3], m(-1));
    // The holder of the docking station has the address by its own adapter, and that is
    // seen there, for all that is known of the holder.
    w.all_happen(&[
        Reply(1, 0),
        Seen(2, Claimed, 1),
        Seen(DOCK, Claimed, 6),
        Seen(DOCK, Claimed, 12),
        Reply(1, 20),
    ]);
    let bound = w.held(V);
    assert_eq!((bound.len(), bound[0].3), (1, holder));
    w.told(3, V, 5, 30);
    w.process(&[3], m(35));
    let devices = [0, 11, 12, 25].map(|time| w.device_at(V, time).unwrap());
    assert_eq!(devices, [holder, holder, user, user]);
    assert_eq!([0, 20].map(|t| w.by(t)), [By::Ndp(2), By::Ndp(DOCK)]);
    w.stays();
}

#[test]
fn choosing_again_changes_the_replies_of_the_last_hour_only() {
    let (mut w, [holder, user]) = with_dock();
    w.process(&[2, 3], m(-1));
    w.all_happen(&[Reply(1, 0), Seen(DOCK, Claimed, 30), Reply(1, 40)]);
    w.told(3, V, 25, 80);
    // The first Reply is 70 minutes old, and the O37 40.
    w.process(&[3], m(70));
    let choices = [0, 40].map(|time| w.evidence_at(V, time).ndp_step().unwrap().choice);
    assert_eq!(choices, [MacChoice::Undecided, MacChoice::Endpoint(id(3))]);
    assert_eq!(w.device_at(V, 10), Some(holder));
    assert_eq!(w.device_at(V, 50), Some(user));
    w.stays();
}

#[test]
fn a_late_reply_by_a_shared_mac_changes_no_decided_time() {
    // The other PC reports the address only around the time of the late Reply.
    let (mut w, [holder, _]) = with_dock();
    w.told(2, V, -5, 15);
    w.gives(&with_mac(1, DOCK, V, 0));
    w.told(3, V, 40, 60);
    w.told(2, V, 85, 120);
    w.gives(&with_mac(1, DOCK, V, 100));
    let before = w.held(V);
    assert_eq!((before.len(), before[0].3), (1, holder));
    w.gives(&with_mac(1, DOCK, V, 50));
    assert_eq!((w.by(50), w.held(V)), (By::Mac, before.clone()));
    w.stays();
    w.process(&[2, 3], m(121));
    let v6 = |held: Vec<Held>| -> Vec<_> { held.iter().map(|it| (it.0, it.3)).collect() };
    assert_eq!(v6(w.held(V)), v6(before));
}

// ---- Merges, splits and detachments, and shared addresses ----

#[test]
fn a_merge_and_a_split_take_a_lease_neighbor_discovery_found_along() {
    let mut w = office();
    let pc = w.pc(1);
    w.all_happen(&[Reply(1, 0), Seen(6, Claimed, 1), Reply(1, 30)]);
    let other = w.owner(6);
    merge_in(&w.dai(), pc, &[other]).unwrap();
    assert_eq!(w.held(V), [(0, 30 + LASTS, V6, pc)]);
    assert!(w.binding(V, m(0)).device_by_ndp);
    w.stays();
    // It goes with the MAC that showed the device.
    let new = split_in(&w.dai(), pc, &[mac_id(6)]).unwrap();
    assert_eq!(w.held(V), [(0, 30 + LASTS, V6, new)]);
    w.stays();
    w.gives(&given(1, V, 60));
    assert_eq!(
        (w.by(60), w.held(V)),
        (By::Ndp(6), vec![(0, 60 + LASTS, V6, new)])
    );
}

#[test]
fn a_detachment_ends_the_lease_binding_of_the_chosen_endpoint() {
    let (w, [_, user]) = with_dock();
    // Another endpoint stays on the device.
    w.report(4, own_hw(4), m(-200));
    w.put_on(4, user, m(-200));
    w.told(3, V, 0, 20);
    w.all_happen(&[Reply(1, 0), Seen(DOCK, Claimed, 5)]);
    assert_eq!(w.held(V), [(0, LASTS, V6, user)]);
    let dai = w.dai();
    let new = dai
        .write(|txn| dai.detach_endpoint(txn, CUSTOMER, user, id(3), m(40)))
        .unwrap();
    assert_eq!(w.held(V), [(0, 40, V6, user)]);
    w.stays();
    // The lease goes on, and a renewal is of the device the endpoint is on then.
    w.gives(&given(1, V, 60));
    assert_eq!(w.by(60), By::Ndp(DOCK));
    let expected = [(0, 40, V6, user), (60, 60 + LASTS, V6, new)];
    assert_eq!(w.held(V), expected);
    w.stays();
}

#[test]
fn an_address_declared_shared_is_bound_by_no_lease() {
    let w = after(&[Reply(1, 0), Seen(5, Claimed, 1)]);
    w.share(&[V], 20);
    w.gives(&given(1, V, 30));
    // The lease goes on, and its Replies are decided all the same.
    assert_eq!((w.by(30), w.bound()), (By::Ndp(5), vec![shown(0, 20, 5)]));
    assert_eq!(w.device(w.owner(5)).last_seen, Some(m(30)));
    w.gives(&given(2, V, 40));
    w.seen(6, Claimed, 41);
    assert_eq!((w.by(40), w.bound()), (By::Ndp(6), vec![shown(0, 20, 5)]));
    w.recompute_at(V);
    assert_eq!(w.bound(), [shown(0, 20, 5)]);
}

#[test]
fn a_report_of_another_device_is_not_used_against_a_lease() {
    let mut w = office();
    w.pc(1);
    w.all_happen(&[Reply(1, 0), Seen(6, Claimed, 1)]);
    w.told(1, V, 5, 10);
    w.apply_at(&[1], 10);
    assert_eq!(w.bound(), [shown(0, LASTS, 6)]);
    assert_eq!(w.unused(), 1);
}
