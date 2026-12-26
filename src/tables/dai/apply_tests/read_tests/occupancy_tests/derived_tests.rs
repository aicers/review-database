//! Tests with bindings that observations and operators made.

use review_protocol::types::DaiAcctStatus;

use super::super::super::arp_tests::arp;
use super::super::super::radius_tests::radius;
use super::*;

/// Returns an ACK of MAC `n` at hour `hour` with a lease of `lease` hours.
fn ack(hour: i64, addr: &'static str, n: u8, lease: u32) -> Lease {
    Lease {
        secs: Some(lease * 3600),
        ..Lease::ack(h(hour), addr, n)
    }
}

/// Returns the number of the device that has MAC `n` now.
fn owner(w: &World, n: u8) -> u128 {
    w.owner(n).as_u128()
}

/// Asserts that `bound` of every entry of `answer` is what `dai_resolve` gives at
/// `site`, every 20 minutes of the window and just around each change.
fn assert_agrees(w: &World, site: &str, ips: &[&str]) {
    let answer = w.ask(ips);
    assert_ne!(answer.devices, []);
    let mut times: Vec<i64> = (0..72).map(|n| W + n * 20 * MINUTE).collect();
    let changes = answer
        .devices
        .iter()
        .flat_map(|of| &of.occupancies)
        .flat_map(|of| [of.start - 1, of.start, of.end - 1, of.end]);
    times.extend(changes.filter(|time| (W..W + DAY).contains(time)));
    let mut seen_bound = BTreeSet::new();
    for time in times {
        for occupancy in answer.devices.iter().flat_map(|of| {
            of.occupancies
                .iter()
                .filter(|occupancy| (occupancy.start..occupancy.end).contains(&time))
                .map(|occupancy| (of.device, occupancy))
        }) {
            let (device, occupancy) = occupancy;
            let item = DaiResolveItem {
                ip: occupancy.ip,
                ..at(Some(site), X, time)
            };
            let subject = w
                .store
                .dai_resolve(
                    CUSTOMER,
                    &[item],
                    crate::DaiResolveOptions::default(),
                    LATER,
                )
                .unwrap()
                .remove(0)
                .unwrap()
                .subject;
            let is_device = subject == format!("dev:{device}");
            assert_eq!(occupancy.bound, is_device, "{} {time}", occupancy.ip);
            seen_bound.insert(is_device);
        }
    }
    assert_eq!(seen_bound.len(), 2);
}

#[test]
fn a_release_a_silent_leave_and_a_renewal() {
    let w = world();
    // Released at 18:00, and given to another device at 9:00.
    w.applied(A, &ack(-20, X, 1, 24));
    w.applied(A, &Lease::release(h(-6), X, 1));
    w.applied(A, &ack(9, X, 2, 24));
    // Left without notice after 12:00, with the lease until 6:00.
    w.applied(A, &ack(-12, Y, 3, 18));
    w.applied(A, &ack(9, Y, 4, 24));
    // Renewed at 21:00 for a day, and used until the server gives it to another.
    w.applied(A, &ack(-20, Z, 5, 24));
    w.applied(A, &ack(-3, Z, 5, 24));
    w.applied(A, &ack(10, Z, 6, 24));
    let answer = w.ask(&[X, Y, Z]);
    assert_eq!(used(&answer, owner(&w, 2), X), [(0, 24)]);
    assert_eq!(used(&answer, owner(&w, 4), Y), [(0, 24)]);
    assert_eq!(used(&answer, owner(&w, 5), Z), [(FROM, 10)]);
    assert_eq!(used(&answer, owner(&w, 6), Z), [(10, 24)]);
    assert_eq!(answer.devices.len(), 4);
    for (n, addr) in [(2, X), (4, Y)] {
        assert_none(&mixed(&answer, owner(&w, n), addr));
    }
}

#[test]
fn a_radius_session_without_updates_lasts_until_its_stop() {
    let w = world();
    w.update_settings(|update| update.no_lease_inactivity_secs = 86_400);
    let session = |hour, status| w.observed(A, &radius(h(hour), status, Some(X)), h(hour), h(hour));
    session(9, DaiAcctStatus::Start);
    session(17, DaiAcctStatus::Stop);
    w.applied(A, &ack(18, X, 2, 24));
    let (start, _) = w.spans(X)[0];
    let first = w.binding(X, start).device.as_u128();
    let answer = w.ask(&[X]);
    assert_eq!(used(&answer, first, X), [(FROM, 17)]);
    assert_eq!(used(&answer, owner(&w, 2), X), [(17, 24)]);
}

#[test]
fn an_arp_device_and_the_next_one_do_not_share_a_day() {
    let w = world();
    w.observed(A, &arp(1, X), h(-10), h(-6));
    w.observed(A, &arp(2, X), h(9), h(10));
    let answer = w.ask(&[X]);
    assert_eq!(used(&answer, owner(&w, 2), X), [(0, 24)]);
    assert_none(&mixed(&answer, owner(&w, 2), X));
    assert_eq!(answer.devices.len(), 1);
}

#[test]
fn a_merge_and_a_split_change_the_next_read() {
    let w = world();
    w.applied(A, &ack(-30, X, 1, 48));
    w.applied(A, &ack(-28, Y, 2, 48));
    let (one, two) = (w.owner(1), w.owner(2));
    let answer = w.ask(&[X]);
    assert_eq!(answer.devices.len(), 1);
    assert_eq!(used(&answer, one.as_u128(), Y), []);

    let context = crate::DaiDeviceContextEdit::default();
    w.store
        .merge_dai_devices(CUSTOMER, one, &[two], &context)
        .unwrap();
    let answer = w.ask(&[X, Y]);
    assert_eq!(answer.devices.len(), 1);
    for addr in [X, Y] {
        assert_eq!(used(&answer, one.as_u128(), addr), [(FROM, 24)]);
    }

    let new = w
        .store
        .split_dai_device(CUSTOMER, one, &[DaiIdentifier::from(&mac_id(2))])
        .unwrap();
    let answer = w.ask(&[X, Y]);
    assert_eq!(answer.devices.len(), 2);
    assert_eq!(used(&answer, one.as_u128(), X), [(FROM, 24)]);
    assert_eq!(used(&answer, one.as_u128(), Y), []);
    assert_eq!(used(&answer, new.as_u128(), Y), [(FROM, 24)]);
}

#[test]
fn a_row_with_an_old_device_id_is_that_of_the_current_device() {
    let w = world();
    w.put_device(1, &[]);
    let alias = AliasRow {
        current: dev(1),
        time: NOON,
        reason: AliasReason::Merged,
    };
    let key = alias_key(CUSTOMER, dev(7));
    w.put(crate::tables::DAI_DEVICE_ALIASES, &key, &alias);
    w.bind(X, &[seen(7, -40, -30), seen(1, 3, 4)]);
    // The last binding of Y before the range, which lasts into it, has the old id.
    w.bind(
        Y,
        &[
            seen(1, FROM - 200, FROM - 190),
            seen(7, FROM - 100, FROM + 5).inactive_after(1),
        ],
    );
    let answer = w.ask(&[X]);
    assert_eq!(used(&answer, 1, Y), [(FROM, FROM + 24)]);
    // Y was given up before X started, so its day is not inherited with X.
    assert_eq!(used(&answer, 1, X), [(FROM + 24, 24)]);
    assert_eq!(answer.devices.len(), 1);
}

#[test]
fn late_evidence_changes_the_next_read() {
    let w = world();
    w.applied(A, &ack(-30, X, 1, 24));
    w.applied(A, &ack(20, X, 1, 24));
    assert_eq!(used(&w.ask(&[X]), owner(&w, 1), X), [(FROM, 24)]);
    // Another device had it in between.
    w.applied(A, &ack(-1, X, 2, 10));
    let answer = w.ask(&[X]);
    assert_eq!(used(&answer, owner(&w, 2), X), [(-6, 9)]);
    assert_eq!(used(&answer, owner(&w, 1), X), [(FROM, -6), (9, 24)]);
}

#[test]
fn a_declaration_and_its_end_take_out_the_time_between() {
    let w = world();
    w.applied(A, &ack(-30, X, 1, 100));
    let entry = DaiSharedIpEntry {
        site: w.site.clone(),
        ip: ip(X),
        memo: String::new(),
        owner_device: None,
    };
    w.store
        .replace_dai_shared_ips(CUSTOMER, 0, &[entry], h(3))
        .unwrap();
    assert_eq!(w.ask(&[X]).devices, []);
    w.store
        .replace_dai_shared_ips(CUSTOMER, 1, &[], h(7))
        .unwrap();
    w.applied(A, &ack(8, X, 1, 100));
    let answer = w.ask(&[X]);
    assert_eq!(used(&answer, owner(&w, 1), X), [(FROM, 3), (7, 24)]);
}

#[test]
fn bound_is_what_resolve_answers() {
    let w = world();
    let other = w.create_site("other");
    w.put_device(9, &[(&w.site, Z), (&other, Z)]);
    w.applied(A, &ack(-30, X, 1, 18));
    w.applied(A, &ack(5, X, 1, 2));
    w.applied(A, &ack(14, X, 2, 2));
    w.applied(A, &ack(3, Z, 1, 2));
    let ips = [X, Y, Z];
    assert_agrees(&w, &w.site, &ips);
    // An evidence gap changes nothing.
    let before = w.ask(&ips);
    set_gap(&w, A, Kind::DhcpLease, h(1), h(20));
    assert_agrees(&w, &w.site, &ips);
    assert_eq!(w.ask(&ips), before);
    // The site changes within the window: the whole window goes by the later one.
    w.bind_at(
        &other,
        X,
        &[seen(1, -2, 1).inactive_after(3), seen(2, 6, 7)],
    );
    w.bind_at(&other, X, &[seen(1, 13, 15).inactive_after(4)]);
    w.bind_at(&other, Z, &[seen(9, 2, 3).inactive_after(2)]);
    w.move_policy(&[(10, &other)]);
    assert_agrees(&w, &other, &ips);
    // An address shared at the later site is bound at no time.
    w.share(&other, X, &[(-10, None)]);
    let answer = w.ask(&[X]);
    let device = owner(&w, 1);
    assert_eq!(used(&answer, device, X), [(FROM, 7)]);
    assert!(of(&answer, device, X).iter().all(|of| !of.bound));
}
