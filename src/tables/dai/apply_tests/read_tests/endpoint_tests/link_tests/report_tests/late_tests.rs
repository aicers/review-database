//! Tests of sensor evidence that arrives late, of merges, splits and
//! detachments, of what races the step, and of retention and deletion.

use super::*;
use crate::{
    DAI_APPLY_DEFAULT_MAX_COUNT, DaiPendingHead,
    tables::{DAI_COUNTERS, DAI_UNKNOWN_SITE_ADDRESSES},
};

// ---- Late evidence ----

/// Applies O20s, each a MAC and a minute, in the order given.
fn arps(w: &World, seen: &[(u8, i64)]) {
    for &(mac, time) in seen {
        w.arp(mac, X, time);
    }
}

/// Returns every order of `items`.
fn orders<T: Copy>(items: &[T]) -> Vec<Vec<T>> {
    if items.is_empty() {
        return vec![Vec::new()];
    }
    (0..items.len())
        .flat_map(|nth| {
            let mut rest = items.to_vec();
            let first = rest.remove(nth);
            orders(&rest).into_iter().map(move |mut order| {
                order.insert(0, first);
                order
            })
        })
        .collect()
}

#[test]
fn two_sightings_take_the_address_in_any_order_of_arrival() {
    // A reports from minute 0 on and is seen at 60, B at 90 and 95.
    for a_between in [false, true] {
        let mut seen = vec![(1, 60), (2, 90), (2, 95)];
        if a_between {
            seen.push((1, 93));
        }
        for order in orders(&seen) {
            for late in [false, true] {
                let mut w = office();
                let a = w.joins(1, &[wired(1, X)], -30);
                if late {
                    // Everything arrives hours later.
                    w.same_nics(1, 100);
                    w.reports(1, X, 0, 300);
                    arps(&w, &order);
                } else {
                    w.reports(1, X, 0, 60);
                    arps(&w, &order);
                    w.reports_since(1, X, 0, 65, 140);
                }
                let b = w.owner(2);
                let context = format!("{order:?} {late}: {:?}", w.held(X));
                assert_eq!(w.device_at(X, 94), Some(a), "{context}");
                let expected = if a_between { a } else { b };
                assert_eq!(w.device_at(X, 95), Some(expected), "{context}");
                let switches = [(90, false), (95, !a_between)];
                assert_eq!(w.switched(2, X), switches, "{context}");
                let held = w.held(X);
                w.recompute_at(X);
                assert_alike(&held, &w.held(X));
                assert_eq!(w.switched(2, X), switches, "{context}");
            }
        }
    }
}

#[test]
fn a_binding_of_a_sensor_or_a_report_is_switched_alike() {
    // Whether A was seen at minute 60 makes no difference to B.
    for seen in [true, false] {
        let mut w = office();
        w.joins(1, &[wired(1, X)], -30);
        if seen {
            w.arp(1, X, 60);
        }
        w.reports(1, X, 0, 75);
        arps(&w, &[(2, 90), (2, 95)]);
        assert_eq!(w.device_at(X, 95), Some(w.owner(2)));
        assert_eq!(w.switched(2, X), [(90, false), (95, true)]);
    }
}

#[test]
fn excluded_and_capped_arps_switch_nothing() {
    for decision in [
        ArpDecision::VirtualMac,
        ArpDecision::Threshold,
        ArpDecision::Capped,
    ] {
        let mut w = office();
        let a = w.joins(1, &[wired(1, X)], -30);
        w.reports(1, X, 0, 80);
        w.arp(2, X, 90);
        // As if the first sighting had been excluded.
        let (key, mut row) = w
            .rows_of(DAI_EVIDENCE, CUSTOMER)
            .into_iter()
            .map(|(key, value)| (key, deserialize::<EvidenceRow>(&value).unwrap()))
            .find(|(_, row)| row.body == arp(2, X))
            .unwrap();
        row.arp = Some(decision);
        w.put(DAI_EVIDENCE, &key, &row);
        w.arp(2, X, 95);
        assert_eq!(w.device_at(X, 95), Some(a));
        assert_eq!(w.switched(2, X), [(95, false)]);
        // The decision stays as it is.
        w.recompute_at(X);
        let stored: EvidenceRow = deserialize(
            &w.rows_of(DAI_EVIDENCE, CUSTOMER)
                .into_iter()
                .find(|(at, _)| *at == key)
                .unwrap()
                .1,
        )
        .unwrap();
        assert_eq!(stored, row);
    }
}

#[test]
fn a_recorded_switch_counts_again_once_the_reports_are_gone() {
    let mut w = office();
    w.joins(1, &[wired(1, X)], -30);
    w.reports(1, X, 0, 80);
    arps(&w, &[(1, 85), (2, 90), (2, 95)]);
    let held = w.held(X);
    let dai = w.dai();
    dai.delete_prefix(&dai.host_evidence, &customer_key(CUSTOMER))
        .unwrap();
    w.recompute_at(X);
    let after = w.held(X);
    assert_eq!(after[..], held[1..]);
    assert_eq!(w.switched(2, X), [(90, false), (95, true)]);

    // A late O20 from before the first report keeps what was recorded.
    drop(w);
    let mut w = office();
    w.joins(1, &[wired(1, X)], -30);
    arps(&w, &[(2, -20), (2, -10)]);
    w.reports(1, X, 0, 80);
    arps(&w, &[(1, -25)]);
    assert_eq!(w.switched(2, X), [(-20, false), (-10, false)]);
}

/// Returns the bindings at [`X`] and whether a report at each quarter of an hour
/// from minute 0 to 300 is confirmed.
fn outcome(w: &World) -> (Vec<Held>, Vec<bool>) {
    let rows = w.rows_at(X);
    let confirmed = (0..=300).step_by(15).map(|time| {
        rows.iter()
            .rfind(|row| row.1 <= time)
            .is_some_and(|row| row.3)
    });
    (w.held(X), confirmed.collect())
}

#[test]
fn evidence_that_arrives_hours_late_confirms_as_in_time() {
    // The device is seen every 30 minutes, or only in the middle.
    let always: Vec<i64> = (0..=300).step_by(30).collect();
    for seen in [&always[..], &[120], &[120, 150]] {
        let run = |late: bool| {
            let mut w = office();
            w.joins(1, &[wired(1, X)], -60);
            for time in (0..=330).step_by(5) {
                if time % 60 == 0 {
                    w.same_nics(1, time + 1);
                }
                if !late && seen.contains(&time) {
                    w.arp(1, X, time);
                }
                w.told(1, X, 0, time);
                w.apply_at(&[1], time);
            }
            if late {
                for &time in seen {
                    w.arp(1, X, time);
                }
            }
            let device = w.device_of(1).unwrap();
            let (held, confirmed) = outcome(&w);
            // Every binding is of the device.
            assert!(held.iter().all(|it| it.3 == device));
            w.assert_recomputes(X);
            let kinds: Vec<_> = held.iter().map(|it| (it.0, it.1, it.2)).collect();
            (kinds, confirmed)
        };
        let (in_time, late) = (run(false), run(true));
        assert_eq!(in_time.0.len(), late.0.len(), "{in_time:?}\n{late:?}");
        for (a, b) in in_time.0.iter().zip(&late.0) {
            assert_eq!(a.2, b.2);
            assert!((a.0 - b.0).abs() <= 15 && (a.1 - b.1).abs() <= 15);
        }
        // They can differ at the boundaries only.
        let differ = in_time.1.iter().zip(&late.1).filter(|(a, b)| a != b);
        assert!(differ.count() <= 1, "{in_time:?}\n{late:?}");
    }
}

#[test]
fn late_evidence_splits_a_row() {
    let mut w = office();
    let device = w.joins(1, &[wired(1, X)], -60);
    w.reports(1, X, 0, 300);
    assert_eq!(w.rows_at(X).len(), 1);
    let last = w.rows_at(X)[0].2;
    w.arp(1, X, 100);
    let expected = [
        (1, 0, 90, false, None),
        (1, 105, 150, true, None),
        (1, 165, last, false, None),
    ];
    assert_eq!(w.rows_at(X), expected);
    let held = w.held(X);
    let kinds: Vec<_> = held.iter().map(|it| it.2).collect();
    assert_eq!(kinds, [SELF, Kind::ArpPair, SELF]);
    assert!(held.iter().all(|it| it.3 == device));
    // Up to an hour after its last confirmation the O20 binding is open.
    assert_eq!((held[1].0, held[1].1), (100, 210));
    // The row goes on where it was.
    w.reports_since(1, X, 0, 305, 330);
    let rows = w.rows_at(X);
    assert_eq!((rows.len(), rows[2].1), (3, 165));
    assert!(rows[2].2 > last);
    // Again, it changes nothing.
    let rows = w.rows_at(X);
    w.arp(1, X, 100);
    assert_eq!(w.rows_at(X), rows);
    w.assert_recomputes(X);
}

#[test]
fn evidence_that_binds_nothing_confirms_late_too() {
    let inform = Lease {
        msg: DaiDhcpMsg::InformAck,
        ..lease(1, X, 100, 60)
    };
    // As many addresses as exclude the MAC, or none.
    for excluded in [false, true] {
        let mut w = office();
        w.joins(1, &[wired(1, X)], -60);
        w.applied(A, &lease(1, X, -10, 7200));
        w.reports(1, X, 0, 300);
        let before = w.binding(X, m(-10)).last_strong;
        if excluded {
            for n in 0..20 {
                let addr = format!("10.0.4.{n}");
                w.observed(A, &arp(1, &addr), m(99), m(99));
            }
            w.arp(1, X, 100);
            assert_eq!(w.switched(1, X), []);
        } else {
            w.applied(A, &inform);
        }
        let confirmed: Vec<_> = w.rows_at(X).into_iter().filter(|row| row.3).collect();
        let last = confirmed.last().unwrap();
        assert!((150..=160).contains(&last.2), "{confirmed:?}");
        // The lease of minute -10 ends at 110, up to which it is extended.
        let after = w.binding(X, m(-10)).last_strong;
        assert!(before < after, "{excluded}");
        assert_eq!(after, m(110));
        w.assert_recomputes(X);
    }
}

#[test]
fn a_widened_sighting_confirms_what_it_covers_now() {
    let mut w = office();
    w.joins(1, &[wired(1, X)], -60);
    w.reports(1, X, 0, 200);
    w.observed(A, &arp(1, X), m(100), m(100));
    let last = |w: &World| w.rows_at(X).iter().rfind(|row| row.3).unwrap().2;
    assert_eq!(last(&w), 150);
    // Seen again in the slot, up to 104: a report at 164 would count now.
    let slot = slot_floor(m(100)).unwrap();
    enqueue_in(&w.dai(), A, slot, &arp(1, X), m(100), m(104));
    w.apply(A, slot);
    let rows = w.rows_at(X);
    assert_eq!(last(&w), 150, "{rows:?}");
    // And first at 100 instead of 102 is one at minute 100.
    drop(w);
    let mut w = office();
    w.joins(1, &[wired(1, X)], -60);
    w.told(1, X, 100, 100);
    w.apply_at(&[1], 100);
    let slot = slot_floor(m(100)).unwrap();
    enqueue_in(&w.dai(), A, slot, &arp(1, X), m(102), m(103));
    w.apply(A, slot);
    assert_eq!(w.rows_at(X), [(1, 100, 100, false, None)]);
    enqueue_in(&w.dai(), A, slot, &arp(1, X), m(100), m(100));
    w.apply(A, slot);
    assert_eq!(w.rows_at(X), [(1, 100, 100, true, None)]);
}

/// A sequence of numbers that looks random and is the same in every run.
struct Numbers(u64);

impl Numbers {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (self.0 >> 33) % limit
    }
}

#[test]
fn no_sequence_of_evidence_leaves_overlapping_bindings() {
    for seed in 0..6 {
        let mut numbers = Numbers(seed);
        let mut w = office();
        w.server(1, 1, -30);
        w.joins(2, &[wired(2, X)], -30);
        w.applied(A, &lease(3, Y, -30, 86_400));
        let mut late: Vec<(i64, u64, u8)> = Vec::new();
        for time in (0..=360).step_by(5) {
            if time % 60 == 0 {
                w.same_nics(1, time + 1);
                w.same_nics(2, time + 1);
            }
            if numbers.below(4) == 0 {
                let mac = u8::try_from(1 + numbers.below(3)).unwrap();
                late.push((time, numbers.below(5), mac));
            }
            // Some of it arrives now, and some much later.
            while !late.is_empty() && numbers.below(3) == 0 {
                let nth = usize::try_from(numbers.below(late.len() as u64)).unwrap();
                observe(&w, late.remove(nth));
                w.held(X);
            }
            for n in [1, 2] {
                // Each reports most of the time.
                let since = time - time % 120;
                if time % 120 < 80 + 20 * i64::try_from(n).unwrap() {
                    w.told(n, X, since, time);
                }
                if numbers.below(3) > 0 {
                    w.apply_at(&[n], time);
                    w.held(X);
                }
            }
        }
        for evidence in late {
            observe(&w, evidence);
            w.held(X);
        }
        w.apply_at(&[1, 2], 360);
        // A recomputation of the whole gives the same every time.
        w.recompute_at(X);
        let held = w.held(X);
        w.recompute_at(X);
        assert_eq!(w.held(X), held, "{seed}");
        w.assert_replays_write_nothing(m(360) + APPLY_DELAY);
    }
}

/// Applies evidence of a time, a kind and a MAC at [`X`].
fn observe(w: &World, (time, kind, mac): (i64, u64, u8)) {
    match kind {
        0 => w.applied(A, &lease(mac, X, time, 1200)),
        1 => w.applied(A, &Lease::release(m(time), X, mac)),
        2 => {
            let body = session(mac, X, time, DaiAcctStatus::Start);
            w.observed(A, &body, m(time), m(time));
        }
        _ => w.arp(mac, X, time),
    }
}

// ---- Merges, splits and detachments ----

#[test]
fn a_merge_keeps_self_report_bindings_and_recomputes_what_was_unused() {
    let mut w = office();
    let first = w.joins(1, &[wired(1, X)], 0);
    let other = w.device_of_mac(2);
    w.reports(1, X, 10, 60);
    let held = w.held(X);
    // The periods are gone after 30 days, and the bindings are not.
    w.retention(m(31 * 24 * 60));
    assert_eq!(w.count(DAI_ENDPOINT_ADDRESSES), 0);
    let survivor = merge_in(&w.dai(), other, &[first]).unwrap();
    let expected: Vec<Held> = held.iter().map(|it| (it.0, it.1, it.2, survivor)).collect();
    assert_eq!(w.held(X), expected);

    // Reports a lease of the other device kept from being used extend it now.
    drop(w);
    let mut w = office();
    let pc = w.joins(1, &[wired(1, Y)], 0);
    w.applied(A, &lease(2, X, 10, 3600));
    let other = w.owner(2);
    w.nics(1, &[wired(1, Y), wired(1, X)], 11);
    w.reports(1, X, 15, 160);
    assert!(w.unused() > 0);
    assert_eq!(w.held(X)[0], (10, 130, Kind::DhcpLease, other));
    let survivor = merge_in(&w.dai(), pc, &[other]).unwrap();
    let held = w.held(X);
    assert!(held.iter().all(|it| it.3 == survivor));
    w.assert_recomputes(X);

    // Two devices that both report an address have it once they are one.
    drop(w);
    let (mut w, [a, b]) = two(&[]);
    w.told(1, X, 10, 60);
    w.told(2, X, 10, 60);
    w.apply_at(&[1, 2], 10);
    w.apply_at(&[1, 2], 60);
    assert_eq!(w.held(X), []);
    let survivor = merge_in(&w.dai(), a, &[b]).unwrap();
    assert_eq!(w.held(X), [(10, 120, SELF, survivor)]);
    w.assert_recomputes(X);
}

#[test]
fn a_split_moves_the_reports_with_their_endpoint() {
    let mut w = office();
    let device = w.joins(1, &[wired(1, X)], 0);
    w.reports(1, X, 10, 60);
    let held = w.held(X);
    let new = split_in(&w.dai(), device, &[endpoint_id(1)]).unwrap();
    let expected: Vec<Held> = held.iter().map(|it| (it.0, it.1, it.2, new)).collect();
    assert_eq!(w.held(X), expected);
    // And the next report goes on.
    w.reports_since(1, X, 10, 65, 80);
    let held = w.held(X);
    assert_eq!((held.len(), held[0].0, held[0].3), (1, 10, new));
    w.assert_recomputes(X);
}

#[test]
fn after_a_detachment_the_next_report_binds_the_new_device() {
    let mut w = office();
    let device = w.joins(1, &[wired(1, X)], -60);
    w.report(2, own_hw(2), m(-60));
    w.put_on(2, device, m(-60));
    w.reports(1, X, 0, 60);
    let dai = w.dai();
    let new = dai
        .write(|txn| dai.detach_endpoint(txn, CUSTOMER, device, id(1), m(90)))
        .unwrap();
    let last = w.rows_at(X)[0].2;
    assert_eq!(w.held(X), [(0, 90, SELF, device)]);
    // Those of before it are still of the old device.
    w.reports_since(1, X, 0, 65, 85);
    assert_eq!(w.held(X), [(0, 90, SELF, device)]);
    assert!(w.rows_at(X)[0].2 > last);
    w.reports_since(1, X, 0, 90, 145);
    let held = w.held(X);
    assert_eq!(
        (held.len(), held[0]),
        (2, (0, 90, SELF, device)),
        "{held:?}"
    );
    assert_eq!((held[1].2, held[1].3), (SELF, new));
    assert!((90..=110).contains(&held[1].0), "{held:?}");
    w.assert_recomputes(X);
    assert_eq!(w.held(X)[0], (0, 90, SELF, device));
    // Also by evidence that arrives late.
    w.arp(1, X, 20);
    let held = w.held(X);
    assert_eq!(held[0], (0, 20, SELF, device));
    assert_eq!(held.last().unwrap().3, new);
    assert_eq!(w.device_at(X, 89), Some(device));
}

// ---- Races ----

/// Changes a world at a point of the step, or by itself.
type Race = fn(&Dai<'_>, [Uuid; 2]);

/// Returns an office in which endpoint 1 reports [`X`] from minute 0 to 100, which
/// is applied up to 40, with its device and that of MAC 2.
fn racing() -> (World, [Uuid; 2]) {
    let mut w = office();
    let device = w.joins(1, &[wired(1, X)], -60);
    w.applied(A, &lease(2, Y, -60, 86_400));
    w.reports(1, X, 0, 40);
    w.told(1, X, 0, 100);
    let other = w.owner(2);
    (w, [device, other])
}

fn race_arp(dai: &Dai<'_>, _: [Uuid; 2]) {
    let time = m(60);
    enqueue_in(dai, A, slot_floor(time).unwrap(), &arp(1, X), time, time);
    for DaiPendingHead { sensor, slot_start } in dai.pending_heads().unwrap() {
        dai.apply_slot(&sensor, slot_start, DAI_APPLY_DEFAULT_MAX_COUNT, NOON)
            .unwrap();
    }
}

fn race_merge(dai: &Dai<'_>, [device, other]: [Uuid; 2]) {
    merge_in(dai, other, &[device]).unwrap();
}

fn race_split(dai: &Dai<'_>, [device, _]: [Uuid; 2]) {
    split_in(dai, device, &[endpoint_id(1)]).unwrap();
}

fn race_share(dai: &Dai<'_>, _: [Uuid; 2]) {
    let entry = DaiSharedIpEntry {
        site: dai.ensure_default_site(CUSTOMER).unwrap(),
        ip: ip(X),
        memo: String::new(),
        owner_device: None,
    };
    dai.replace_shared_ips(CUSTOMER, 0, &[entry], m(70))
        .unwrap();
}

#[test]
fn a_step_racing_another_write_has_the_result_of_one_after_the_other() {
    let races: [(&str, Race); 4] = [
        ("arp", race_arp),
        ("merge", race_merge),
        ("split", race_split),
        ("share", race_share),
    ];
    // The bindings without the ids of the devices, which a split draws.
    let state = |w: &World| {
        let device = w.device_of(1);
        let held = w.held(X).into_iter();
        let held: Vec<_> = held
            .map(|it| (it.0, it.1, it.2, Some(it.3) == device))
            .collect();
        (held, w.rows_at(X))
    };
    for (name, race) in races {
        let (mut w, devices) = racing();
        race(&w.dai(), devices);
        w.apply_at(&[1], 80);
        let expected = state(&w);

        // The other write commits while the step runs.
        drop(w);
        let (mut w, devices) = racing();
        set_before_commit_hook(Box::new(move |db| race(&open_dai(db), devices)));
        w.apply_at(&[1], 80);
        assert_eq!(state(&w), expected, "{name}");

        // The step commits while the other write runs, and so comes first.
        drop(w);
        let (mut w, devices) = racing();
        w.apply_at(&[1], 80);
        race(&w.dai(), devices);
        let expected = state(&w);
        let step = |db: &rocksdb::OptimisticTransactionDB| {
            process_in(&open_dai(db), &[1], m(80) + APPLY_DELAY);
        };
        drop(w);
        let (w, devices) = racing();
        match name {
            "arp" => set_before_apply_commit_hook(Box::new(step)),
            "merge" | "split" => set_before_operation_commit_hook(Box::new(step)),
            _ => continue,
        }
        race(&w.dai(), devices);
        assert_eq!(state(&w), expected, "{name}");
    }
}

#[test]
fn endpoints_processed_together_and_apart_bind_alike() {
    // All 6 at one address, in one transaction and in one each.
    let run = |size: usize| {
        let mut w = office();
        for n in 1..=6 {
            w.joins(n, &[wired(u8::try_from(n).unwrap(), X)], 0);
        }
        for time in [10, 30, 50, 100] {
            for n in 1..=6 {
                // Fewer and fewer of them report it.
                if i64::try_from(n).unwrap() * 10 <= 110 - time {
                    w.told(n, X, 10, time);
                }
            }
            for endpoints in [1, 2, 3, 4, 5, 6].chunks(size) {
                w.apply_at(endpoints, time);
            }
        }
        let device = w.device_of(1).unwrap();
        let held = w.held(X).into_iter();
        let held: Vec<_> = held.map(|it| (it.0, it.1, it.3 == device)).collect();
        (w.rows_at(X), held)
    };
    let together = run(6);
    assert_eq!(run(1), together);
    assert_eq!(run(4), together);
}

// ---- Retention, deletion and backup ----

#[test]
fn retention_deletes_the_rows_beyond_the_history_but_not_what_a_replay_needs() {
    let day = 24 * 60;
    let mut w = office();
    w.joins(1, &[wired(1, X)], 0);
    w.reports(1, X, 10, 30);
    assert_eq!(w.rows_at(X), [(1, 10, 30, false, None)]);
    // The binding ended at minute 90, and is within the history longer than the
    // row.
    w.retention(m(90 + 180 * day));
    assert_eq!((w.rows_at(X).len(), w.held(X).len()), (1, 1));
    w.retention(m(90 + 180 * day) + 1);
    assert_eq!((w.rows_at(X).len(), w.held(X).len()), (0, 0));

    // One that no binding needs goes at the limit.
    drop(w);
    let (mut w, _) = two(&[]);
    w.told(1, X, 10, 10);
    w.told(2, X, 10, 10);
    w.apply_at(&[1, 2], 10);
    assert_eq!((w.rows_at(X).len(), w.held(X).len()), (2, 0));
    w.retention(m(10 + 180 * day));
    assert_eq!(w.rows_at(X).len(), 2);
    w.retention(m(10 + 180 * day) + 1);
    assert_eq!(w.rows_at(X).len(), 0);

    // An open binding keeps those since its start, however old, and not others.
    drop(w);
    let w = office();
    let device = w.device_of_mac(1);
    let site = w.site();
    let dai = w.dai();
    let row = |first: i64, last: i64| Report {
        endpoint: id(1),
        first: m(first),
        last: m(last),
        confirmed: false,
        end: None,
        extends_after: None,
    };
    dai.write(|txn| {
        for (first, last) in [(0, 40), (50, 99), (100, 100), (90, 120)] {
            dai.put_report(txn, (CUSTOMER, &site, ip(X)), &row(first, last))?;
        }
        Ok(())
    })
    .unwrap();
    let open = BindingRow {
        inactivity: 400 * DAY,
        last_strong: m(100),
        device,
        ..w.binding(ADDRS[0], NOON)
    };
    let key = binding_key(CUSTOMER, &site, ip(X), m(100));
    w.put(DAI_BINDINGS, &key, &open);
    w.retention(m(300 * day));
    let left: Vec<_> = w.rows_at(X).iter().map(|row| (row.1, row.2)).collect();
    assert_eq!(left, [(90, 120), (100, 100)]);
}

#[test]
fn deleting_a_customer_leaves_none_of_its_reports() {
    for early in [true, false] {
        let mut w = office();
        w.joins(1, &[wired(1, X)], -60);
        w.reports(1, X, 0, 40);
        w.told(1, X, 0, 100);
        w.told(1, Y, 0, 100);
        w.nics(1, &[wired(1, X), wired(1, Y)], 41);
        // A row of the other customer at the same address.
        let theirs = KeyWriter::default()
            .u32(OTHER)
            .str("theirs")
            .ip(ip(X))
            .i64(m(0))
            .dai_kind(SELF)
            .hash(&[7; 16])
            .finish();
        let (_, value) = w.rows_of(DAI_HOST_EVIDENCE, CUSTOMER).remove(0);
        let value: HostEvidenceRow = deserialize(&value).unwrap();
        w.put(DAI_HOST_EVIDENCE, &theirs, &value);
        let others = w.rows_of(DAI_HOST_EVIDENCE, OTHER);

        let during = |db: &rocksdb::OptimisticTransactionDB| {
            process_in(&open_dai(db), &[1], m(80) + APPLY_DELAY);
        };
        if early {
            super::super::super::super::super::super::device_retention::set_address_read_hook(
                Box::new(during),
            );
        } else {
            set_before_commit_hook(Box::new(during));
        }
        w.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
        for family in [
            DAI_HOST_EVIDENCE,
            DAI_EVIDENCE,
            DAI_IP_STATE,
            DAI_BINDINGS,
            DAI_DEVICE_BINDINGS,
            DAI_DEVICES,
            DAI_COUNTERS,
            DAI_UNKNOWN_SITE_ADDRESSES,
        ] {
            assert_eq!(w.rows_of(family, CUSTOMER), Vec::new(), "{early} {family}");
        }
        assert_eq!(w.rows_of(DAI_HOST_EVIDENCE, OTHER), others);
        // Nothing is applied afterwards.
        w.apply_at(&[1], 100);
        assert_eq!(w.rows_of(DAI_HOST_EVIDENCE, CUSTOMER), Vec::new());
    }
}

#[test]
fn a_backup_keeps_the_reports() {
    let mut w = office();
    w.joins(1, &[wired(1, X)], -60);
    w.reports(1, X, 0, 40);
    let before = w.rows_of(DAI_HOST_EVIDENCE, CUSTOMER);
    assert_eq!(before.len(), 1);
    let World { mut f, .. } = w;
    let store = Rc::get_mut(&mut f.store).unwrap();
    store.backup(true, 1).unwrap();
    store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    store.restore_from_latest_backup().unwrap();
    assert_eq!(f.rows_of(DAI_HOST_EVIDENCE, CUSTOMER), before);
}

#[test]
fn half_a_year_of_reports_is_recomputed_in_a_moment() {
    let w = office();
    let device = w.device_of_mac(1);
    w.report(1, own_hw(1), m(0));
    w.put_on(1, device, m(0));
    let site = w.site();
    let dai = w.dai();
    let last = 180 * 24 * 60;
    let report = Report {
        endpoint: id(1),
        first: m(0),
        last: m(last),
        confirmed: true,
        end: None,
        extends_after: None,
    };
    dai.write(|txn| dai.put_report(txn, (CUSTOMER, &site, ip(X)), &report))
        .unwrap();
    let started = std::time::Instant::now();
    w.recompute_at(X);
    let taken = started.elapsed();
    assert_eq!(w.held(X), [(0, last + 60, SELF, device)]);
    // Without optimization it takes a fraction of this.
    assert!(taken.as_secs() < 10, "{taken:?}");
}

#[test]
fn a_recomputation_agrees_with_what_was_applied_in_time() {
    for seed in 100..106 {
        let mut numbers = Numbers(seed);
        let mut w = office();
        w.server(1, 1, -30);
        w.joins(2, &[wired(2, X)], -30);
        w.applied(A, &lease(3, Y, -30, 86_400));
        let mut seen = Vec::new();
        // When each endpoint has the address, in turns of a random length.
        let mut turns = [(0, true), (0, false)];
        for time in (0..=720).step_by(5) {
            if time % 60 == 0 {
                w.same_nics(1, time + 1);
                w.same_nics(2, time + 1);
            }
            if numbers.below(9) == 0 {
                let mac = u8::try_from(1 + numbers.below(3)).unwrap();
                observe(&w, (time, numbers.below(6), mac));
                seen.push(time);
            }
            for (n, (since, has)) in (1..).zip(&mut turns) {
                if numbers.below(24) == 0 {
                    (*since, *has) = (time, !*has);
                }
                if *has {
                    w.told(n, X, *since, time);
                }
            }
            w.apply_at(&[1, 2], time);
        }
        let live = w.held(X);
        w.recompute_at(X);
        let again = w.held(X);
        // Where something else happens within a quarter of an hour of a boundary
        // of the reports, the two may differ.
        let rows = w.rows_at(X);
        let boundaries = rows.iter().flat_map(|row| [row.1, row.2]);
        let boundaries: Vec<i64> = boundaries.chain([0]).collect();
        let near = |a: i64, b: i64| (a - b).abs() <= 20;
        let device = |held: &[Held], time| {
            let it = held.iter().find(|it| (it.0..it.1).contains(&time));
            it.map(|it| it.3)
        };
        let ends =
            |held: &[Held]| -> Vec<i64> { held.iter().flat_map(|it| [it.0, it.1]).collect() };
        let (live_ends, again_ends) = (ends(&live), ends(&again));
        let differ: Vec<i64> = (0..720)
            .filter(|&time| device(&live, time) != device(&again, time))
            .filter(|&time| {
                !boundaries
                    .iter()
                    .chain(&live_ends)
                    .chain(&again_ends)
                    .any(|&it| near(it, time))
            })
            .collect();
        assert_eq!(
            differ,
            Vec::<i64>::new(),
            "{seed}\n{seen:?}\n{rows:?}\n{live:?}\n{again:?}"
        );
    }
}

/// Runs a day's half in which two endpoints have [`X`] in turns of a random
/// length and a few times something of a sensor is seen there, which arrives in
/// time or, if `late`, in another order after everything else.
fn half_a_day(seed: u64, late: bool) -> World {
    let mut numbers = Numbers(seed);
    let mut w = office();
    w.server(1, 1, -30);
    w.joins(2, &[wired(2, X)], -30);
    w.applied(A, &lease(3, Y, -30, 86_400));
    let mut turns = [(0, true), (0, false)];
    let mut waiting = Vec::new();
    for time in (0..=720).step_by(5) {
        if time % 60 == 0 {
            w.same_nics(1, time + 1);
            w.same_nics(2, time + 1);
        }
        if numbers.below(24) == 0 {
            let mac = u8::try_from(1 + numbers.below(3)).unwrap();
            let evidence = (time, numbers.below(6), mac);
            if late {
                waiting.push(evidence);
            } else {
                observe(&w, evidence);
            }
        }
        for (n, (since, has)) in (1..).zip(&mut turns) {
            if numbers.below(48) == 0 {
                (*since, *has) = (time, !*has);
            }
            if *has {
                w.told(n, X, *since, time);
            }
        }
        w.apply_at(&[1, 2], time);
    }
    while !waiting.is_empty() {
        let nth = usize::try_from(numbers.below(waiting.len() as u64)).unwrap();
        observe(&w, waiting.remove(nth));
    }
    w
}

/// Returns the boundaries of the rows and the self-report bindings at [`X`], and
/// all of the bindings.
fn boundaries(w: &World) -> (Vec<i64>, Vec<Held>) {
    let held = w.held(X);
    let own = held.iter().filter(|it| it.2 == SELF);
    let own = own.flat_map(|it| [it.0, it.1]);
    let rows = w.rows_at(X).into_iter().flat_map(|row| [row.1, row.2]);
    (rows.chain(own).collect(), held)
}

#[test]
fn evidence_leads_to_the_same_device_however_late() {
    // In none of these is evidence within 15 minutes of a boundary of the reports,
    // which is one of the accepted differences, with an effect that lasts.
    for seed in 0..6 {
        let run = |late| {
            let w = half_a_day(seed, late);
            let (boundaries, held) = boundaries(&w);
            // The devices, whose ids are drawn, by the MACs that made them.
            let devices = [w.device_of(1).unwrap(), w.device_of(2).unwrap(), w.owner(3)];
            let held: Vec<_> = held
                .iter()
                .map(|it| {
                    (
                        it.0,
                        it.1,
                        devices.iter().position(|device| *device == it.3),
                    )
                })
                .collect();
            (boundaries, held)
        };
        let (in_time, late) = (run(false), run(true));
        let ends = [&in_time, &late]
            .into_iter()
            .flat_map(|(boundaries, held)| {
                let held = held.iter().flat_map(|it| [it.0, it.1]);
                held.chain(boundaries.iter().copied())
            });
        let ends: Vec<i64> = ends.collect();
        let device = |held: &[(i64, i64, Option<usize>)], time| {
            let it = held.iter().find(|it| (it.0..it.1).contains(&time));
            it.map(|it| it.2)
        };
        let away = |time: &i64| ends.iter().all(|end| (end - time).abs() > 15);
        for time in (0..720).filter(away) {
            assert_eq!(
                device(&in_time.1, time),
                device(&late.1, time),
                "{seed} {time}\n{in_time:?}\n{late:?}"
            );
        }
    }
}
