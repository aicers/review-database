//! Tests of the device of a `DHCPv6` lease: finding it through neighbor discovery, the
//! order of the steps, taking a decision over, switches, and Replies and O37s that
//! arrive in any order.

use DaiNeighborClaim::{Claimed, Confirmed, Tentative};

use super::super::super::super::super::super::super::{
    apply::arp::ARP_DEVICE_CAP,
    device::{ArpDecision, OrderKey},
    lease::{LeaseStep, leases},
};
use super::*;
use crate::tables::DAI_ARP_CREATIONS;

mod certainty_tests;
mod end_tests;
mod exclusion_tests;
mod sighting_tests;
mod step_tests;

/// The minutes after the last Reply of [`given`] at which its lease ends.
const LASTS: i64 = 2 * 24 * 60;
/// The kind of the bindings of O37s.
const NDP: Kind = Kind::NeighborDiscovery;

/// How the device of a Reply was decided, with the number of the MAC for step 3.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum By {
    Nothing,
    Mac,
    Duid,
    Ndp(u8),
}

/// What happens at [`V`] at a minute.
#[derive(Clone, Copy, Debug)]
enum Event {
    /// A Reply to the client with this DUID.
    Reply(u8, i64),
    /// A Release of it.
    Release(u8, i64),
    /// An O37 of this MAC.
    Seen(u8, DaiNeighborClaim, i64),
}

use Event::{Release, Reply, Seen};

/// A binding at [`V`]: its start and effective end in minutes, its kind, the number of
/// a MAC its device holds, and whether neighbor discovery showed that.
type Bound = (i64, i64, Kind, u8, bool);

impl World {
    fn happens(&self, event: Event) {
        match event {
            Reply(n, time) => self.gives(&given(n, V, time)),
            Release(n, time) => self.gives(&o31(DaiDhcpv6Msg::Release, n, None, V, time)),
            Seen(mac, claim, time) => self.seen(mac, claim, time),
        }
    }

    fn all_happen(&self, events: &[Event]) {
        for event in events {
            self.happens(*event);
        }
    }

    /// Applies an O37 of MAC `mac` at [`V`] with `claim` at minute `time`.
    fn seen(&self, mac: u8, claim: DaiNeighborClaim, time: i64) {
        self.observed(A, &ndp(mac, V, claim), m(time), m(time));
    }

    /// Returns how the device of the Reply at [`V`] at minute `time` was decided.
    fn by(&self, time: i64) -> By {
        let row = self.evidence_at(V, time);
        match row.reply.unwrap().step {
            None => By::Nothing,
            Some(LeaseStep::Mac) => By::Mac,
            Some(LeaseStep::Duid) => {
                assert!(row.duid_endpoint.is_some());
                By::Duid
            }
            Some(LeaseStep::Ndp(step)) => {
                assert_eq!(row.duid_endpoint, None);
                By::Ndp(step.mac[5])
            }
        }
    }

    /// Returns the number of the first MAC `device` holds.
    fn mac_of(&self, device: Uuid) -> u8 {
        (1..=99)
            .find(|n| {
                let held = self.identifier(&mac_id(*n));
                held.is_some_and(|row| row.device == Some(device))
            })
            .unwrap()
    }

    /// Returns the bindings at [`V`].
    fn bound(&self) -> Vec<Bound> {
        self.held(V)
            .into_iter()
            .map(|(start, end, kind, device)| {
                let row = self.binding(V, m(start));
                if row.device_by_ndp {
                    assert_eq!((kind, row.tentative), (V6, false));
                }
                (start, end, kind, self.mac_of(device), row.device_by_ndp)
            })
            .collect()
    }

    /// Returns the rows of the O31s at [`V`] in order.
    fn o31s(&self) -> Vec<(OrderKey, EvidenceRow)> {
        let mut rows: Vec<(OrderKey, EvidenceRow)> = self
            .rows_of(DAI_EVIDENCE, CUSTOMER)
            .into_iter()
            .filter_map(|(key, value)| {
                let key = decode_evidence_key(&key).unwrap();
                let row: EvidenceRow = deserialize(&value).unwrap();
                let is_o31 = matches!(row.body, DaiObservationBody::Dhcpv6Lease { .. });
                (key.ip == ip(V) && is_o31).then(|| (row.order(&key.hash), row))
            })
            .collect();
        rows.sort_unstable_by_key(|(order, _)| *order);
        rows
    }

    /// Asserts that no O37 first seen after the end of a lease at [`V`] decided a Reply of
    /// it.
    fn leases_go_by_their_time(&self) {
        let rows = self.o31s();
        for lease in leases(rows.iter().map(|(order, row)| (*order, row))) {
            for reply in &lease.replies {
                let seen = reply.row.ndp_step().map(|step| step.seen);
                assert!(seen.is_none_or(|seen| seen < lease.end), "{lease:?}");
            }
        }
    }

    /// Asserts that any recomputation of [`V`], repeated, changes neither a binding nor a
    /// decision.
    fn stays(&self) {
        let state = || (self.binding_rows(CUSTOMER), self.evidence());
        let before = state();
        let starts = before.0.iter().filter(|(_, at, ..)| *at == ip(V));
        let mut times: Vec<i64> = starts
            .flat_map(|(_, _, start, row)| [*start, start + 1, row.effective_end()])
            .collect();
        times.push(i64::MIN);
        for time in times {
            for _ in 0..2 {
                self.recompute_from(V, time);
                assert_eq!(state(), before, "from {time}");
            }
        }
        // It reads no link either, whatever became of the DUID.
        let link = self.link(1);
        for other in [(1, false, 0), (2, false, 0), (1, true, 0)] {
            self.put_link(1, other);
            self.recompute_from(V, i64::MIN);
            assert_eq!(state(), before, "linked as {other:?}");
        }
        match link {
            Some(link) => self.put_link(1, link),
            None => self.unlink(),
        }
    }
}

/// Returns an [`office`] in which `events` happened in this order.
fn after(events: &[Event]) -> World {
    let w = office();
    w.all_happen(events);
    w
}

/// Returns a lease of the device with MAC `mac` that neighbor discovery showed.
fn shown(start: i64, end: i64, mac: u8) -> Bound {
    (start, end, V6, mac, true)
}

// ---- Finding the device ----

#[test]
fn a_lease_goes_to_the_device_a_later_o37_shows_from_its_start_on() {
    // After the Reply, in the same slot and in later ones, applied before it or after.
    for claim in [Claimed, Tentative] {
        for time in [0, 2, 7, 500] {
            for reply_first in [true, false] {
                let mut events = [Reply(1, 0), Seen(5, claim, time)];
                if !reply_first {
                    events.reverse();
                }
                let w = after(&events);
                let context = format!("{claim:?} {time} {reply_first}");
                assert_eq!(w.bound(), [shown(0, LASTS, 5)], "{context}");
                assert_eq!(w.by(0), By::Ndp(5), "{context}");
                let row = w.binding(V, m(0));
                assert_eq!(row.evidence_identifier, mac_id(5));
                assert_eq!(row.lease_end, Some(m(0) + DAY));
                assert_eq!(w.device(w.owner(5)).last_seen, Some(m(time)));
                assert_eq!(w.sure_at(V, 1..=1, 510), Some(DaiCertainty::Low));
                w.stays();
            }
        }
    }
}

#[test]
fn confirmed_shows_the_device_the_second_time_only() {
    let (one, two) = (Seen(5, Confirmed, 2), Seen(5, Confirmed, 7));
    let reply = Reply(1, 0);
    // Alone, or again in the same slot or more than an hour later, it shows nothing.
    for events in [
        &[reply, one][..],
        &[one, reply],
        &[reply, one, Seen(5, Confirmed, 4)],
        &[reply, one, Seen(5, Confirmed, 63)],
        &[reply, one, Seen(6, Confirmed, 7)],
    ] {
        let w = after(events);
        assert_eq!((w.by(0), w.bound()), (By::Nothing, vec![]), "{events:?}");
    }
    for events in [
        [reply, one, two],
        [one, two, reply],
        [one, reply, two],
        [reply, two, one],
        [two, one, reply],
        [two, reply, one],
    ] {
        let w = after(&events);
        assert_eq!(w.bound(), [shown(0, LASTS, 5)], "{events:?}");
        w.stays();
    }
    // A router answers for others.
    let w = office();
    w.gives(&given(1, V, 0));
    for time in [2, 7, 12] {
        let mut body = ndp(5, V, Confirmed);
        if let DaiObservationBody::NeighborDiscovery { router, .. } = &mut body {
            *router = true;
        }
        w.observed(A, &body, m(time), m(time));
    }
    assert_eq!((w.by(0), w.bound()), (By::Nothing, vec![]));
}

#[test]
fn an_o37_last_seen_during_the_lease_counts() {
    for (first, last, shows) in [(-3, -1, false), (-3, 0, true), (-3, 1, true)] {
        for reply_first in [true, false] {
            let w = office();
            let see = || w.observed(A, &ndp(5, V, Claimed), m(first), m(last));
            if reply_first {
                w.gives(&given(1, V, 0));
                see();
            } else {
                see();
                w.gives(&given(1, V, 0));
            }
            let context = format!("{first} {last} {reply_first}");
            let expected = if shows {
                vec![(first, 0, NDP, 5, false), shown(0, LASTS, 5)]
            } else {
                vec![(first, last + 60, NDP, 5, false)]
            };
            assert_eq!(w.bound(), expected, "{context}");
            w.stays();
        }
    }
    // Seen again after the Reply, from another sensor.
    let w = office();
    w.gives(&given(1, V, 0));
    w.observed(A, &ndp(5, V, Claimed), m(-3), m(-1));
    assert_eq!(w.by(0), By::Nothing);
    w.observed(B, &ndp(5, V, Claimed), m(-3), m(1));
    assert_eq!(w.by(0), By::Ndp(5));
    w.stays();
}

#[test]
fn an_o37_whose_device_the_cap_refused_decides_nothing() {
    for reply_first in [true, false] {
        let w = office();
        w.observed(A, &ndp(5, V2, Claimed), m(1), m(1));
        let [(key, _)] = &w.rows_of(DAI_ARP_CREATIONS, CUSTOMER)[..] else {
            panic!("one hour with a created device");
        };
        w.put(DAI_ARP_CREATIONS, key, &ARP_DEVICE_CAP);
        let mut events = [Reply(1, 0), Seen(8, Claimed, 2)];
        if !reply_first {
            events.reverse();
        }
        w.all_happen(&events);
        assert_eq!(w.evidence_at(V, 2).arp, Some(ArpDecision::Capped));
        // Nor once its MAC has a device.
        w.applied(A, &lease(8, Y, 4, 86_400));
        w.gives(&given(1, V, 6));
        assert_eq!([0, 6].map(|time| w.by(time)), [By::Nothing; 2]);
        assert_eq!(w.bound(), [], "{reply_first}");
        w.stays();
        // It does not keep a later one from deciding.
        w.seen(5, Claimed, 7);
        assert_eq!([0, 6].map(|time| w.by(time)), [By::Ndp(5); 2]);
        assert_eq!(w.bound(), [shown(0, 6 + LASTS, 5)], "{reply_first}");
        w.stays();
    }
}

#[test]
fn an_o37_after_the_end_of_the_lease_is_not_used() {
    let ends: [fn(i64) -> DaiObservationBody; 5] = [
        |time| o31(DaiDhcpv6Msg::Release, 1, None, V, time),
        |time| o31(DaiDhcpv6Msg::Decline, 1, None, V, time),
        |time| with_lifetime(given(1, V, time), 0),
        |time| given(2, V, time),
        // Another IAID is another client.
        |time| {
            let mut body = given(1, V, time);
            if let DaiObservationBody::Dhcpv6Lease { iaid, .. } = &mut body {
                *iaid = 7;
            }
            body
        },
    ];
    for (nth, end) in ends.into_iter().enumerate() {
        for (time, shows) in [(9, true), (10, false), (12, false)] {
            for order in [[0, 1, 2], [0, 2, 1], [2, 0, 1], [2, 1, 0]] {
                let w = office();
                for step in order {
                    match step {
                        0 => w.gives(&given(1, V, 0)),
                        1 => w.gives(&end(10)),
                        _ => w.seen(5, Claimed, time),
                    }
                }
                let context = format!("{nth} {time} {order:?}");
                assert_eq!(w.by(0) == By::Ndp(5), shows, "{context}");
                if time < 10 {
                    assert_eq!(w.bound()[0], shown(0, 10, 5), "{context}");
                }
                w.stays();
            }
        }
    }
    // The end of another client, with a zero lifetime, does nothing.
    let w = after(&[Reply(1, 0), Release(2, 5)]);
    w.gives(&with_lifetime(given(2, V, 6), 0));
    w.seen(5, Claimed, 8);
    assert_eq!(w.bound(), [shown(0, LASTS, 5)]);
}

#[test]
fn a_lease_ends_without_replies_whether_or_not_it_is_bound() {
    let short = |time| with_lifetime(given(1, V, time), 600);
    // Unbound: the O37 is during the lease or after it.
    for (time, shows) in [(19, true), (20, false)] {
        let w = office();
        w.gives(&short(0));
        w.seen(5, Claimed, time);
        assert_eq!(w.by(0) == By::Ndp(5), shows, "{time}");
    }
    // Bound: the Reply after it is one of another lease, for which the O37 is too old.
    for (time, same) in [(21, true), (22, false)] {
        let w = office();
        w.gives(&short(0));
        w.seen(5, Claimed, 1);
        w.gives(&short(2));
        w.gives(&short(time));
        assert_eq!(w.by(time) == By::Ndp(5), same, "{time}");
        let end = if same { time + 20 } else { 22 };
        assert_eq!(w.bound(), [shown(0, end, 5)], "{time}");
        w.stays();
    }
}

#[test]
fn the_device_of_the_earlier_binding_needs_to_be_seen_during_the_lease() {
    // The client takes over an address of which MAC 5 has the O37 binding.
    let before = Seen(5, Claimed, -5);
    let w = after(&[before, Reply(1, 0)]);
    assert_eq!(w.by(0), By::Nothing);
    // An empty Reply leaves that binding alone.
    assert_eq!(w.bound(), [(-5, 55, NDP, 5, false)]);
    w.stays();
    drop(w);

    for claim in CLAIMS {
        for events in [
            [before, Reply(1, 0), Seen(5, claim, 3)],
            [before, Seen(5, claim, 3), Reply(1, 0)],
            [Reply(1, 0), Seen(5, claim, 3), before],
        ] {
            let w = after(&events);
            let expected = [(-5, 0, NDP, 5, false), shown(0, LASTS, 5)];
            assert_eq!(w.bound(), expected, "{events:?}");
            w.stays();
        }
        // Another device.
        let w = after(&[before, Reply(1, 0), Seen(6, claim, 3)]);
        let expected = if claim == Confirmed {
            By::Nothing
        } else {
            By::Ndp(6)
        };
        assert_eq!(w.by(0), expected, "{claim:?}");
        w.stays();
    }
}

#[test]
fn an_empty_reply_of_another_client_ends_the_binding_of_the_lease_before() {
    for late in [false, true] {
        let mut events = vec![Reply(1, 0), Seen(5, Claimed, 1), Reply(2, 30)];
        if late {
            events.swap(1, 2);
        }
        let w = after(&events);
        assert_eq!(w.bound(), [shown(0, 30, 5)]);
        assert_eq!(w.by(30), By::Nothing);
        w.stays();
    }
    // Also that of a device found by its MAC, and not one of another kind.
    let mut w = office();
    w.pc(1);
    w.gives(&with_mac(1, 1, V, 0));
    w.gives(&given(2, V, 30));
    assert_eq!(w.bound(), [(0, 30, V6, 1, false)]);
    w.applied(A, &lease(1, V, 40, 86_400));
    w.gives(&given(3, V, 50));
    assert_eq!(w.held(V)[1].1, 40 + LASTS);
}

#[test]
fn a_lease_of_another_client_by_the_same_mac_has_its_own_binding() {
    // The same device gets the address again with another DUID, and shows itself before,
    // at or after the Reply, which is applied before that, after it or first of all.
    for (first, last) in [(27, 31), (30, 30), (31, 31)] {
        for order in [[0, 1, 2, 3], [0, 1, 3, 2], [3, 2, 1, 0]] {
            let w = office();
            for step in order {
                match step {
                    0 => w.happens(Reply(1, 0)),
                    1 => w.seen(5, Claimed, 1),
                    2 => w.observed(A, &ndp(5, V, Claimed), m(first), m(last)),
                    _ => w.happens(Reply(2, 30)),
                }
            }
            let expected = [shown(0, 30, 5), shown(30, 30 + LASTS, 5)];
            assert_eq!(w.bound(), expected, "{first} {last} {order:?}");
            w.stays();
        }
    }
}

// ---- The first in order, and once per lease ----

#[test]
fn the_first_o37_that_qualifies_decides() {
    let cases = [
        // A check of the address goes before a claim after it.
        (vec![], [Seen(5, Tentative, 1), Seen(6, Claimed, 2)], 5),
        (vec![], [Seen(6, Claimed, 1), Seen(5, Tentative, 2)], 6),
        // The device with the binding has no preference.
        (
            vec![Seen(5, Claimed, -5)],
            [Seen(6, Claimed, 1), Seen(5, Claimed, 2)],
            6,
        ),
        (
            vec![Seen(5, Claimed, -5)],
            [Seen(5, Confirmed, 1), Seen(6, Claimed, 2)],
            5,
        ),
    ];
    for (before, [one, two], decides) in cases {
        for place in 0..3 {
            let mut events = before.clone();
            let mut during = vec![one, two];
            during.insert(place, Reply(1, 0));
            events.extend(during);
            let w = after(&events);
            assert_eq!(w.by(0), By::Ndp(decides), "{events:?}");
            assert_eq!(w.bound().last(), Some(&shown(0, LASTS, decides)));
            w.stays();
        }
        // One applied later changes nothing alone, also if it is earlier.
        let mut events = before;
        events.extend([Reply(1, 0), two, one]);
        let Seen(second, ..) = two else { panic!() };
        assert_eq!(after(&events).by(0), By::Ndp(second), "{events:?}");
    }
}

#[test]
fn renewals_extend_the_binding_without_further_o37s() {
    let w = after(&[Reply(1, 0), Seen(5, Claimed, 1)]);
    for time in [700, 1400, 4000] {
        w.gives(&given(1, V, time));
        assert_eq!(w.by(time), By::Ndp(5));
        assert_eq!(w.bound(), [shown(0, time + LASTS, 5)]);
        assert_eq!(w.device(w.owner(5)).last_seen, Some(m(time)));
    }
    w.stays();
    // A Reply applied again keeps its decision.
    let before = (w.binding_rows(CUSTOMER), w.evidence());
    arrive_in(&w.dai(), A, &given(1, V, 700), m(4010));
    assert_eq!((w.binding_rows(CUSTOMER), w.evidence()), before);
}

// ---- Switches ----

#[test]
fn one_claimed_right_after_a_renewal_takes_nothing() {
    // Also if only a check of the address decided the lease.
    for claim in [Claimed, Tentative] {
        let w = after(&[
            Reply(1, 0),
            Seen(5, claim, 1),
            Reply(1, 700),
            Seen(6, Claimed, 701),
        ]);
        assert_eq!(w.bound(), [shown(0, 700 + LASTS, 5)], "{claim:?}");
        // Neither does the same slot, nor another claim in another one.
        for (other, time) in [(Claimed, 703), (Confirmed, 706), (Tentative, 706)] {
            w.seen(6, other, time);
        }
        assert_eq!(w.bound(), [shown(0, 700 + LASTS, 5)], "{claim:?}");
        // Two slots do.
        w.seen(6, Claimed, 711);
        let switched = [shown(0, 711, 5), (711, 771, NDP, 6, false)];
        assert_eq!(w.bound(), switched, "{claim:?}");
        w.stays();
        w.gives(&given(1, V, 720));
        let expected = [
            shown(0, 711, 5),
            (711, 720, NDP, 6, false),
            shown(720, 720 + LASTS, 6),
        ];
        assert_eq!((w.by(720), w.bound()), (By::Ndp(6), expected.to_vec()));
        w.stays();
    }
}

#[test]
fn the_bound_device_seen_in_between_prevents_a_switch() {
    for (claim, prevents) in [(Claimed, true), (Confirmed, true), (Tentative, false)] {
        for arrival in [[0, 1, 2], [1, 0, 2], [1, 2, 0]] {
            let w = after(&[Reply(1, 0), Seen(5, Claimed, 1), Reply(1, 700)]);
            let seen = [
                Seen(6, Claimed, 701),
                Seen(5, claim, 706),
                Seen(6, Claimed, 711),
            ];
            for nth in arrival {
                w.happens(seen[nth]);
            }
            let context = format!("{claim:?} {arrival:?}");
            let end = if prevents { 700 + LASTS } else { 711 };
            assert_eq!(w.bound()[0], shown(0, end, 5), "{context}");
            w.stays();
        }
    }
    // The two sightings are up to an hour apart.
    for (time, switches) in [(61, true), (62, false)] {
        let w = after(&[Reply(1, 0), Seen(5, Claimed, 0), Seen(6, Claimed, 1)]);
        w.seen(6, Claimed, time);
        assert_eq!(w.bound().len() == 2, switches, "{time}");
    }
    // A switch that was found stays, whatever is found out later.
    let w = after(&[Reply(1, 0), Seen(5, Claimed, 1), Seen(6, Claimed, 11)]);
    w.seen(6, Claimed, 21);
    let bound = w.bound();
    w.seen(5, Claimed, 15);
    assert_eq!(w.bound(), bound);
    w.stays();
}

#[test]
fn both_sightings_of_a_switch_are_during_the_lease() {
    for (first, last, switches) in [(-2, -2, false), (-2, 0, true)] {
        let w = after(&[Seen(5, Claimed, -30)]);
        w.observed(A, &ndp(6, V, Claimed), m(first), m(last));
        if !switches {
            w.gives(&given(1, V, 0));
            w.seen(5, Claimed, 1);
            w.seen(6, Claimed, 6);
            assert_eq!(w.bound().last(), Some(&shown(0, LASTS, 5)));
            w.stays();
            continue;
        }
        // Seen after the start, it decides itself.
        w.gives(&given(1, V, 0));
        assert_eq!(w.by(0), By::Ndp(6));
    }
}

#[test]
fn no_switch_changes_a_lease_whose_device_the_client_id_told() {
    let mut w = office();
    w.pc(1);
    w.gives(&with_mac(1, 1, V, 0));
    for time in [1, 6, 11, 16] {
        w.seen(6, Claimed, time);
    }
    assert_eq!(w.bound(), [(0, LASTS, V6, 1, false)]);
    assert_eq!(w.by(0), By::Mac);
    w.stays();
    w.forget();
}

#[test]
fn a_switch_whose_second_o37_comes_after_later_renewals_changes_them() {
    let base = [
        Reply(1, 0),
        Seen(5, Claimed, 1),
        Seen(6, Claimed, 10),
        Reply(1, 30),
        Reply(1, 50),
    ];
    let w = after(&base);
    assert_eq!(w.bound(), [shown(0, 50 + LASTS, 5)]);
    w.seen(6, Claimed, 20);
    let expected = [
        shown(0, 20, 5),
        (20, 30, NDP, 6, false),
        shown(30, 50 + LASTS, 6),
    ];
    assert_eq!(w.bound(), expected);
    assert_eq!([0, 30, 50].map(|t| w.by(t)), [5, 6, 6].map(By::Ndp));
    w.stays();
    // The first one can be the late one too.
    drop(w);
    let w = after(&[base[0], base[1], Seen(6, Claimed, 20), base[3], base[4]]);
    w.seen(6, Claimed, 10);
    assert_eq!(w.bound(), expected);
    w.stays();

    // With a second switch after it, only the Replies up to that one change.
    drop(w);
    let w = after(&base);
    w.all_happen(&[
        Seen(7, Claimed, 60),
        Seen(7, Claimed, 66),
        Reply(1, 70),
        Reply(1, 90),
    ]);
    assert_eq!(w.by(70), By::Ndp(7));
    w.seen(6, Claimed, 20);
    let steps = [0, 30, 50, 70, 90].map(|time| w.by(time));
    assert_eq!(steps, [5, 6, 6, 7, 7].map(By::Ndp));
    let expected = [
        shown(0, 20, 5),
        (20, 30, NDP, 6, false),
        shown(30, 66, 6),
        (66, 70, NDP, 7, false),
        shown(70, 90 + LASTS, 7),
    ];
    assert_eq!(w.bound(), expected);
    w.stays();
}

#[test]
fn the_earlier_device_can_take_the_address_back() {
    // In time, and with the second O37 of the other device applied last, before or after
    // the Reply that follows.
    let events = [
        Reply(1, 0),
        Seen(5, Claimed, 1),
        Seen(6, Claimed, 10),
        Seen(6, Claimed, 20),
        Seen(5, Claimed, 25),
        Seen(5, Claimed, 32),
        Reply(1, 40),
    ];
    for order in [
        [0, 1, 2, 3, 4, 5, 6],
        [0, 1, 2, 4, 5, 6, 3],
        [0, 1, 2, 4, 5, 3, 6],
    ] {
        let w = after(&order.map(|nth| events[nth]));
        let expected = [
            shown(0, 20, 5),
            (20, 32, NDP, 6, false),
            (32, 40, NDP, 5, false),
            shown(40, 40 + LASTS, 5),
        ];
        assert_eq!((w.by(40), w.bound()), (By::Ndp(5), expected.to_vec()));
        assert_eq!(w.evidence_at(V, 40).ndp_step().unwrap().seen, m(32));
        w.stays();
    }
}

// ---- Empty Replies ----

#[test]
fn an_empty_reply_neither_extends_nor_closes_the_binding_of_its_lease() {
    // The lease goes on after the MAC lost its device, so that nothing gives one.
    let w = office();
    w.applied(A, &lease(5, Y, -30, 86_400));
    w.gives(&with_mac(1, 5, V, 0));
    let dai = w.dai();
    dai.write(|txn| {
        let mut row = dai.identifier_in(txn, CUSTOMER, &mac_id(5))?.unwrap();
        row.release(m(10));
        dai.put_identifier(txn, CUSTOMER, &mac_id(5), &row)
    })
    .unwrap();
    w.gives(&with_mac(1, 5, V, 20));
    assert_eq!([0, 20].map(|time| w.by(time)), [By::Mac, By::Nothing]);
    let held = w.held(V);
    assert_eq!((held.len(), held[0].0, held[0].1), (1, 0, LASTS));
    w.stays();
}

#[test]
fn an_empty_reply_stays_empty_when_its_mac_gets_a_device() {
    let w = office();
    w.gives(&with_mac(1, LOST, V, 0));
    w.gives(&with_mac(1, LOST, V, 30));
    assert_eq!(w.bound(), []);
    w.applied(A, &lease(LOST, Y, 40, 86_400));
    w.stays();
    assert_eq!((w.by(0), w.bound()), (By::Nothing, vec![]));
    // The next one goes by it, and the time before stays without a device.
    w.gives(&with_mac(1, LOST, V, 60));
    assert_eq!([30, 60].map(|t| w.by(t)), [By::Nothing, By::Mac]);
    assert_eq!(w.bound(), [(60, 60 + LASTS, V6, LOST, false)]);
    w.stays();

    // Decided by an O37, it keeps that past.
    drop(w);
    let w = office();
    w.gives(&with_mac(1, LOST, V, 0));
    w.seen(5, Claimed, 5);
    w.applied(A, &lease(LOST, Y, 40, 86_400));
    assert_eq!(w.bound(), [shown(0, LASTS, 5)]);
    w.stays();
    w.gives(&with_mac(1, LOST, V, 60));
    let expected = [shown(0, 60, 5), (60, 60 + LASTS, V6, LOST, false)];
    assert_eq!(w.bound(), expected);
    w.stays();
}

#[test]
fn a_late_o37_fills_the_run_it_lies_in_only() {
    // Two runs of empty Replies, with decided ones between and after them.
    let start = || {
        let w = office();
        let empty = |time| w.gives(&with_mac(1, LOST, V, time));
        empty(0);
        empty(10);
        w.applied(A, &lease(LOST, Y, 15, 86_400));
        empty(20);
        // The MAC has no device from here on, and gets one again later.
        let dai = w.dai();
        dai.write(|txn| {
            let mut row = dai.identifier_in(txn, CUSTOMER, &mac_id(LOST))?.unwrap();
            row.release(m(25));
            dai.put_identifier(txn, CUSTOMER, &mac_id(LOST), &row)
        })
        .unwrap();
        empty(30);
        empty(40);
        w.applied(A, &lease(LOST, Y, 45, 86_400));
        empty(50);
        w
    };
    let steps = |w: &World| [0, 10, 20, 30, 40, 50].map(|time| w.by(time));
    let w = start();
    let (none, mac, ndp) = (By::Nothing, By::Mac, By::Ndp(5));
    assert_eq!(steps(&w), [none, none, mac, none, none, mac]);
    drop(w);

    for (time, expected) in [
        (5, [ndp, ndp, mac, none, none, mac]),
        (15, [ndp, ndp, mac, none, none, mac]),
        // At the time of a decided one it is not after that, and not before the next.
        (20, [none, none, mac, none, none, mac]),
        (25, [none, none, mac, ndp, ndp, mac]),
        (45, [none, none, mac, ndp, ndp, mac]),
        (50, [none, none, mac, none, none, mac]),
        (55, [none, none, mac, none, none, mac]),
    ] {
        let w = start();
        w.seen(5, Claimed, time);
        assert_eq!(steps(&w), expected, "{time}");
        w.stays();
    }
}

#[test]
fn an_o37_that_switches_nothing_leaves_the_replies_after_an_earlier_switch() {
    let w = after(&[
        Reply(1, 0),
        Seen(5, Claimed, 1),
        Seen(6, Claimed, 10),
        Seen(6, Claimed, 20),
        Reply(1, 30),
    ]);
    // The device the lease was switched to loses the MAC, so that the next Reply is empty.
    let dai = w.dai();
    dai.write(|txn| {
        let mut row = dai.identifier_in(txn, CUSTOMER, &mac_id(6))?.unwrap();
        row.release(m(50));
        dai.put_identifier(txn, CUSTOMER, &mac_id(6), &row)
    })
    .unwrap();
    w.gives(&given(1, V, 60));
    let steps = || [0, 30, 60].map(|time| w.by(time));
    let expected = [By::Ndp(5), By::Ndp(6), By::Nothing];
    assert_eq!(steps(), expected);
    // One of a third device, late and from before the switch.
    w.seen(7, Claimed, 15);
    assert_eq!(steps(), expected);
    w.stays();
}

// ---- Late Replies ----

#[test]
fn a_late_reply_takes_over_and_brings_no_earlier_device_back() {
    let events = [
        Reply(1, 0),
        Seen(5, Claimed, 1),
        Seen(6, Claimed, 10),
        Seen(6, Claimed, 20),
        Reply(1, 100),
    ];
    for (time, device) in [(15, 5), (25, 6)] {
        let w = after(&events);
        let before = w.bound();
        w.gives(&given(1, V, time));
        assert_eq!(w.by(time), By::Ndp(device), "{time}");
        // Of the device of its time, which stays what it was.
        for at in [0, 5, 19, 20, 60, 99, 100, 500] {
            let of = |bound: &[Bound]| {
                bound
                    .iter()
                    .find(|it| (it.0..it.1).contains(&at))
                    .map(|it| it.3)
            };
            if of(&before).is_some() {
                assert_eq!(of(&w.bound()), of(&before), "{time} {at}");
            }
        }
        w.stays();
    }
    // As the first of its lease it takes over from the one after it.
    let w = after(&events);
    w.gives(&given(1, V, -10));
    assert_eq!(w.by(-10), By::Ndp(5));
    assert_eq!(w.bound()[0], shown(-10, 20, 5));
    w.stays();
}

#[test]
fn a_late_reply_of_another_client_leaves_the_later_decisions() {
    let w = after(&[Reply(1, 0), Seen(5, Claimed, 1), Reply(1, 30), Reply(1, 60)]);
    w.gives(&given(2, V, 20));
    assert_eq!([0, 30, 60].map(|time| w.by(time)), [By::Ndp(5); 3]);
    assert_eq!(w.by(20), By::Nothing);
    assert_eq!(w.bound(), [shown(0, 20, 5), shown(30, 60 + LASTS, 5)]);
    w.stays();
    // An O37 between fills the lease of that client.
    w.seen(6, Tentative, 25);
    let expected = [shown(0, 20, 5), shown(20, 30, 6), shown(30, 60 + LASTS, 5)];
    assert_eq!(w.bound(), expected);
    w.stays();
}

#[test]
fn stored_o37s_after_the_last_reply_switch_what_it_takes_over() {
    // MAC 6 got the address once the binding had ended, and a late Reply shows that it
    // had not.
    let short = |time| with_lifetime(given(1, V, time), 600);
    let start = || {
        let w = office();
        w.gives(&short(0));
        w.seen(5, Claimed, 1);
        w.seen(6, Claimed, 21);
        w.seen(6, Claimed, 26);
        assert_eq!(w.bound(), [shown(0, 20, 5), (21, 86, NDP, 6, false)]);
        w
    };
    let w = start();
    w.gives(&short(10));
    assert_eq!(w.by(10), By::Ndp(5));
    assert_eq!(w.bound(), [shown(0, 26, 5), (26, 86, NDP, 6, false)]);
    w.stays();
    // With a later one, they stay as they were recorded.
    drop(w);
    let w = start();
    w.gives(&with_mac(1, 1, V, 40));
    let before = w.by(40);
    w.gives(&short(10));
    assert_eq!([10, 40].map(|time| w.by(time)), [By::Ndp(5), before]);
    w.stays();
}

#[test]
fn a_first_reply_that_comes_last_has_the_later_o37s_switch() {
    let w = after(&[
        Seen(5, Claimed, 1),
        Seen(6, Claimed, 10),
        Seen(6, Claimed, 20),
        Reply(1, 0),
    ]);
    let expected = [shown(0, 20, 5), (20, 80, NDP, 6, false)];
    assert_eq!((w.by(0), w.bound()), (By::Ndp(5), expected.to_vec()));
    w.stays();
}

// ---- Any order ----

/// How many sequences the test of any sequence tries.
const SEEDS: u64 = 10;

#[test]
fn any_sequence_is_recomputed_alike() {
    for seed in 1..=SEEDS {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut below = |limit: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            i64::try_from(state % limit).unwrap()
        };
        let mut w = office();
        w.pc(1);
        w.told(1, V, 20, 90);
        w.apply_at(&[1], 20);
        let mut time = 0;
        for nth in 0..40 {
            time += [0, 1, 4, 6, 15, 40][usize::try_from(below(6)).unwrap()];
            let late = if below(3) == 0 { below(60) } else { 0 };
            let at = (time - late).max(0);
            let client = u8::try_from(1 + below(5) / 4).unwrap();
            let kind = below(12);
            let before = w.bound();
            let was_decided_later = w.o31s().iter().any(|(_, row)| {
                let step = row.ndp_step();
                row.time() < m(at) && step.is_some_and(|step| m(at) <= step.seen)
            });
            match kind {
                0..=3 => w.gives(&with_lifetime(given(client, V, at), 1800)),
                4 => w.gives(&with_lifetime(with_mac(3, 1, V, at), 1800)),
                5 => w.happens(Release(client, at)),
                10 => w.put_link(1, (1, below(2) == 0, 0)),
                11 if below(3) == 0 => {
                    let mac = u8::try_from(5 + below(3)).unwrap();
                    exclusion_tests::exclude(&w, mac, at);
                }
                _ => {
                    let claim = CLAIMS[usize::try_from(below(3)).unwrap()];
                    let mac = u8::try_from(5 + below(3)).unwrap();
                    w.seen(mac, claim, at);
                }
            }
            let bound = w.bound();
            // No Reply changes the device of a time before it, unless an O37 from after it
            // had decided that.
            if kind < 5 && !was_decided_later {
                let earlier = |bound: &[Bound]| -> Vec<(i64, i64, u8)> {
                    bound
                        .iter()
                        .filter(|it| it.0 < at)
                        .map(|it| (it.0, it.1.min(at), it.3))
                        .collect()
                };
                assert_eq!(earlier(&bound), earlier(&before), "{seed} {nth} {at}");
            }
            w.recompute_at(V);
            assert_eq!(w.bound(), bound, "{seed} {nth} {kind} {at}");
            w.leases_go_by_their_time();
        }
        w.stays();
    }
}
