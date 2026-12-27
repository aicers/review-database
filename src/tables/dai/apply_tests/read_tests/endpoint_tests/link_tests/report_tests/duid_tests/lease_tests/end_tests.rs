//! Tests of the end of a lease that is applied after O37s from after it.

use super::*;

/// How many random sequences are tried, and in how many orders of arrival each.
const SEQUENCES: u64 = 24;
const ORDERS: u64 = 6;

/// Numbers that are the same in each run.
struct Random(u64);

impl Random {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % limit
    }

    fn of<T: Copy>(&mut self, choices: &[T]) -> T {
        let count = u64::try_from(choices.len()).unwrap();
        choices[usize::try_from(self.below(count)).unwrap()]
    }

    /// Returns a sequence, in the order of time, of Replies and Releases of two clients
    /// and O37s of `macs`. No two O31s are at one time and no two O37s, and one of a MAC
    /// with one claim is seen once in a slot, as a sensor sends it.
    fn sequence(&mut self, macs: [u8; 2]) -> Vec<Event> {
        let mut o31s = BTreeMap::new();
        let mut o37s = BTreeMap::new();
        let mut sent = BTreeSet::new();
        let mut time = 0;
        for _ in 0..8 + self.below(12) {
            time += self.of(&[0, 1, 3, 4, 6, 15, 40]);
            match self.below(10) {
                0..=2 => {
                    let client = self.of(&[1, 2]);
                    o31s.entry(time).or_insert(Reply(client, time));
                }
                3 => {
                    let client = self.of(&[1, 2]);
                    o31s.entry(time).or_insert(Release(client, time));
                }
                _ => {
                    let mac = self.of(&macs);
                    let nth = self.of(&[0, 0, 1, 2]);
                    if !o37s.contains_key(&time) && sent.insert((mac, nth, time.div_euclid(5))) {
                        o37s.insert(time, Seen(mac, CLAIMS[nth], time));
                    }
                }
            }
        }
        // Of one time, an O31 goes before an O37.
        let o31s = o31s.into_iter().map(|(time, event)| ((time, 0), event));
        let o37s = o37s.into_iter().map(|(time, event)| ((time, 1), event));
        let events: BTreeMap<(i64, u8), Event> = o31s.chain(o37s).collect();
        events.into_values().collect()
    }

    /// Returns `events` in an order that keeps the O31s among themselves as they are, and
    /// the O37s: for `nth` 0 with the O37s first, for 1 with the O31s first.
    fn arrival(&mut self, events: &[Event], nth: u64) -> Vec<Event> {
        let (o37s, o31s): (Vec<Event>, Vec<Event>) =
            events.iter().partition(|event| matches!(event, Seen(..)));
        let (mut o37s, mut o31s) = (o37s.into_iter(), o31s.into_iter());
        let mut order = Vec::new();
        while order.len() < events.len() {
            let is_o37 = match nth {
                0 => true,
                1 => false,
                _ => self.below(2) == 0,
            };
            let next = if is_o37 { o37s.next() } else { o31s.next() };
            order.extend(next.or_else(|| o37s.next()).or_else(|| o31s.next()));
        }
        order
    }
}

/// The bindings at an address and the step of each Reply there, in order.
type Outcome = (Vec<(Held, bool)>, Vec<Option<LeaseStep>>);

impl World {
    /// Has `events` happen at `addr` in this order, each Reply with the one of the valid
    /// lifetimes `secs` that its time picks.
    fn all_happen_at(&self, addr: &str, secs: &[u32], events: &[Event]) {
        for event in events {
            match *event {
                Reply(n, time) => {
                    let secs = secs[usize::try_from(time).unwrap() % secs.len()];
                    self.gives(&with_lifetime(given(n, addr, time), secs));
                }
                Release(n, time) => {
                    self.gives(&o31(DaiDhcpv6Msg::Release, n, None, addr, time));
                }
                Seen(mac, claim, time) => {
                    self.observed(A, &ndp(mac, addr, claim), m(time), m(time));
                }
            }
        }
    }

    fn outcome(&self, addr: &str, events: &[Event]) -> Outcome {
        let bound = self.held(addr).into_iter().map(|held| {
            let by_ndp = self.binding(addr, m(held.0)).device_by_ndp;
            (held, by_ndp)
        });
        let steps = events.iter().filter_map(|event| match event {
            Reply(_, time) => Some(self.evidence_at(addr, *time).reply.unwrap().step),
            _ => None,
        });
        (bound.collect(), steps.collect())
    }

    /// Asserts that `events`, which are in the order of time, come to the same in each order
    /// of arrival of `random`, the Replies having the valid lifetimes `secs`. Each order has
    /// an address of its own, from the one with the number `first` on.
    fn is_alike(&self, random: &mut Random, (events, secs): (&[Event], &[u32]), first: u64) {
        let addr = |nth: u64| format!("fd00:0:0:1::{:x}", 0x1000 + first + nth);
        self.all_happen_at(&addr(ORDERS), secs, events);
        let in_time = self.outcome(&addr(ORDERS), events);
        for nth in 0..ORDERS {
            let order = random.arrival(events, nth);
            self.all_happen_at(&addr(nth), secs, &order);
            let context = format!("{events:?} as {order:?}");
            assert_eq!(self.outcome(&addr(nth), events), in_time, "{context}");
            for _ in 0..2 {
                self.recompute_at(&addr(nth));
                assert_eq!(self.outcome(&addr(nth), events), in_time, "{context}");
            }
        }
    }
}

/// The ends of the lease of client 1 but the Reply of another client.
const ENDS: [fn(i64) -> DaiObservationBody; 3] = [
    |time| o31(DaiDhcpv6Msg::Release, 1, None, V, time),
    |time| o31(DaiDhcpv6Msg::Decline, 1, None, V, time),
    |time| with_lifetime(given(1, V, time), 0),
];

#[test]
fn a_device_seen_after_the_next_client_got_the_address_gets_the_time_since_only() {
    let events = [Reply(2, 0), Reply(1, 20), Seen(5, Claimed, 25)];
    for order in [[0, 1, 2], [2, 0, 1], [0, 2, 1]] {
        let w = after(&order.map(|nth| events[nth]));
        assert_eq!([0, 20].map(|time| w.by(time)), [By::Nothing, By::Ndp(5)]);
        assert_eq!(w.bound(), [shown(20, 20 + LASTS, 5)], "{order:?}");
        w.stays();
    }
}

#[test]
fn a_device_seen_after_the_end_of_the_client_does_not_get_its_lease() {
    for (nth, end) in ENDS.into_iter().enumerate() {
        for order in [[0, 1, 2], [2, 0, 1], [0, 2, 1]] {
            let w = office();
            for step in order {
                match step {
                    0 => w.happens(Reply(1, 0)),
                    1 => w.gives(&end(20)),
                    _ => w.seen(5, Claimed, 25),
                }
            }
            assert_eq!(w.by(0), By::Nothing, "{nth} {order:?}");
            assert_eq!(w.bound(), [(25, 85, NDP, 5, false)], "{nth} {order:?}");
            w.stays();
        }
    }
}

#[test]
fn replies_that_took_the_decision_over_are_decided_anew_too() {
    let events = [
        Seen(5, Claimed, 60),
        Reply(1, 0),
        Reply(1, 10),
        Reply(1, 20),
    ];
    let steps = |w: &World| [0, 10, 20].map(|time| w.by(time));
    let w = after(&events);
    assert_eq!(steps(&w), [By::Ndp(5); 3]);
    w.happens(Release(1, 40));
    assert_eq!(steps(&w), [By::Nothing; 3]);
    assert_eq!(w.bound(), [(60, 120, NDP, 5, false)]);
    w.stays();

    // An O37 within the lease, which did not switch it, now decides.
    drop(w);
    let w = after(&events);
    w.seen(6, Claimed, 15);
    assert_eq!(steps(&w), [By::Ndp(5); 3]);
    w.happens(Release(1, 40));
    assert_eq!(steps(&w), [By::Ndp(6); 3]);
    assert_eq!(w.bound(), [shown(0, 40, 6), (60, 120, NDP, 5, false)]);
    w.stays();
}

#[test]
fn a_reply_that_a_switch_gave_its_device_is_decided_anew_too() {
    // The lease was switched at 10:56, and is split at 10:45. A late Reply then takes the
    // new device over from the one after the switch.
    let w = after(&[
        Reply(1, 0),
        Seen(5, Claimed, 1),
        Seen(6, Claimed, 48),
        Seen(6, Claimed, 56),
        Reply(1, 60),
        Reply(2, 45),
        Reply(1, 50),
    ]);
    let seen = |time| w.evidence_at(V, time).ndp_step().map(|step| step.seen);
    assert_eq!((seen(50), seen(60)), (Some(m(56)), Some(m(56))));
    w.happens(Release(1, 53));
    assert_eq!((seen(50), seen(60)), (None, Some(m(56))));
    assert_eq!([0, 45].map(|time| w.by(time)), [By::Ndp(5), By::Ndp(6)]);
    w.stays();
}

#[test]
fn a_late_reply_that_splits_a_lease_leaves_the_part_after_it() {
    let w = after(&[
        Seen(5, Claimed, 25),
        Reply(1, 0),
        Reply(1, 30),
        Reply(1, 60),
        Seen(6, Claimed, 70),
        Seen(6, Claimed, 76),
        Reply(1, 80),
    ]);
    let steps = || [0, 30, 60, 80].map(|time| w.by(time));
    assert_eq!(steps(), [5, 5, 5, 6].map(By::Ndp));
    w.happens(Reply(2, 20));
    let (none, one, other) = (By::Nothing, By::Ndp(5), By::Ndp(6));
    assert_eq!(steps(), [none, one, one, other]);
    let expected = [
        shown(20, 30, 5),
        shown(30, 76, 5),
        (76, 80, NDP, 6, false),
        shown(80, 80 + LASTS, 6),
    ];
    assert_eq!(w.bound(), expected);
    w.stays();
}

#[test]
fn the_part_after_a_split_is_decided_anew_if_it_ends_earlier_itself() {
    // The first Reply has the lease last a day, and the second one a part that starts with
    // it only 20 minutes.
    let w = after(&[Seen(5, Claimed, 60), Reply(1, 0)]);
    w.gives(&with_lifetime(given(1, V, 30), 600));
    let steps = |times: &[i64]| times.iter().map(|time| w.by(*time)).collect::<Vec<_>>();
    assert_eq!(steps(&[0, 30]), [By::Ndp(5); 2]);
    w.happens(Reply(2, 20));
    assert_eq!(steps(&[0, 20, 30]), [By::Nothing; 3]);
    assert_eq!(w.bound(), [(60, 120, NDP, 5, false)]);
    w.stays();
}

#[test]
fn o37s_after_a_late_end_keep_what_they_did_if_there_is_a_later_reply() {
    // The lease of MAC 5 ends at 10:45, and MAC 6 has the address from then on. Then it
    // turns out to have ended at 10:15, so that MAC 5 has a binding by its O37 instead, which
    // the second O37 of MAC 6 would switch.
    let events = [
        Release(1, 45),
        Reply(1, 0),
        Seen(6, Claimed, 45),
        Seen(5, Claimed, 15),
        Seen(6, Claimed, 55),
    ];
    for later in [false, true] {
        let w = after(&events);
        assert_eq!(w.bound(), [shown(0, 45, 5), (45, 115, NDP, 6, false)]);
        if later {
            w.happens(Reply(1, 70));
        }
        w.happens(Release(1, 15));
        let expected = if later {
            vec![(15, 75, NDP, 5, false)]
        } else {
            vec![(15, 55, NDP, 5, false), (55, 115, NDP, 6, false)]
        };
        assert_eq!(w.bound(), expected, "{later}");
        assert_eq!(w.by(0), By::Nothing);
        w.stays();
    }
}

#[test]
fn a_decision_by_the_client_id_stays_when_the_lease_ends_earlier() {
    for by in [By::Mac, By::Duid] {
        let mut w = office();
        w.pc(1);
        let mac = if by == By::Mac {
            Some(1)
        } else {
            w.put_link(1, (1, false, 0));
            None
        };
        w.seen(6, Claimed, 25);
        for time in [0, 10] {
            w.gives(&o31(DaiDhcpv6Msg::Reply, 1, mac, V, time));
        }
        w.happens(Release(1, 20));
        assert_eq!([0, 10].map(|time| w.by(time)), [by; 2]);
        let expected = [(0, 20, V6, 1, false), (25, 85, NDP, 6, false)];
        assert_eq!(w.bound(), expected, "{by:?}");
        w.stays();
        w.forget();
    }
}

#[test]
fn an_exclusion_before_the_end_holds_for_the_new_decision() {
    // MAC 6 is seen after the end, MAC 5 within the lease and excluded before the end.
    let w = after(&[
        Seen(6, Claimed, 30),
        Reply(1, 0),
        Reply(1, 15),
        Seen(5, Claimed, 5),
    ]);
    exclusion_tests::exclude(&w, 5, 10);
    let steps = || [0, 15].map(|time| w.by(time));
    assert_eq!(steps(), [By::Ndp(6); 2]);
    w.happens(Release(1, 20));
    assert_eq!(steps(), [By::Ndp(5), By::Nothing]);
    assert_eq!(w.bound(), [shown(0, 10, 5), (30, 90, NDP, 6, false)]);
    w.stays();
}

#[test]
fn a_reply_that_shortens_the_inactivity_time_ends_the_lease_earlier() {
    let w = after(&[Reply(1, 0), Seen(5, Claimed, 30)]);
    assert_eq!(w.bound(), [shown(0, LASTS, 5)]);
    // The binding now starts with this one, and lasts 20 minutes after the last Reply.
    w.gives(&with_lifetime(given(1, V, -10), 600));
    assert_eq!([-10, 0].map(|time| w.by(time)), [By::Nothing; 2]);
    assert_eq!(w.bound(), [(30, 90, NDP, 5, false)]);
    w.stays();
}

#[test]
fn what_o37s_do_after_an_o31_does_not_depend_on_their_order_of_arrival() {
    let day = 86_400;
    let ended = [Reply(1, 0), Seen(5, Claimed, 1), Release(1, 10)];
    let cases = [
        // A check of the address prevents the switch of an O37 binding, not of a lease.
        (
            &ended[..],
            &[
                Seen(5, Claimed, 12),
                Seen(6, Claimed, 15),
                Seen(5, Tentative, 17),
                Seen(6, Claimed, 21),
            ][..],
            day,
        ),
        // The second `Confirmed` opens a binding where the lease had one.
        (
            &ended,
            &[Seen(5, Confirmed, 12), Seen(5, Confirmed, 18)],
            day,
        ),
        // The Reply after a switch goes on beyond the O37 binding, and is switched too.
        (
            &[
                Reply(1, 0),
                Seen(5, Claimed, 1),
                Seen(6, Claimed, 5),
                Seen(6, Claimed, 10),
                Reply(1, 15),
            ],
            &[Seen(5, Claimed, 80), Seen(5, Claimed, 90)],
            day,
        ),
        // The device of the lease is seen between the two O37s of the other one, the first
        // of which was before the lease had it.
        (
            &[
                Seen(5, Claimed, 5),
                Reply(1, 10),
                Seen(6, Claimed, 11),
                Seen(5, Claimed, 22),
                Seen(5, Claimed, 29),
            ],
            &[Seen(6, Claimed, 34)],
            day,
        ),
        // The second Reply has the lease last until the O37, which decides both.
        (&[Reply(1, 0), Reply(1, 15)], &[Seen(5, Claimed, 30)], 600),
        // The lease lasts until the other device is seen.
        (
            &[Reply(1, 0), Seen(5, Claimed, 1), Reply(1, 15)],
            &[Seen(6, Claimed, 22), Seen(6, Claimed, 28)],
            600,
        ),
    ];
    let w = office();
    let mut random = Random(1);
    for (nth, (events, then, secs)) in (0..).zip(cases) {
        let events = [events, then].concat();
        w.is_alike(&mut random, (&events, &[secs]), nth * (ORDERS + 1));
    }
}

#[test]
fn random_sequences_come_to_the_same_in_each_order_of_arrival() {
    let w = office();
    for nth in 0..SEQUENCES {
        let mut random = Random((nth + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        // Few addresses for each MAC, so that none is excluded.
        let mac = u8::try_from(1 + nth / 8 * 2).unwrap();
        let events = random.sequence([mac, mac + 1]);
        // With a short one, leases end without a Reply too, and with several, their end
        // depends on which Reply is the first that is decided.
        let secs: &[u32] = match nth % 3 {
            0 => &[86_400],
            1 => &[600, 86_400, 1800],
            _ => &[1800],
        };
        w.is_alike(&mut random, (&events, secs), nth * (ORDERS + 1));
    }
}

#[test]
fn one_o37_takes_no_address_whose_new_device_was_seen_since() {
    // MAC 6 is seen once before the lease of MAC 6 is switched to MAC 5, and once after.
    let w = after(&[
        Seen(5, Claimed, 5),
        Reply(1, 10),
        Seen(6, Claimed, 11),
        Seen(5, Claimed, 22),
        Seen(5, Claimed, 29),
        Seen(6, Claimed, 34),
    ]);
    let expected = [
        (5, 10, NDP, 5, false),
        shown(10, 29, 6),
        (29, 89, NDP, 5, false),
    ];
    assert_eq!(w.bound(), expected);
    w.stays();
}
