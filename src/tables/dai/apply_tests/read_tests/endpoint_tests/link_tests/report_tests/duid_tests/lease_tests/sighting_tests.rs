//! Tests of the duplicate candidates that the leases of one DUID make: which devices are
//! paired, what is left out, what late evidence changes, the size limits and what
//! merges, splits, retention and a customer's deletion make of the rows.

use std::cell::Cell;

use super::super::super::super::super::super::super::super::{
    apply::ndp::NDP_EXCLUSION_IPS,
    device::EarlierOwner,
    duid_sighting::{Reason, Slots, decode_sighting_key},
    duplicate_candidate::{
        set_before_commit_hook as set_candidates_commit_hook, set_computed_hook,
    },
    self_report::ClassificationRow,
};
use super::*;
use crate::{
    DaiActivityChange, DaiConfidence, DaiDuplicateCandidate, DaiDuplicateCandidateState,
    DaiDuplicateEvidence as Evidence, DaiInferenceOrigin, DaiInferredValue, DaiOsFamily,
    DaiPageDirection, DaiPageRequest, DaiVerdict,
    tables::{
        DAI_DEVICE_CLASSIFICATION, DAI_DUID_SIGHTINGS, DAI_DUPLICATE_CANDIDATES, DAI_MERGE_QUEUE,
    },
};

/// How many numbers a [`Place`] has for DUIDs and MACs.
const NUMBERS: u8 = 10;
/// The minutes of a day.
const DAILY: i64 = 24 * 60;
/// The minutes a [`Step::Short`] lease lasts.
const SHORT: i64 = 20;

/// What a sensor sees at a [`Place`], whose numbers of DUIDs and MACs are from 1 to 9.
#[derive(Clone, Copy, Debug)]
enum Step {
    /// A Reply to a DUID that holds no MAC.
    Lease(u8, i64),
    /// One with a short lifetime.
    Short(u8, i64),
    /// One to a DUID with a MAC.
    WithMac(u8, u8, i64),
    /// What ends a lease of the DUID.
    End(End, u8, i64),
    /// An O37 of the MAC.
    Sees(u8, DaiNeighborClaim, i64),
}

#[derive(Clone, Copy, Debug)]
enum End {
    Release,
    Decline,
    Zero,
}

use Step::{Lease as Gives, Sees, Short, WithMac};

/// An address with DUIDs and MACs of its own, so that one world has room for many.
struct Place<'w> {
    w: &'w World,
    base: u8,
    addr: String,
}

/// A row: the numbers of its device and of the device of the lease, its reason, the
/// number of its MAC, whether that is shared, the start of the lease and its slots.
type Row = (
    u8,
    Option<u8>,
    &'static str,
    Option<u8>,
    bool,
    i64,
    Vec<i64>,
);

impl Place<'_> {
    /// Returns the place `nth` of `w`.
    fn new(w: &World, nth: u8) -> Place<'_> {
        Place {
            w,
            base: nth * NUMBERS,
            addr: format!("fd00:0:0:5::{nth:x}"),
        }
    }

    /// Gives each MAC of `macs` a device.
    fn known(self, macs: &[u8]) -> Self {
        for mac in macs {
            let lease = lease(self.base + mac, Y, -30, 86_400);
            self.w.applied(A, &lease);
        }
        self
    }

    fn body(&self, step: Step) -> (DaiObservationBody, i64) {
        let reply = |n: u8, mac: Option<u8>, time| {
            let mac = mac.map(|mac| self.base + mac);
            o31(DaiDhcpv6Msg::Reply, self.base + n, mac, &self.addr, time)
        };
        match step {
            Gives(n, time) => (reply(n, None, time), time),
            Short(n, time) => (with_lifetime(reply(n, None, time), 600), time),
            WithMac(n, mac, time) => (reply(n, Some(mac), time), time),
            Step::End(end, n, time) => {
                let msg = match end {
                    End::Release => DaiDhcpv6Msg::Release,
                    End::Decline => DaiDhcpv6Msg::Decline,
                    End::Zero => {
                        return (with_lifetime(reply(n, None, time), 0), time);
                    }
                };
                (o31(msg, self.base + n, None, &self.addr, time), time)
            }
            Sees(mac, claim, time) => (ndp(self.base + mac, &self.addr, claim), time),
        }
    }

    fn does(&self, steps: &[Step]) {
        for step in steps {
            let (body, time) = self.body(*step);
            self.w.observed(A, &body, m(time), m(time));
        }
    }

    /// Has a run at minute `now` find the pairs, and returns those of the devices of
    /// this place that its leases make.
    fn raised(&self, now: i64) -> Vec<(u8, u8)> {
        self.w
            .raised(now)
            .into_iter()
            .filter(|(one, _)| (self.base..self.base + NUMBERS).contains(one))
            .map(|(one, other)| (one - self.base, other - self.base))
            .collect()
    }

    /// Returns the rows of the address, asserting that they are those the evidence there
    /// tells if it is asked anew.
    fn rows(&self, now: i64) -> Vec<Row> {
        let found = self.stored();
        let dai = self.w.dai();
        let site = self.w.site();
        for (key, _) in self.w.rows_of(DAI_DUID_SIGHTINGS, CUSTOMER) {
            if decode_sighting_key(&key).unwrap().1.1.ip == ip(&self.addr) {
                dai.delete_prefix(&dai.duid_sightings, &key).unwrap();
            }
        }
        dai.derive_sightings(CUSTOMER, (&site, ip(&self.addr)), m(now))
            .unwrap();
        assert_eq!(self.stored(), found, "derived again");
        found
    }

    fn stored(&self) -> Vec<Row> {
        // 0 for a device without a MAC now.
        let number = |n: u8| n.saturating_sub(self.base);
        let numbers = self.w.numbers();
        let of = |device| numbers.get(&device).copied().unwrap_or_default();
        let mut found = Vec::new();
        for (key, value) in self.w.rows_of(DAI_DUID_SIGHTINGS, CUSTOMER) {
            let (_, (sighting, lease)) = decode_sighting_key(&key).unwrap();
            if lease.ip != ip(&self.addr) {
                continue;
            }
            let (reason, holder) = match sighting.reason {
                Reason::Client => ("client", None),
                Reason::Disagreement { holder } => ("seen", Some(number(of(holder)))),
                Reason::Shown => ("shown", None),
            };
            let slots: Slots = deserialize(&value).unwrap();
            found.push((
                number(of(sighting.device)),
                holder,
                reason,
                sighting.mac.map(|mac| number(mac[5])),
                sighting.shared,
                minute(lease.start),
                slots.iter().map(minute).collect(),
            ));
        }
        found.sort_unstable();
        found
    }
}

impl World {
    /// Returns the number of the lowest MAC each device holds.
    fn numbers(&self) -> BTreeMap<Uuid, u8> {
        let mut numbers: BTreeMap<Uuid, u8> = BTreeMap::new();
        for (key, value) in self.rows_of(DAI_DEVICE_IDENTIFIERS, CUSTOMER) {
            let (_, id) = decode_identifier_key(&key).unwrap();
            let row: IdentifierRow = deserialize(&value).unwrap();
            if let (IdentifierKind::Mac, Some(device)) = (id.kind, row.device) {
                let n = u8::from_str_radix(&id.value[id.value.len() - 2..], 16).unwrap();
                numbers
                    .entry(device)
                    .and_modify(|lowest| *lowest = n.min(*lowest))
                    .or_insert(n);
            }
        }
        numbers
    }

    fn run(&self, now: i64) {
        self.store
            .find_dai_duplicate_candidates(CUSTOMER, m(now))
            .unwrap();
    }

    /// Returns the rows of the DUID `n`: their device, reason, whether they rest on a
    /// shared MAC and their slots.
    fn shown_to(&self, n: u8) -> BTreeSet<(Uuid, &'static str, bool, Vec<i64>)> {
        let rows = self.rows_of(DAI_DUID_SIGHTINGS, CUSTOMER);
        rows.iter()
            .map(|(key, value)| (decode_sighting_key(key).unwrap(), value))
            .filter(|((of, _), _)| *of == duid(n))
            .map(|((_, (sighting, _)), value)| {
                let reason = match sighting.reason {
                    Reason::Client => "client",
                    Reason::Disagreement { .. } => "seen",
                    Reason::Shown => "shown",
                };
                let slots: Slots = deserialize(value).unwrap();
                let slots = slots.iter().map(minute).collect();
                (sighting.device, reason, sighting.shared, slots)
            })
            .collect()
    }

    /// Returns every stored pair.
    fn stored_pairs(&self) -> Vec<DaiDuplicateCandidate> {
        let request = DaiPageRequest {
            from: None,
            direction: DaiPageDirection::Forward,
            limit: usize::MAX,
        };
        self.store
            .dai_duplicate_candidates(CUSTOMER, true, &request, m(0))
            .unwrap()
            .rows
    }

    /// Returns the evidence of the pair of `devices`, if that is stored.
    fn evidence_of(&self, devices: [Uuid; 2]) -> Option<Vec<Evidence>> {
        self.stored_pairs()
            .into_iter()
            .find(|pair| {
                let both = [pair.first.device.device, pair.second.device.device];
                both == devices || both == [devices[1], devices[0]]
            })
            .map(|pair| pair.evidence.into_iter().collect())
    }

    /// Runs at minute `now` and returns the open pairs that rest on leases, by the lowest
    /// numbers of their MACs.
    fn raised(&self, now: i64) -> Vec<(u8, u8)> {
        self.run(now);
        let numbers = self.numbers();
        let mut pairs: Vec<(u8, u8)> = self
            .stored_pairs()
            .iter()
            .filter(|pair| pair.state == DaiDuplicateCandidateState::Open)
            .filter(|pair| pair.evidence.contains(&Evidence::SameDhcpv6Lease))
            .map(|pair| {
                let both = [&pair.first, &pair.second].map(|it| numbers[&it.device.device]);
                (both[0].min(both[1]), both[0].max(both[1]))
            })
            .collect();
        pairs.sort_unstable();
        pairs
    }

    /// Gives the MAC `n` another device from minute `time` on.
    fn moves(&self, n: u8, to: u8, time: i64) {
        let dai = self.dai();
        dai.write(|txn| {
            let target = dai.identifier_in(txn, CUSTOMER, &mac_id(to))?.unwrap();
            let mut row = dai.identifier_in(txn, CUSTOMER, &mac_id(n))?.unwrap();
            row.earlier_owners.push(EarlierOwner {
                device: row.device.unwrap(),
                left: m(time),
            });
            row.device = target.device;
            dai.put_identifier(txn, CUSTOMER, &mac_id(n), &row)
        })
        .unwrap();
    }
}

/// Returns every order of `steps`.
fn orders(steps: &[Step]) -> Vec<Vec<Step>> {
    let Some((first, rest)) = steps.split_first() else {
        return vec![Vec::new()];
    };
    let mut all = Vec::new();
    for order in orders(rest) {
        for place in 0..=order.len() {
            let mut with = order.clone();
            with.insert(place, *first);
            all.push(with);
        }
    }
    all
}

/// Steps, and the pairs they raise.
type Case = (Vec<Step>, &'static [(u8, u8)]);

/// Asserts that the steps of each case raise the pairs given with it, applied in order.
/// MAC 1 has a device before.
fn assert_raise(cases: &[Case]) {
    for chunk in cases.chunks(20) {
        let w = office();
        let places: Vec<Place<'_>> = (0..)
            .zip(chunk)
            .map(|(nth, (steps, _))| {
                let place = Place::new(&w, nth).known(&[1]);
                place.does(steps);
                place
            })
            .collect();
        for (place, (steps, expected)) in places.iter().zip(chunk) {
            assert_eq!(place.raised(60), *expected, "{steps:?}");
            place.rows(60);
        }
    }
}

/// Asserts that `steps`, in whatever order they are applied, leave the same rows and
/// raise `expected`. MACs 1 and 2 have devices before.
fn assert_any_order(steps: &[Step], expected: &[(u8, u8)]) {
    let first: Cell<Option<Vec<Row>>> = Cell::default();
    for chunk in orders(steps).chunks(20) {
        let w = office();
        for (nth, order) in (0..).zip(chunk) {
            let place = Place::new(&w, nth).known(&[1, 2]);
            place.does(order);
            assert_eq!(place.raised(60), expected, "{order:?}");
            let rows = place.rows(60);
            let before = first.take().unwrap_or_else(|| rows.clone());
            assert_eq!(rows, before, "{order:?}");
            first.set(Some(before));
            // Applied again, none changes anything.
            place.does(order);
            assert_eq!(place.stored(), before_of(&first), "{order:?} again");
        }
    }
}

fn before_of(first: &Cell<Option<Vec<Row>>>) -> Vec<Row> {
    let rows = first.take().unwrap();
    first.set(Some(rows.clone()));
    rows
}

// ---- Disagreements ----

#[test]
fn another_device_seen_in_two_slots_of_a_lease_makes_a_pair() {
    let base = WithMac(1, 1, 0);
    let two = |a, b| vec![base, Sees(2, a, 2), Sees(2, b, 7)];
    let pair: &[(u8, u8)] = &[(1, 2)];
    assert_raise(&[
        (vec![base, Sees(2, Claimed, 2)], &[]),
        (vec![base, Sees(2, Claimed, 2), Sees(2, Claimed, 4)], &[]),
        (two(Claimed, Claimed), pair),
        (two(Confirmed, Confirmed), &[]),
        (two(Tentative, Tentative), &[]),
        (two(Claimed, Confirmed), &[]),
        (two(Claimed, Tentative), &[]),
        // The device of the lease itself.
        (vec![base, Sees(1, Claimed, 2), Sees(1, Claimed, 7)], &[]),
        // Before the lease and after it.
        (vec![Sees(2, Claimed, -8), base, Sees(2, Claimed, 2)], &[]),
        // Two others, one slot each.
        (vec![base, Sees(2, Claimed, 2), Sees(3, Claimed, 7)], &[]),
        // Far apart in one lease.
        (vec![base, Sees(2, Claimed, 2), Sees(2, Claimed, 900)], pair),
        // Another client takes the address over in between.
        (
            vec![
                base,
                Sees(2, Claimed, 2),
                WithMac(2, 1, 5),
                Sees(2, Claimed, 7),
            ],
            &[],
        ),
    ]);
}

#[test]
fn two_slots_of_different_leases_make_no_pair_whatever_ended_the_first() {
    let mut cases = Vec::new();
    let around = |end: Option<Step>| {
        let mut steps = vec![WithMac(1, 1, 0), Sees(2, Claimed, 2)];
        steps.extend(end);
        steps.extend([WithMac(1, 1, 5), Sees(2, Claimed, 7)]);
        steps
    };
    for end in [End::Release, End::Decline, End::Zero] {
        cases.push((around(Some(Step::End(end, 1, 4))), &[][..]));
        // The end of another client ends nothing.
        cases.push((around(Some(Step::End(end, 2, 4))), &[(1, 2)][..]));
    }
    cases.push((around(None), &[(1, 2)][..]));
    cases.push((around(Some(WithMac(2, 1, 4))), &[][..]));
    assert_raise(&cases);

    // Without a Reply for the inactivity time.
    let w = office();
    let place = Place::new(&w, 0).known(&[1]);
    for time in [0, SHORT] {
        let (body, _) = place.body(WithMac(1, 1, time));
        w.gives(&with_lifetime(body, 600));
        place.does(&[Sees(2, Claimed, time + 5)]);
    }
    assert_eq!(place.raised(60), []);
    place.does(&[Sees(2, Claimed, SHORT + 12)]);
    assert_eq!(place.raised(60), [(1, 2)]);
    place.rows(60);
}

#[test]
fn a_lease_of_a_linked_endpoint_disagrees_too() {
    let mut w = office();
    let pc = w.pc(1);
    w.put_link(1, (1, false, 0));
    w.all_happen(&[Reply(1, 0), Seen(6, Claimed, 2)]);
    assert_eq!(w.raised(60), []);
    w.seen(6, Claimed, 7);
    assert_eq!(w.by(0), By::Duid);
    assert_eq!(w.raised(60), [(1, 6)]);
    assert_eq!(
        w.evidence_of([pc, w.owner(6)]),
        Some(vec![Evidence::SameDhcpv6Lease])
    );
    assert_eq!(w.count(DAI_MERGE_QUEUE), 0);
}

#[test]
fn both_slots_are_of_the_last_thirty_days_and_against_one_device() {
    let w = office();
    let place = Place::new(&w, 0).known(&[1, 3]);
    // A lease renewed over the time.
    let late = 30 * DAILY;
    place.does(&[WithMac(1, 1, 0), Sees(2, Claimed, 5)]);
    for day in 1..=30 {
        place.does(&[WithMac(1, 1, day * DAILY)]);
    }
    place.does(&[Sees(2, Claimed, late - 60)]);
    assert_eq!(place.raised(late + 5), [(1, 2)]);
    assert_eq!(place.raised(late + 6), []);
    // The device of the lease is another one for the second slot.
    let place = Place::new(&w, 1).known(&[1, 3]);
    place.does(&[WithMac(1, 1, 0), Sees(2, Claimed, 2)]);
    w.moves(NUMBERS + 1, NUMBERS + 3, 4);
    place.does(&[WithMac(1, 1, 5), Sees(2, Claimed, 7)]);
    assert_eq!(place.raised(60), []);
    // A third slot is the second one against that.
    place.does(&[Sees(2, Claimed, 12)]);
    assert_eq!(place.raised(60), [(1, 2)]);
    let both = [2, 3].map(|n| w.owner(NUMBERS + n));
    assert!(w.evidence_of(both).is_some());
    place.rows(60);
}

#[test]
fn different_macs_of_the_other_device_count_together() {
    let w = office();
    let place = Place::new(&w, 0).known(&[1, 2, 3]);
    w.moves(3, 2, -20);
    place.does(&[WithMac(1, 1, 0), Sees(2, Claimed, 2), Sees(3, Claimed, 7)]);
    assert_eq!(place.raised(60), [(1, 2)]);
    let rows = place.rows(60);
    assert_eq!(rows.iter().filter(|row| row.2 == "seen").count(), 2);
}

// ---- Two devices by neighbor discovery ----

#[test]
fn an_adapter_each_makes_a_pair_with_one_slot_each() {
    let mut cases = Vec::new();
    for claim in CLAIMS {
        let mut steps = vec![Gives(1, 0)];
        // A `Confirmed` decides the second time only.
        steps.extend([2, 7].map(|time| Sees(2, claim, time)));
        steps.extend([Step::End(End::Release, 1, 9), Gives(1, 20)]);
        steps.extend([22, 27].map(|time| Sees(3, claim, time)));
        cases.push((steps, &[(2, 3)][..]));
    }
    let decided = |end| vec![Gives(1, 0), Sees(2, Claimed, 2), end, Gives(1, 20)];
    let mut one_slot = decided(Step::End(End::Release, 1, 9));
    one_slot.push(Sees(3, Tentative, 22));
    cases.push((one_slot, &[(2, 3)]));
    // Of different DUIDs.
    cases.push((
        vec![
            Gives(1, 0),
            Sees(2, Claimed, 2),
            Gives(2, 20),
            Sees(3, Claimed, 22),
        ],
        &[],
    ));
    // The same one twice.
    let mut same = decided(Step::End(End::Release, 1, 9));
    same.push(Sees(2, Claimed, 22));
    cases.push((same, &[]));
    assert_raise(&cases);
}

#[test]
fn two_iaids_and_two_addresses_have_leases_of_their_own() {
    let w = office();
    let place = Place::new(&w, 0);
    place.does(&[Gives(1, 0), Sees(2, Claimed, 2)]);
    let (mut body, _) = place.body(Gives(1, 20));
    if let DaiObservationBody::Dhcpv6Lease { iaid, .. } = &mut body {
        *iaid = 7;
    }
    w.gives(&body);
    place.does(&[Sees(3, Claimed, 22)]);
    assert_eq!(place.raised(60), [(2, 3)]);
    // One address each, at one time.
    let place = Place::new(&w, 1);
    place.does(&[Gives(1, 0), Sees(2, Claimed, 2)]);
    let other = Place {
        addr: V2.to_string(),
        ..Place::new(&w, 1)
    };
    other.does(&[Gives(1, 0), Sees(3, Claimed, 2)]);
    assert_eq!(place.raised(60), [(2, 3)]);
}

#[test]
fn slots_of_different_reasons_do_not_count_together() {
    let mut cases = Vec::new();
    // MAC 2 is seen once against the device of a lease, and decides another one.
    let mut steps = vec![WithMac(1, 1, 0), Sees(2, Claimed, 2)];
    steps.extend([
        Step::End(End::Release, 1, 4),
        Gives(1, 5),
        Sees(2, Claimed, 7),
    ]);
    cases.push((steps.clone(), &[][..]));
    // The other way round, during one lease.
    let mut steps = vec![Gives(1, 0), Sees(2, Claimed, 2)];
    steps.extend([WithMac(1, 1, 5), Sees(2, Claimed, 7)]);
    cases.push((steps.clone(), &[]));
    steps.push(Sees(2, Claimed, 12));
    cases.push((steps, &[(1, 2)]));
    assert_raise(&cases);
}

// ---- Switches ----

#[test]
fn a_switch_makes_no_pair_by_itself() {
    // MAC 9 forges the first O37.
    let forged = vec![
        Gives(1, 0),
        Sees(9, Claimed, 1),
        Sees(3, Claimed, 10),
        Sees(3, Claimed, 20),
    ];
    let mut renewed = forged.clone();
    renewed.push(Gives(1, 30));
    let mut earlier = vec![
        Gives(1, -30),
        Sees(9, Claimed, -28),
        Step::End(End::Release, 1, -20),
    ];
    earlier.extend(renewed.clone());
    assert_raise(&[
        (forged.clone(), &[]),
        (renewed, &[]),
        // It decided another lease too.
        (earlier, &[(3, 9)]),
    ]);

    let w = office();
    let place = Place::new(&w, 0);
    place.does(&forged);
    let of_new = |slots: Vec<i64>| vec![(3, None, "shown", Some(3), false, 0, slots)];
    assert_eq!(place.rows(60), of_new(vec![20]), "that of the second O37");
    place.does(&[Gives(1, 30)]);
    assert_eq!(place.rows(60), of_new(vec![20, 30]));
    // Back again, it is the first device's alone.
    place.does(&[Sees(9, Claimed, 35), Sees(9, Claimed, 42)]);
    let back = vec![(9, None, "shown", Some(9), false, 0, vec![40])];
    assert_eq!(place.rows(60), back);
}

#[test]
fn a_switch_applied_in_any_order_leaves_the_new_device() {
    // The device of the lease is decided once, so that the O37s of the other one keep
    // their order.
    let [reply, forged, one, two, next] = [
        Gives(1, 0),
        Sees(9, Claimed, 1),
        Sees(3, Claimed, 10),
        Sees(3, Claimed, 20),
        Gives(1, 30),
    ];
    let w = office();
    for (nth, order) in (0..).zip([
        [reply, forged, one, two, next],
        [reply, forged, one, next, two],
        [reply, forged, two, next, one],
        [forged, one, two, next, reply],
        [forged, one, two, reply, next],
    ]) {
        let place = Place::new(&w, nth);
        place.does(&order);
        let expected = vec![(3, None, "shown", Some(3), false, 0, vec![20, 30])];
        assert_eq!(place.rows(60), expected, "{order:?}");
        assert_eq!(place.raised(60), []);
    }
}

// ---- What is left out ----

#[test]
fn a_duid_of_four_devices_makes_no_pair() {
    let w = office();
    // By step 1, by a disagreement and by step 3.
    let three = [
        WithMac(1, 1, 0),
        Sees(2, Claimed, 2),
        Sees(2, Claimed, 7),
        Step::End(End::Release, 1, 9),
        Gives(1, 20),
        Sees(3, Claimed, 22),
        Step::End(End::Release, 1, 29),
    ];
    let place = Place::new(&w, 0).known(&[1]);
    place.does(&three);
    assert_eq!(place.raised(60), [(1, 2)]);
    place.does(&[Gives(1, 40), Sees(4, Claimed, 42)]);
    assert_eq!(place.raised(60), []);
    // Until those of the first lease are older than 30 days.
    let place = Place::new(&w, 1).known(&[1]);
    place.does(&three);
    let later = 30 * DAILY;
    place.does(&[
        Step::End(End::Release, 1, 30),
        Gives(1, later - 30),
        Sees(4, Claimed, later - 28),
    ]);
    assert_eq!(place.raised(later), []);
    assert_eq!(place.raised(later + 6), [(3, 4)]);
    // Each of four adapters.
    let place = Place::new(&w, 2);
    for (nth, mac) in (0..).zip(2..=5) {
        let time = 20 * nth;
        place.does(&[
            Gives(1, time),
            Sees(mac, Tentative, time + 2),
            Step::End(End::Release, 1, time + 9),
        ]);
        let expected: &[(u8, u8)] = match mac {
            3 => &[(2, 3)],
            4 => &[(2, 3), (2, 4), (3, 4)],
            _ => &[],
        };
        assert_eq!(place.raised(90), expected, "{mac}");
    }
}

#[test]
fn a_docking_station_without_endpoints_makes_no_pair() {
    // DUIDs without a MAC, and with that of the laptop's own adapter.
    for with_mac in [false, true] {
        let w = office();
        let dock = 6;
        let place = Place::new(&w, 0).known(&[1, 2, 3, 4, 5]);
        for (nth, laptop) in (0..).zip(1..=5) {
            let time = 60 * nth;
            let gives = |time| {
                if with_mac {
                    WithMac(laptop, laptop, time)
                } else {
                    Gives(laptop, time)
                }
            };
            place.does(&[
                gives(time),
                Sees(laptop, Claimed, time + 2),
                Step::End(End::Release, laptop, time + 10),
                gives(time + 20),
                Sees(dock, Claimed, time + 22),
                Sees(dock, Claimed, time + 27),
                Step::End(End::Release, laptop, time + 40),
            ]);
            // One laptop alone cannot be told from a machine with two adapters.
            let expected: &[(u8, u8)] = if laptop == 1 { &[(1, dock)] } else { &[] };
            assert_eq!(place.raised(400), expected, "{with_mac} {laptop}");
        }
    }
}

#[test]
fn a_docking_station_with_endpoints_makes_no_pair() {
    const LAPTOPS: [u8; 5] = [1, 2, 3, 4, 5];
    for late_tables in [false, true] {
        let mut w = office();
        for n in LAPTOPS {
            let nics = [wired(n, Y), wired(DOCK, X)];
            let known = if late_tables { &nics[..1] } else { &nics[..] };
            w.joins(n.into(), known, -300 + i64::from(n));
        }
        for n in LAPTOPS {
            // The next laptop's table comes within the hour that is chosen again for.
            let time = 40 * i64::from(n - 1);
            let gives = |at| w.gives(&given(n, V, at));
            gives(time);
            w.seen(n, Claimed, time + 2);
            w.gives(&o31(DaiDhcpv6Msg::Release, n, None, V, time + 10));
            gives(time + 20);
            w.seen(DOCK, Claimed, time + 22);
            w.seen(DOCK, Claimed, time + 27);
            w.told(n.into(), V, time + 20, time + 30);
            w.gives(&o31(DaiDhcpv6Msg::Release, n, None, V, time + 32));
            if late_tables {
                w.nics(n.into(), &[wired(n, Y), wired(DOCK, X)], time + 33);
            }
            w.process(&LAPTOPS.map(u128::from), m(time + 35));
            if n > 1 {
                assert_eq!(w.raised(time + 40), [], "{late_tables} {n}");
            }
        }
        assert_eq!(w.raised(400), [], "{late_tables}");
        if !late_tables {
            let shared = w
                .rows_of(DAI_DUID_SIGHTINGS, CUSTOMER)
                .iter()
                .filter(|(key, _)| decode_sighting_key(key).unwrap().1.0.shared)
                .count();
            assert_ne!(shared, 0);
        }
    }
}

/// Returns an office in which two PCs, the endpoints 2 and 3, share the adapter
/// [`DOCK`] and the MACs 1, 4 and 5 have devices of their own, and the device that
/// evidence of the adapter at [`V`] is of: that of endpoint 3, which is chosen for it, if
/// `is_chosen`, and otherwise the one that holds its MAC.
fn shared_adapter(is_chosen: bool) -> (World, Uuid) {
    let mut w = office();
    let [_, user] = [2, 3].map(|n: u8| {
        let nics = [wired(n, Y), wired(DOCK, X)];
        w.joins(n.into(), &nics, -300 + i64::from(n))
    });
    for n in [1, 4, 5] {
        w.applied(A, &lease(n, X, -200, 86_400));
    }
    let holder = w.owner(DOCK);
    assert_ne!(holder, user);
    if is_chosen {
        w.told(3, V, 0, 60);
    }
    (w, if is_chosen { user } else { holder })
}

#[test]
fn a_disagreement_by_a_shared_mac_makes_no_pair_but_counts() {
    for is_chosen in [false, true] {
        let (w, device) = shared_adapter(is_chosen);
        w.gives(&with_mac(1, 1, V, 0));
        for time in [2, 7] {
            w.seen(DOCK, Claimed, time);
            let choice = w.evidence_at(V, time).choice.unwrap();
            assert!(choice.is_shared());
            assert_eq!(matches!(choice, MacChoice::Endpoint(_)), is_chosen);
        }
        assert_eq!(w.by(0), By::Mac);
        assert_eq!(
            w.shown_to(1),
            [
                (w.owner(1), "client", false, vec![0]),
                (device, "seen", true, vec![0, 5]),
            ]
            .into()
        );
        assert_eq!(w.raised(60), [], "{is_chosen}");
        // One by a MAC of its own does, as the third device.
        for time in [12, 17] {
            w.seen(4, Claimed, time);
        }
        assert_eq!(w.raised(60), [(1, 4)], "{is_chosen}");
        // With one more, that of the shared MAC makes four.
        w.seen(5, Claimed, 22);
        assert_eq!(w.raised(60), [(1, 4)], "{is_chosen}");
        w.seen(5, Claimed, 27);
        assert_eq!(w.raised(60), [], "{is_chosen}");
    }
    // Without the shared MAC, these are three.
    let (w, _) = shared_adapter(false);
    w.gives(&with_mac(1, 1, V, 0));
    for (mac, time) in [(4, 12), (4, 17), (5, 22), (5, 27)] {
        w.seen(mac, Claimed, time);
    }
    assert_eq!(w.raised(60), [(1, 4), (1, 5)]);
}

#[test]
fn a_disagreement_with_a_lease_by_a_shared_mac_makes_no_pair_but_counts() {
    for is_chosen in [false, true] {
        let (w, device) = shared_adapter(is_chosen);
        w.gives(&with_mac(1, DOCK, V, 0));
        assert_eq!(w.by(0), By::Mac);
        let choice = w.evidence_at(V, 0).choice.unwrap();
        assert!(choice.is_shared());
        assert_eq!(matches!(choice, MacChoice::Endpoint(_)), is_chosen);
        for time in [2, 7] {
            w.seen(4, Claimed, time);
            assert_eq!(w.evidence_at(V, time).choice, Some(MacChoice::NotShared));
        }
        assert_eq!(
            w.shown_to(1),
            [
                (device, "client", true, vec![0]),
                (w.owner(4), "seen", true, vec![0, 5]),
            ]
            .into()
        );
        assert_eq!(w.raised(60), [], "{is_chosen}");
        // One with a lease by a MAC of its own does, of three devices.
        w.happens(Release(1, 30));
        w.gives(&with_mac(1, 1, V, 35));
        for time in [37, 42] {
            w.seen(4, Claimed, time);
        }
        assert_eq!(w.raised(60), [(1, 4)], "{is_chosen}");
        // With one more seen in the first lease, they are four.
        w.seen(5, Claimed, 12);
        assert_eq!(w.raised(60), [(1, 4)], "{is_chosen}");
        w.seen(5, Claimed, 17);
        assert_eq!(w.raised(60), [], "{is_chosen}");
    }
}

#[test]
fn choosing_again_changes_the_rows_of_the_lease() {
    let mut w = office();
    let [holder, user] = [2, 3].map(|n: u8| w.joins(n.into(), &[wired(n, Y)], -300));
    w.applied(A, &lease(DOCK, X, -200, 86_400));
    let dock = w.owner(DOCK);
    // The leases of the user's own adapter and of the docking station.
    w.all_happen(&[Reply(1, 0), Seen(3, Claimed, 1), Release(1, 3)]);
    w.all_happen(&[Reply(1, 5), Seen(DOCK, Claimed, 6)]);
    assert_eq!(w.raised(10), [(3, DOCK)]);
    assert!(w.evidence_of([user, dock]).is_some());
    // The docking station turns out to be one that both used, now the holder.
    w.nics(2, &[wired(2, Y), wired(DOCK, V)], 20);
    w.nics(3, &[wired(3, Y), wired(DOCK, V)], 20);
    w.told(2, V, 5, 25);
    w.process(&[2, 3], m(30));
    assert!(w.evidence_at(V, 5).has_shared_mac());
    assert_eq!(w.raised(35), []);
    let devices: Vec<(Uuid, bool)> = w
        .rows_of(DAI_DUID_SIGHTINGS, CUSTOMER)
        .iter()
        .map(|(key, _)| decode_sighting_key(key).unwrap().1.0)
        .map(|sighting| (sighting.device, sighting.shared))
        .collect();
    assert_eq!(devices.len(), 2);
    assert!(devices.contains(&(user, false)));
    assert!(devices.iter().any(|(_, shared)| *shared), "{holder}");
}

#[test]
fn choosing_again_takes_back_what_a_late_release_left() {
    // Whether what is chosen again for is what was left, or an O37 after the lease that
    // nothing recorded.
    for was_left in [true, false] {
        let mut w = office();
        for n in [2, 3] {
            w.joins(n.into(), &[wired(n, Y)], -300);
        }
        for n in [1, 4, DOCK] {
            w.applied(A, &lease(n, X, -200, 86_400));
        }
        let holder = w.owner(1);
        let gives = |time| w.gives(&o31(DaiDhcpv6Msg::Reply, 1, Some(1), V, time));
        let seen = if was_left { DOCK } else { 4 };
        let other = w.owner(seen);
        gives(0);
        w.seen(seen, Claimed, 12);
        w.seen(seen, Claimed, 22);
        // Both slots are after the end of the lease now, and stay.
        w.gives(&o31(DaiDhcpv6Msg::Release, 1, None, V, 5));
        if !was_left {
            w.seen(DOCK, Claimed, 26);
        }
        w.run(28);
        let pair = Some(vec![Evidence::SameDhcpv6Lease]);
        assert_eq!(w.evidence_of([holder, other]), pair, "{was_left}");
        // The adapter turns out to be one that both used.
        for n in [2, 3] {
            w.nics(n, &[wired(u8::try_from(n).unwrap(), Y), wired(DOCK, V)], 30);
        }
        w.told(2, V, 5, 35);
        w.process(&[2, 3], m(40));
        for time in if was_left { vec![12, 22] } else { vec![26] } {
            assert!(w.evidence_at(V, time).choice.unwrap().is_shared());
        }
        w.run(45);
        let pair = pair.filter(|_| !was_left);
        assert_eq!(w.evidence_of([holder, other]), pair, "{was_left}");
        // The lease shows its own device, and nothing after its end that changed.
        let rows = w.rows_of(DAI_DUID_SIGHTINGS, CUSTOMER);
        assert_eq!(rows.len(), if was_left { 1 } else { 2 });
        for (key, _) in rows {
            let sighting = decode_sighting_key(&key).unwrap().1.0;
            assert!(!sighting.shared);
            assert!(sighting.device == holder || !was_left);
        }
    }
}

/// Returns the steps that make the leases of the DUID `n` pair the device of `mac`, which
/// the DUID holds, with that of the MAC 3, from minute `time` on.
fn disagrees(n: u8, mac: u8, time: i64) -> [Step; 4] {
    [
        WithMac(n, mac, time),
        Sees(3, Claimed, time + 2),
        Sees(3, Claimed, time + 7),
        Step::End(End::Release, n, time + 9),
    ]
}

#[test]
fn a_device_that_two_duids_pair_is_in_no_pair() {
    let w = office();
    let place = Place::new(&w, 0).known(&[1, 2]);
    place.does(&disagrees(1, 1, 0));
    assert_eq!(place.raised(90), [(1, 3)]);
    // With another device, and with the same one.
    place.does(&disagrees(2, 2, 20));
    assert_eq!(place.raised(90), []);
    let place = Place::new(&w, 1).known(&[1, 2]);
    place.does(&disagrees(1, 1, 0));
    assert_eq!(place.raised(90), [(1, 3)]);
    // Also if the pair was dismissed.
    let both = [1, 3].map(|n| w.owner(NUMBERS + n));
    w.store
        .dismiss_dai_duplicate_candidate(CUSTOMER, both[0], both[1], m(90))
        .unwrap();
    place.does(&disagrees(2, 1, 20));
    place.does(&disagrees(3, 2, 40));
    assert_eq!(place.raised(90), []);
}

/// What counts is how many DUIDs pair a device, not in how many pairs it is.
#[test]
fn two_duids_that_pair_the_same_devices_make_no_pair() {
    let w = office();
    // Each of the two alone does.
    for (nth, n, time) in [(0, 1, 0), (1, 2, 20)] {
        let place = Place::new(&w, nth).known(&[1]);
        place.does(&disagrees(n, 1, time));
        assert_eq!(place.raised(90), [(1, 3)], "{n}");
    }

    let place = Place::new(&w, 2).known(&[1]);
    place.does(&disagrees(1, 1, 0));
    assert_eq!(place.raised(90), [(1, 3)]);
    let both = [1, 3].map(|n| w.owner(place.base + n));
    assert_eq!(w.evidence_of(both), Some(vec![Evidence::SameDhcpv6Lease]));
    // The open pair, which nobody dismissed, goes with the second DUID.
    place.does(&disagrees(2, 1, 20));
    assert_eq!(place.raised(90), []);
    assert_eq!(w.evidence_of(both), None);
    // Nothing else kept the pair out: no MAC is shared, and each DUID has two devices.
    let rows = place.rows(90);
    assert!(rows.iter().all(|(.., shared, _, _)| !shared), "{rows:?}");
    let devices: BTreeSet<u8> = rows.iter().map(|row| row.0).collect();
    assert_eq!(devices, BTreeSet::from([1, 3]));
}

// ---- Exclusions ----

/// Returns an office in which the DUID 1 had a lease by MAC 5 and one by MAC 6.
fn two_adapters() -> World {
    let w = after(&[
        Reply(1, 0),
        Seen(5, Claimed, 1),
        Release(1, 9),
        Reply(1, 20),
        Seen(6, Claimed, 21),
    ]);
    assert_eq!(w.raised(25), [(5, 6)]);
    w
}

#[test]
fn an_exclusion_takes_back_what_the_o37s_before_it_showed() {
    let w = two_adapters();
    exclusion_tests::exclude(&w, 5, 60);
    assert_eq!(w.raised(65), []);
    // A late Reply from before it is still decided by one of them, and shows nothing.
    w.gives(&given(1, V, 5));
    assert_eq!(w.by(5), By::Ndp(5));
    assert_eq!(w.raised(65), []);
    // One seen once it is over counts again.
    let after = 60 + 25 * 60;
    w.happens(Release(1, after));
    w.happens(Reply(1, after + 1));
    w.seen(5, Claimed, after + 2);
    assert_eq!(w.by(after + 1), By::Ndp(5));
    assert_eq!(w.raised(after + 5), [(5, 6)]);

    // Those of a disagreement.
    drop(w);
    let w = office();
    let place = Place::new(&w, 0).known(&[1]);
    place.does(&[
        WithMac(1, 1, 0),
        Sees(2, Claimed, 2),
        Sees(2, Claimed, 7),
        Sees(3, Claimed, 2),
        Sees(3, Claimed, 7),
    ]);
    assert_eq!(place.raised(60), [(1, 2), (1, 3)]);
    exclusion_tests::exclude(&w, 2, 60);
    assert_eq!(place.raised(65), [(1, 3)]);
    place.does(&[Sees(3, Claimed, 90)]);
    assert_eq!(place.raised(95), [(1, 3)], "written again");
    place.rows(95);
}

#[test]
fn an_exclusion_takes_back_what_a_lease_without_evidence_showed() {
    let w = two_adapters();
    let dai = w.dai();
    for (key, _) in w.rows_of(DAI_EVIDENCE, CUSTOMER) {
        if decode_evidence_key(&key).unwrap().ip == ip(V) {
            dai.delete_prefix(&dai.evidence, &key).unwrap();
        }
    }
    let shown = || {
        let rows = w.rows_of(DAI_DUID_SIGHTINGS, CUSTOMER);
        let macs = rows
            .iter()
            .map(|(key, _)| decode_sighting_key(key).unwrap().1.0.mac.unwrap()[5]);
        macs.collect::<Vec<u8>>()
    };
    assert_eq!(shown().len(), 2);
    exclusion_tests::exclude(&w, 5, 60);
    assert_eq!(shown(), [6]);
    assert_eq!(w.raised(65), []);
}

#[test]
fn an_exclusion_applied_late_leaves_what_was_seen_after_it() {
    // At minute 60, applied once the MAC was seen a day later too.
    let later = 60 + 25 * 60;
    let start = |second: &[Step]| {
        let w = office();
        let place = Place::new(&w, 0).known(&[1]);
        place.does(&[WithMac(1, 1, 0), Sees(2, Claimed, 2), Sees(2, Claimed, 7)]);
        place.does(second);
        assert_eq!(place.raised(later + 20), [(1, 2)]);
        exclusion_tests::exclude(&w, 2, 60);
        let raised = place.raised(later + 20);
        place.rows(later + 20);
        raised
    };
    assert_eq!(start(&[]), []);
    assert_eq!(start(&[Sees(2, Claimed, later)]), []);
    // The earlier slots had been pushed out by the later ones.
    let both = [Sees(2, Claimed, later), Sees(2, Claimed, later + 6)];
    assert_eq!(start(&both), [(1, 2)]);
}

#[test]
fn an_exclusion_applied_late_undoes_a_switch_after_it() {
    // MAC 9 is excluded before MAC 3 would have switched the lease from it, which leaves
    // no row that tells of MAC 9.
    let switched = [
        Gives(1, 0),
        Sees(9, Claimed, 1),
        Sees(3, Claimed, 20),
        Sees(3, Claimed, 30),
    ];
    for (renewed, before, after) in [(false, vec![30], None), (true, vec![30, 40], Some(40))] {
        let w = office();
        let place = Place::new(&w, 0);
        place.does(&switched);
        if renewed {
            place.does(&[Gives(1, 40)]);
        }
        let shown = |slots| (3, None, "shown", Some(3), false, 0, slots);
        assert_eq!(place.rows(60), [shown(before)]);
        exclusion_tests::exclude(&w, 9, 10);
        let expected: Vec<Row> = after.into_iter().map(|slot| shown(vec![slot])).collect();
        assert_eq!(place.rows(60), expected, "{renewed}");
    }
}

#[test]
fn an_exclusion_at_another_site_leaves_the_lease() {
    let w = two_adapters();
    w.dai()
        .create_site(CUSTOMER, "east", &[B.to_string()], &[], &(NOON - DAY))
        .unwrap();
    let slot = slot_floor(m(60)).unwrap();
    for nth in 0..NDP_EXCLUSION_IPS {
        let body = ndp(5, &format!("fd00:0:0:2::{nth:x}"), Claimed);
        w.enqueue(B, &body, m(60), m(60));
    }
    w.apply(B, slot);
    assert_eq!(w.count(crate::tables::DAI_NDP_EXCLUSIONS), 1);
    let by_5 = |slots| (w.owner(5), "shown", false, slots);
    assert!(w.shown_to(1).contains(&by_5(vec![0])));
    assert_eq!(w.raised(65), [(5, 6)]);
    // Also when a late Reply has the lease written again.
    w.gives(&given(1, V, 5));
    assert_eq!(w.by(5), By::Ndp(5));
    assert!(w.shown_to(1).contains(&by_5(vec![0, 5])));
    assert_eq!(w.raised(65), [(5, 6)]);
}

// ---- Any order ----

#[test]
fn the_order_of_replies_and_o37s_does_not_matter() {
    assert_any_order(
        &[
            WithMac(1, 1, 0),
            Sees(3, Claimed, 2),
            WithMac(1, 1, 5),
            Sees(3, Claimed, 7),
        ],
        &[(1, 3)],
    );
    // A Reply of another client in between.
    assert_any_order(
        &[
            WithMac(1, 1, 0),
            Sees(3, Claimed, 2),
            WithMac(2, 2, 5),
            Sees(3, Claimed, 7),
        ],
        &[],
    );
    // Two adapters, the second lease after the end of the first.
    assert_any_order(
        &[
            Short(1, 0),
            Sees(3, Claimed, 2),
            Short(1, SHORT + 10),
            Sees(4, Claimed, SHORT + 12),
        ],
        &[(3, 4)],
    );
}

#[test]
fn slots_pushed_out_before_a_split_come_back() {
    let w = office();
    let place = Place::new(&w, 0).known(&[1, 2]);
    place.does(&[WithMac(1, 1, 0)]);
    place.does(&[2, 7, 32, 37].map(|time| Sees(3, Claimed, time)));
    place.does(&[WithMac(1, 1, 30)]);
    let seen = |rows: Vec<Row>| -> Vec<(i64, Vec<i64>)> {
        rows.into_iter()
            .filter(|row| row.2 == "seen")
            .map(|row| (row.5, row.6))
            .collect()
    };
    assert_eq!(seen(place.rows(60)), [(0, vec![30, 35])]);
    // Another client had the address in between.
    place.does(&[WithMac(2, 2, 20)]);
    let expected = [(0, vec![0, 5]), (30, vec![30, 35])];
    assert_eq!(seen(place.rows(60)), expected);
    assert_eq!(place.raised(60), [(1, 3)]);
    // The first Reply becomes an earlier one, before the slot of another device.
    place.does(&[Sees(4, Claimed, -3), Sees(4, Claimed, 3)]);
    assert_eq!(place.raised(60), [(1, 3)]);
    place.does(&[WithMac(1, 1, -5)]);
    assert_eq!(place.raised(60), [(1, 3), (1, 4)]);
    place.rows(60);
}

#[test]
fn a_late_release_changes_only_a_lease_that_goes_on() {
    let w = office();
    let release = Step::End(End::Release, 1, 5);
    let start = [WithMac(1, 1, 0), Sees(3, Claimed, 2), Sees(3, Claimed, 12)];
    // After the last Reply, what was recorded stays.
    let place = Place::new(&w, 0).known(&[1]);
    place.does(&start);
    let before = place.stored();
    place.does(&[release]);
    assert_eq!(place.raised(60), [(1, 3)]);
    assert_eq!(place.stored(), before);
    // Also whatever is applied again, or comes to the lease.
    place.does(&start);
    place.does(&[release]);
    assert_eq!(place.stored(), before);
    place.does(&[Sees(4, Claimed, 3)]);
    assert_eq!(place.raised(60), [(1, 3)]);
    // A later lease of that client or another one changes nothing of it.
    place.does(&[WithMac(1, 1, 30), Sees(4, Claimed, 32)]);
    assert_eq!(place.raised(60), [(1, 3)]);
    // With a Reply after it, the lease is split.
    let place = Place::new(&w, 1).known(&[1]);
    place.does(&start);
    place.does(&[WithMac(1, 1, 20)]);
    assert_eq!(place.raised(60), [(1, 3)]);
    place.does(&[release]);
    assert_eq!(place.raised(60), []);
    place.rows(60);
    // The late Reply of another client takes the second slot over.
    let place = Place::new(&w, 2).known(&[1, 2]);
    place.does(&start);
    place.does(&[release, WithMac(2, 2, 10)]);
    assert_eq!(place.raised(60), []);
    place.rows(60);
}

#[test]
fn a_switch_that_a_late_release_leaves_keeps_the_earlier_device_out() {
    let w = office();
    let place = Place::new(&w, 0);
    place.does(&[
        Gives(1, 0),
        Sees(3, Claimed, 1),
        Sees(4, Claimed, 10),
        Sees(4, Claimed, 20),
    ]);
    let switched = vec![(4, None, "shown", Some(4), false, 0, vec![20])];
    assert_eq!(place.stored(), switched);
    // The evidence within the lease tells of the first device only now.
    place.does(&[Step::End(End::Release, 1, 6)]);
    assert_eq!(place.stored(), switched);
    // Also if the lease is written again.
    place.does(&[Gives(1, 3)]);
    assert_eq!(place.stored(), switched);
    assert_eq!(place.raised(60), []);
}

#[test]
fn a_split_before_a_switch_brings_the_earlier_device_back() {
    let w = office();
    let place = Place::new(&w, 0);
    place.does(&[
        Gives(1, 0),
        Sees(9, Claimed, 1),
        Gives(1, 30),
        Sees(3, Claimed, 40),
        Sees(3, Claimed, 50),
        Gives(1, 60),
    ]);
    assert_eq!(place.raised(100), []);
    place.does(&[Step::End(End::Release, 1, 20)]);
    let expected = vec![
        (3, None, "shown", Some(3), false, 30, vec![50, 60]),
        (9, None, "shown", Some(9), false, 0, vec![0]),
    ];
    assert_eq!(place.rows(100), expected);
    assert_eq!(place.raised(100), [(3, 9)]);
    // A switch in the later lease leaves the rows of the earlier one.
    place.does(&[Sees(4, Claimed, 70), Sees(4, Claimed, 80)]);
    assert_eq!(place.raised(100), [(4, 9)]);
}

#[test]
fn leases_a_late_reply_joins_are_one() {
    let w = office();
    let place = Place::new(&w, 0);
    place.does(&[
        Short(1, 0),
        Sees(3, Claimed, 2),
        Short(1, SHORT + 10),
        Sees(4, Claimed, SHORT + 12),
    ]);
    assert_eq!(place.raised(100), [(3, 4)]);
    place.does(&[Short(1, 15)]);
    assert_eq!(place.raised(100), []);
    place.rows(100);
}

#[test]
fn any_sequence_leaves_the_rows_its_evidence_tells() {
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
        let place = Place {
            addr: V.to_string(),
            ..Place::new(&w, 0)
        };
        let mut time = 0;
        for nth in 0..50 {
            time += [0, 1, 4, 6, 15, 40][usize::try_from(below(6)).unwrap()];
            let late = if below(3) == 0 { below(60) } else { 0 };
            let at = (time - late).max(0);
            let kind = below(12);
            match kind {
                0..=2 => {
                    let client = u8::try_from(1 + below(5) / 4).unwrap();
                    w.gives(&with_lifetime(given(client, V, at), 1800));
                }
                3 | 4 => w.gives(&with_lifetime(with_mac(3, 1, V, at), 1800)),
                // One after all else, as a late one can leave rows that the evidence no
                // longer tells.
                5 => {
                    time += 1;
                    w.happens(Release(u8::try_from(1 + 2 * below(2)).unwrap(), time));
                }
                6 if below(4) == 0 => {
                    let mac = u8::try_from(5 + below(3)).unwrap();
                    exclusion_tests::exclude(&w, mac, at);
                }
                _ => {
                    let claim = CLAIMS[usize::try_from(below(4) % 3).unwrap()];
                    w.seen(u8::try_from(5 + below(3)).unwrap(), claim, at);
                }
            }
            let found = place.stored();
            let context = format!("{seed} {nth} {kind} {at}");
            assert_eq!(place.rows(time), found, "{context}");
        }
    }
}

// ---- The run ----

#[test]
fn a_pair_goes_with_its_support_and_other_evidence_stays() {
    let w = two_adapters();
    let devices = [5, 6].map(|n| w.owner(n));
    let lasts = 20 + 30 * DAILY;
    // It has another evidence too, and then not this one.
    for device in devices {
        w.edit(device, |edit| edit.add_name("pc", NameSource::Dhcp, m(0)));
    }
    let both = vec![Evidence::SameName, Evidence::SameDhcpv6Lease];
    w.run(25);
    assert_eq!(w.evidence_of(devices), Some(both.clone()));
    // The slot of the first lease is the older one.
    w.run(lasts - 20);
    assert_eq!(w.evidence_of(devices), Some(both));
    w.run(lasts - 19);
    assert_eq!(w.evidence_of(devices), Some(vec![Evidence::SameName]));
    let first_raised = w.stored_pairs()[0].first_raised;
    assert_eq!(first_raised, m(25));

    // Alone, the pair is deleted.
    drop(w);
    let w = two_adapters();
    assert_eq!(w.raised(lasts - 20), [(5, 6)]);
    assert_eq!(w.raised(lasts - 19), []);
    assert_eq!(w.count(DAI_DUPLICATE_CANDIDATES), 0);
}

#[test]
fn the_rules_of_the_other_candidates_hold() {
    let w = two_adapters();
    let devices = [5, 6].map(|n| w.owner(n));
    let state = |verdict, activity| {
        w.dai()
            .set_device_states(CUSTOMER, &devices[..1], verdict, activity, &NOW)
            .unwrap();
    };
    state(Some(DaiVerdict::Ignored), None);
    assert_eq!(w.raised(30), []);
    state(Some(DaiVerdict::Observed), Some(DaiActivityChange::Hidden));
    assert_eq!(w.raised(30), []);
    state(None, Some(DaiActivityChange::Active));
    // Different names and OS families do not matter.
    let families = [DaiOsFamily::Linux, DaiOsFamily::Windows];
    for ((device, name), family) in devices.iter().zip(["one", "two"]).zip(families) {
        w.edit(*device, |edit| edit.add_name(name, NameSource::Dhcp, m(0)));
        let mut row = ClassificationRow::default();
        row.result.os_family.inferred = Some(DaiInferredValue {
            value: family,
            grade: Some(DaiConfidence::High),
            origin: DaiInferenceOrigin::Pack,
        });
        let key = device_key(CUSTOMER, *device);
        w.put(DAI_DEVICE_CLASSIFICATION, &key, &row);
    }
    assert_eq!(w.raised(30), [(5, 6)]);
    assert_eq!(w.count(DAI_MERGE_QUEUE), 0);
    // One dismissed is not raised again.
    w.store
        .dismiss_dai_duplicate_candidate(CUSTOMER, devices[0], devices[1], m(31))
        .unwrap();
    assert_eq!(w.raised(40), []);
    let [pair] = &w.stored_pairs()[..] else {
        panic!("one pair");
    };
    assert_eq!(pair.state, DaiDuplicateCandidateState::Dismissed);
}

#[test]
fn a_pair_an_endpoint_raised_gets_this_evidence_and_keeps_its_own() {
    let mut w = office();
    w.interfaces(1, &[(WLAN, wlan(9))], m(1));
    w.alive(1, m(1));
    let own = w.device_of(1).unwrap();
    // The endpoint reports the MAC of another device, which has one more that it does
    // not report, so that the two are not merged.
    let other = w.leased(lan(5), X, m(90));
    w.give(other, &mac_id(6));
    w.had(1, X, m(90), m(95));
    w.interfaces(1, &[(WLAN, wlan(9)), (LAN, lan(5))], m(100));
    w.alive(1, m(100));
    let both = [own, other];
    assert_eq!(w.evidence_of(both), Some(vec![Evidence::SameEndpoint]));
    // A lease by the adapter of each.
    let mut wireless = ndp(9, V, Claimed);
    if let DaiObservationBody::NeighborDiscovery { mac, .. } = &mut wireless {
        *mac = wlan(9);
    }
    w.gives(&given(1, V, 101));
    w.observed(A, &wireless, m(102), m(102));
    w.all_happen(&[Release(1, 105), Reply(1, 110), Seen(6, Claimed, 111)]);
    w.run(120);
    let expected = vec![Evidence::SameEndpoint, Evidence::SameDhcpv6Lease];
    assert_eq!(w.evidence_of(both), Some(expected));
    assert_eq!(w.count(DAI_MERGE_QUEUE), 0);
    // The slots go before the time the endpoint last reported the MAC is as old.
    w.interfaces(1, &[(WLAN, wlan(9)), (LAN, lan(5))], m(300));
    w.run(120 + 30 * DAILY);
    assert_eq!(w.evidence_of(both), Some(vec![Evidence::SameEndpoint]));
}

#[test]
fn an_empty_duid_shows_nothing() {
    let w = office();
    for (time, mac) in [(0, 5), (20, 6)] {
        for (msg, at) in [
            (DaiDhcpv6Msg::Release, time - 1),
            (DaiDhcpv6Msg::Reply, time),
        ] {
            let mut body = o31(msg, 1, None, V, at);
            if let DaiObservationBody::Dhcpv6Lease { duid, .. } = &mut body {
                duid.clear();
            }
            w.gives(&body);
        }
        w.seen(mac, Claimed, time + 1);
    }
    assert_eq!((w.by(0), w.by(20)), (By::Ndp(5), By::Ndp(6)));
    assert_eq!(w.raised(60), []);
    assert_eq!(w.count(DAI_DUID_SIGHTINGS), 0);
}

#[test]
fn a_lease_longer_than_the_history_stays_one_lease() {
    let w = office();
    w.update_settings(|update| update.history_retention_days = Some(90));
    let place = Place::new(&w, 0);
    place.does(&[
        Gives(1, 0),
        Sees(5, Claimed, 1),
        Gives(1, DAILY - 10),
        Sees(6, Claimed, DAILY),
        Sees(6, Claimed, DAILY + 10),
    ]);
    for day in 2..=100 {
        place.does(&[Gives(1, day * DAILY)]);
    }
    let last = 100 * DAILY;
    w.retention(m(last + 5));
    let first = w
        .rows_of(DAI_EVIDENCE, CUSTOMER)
        .iter()
        .map(|(_, value)| deserialize::<EvidenceRow>(value).unwrap().time())
        .min();
    assert!(first > Some(m(0)), "the first Reply is gone");
    // The rows go on by the first Reply they know, and a switch deletes them.
    place.does(&[Gives(1, last + 6)]);
    let of = |mac, slots| vec![(mac, None, "shown", Some(mac), false, 0, slots)];
    assert_eq!(place.stored(), of(6, vec![last, last + 5]));
    place.does(&[Sees(7, Claimed, last + 10), Sees(7, Claimed, last + 20)]);
    assert_eq!(place.stored(), of(7, vec![last + 20]));
    assert_eq!(w.raised(last + 30), []);
}

// ---- Size limits ----

#[test]
fn many_leases_and_devices_push_out_nothing_that_counts() {
    let w = office();
    let place = Place::new(&w, 0).known(&[1]);
    // Two slots during the first of many leases, and one in each of the others.
    place.does(&[WithMac(1, 1, 0), Sees(2, Claimed, 2), Sees(2, Claimed, 7)]);
    for nth in 1..=40 {
        let time = 30 * nth;
        place.does(&[
            Step::End(End::Release, 1, time - 1),
            WithMac(1, 1, time),
            Sees(2, Claimed, time + 2),
        ]);
    }
    assert_eq!(place.raised(1300), [(1, 2)]);
    let seen: Vec<i64> = place
        .stored()
        .iter()
        .filter(|row| row.2 == "seen")
        .map(|row| row.5)
        .collect();
    let expected: Vec<i64> = [0].into_iter().chain((34..=40).map(|n| 30 * n)).collect();
    assert_eq!(seen, expected);
    assert_eq!(place.stored().len(), 16);

    // Many devices with a single slot each push out neither of the two.
    for mac in 101..=130 {
        w.observed(A, &ndp(mac, &place.addr, Claimed), m(1203), m(1203));
        let numbers = w.numbers();
        let kept: BTreeSet<u8> = w
            .rows_of(DAI_DUID_SIGHTINGS, CUSTOMER)
            .iter()
            .map(|(key, _)| numbers[&decode_sighting_key(key).unwrap().1.0.device])
            .collect();
        assert!(kept.len() <= 16);
        assert!([1, 2, mac].iter().all(|n| kept.contains(n)), "{mac}");
    }
    assert_eq!(w.raised(1300), [(1, 2)]);
}

// ---- Merges and splits ----

#[test]
fn the_pairs_follow_a_merge() {
    // The devices of the pair become one.
    let w = two_adapters();
    let [five, six] = [5, 6].map(|n| w.owner(n));
    merge_in(&w.dai(), five, &[six]).unwrap();
    assert_eq!(w.raised(30), []);
    w.happens(Reply(1, 40));
    assert_eq!(w.raised(45), []);

    // One of four devices is merged into another, by which three are left, and the
    // device of a disagreement and that of its lease each into one of their own.
    let w = {
        drop(w);
        office()
    };
    let place = Place::new(&w, 0).known(&[1, 7, 8]);
    place.does(&[
        WithMac(1, 1, 0),
        Sees(2, Claimed, 2),
        Sees(2, Claimed, 7),
        Step::End(End::Release, 1, 9),
        Gives(1, 20),
        Sees(3, Claimed, 22),
        Step::End(End::Release, 1, 29),
        Gives(1, 40),
        Sees(4, Claimed, 42),
    ]);
    assert_eq!(place.raised(60), []);
    let merge = |survivor: u8, other: u8| {
        let [survivor, other] = [survivor, other].map(|n| w.owner(n));
        merge_in(&w.dai(), survivor, &[other]).unwrap();
    };
    merge(3, 4);
    assert_eq!(place.raised(60), [(1, 2)]);
    merge(7, 1);
    merge(8, 2);
    let pairs = w.stored_pairs();
    let both: BTreeSet<Uuid> = pairs
        .iter()
        .flat_map(|pair| [pair.first.device.device, pair.second.device.device])
        .collect();
    assert_eq!(both, BTreeSet::from([w.owner(7), w.owner(8)]));
    w.run(60);
    assert_eq!(w.stored_pairs().len(), 1);
    place.rows(60);
    // The disagreement of devices that became one is gone.
    merge(7, 8);
    assert_eq!(w.raised(60), []);
    assert!(place.rows(60).iter().all(|row| row.2 != "seen"));
}

#[test]
fn a_merge_during_a_run_leaves_no_absorbed_device() {
    // By where the merge or the run runs inside the other one.
    for place in 0..3 {
        let w = two_adapters();
        w.applied(A, &lease(7, Y, 0, 86_400));
        let [five, six, survivor] = [5, 6, 7].map(|n| w.owner(n));
        let merge = move |db: &rocksdb::OptimisticTransactionDB| {
            merge_in(&open_dai(db), survivor, &[five]).unwrap();
        };
        match place {
            0 => set_computed_hook(Box::new(merge)),
            1 => set_candidates_commit_hook(Box::new(merge)),
            _ => set_before_operation_commit_hook(Box::new(|db| {
                open_dai(db)
                    .find_duplicate_candidates(CUSTOMER, m(30))
                    .unwrap();
            })),
        }
        // The run has something to write.
        w.dai()
            .delete_prefix(&w.dai().duplicate_candidates, &customer_key(CUSTOMER))
            .unwrap();
        if place < 2 {
            w.run(30);
        } else {
            merge(w.db());
        }
        let evidence = Some(vec![Evidence::SameDhcpv6Lease]);
        assert_eq!(w.evidence_of([survivor, six]), evidence, "{place}");
        assert_eq!(w.stored_pairs().len(), 1, "{place}");
    }
}

#[test]
fn a_merge_joins_rows_and_a_split_moves_none() {
    let w = office();
    let place = Place::new(&w, 0).known(&[1, 3, 4]);
    // Two devices were each seen in one slot of one lease.
    place.does(&[WithMac(1, 1, 0), Sees(3, Claimed, 2), Sees(4, Claimed, 7)]);
    assert_eq!(place.raised(60), []);
    let [three, four] = [3, 4].map(|n| w.owner(n));
    merge_in(&w.dai(), three, &[four]).unwrap();
    assert_eq!(place.raised(60), [(1, 3)]);
    let rows = w.rows_of(DAI_DUID_SIGHTINGS, CUSTOMER);
    let new = split_in(&w.dai(), three, &[mac_id(4)]).unwrap();
    assert_ne!(new, three);
    assert_eq!(w.rows_of(DAI_DUID_SIGHTINGS, CUSTOMER), rows);
    assert_eq!(place.raised(60), [(1, 3)]);
    // One device of two adapters, one of which is split off.
    let w = {
        drop(w);
        office()
    };
    let place = Place::new(&w, 0);
    place.does(&[
        Gives(1, 0),
        Sees(3, Claimed, 2),
        Step::End(End::Release, 1, 9),
    ]);
    place.does(&[Gives(1, 20), Sees(4, Claimed, 22)]);
    let [three, four] = [3, 4].map(|n| w.owner(n));
    merge_in(&w.dai(), three, &[four]).unwrap();
    split_in(&w.dai(), three, &[mac_id(4)]).unwrap();
    assert_eq!(place.raised(60), []);
}

#[test]
fn a_write_at_the_same_time_as_a_merge_is_not_missed() {
    // The merge adds the second slot of the other device against the survivor, or the
    // O37 does.
    for merge_first in [true, false] {
        let w = office();
        let place = Place::new(&w, 0).known(&[1, 5]);
        place.does(&[WithMac(1, 1, 0), Sees(2, Claimed, 2)]);
        let [survivor, other] = [5, 1].map(|n| w.owner(n));
        let merge = move |dai: &Dai<'_>| {
            merge_in(dai, survivor, &[other]).unwrap();
        };
        let addr = place.addr.clone();
        let see = move |dai: &Dai<'_>| {
            let slot = slot_floor(m(7)).unwrap();
            enqueue_in(dai, B, slot, &ndp(2, &addr, Claimed), m(7), m(7));
            dai.apply_slot(B, slot, DAI_APPLY_DEFAULT_MAX_COUNT, m(8))
                .unwrap();
        };
        if merge_first {
            set_before_apply_commit_hook(Box::new(move |db| merge(&open_dai(db))));
            see(&w.dai());
        } else {
            set_before_operation_commit_hook(Box::new(move |db| see(&open_dai(db))));
            merge(&w.dai());
        }
        assert_eq!(place.raised(60), [(1, 2)], "{merge_first}");
        assert_eq!(w.stored_pairs().len(), 1);
        place.rows(60);
    }
}

#[test]
fn an_exclusion_at_the_same_time_as_an_o37_is_not_missed() {
    for exclusion_first in [true, false] {
        let w = office();
        let place = Place::new(&w, 0).known(&[1]);
        place.does(&[WithMac(1, 1, 0), Sees(2, Claimed, 2)]);
        let addr = place.addr.clone();
        // From another sensor, before the time of the exclusion.
        let see = move |dai: &Dai<'_>| {
            let slot = slot_floor(m(7)).unwrap();
            enqueue_in(dai, B, slot, &ndp(2, &addr, Claimed), m(7), m(7));
            dai.apply_slot(B, slot, DAI_APPLY_DEFAULT_MAX_COUNT, m(8))
                .unwrap();
        };
        let slot = slot_floor(m(60)).unwrap();
        for nth in 0..NDP_EXCLUSION_IPS {
            let body = ndp(2, &format!("fd00:0:0:2::{nth:x}"), Claimed);
            w.enqueue(A, &body, m(60), m(60));
        }
        let exclude = move |dai: &Dai<'_>| {
            dai.apply_slot(A, slot, DAI_APPLY_DEFAULT_MAX_COUNT, m(61))
                .unwrap();
        };
        if exclusion_first {
            set_before_apply_commit_hook(Box::new(move |db| exclude(&open_dai(db))));
            see(&w.dai());
        } else {
            set_before_apply_commit_hook(Box::new(move |db| see(&open_dai(db))));
            exclude(&w.dai());
        }
        assert_eq!(place.raised(65), [], "{exclusion_first}");
        assert!(place.rows(65).iter().all(|row| row.2 != "seen"));
    }
}

// ---- Housekeeping ----

#[test]
fn retention_deletes_rows_once_they_support_nothing() {
    let w = two_adapters();
    assert_eq!(w.count(DAI_DUID_SIGHTINGS), 2);
    let lasts = 30 * DAILY;
    for (now, expected) in [(lasts, 2), (lasts + 1, 1), (lasts + 20, 1), (lasts + 21, 0)] {
        w.retention(m(now));
        assert_eq!(w.count(DAI_DUID_SIGHTINGS), expected, "{now}");
    }
}

#[test]
fn deleting_a_customer_deletes_its_rows_also_those_written_meanwhile() {
    for during in ["devices", "settings", "rows"] {
        let w = two_adapters();
        let theirs = [customer_key(OTHER), vec![1, 0, 1]].concat();
        w.put(DAI_DUID_SIGHTINGS, &theirs, &Slots::of(m(0)));
        let race = |db: &rocksdb::OptimisticTransactionDB| {
            let dai = open_dai(db);
            arrive_in(&dai, A, &given(3, V2, 50), m(51));
            arrive_in(&dai, A, &with_mac(3, 5, V2, 60), m(61));
        };
        match during {
            "devices" => set_address_read_hook(Box::new(race)),
            "settings" => set_before_commit_hook(Box::new(race)),
            _ => set_prefix_hook(Box::new(move |db, map, step| {
                let ours = std::ptr::eq(map.cf, db.cf_handle(DAI_DUID_SIGHTINGS).unwrap());
                let now = ours && step == PrefixStep::Listed;
                if now {
                    race(db);
                }
                now
            })),
        }
        w.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
        assert_eq!(w.rows_of(DAI_DUID_SIGHTINGS, CUSTOMER), [], "{during}");
        assert_eq!(w.rows_of(DAI_DUID_SIGHTINGS, OTHER).len(), 1);
    }
}

#[test]
fn a_run_without_leases_reads_no_pair_from_them() {
    let w = office();
    for (mac, addr) in [(5, X), (6, Y)] {
        w.applied(A, &lease(mac, addr, 0, 86_400));
        w.edit(w.owner(mac), |edit| {
            edit.add_name("pc", NameSource::Dhcp, m(0));
        });
    }
    w.run(10);
    let devices = [5, 6].map(|n| w.owner(n));
    assert_eq!(w.evidence_of(devices), Some(vec![Evidence::SameName]));
    assert_eq!(w.count(DAI_DUID_SIGHTINGS), 0);
}
