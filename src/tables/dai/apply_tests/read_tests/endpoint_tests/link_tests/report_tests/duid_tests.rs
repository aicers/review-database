//! Tests of the DUIDs endpoints show to be their own: which reports link one, what a
//! late Reply, an emptied record and a late processing change, when a DUID overlaps,
//! what a linked Reply binds, and what merges, splits, detachments, retention and a
//! customer's deletion make of it.

use std::ops::RangeInclusive;

use super::super::super::super::super::super::{
    PrefixStep,
    device::{evidence_key, identifier_key},
    duid_link::{DuidRow, LateReplies},
    mac_choice::MacChoice,
};
use super::*;
use crate::{
    DAI_APPLY_DEFAULT_MAX_COUNT, DaiPendingHead, DaiResolveOptions,
    tables::{DAI_DEVICE_ATTRIBUTES, DAI_DUID_DEVICES, DAI_LATE_DHCPV6_REPLIES},
};

mod lease_tests;

/// The address most tests are about, and others of its network.
const V: &str = "fd00:0:0:1::50";
const V2: &str = "fd00:0:0:1::51";
const V3: &str = "fd00:0:0:1::52";
/// An address of no internal network.
const OUTSIDE: &str = "2001:db8::50";
/// An address of another network.
const ELSEWHERE: &str = "fd00:0:0:2::7";
/// The kind of the bindings of Replies.
const V6: Kind = Kind::Dhcpv6Lease;
/// A MAC no device holds.
const LOST: u8 = 99;
/// The number of the MAC of a docking station.
const DOCK: u8 = 10;

/// What a link is: the endpoint, whether it overlaps, and the minute the time of last
/// use is in.
type Link = (u128, bool, i64);
/// Changes a world during a transaction.
type During = fn(&Dai<'_>);

// ---- Helpers ----

fn duid(n: u8) -> Vec<u8> {
    vec![0, 4, n]
}

/// Returns the O31 `msg` of the client with the DUID `n`, which holds the MAC `mac`,
/// for `addr` at minute `time`.
fn o31(msg: DaiDhcpv6Msg, n: u8, mac: Option<u8>, addr: &str, time: i64) -> DaiObservationBody {
    let mut body = reply(0, addr, time, 86_400);
    if let DaiObservationBody::Dhcpv6Lease {
        msg: sent,
        duid: id,
        duid_mac,
        ..
    } = &mut body
    {
        *sent = msg;
        *id = duid(n);
        *duid_mac = mac.map(lan);
    }
    body
}

/// Returns a Reply to the client with the DUID `n`, which holds no MAC.
fn given(n: u8, addr: &str, time: i64) -> DaiObservationBody {
    o31(DaiDhcpv6Msg::Reply, n, None, addr, time)
}

fn with_mac(n: u8, mac: u8, addr: &str, time: i64) -> DaiObservationBody {
    o31(DaiDhcpv6Msg::Reply, n, Some(mac), addr, time)
}

fn with_lifetime(mut body: DaiObservationBody, secs: u32) -> DaiObservationBody {
    if let DaiObservationBody::Dhcpv6Lease { valid_lifetime, .. } = &mut body {
        *valid_lifetime = secs;
    }
    body
}

fn body_time(body: &DaiObservationBody) -> i64 {
    match body {
        DaiObservationBody::Dhcpv6Lease { time, .. } => *time,
        _ => panic!("not an O31"),
    }
}

/// Applies the O31 `body` of `sensor` at `now`, as another writer does.
fn arrive_in(dai: &Dai<'_>, sensor: &str, body: &DaiObservationBody, now: i64) {
    let time = body_time(body);
    enqueue_in(dai, sensor, slot_floor(time).unwrap(), body, time, time);
    for DaiPendingHead { sensor, slot_start } in dai.pending_heads().unwrap() {
        dai.apply_slot(&sensor, slot_start, DAI_APPLY_DEFAULT_MAX_COUNT, now)
            .unwrap();
    }
}

impl World {
    /// Applies the O31 `body` a minute after its time.
    fn gives(&self, body: &DaiObservationBody) {
        arrive_in(&self.dai(), A, body, body_time(body) + MINUTE);
    }

    /// Applies the O31 `body` at minute `now`.
    fn arrives(&self, body: &DaiObservationBody, now: i64) {
        arrive_in(&self.dai(), A, body, m(now));
    }

    /// Makes endpoint `n` a PC with the MAC `n` and [`V`] in its interface table,
    /// from an hour before [`NOON`] on.
    fn pc(&mut self, n: u8) -> Uuid {
        self.joins(n.into(), &[wired(n, V)], -60)
    }

    fn links(&self) -> BTreeMap<Vec<u8>, Link> {
        self.rows_of(DAI_DUID_DEVICES, CUSTOMER)
            .into_iter()
            .map(|(key, value)| {
                let row: DuidRow = deserialize(&value).unwrap();
                let last_used = (row.last_used - NOON).div_euclid(MINUTE);
                let link = (row.endpoint.as_u128(), row.overlaps, last_used);
                (key[4..].to_vec(), link)
            })
            .collect()
    }

    fn link(&self, n: u8) -> Option<Link> {
        self.links().get(&duid(n)).copied()
    }

    /// Stores that the DUID `n` is linked as `link` says.
    fn put_link(&self, n: u8, (endpoint, overlaps, last_used): Link) {
        let row = DuidRow {
            endpoint: id(endpoint),
            overlaps,
            last_used: m(last_used),
        };
        let key = [customer_key(CUSTOMER), duid(n)].concat();
        self.put(DAI_DUID_DEVICES, &key, &row);
    }

    fn unlink(&self) {
        let dai = self.dai();
        dai.delete_prefix(&dai.duid_devices, &customer_key(CUSTOMER))
            .unwrap();
    }

    /// Returns the evidence row of minute `time` at `addr`.
    fn evidence_at(&self, addr: &str, time: i64) -> EvidenceRow {
        self.rows_of(DAI_EVIDENCE, CUSTOMER)
            .into_iter()
            .filter(|(key, _)| decode_evidence_key(key).unwrap().ip == ip(addr))
            .map(|(_, value)| deserialize::<EvidenceRow>(&value).unwrap())
            .find(|row| row.time() == m(time))
            .unwrap()
    }

    /// Returns the endpoint stored with the evidence of minute `time` at `addr`.
    fn stored_endpoint(&self, addr: &str, time: i64) -> Option<u128> {
        self.evidence_at(addr, time)
            .duid_endpoint
            .map(|it| it.as_u128())
    }

    fn forget(&mut self) {
        self.times = DaiEndpointReportTimes::default();
    }

    /// Processes `endpoints` at `now`, and asserts that doing so again changes nothing,
    /// whether the record is kept or empty.
    fn settles(&mut self, endpoints: &[u128], now: i64) {
        self.process(endpoints, now);
        let written = self.written();
        for times in [self.times.clone(), DaiEndpointReportTimes::default()] {
            let kept = std::mem::replace(&mut self.times, times);
            self.process(endpoints, now);
            assert_eq!(self.written(), written, "processed again at {now}");
            self.times = kept;
        }
    }

    /// Asserts that a recomputation gives the same bindings of `addr`, also with no
    /// link left.
    fn keeps(&self, addr: &str) {
        let held = self.held(addr);
        self.recompute_at(addr);
        assert_eq!(self.held(addr), held);
        let links = self.rows_of(DAI_DUID_DEVICES, CUSTOMER);
        self.unlink();
        self.recompute_at(addr);
        assert_eq!(self.held(addr), held, "without the link");
        for (key, value) in links {
            let row: DuidRow = deserialize(&value).unwrap();
            self.put(DAI_DUID_DEVICES, &key, &row);
        }
    }

    fn sure_at(&self, addr: &str, minutes: RangeInclusive<i64>, now: i64) -> Option<DaiCertainty> {
        let item = DaiResolveItem {
            when: DaiResolveWhen::Window {
                from: m(*minutes.start()),
                to: m(*minutes.end()),
            },
            ..at(None, addr, 0)
        };
        self.store
            .dai_resolve(CUSTOMER, &[item], DaiResolveOptions::default(), m(now))
            .unwrap()
            .remove(0)
            .unwrap()
            .certainty
    }
}

/// Returns an office where the DUID 1, which holds no MAC, is linked to the PC of
/// endpoint 1, whose device is returned.
fn linked() -> (World, Uuid) {
    let mut w = office();
    let pc = w.pc(1);
    w.gives(&given(1, V, 0));
    w.told(1, V, 5, 10);
    w.apply_at(&[1], 10);
    assert_eq!(w.link(1), Some((1, false, 10)));
    (w, pc)
}

// ---- Linking and the next Reply ----

#[test]
fn a_pc_whose_duid_has_no_mac_of_a_device_gets_the_address_of_its_next_reply() {
    for mac in [None, Some(LOST)] {
        for next in [V, V2] {
            let mut w = office();
            let pc = w.pc(1);
            w.gives(&o31(DaiDhcpv6Msg::Reply, 1, mac, V, 0));
            assert_eq!(w.held(V), [], "nothing is known yet");
            w.told(1, V, 5, 20);
            w.settles(&[1], m(10) + APPLY_DELAY);
            assert_eq!(w.link(1), Some((1, false, 10)));
            // The one that led to the link stays without a binding of its own.
            assert_eq!(w.stored_endpoint(V, 0), None);
            assert!(w.held(V).iter().all(|it| it.2 == SELF));

            w.gives(&o31(DaiDhcpv6Msg::Reply, 1, mac, next, 30));
            let row = w.binding(next, m(30));
            assert_eq!((row.device, row.lease_end), (pc, Some(m(30) + DAY)));
            assert_eq!(row.evidence_identifier, endpoint_id(1));
            assert_eq!((row.endpoint, row.shared_mac), (None, false));
            assert_eq!(w.stored_endpoint(next, 30), Some(1));
            assert_eq!(w.device(pc).last_seen, Some(m(30)));
            assert_eq!(w.sure_at(next, 31..=60, 100), Some(DaiCertainty::High));
            let day = 24 * 60;
            let after = 30 + day + 1;
            assert_eq!(
                w.sure_at(next, after..=after, after + 9),
                Some(DaiCertainty::Low),
                "past the lease"
            );
            w.keeps(next);
        }
    }
}

#[test]
fn a_processing_that_writes_nothing_but_a_link_is_committed() {
    // The address is of no internal network, so that its reports are not stored.
    let mut w = office();
    let pc = w.joins(1, &[wired(1, OUTSIDE)], -60);
    w.gives(&given(1, OUTSIDE, 0));
    w.told(1, OUTSIDE, 5, 20);
    w.process(&[1], m(4) + APPLY_DELAY);
    let written = w.written();
    w.process(&[1], m(4) + APPLY_DELAY);
    assert_eq!(w.written(), written);
    w.settles(&[1], m(10) + APPLY_DELAY);
    assert_eq!(w.count(DAI_HOST_EVIDENCE), 0);
    assert_eq!(w.link(1), Some((1, false, 10)));
    w.gives(&given(1, OUTSIDE, 30));
    assert_eq!(w.held(OUTSIDE).last().unwrap().3, pc);
}

#[test]
fn a_report_links_up_to_two_hours_after_the_reply_and_no_later_than_the_processing() {
    // The times of the Replies, the minute of the only report, and whether it links.
    for (replies, time, links) in [
        (&[0][..], 0, true),
        (&[0], 120, true),
        (&[0], 121, false),
        (&[0], -1, false),
        // A renewal.
        (&[0, 60], 121, true),
        (&[0, 60], 180, true),
        (&[0, 60], 181, false),
    ] {
        let mut w = office();
        w.pc(1);
        for &at in replies {
            w.gives(&given(1, V, at));
        }
        w.told(1, V, time, time);
        // A report of just less than 15 minutes ago is left to the next processing.
        w.process(&[1], m(time) + APPLY_DELAY - 1);
        assert_eq!(w.link(1), None, "{replies:?} {time}");
        w.settles(&[1], m(time) + APPLY_DELAY);
        let expected = links.then_some((1, false, time));
        assert_eq!(w.link(1), expected, "{replies:?} {time}");
    }
}

#[test]
fn a_record_between_the_reply_and_the_report_has_it_link_nothing() {
    let ends: [fn(i64) -> DaiObservationBody; 5] = [
        |time| o31(DaiDhcpv6Msg::Release, 1, None, V, time),
        |time| o31(DaiDhcpv6Msg::Decline, 1, None, V, time),
        |time| with_lifetime(given(1, V, time), 0),
        // Those of other clients, one of which has a device.
        |time| o31(DaiDhcpv6Msg::Release, 2, None, V, time),
        |time| with_mac(2, 7, V, time),
    ];
    for (nth, end) in ends.into_iter().enumerate() {
        // Also a record at the very time of the report.
        for (time, links) in [(9, false), (10, false), (11, true)] {
            let mut w = office();
            w.pc(1);
            w.applied(A, &lease(7, Y, -30, 86_400));
            w.gives(&given(1, V, 0));
            w.gives(&end(time));
            w.told(1, V, 10, 10);
            w.settles(&[1], m(30));
            assert_eq!(w.link(1).is_some(), links, "{nth} {time}");
            assert_eq!(w.links().len(), usize::from(links), "{nth} {time}");
        }
    }
    // Of two of one time, the one that is applied last.
    let mut w = office();
    w.pc(1);
    let (one, two) = (given(1, V, 0), given(2, V, 0));
    w.gives(&one);
    w.gives(&two);
    w.told(1, V, 0, 10);
    w.settles(&[1], m(30));
    let last = if identifier_hash(&one).unwrap() < identifier_hash(&two).unwrap() {
        2
    } else {
        1
    };
    assert_eq!(w.links().into_keys().collect::<Vec<_>>(), [duid(last)]);
}

#[test]
fn an_empty_duid_and_one_of_a_device_are_not_linked() {
    let mut w = office();
    let pc = w.pc(1);
    let mut empty = given(1, V, 0);
    if let DaiObservationBody::Dhcpv6Lease { duid, .. } = &mut empty {
        duid.clear();
    }
    w.gives(&empty);
    // Its own MAC, and one a device gets only later but counts for before.
    w.gives(&with_mac(2, 1, V2, 0));
    w.gives(&with_mac(3, 5, V3, 0));
    w.applied(A, &lease(5, Y, 3, 86_400));
    for addr in [V, V2, V3] {
        w.told(1, addr, 5, 20);
    }
    w.settles(&[1], m(30));
    assert_eq!(w.links(), BTreeMap::new());
    assert_eq!(w.held(V2)[0].3, pc);
    assert_eq!((w.count(DAI_LATE_DHCPV6_REPLIES), w.held(V3).len()), (0, 1));
}

#[test]
fn only_an_address_of_the_endpoint_itself_links() {
    let virtual_nic = Nic {
        kind: "virtual",
        default_route: None,
        ..wired(1, V)
    };
    // The interfaces and the minute of the table, the address, and whether it links.
    for (nic, taken, addr, links) in [
        (wired(1, V), -5, V, true),
        // A temporary address, in the /64 of one that counts.
        (wired(1, V2), -5, V, true),
        (virtual_nic, -5, V, false),
        (virtual_nic, -5, V2, false),
        (wired(1, ELSEWHERE), -5, V, false),
        (wired(1, Y), -5, X, false),
        // A table taken later tells of nothing it does not have.
        (wired(1, ELSEWHERE), 11, V, true),
        (wired(1, Y), 11, X, true),
        (virtual_nic, 11, V, false),
        (virtual_nic, 11, V2, true),
        // One of the time of the report tells.
        (wired(1, ELSEWHERE), 10, V, false),
    ] {
        let mut w = office();
        w.joins(1, &[wired(1, OUTSIDE)], -60);
        w.gives(&given(1, addr, 0));
        w.told(1, addr, 10, 10);
        w.nics(1, &[nic], taken);
        w.settles(&[1], m(30));
        let context = format!("{} {} {taken} {addr}", nic.kind, nic.address);
        assert_eq!(w.link(1).is_some(), links, "{context}");
    }
}

#[test]
fn without_a_fresh_table_an_address_others_reported_links_nothing() {
    for (other, links) in [(None, true), (Some(false), true), (Some(true), false)] {
        let mut w = office();
        let pc = w.joins(1, &[wired(1, V)], -300);
        w.joins(2, &[wired(2, V)], -300);
        if other == Some(false) {
            // Another endpoint of the same device.
            let theirs = w.device_of(2).unwrap();
            merge_in(&w.dai(), pc, &[theirs]).unwrap();
        }
        w.gives(&given(1, V, 0));
        w.told(1, V, 5, 10);
        if other.is_some() {
            w.told(2, V, 5, 10);
        }
        w.settles(&[1], m(30));
        assert_eq!(w.link(1).is_some(), links, "{other:?}");
    }
}

#[test]
fn without_a_fresh_table_the_latest_report_decides_also_against_an_earlier_one() {
    // Another device reports the address from minute 30 on. In time, the reports of
    // before link the DUID; all at once, only the latest is asked, and that is not told
    // to be of the endpoint itself.
    for (steps, links) in [(&[25, 60][..], true), (&[60], false)] {
        let mut w = office();
        w.joins(1, &[wired(1, V)], -300);
        w.joins(2, &[wired(2, V)], -300);
        w.gives(&given(1, V, 0));
        w.told(1, V, 5, 40);
        w.told(2, V, 30, 40);
        for &now in steps {
            w.settles(&[1], m(now));
        }
        assert_eq!(w.link(1).is_some(), links, "{steps:?}");
    }
}

#[test]
fn a_table_taken_between_two_reports_tells_only_of_the_later_one() {
    // The table of minute 20 has neither the address nor one in its /64. In time, it
    // tells nothing of the report before it, which links the DUID; all at once, only the
    // later report is asked, for which the table says no.
    for (steps, links) in [(&[25, 45][..], true), (&[45], false)] {
        let mut w = office();
        w.pc(1);
        w.gives(&given(1, V, 0));
        w.told(1, V, 10, 10);
        w.nics(1, &[wired(1, ELSEWHERE)], 20);
        w.told(1, V, 30, 30);
        for &now in steps {
            w.settles(&[1], m(now));
        }
        let expected = links.then_some((1, false, 10));
        assert_eq!(w.link(1), expected, "{steps:?}");
    }
}

#[test]
fn a_mark_of_a_duplicated_key_stored_later_leaves_a_link_and_prevents_a_new_one() {
    for in_time in [true, false] {
        let mut w = office();
        w.pc(1);
        w.gives(&given(1, V, 0));
        w.told(1, V, 5, 10);
        if in_time {
            w.settles(&[1], m(30));
        }
        w.store
            .record_dai_duplicate_key(id(1), m(20), m(31))
            .unwrap();
        w.settles(&[1], m(40));
        w.forget();
        w.settles(&[1], m(41));
        assert_eq!(w.link(1).is_some(), in_time);
    }
}

#[test]
fn without_a_fresh_table_the_devices_stored_at_the_processing_decide() {
    // Two endpoints reported the address at the same times. Whether they were on one
    // device then goes by the rows of now, which a merge, a split and the first device
    // of an endpoint change also for the time before.
    let run = |change: &str, in_time: bool| {
        let mut w = office();
        let pc = w.joins(1, &[wired(1, V)], -300);
        if change == "first device" {
            w.report(2, own_hw(2), m(-300));
        } else {
            let theirs = w.joins(2, &[wired(2, V)], -300);
            if change == "split" {
                merge_in(&w.dai(), pc, &[theirs]).unwrap();
            }
        }
        w.gives(&given(1, V, 0));
        w.told(1, V, 5, 10);
        w.told(2, V, 5, 10);
        if in_time {
            w.settles(&[1], m(30));
        }
        match change {
            "merge" => {
                let theirs = w.device_of(2).unwrap();
                merge_in(&w.dai(), pc, &[theirs]).unwrap();
            }
            "split" => {
                split_in(&w.dai(), pc, &[endpoint_id(2)]).unwrap();
            }
            _ => w.put_on(2, pc, m(31)),
        }
        w.process(&[1], m(40));
        let kept = w.link(1).is_some();
        w.forget();
        w.settles(&[1], m(40));
        (kept, w.link(1).is_some())
    };
    // With the record kept, and then with an emptied one.
    for change in ["merge", "first device"] {
        assert_eq!(run(change, true), (false, true), "{change}");
        assert_eq!(run(change, false), (true, true), "{change}");
    }
    assert_eq!(run("split", true), (true, true));
    assert_eq!(run("split", false), (false, false));
}

#[test]
fn a_duplicated_key_links_nothing_until_the_mark_is_over() {
    let day = 24 * 60;
    for (time, links) in [(day, false), (day + 1, true)] {
        let mut w = office();
        w.pc(1);
        w.store.record_dai_duplicate_key(id(1), m(0), m(0)).unwrap();
        w.nics(1, &[wired(1, V)], day + 1);
        w.gives(&given(1, V, day - 10));
        w.told(1, V, 5, time);
        w.settles(&[1], m(time) + APPLY_DELAY);
        assert_eq!(w.link(1).is_some(), links, "{time}");
    }
}

#[test]
fn replies_of_two_sites_link_only_if_they_give_one_duid() {
    for (other, period, expected) in [
        // The same at both, and different ones at each time reported.
        (1, (35, 40), &[(1, 40)][..]),
        (2, (35, 40), &[]),
        // Before the other one came, and after the first one is 2 hours old.
        (2, (25, 40), &[(1, 29)]),
        (2, (35, 121), &[(2, 121)]),
        (2, (25, 150), &[(1, 29), (2, 150)]),
    ] {
        let run = |steps: &[i64]| {
            let mut w = office();
            w.pc(1);
            w.dai()
                .create_site(CUSTOMER, "east", &[B.to_string()], &[], &(NOON - DAY))
                .unwrap();
            w.gives(&given(1, V, 0));
            let body = given(other, V, 30);
            arrive_in(&w.dai(), B, &body, m(31));
            w.told(1, V, period.0, period.1);
            for &now in steps {
                w.settles(&[1], m(now) + APPLY_DELAY);
            }
            w.links()
                .into_iter()
                .map(|(duid, (_, _, time))| (duid[2], time))
                .collect::<Vec<_>>()
        };
        assert_eq!(run(&[200]), expected, "{other} {period:?}");
        // In time, the same DUIDs, whatever the time of last use.
        let in_time: Vec<i64> = (0..=200).step_by(4).collect();
        let duids = |links: &[(u8, i64)]| links.iter().map(|it| it.0).collect::<Vec<_>>();
        assert_eq!(duids(&run(&in_time)), duids(expected), "{other} {period:?}");
    }
}

// ---- Delays ----

#[test]
fn a_late_processing_links_as_one_in_time() {
    let day = 24 * 60;
    // Processed at 12:20, or at that time the day after, also with the table of the
    // network it is in then.
    for (now, moved) in [(140, false), (140 + day, false), (140 + day, true)] {
        let mut w = office();
        let pc = w.pc(1);
        w.gives(&given(1, V, 0));
        w.told(1, V, 10, 12);
        if moved {
            w.nics(1, &[wired(1, ELSEWHERE)], now - 5);
        }
        w.forget();
        w.settles(&[1], m(now));
        assert_eq!(w.link(1), Some((1, false, 12)), "{now} {moved}");
        w.gives(&given(1, V, now));
        assert_eq!(w.device_at(V, now), Some(pc));
    }
}

#[test]
fn an_endpoint_that_gets_its_device_later_links_by_its_earlier_reports() {
    let mut w = office();
    w.report(1, own_hw(1), m(0));
    w.gives(&given(1, V, 0));
    w.told(1, V, 5, 10);
    w.process(&[1], m(30));
    assert_eq!((w.device_of(1), w.links()), (None, BTreeMap::new()));
    w.nics(1, &[wired(1, V)], 200);
    w.settles(&[1], m(201));
    assert!(w.device_of(1).is_some());
    assert_eq!(w.link(1), Some((1, false, 10)));
}

#[test]
fn a_reply_that_arrives_after_its_reports_were_handled_links_all_the_same() {
    for emptied in [false, true] {
        let mut w = office();
        let pc = w.pc(1);
        w.told(1, V, 5, 5);
        w.settles(&[1], m(25));
        assert_eq!(w.links(), BTreeMap::new());
        w.arrives(&given(1, V, 0), 30);
        assert_eq!(w.count(DAI_LATE_DHCPV6_REPLIES), 1);
        if emptied {
            w.forget();
        }
        w.settles(&[1], m(31));
        assert_eq!(w.link(1), Some((1, false, 5)), "{emptied}");
        // Later ones go to the same device, whether it is emptied in between.
        w.gives(&given(1, V, 40));
        w.forget();
        w.settles(&[1], m(60));
        w.gives(&given(1, V2, 70));
        assert_eq!(
            (w.device_at(V, 40), w.device_at(V2, 70)),
            (Some(pc), Some(pc))
        );
    }
}

#[test]
fn a_reply_leaves_a_sign_from_fifteen_minutes_on() {
    for (now, signs) in [(m(15) - 1, 0), (m(15), 1)] {
        let mut w = office();
        w.pc(1);
        // Reported at the very time of the Reply, which is just not handled yet, or is.
        w.told(1, V, 0, 0);
        w.process(&[1], now);
        arrive_in(&w.dai(), A, &given(1, V, 0), now);
        assert_eq!(w.count(DAI_LATE_DHCPV6_REPLIES), signs);
        w.settles(&[1], m(16));
        assert_eq!(w.link(1), Some((1, false, 0)));
    }
    // Only a Reply for an address without a device by its MAC, applied first, does.
    let (w, _) = linked();
    let mut prefix = given(1, V, 20);
    if let DaiObservationBody::Dhcpv6Lease { prefix_len, .. } = &mut prefix {
        *prefix_len = Some(64);
    }
    for body in [
        o31(DaiDhcpv6Msg::Release, 2, None, V, 20),
        with_lifetime(given(2, V, 20), 0),
        with_mac(2, 1, V, 20),
        prefix,
        given(1, V, 0),
    ] {
        w.arrives(&body, 60);
        assert_eq!(w.count(DAI_LATE_DHCPV6_REPLIES), 0, "{body:?}");
    }
    // One with a stored endpoint is without a device by its MAC, and each is another
    // sign.
    let sign = |w: &World| -> Option<LateReplies> {
        let rows = w.rows_of(DAI_LATE_DHCPV6_REPLIES, CUSTOMER);
        rows.first().map(|(_, value)| deserialize(value).unwrap())
    };
    w.arrives(&given(1, V, 21), 60);
    let first = sign(&w);
    assert_eq!(w.stored_endpoint(V, 21), Some(1));
    w.arrives(&given(1, V, 22), 60);
    assert!(first.is_some() && first != sign(&w));
}

#[test]
fn each_endpoint_that_reported_the_address_notices_a_late_reply() {
    for emptied in [false, true] {
        let mut w = office();
        w.pc(1);
        w.pc(2);
        for n in [1, 2] {
            w.told(n, V, 5, 20);
        }
        w.process(&[1, 2], m(50));
        w.arrives(&given(1, V, 0), 51);
        if emptied {
            w.forget();
        }
        w.settles(&[1], m(52));
        assert_eq!(w.link(1), Some((1, false, 20)));
        w.settles(&[2], m(53));
        assert_eq!(w.link(1), Some((1, true, 20)), "{emptied}");
    }
}

#[test]
fn a_period_that_grows_over_a_handled_time_is_looked_at_there() {
    for emptied in [false, true] {
        let mut w = office();
        w.pc(1);
        w.told(1, V, 5, 6);
        w.process(&[1], m(25));
        // The Reply and the end of its lease are after the last report known then.
        w.gives(&given(1, V, 7));
        w.gives(&o31(DaiDhcpv6Msg::Release, 1, None, V, 9));
        w.told(1, V, 5, 20);
        if emptied {
            w.forget();
        }
        w.settles(&[1], m(26));
        assert_eq!(w.link(1), Some((1, false, 8)), "{emptied}");
    }
}

#[test]
fn handled_reports_are_not_looked_at_again() {
    let mut w = office();
    w.pc(1);
    w.gives(&given(1, V, 0));
    w.told(1, V, 5, 300);
    w.apply_at(&[1], 200);
    w.unlink();
    // Whether the processing for minute 201 on reads a row last seen at `time`: one
    // nothing can read fails whatever reads it.
    let site = w.site();
    let reads = |w: &mut World, time: i64, times: &DaiEndpointReportTimes| {
        let key = evidence_key(CUSTOMER, &site, ip(V), m(time), V6, &[0; 16]);
        let dai = w.f.dai();
        w.db().put_cf(dai.evidence.cf, &key, []).unwrap();
        let found = dai.read(|txn| {
            let endpoints = [id(1)].into_iter();
            dai.link_duids(txn, CUSTOMER, endpoints, times, m(201) + APPLY_DELAY)
        });
        dai.write(|txn| Dai::delete_row(txn, &dai.evidence, &key))
            .unwrap();
        found.is_err()
    };
    let kept = w.times.clone();
    // The first new time is just after minute 200, and that of an O31 is in its slot.
    assert!(reads(&mut w, 80, &kept));
    assert!(!reads(&mut w, 79, &kept));
    assert!(reads(&mut w, 79, &DaiEndpointReportTimes::default()));
    w.process(&[1], m(202) + APPLY_DELAY);
    assert_eq!(w.links(), BTreeMap::new());
    // The Reply itself is stored, as an emptied record shows.
    w.forget();
    w.settles(&[1], m(202) + APPLY_DELAY);
    assert_eq!(w.link(1), Some((1, false, 120)));
}

#[test]
fn an_emptied_record_changes_no_link_while_the_periods_are_stored() {
    let day = 24 * 60;
    for (now, left) in [(60, true), (2 * day, true), (31 * day, false)] {
        let (mut w, _) = linked();
        w.unlink();
        w.retention(m(now));
        w.forget();
        w.settles(&[1], m(now));
        let expected = left.then_some((1, false, 10));
        assert_eq!(w.link(1), expected, "{now}");
    }
}

// ---- A handover ----

#[test]
fn an_address_handed_over_links_each_duid_to_its_pc() {
    for released in [false, true] {
        for arrival in [16, 28] {
            let mut w = office();
            w.pc(2);
            w.pc(3);
            w.gives(&given(2, V, 0));
            w.told(2, V, 2, 10);
            if released {
                w.gives(&o31(DaiDhcpv6Msg::Release, 2, None, V, 12));
            }
            w.told(3, V, 16, 100);
            for now in 11..=100 {
                if now == arrival {
                    w.arrives(&given(3, V, 15), now);
                }
                w.process(&[2, 3], m(now));
            }
            let context = format!("{released} {arrival}");
            assert_eq!(
                w.link(2).map(|it| (it.0, it.1)),
                Some((2, false)),
                "{context}"
            );
            assert_eq!(
                w.link(3).map(|it| (it.0, it.1)),
                Some((3, false)),
                "{context}"
            );
            w.settles(&[2, 3], m(100));
        }
    }
}

#[test]
fn a_reply_after_the_reports_were_handled_leaves_the_support_they_gave() {
    let mut w = office();
    w.pc(2);
    w.pc(3);
    w.gives(&given(2, V, 0));
    w.told(3, V, 16, 100);
    w.process(&[2, 3], m(40));
    assert_eq!(w.link(2), Some((3, false, 25)), "nothing tells better yet");
    w.arrives(&given(3, V, 15), 41);
    w.settles(&[2, 3], m(42));
    assert_eq!(w.link(2), Some((3, false, 25)));
    assert_eq!(w.link(3), Some((3, false, 27)));
}

// ---- Overlaps ----

#[test]
fn a_duid_of_two_endpoints_binds_nothing_any_more() {
    for kind in ["other", "same", "merged"] {
        let (mut w, pc) = linked();
        w.gives(&given(1, V, 20));
        let theirs = w.joins(2, &[wired(2, V2)], 21);
        if kind == "same" {
            merge_in(&w.dai(), pc, &[theirs]).unwrap();
        }
        w.gives(&given(1, V2, 25));
        assert_eq!(w.device_at(V2, 25), Some(pc));
        w.told(2, V2, 26, 30);
        w.settles(&[1, 2], m(60));
        // A second endpoint is recorded at once, and the time stays for a day.
        assert_eq!(w.link(1), Some((1, true, 10)), "{kind}");
        if kind == "merged" {
            merge_in(&w.dai(), pc, &[theirs]).unwrap();
            w.settles(&[1, 2], m(61));
        }
        w.gives(&given(1, V3, 70));
        assert_eq!((w.held(V3), w.stored_endpoint(V3, 70)), (vec![], None));
        // Those of before stay, also when applied again.
        let held = w.held(V);
        assert_eq!(w.device_at(V, 20), Some(pc));
        arrive_in(&w.dai(), B, &given(1, V, 20), m(80));
        assert_eq!(w.held(V), held);
        w.keeps(V);
        w.keeps(V2);

        // A split leaves it overlapping.
        if kind == "same" {
            split_in(&w.dai(), pc, &[endpoint_id(2)]).unwrap();
            w.gives(&given(1, V3, 90));
            assert_eq!(w.held(V3), []);
        }
        // Without the row it is linked anew, by whoever supports it then.
        w.unlink();
        let next = 3 * 24 * 60;
        w.gives(&given(1, V3, next));
        w.told(1, V3, next, next + 5);
        w.process(&[1], m(next) + APPLY_DELAY);
        assert_eq!(w.link(1), Some((1, false, next)));
    }
}

#[test]
fn the_time_of_last_use_moves_by_a_day() {
    let day = 24 * 60;
    for (after, moves) in [(day - 1, false), (day, true)] {
        // By a Reply.
        let (mut w, _) = linked();
        w.gives(&given(1, V2, 10 + after));
        let expected = if moves { 10 + after } else { 10 };
        assert_eq!(w.link(1), Some((1, false, expected)), "{after}");
        // By a report.
        w.put_link(1, (1, false, 10));
        w.gives(&given(1, V, after));
        w.told(1, V, 10 + after, 10 + after);
        w.settles(&[1], m(10 + after) + APPLY_DELAY);
        assert_eq!(w.link(1), Some((1, false, expected)), "{after}");
        // One that overlaps is used by reports only.
        w.put_link(1, (2, true, 10));
        w.gives(&given(1, V2, 11 + after));
        assert_eq!(w.link(1), Some((2, true, 10)));
        w.forget();
        w.settles(&[1], m(10 + after) + APPLY_DELAY);
        assert_eq!(w.link(1), Some((2, true, expected)), "{after}");
    }
}

// ---- Using a link ----

#[test]
fn a_reply_whose_mac_a_device_holds_goes_by_the_mac() {
    // The device of the MAC, and one shared by the PCs of endpoints 2 and 3, of which
    // one is chosen or none.
    for case in ["held", "chosen", "undecided"] {
        let run = |with_link: bool| {
            let mut w = office();
            w.pc(1);
            let own = [wired(2, Y), wired(DOCK, V2)];
            let holder = w.joins(2, &own, -50);
            if case != "held" {
                w.joins(3, &[wired(3, X), wired(DOCK, V2)], -40);
            }
            if case == "chosen" {
                w.told(3, V2, 0, 60);
            }
            if with_link {
                w.put_link(1, (1, false, 0));
            }
            w.gives(&with_mac(1, DOCK, V2, 5));
            assert_eq!(w.stored_endpoint(V2, 5), None);
            let row = w.binding(V2, m(5));
            assert_eq!(row.evidence_identifier, mac_id(DOCK));
            let expected = if case == "chosen" {
                w.device_of(3).unwrap()
            } else {
                holder
            };
            assert_eq!(row.device, expected, "{case}");
            assert_eq!(row.shared_mac, case == "undecided");
            // The reads tell so too.
            assert_eq!(w.marks_of(expected, V2), [(5, row.shared_mac)], "{case}");
            for minutes in [(6, 6), (6, 10)] {
                let answer = w.answered(V2, minutes, 60);
                assert_eq!(answer.shared_adapter, row.shared_mac, "{case}");
                let bindings = answer.explanation.unwrap().bindings;
                assert_eq!(bindings[0].shared_adapter, row.shared_mac, "{case}");
            }
            w.keeps(V2);
            (row.endpoint, w.sure_at(V2, 6..=10, 60), w.link(1))
        };
        let (with, without) = (run(true), run(false));
        assert_eq!((with.0, with.1), (without.0, without.1), "{case}");
        assert_eq!(with.2, Some((1, false, 0)));
    }
}

#[test]
fn a_linked_reply_treats_what_is_open_as_one_by_the_mac_of_the_device() {
    let kinds = [
        None,
        Some(Kind::DhcpLease),
        Some(Kind::ArpPair),
        Some(Kind::RadiusSession),
        Some(V6),
        Some(SELF),
    ];
    for kind in kinds {
        for own in [true, false] {
            for late in [false, true] {
                let run = |by_mac: bool| {
                    let mut w = office();
                    let pc = w.pc(1);
                    let theirs = w.joins(2, &[wired(2, V2)], -60);
                    w.put_link(1, (1, false, 0));
                    let mac = if own { 1 } else { 2 };
                    match kind {
                        None => {}
                        Some(Kind::DhcpLease) => w.applied(A, &lease(mac, V, 10, 86_400)),
                        Some(Kind::ArpPair) => w.arp(mac, V, 10),
                        Some(Kind::RadiusSession) => {
                            let start = session(mac, V, 10, DaiAcctStatus::Start);
                            w.observed(A, &start, m(10), m(10));
                        }
                        Some(V6) => w.gives(&with_mac(4, mac, V, 10)),
                        _ => {
                            let n = mac.into();
                            w.told(n, V, 10, 10);
                            w.apply_at(&[n], 10);
                        }
                    }
                    let next = with_mac(4, 1, V, 40);
                    if late {
                        w.gives(&next);
                    }
                    let body = if by_mac {
                        with_mac(5, 1, V, 20)
                    } else {
                        given(1, V, 20)
                    };
                    w.gives(&body);
                    if !late {
                        w.gives(&next);
                    }
                    w.keeps(V);
                    w.held(V)
                        .into_iter()
                        .map(|it| (it.0, it.1, it.2, it.3 == pc, it.3 == theirs))
                        .collect::<Vec<_>>()
                };
                assert_eq!(run(false), run(true), "{kind:?} {own} {late}");
            }
        }
    }
}

#[test]
fn a_linked_reply_extends_a_binding_its_mac_started() {
    let (w, pc) = linked();
    w.gives(&with_mac(4, 1, V2, 20));
    w.gives(&given(1, V2, 50));
    let row = w.binding(V2, m(20));
    assert_eq!((w.held(V2).len(), row.device), (1, pc));
    assert_eq!(
        (row.last_strong, row.evidence_identifier),
        (m(50), mac_id(1))
    );
    assert_eq!(row.dhcpv6_client, Some((duid(1), 1)));
    w.keeps(V2);
}

#[test]
fn the_end_of_a_lease_closes_a_binding_made_through_a_duid() {
    for end in [
        o31(DaiDhcpv6Msg::Release, 1, None, V2, 40),
        o31(DaiDhcpv6Msg::Decline, 1, None, V2, 40),
        with_lifetime(given(1, V2, 40), 0),
    ] {
        let (w, pc) = linked();
        w.gives(&given(1, V2, 30));
        w.gives(&o31(DaiDhcpv6Msg::Release, 2, None, V2, 35));
        assert!(w.held(V2)[0].1 > 1000, "of another client");
        w.gives(&end);
        assert_eq!(w.held(V2), [(30, 40, V6, pc)]);
        w.keeps(V2);
    }
}

#[test]
fn a_reply_keeps_what_was_stored_when_it_was_first_applied() {
    // One stored before the DUID was linked gets no endpoint later.
    let (w, pc) = linked();
    let first = given(1, V, 0);
    let held = w.held(V);
    arrive_in(&w.dai(), B, &first, m(30));
    assert_eq!((w.stored_endpoint(V, 0), w.held(V)), (None, held.clone()));
    w.recompute_at(V);
    assert_eq!((w.stored_endpoint(V, 0), w.held(V)), (None, held));

    // One stored with it keeps it, also after a device got the MAC, the row is gone,
    // or the DUID overlaps.
    w.put_link(2, (1, false, 10));
    let body = with_mac(2, LOST, V2, 40);
    w.gives(&body);
    let held = w.held(V2);
    assert_eq!((held.len(), held[0].3), (1, pc));
    w.applied(A, &lease(LOST, Y, 41, 86_400));
    let other = w.owner(LOST);
    assert_ne!(other, pc);
    w.keeps(V2);
    w.put_link(2, (1, true, 10));
    arrive_in(&w.dai(), B, &body, m(42));
    assert_eq!((w.stored_endpoint(V2, 40), w.held(V2)), (Some(1), held));
    assert_eq!(w.device(pc).last_seen, Some(m(40)));
    w.keeps(V2);
    // The next one goes to the device that holds the MAC now.
    w.gives(&with_mac(2, LOST, V2, 50));
    assert_eq!(w.device_at(V2, 50), Some(other));
    w.keeps(V2);
}

#[test]
fn a_reply_from_when_the_endpoint_was_on_no_device_binds_nothing() {
    let (w, pc) = linked();
    let dai = w.dai();
    dai.write(|txn| {
        let mut row = dai.identifier_in(txn, CUSTOMER, &endpoint_id(1))?.unwrap();
        row.release(m(20));
        dai.put_identifier(txn, CUSTOMER, &endpoint_id(1), &row)
    })
    .unwrap();
    let later = 20 + 2 * 24 * 60;
    w.gives(&given(1, V2, later));
    assert_eq!((w.held(V2), w.stored_endpoint(V2, later)), (vec![], None));
    assert_eq!(w.link(1), Some((1, false, 10)));
    // One of before is of the device it was on.
    w.arrives(&given(1, V2, 19), 21);
    assert_eq!(w.device_at(V2, 19), Some(pc));
}

#[test]
fn a_duid_is_linked_once_its_mac_has_left_its_device() {
    let mut w = office();
    let pc = w.pc(1);
    w.applied(A, &lease(5, Y, -30, 86_400));
    let other = w.owner(5);
    w.gives(&with_mac(1, 5, V, 0));
    w.told(1, V, 1, 4);
    let dai = w.dai();
    dai.write(|txn| {
        let mut row = dai.identifier_in(txn, CUSTOMER, &mac_id(5))?.unwrap();
        row.release(m(10));
        dai.put_identifier(txn, CUSTOMER, &mac_id(5), &row)
    })
    .unwrap();
    // The device held the MAC at the time of the first Reply.
    w.settles(&[1], m(30));
    assert_eq!(
        (w.links(), w.device_at(V, 0)),
        (BTreeMap::new(), Some(other))
    );
    w.gives(&with_mac(1, 5, V2, 40));
    w.told(1, V2, 41, 45);
    w.settles(&[1], m(60));
    assert_eq!(w.link(1), Some((1, false, 45)));
    w.gives(&with_mac(1, 5, V2, 70));
    assert_eq!(w.device_at(V2, 70), Some(pc));
    w.keeps(V);
    w.keeps(V2);
}

#[test]
fn choosing_again_leaves_a_linked_reply_alone() {
    for reporting in [&[2, 3][..], &[2]] {
        let (mut w, pc) = linked();
        w.put_link(2, (1, false, 10));
        w.joins(2, &[wired(2, Y)], 15);
        w.joins(3, &[wired(3, X)], 15);
        w.gives(&with_mac(2, LOST, V2, 20));
        let (held, row) = (w.held(V2), w.evidence_at(V2, 20));
        assert_eq!((held.len(), held[0].3), (1, pc));
        // Two PCs get the adapter within the hour, and report the address.
        for n in [2, 3] {
            w.nics(n.into(), &[wired(n, Y), wired(LOST, V2)], 25);
        }
        for &n in reporting {
            w.told(n, V2, 21, 30);
        }
        w.settles(&[1, 2, 3], m(31));
        let shared = Some(MacChoice::NotShared);
        assert_eq!((row.choice, row.duid_endpoint), (shared, Some(id(1))));
        assert_eq!(w.evidence_at(V2, 20), row);
        assert_eq!(w.held(V2), held);
        w.keeps(V2);
    }
}

#[test]
fn a_linked_reply_does_not_change_how_an_arp_switches() {
    for linked_mac in [None, Some(LOST)] {
        let (w, _) = linked();
        w.put_link(2, (1, false, 10));
        let [c, d] = [3, 4].map(|n| {
            w.arp(n, Y, -30);
            w.owner(n)
        });
        // One whose lease ends before the ARPs.
        let body = o31(DaiDhcpv6Msg::Reply, 2, linked_mac, V2, -20);
        w.gives(&with_lifetime(body, 60));
        assert_eq!(w.stored_endpoint(V2, -20), Some(1));
        w.arp(3, V2, 0);
        w.arp(4, V2, 6);
        // The candidate decides the switch at 12, so a late ARP at 9 changes nothing.
        w.arp(4, V2, 12);
        assert_eq!(
            (w.device_at(V2, 11), w.device_at(V2, 12)),
            (Some(c), Some(d))
        );
        w.arp(3, V2, 9);
        assert_eq!(w.device_at(V2, 12), Some(d), "{linked_mac:?}");
    }
}

#[test]
fn a_prefix_of_a_linked_duid_is_attached_to_no_device() {
    let (w, pc) = linked();
    let before = (w.device(pc), w.links());
    let mut body = given(1, "fd00:9::", 3 * 24 * 60);
    if let DaiObservationBody::Dhcpv6Lease { prefix_len, .. } = &mut body {
        *prefix_len = Some(56);
    }
    w.gives(&body);
    assert_eq!((w.device(pc), w.links()), before);
    assert_eq!(w.count(DAI_DEVICE_ATTRIBUTES), 0);
    assert_eq!(w.held("fd00:9::"), []);
}

#[test]
fn a_shared_address_is_bound_by_no_linked_reply() {
    let (w, pc) = linked();
    w.share(&[V2], 20);
    w.gives(&given(1, V2, 30));
    assert_eq!((w.held(V2), w.stored_endpoint(V2, 30)), (vec![], Some(1)));
    assert_eq!(w.device(pc).last_seen, Some(m(30)));
    w.recompute_at(V2);
    assert_eq!(w.held(V2), []);
}

// ---- Certainty ----

#[test]
fn a_linked_reply_is_evidence_of_the_device_of_its_endpoint_at_a_static_address() {
    // Endpoint 1 is the server at X, and holds the MAC 1. The MAC of the DUID, whose
    // endpoint it is linked to, and the answer.
    for (mac, endpoint, expected) in [
        (None, 1, DaiCertainty::High),
        (Some(LOST), 1, DaiCertainty::High),
        (None, 2, DaiCertainty::Low),
        (Some(LOST), 2, DaiCertainty::Low),
        (None, 0, DaiCertainty::High),
        // An empty Reply is of no device, whatever MAC the DUID holds.
        (Some(LOST), 0, DaiCertainty::High),
    ] {
        let mut w = office();
        w.joins(2, &[wired(2, Y)], -300);
        w.server(1, 1, -300);
        for time in (-240..=240).step_by(60) {
            w.same_nics(1, time);
            w.told(1, X, -240, time);
            w.apply_at(&[1], time);
        }
        assert_eq!(w.sure_at(X, 0..=0, 300), Some(DaiCertainty::High));
        if endpoint != 0 {
            w.put_link(1, (endpoint, false, 0));
        }
        // A lease that ends before the time asked about: that is not of its binding.
        let body = o31(DaiDhcpv6Msg::Reply, 1, mac, X, -50);
        w.gives(&with_lifetime(body, 60));
        assert_eq!(
            w.stored_endpoint(X, -50),
            (endpoint != 0).then_some(endpoint)
        );
        let context = format!("{mac:?} {endpoint} {:?}", w.held(X));
        assert_eq!(w.sure_at(X, 0..=0, 300), Some(expected), "{context}");
        if mac.is_some() && endpoint != 2 {
            // Whoever gets the MAC later changes nothing.
            w.applied(A, &lease(LOST, Y, 250, 86_400));
            assert_eq!(w.sure_at(X, 0..=0, 300), Some(expected), "{context}");
        }
    }
}

#[test]
fn the_stored_endpoint_goes_before_any_result_for_a_shared_mac() {
    // Endpoint 1 is the server at X. The result stored for the MAC of the DUID says
    // the opposite of the endpoint stored with it.
    for (choice, endpoint, expected) in [
        (MacChoice::Undecided, 1, DaiCertainty::High),
        (MacChoice::Endpoint(id(2)), 1, DaiCertainty::High),
        (MacChoice::Endpoint(id(1)), 2, DaiCertainty::Low),
    ] {
        let mut w = office();
        w.joins(2, &[wired(2, Y)], -300);
        w.server(1, 1, -300);
        for time in (-240..=240).step_by(60) {
            w.same_nics(1, time);
            w.told(1, X, -240, time);
            w.apply_at(&[1], time);
        }
        w.put_link(1, (endpoint, false, 0));
        let body = with_mac(1, LOST, X, -50);
        w.gives(&with_lifetime(body, 60));
        let (key, mut row) = w
            .rows_of(DAI_EVIDENCE, CUSTOMER)
            .into_iter()
            .map(|(key, value)| (key, deserialize::<EvidenceRow>(&value).unwrap()))
            .find(|(_, row)| row.time() == m(-50))
            .unwrap();
        row.choice = Some(choice);
        w.put(DAI_EVIDENCE, &key, &row);

        assert_eq!(w.sure_at(X, 0..=0, 300), Some(expected), "{choice:?}");
        w.recompute_at(X);
        let bound = w.binding(X, m(-50));
        assert_eq!(Some(bound.device), w.device_of(endpoint), "{choice:?}");
        assert_eq!(bound.evidence_identifier, endpoint_id(endpoint));
        assert_eq!((bound.endpoint, bound.shared_mac), (None, false));
        // So no read marks what goes by the DUID.
        for minutes in [(-50, -50), (-50, -49)] {
            let answer = w.answered(X, minutes, 300);
            assert_eq!(answer.devices, [bound.device], "{choice:?}");
            assert!(!answer.shared_adapter, "{choice:?}");
            let bindings = answer.explanation.unwrap().bindings;
            assert!(!bindings.iter().any(|it| it.shared_adapter), "{choice:?}");
        }
        let marks = w.marks_of(bound.device, X);
        assert!(marks.contains(&(-50, false)), "{choice:?} {marks:?}");
        assert_eq!(w.sure_at(X, 0..=0, 300), Some(expected), "{choice:?}");
    }
}

// ---- Merges, splits, detachments and retention ----

#[test]
fn a_merge_and_a_split_take_the_bindings_along() {
    let (mut w, pc) = linked();
    w.gives(&given(1, V2, 30));
    let theirs = w.joins(2, &[wired(2, Y)], 31);
    merge_in(&w.dai(), theirs, &[pc]).unwrap();
    assert_eq!(w.device_at(V2, 30), Some(theirs));
    w.gives(&given(1, V3, 40));
    assert_eq!(w.device_at(V3, 40), Some(theirs));
    w.keeps(V2);

    // The MAC alone takes nothing, and the endpoint its bindings.
    split_in(&w.dai(), theirs, &[mac_id(1)]).unwrap();
    assert_eq!(w.device_at(V2, 30), Some(theirs));
    let new = split_in(&w.dai(), theirs, &[endpoint_id(1)]).unwrap();
    w.gives(&given(1, V, 50));
    for (addr, time) in [(V2, 30), (V3, 40), (V, 50)] {
        assert_eq!(w.device_at(addr, time), Some(new), "{addr}");
        w.keeps(addr);
    }
}

#[test]
fn a_detachment_ends_the_open_binding_of_the_duid() {
    let (w, pc) = linked();
    w.report(2, own_hw(2), m(12));
    w.put_on(2, pc, m(12));
    // One that ended, and one that is open.
    w.gives(&given(1, V2, 30));
    w.gives(&o31(DaiDhcpv6Msg::Release, 1, None, V2, 50));
    w.gives(&given(1, V3, 40));
    let dai = w.dai();
    let new = dai
        .write(|txn| dai.detach_endpoint(txn, CUSTOMER, pc, id(1), m(90)))
        .unwrap();
    assert_eq!(w.held(V2), [(30, 50, V6, pc)]);
    assert_eq!(w.held(V3), [(40, 90, V6, pc)]);
    w.keeps(V2);
    w.keeps(V3);
    // Later ones go to the device that has the endpoint, and a late one to the other.
    w.gives(&given(1, V3, 100));
    w.arrives(&given(1, V2, 60), 101);
    let held = w.held(V3);
    assert_eq!((held.len(), held[1].0, held[1].3), (2, 100, new));
    assert_eq!(w.device_at(V2, 60), Some(pc));
    w.keeps(V2);
    w.keeps(V3);
}

#[test]
fn retention_keeps_the_earlier_owner_a_linked_reply_binds() {
    let history = 366 * DAY;
    let (w, pc) = linked();
    w.report(2, own_hw(2), m(12));
    w.put_on(2, pc, m(12));
    let dai = w.dai();
    dai.write(|txn| dai.detach_endpoint(txn, CUSTOMER, pc, id(1), m(90)))
        .unwrap();
    // A late Reply that binds it is applied while retention looks for its bindings.
    set_owners_checked_hook(Box::new(|db| {
        let row = DuidRow {
            endpoint: id(1),
            overlaps: false,
            last_used: m(10) + 366 * DAY,
        };
        let dai = open_dai(db);
        let key = [customer_key(CUSTOMER), duid(1)].concat();
        dai.write(|txn| Dai::put_row(txn, &dai.duid_devices, &key, &row))
            .unwrap();
        let body = with_lifetime(given(1, V2, 30), u32::MAX);
        arrive_in(&dai, A, &body, m(100) + 366 * DAY);
    }));
    dai.apply_whole_retention(m(100) + history).unwrap();
    let owners = |w: &World| w.identifier(&endpoint_id(1)).unwrap().earlier_owners;
    assert_eq!(owners(&w).len(), 1);
    assert_eq!(w.binding(V2, m(30)).device, pc);
    w.recompute_at(V2);
    assert_eq!(w.binding(V2, m(30)).device, pc);
    dai.delete_prefix(&dai.bindings, &customer_key(CUSTOMER))
        .unwrap();
    w.retention(m(101) + history);
    assert_eq!(owners(&w), []);
}

#[test]
fn a_link_is_kept_for_the_history_and_a_sign_for_thirty_days() {
    let day = 24 * 60;
    for overlaps in [false, true] {
        let (w, _) = linked();
        w.put_link(1, (1, overlaps, 10));
        let history = m(0) - DaiSettings::default().history_start(m(0));
        w.retention(m(10) + history);
        assert_eq!(w.links().len(), 1);
        w.retention(m(10) + history + 1);
        assert_eq!(w.links().len(), 0, "{overlaps}");
    }
    let w = office();
    w.arrives(&given(1, V, 0), 20);
    w.retention(m(20 + 30 * day));
    assert_eq!(w.count(DAI_LATE_DHCPV6_REPLIES), 1);
    w.retention(m(20 + 30 * day) + 1);
    assert_eq!(w.count(DAI_LATE_DHCPV6_REPLIES), 0);
}

#[test]
fn deleting_a_customer_leaves_none_of_its_links() {
    let families = [DAI_DUID_DEVICES, DAI_LATE_DHCPV6_REPLIES];
    // While its devices are deleted, right before its settings are, and while the rows
    // of its links are.
    for during in ["devices", "settings", "links"] {
        let (mut w, _) = linked();
        w.arrives(&given(2, V2, 20), 40);
        w.told(1, V2, 21, 60);
        let theirs = [customer_key(OTHER), duid(1)].concat();
        let row = DuidRow {
            endpoint: id(THEIRS),
            overlaps: false,
            last_used: m(0),
        };
        w.put(DAI_DUID_DEVICES, &theirs, &row);
        let others = w.rows_of(DAI_DUID_DEVICES, OTHER);
        let race = |db: &rocksdb::OptimisticTransactionDB| {
            let dai = open_dai(db);
            arrive_in(&dai, A, &given(3, V2, 50), m(70));
            arrive_in(
                &dai,
                A,
                &given(1, V2, 55 + 3 * 24 * 60),
                m(80 + 3 * 24 * 60),
            );
            process_in(&dai, &[1], m(80));
        };
        match during {
            "devices" => set_address_read_hook(Box::new(race)),
            "settings" => set_before_commit_hook(Box::new(race)),
            _ => set_prefix_hook(Box::new(move |db, map, step| {
                let ours = std::ptr::eq(map.cf, db.cf_handle(DAI_DUID_DEVICES).unwrap());
                let now = ours && step == PrefixStep::Listed;
                if now {
                    race(db);
                }
                now
            })),
        }
        assert_eq!(w.rows_of(DAI_DUID_DEVICES, CUSTOMER).len(), 1);
        w.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
        for family in families {
            assert_eq!(w.rows_of(family, CUSTOMER), Vec::new(), "{during} {family}");
        }
        assert_eq!(w.rows_of(DAI_DUID_DEVICES, OTHER), others);
        w.forget();
        w.process(&[1], m(100));
        w.arrives(&given(1, V2, 90), 110);
        for family in families {
            assert_eq!(w.rows_of(family, CUSTOMER), Vec::new(), "{during} {family}");
        }
    }
}

#[test]
fn a_backup_keeps_the_links() {
    let (w, _) = linked();
    w.arrives(&given(2, V2, 20), 40);
    let families = [DAI_DUID_DEVICES, DAI_LATE_DHCPV6_REPLIES];
    let World { mut f, .. } = w;
    let before = families.map(|family| f.rows_of(family, CUSTOMER));
    assert!(before.iter().all(|rows| rows.len() == 1));
    let store = Rc::get_mut(&mut f.store).unwrap();
    store.backup(true, 1).unwrap();
    store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    store.restore_from_latest_backup().unwrap();
    assert_eq!(families.map(|family| f.rows_of(family, CUSTOMER)), before);
}

// ---- Races ----

/// Asserts that `during`, committed while `run` is about to commit, has the result of
/// one after the other. The devices are told by the endpoints on them.
fn assert_serial(name: &str, start: impl Fn() -> World, run: fn(&mut World), during: During) {
    let state = |w: &World| {
        let devices = [1, 2].map(|n| w.device_of(n));
        let bound: Vec<_> = [V, V2]
            .iter()
            .flat_map(|addr| w.held(addr))
            .map(|it| (it.0, it.1, it.2, devices.map(|device| device == Some(it.3))))
            .collect();
        let endpoints: Vec<_> = w
            .rows_of(DAI_EVIDENCE, CUSTOMER)
            .into_iter()
            .map(|(_, value)| deserialize::<EvidenceRow>(&value).unwrap().duid_endpoint)
            .collect();
        (w.links(), bound, endpoints)
    };
    let found = ["first", "last", "during"].map(|order| {
        let mut w = start();
        if order == "first" {
            during(&w.dai());
        }
        if order == "during" {
            set_before_commit_hook(Box::new(move |db| during(&open_dai(db))));
            set_before_apply_commit_hook(Box::new(move |db| during(&open_dai(db))));
        }
        run(&mut w);
        // Whichever of the two hooks the write did not run.
        set_before_commit_hook(Box::new(|_| {}));
        set_before_apply_commit_hook(Box::new(|_| {}));
        if order == "last" {
            during(&w.dai());
        }
        state(&w)
    });
    assert!(
        found[2] == found[0] || found[2] == found[1],
        "{name}: {found:#?}"
    );
}

const PROCESS: fn(&mut World) = |w| w.process(&[1], m(10) + APPLY_DELAY);
const NEXT_REPLY: fn(&mut World) = |w| w.gives(&given(1, V2, 30));

const DURING: [(&str, During); 5] = [
    ("reply", |dai| {
        arrive_in(dai, A, &given(1, V2, 20), m(21));
    }),
    ("other endpoint", |dai| {
        process_in(dai, &[2], m(10) + APPLY_DELAY);
    }),
    ("merge", |dai| {
        let [a, b] = [1, 2].map(|n| dai.endpoint_device(CUSTOMER, id(n)).unwrap().unwrap());
        merge_in(dai, b, &[a]).unwrap();
    }),
    ("split", |dai| {
        let device = dai.endpoint_device(CUSTOMER, id(1)).unwrap().unwrap();
        split_in(dai, device, &[endpoint_id(1)]).unwrap();
    }),
    ("detachment", |dai| {
        let device = dai.endpoint_device(CUSTOMER, id(1)).unwrap().unwrap();
        dai.write(|txn| dai.detach_endpoint(txn, CUSTOMER, device, id(1), m(25)))
            .unwrap();
    }),
];

#[test]
fn a_processing_racing_another_write_has_the_result_of_one_after_the_other() {
    let start = || {
        let mut w = office();
        w.pc(1);
        w.pc(2);
        w.gives(&given(1, V, 0));
        w.told(1, V, 5, 40);
        w.told(2, V, 5, 40);
        w
    };
    for (name, during) in DURING {
        assert_serial(name, start, PROCESS, during);
    }
}

#[test]
fn a_reply_racing_another_write_has_the_result_of_one_after_the_other() {
    let process: During = |dai| process_in(dai, &[1], m(10) + APPLY_DELAY);
    for (name, during) in DURING.into_iter().chain([("processing", process)]) {
        for is_linked in [true, false] {
            let start = || {
                let mut w = office();
                w.pc(1);
                w.pc(2);
                w.gives(&given(1, V, 0));
                w.told(1, V, 5, 40);
                w.told(2, V, 5, 40);
                if is_linked {
                    w.put_link(1, (1, false, 0));
                }
                w
            };
            assert_serial(name, start, NEXT_REPLY, during);
        }
    }
}

#[test]
fn a_mac_that_gets_a_device_during_the_processing_links_nothing() {
    let mut w = office();
    w.pc(1);
    w.gives(&with_mac(1, LOST, V, 0));
    w.told(1, V, 5, 40);
    set_before_commit_hook(Box::new(|db| {
        let dai = open_dai(db);
        let row = IdentifierRow {
            device: Some(id(77)),
            last_confirmed: m(20),
            earlier_owners: Vec::new(),
        };
        let key = identifier_key(CUSTOMER, &mac_id(LOST));
        dai.write(|txn| Dai::put_row(txn, &dai.identifiers, &key, &row))
            .unwrap();
    }));
    w.process(&[1], m(30));
    assert_eq!(w.links(), BTreeMap::new());
}

// ---- The switch rule of O20 ----

#[test]
fn an_arp_of_the_earlier_holder_of_a_mac_does_not_count_for_the_new_one() {
    // The MAC 5 changes its holder between its ARPs at 6 and 12, by the detachment of
    // the endpoint that reported it or by evidence aging.
    for aged in [false, true] {
        let mut w = office();
        let day = 24 * 60;
        let old = if aged {
            w.update_settings(|update| update.evidence_aging_secs = 86_400);
            w.applied(A, &lease(5, Y, 8 - day, 60));
            w.owner(5)
        } else {
            let old = w.joins(1, &[wired(5, Y)], -60);
            w.report(2, own_hw(2), m(-50));
            w.put_on(2, old, m(-50));
            old
        };
        // Another device has X, and its endpoint reported it, so that the stored rows
        // decide. No MAC is shared.
        let bound = w.joins(3, &[wired(3, X)], -60);
        w.told(3, X, -20, -20);
        w.apply_at(&[3], -20);
        w.arp(3, X, 0);
        assert_eq!(w.held(X)[1], (0, 60, Kind::ArpPair, bound));
        w.arp(5, X, 6);
        if aged {
            w.applied(A, &lease(5, Y, 9, 60));
        } else {
            let dai = w.dai();
            dai.write(|txn| dai.detach_endpoint(txn, CUSTOMER, old, id(1), m(9)))
                .unwrap();
        }
        let new = w.owner(5);
        assert_ne!(new, old, "{aged}");
        w.arp(5, X, 12);
        assert_eq!(w.device_at(X, 12), Some(bound), "{aged}");
        w.arp(5, X, 17);
        assert_eq!(w.device_at(X, 17), Some(new), "{aged}");
        assert_eq!(w.switched(5, X), [(6, false), (12, false), (17, true)]);
        w.assert_recomputes(X);
        let rows = w.rows_of(DAI_EVIDENCE, CUSTOMER);
        assert!(rows.into_iter().all(|(_, value)| {
            let row: EvidenceRow = deserialize(&value).unwrap();
            !row.has_shared_mac()
        }));
    }
}

#[test]
fn by_the_switch_candidate_an_arp_of_the_earlier_holder_of_a_mac_counts() {
    // Nothing was reported at the address and no MAC is shared, so that the switch
    // candidate decides, which goes by the MAC alone.
    let mut w = office();
    let old = w.joins(1, &[wired(5, Y)], -60);
    w.report(2, own_hw(2), m(-50));
    w.put_on(2, old, m(-50));
    let bound = w.joins(3, &[wired(3, Y)], -60);
    w.arp(3, X, 0);
    w.arp(5, X, 6);
    assert_eq!(w.device_at(X, 6), Some(bound));
    let dai = w.dai();
    dai.write(|txn| dai.detach_endpoint(txn, CUSTOMER, old, id(1), m(9)))
        .unwrap();
    let new = w.owner(5);
    assert_ne!(new, old);
    w.arp(5, X, 12);
    assert_eq!(w.switched(5, X), [(6, false), (12, true)]);
    assert_eq!(w.device_at(X, 12), Some(new));
    w.assert_recomputes(X);
}
