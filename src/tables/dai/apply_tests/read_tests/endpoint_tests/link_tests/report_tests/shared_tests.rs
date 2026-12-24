//! Tests of the evidence whose MAC endpoints of several devices reported, as of a
//! docking station that is passed around: whose it is, what an undecided one makes
//! of the bindings and the answers, and what choosing again changes.

use super::super::super::super::super::super::{
    KeyReader,
    apply::arp::{ARP_DEVICE_CAP, ARP_EXCLUSION_IPS},
    device::{binding_key, evidence_key, identifier_key},
    host_mac::{Adapter, host_mac_key},
    mac_choice::{MacChoice, Subject},
    radius::{RadiusAccountRow, RadiusSession},
};
use super::*;
use crate::{
    DAI_APPLY_DEFAULT_MAX_COUNT, DaiPendingHead, DaiResolveOptions,
    tables::{
        DAI_ACCOUNT_BINDINGS, DAI_ARP_CREATIONS, DAI_DEVICE_ACCOUNTS, DAI_IP_STATE,
        DAI_RADIUS_SESSIONS,
    },
};

/// The number of the MAC of the docking station.
const DOCK: u8 = 10;
/// The addresses of the own adapters of the PCs.
const OWN: [&str; 3] = ["10.0.1.1", "10.0.1.2", "10.0.1.3"];
/// The minutes in 30 days.
const MONTH: i64 = 30 * 24 * 60;

use MacChoice::{NotShared, Undecided};

fn chosen(n: u128) -> MacChoice {
    MacChoice::Endpoint(id(n))
}

/// Applies `body`, seen at minute `time`, by the sensor `sensor`.
fn seen_by(w: &World, sensor: &str, body: &DaiObservationBody, time: i64) {
    w.observed(sensor, body, m(time), m(time));
}

/// Returns an evidence row of each kind that binds, for MAC `mac` at [`X`] at
/// minute `time`, each in a RADIUS session of its own.
fn evidence_of(kind: Kind, mac: u8, time: i64) -> DaiObservationBody {
    match kind {
        Kind::DhcpLease => lease(mac, X, time, 86_400).body(),
        Kind::Dhcpv6Lease => reply(mac, X, time, 86_400),
        Kind::ArpPair => arp(mac, X),
        _ => in_session(
            &format!("s{time}"),
            session(mac, X, time, DaiAcctStatus::Start),
        ),
    }
}

const BINDING_KINDS: [Kind; 4] = [
    Kind::DhcpLease,
    Kind::Dhcpv6Lease,
    Kind::ArpPair,
    Kind::RadiusSession,
];

/// Returns the O27 `body` as one of the session `name`.
fn in_session(name: &str, mut body: DaiObservationBody) -> DaiObservationBody {
    if let DaiObservationBody::RadiusSession { session_id, .. } = &mut body {
        *session_id = name.to_string();
    }
    body
}

/// Returns the O27 `body` without an address.
fn without_address(mut body: DaiObservationBody) -> DaiObservationBody {
    if let DaiObservationBody::RadiusSession { framed_ip, .. } = &mut body {
        *framed_ip = None;
    }
    body
}

impl World {
    /// Makes endpoint `n` a PC with an adapter of its own, the MAC `n`, that also
    /// reported the docking station, from minute `time` on.
    fn docks(&mut self, n: u8, time: i64) -> Uuid {
        let own = OWN[usize::from(n) - 1];
        self.joins(n.into(), &[wired(n, own), wired(DOCK, X)], time)
    }

    /// Returns the minute, the kind and the result of each evidence row at `addr`,
    /// by time.
    fn results(&self, addr: &str) -> Vec<(i64, Kind, Option<MacChoice>)> {
        let mut results: Vec<_> = self
            .rows_of(DAI_EVIDENCE, CUSTOMER)
            .into_iter()
            .filter_map(|(key, value)| {
                let key = decode_evidence_key(&key).unwrap();
                let row: EvidenceRow = deserialize(&value).unwrap();
                (key.ip == ip(addr) && row.exclusion_end.is_none())
                    .then(|| (minute(row.time()), key.kind, row.choice))
            })
            .collect();
        results.sort_by_key(|(time, ..)| *time);
        results
    }

    /// Returns the result of the one evidence row at [`X`] of minute `time`.
    fn result_at(&self, time: i64) -> MacChoice {
        let results = self.results(X);
        let of_time: Vec<_> = results.iter().filter(|(at, ..)| *at == time).collect();
        let [(_, _, Some(choice))] = of_time[..] else {
            panic!("{results:?}");
        };
        *choice
    }

    fn row_at(&self, time: i64) -> BindingRow {
        let start = self
            .held(X)
            .into_iter()
            .find(|(start, end, ..)| (*start..*end).contains(&time))
            .unwrap()
            .0;
        self.binding(X, m(start))
    }

    fn certainty_at(&self, from: i64, to: i64, now: i64) -> Option<DaiCertainty> {
        let item = DaiResolveItem {
            when: DaiResolveWhen::Window {
                from: m(from),
                to: m(to),
            },
            ..at(None, X, 0)
        };
        self.store
            .dai_resolve(CUSTOMER, &[item], DaiResolveOptions::default(), m(now))
            .unwrap()
            .remove(0)
            .unwrap()
            .certainty
    }

    /// Deletes the addresses the endpoints reported, as retention does after 30
    /// days.
    fn forget_addresses(&self) {
        let dai = self.dai();
        dai.delete_prefix(&dai.endpoint_addresses, &customer_key(CUSTOMER))
            .unwrap();
    }

    /// Asserts that a recomputation of `addr` gives the same bindings, also without
    /// the reported addresses and with another PC that had the docking station.
    fn assert_keeps(&mut self, addr: &str) {
        let held = self.held(addr);
        let results = self.results(addr);
        self.recompute_at(addr);
        assert_eq!(self.held(addr), held, "recomputed");
        self.forget_addresses();
        if self.device_of(6).is_none() {
            self.interfaces(6, &[(LAN, lan(6))], m(-2));
            self.alive(6, m(-2));
            self.interfaces(6, &[(LAN, lan(6)), (LAN, lan(DOCK))], m(-1));
        }
        assert!(self.device_of(6).is_some());
        self.recompute_at(addr);
        assert_eq!(self.held(addr), held, "recomputed without the addresses");
        assert_eq!(self.results(addr), results);
    }

    fn accounts_in(&self, family: &str) -> Vec<RadiusAccountRow> {
        self.rows_of(family, CUSTOMER)
            .into_iter()
            .map(|(_, value)| deserialize(&value).unwrap())
            .collect()
    }

    /// Returns the device and the minutes of each device account session, by time.
    fn sessions(&self) -> Vec<(Uuid, i64, i64)> {
        let mut found: Vec<_> = self
            .rows_of(DAI_DEVICE_ACCOUNTS, CUSTOMER)
            .into_iter()
            .map(|(key, value)| {
                let mut reader = KeyReader::new(&key);
                reader.u32().unwrap();
                let device = reader.uuid().unwrap();
                let start = reader.i64().unwrap();
                let row: RadiusAccountRow = deserialize(&value).unwrap();
                assert_eq!(row.device, Some(device));
                (device, minute(start), minute(row.effective_end()))
            })
            .collect();
        found.sort_by_key(|(_, start, _)| *start);
        found
    }
}

/// Returns an office in which the PCs of endpoints 1 and 2, whose devices are
/// returned, both had the docking station for long. The first one holds its MAC.
fn dock() -> (World, [Uuid; 2]) {
    let mut w = office();
    let devices = [w.docks(1, -300), w.docks(2, -290)];
    // The first one reports on, and so was not replaced by the second.
    w.alive(1, m(-280));
    assert_ne!(devices[0], devices[1]);
    assert_eq!(w.holder(&mac_id(DOCK)), Some(devices[0]));
    (w, devices)
}

/// Returns a [`dock`] in which both PCs report [`X`] from minute -200 to 200, one
/// of them elsewhere, so that evidence there cannot be decided.
fn undecidable() -> (World, [Uuid; 2]) {
    let (w, devices) = dock();
    w.told(1, X, -200, 200);
    w.told(2, X, -200, 200);
    (w, devices)
}

/// Stores that endpoints 1 and 2 reported the docking station.
fn put_dock_macs(dai: &Dai<'_>) {
    let row = HostMacRow {
        first: m(-300),
        last: m(-300),
        adapter: Adapter::Ethernet,
    };
    dai.write(|txn| {
        for n in [1, 2] {
            let key = host_mac_key(CUSTOMER, &mac_id(DOCK).value, id(n));
            Dai::put_row(txn, &dai.host_macs, &key, &row)?;
        }
        Ok(())
    })
    .unwrap();
}

// ---- The next PC on a docking station ----

#[test]
fn the_next_pc_on_a_docking_station_has_its_address_from_the_lease_on() {
    for (late_report, late_table) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut w = office();
        let a = w.docks(1, -300);
        // B never had the station before.
        let b = w.joins(2, &[wired(2, OWN[1])], -290);
        w.alive(1, m(-280));
        w.applied(A, &lease(DOCK, X, -100, 86_400));
        w.reports(1, X, -100, -5);
        w.told(1, X, -100, -2);
        let report = |w: &World| w.told(2, X, 3, 8);
        let table = |w: &World| w.nics(2, &[wired(2, OWN[1]), wired(DOCK, X)], 4);
        if !late_report {
            report(&w);
        }
        if !late_table {
            table(&w);
        }
        w.process(&[1, 2], m(5));
        w.applied(A, &lease(DOCK, X, 1, 86_400));
        if late_report {
            report(&w);
        }
        if late_table {
            table(&w);
        }
        w.process(&[1, 2], m(9));
        let context = format!("{late_report} {late_table}");
        assert_eq!(w.result_at(1), chosen(2), "{context}");
        let held = w.held(X);
        assert_eq!(held.len(), 2, "{context} {held:?}");
        assert_eq!((held[0].0, held[0].1, held[0].3), (-100, 1, a), "{context}");
        assert_eq!((held[1].0, held[1].3), (1, b), "{context}");
        // The MAC stays where it is, and the binding is found by it.
        assert_eq!(w.holder(&mac_id(DOCK)), Some(a));
        let row = w.binding(X, m(1));
        assert_eq!(row.evidence_identifier, mac_id(DOCK));
        assert_eq!((row.endpoint, row.shared_mac), (Some(id(2)), false));
        assert_eq!(w.certainty_at(-90, 0, 20), Some(DaiCertainty::High));
        assert_eq!(w.certainty_at(1, 8, 20), Some(DaiCertainty::High));
        w.process(&[1, 2, 3, 4, 5, 6], m(9));
        w.assert_replays_write_nothing(m(9));
        // B's reports go on with the binding, and none of them is counted unused.
        w.reports_since(2, X, 3, 10, 60);
        assert_eq!((w.device_at(X, 60), w.unused()), (Some(b), 0));
        w.assert_keeps(X);
    }
}

#[test]
fn a_mac_of_one_device_stays_with_its_holder() {
    // A printer, whose MAC and address the endpoint claims.
    let mut w = office();
    w.applied(A, &lease(20, X, -100, 86_400));
    let printer = w.owner(20);
    let pc = w.joins(1, &[wired(1, OWN[0])], -95);
    w.nics(1, &[wired(1, OWN[0]), wired(20, X)], -90);
    assert_ne!(pc, printer);
    w.told(1, X, -90, 100);
    for (nth, kind) in (0..).zip(BINDING_KINDS) {
        let time = 6 * nth;
        seen_by(&w, A, &evidence_of(kind, 20, time), time);
        w.process(&[1], m(time + 5));
        assert_eq!(w.result_at(time), NotShared, "{kind:?}");
        assert_eq!(w.device_at(X, time), Some(printer), "{kind:?}");
        assert_eq!(w.row_at(time).endpoint, None);
    }
    w.recompute_at(X);
    assert!(w.held(X).iter().all(|(.., device)| *device == printer));

    // A MAC an operator split off, also with a second endpoint of the device.
    drop(w);
    let mut w = office();
    let pc = w.docks(1, -300);
    w.report(2, own_hw(2), m(-290));
    w.put_on(2, pc, m(-290));
    w.nics(2, &[wired(DOCK, X)], -290);
    let other = split_in(&w.dai(), pc, &[mac_id(DOCK)]).unwrap();
    w.told(1, X, -200, 100);
    w.told(2, X, -200, 100);
    w.applied(A, &lease(DOCK, X, 0, 86_400));
    w.process(&[1, 2], m(5));
    assert_eq!(w.result_at(0), NotShared);
    assert_eq!(w.device_at(X, 0), Some(other));
}

#[test]
fn a_pc_plugged_in_for_the_first_time_the_next_day_is_one_device() {
    let mut w = office();
    let day = 24 * 60;
    let radio = Nic {
        kind: WLAN,
        ..wired(1, OWN[0])
    };
    let pc = w.joins(1, &[radio], 0);
    w.told(1, OWN[0], 0, day - 10);
    // The lease comes before the table with the new adapter.
    w.applied(A, &lease(5, X, day, 86_400));
    let wired_device = w.owner(5);
    assert_ne!(wired_device, pc);
    w.told(1, X, day + 2, day + 7);
    w.nics(1, &[radio, wired(5, X)], day + 5);
    w.report(1, own_hw(1), m(day + 7));
    w.process(&[1], m(day + 8));
    assert_eq!(w.result_at(day), NotShared);
    assert_eq!(w.device_at(X, day), Some(wired_device));
    assert_eq!(w.merge(10, m(day + 9)), (1, 0));
    let device = w.device_of(1).unwrap();
    assert_eq!(w.owner(5), device);
    assert_eq!(w.device_at(X, day), Some(device));
    w.recompute_at(X);
    assert_eq!(w.device_at(X, day), Some(device));
}

// ---- Shared or not ----

/// Returns the result an ACK of the docking station at [`X`] at `time` gets.
fn choice_of(w: &World, time: i64) -> MacChoice {
    let dai = w.dai();
    let body = lease(DOCK, X, 0, 300).body();
    let subject = Subject {
        time,
        ..Subject::of(&body, 0).unwrap()
    };
    dai.write(|txn| dai.choose_endpoint(txn, CUSTOMER, &subject))
        .unwrap()
}

#[test]
fn a_mac_is_shared_from_an_hour_before_the_first_table_to_thirty_days_after_the_last() {
    let mut w = office();
    w.docks(1, -300);
    w.docks(2, 0);
    // The first one has its table confirmed, the second does not.
    w.same_nics(1, MONTH);
    w.told(1, X, -300, 2 * MONTH);
    for (time, expected) in [
        (m(-60) - 1, NotShared),
        (m(-60), chosen(1)),
        (m(0), chosen(1)),
        (m(MONTH), chosen(1)),
        (m(MONTH) + 1, NotShared),
    ] {
        assert_eq!(choice_of(&w, time), expected, "{}", (time - NOON) / MINUTE);
    }
}

#[test]
fn a_mac_is_shared_by_devices_and_not_by_endpoints() {
    // Two endpoints on one device, as of a reinstalled PC.
    let mut w = office();
    let a = w.docks(1, -300);
    w.report(2, own_hw(1), m(-200));
    w.nics(2, &[wired(DOCK, X)], -200);
    w.process(&[2], m(-200));
    assert_eq!(w.device_of(2), Some(a));
    w.told(2, X, -200, 100);
    assert_eq!(choice_of(&w, m(0)), NotShared);

    // One without a device does not count until it has one, which it then had
    // before too.
    w.nics(3, &[wired(DOCK, X)], -100);
    assert_eq!(w.device_of(3), None);
    assert_eq!(choice_of(&w, m(0)), NotShared);
    w.alive(3, m(-90));
    assert!(w.device_of(3).is_some());
    assert_eq!(choice_of(&w, m(0)), chosen(2));
    // Evidence of before the detachment is of the device then.
    let dai = w.dai();
    dai.write(|txn| dai.detach_endpoint(txn, CUSTOMER, a, id(2), m(10)))
        .unwrap();
    w.told(1, X, -200, 100);
    assert_eq!(choice_of(&w, m(9)), chosen(1), "as one with endpoint 2");
    assert_eq!(choice_of(&w, m(10)), Undecided);
    // Devices merged since share nothing.
    let [b, c] = [2, 3].map(|n| w.device_of(n).unwrap());
    w.store
        .merge_dai_devices(CUSTOMER, a, &[b, c], &DaiDeviceContextEdit::default())
        .unwrap();
    assert_eq!(choice_of(&w, m(10)), NotShared);
}

#[test]
fn an_endpoint_without_a_device_or_with_a_duplicated_key_is_not_chosen() {
    let (mut w, _) = dock();
    w.nics(3, &[wired(DOCK, X)], -100);
    w.told(3, X, -10, 10);
    assert_eq!(
        choice_of(&w, m(0)),
        Undecided,
        "the only one is on no device"
    );
    w.told(1, X, -10, 10);
    assert_eq!(choice_of(&w, m(0)), Undecided, "it counts as another one");
    w.alive(3, m(20));
    w.forget_addresses();
    w.told(1, X, -10, 10);
    assert_eq!(choice_of(&w, m(0)), chosen(1));

    // Until the end of the mark, itself excluded.
    w.store
        .record_dai_duplicate_key(id(1), m(0) - DAY, m(0) - DAY)
        .unwrap();
    assert_eq!(choice_of(&w, m(0) - 1), Undecided);
    assert_eq!(choice_of(&w, m(0)), chosen(1));
}

/// An endpoint and the first and last minute it reported an address.
type Told = (u128, i64, i64);

#[test]
fn the_periods_of_the_address_choose_the_endpoint() {
    let cases: [(&[Told], MacChoice); 13] = [
        (&[], Undecided),
        (&[(1, -5, 5)], chosen(1)),
        // Ten minutes on both sides.
        (&[(1, -50, -10)], chosen(1)),
        (&[(1, -50, -11)], Undecided),
        (&[(1, 10, 50)], chosen(1)),
        (&[(1, 11, 50)], Undecided),
        // The one with a period that contains the time, and not of two.
        (&[(1, -50, -2), (2, -1, 5)], chosen(2)),
        (&[(1, -5, 5), (2, 1, 5)], chosen(1)),
        (&[(1, -5, 0), (2, 0, 5)], Undecided),
        // None contains it: the next one, and not of two at once.
        (&[(1, -50, -2), (2, 2, 5)], chosen(2)),
        (&[(1, 3, 9), (2, 2, 5)], chosen(2)),
        (&[(1, 2, 9), (2, 2, 5)], Undecided),
        (&[(1, -50, -2), (2, -40, -3)], Undecided),
    ];
    let (w, _) = dock();
    for (periods, expected) in cases {
        w.forget_addresses();
        for &(n, first, last) in periods {
            w.told(n, X, first, last);
            // Another address tells nothing.
            w.told(3 - n, Y, -5, 5);
        }
        assert_eq!(choice_of(&w, m(0)), expected, "{periods:?}");
    }
}

// ---- Undecided evidence ----

#[test]
fn undecided_evidence_makes_its_own_time_uncertain_and_no_other() {
    for kind in BINDING_KINDS {
        let (mut w, [a, _]) = dock();
        // Decided at minute 0 and 60, and not at 30.
        w.told(1, X, -200, 200);
        w.told(2, X, 25, 35);
        for time in [0, 30, 60] {
            seen_by(&w, A, &evidence_of(kind, DOCK, time), time);
        }
        let results: Vec<_> = [0, 30, 60].map(|time| w.result_at(time)).into();
        assert_eq!(results, [chosen(1), Undecided, chosen(1)], "{kind:?}");
        let held = w.held(X);
        let spans: Vec<_> = held.iter().map(|it| (it.0, it.3)).collect();
        assert_eq!(spans, [(0, a), (30, a), (60, a)], "{kind:?}");
        let marks: Vec<_> = held
            .iter()
            .map(|(start, ..)| w.binding(X, m(*start)).shared_mac)
            .collect();
        assert_eq!(marks, [false, true, false]);
        let low = Some(DaiCertainty::Low);
        let decided = if kind == Kind::ArpPair {
            low
        } else {
            Some(DaiCertainty::High)
        };
        assert_eq!(w.certainty_at(5, 5, 90), decided, "{kind:?}");
        assert_eq!(w.certainty_at(5, 29, 90), decided, "{kind:?}");
        assert_eq!(w.certainty_at(30, 30, 90), low, "{kind:?}");
        assert_eq!(w.certainty_at(59, 59, 90), low, "{kind:?}");
        assert_eq!(w.certainty_at(5, 65, 90), low, "{kind:?}");
        assert_eq!(w.certainty_at(60, 60, 90), decided, "{kind:?}");
        // A second undecided one extends a marked binding, but for an O27 of
        // another session.
        if kind != Kind::RadiusSession {
            w.told(2, X, 62, 80);
            seen_by(&w, A, &evidence_of(kind, DOCK, 65), 65);
            seen_by(&w, A, &evidence_of(kind, DOCK, 70), 70);
            assert_eq!(w.held(X).len(), 4, "{kind:?}");
            assert_eq!(w.binding(X, m(65)).last_strong, m(70), "{kind:?}");
        }
        w.assert_keeps(X);
    }
}

#[test]
fn a_session_that_becomes_undecided_opens_a_binding_of_its_own() {
    let (mut w, [a, _]) = dock();
    w.told(1, X, -200, 200);
    w.told(2, X, 25, 35);
    for (time, status) in [
        (0, DaiAcctStatus::Start),
        (10, DaiAcctStatus::Interim),
        (30, DaiAcctStatus::Interim),
        (33, DaiAcctStatus::Interim),
        (50, DaiAcctStatus::Interim),
        (70, DaiAcctStatus::Stop),
    ] {
        seen_by(&w, A, &session(DOCK, X, time, status), time);
    }
    let held = w.held(X);
    let spans: Vec<_> = held.iter().map(|it| (it.0, it.1, it.3)).collect();
    assert_eq!(spans, [(0, 30, a), (30, 50, a), (50, 70, a)]);
    assert!(w.binding(X, m(30)).shared_mac && !w.binding(X, m(50)).shared_mac);
    // The account used one device all the time.
    assert_eq!(w.sessions(), [(a, 0, 70)]);
    w.assert_keeps(X);
    assert_eq!(w.sessions(), [(a, 0, 70)]);
}

#[test]
fn a_binding_that_evidence_leaves_alone_stays_whatever_is_marked() {
    // An O20 at the device's own strong binding, and an O27 at its O1 binding.
    let (mut w, [a, _]) = dock();
    w.told(1, X, -200, 200);
    w.told(2, X, 25, 35);
    w.applied(A, &lease(DOCK, X, 0, 86_400));
    w.arp(DOCK, X, 30);
    seen_by(&w, A, &session(DOCK, X, 32, DaiAcctStatus::Start), 32);
    assert_eq!((w.result_at(30), w.result_at(32)), (Undecided, Undecided));
    let held = w.held(X);
    assert_eq!((held.len(), held[0].0, held[0].3), (1, 0, a));
    assert_eq!(w.certainty_at(0, 60, 90), Some(DaiCertainty::High));
    w.assert_keeps(X);
}

#[test]
fn a_report_extends_a_marked_binding_which_stays_marked() {
    let (mut w, [a, _]) = undecidable();
    w.applied(A, &lease(DOCK, X, 0, 3600));
    assert_eq!(w.held(X), [(0, 120, Kind::DhcpLease, a)]);
    w.same_nics(1, 30);
    w.apply_at(&[1], 40);
    assert_eq!(w.held(X), [(0, 160, Kind::DhcpLease, a)]);
    assert!(w.binding(X, m(0)).shared_mac);
    // Also one a machine account extends.
    w.observed(A, &verified(X, "pc1$"), m(50), m(50));
    assert_eq!(w.held(X), [(0, 170, Kind::DhcpLease, a)]);
    assert!(w.binding(X, m(0)).shared_mac);
    assert_eq!(w.certainty_at(20, 20, 60), Some(DaiCertainty::Low));
    w.recompute_at(X);
    assert!(w.binding(X, m(0)).shared_mac);
}

#[test]
fn undecided_evidence_makes_a_static_address_uncertain() {
    // A server that reports X, and an ARP of the docking station there that a
    // recomputation binds to nothing.
    let high = Some(DaiCertainty::High);
    let low = Some(DaiCertainty::Low);
    // Endpoint 3 has the MAC of the evidence too, and reports X or not, also with
    // another PC that has it.
    for (mac, reporting, expected) in [
        (3, &[][..], high),
        (DOCK, &[3][..], high),
        (DOCK, &[1][..], low),
        (DOCK, &[1, 3][..], low),
        (DOCK, &[][..], low),
    ] {
        let mut w = office();
        w.docks(1, -300);
        w.os_table(3, "member_server", "corp.example", "srv", m(-280));
        let server = w.joins(3, &[fixed(3, X), wired(DOCK, OWN[2])], -280);
        for time in (-240..=240).step_by(60) {
            w.same_nics(3, time);
            w.told(3, X, -240, time);
            w.apply_at(&[3], time);
        }
        assert_eq!(w.certainty_at(0, 0, 250), high);
        w.forget_addresses();
        for &n in reporting {
            w.told(n, X, -240, 240);
        }
        w.arp(mac, X, 5);
        assert_eq!(w.device_at(X, 0), Some(server));
        let context = format!("{mac} {reporting:?} {:?}", w.results(X));
        assert_eq!(w.certainty_at(0, 0, 250), expected, "{context}");
    }
}

#[test]
fn undecided_evidence_of_a_mac_the_server_holds_makes_its_address_uncertain() {
    for (reporting, expected) in [(Some(3), DaiCertainty::High), (None, DaiCertainty::Low)] {
        let mut w = office();
        w.os_table(3, "member_server", "corp.example", "srv", m(-300));
        let server = w.joins(3, &[fixed(3, X), wired(DOCK, OWN[2])], -300);
        w.docks(1, -290);
        for time in (-240..=240).step_by(60) {
            w.same_nics(3, time);
            w.told(3, X, -240, time);
            w.apply_at(&[3], time);
        }
        assert_eq!(w.holder(&mac_id(DOCK)), Some(server));
        w.forget_addresses();
        if let Some(n) = reporting {
            w.told(n, X, -240, 240);
        }
        // It binds nothing, and so marks no binding.
        let inform = Lease {
            msg: DaiDhcpMsg::InformAck,
            ..lease(DOCK, X, 5, 300)
        };
        w.applied(A, &inform);
        assert_eq!(w.result_at(5), reporting.map_or(Undecided, chosen));
        let row = w.row_at(5);
        assert_eq!((row.device, row.shared_mac), (server, false));
        assert_eq!(w.certainty_at(0, 0, 250), Some(expected));
    }
}

// ---- Each kind ----

#[test]
fn a_release_and_an_inform_find_the_binding_by_its_mac() {
    let (mut w, [a, b]) = dock();
    w.told(2, X, -50, 60);
    w.applied(A, &lease(DOCK, X, 0, 86_400));
    assert_eq!(w.held(X)[0].3, b);
    // The name an INFORM ACK gives is of the PC that is using the MAC.
    let inform = Lease {
        msg: DaiDhcpMsg::InformAck,
        hostname: Some("pc-b"),
        ..lease(DOCK, X, 10, 86_400)
    };
    w.applied(A, &inform);
    assert_eq!(w.result_at(10), chosen(2));
    assert_eq!(w.device(b).representative_name(), Some("pc-b"));
    assert_eq!(w.device(a).representative_name(), None);
    assert_eq!(w.device(b).last_seen, Some(m(10)));
    // A's own, while the binding of its MAC is B's.
    w.forget_addresses();
    w.told(1, X, 15, 60);
    let inform = Lease {
        hostname: Some("pc-a"),
        time: m(20),
        ..inform
    };
    w.applied(A, &inform);
    assert_eq!(w.result_at(20), chosen(1));
    assert_eq!(w.device(a).representative_name(), Some("pc-a"));
    assert_eq!(w.held(X).len(), 1);
    // Whose the RELEASE is does not matter.
    let release = Lease {
        msg: DaiDhcpMsg::Release,
        ..lease(DOCK, X, 30, 86_400)
    };
    w.applied(A, &release);
    assert_eq!(w.result_at(30), chosen(1));
    assert_eq!(w.held(X), [(0, 30, Kind::DhcpLease, b)]);
    w.assert_keeps(X);
}

#[test]
fn a_lease_touches_and_names_the_pc_that_is_using_the_mac() {
    let (w, [a, b]) = dock();
    w.told(2, X, -50, 60);
    let before = w.device(a).last_seen;
    let named = Lease {
        hostname: Some("pc-b"),
        ..lease(DOCK, X, 0, 86_400)
    };
    w.applied(A, &named);
    assert_eq!(w.device(b).representative_name(), Some("pc-b"));
    assert_eq!(w.device(b).last_seen, Some(m(0)));
    assert_eq!(w.device(a).last_seen, before);
    assert_eq!(w.device(a).representative_name(), None);
    // The MAC was confirmed, and stays with its holder.
    let held = w.identifier(&mac_id(DOCK)).unwrap();
    assert_eq!((held.device, held.last_confirmed), (Some(a), m(0)));
}

#[test]
fn the_same_observation_from_a_second_sensor_keeps_its_result() {
    for kind in BINDING_KINDS {
        let (w, [_, b]) = dock();
        w.told(2, X, -50, 60);
        let body = evidence_of(kind, DOCK, 0);
        seen_by(&w, A, &body, 0);
        let held = w.held(X);
        assert_eq!((w.result_at(0), held[0].3), (chosen(2), b), "{kind:?}");
        // By what is reported now it would be undecided.
        w.told(1, X, -50, 60);
        seen_by(&w, B, &body, 0);
        assert_eq!((w.result_at(0), w.held(X)), (chosen(2), held), "{kind:?}");
        // Seen longer, an O20 extends the binding of the same device.
        if kind == Kind::ArpPair {
            w.observed(B, &body, m(0), m(3));
            assert_eq!(w.held(X), [(0, 63, kind, b)]);
            assert_eq!(w.results(X), [(0, kind, Some(chosen(2)))]);
        }
    }
}

#[test]
fn an_o31_without_a_mac_or_of_a_prefix_has_no_result() {
    let (w, [a, b]) = dock();
    w.told(2, X, -50, 60);
    let mut anonymous = reply(DOCK, X, 0, 3600);
    if let DaiObservationBody::Dhcpv6Lease { duid_mac, .. } = &mut anonymous {
        *duid_mac = None;
    }
    seen_by(&w, A, &anonymous, 0);
    assert_eq!(w.results(X), [(0, Kind::Dhcpv6Lease, None)]);
    assert_eq!(w.held(X), []);
    // A prefix is no address: it goes to the holder of the MAC.
    let mut delegated = reply(DOCK, X, 5, 3600);
    if let DaiObservationBody::Dhcpv6Lease { prefix_len, .. } = &mut delegated {
        *prefix_len = Some(56);
    }
    seen_by(&w, A, &delegated, 5);
    assert_eq!(w.device(a).last_seen, Some(m(5)));
    // One whose MAC nobody holds is of the PC using it all the same.
    let dai = w.dai();
    let key = identifier_key(CUSTOMER, &mac_id(DOCK));
    dai.write(|txn| Dai::delete_row(txn, &dai.identifiers, &key))
        .unwrap();
    seen_by(&w, A, &reply(DOCK, X, 10, 3600), 10);
    assert_eq!(w.held(X), [(10, 130, Kind::Dhcpv6Lease, b)]);
    w.recompute_at(X);
    assert_eq!(w.held(X), [(10, 130, Kind::Dhcpv6Lease, b)]);
}

#[test]
fn an_excluded_arp_of_a_shared_mac_binds_nothing() {
    let (w, [_, b]) = dock();
    w.told(2, X, -50, 60);
    w.arp(DOCK, X, 0);
    assert_eq!(w.held(X), [(0, 60, Kind::ArpPair, b)]);
    // The one that crosses the threshold ends the binding, which is not of a
    // device that ever held the MAC.
    for nth in 1..ARP_EXCLUSION_IPS {
        w.arp(DOCK, &format!("10.0.3.{nth}"), 5);
    }
    assert_eq!(w.held(X), [(0, 5, Kind::ArpPair, b)]);
    w.arp(DOCK, X, 10);
    assert_eq!(w.result_at(10), chosen(2));
    assert_eq!(w.held(X), [(0, 5, Kind::ArpPair, b)]);
    w.recompute_at(X);
    assert_eq!(w.held(X), [(0, 5, Kind::ArpPair, b)]);
}

#[test]
fn a_capped_arp_of_a_shared_mac_nobody_holds_binds_nothing() {
    for (created, binds) in [(ARP_DEVICE_CAP - 1, true), (ARP_DEVICE_CAP, false)] {
        let (w, [_, b]) = dock();
        w.told(2, X, -50, 60);
        // An ARP of a new MAC counts the first device created in this hour.
        w.arp(77, Y, -20);
        let dai = w.dai();
        let [(key, value)] = &w.rows_of(DAI_ARP_CREATIONS, CUSTOMER)[..] else {
            panic!("one hour has a count");
        };
        assert_eq!(deserialize::<u32>(value).unwrap(), 1);
        w.put(DAI_ARP_CREATIONS, key, &created);
        let mac = identifier_key(CUSTOMER, &mac_id(DOCK));
        dai.write(|txn| Dai::delete_row(txn, &dai.identifiers, &mac))
            .unwrap();
        w.arp(DOCK, X, 0);
        // It has its result all the same.
        assert_eq!(w.result_at(0), chosen(2));
        let expected = binds.then_some((0, 60, Kind::ArpPair, b));
        assert_eq!(w.held(X), Vec::from_iter(expected));
        assert_eq!(w.holder(&mac_id(DOCK)).is_some(), binds);
        w.recompute_at(X);
        assert_eq!(w.held(X), Vec::from_iter(expected));
    }
}

// ---- O27 sessions ----

#[test]
fn a_record_without_an_address_follows_one_of_its_session() {
    // The minutes of the records with and without an address, before and after the
    // address was B's, and a Stop with and without one.
    for stop_has_address in [true, false] {
        let (mut w, [a, b]) = dock();
        w.told(2, X, -5, 60);
        let record = |time, status| session(DOCK, X, time, status);
        let start = without_address(record(0, DaiAcctStatus::Start));
        seen_by(&w, A, &start, 0);
        // Without any other it is of the holder.
        assert_eq!(w.sessions(), [(a, 0, 60)]);
        assert_eq!(w.held(X), []);
        // The first later one with an address counts, else the latest earlier.
        seen_by(&w, A, &record(5, DaiAcctStatus::Interim), 5);
        assert_eq!(w.sessions(), [(b, 0, 65)]);
        assert_eq!(w.held(X), [(5, 65, Kind::RadiusSession, b)]);
        let between = without_address(record(8, DaiAcctStatus::Interim));
        seen_by(&w, A, &between, 8);
        assert_eq!(w.held(X), [(5, 8, Kind::RadiusSession, b)]);
        assert_eq!(w.sessions(), [(b, 0, 68)]);
        seen_by(&w, A, &record(10, DaiAcctStatus::Interim), 10);
        let mut stop = record(20, DaiAcctStatus::Stop);
        if !stop_has_address {
            stop = without_address(stop);
        }
        seen_by(&w, A, &stop, 20);
        let held = w.held(X);
        let spans: Vec<_> = held.iter().map(|it| (it.0, it.1, it.3)).collect();
        assert_eq!(spans, [(5, 8, b), (10, 20, b)]);
        assert_eq!(w.sessions(), [(b, 0, 20)]);
        let results: Vec<_> = w.results(X).into_iter().map(|it| it.2).collect();
        let last = stop_has_address.then_some(chosen(2));
        assert_eq!(
            results,
            [None, Some(chosen(2)), None, Some(chosen(2)), last]
        );
        assert_eq!(w.device(b).last_seen, Some(m(20)));
        w.assert_keeps(X);
        assert_eq!(w.sessions(), [(b, 0, 20)]);
        // None of them shows another device at the address.
        let accounts = w.accounts_in(DAI_ACCOUNT_BINDINGS);
        assert!(accounts.iter().all(|row| row.device == Some(b)));
    }
}

#[test]
fn a_vpn_session_is_of_no_device() {
    let (mut w, _) = dock();
    w.told(2, X, -5, 60);
    let mut vpn = session(DOCK, X, 0, DaiAcctStatus::Start);
    if let DaiObservationBody::RadiusSession { nas_port_type, .. } = &mut vpn {
        *nas_port_type = 5;
    }
    seen_by(&w, A, &vpn, 0);
    w.process(&[1, 2], m(5));
    assert_eq!(w.results(X), [(0, Kind::RadiusSession, None)]);
    assert!(w.held(X).iter().all(|(_, _, kind, _)| *kind == SELF));
    assert_eq!(w.sessions(), []);
    assert_eq!(w.accounts_in(DAI_ACCOUNT_BINDINGS).len(), 1);
}

#[test]
fn a_late_report_moves_a_session_with_two_addresses_and_its_accounts() {
    let (mut w, [a, b]) = dock();
    w.told(1, X, -60, -5);
    w.told(1, Y, -60, -5);
    let start = session(DOCK, X, 0, DaiAcctStatus::Start);
    seen_by(&w, A, &start, 0);
    let moved = session(DOCK, Y, 4, DaiAcctStatus::Interim);
    seen_by(&w, A, &moved, 4);
    let stop = without_address(session(DOCK, X, 20, DaiAcctStatus::Stop));
    seen_by(&w, A, &stop, 20);
    assert_eq!(w.held(X), [(0, 4, Kind::RadiusSession, a)]);
    assert_eq!(w.held(Y), [(4, 20, Kind::RadiusSession, a)]);
    assert_eq!(w.sessions(), [(a, 0, 20)]);
    // B reported X only: the record at Y stays A's, with the Stop.
    w.told(2, X, 2, 10);
    w.process(&[1, 2], m(25));
    assert_eq!(w.held(X), [(0, 4, Kind::RadiusSession, b)]);
    assert_eq!(w.held(Y), [(4, 20, Kind::RadiusSession, a)]);
    assert_eq!(w.sessions(), [(b, 0, 4), (a, 4, 20)]);
    w.told(2, Y, 5, 10);
    w.process(&[1, 2], m(26));
    assert_eq!(w.held(X), [(0, 4, Kind::RadiusSession, b)]);
    assert_eq!(w.held(Y), [(4, 20, Kind::RadiusSession, b)]);
    assert_eq!(w.sessions(), [(b, 0, 20)]);
    // Every copy of a record has its result, that of the session included.
    for addr in [X, Y] {
        let results: Vec<_> = w.results(addr).into_iter().map(|it| it.2).collect();
        assert_eq!(results, [Some(chosen(2)), Some(chosen(2)), None]);
    }
    for (_, value) in w.rows_of(DAI_RADIUS_SESSIONS, CUSTOMER) {
        let row: RadiusSession = deserialize(&value).unwrap();
        assert_eq!(row.choices(), [Some(chosen(2)); 3]);
    }
    w.assert_keeps(X);
    w.assert_keeps(Y);
    assert_eq!(w.sessions(), [(b, 0, 20)]);
}

#[test]
fn a_record_is_chosen_again_if_only_another_address_of_its_session_was_reported() {
    for empty in [false, true] {
        let mut w = office();
        let a = w.docks(1, -300);
        // B never had the station before.
        let b = w.joins(2, &[wired(2, OWN[1])], -290);
        w.alive(1, m(-280));
        w.process(&[1, 2], m(-1));
        seen_by(&w, A, &session(DOCK, X, 0, DaiAcctStatus::Start), 0);
        seen_by(&w, A, &session(DOCK, Y, 4, DaiAcctStatus::Interim), 4);
        assert_eq!(w.held(X), [(0, 4, Kind::RadiusSession, a)]);
        assert_eq!(w.certainty_at(1, 3, 9), Some(DaiCertainty::High));
        // Its report of Y and its table arrive, and nothing tells who had X.
        w.told(2, Y, 5, 8);
        w.nics(2, &[wired(2, OWN[1]), wired(DOCK, Y)], 6);
        if empty {
            w.times = DaiEndpointReportTimes::default();
        }
        w.process(&[1, 2], m(9));
        // Every copy of each record has the result for the record's own address.
        let expected = [Some(Undecided), Some(chosen(2))];
        for addr in [X, Y] {
            let results: Vec<_> = w.results(addr).into_iter().map(|it| it.2).collect();
            assert_eq!(results, expected, "{addr} {empty}");
        }
        for (_, value) in w.rows_of(DAI_RADIUS_SESSIONS, CUSTOMER) {
            let row: RadiusSession = deserialize(&value).unwrap();
            assert_eq!(row.choices(), expected, "{empty}");
        }
        assert_eq!(w.held(X), [(0, 4, Kind::RadiusSession, a)]);
        assert!(w.row_at(0).shared_mac);
        assert_eq!(w.certainty_at(1, 3, 9), Some(DaiCertainty::Low));
        assert_eq!(w.device_at(Y, 4), Some(b));
        let written = w.written();
        w.process(&[1, 2], m(9));
        w.times = DaiEndpointReportTimes::default();
        w.process(&[1, 2], m(9));
        assert_eq!(w.written(), written, "{empty}");
        w.assert_keeps(X);
        w.assert_keeps(Y);
    }
}

// ---- O20 ----

#[test]
fn the_next_pc_has_an_arp_address_with_its_second_slot() {
    for late in [false, true] {
        for own_arp in [None, Some(-3)] {
            let (mut w, [a, b]) = dock();
            w.told(1, X, -60, -2);
            w.arp(DOCK, X, -40);
            w.arp(DOCK, X, -20);
            if let Some(time) = own_arp {
                w.arp(DOCK, X, time);
            }
            assert_eq!(w.held(X)[0].3, a);
            if !late {
                w.told(2, X, 3, 20);
            }
            // Two sightings of B in one slot, and one in the next.
            w.arp(DOCK, X, 1);
            w.observed(A, &arp_in(DOCK, X, Some(7)), m(4), m(4));
            w.arp(DOCK, X, 6);
            if late {
                w.told(2, X, 3, 20);
                w.process(&[1, 2], m(8));
            }
            let context = format!("{late} {own_arp:?}");
            assert_eq!(w.result_at(1), chosen(2), "{context}");
            let held = w.held(X);
            assert_eq!(
                held,
                [(-40, 6, Kind::ArpPair, a), (6, 66, Kind::ArpPair, b)],
                "{context}"
            );
            let switched = w.switched(DOCK, X);
            assert_eq!(switched.last(), Some(&(6, true)), "{context}");
            assert!(switched[..switched.len() - 1].iter().all(|it| !it.1));
            w.assert_keeps(X);
            // What was recorded counts once retention deleted the evidence that has
            // the rows decide.
            assert_eq!(w.switched(DOCK, X), switched);
        }
    }
}

#[test]
fn an_arp_of_the_bound_pc_between_two_of_the_next_one_keeps_its_binding() {
    let (mut w, [a, _]) = dock();
    w.told(1, X, -60, -2);
    w.told(2, X, 3, 40);
    w.arp(DOCK, X, -5);
    w.arp(DOCK, X, 1);
    // A's own, by its other adapter, comes between.
    w.arp(1, X, 3);
    w.arp(DOCK, X, 6);
    assert_eq!((w.result_at(3), w.result_at(6)), (NotShared, chosen(2)));
    assert!(w.held(X).iter().all(|(.., device)| *device == a));
    w.arp(DOCK, X, 11);
    assert_eq!(w.held(X).last().unwrap().0, 11);
    w.assert_keeps(X);
}

#[test]
fn arps_of_two_pcs_with_one_mac_are_no_two_sightings_of_one() {
    let (mut w, [_, b]) = dock();
    let other = w.joins(3, &[wired(3, OWN[2])], -270);
    w.arp(3, X, -10);
    // Each PC once, in two slots.
    w.told(1, X, 0, 2);
    w.told(2, X, 5, 30);
    w.arp(DOCK, X, 1);
    w.arp(DOCK, X, 6);
    assert_eq!((w.result_at(1), w.result_at(6)), (chosen(1), chosen(2)));
    assert_eq!(w.held(X), [(-10, 50, Kind::ArpPair, other)]);
    w.arp(DOCK, X, 11);
    assert_eq!(
        w.held(X),
        [(-10, 11, Kind::ArpPair, other), (11, 71, Kind::ArpPair, b)]
    );
    w.assert_keeps(X);
}

#[test]
fn late_evidence_that_binds_nothing_has_the_rows_decide_at_once() {
    for excluded in [false, true] {
        let (mut w, _) = dock();
        let [c, d] = [3, 4].map(|n| {
            w.arp(n, Y, -30);
            w.owner(n)
        });
        w.arp(3, X, 0);
        w.arp(4, X, 6);
        // That of the bound device at 9 arrives after the switch at 12, which the
        // candidate had decided.
        w.arp(4, X, 12);
        w.arp(3, X, 9);
        assert_eq!(w.device_at(X, 13), Some(d));
        w.told(2, X, -20, 20);
        if excluded {
            for nth in 1..ARP_EXCLUSION_IPS {
                w.arp(DOCK, &format!("10.0.3.{nth}"), -10);
            }
            w.arp(DOCK, X, -5);
        } else {
            let inform = Lease {
                msg: DaiDhcpMsg::InformAck,
                ..lease(DOCK, X, -5, 300)
            };
            w.applied(A, &inform);
        }
        assert_eq!(w.result_at(-5), chosen(2));
        assert_eq!(w.device_at(X, 13), Some(c), "{excluded}");
        assert_eq!(w.switched(4, X), [(6, false), (12, false)]);
        w.assert_keeps(X);
    }
}

#[test]
fn an_excluded_arp_seen_earlier_than_known_has_the_rows_decide_from_then_on() {
    let (mut w, _) = dock();
    let [c, d] = [3, 4].map(|n| {
        w.arp(n, Y, -30);
        w.owner(n)
    });
    w.told(2, X, -20, 20);
    for (n, time) in [(3, 0), (4, 6), (4, 12), (3, 9)] {
        w.arp(n, X, time);
    }
    for nth in 1..ARP_EXCLUSION_IPS {
        w.arp(DOCK, &format!("10.0.3.{nth}"), -10);
    }
    // It is after the switch at 12, which the candidate had decided.
    w.arp(DOCK, X, 14);
    assert_eq!(w.device_at(X, 13), Some(d));
    // Another sensor saw it before that switch.
    w.observed(B, &arp(DOCK, X), m(11), m(11));
    assert_eq!(w.results(X).len(), 5);
    assert_eq!(w.result_at(11), chosen(2));
    assert_eq!(w.device_at(X, 13), Some(c));
    assert_eq!(w.switched(4, X), [(6, false), (12, false)]);
    w.assert_keeps(X);
}

#[test]
fn a_switch_with_a_shared_mac_is_undone_once_its_first_sighting_is_gone() {
    let (w, [a, b]) = dock();
    w.told(1, X, -60, -2);
    w.told(2, X, 3, 40);
    for time in [-5, 1, 6] {
        w.arp(DOCK, X, time);
    }
    let held = w.held(X);
    assert_eq!((held[0].3, held[1].0, held[1].3), (a, 6, b));
    // The first sighting of B is gone, and the results of the others.
    let dai = w.dai();
    for (key, value) in w.rows_of(DAI_EVIDENCE, CUSTOMER) {
        let row: EvidenceRow = deserialize(&value).unwrap();
        dai.write(|txn| match minute(row.time()) {
            1 => Dai::delete_row(txn, &dai.evidence, &key),
            time => {
                let choice = if time == 6 {
                    row.choice
                } else {
                    Some(NotShared)
                };
                let row = EvidenceRow {
                    choice,
                    ..row.clone()
                };
                Dai::put_row(txn, &dai.evidence, &key, &row)
            }
        })
        .unwrap();
    }
    // The rows still decide the one at 6, by its own result.
    w.recompute_at(X);
    assert_eq!(w.switched(DOCK, X), [(-5, false), (6, false)]);
}

#[test]
fn a_recorded_switch_counts_once_the_shared_evidence_and_the_first_sighting_are_gone() {
    // Once with all that is older than the switch deleted by retention, and once
    // with the O20 of the device that was bound before still there.
    for by_retention in [true, false] {
        let (w, _) = dock();
        let [c, d] = [3, 4].map(|n| {
            w.arp(n, Y, -30);
            w.owner(n)
        });
        // Evidence with the shared MAC, which binds nothing.
        w.told(2, X, -20, 20);
        let inform = Lease {
            msg: DaiDhcpMsg::InformAck,
            ..lease(DOCK, X, -5, 300)
        };
        w.applied(A, &inform);
        assert_eq!(w.result_at(-5), chosen(2));
        // The rows decide the switch, whose MAC only one device has.
        for (n, time) in [(3, 0), (4, 6), (4, 12)] {
            w.arp(n, X, time);
        }
        assert_eq!(w.result_at(12), NotShared);
        assert_eq!(w.switched(4, X), [(6, false), (12, true)]);
        assert_eq!((w.device_at(X, 11), w.device_at(X, 12)), (Some(c), Some(d)));

        if by_retention {
            // The history starts at minute 13.
            let history = m(13) - DaiSettings::default().history_start(m(13));
            w.retention(m(13) + history);
        } else {
            let dai = w.dai();
            for (key, value) in w.rows_of(DAI_EVIDENCE, CUSTOMER) {
                let row: EvidenceRow = deserialize(&value).unwrap();
                let at_x = decode_evidence_key(&key).unwrap().ip == ip(X);
                if at_x && [-5, 6].contains(&minute(row.time())) {
                    dai.write(|txn| Dai::delete_row(txn, &dai.evidence, &key))
                        .unwrap();
                }
            }
        }
        let left: Vec<_> = w.results(X).into_iter().map(|it| it.0).collect();
        let expected: &[i64] = if by_retention { &[12] } else { &[0, 12] };
        assert_eq!(left, expected);
        let held = w.held(X);
        assert_eq!(held.last().map(|it| (it.0, it.3)), Some((12, d)));
        w.recompute_at(X);
        assert_eq!(w.held(X), held, "{by_retention}");
        assert_eq!(w.switched(4, X), [(12, true)], "{by_retention}");
    }
}

// ---- Choosing again ----

#[test]
fn evidence_of_the_last_hour_is_chosen_again() {
    for (time, now, again) in [(0, m(60), true), (0, m(60) + 1, false)] {
        for empty in [false, true] {
            let (mut w, [a, b]) = dock();
            w.told(1, X, -60, -2);
            w.process(&[1, 2], m(-1));
            w.applied(A, &lease(DOCK, X, time, 86_400));
            assert_eq!(w.held(X)[0].3, a);
            // A period that started just within the hour, whatever is remembered.
            w.told(2, X, 5, 58);
            if empty {
                w.times = DaiEndpointReportTimes::default();
            }
            w.process(&[2], now);
            let expected = if again { b } else { a };
            let context = format!("{now} {empty}");
            assert_eq!(w.device_at(X, time), Some(expected), "{context}");
            let written = w.written();
            w.process(&[2], now);
            w.times = DaiEndpointReportTimes::default();
            w.process(&[2], now);
            assert_eq!(w.written(), written, "{context}");
        }
    }
}

#[test]
fn evidence_from_before_the_hour_is_not_chosen_again_if_seen_in_it() {
    // An O20 first seen at minute 0 and last at 3.
    for (now, expected) in [(60, chosen(2)), (62, chosen(1))] {
        let (mut w, _) = dock();
        w.told(1, X, -60, -2);
        w.process(&[1, 2], m(-1));
        w.observed(A, &arp(DOCK, X), m(0), m(3));
        assert_eq!(w.result_at(0), chosen(1));
        w.told(2, X, 5, 58);
        w.process(&[2], m(now));
        assert_eq!(w.result_at(0), expected, "{now}");
    }
}

#[test]
fn a_record_last_seen_before_the_hour_is_chosen_again_if_its_time_is_in_it() {
    // A record of minute 3 that the sensor last saw at minute 1.
    for kind in [Kind::DhcpLease, Kind::Dhcpv6Lease, Kind::RadiusSession] {
        for (now, again) in [(62, true), (63, true), (64, false)] {
            let (mut w, [a, b]) = dock();
            w.told(1, X, -60, -2);
            w.process(&[1, 2], m(-1));
            w.observed(A, &evidence_of(kind, DOCK, 3), m(1), m(1));
            assert_eq!((w.result_at(3), w.device_at(X, 3)), (chosen(1), Some(a)));
            w.told(2, X, 5, 58);
            w.process(&[2], m(now));
            let expected = if again {
                (chosen(2), Some(b))
            } else {
                (chosen(1), Some(a))
            };
            let context = format!("{kind:?} {now}");
            assert_eq!((w.result_at(3), w.device_at(X, 3)), expected, "{context}");
            let written = w.written();
            w.process(&[2], m(now));
            assert_eq!(w.written(), written, "{context}");
        }
    }
}

#[test]
fn choosing_again_reads_before_the_hour_only_what_can_have_its_time_in_it() {
    let (w, [_, b]) = dock();
    w.told(2, X, 5, 58);
    let dai = w.dai();
    let site = w.site();
    // Whether choosing again for the hour from minute 2 on reads a row of `kind`
    // last seen at `last_seen`: one nothing can read fails whatever reads it.
    let reads = |kind, last_seen| {
        let key = evidence_key(CUSTOMER, &site, ip(X), last_seen, kind, &[0; 16]);
        w.db().put_cf(dai.evidence.cf, &key, []).unwrap();
        let chosen = dai.write(|txn| {
            let endpoints = [(id(2), Some(b))].into();
            let times = DaiEndpointReportTimes::default();
            dai.choose_again(txn, CUSTOMER, &endpoints, &[].into(), &times, m(62))
        });
        dai.write(|txn| Dai::delete_row(txn, &dai.evidence, &key))
            .unwrap();
        chosen.is_err()
    };
    for kind in [Kind::DhcpLease, Kind::Dhcpv6Lease, Kind::RadiusSession] {
        assert!(reads(kind, m(0)), "{kind:?}");
        assert!(!reads(kind, m(0) - 1), "{kind:?}");
    }
    assert!(reads(Kind::ArpPair, m(2)));
    assert!(!reads(Kind::ArpPair, m(2) - 1));
}

#[test]
fn only_what_is_new_has_it_chosen_again() {
    // Whatever would be chosen, nothing is new: the period was known.
    let (mut w, [a, b]) = dock();
    w.told(1, X, -60, -2);
    w.told(2, X, 3, 8);
    w.process(&[1, 2], m(8));
    let dai = w.dai();
    dai.delete_prefix(&dai.host_macs, &customer_key(CUSTOMER))
        .unwrap();
    w.applied(A, &lease(DOCK, X, 8, 86_400));
    assert_eq!((w.result_at(8), w.device_at(X, 8)), (NotShared, Some(a)));
    put_dock_macs(&dai);
    w.told(2, X, 3, 20);
    w.process(&[1, 2], m(20));
    assert_eq!(w.result_at(8), NotShared);
    // Nor is one that started more than an hour ago without a record.
    w.times = DaiEndpointReportTimes::default();
    w.told(2, X, 3, 60);
    w.process(&[2], m(64));
    assert_eq!(w.result_at(8), NotShared);
    // A new period of another address has every address looked at.
    w.told(2, Y, 50, 55);
    w.process(&[2], m(65));
    assert_eq!((w.result_at(8), w.device_at(X, 8)), (chosen(2), Some(b)));
}

#[test]
fn an_address_where_no_result_changed_is_not_recomputed() {
    let (mut w, [_, b]) = dock();
    w.told(2, X, -60, 5);
    w.applied(A, &lease(DOCK, X, 0, 86_400));
    w.process(&[1, 2], m(6));
    assert_eq!(w.device_at(X, 0), Some(b));
    // A binding no recomputation would give.
    let site = w.site();
    let mut odd = w.binding(X, m(0));
    odd.lease_end = Some(1);
    let key = binding_key(CUSTOMER, &site, ip(X), m(0));
    w.put(DAI_BINDINGS, &key, &odd);
    let state = w.rows_of(DAI_IP_STATE, CUSTOMER);
    // The PC reports another address, which is new.
    w.told(2, Y, 7, 8);
    w.process(&[2], m(9));
    assert_eq!(w.binding(X, m(0)), odd);
    assert_eq!(w.rows_of(DAI_IP_STATE, CUSTOMER), state);
}

#[test]
fn choosing_reads_no_addresses_without_a_shared_mac_and_no_old_evidence() {
    let (w, [_, b]) = dock();
    let dai = w.dai();
    // A row nothing can read.
    let spoil = |map: &crate::Map<'_>, key: &[u8]| {
        w.db().put_cf(map.cf, key, []).unwrap();
    };
    for n in [1, 2] {
        let address = KeyWriter::default().u32(CUSTOMER).uuid(id(n)).ip(ip(X));
        spoil(&dai.endpoint_addresses, &address.i64(m(-9)).finish());
    }
    assert_eq!(
        dai.write(|txn| {
            let body = lease(1, X, 0, 300).body();
            dai.choose_endpoint(txn, CUSTOMER, &Subject::of(&body, 0).unwrap())
        })
        .unwrap(),
        NotShared
    );
    let body = lease(DOCK, X, 0, 300).body();
    let shared = Subject::of(&body, 0).unwrap();
    assert!(
        dai.write(|txn| dai.choose_endpoint(txn, CUSTOMER, &shared))
            .is_err()
    );
    w.forget_addresses();

    // Older evidence is not looked at if no result changed. What the reports do reads
    // that from an hour before they are applied on, which is minute -66 here.
    w.told(2, X, -5, 0);
    w.applied(A, &lease(DOCK, X, 1, 86_400));
    // The rules for merges, which go by a week of evidence, run once for a table.
    let mut times = DaiEndpointReportTimes::default();
    let process = |times: &mut DaiEndpointReportTimes, now| {
        dai.process_endpoints(CUSTOMER, &[id(2)], times, now)
            .unwrap();
    };
    process(&mut times, m(3));
    assert_eq!(w.result_at(1), chosen(2));
    let site = w.site();
    let old = evidence_key(CUSTOMER, &site, ip(X), m(-70), Kind::DhcpLease, &[0; 16]);
    spoil(&dai.evidence, &old);
    w.told(2, Y, 7, 7);
    process(&mut times, m(9));
    dai.write(|txn| Dai::delete_row(txn, &dai.evidence, &old))
        .unwrap();
    assert_eq!((w.result_at(1), w.device_at(X, 1)), (chosen(2), Some(b)));
}

#[test]
fn every_site_is_looked_at_and_each_has_its_own_evidence() {
    let (mut w, [a, b]) = dock();
    let east = w
        .dai()
        .create_site(CUSTOMER, "east", &[B.to_string()], &(NOON - DAY))
        .unwrap();
    w.told(1, X, -60, -2);
    w.told(1, Y, -60, -2);
    w.applied(A, &lease(DOCK, X, 1, 86_400));
    w.applied(B, &lease(DOCK, X, 2, 86_400));
    w.applied(B, &lease(DOCK, Y, 2, 86_400));
    w.told(2, X, 4, 8);
    w.process(&[1, 2], m(8));
    let found: BTreeMap<_, _> = w
        .bindings()
        .into_iter()
        .map(|(site, ip, .., device)| ((site == east, ip), device))
        .collect();
    let expected = [((false, ip(X)), b), ((true, ip(X)), b), ((true, ip(Y)), a)];
    assert_eq!(found, BTreeMap::from(expected));
}

#[test]
fn an_endpoint_that_gets_its_device_has_the_last_hour_chosen_again() {
    for empty in [false, true] {
        let mut w = office();
        let a = w.docks(1, -300);
        w.told(1, X, -60, -2);
        // Its table is there for long, but nothing processed it.
        w.nics(2, &[wired(2, OWN[1]), wired(DOCK, X)], -290);
        w.applied(A, &lease(DOCK, X, 1, 86_400));
        assert_eq!((w.result_at(1), w.held(X)[0].3), (NotShared, a));
        w.told(2, X, 3, 8);
        if empty {
            w.times = DaiEndpointReportTimes::default();
        }
        w.alive(2, m(8));
        let b = w.device_of(2).unwrap();
        assert_eq!((w.result_at(1), w.held(X)[0].3), (chosen(2), b), "{empty}");
    }
}

#[test]
fn a_changed_result_joins_what_it_had_divided() {
    // Undecided, the renewal at 30 divided the binding of A.
    let (mut w, [a, _]) = dock();
    w.told(1, X, -60, 60);
    w.told(2, X, 25, 35);
    w.applied(A, &lease(DOCK, X, 0, 86_400));
    w.applied(A, &lease(DOCK, X, 30, 86_400));
    assert_eq!(w.held(X).len(), 2);
    // The key of B turns out to be duplicated then.
    w.store
        .record_dai_duplicate_key(id(2), m(20), m(36))
        .unwrap();
    w.process(&[1, 2], m(40));
    assert_eq!(w.result_at(30), chosen(1));
    let held = w.held(X);
    assert_eq!((held.len(), held[0].0, held[0].3), (1, 0, a), "{held:?}");
    w.assert_keeps(X);
}

#[test]
fn names_stay_with_the_earlier_device() {
    let (mut w, [a, b]) = dock();
    w.told(1, X, -60, -2);
    let named = Lease {
        hostname: Some("pc-b"),
        ..lease(DOCK, X, 1, 86_400)
    };
    w.applied(A, &named);
    w.observed(A, &verified(X, "pcb$"), m(2), m(2));
    w.told(2, X, 3, 8);
    w.process(&[1, 2], m(8));
    assert_eq!(w.device_at(X, 1), Some(b));
    assert_eq!(w.device(a).representative_name(), Some("pc-b"));
    let account = account_id("PCB$@CORP.EXAMPLE");
    assert_eq!(w.holder(&account), Some(a));
}

#[test]
fn evidence_in_any_order_binds_as_a_recomputation_does() {
    for seed in 1..=12_u64 {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut below = |limit: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            i64::try_from(state % limit).unwrap()
        };
        let (mut w, _) = dock();
        // The PCs take turns on the docking station, with some time in which both
        // report the address.
        let mut from = -200;
        for turn in 0..6 {
            let to = from + 20 + below(40);
            w.told(1 + turn % 2, X, from, to);
            from = to - 10 + below(20);
        }
        // From before the first period on, so that O20s all go by the rows.
        seen_by(&w, A, &evidence_of(Kind::ArpPair, DOCK, -199), -199);
        for nth in 0..24 {
            let time = -198 + below(300);
            let mac = [DOCK, DOCK, DOCK, 1, 2][usize::try_from(below(5)).unwrap()];
            let kind = BINDING_KINDS[usize::try_from(below(4)).unwrap()];
            seen_by(&w, A, &evidence_of(kind, mac, time), time);
            let held = w.held(X);
            let marks = |w: &World| -> Vec<_> {
                let rows = w.binding_rows(CUSTOMER).into_iter();
                rows.map(|(.., row)| (row.endpoint, row.shared_mac))
                    .collect()
            };
            let marked = marks(&w);
            w.recompute_at(X);
            let context = format!("{seed} {nth} {kind:?} {mac} {time}");
            assert_eq!(w.held(X), held, "{context}");
            assert_eq!(marks(&w), marked, "{context}");
        }
        // Nothing of it is decided otherwise by processing the endpoints.
        let results = w.results(X);
        w.process(&[1, 2], m(60));
        assert_eq!(w.results(X), results);
    }
}

// ---- Merges, splits, detachments and retention ----

/// Returns a [`dock`] in which A had [`X`] by the docking station from minute -60
/// to 1 and B from then on, by a lease or a session.
fn handed_over(kind: Kind) -> (World, [Uuid; 2]) {
    let (w, [a, b]) = dock();
    w.told(1, X, -100, -2);
    w.told(2, X, 3, 500);
    for time in [-60, 1, 5] {
        seen_by(&w, A, &evidence_of(kind, DOCK, time), time);
    }
    assert_eq!(w.device_at(X, -30), Some(a), "{kind:?}");
    assert_eq!(w.device_at(X, 5), Some(b), "{kind:?}");
    (w, [a, b])
}

#[test]
fn a_split_moves_the_bindings_of_the_endpoint_with_its_id_only() {
    for kind in [Kind::DhcpLease, Kind::RadiusSession] {
        // What moves of A, and whether the first binding does.
        for (ids, moves) in [
            (vec![mac_id(DOCK)], false),
            (vec![endpoint_id(1)], true),
            (vec![endpoint_id(1), mac_id(DOCK)], true),
        ] {
            let (mut w, [a, b]) = handed_over(kind);
            let new = split_in(&w.dai(), a, &ids).unwrap();
            let expected = if moves { new } else { a };
            let context = format!("{kind:?} {ids:?}");
            assert_eq!(w.device_at(X, -30), Some(expected), "{context}");
            assert_eq!(w.device_at(X, 5), Some(b), "{context}");
            if kind == Kind::RadiusSession {
                let devices: Vec<_> = w.sessions().iter().map(|it| it.0).collect();
                assert_eq!(devices, [expected, b, b], "{context}");
            }
            w.assert_keeps(X);
        }
        // Of B, whose binding the MAC of A started.
        let (mut w, [a, b]) = handed_over(kind);
        let new = split_in(&w.dai(), b, &[endpoint_id(2)]).unwrap();
        assert_eq!(w.device_at(X, -30), Some(a));
        assert_eq!(w.device_at(X, 5), Some(new));
        w.assert_keeps(X);
    }
}

#[test]
fn a_session_without_a_binding_is_split_by_its_endpoint() {
    let (w, [_, b]) = handed_over(Kind::RadiusSession);
    // Another device has the address since, so that the session has no binding.
    let dai = w.dai();
    let keys = [&dai.bindings, &dai.device_bindings, &dai.evidence];
    for map in keys {
        dai.delete_prefix(map, &customer_key(CUSTOMER)).unwrap();
    }
    let new = split_in(&dai, b, &[endpoint_id(2)]).unwrap();
    let devices: Vec<_> = w.sessions().iter().map(|it| it.0).collect();
    assert_eq!(devices[1..], [new, new]);
}

#[test]
fn an_undecided_binding_is_split_with_the_mac() {
    let (mut w, [a, _]) = undecidable();
    w.applied(A, &lease(DOCK, X, 0, 86_400));
    let new = split_in(&w.dai(), a, &[mac_id(DOCK)]).unwrap();
    assert_eq!(w.device_at(X, 0), Some(new));
    assert!(w.binding(X, m(0)).shared_mac);
    w.assert_keeps(X);
}

#[test]
fn a_merge_joins_the_bindings_of_both_pcs() {
    let (mut w, [a, b]) = handed_over(Kind::DhcpLease);
    merge_in(&w.dai(), b, &[a]).unwrap();
    let held = w.held(X);
    assert_eq!((held.len(), held[0].0, held[0].3), (1, -60, b), "{held:?}");
    // The results stay, and new evidence is not shared any more.
    assert_eq!(w.result_at(-60), chosen(1));
    assert_eq!((w.result_at(1), w.result_at(5)), (chosen(2), chosen(2)));
    w.applied(A, &lease(DOCK, X, 9, 86_400));
    assert_eq!(w.result_at(9), NotShared);
    assert_eq!(w.held(X).len(), 1);
    w.assert_keeps(X);
}

#[test]
fn a_detachment_ends_the_open_binding_of_the_endpoint() {
    let (mut w, [_, b]) = handed_over(Kind::DhcpLease);
    // Another endpoint stays on the device.
    w.report(3, own_hw(3), m(6));
    w.put_on(3, b, m(6));
    let dai = w.dai();
    let new = dai
        .write(|txn| dai.detach_endpoint(txn, CUSTOMER, b, id(2), m(90)))
        .unwrap();
    let held = w.held(X);
    assert_eq!((held[1].0, held[1].1, held[1].3), (1, 90, b));
    w.recompute_at(X);
    assert_eq!(w.held(X), held);
    // What comes after it is of the new device.
    w.applied(A, &lease(DOCK, X, 100, 86_400));
    assert_eq!(w.result_at(100), chosen(2));
    let held = w.held(X);
    assert_eq!((held.len(), held[2].0, held[2].3), (3, 100, new));
    // A late one of before is of the old one.
    w.applied(A, &lease(DOCK, X, 80, 86_400));
    assert_eq!(w.held(X), held);
    w.assert_keeps(X);
}

#[test]
fn retention_keeps_the_earlier_owner_of_an_endpoint_with_a_binding() {
    let history = 366 * DAY;
    let (w, [_, b]) = handed_over(Kind::DhcpLease);
    w.report(3, own_hw(3), m(6));
    w.put_on(3, b, m(6));
    let dai = w.dai();
    dai.write(|txn| dai.detach_endpoint(txn, CUSTOMER, b, id(2), m(90)))
        .unwrap();
    // The binding of B is as if its end were not known yet.
    let site = w.site();
    let mut row = w.binding(X, m(1));
    row.end = None;
    row.last_strong = m(90) + 2 * history;
    let key = binding_key(CUSTOMER, &site, ip(X), m(1));
    w.put(DAI_BINDINGS, &key, &row);
    w.retention(m(100) + history);
    let owners = |w: &World| w.identifier(&endpoint_id(2)).unwrap().earlier_owners;
    assert_eq!(owners(&w).len(), 1);
    assert_eq!(owners(&w)[0].device, b);
    w.recompute_at(X);
    assert_eq!(w.device_at(X, 5), Some(b));
    // Without it the owner goes.
    dai.delete_prefix(&dai.bindings, &customer_key(CUSTOMER))
        .unwrap();
    w.retention(m(101) + history);
    assert_eq!(owners(&w), []);
}

#[test]
fn evidence_that_binds_an_earlier_owner_of_an_endpoint_has_retention_keep_it() {
    let history = 366 * DAY;
    let (w, [_, b]) = dock();
    w.told(2, X, -10, 10);
    w.report(3, own_hw(3), m(6));
    w.put_on(3, b, m(6));
    let dai = w.dai();
    dai.write(|txn| dai.detach_endpoint(txn, CUSTOMER, b, id(2), m(90)))
        .unwrap();
    set_owners_checked_hook(Box::new(|db| {
        let dai = open_dai(db);
        // Deleted by this retention already.
        let key = KeyWriter::default()
            .u32(CUSTOMER)
            .uuid(id(2))
            .ip(ip(X))
            .i64(m(-10))
            .finish();
        dai.write(|txn| Dai::put_row(txn, &dai.endpoint_addresses, &key, &m(10)))
            .unwrap();
        put_dock_macs(&dai);
        apply_in(&dai, &lease(DOCK, X, 0, u32::MAX).body(), 0);
    }));
    dai.apply_retention(m(100) + history).unwrap();
    let owners = w.identifier(&endpoint_id(2)).unwrap().earlier_owners;
    assert_eq!(owners.len(), 1);
    assert_eq!(w.binding(X, m(0)).device, b);
}

// ---- Races ----

/// Applies `body`, seen at minute `time`, as another writer does.
fn apply_in(dai: &Dai<'_>, body: &DaiObservationBody, time: i64) {
    let time = m(time);
    enqueue_in(dai, A, slot_floor(time).unwrap(), body, time, time);
    for DaiPendingHead { sensor, slot_start } in dai.pending_heads().unwrap() {
        dai.apply_slot(&sensor, slot_start, DAI_APPLY_DEFAULT_MAX_COUNT, NOON)
            .unwrap();
    }
}

/// Changes a world during the application of a lease of the docking station.
type During = fn(&Dai<'_>, [Uuid; 2]);

#[test]
fn a_lease_racing_another_write_has_the_result_of_one_after_the_other() {
    let report: During = |dai, _| {
        let report = DaiEndpointReport {
            addresses: vec![ip(X)],
            ..report_of(2, own_hw(2), m(3))
        };
        dai.store_endpoint_report(&report).unwrap();
        process_in(dai, &[1, 2], m(4));
    };
    // Stored only: the processing would find the lease later.
    let store: During = |dai, _| {
        let report = DaiEndpointReport {
            addresses: vec![ip(X)],
            ..report_of(2, own_hw(2), m(3))
        };
        dai.store_endpoint_report(&report).unwrap();
    };
    let table: During = |dai, _| {
        let rows = nic_rows(&[wired(2, OWN[1]), wired(DOCK, X)]);
        store_table(dai, &table_of(2, rows, "", m(3)), m(3));
        process_in(dai, &[1, 2], m(4));
    };
    let device: During = |dai, _| {
        let report = report_of(2, own_hw(2), m(3));
        dai.store_endpoint_report(&report).unwrap();
        process_in(dai, &[1, 2], m(4));
    };
    let merge: During = |dai, [a, b]| {
        merge_in(dai, a, &[b]).unwrap();
    };
    let split: During = |dai, [_, b]| {
        split_in(dai, b, &[endpoint_id(2)]).unwrap();
    };
    let detach: During = |dai, [_, b]| {
        dai.write(|txn| dai.detach_endpoint(txn, CUSTOMER, b, id(2), m(0)))
            .unwrap();
    };
    for (name, during) in [
        ("report", report),
        ("store", store),
        ("table", table),
        ("device", device),
        ("merge", merge),
        ("split", split),
        ("detach", detach),
    ] {
        let start = || {
            let mut w = office();
            let a = w.docks(1, -300);
            w.told(1, X, -60, -2);
            let mut b = a;
            match name {
                // B had no table with the docking station.
                "table" => b = w.joins(2, &[wired(2, OWN[1])], -290),
                // It had, but no device.
                "device" => w.nics(2, &[wired(2, OWN[1]), wired(DOCK, X)], -290),
                _ => b = w.docks(2, -290),
            }
            if !matches!(name, "report" | "store") {
                w.told(2, X, 3, 4);
            }
            w.process(&[1, 2], m(-1));
            (w, [a, b])
        };
        let body = lease(DOCK, X, 1, 86_400).body();
        let state = |w: &World| {
            let of_b = w.device_of(2);
            let held: Vec<_> = w
                .held(X)
                .into_iter()
                .map(|it| (it.0, it.1, it.2, Some(it.3) == of_b))
                .collect();
            (w.results(X), held)
        };
        let mut found = Vec::new();
        for order in ["first", "last", "during"] {
            let (w, devices) = start();
            if order == "first" {
                during(&w.dai(), devices);
            }
            if order == "during" {
                set_before_apply_commit_hook(Box::new(move |db| during(&open_dai(db), devices)));
            }
            apply_in(&w.dai(), &body, 1);
            if order == "last" {
                during(&w.dai(), devices);
            }
            found.push(state(&w));
        }
        assert!(
            found[2] == found[0] || found[2] == found[1],
            "{name}: {found:?}"
        );
        if !matches!(name, "merge") {
            assert_eq!(found[2].0[0].2, Some(chosen(2)), "{name}");
            assert!(found[2].1.last().unwrap().3, "{name}: {found:?}");
        }
    }
}

#[test]
fn a_processing_racing_a_lease_chooses_for_it() {
    let (mut w, [_, b]) = dock();
    w.told(1, X, -60, -2);
    w.process(&[1, 2], m(-1));
    w.told(2, X, 3, 8);
    w.report(2, own_hw(2), m(8));
    set_before_commit_hook(Box::new(|db| {
        let dai = open_dai(db);
        // As a sensor's evidence applied by what was reported before.
        apply_in(&dai, &lease(DOCK, X, 1, 86_400).body(), 1);
    }));
    w.process(&[1, 2], m(8));
    assert_eq!((w.result_at(1), w.device_at(X, 1)), (chosen(2), Some(b)));
}
