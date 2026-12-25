//! Tests of applying O20 (ARP) as binding evidence: device creation and its
//! cap, the exclusion of virtual MACs and of a MAC seen with too many IP
//! addresses, the binding and switch rules, strong evidence over an O20
//! binding, recomputation by the recorded decisions, and the O20 state's
//! retention, deletion and backup.

use super::super::apply::arp::{ArpCandidate, ArpMacRow, arp_mac_key};
use super::super::device::{ArpDecision, ArpExclusionEnd};
use super::*;
use crate::{DaiDailyCount, DaiResolveItem, DaiResolveWhen};

/// Returns MAC `n`, whose `chaddr` [`mac`] gives and whose identifier
/// [`mac_id`] gives.
fn mac_n(n: u8) -> [u8; 6] {
    [0x02, 0, 0, 0, 0, n]
}

/// Returns an O20 body of `mac` at `addr` on `vlan`.
fn arp_body(mac: [u8; 6], addr: &str, vlan: Option<u16>) -> DaiObservationBody {
    DaiObservationBody::ArpPair {
        mac,
        ip: ip(addr),
        vlan,
        gratuitous: false,
    }
}

/// Returns an O20 body of MAC `n` at `addr` with no VLAN.
pub(super) fn arp(n: u8, addr: &str) -> DaiObservationBody {
    arp_body(mac_n(n), addr, None)
}

/// Returns the address `10.0.3.<i>`.
fn addr(i: i64) -> String {
    format!("10.0.3.{i}")
}

/// Returns, in key order, the IP, slot and decision of each O20 evidence
/// row of [`CUSTOMER`] whose MAC is `mac`.
fn decisions(f: &Fixture, mac: [u8; 6]) -> Vec<(IpAddr, i64, Option<ArpDecision>)> {
    f.rows_of(super::super::super::DAI_EVIDENCE, CUSTOMER)
        .into_iter()
        .filter_map(|(key, value)| {
            let key = decode_evidence_key(&key).unwrap();
            let row: EvidenceRow = super::super::super::deserialize(&value).unwrap();
            match row.body {
                DaiObservationBody::ArpPair { mac: of, .. }
                    if of == mac && row.exclusion_end.is_none() =>
                {
                    Some((key.ip, row.slot_start, row.arp))
                }
                _ => None,
            }
        })
        .collect()
}

/// Returns the IP, time and record of each "ARP exclusion end" row of
/// [`CUSTOMER`], in key order.
fn exclusion_ends(f: &Fixture) -> Vec<(IpAddr, i64, ArpExclusionEnd)> {
    f.rows_of(super::super::super::DAI_EVIDENCE, CUSTOMER)
        .into_iter()
        .filter_map(|(key, value)| {
            let key = decode_evidence_key(&key).unwrap();
            let row: EvidenceRow = super::super::super::deserialize(&value).unwrap();
            assert!(!row.is_binding_evidence() || row.exclusion_end.is_none());
            row.exclusion_end.map(|end| {
                assert_eq!(row.first_seen, key.last_seen);
                assert_eq!(key.kind, Kind::ArpPair);
                (key.ip, key.last_seen, end)
            })
        })
        .collect()
}

/// Returns the bindings of [`CUSTOMER`] whose evidence identifier is MAC
/// `n`, as (IP, start, row).
fn bindings_of_mac(f: &Fixture, n: u8) -> Vec<(IpAddr, i64, BindingRow)> {
    f.binding_rows(CUSTOMER)
        .into_iter()
        .filter(|(.., row)| row.evidence_identifier == mac_id(n))
        .map(|(_, ip, start, row)| (ip, start, row))
        .collect()
}

/// Applies `sensor`'s slot starting at `slot` at the application time
/// `now`.
fn apply_at(f: &Fixture, sensor: &str, slot: i64, now: i64) {
    f.store
        .apply_dai_slot(sensor, slot, DAI_APPLY_DEFAULT_MAX_COUNT, now)
        .unwrap();
}

// ---- Devices and O20 bindings ----

#[test]
fn an_o20_creates_its_device_and_opens_a_binding_it_extends() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.observed(A, &arp(20, "10.0.0.1"), m(1), m(2));
    let device = f.owner(20);
    let rows = f.binding_rows(CUSTOMER);
    assert_eq!(rows.len(), 1);
    let (_, at, start, row) = &rows[0];
    assert_eq!((*at, *start), (ip("10.0.0.1"), m(1)));
    assert_eq!(row.device, device);
    assert_eq!(row.evidence_kind, kind_number(Kind::ArpPair));
    assert_eq!(row.evidence_identifier, mac_id(20));
    assert_eq!(row.server_id, None);
    assert_eq!(row.lease_end, None);
    // Last strong at its last seen time, with the no-lease inactivity time.
    assert_eq!(
        (row.last_strong, row.inactivity, row.end),
        (m(2), HOUR, None)
    );
    let created = f.device(device);
    assert_eq!(created.identifiers, [mac_id(20)]);
    assert_eq!(
        (created.first_seen, created.last_seen, created.created),
        (Some(m(1)), Some(m(2)), m(1))
    );
    assert_eq!(f.identifier(&mac_id(20)).unwrap().last_confirmed, m(1));
    assert_eq!(
        decisions(&f, mac_n(20)),
        [(
            ip("10.0.0.1"),
            NOON,
            Some(ArpDecision::Evidence { switched: false })
        )]
    );

    // A later O20 of the pair extends it.
    f.observed(A, &arp(20, "10.0.0.1"), m(10), m(12));
    assert_eq!(f.spans("10.0.0.1"), [(m(1), None)]);
    assert_eq!(f.binding("10.0.0.1", m(1)).last_strong, m(12));
    assert_eq!(f.device(device).last_seen, Some(m(12)));
    assert_eq!(f.identifier(&mac_id(20)).unwrap().last_confirmed, m(1));
    // Past last strong plus the no-lease inactivity time, it opens anew.
    f.observed(A, &arp(20, "10.0.0.1"), m(12) + HOUR, m(12) + HOUR);
    assert_eq!(f.spans("10.0.0.1"), [(m(1), None), (m(12) + HOUR, None)]);
}

#[test]
fn an_o20_never_changes_the_last_confirmed_time() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &Lease::ack(m(0), "10.0.0.1", 1));
    let one = f.owner(1);
    f.observed(A, &arp(1, "10.0.0.2"), m(3), m(4));
    f.observed(A, &arp(1, "10.0.0.1"), m(5), m(6));
    assert_eq!(f.identifier(&mac_id(1)).unwrap().last_confirmed, m(0));
    // It bound the ACK's device where no binding was open.
    assert_eq!(f.binding("10.0.0.2", m(3)).device, one);
    assert_eq!(f.devices().len(), 1);
}

#[test]
fn an_o20_creates_a_device_for_a_mac_an_import_removed_as_an_ack_does() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &Lease::ack(m(0), "10.0.0.1", 70));
    let earlier = f.owner(70);
    // The MAC left its device at m(5), as an import removing it leaves it,
    // and was last confirmed later than the O20 below.
    let mut row = f.identifier(&mac_id(70)).unwrap();
    row.release(m(5));
    row.last_confirmed = m(30);
    f.put(
        super::super::super::DAI_DEVICE_IDENTIFIERS,
        &identifier_key(CUSTOMER, &mac_id(70)),
        &row,
    );
    f.observed(A, &arp(70, "10.0.0.2"), m(10), m(10));
    let held = f.identifier(&mac_id(70)).unwrap();
    let device = held.device.expect("the O20 created a device");
    assert_ne!(device, earlier);
    // It holds the MAC from the removal on, and the later stored last
    // confirmed time stays.
    assert_eq!(held.owner_at(m(5) - 1), Some(earlier));
    assert_eq!(held.owner_at(m(5)), Some(device));
    assert_eq!(held.last_confirmed, m(30));
    assert_eq!(f.binding("10.0.0.2", m(10)).device, device);
}

#[test]
fn virtual_macs_bind_nothing_and_keep_their_evidence() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    let macs = [
        [0x00, 0x00, 0x5e, 0x00, 0x01, 0x07],
        [0x00, 0x00, 0x5e, 0x00, 0x02, 0x07],
        [0x00, 0x00, 0x0c, 0x07, 0xac, 0x07],
        [0x00, 0x00, 0x0c, 0x9f, 0xf7, 0x07],
    ];
    for (i, mac) in macs.iter().enumerate() {
        f.observed(A, &arp_body(*mac, &format!("10.0.0.{i}"), None), m(1), m(1));
    }
    assert!(f.devices().is_empty());
    assert_eq!(f.bindings(), []);
    for mac in macs {
        let rows = decisions(&f, mac);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].2, Some(ArpDecision::VirtualMac));
    }
    assert_eq!(f.count(super::super::super::DAI_ARP_MACS), 0);

    // A late ACK recomputes the address of one: the replay skips it, as it
    // bound nothing.
    f.applied(A, &Lease::ack(m(0), "10.0.0.0", 1));
    assert_eq!(f.spans("10.0.0.0"), [(m(0), None)]);
    assert_eq!(f.binding("10.0.0.0", m(0)).device, f.owner(1));
    assert_eq!(f.devices().len(), 1);
}

// ---- The exclusion ----

#[test]
#[allow(clippy::too_many_lines)] // One MAC through its crossing and its re-admission.
fn the_sixteenth_ip_excludes_the_mac_and_closes_its_o20_bindings() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    f.update_settings(|settings| settings.no_lease_inactivity_secs = 3 * 86_400);
    // X: an address whose sighting leaves the counting row before the
    // crossing.
    let x = addr(0);
    f.observed(A, &arp(30, &x), m(0), m(0));
    let base = m(25 * 60);
    for i in 1..=15 {
        f.observed(A, &arp(30, &addr(i)), base + i * MINUTE, base + i * MINUTE);
    }
    let device = f.owner(30);
    assert_eq!(bindings_of_mac(&f, 30).len(), 16);
    f.retention(base + 15 * MINUTE);
    let counting: ArpMacRow = {
        let rows = f.rows(super::super::super::DAI_ARP_MACS);
        assert_eq!(rows.len(), 1);
        super::super::super::deserialize(&rows[0].1).unwrap()
    };
    assert_eq!(counting.len(), 15);
    assert!(!counting.contains_key(&ip(&x)));

    // The 16th IP address within 24 hours: excluded, it binds nothing and
    // closes every open O20 binding of the MAC at its time.
    let b = addr(99);
    let crossing = base + 20 * MINUTE;
    f.observed(A, &arp(30, &b), crossing, crossing);
    let closed = bindings_of_mac(&f, 30);
    assert_eq!(closed.len(), 16);
    for (at, _, row) in &closed {
        assert_ne!(*at, ip(&b));
        assert_eq!(row.device, device);
        assert_eq!(
            (row.end, row.end_estimated, row.exclusion_close),
            (Some(crossing), true, true),
            "{at}"
        );
        assert_eq!(row.effective_end(), crossing);
    }
    assert_eq!(f.spans(&b), []);
    assert_eq!(
        decisions(&f, mac_n(30))
            .into_iter()
            .filter(|(at, ..)| *at == ip(&b))
            .map(|(.., decision)| decision)
            .collect::<Vec<_>>(),
        [Some(ArpDecision::Threshold)]
    );
    // An exclusion end row at each address of a close, X included.
    let ends = exclusion_ends(&f);
    let mut closed_at: Vec<IpAddr> = closed.iter().map(|(at, ..)| *at).collect();
    closed_at.sort_unstable();
    let mut ended_at: Vec<IpAddr> = ends.iter().map(|(at, ..)| *at).collect();
    ended_at.sort_unstable();
    assert_eq!(ended_at, closed_at);
    assert!(ended_at.contains(&ip(&x)));
    for (_, time, end) in &ends {
        assert_eq!(*time, crossing);
        assert_eq!(end.mac, "02:00:00:00:00:1e");
        let crossing_key = decode_evidence_key(&end.crossing).unwrap();
        assert_eq!(
            (
                crossing_key.site.as_str(),
                crossing_key.ip,
                crossing_key.kind
            ),
            (site.as_str(), ip(&b), Kind::ArpPair)
        );
    }

    // Closed, X is not open afterwards: another MAC binds it at once.
    f.observed(A, &arp(31, &x), crossing + MINUTE, crossing + MINUTE);
    assert_eq!(
        f.binding(&x, crossing + MINUTE).device,
        f.owner(31),
        "no switch candidate was needed"
    );

    // Once the 24-hour window holds fewer than 16, the MAC binds again, and
    // the bindings closed at the crossing stay closed.
    let later = crossing + DAY + 10 * MINUTE;
    f.observed(A, &arp(30, &addr(100)), later, later);
    assert_eq!(f.spans(&addr(100)), [(later, None)]);
    f.observed(A, &arp(30, &addr(1)), later + MINUTE, later + MINUTE);
    assert_eq!(
        f.spans(&addr(1)),
        [(base + MINUTE, Some(crossing)), (later + MINUTE, None)]
    );
    assert!(f.binding(&addr(1), base + MINUTE).exclusion_close);
    for i in 2..=15 {
        assert_eq!(f.spans(&addr(i)), [(base + i * MINUTE, Some(crossing))]);
    }
}

#[test]
fn ips_of_another_vlan_do_not_count() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    for i in 1..=15 {
        f.observed(A, &arp_body(mac_n(32), &addr(i), Some(1)), t(i), t(i));
    }
    // VLAN 2 and no VLAN count apart: each binds.
    f.observed(A, &arp_body(mac_n(32), &addr(50), Some(2)), t(20), t(20));
    f.observed(A, &arp_body(mac_n(32), &addr(51), None), t(21), t(21));
    assert_eq!(bindings_of_mac(&f, 32).len(), 17);
    assert!(
        bindings_of_mac(&f, 32)
            .iter()
            .all(|(.., row)| row.end.is_none())
    );
    // The 16th of VLAN 1 is excluded, and closes the MAC's O20 bindings of
    // every VLAN.
    f.observed(A, &arp_body(mac_n(32), &addr(16), Some(1)), t(30), t(30));
    let closed = bindings_of_mac(&f, 32);
    assert_eq!(closed.len(), 17);
    assert!(closed.iter().all(|(.., row)| row.end == Some(t(30))));
    assert_eq!(f.spans(&addr(16)), []);
    assert_eq!(exclusion_ends(&f).len(), 17);
    // A 17th IP address of VLAN 1 is excluded too, but no longer crosses:
    // it closes nothing and writes no exclusion end row.
    f.observed(A, &arp_body(mac_n(32), &addr(17), Some(1)), t(31), t(31));
    assert_eq!(f.spans(&addr(17)), []);
    assert_eq!(exclusion_ends(&f).len(), 17);
    assert_eq!(
        decisions(&f, mac_n(32))
            .into_iter()
            .filter(|(at, ..)| *at == ip(&addr(17)))
            .map(|(.., decision)| decision)
            .collect::<Vec<_>>(),
        [Some(ArpDecision::Threshold)]
    );
}

#[test]
fn a_recomputation_keeps_a_binding_an_exclusion_closed() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    // O20 bindings of one MAC at 15 addresses, A the first.
    for i in 0..15 {
        f.observed(A, &arp(40, &addr(i)), t(i * 10), t(i * 10));
    }
    let a = addr(0);
    let crossing = m(5);
    f.observed(A, &arp(40, &addr(15)), crossing, crossing);
    let closed = f.binding(&a, t(0));
    assert_eq!(
        (closed.end, closed.end_estimated, closed.exclusion_close),
        (Some(crossing), true, true)
    );

    // A late observation at A recomputes it; the binding stays closed.
    f.applied(A, &Lease::release(m(2), "10.0.3.0", 9));
    assert_eq!(f.binding(&a, t(0)), closed);
    assert_eq!(f.spans(&a), [(t(0), Some(crossing))]);
    // So does a late O20 of another MAC there, before the crossing.
    f.observed(A, &arp(41, &a), m(3), m(3));
    assert_eq!(f.binding(&a, t(0)), closed);
    assert_eq!(f.spans(&a), [(t(0), Some(crossing))]);

    // An ACK at the crossing time, of a long lease, replaces the binding;
    // the explanation of the new binding lists no exclusion end row.
    f.applied(
        A,
        &Lease {
            secs: Some(200 * 86_400),
            ..Lease::ack(crossing, "10.0.3.0", 9)
        },
    );
    assert_eq!(f.spans(&a), [(t(0), Some(crossing)), (crossing, None)]);
    assert!(exclusion_ends(&f).iter().any(|(at, ..)| *at == ip(&a)));
    let answer = f
        .store
        .dai_resolve(
            CUSTOMER,
            &[DaiResolveItem {
                site: None,
                sensors: Vec::new(),
                channels: Vec::new(),
                ip: ip(&a),
                when: DaiResolveWhen::At(crossing + MINUTE),
            }],
            crate::DaiResolveOptions {
                with_explanation: true,
                ..Default::default()
            },
            m(10),
        )
        .unwrap()
        .remove(0)
        .unwrap();
    let explained = answer.explanation.unwrap().bindings;
    assert_eq!(explained.len(), 1);
    assert_eq!(explained[0].evidence.len(), 1);
    assert!(
        explained[0]
            .evidence
            .iter()
            .all(|evidence| evidence.kind == Kind::DhcpLease)
    );

    // Retention keeps the exclusion end rows as it keeps the binding
    // evidence of their addresses: at A, from the start of the ACK's
    // binding, still in effect, on; elsewhere, while the closed binding is
    // kept.
    assert_eq!(exclusion_ends(&f).len(), 15);
    f.retention(crossing + 180 * DAY);
    assert_eq!(exclusion_ends(&f).len(), 15);
    f.retention(crossing + 180 * DAY + 1);
    assert_eq!(
        exclusion_ends(&f)
            .into_iter()
            .map(|(at, ..)| at)
            .collect::<Vec<_>>(),
        [ip(&a)]
    );
}

#[test]
fn an_exclusion_closes_the_bindings_opened_at_its_own_time() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    // O20 bindings of one MAC at 15 addresses, every one opened at the time
    // of the crossing that follows.
    let crossing = m(5);
    for i in 0..15 {
        f.observed(A, &arp(42, &addr(i)), crossing, crossing);
    }
    assert_eq!(bindings_of_mac(&f, 42).len(), 15);

    // The crossing at that same time closes each of them at its start, so
    // none is left, whichever way the identifier hashes order the rows.
    f.observed(A, &arp(42, &addr(15)), crossing, crossing);
    assert_eq!(bindings_of_mac(&f, 42), []);
    assert_eq!(exclusion_ends(&f).len(), 15);

    // A late observation at an address recomputes it: the exclusion end
    // replays after the O20 of its time, and the binding stays closed.
    f.applied(A, &Lease::release(m(2), "10.0.3.0", 9));
    assert_eq!(bindings_of_mac(&f, 42), []);
    assert_eq!(f.spans(&addr(0)), []);
}

// ---- The creation cap ----

#[test]
fn the_creation_cap_refuses_the_201st_device_of_an_hour() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    let body = |i: u16| {
        let [hi, lo] = i.to_be_bytes();
        arp_body([0x02, 0, 0, 0x01, hi, lo], &format!("10.1.{hi}.{lo}"), None)
    };
    for i in 0..=200 {
        f.enqueue(A, &body(i), t(i64::from(i)), t(i64::from(i)));
    }
    apply_at(&f, A, NOON, NOON);
    assert_eq!(f.devices().len(), 200);
    assert_eq!(f.bindings().len(), 200);
    assert_eq!(f.counter(CUSTOMER, DaiCounterKind::ArpDeviceCapExceeded), 1);
    // The last in apply order was refused: no device, no binding.
    let refused = Identifier::mac("02:00:00:01:00:c8");
    assert!(f.identifier(&refused).is_none());
    assert_eq!(
        decisions(&f, [0x02, 0, 0, 0x01, 0, 200]),
        [(ip("10.1.0.200"), NOON, Some(ArpDecision::Capped))]
    );
    assert_eq!(f.spans("10.1.0.200"), []);
    let date = date_of(NOON).unwrap();
    assert_eq!(
        f.store
            .dai_collection_status(CUSTOMER, NOON)
            .unwrap()
            .arp_device_cap_exceeded,
        [DaiDailyCount { date, count: 1 }]
    );

    // Another one of the same hour is refused too.
    f.enqueue(A, &body(201), m(10), m(10));
    apply_at(&f, A, m(10), NOON + 10 * MINUTE);
    assert_eq!(f.devices().len(), 200);
    assert_eq!(f.counter(CUSTOMER, DaiCounterKind::ArpDeviceCapExceeded), 2);

    // The next hour creates again; a device that exists needs no creation.
    f.enqueue(A, &body(202), m(15), m(15));
    f.enqueue(A, &body(0), m(16), m(16));
    apply_at(&f, A, m(15), NOON + HOUR);
    assert_eq!(f.devices().len(), 201);
    assert_eq!(f.spans("10.1.0.202"), [(m(15), None)]);
    assert_eq!(f.counter(CUSTOMER, DaiCounterKind::ArpDeviceCapExceeded), 2);
}

// ---- Strong bindings ----

#[test]
fn an_o20_at_a_strong_binding_touches_its_own_device_only() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &Lease::ack(m(0), "10.0.0.1", 1));
    let one = f.owner(1);
    // Strong bindings of the device by RADIUS and DHCPv6, seeded.
    for (at, kind) in [
        ("10.0.0.2", Kind::RadiusSession),
        ("10.0.0.3", Kind::Dhcpv6Lease),
    ] {
        let mut row = f.binding("10.0.0.1", m(0));
        row.evidence_kind = kind_number(kind);
        f.put(
            super::super::super::DAI_BINDINGS,
            &binding_key(CUSTOMER, &site, ip(at), m(0)),
            &row,
        );
        f.put(
            super::super::super::DAI_DEVICE_BINDINGS,
            &device_binding_key(CUSTOMER, one, &site, ip(at), m(0)),
            &(),
        );
    }
    let bindings = f.binding_rows(CUSTOMER);
    for (i, at) in [(0, "10.0.0.1"), (1, "10.0.0.2"), (2, "10.0.0.3")] {
        f.observed(A, &arp(1, at), m(2 + i), m(3 + i));
    }
    // Touched; last strong, interval and evidence kind stay.
    assert_eq!(f.binding_rows(CUSTOMER), bindings);
    assert_eq!(f.device(one).last_seen, Some(m(5)));

    // Another device's strong binding: nothing changes.
    f.applied(A, &Lease::ack(m(6), "10.0.0.4", 2));
    let two = f.owner(2);
    let before = (f.device(one), f.device(two), f.binding_rows(CUSTOMER));
    f.observed(A, &arp(1, "10.0.0.4"), m(7), m(8));
    assert_eq!(
        (f.device(one), f.device(two), f.binding_rows(CUSTOMER)),
        before
    );
}

#[test]
fn a_verified_o4_at_an_o20_binding_attaches_no_account_and_extends_nothing() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let account = |name: &str| Identifier {
        kind: IdentifierKind::MachineAccount,
        value: name.to_string(),
    };

    // An O20 binding opened by an O20, stored with its evidence row.
    f.observed(A, &arp(1, "10.0.0.1"), m(1), m(1));
    let one = f.owner(1);
    f.observed(A, &verified("10.0.0.1", "host1$"), m(5), m(6));
    assert!(f.identifier(&account("HOST1$@CORP.EXAMPLE")).is_none());
    assert!(
        f.device(one)
            .identifiers
            .iter()
            .all(|id| id.kind != IdentifierKind::MachineAccount)
    );
    assert_eq!(f.spans("10.0.0.1"), [(m(1), None)]);
    let row = f.binding("10.0.0.1", m(1));
    assert_eq!(row.evidence_kind, kind_number(Kind::ArpPair));
    assert_eq!(row.last_strong, m(1));
    // The device is touched only.
    assert_eq!(f.device(one).last_seen, Some(m(6)));
    let before = f.binding_rows(CUSTOMER);

    // A late RELEASE of another MAC recomputes the address, replaying the
    // O4 over the O20 binding: it still extends nothing.
    f.applied(A, &Lease::release(m(3), "10.0.0.1", 9));
    assert_eq!(f.binding_rows(CUSTOMER), before);
    // A late verified O4 itself, replayed at its position: the same.
    f.observed(A, &verified("10.0.0.1", "host2$"), m(2), m(2));
    assert_eq!(f.binding_rows(CUSTOMER), before);
    assert!(f.identifier(&account("HOST1$@CORP.EXAMPLE")).is_none());
    assert!(f.identifier(&account("HOST2$@CORP.EXAMPLE")).is_none());

    // A seeded O20 binding row of a device an ACK created.
    f.applied(A, &Lease::ack(m(0), "10.0.0.2", 2));
    let two = f.owner(2);
    let mut seeded = f.binding("10.0.0.2", m(0));
    seeded.evidence_kind = kind_number(Kind::ArpPair);
    seeded.server_id = None;
    f.put(
        super::super::super::DAI_BINDINGS,
        &binding_key(CUSTOMER, &site, ip("10.0.0.3"), m(0)),
        &seeded,
    );
    f.put(
        super::super::super::DAI_DEVICE_BINDINGS,
        &device_binding_key(CUSTOMER, two, &site, ip("10.0.0.3"), m(0)),
        &(),
    );
    f.observed(A, &verified("10.0.0.3", "host3$"), m(5), m(6));
    assert!(f.identifier(&account("HOST3$@CORP.EXAMPLE")).is_none());
    assert_eq!(f.binding("10.0.0.3", m(0)), seeded);
    assert_eq!(f.device(two).last_seen, Some(m(6)));
}

#[test]
fn an_ack_replaces_an_open_o20_binding_live_and_on_recomputation() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    // The same device.
    f.observed(A, &arp(1, "10.0.0.1"), m(1), m(1));
    let one = f.owner(1);
    f.applied(A, &Lease::ack(m(3), "10.0.0.1", 1));
    // Another device.
    f.observed(A, &arp(2, "10.0.0.2"), m(1), m(1));
    f.applied(A, &Lease::ack(m(3), "10.0.0.2", 3));
    let check = |f: &Fixture| {
        for (at, n) in [("10.0.0.1", 1), ("10.0.0.2", 3)] {
            assert_eq!(f.spans(at), [(m(1), Some(m(3))), (m(3), None)], "{at}");
            let old = f.binding(at, m(1));
            assert_eq!(old.evidence_kind, kind_number(Kind::ArpPair));
            assert!(!old.end_estimated);
            let new = f.binding(at, m(3));
            assert_eq!(new.device, f.owner(n));
            assert_eq!(new.evidence_kind, kind_number(Kind::DhcpLease));
            assert_eq!(new.evidence_identifier, mac_id(n));
            assert_eq!(new.server_id, Some(ip(SERVER)));
            // 300 s × 2.
            assert_eq!(new.inactivity, 10 * MINUTE);
            assert_eq!(new.last_strong, m(3));
        }
    };
    check(&f);
    assert_eq!(f.binding("10.0.0.1", m(3)).device, one);
    let before = f.binding_rows(CUSTOMER);

    // A late RELEASE of another MAC recomputes each address.
    f.applied(A, &Lease::release(m(2), "10.0.0.1", 9));
    f.applied(A, &Lease::release(m(2), "10.0.0.2", 9));
    check(&f);
    assert_eq!(f.binding_rows(CUSTOMER), before);
}

#[test]
fn a_late_ack_at_the_time_of_an_o20_binding_takes_its_own_inactivity() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.observed(A, &arp(1, "10.0.0.1"), m(1), m(1));
    let one = f.owner(1);
    assert_eq!(f.binding("10.0.0.1", m(1)).inactivity, HOUR);

    // An ACK of the same device at the same time orders before the O20, so
    // it arrives late and recomputes the address: the binding it opens in
    // the replay takes the ACK's inactivity, not the O20 binding's.
    f.applied(A, &Lease::ack(m(1), "10.0.0.1", 1));
    assert_eq!(f.spans("10.0.0.1"), [(m(1), None)]);
    let row = f.binding("10.0.0.1", m(1));
    assert_eq!(row.device, one);
    assert_eq!(row.evidence_kind, kind_number(Kind::DhcpLease));
    assert_eq!(row.server_id, Some(ip(SERVER)));
    // 300 s × 2.
    assert_eq!(row.inactivity, 10 * MINUTE);
    let before = f.binding_rows(CUSTOMER);

    // A late RELEASE of another MAC, ordered before the ACK, recomputes the
    // address again and keeps it.
    f.applied(A, &Lease::release(m(1), "10.0.0.1", 9));
    assert_eq!(f.binding_rows(CUSTOMER), before);
}

// ---- The switch rule ----

#[test]
fn a_switch_takes_the_new_mac_in_two_slots() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.observed(A, &arp(1, "10.0.0.1"), m(0), m(0));
    // One slot: a candidate, no switch.
    f.observed(A, &arp(2, "10.0.0.1"), m(1), m(1));
    assert_eq!(f.spans("10.0.0.1"), [(m(0), None)]);
    assert_eq!(f.count(super::super::super::DAI_ARP_IPS), 1);
    // Applied again into its row, it decides nothing again.
    f.observed(A, &arp(2, "10.0.0.1"), m(2), m(2));
    assert_eq!(f.spans("10.0.0.1"), [(m(0), None)]);
    // Seen on another VLAN in the same slot, a row of its own: the
    // candidate holds the MAC from this slot already, so no switch.
    f.observed(A, &arp_body(mac_n(2), "10.0.0.1", Some(7)), m(3), m(3));
    assert_eq!(f.spans("10.0.0.1"), [(m(0), None)]);
    assert_eq!(f.count(super::super::super::DAI_ARP_IPS), 1);
    // A second slot switches, and clears the candidate.
    f.observed(A, &arp(2, "10.0.0.1"), m(6), m(7));
    assert_eq!(f.spans("10.0.0.1"), [(m(0), Some(m(6))), (m(6), None)]);
    let switched = f.binding("10.0.0.1", m(6));
    assert_eq!(switched.device, f.owner(2));
    assert_eq!(switched.last_strong, m(7));
    assert_eq!(f.count(super::super::super::DAI_ARP_IPS), 0);
    assert_eq!(
        decisions(&f, mac_n(2)),
        [
            (
                ip("10.0.0.1"),
                NOON,
                Some(ArpDecision::Evidence { switched: false })
            ),
            (
                ip("10.0.0.1"),
                NOON,
                Some(ArpDecision::Evidence { switched: false })
            ),
            (
                ip("10.0.0.1"),
                m(5),
                Some(ArpDecision::Evidence { switched: true })
            ),
        ]
    );
}

#[test]
fn the_bound_mac_between_two_sightings_prevents_a_switch() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.observed(A, &arp(1, "10.0.0.1"), m(0), m(0));
    f.observed(A, &arp(2, "10.0.0.1"), m(1), m(1));
    // The bound device's MAC clears the candidate.
    f.observed(A, &arp(1, "10.0.0.1"), m(6), m(6));
    assert_eq!(f.count(super::super::super::DAI_ARP_IPS), 0);
    f.observed(A, &arp(2, "10.0.0.1"), m(11), m(11));
    assert_eq!(f.spans("10.0.0.1"), [(m(0), None)]);
    f.observed(A, &arp(2, "10.0.0.1"), m(16), m(16));
    assert_eq!(f.spans("10.0.0.1"), [(m(0), Some(m(16))), (m(16), None)]);
}

#[test]
fn the_bound_mac_merged_into_its_row_prevents_a_switch() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.observed(A, &arp(1, "10.0.0.1"), m(0), m(0));
    f.observed(A, &arp(2, "10.0.0.1"), m(1), m(1));
    assert_eq!(f.count(super::super::super::DAI_ARP_IPS), 1);
    // The bound device's MAC again in the slot of its first sighting: it
    // merges into its evidence row, and still clears the candidate.
    f.observed(A, &arp(1, "10.0.0.1"), m(2), m(2));
    assert_eq!(decisions(&f, mac_n(1)).len(), 1);
    assert_eq!(f.count(super::super::super::DAI_ARP_IPS), 0);
    f.observed(A, &arp(2, "10.0.0.1"), m(6), m(6));
    assert_eq!(f.spans("10.0.0.1"), [(m(0), None)]);
    f.observed(A, &arp(2, "10.0.0.1"), m(11), m(11));
    assert_eq!(f.spans("10.0.0.1"), [(m(0), Some(m(11))), (m(11), None)]);
}

#[test]
fn an_unchanged_resend_of_the_bound_mac_keeps_a_newer_candidate() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.observed(A, &arp(1, "10.0.0.1"), m(0), m(0));
    f.observed(A, &arp(2, "10.0.0.1"), m(1), m(1));
    assert_eq!(f.count(super::super::super::DAI_ARP_IPS), 1);
    // The bound device's row re-sent unchanged: it was last seen before
    // the candidate was written, so it does not fall between the
    // candidate's sightings and leaves the candidate.
    f.observed(A, &arp(1, "10.0.0.1"), m(0), m(0));
    assert_eq!(decisions(&f, mac_n(1)).len(), 1);
    assert_eq!(f.count(super::super::super::DAI_ARP_IPS), 1);
    f.observed(A, &arp(2, "10.0.0.1"), m(6), m(6));
    assert_eq!(f.spans("10.0.0.1"), [(m(0), Some(m(6))), (m(6), None)]);
    assert_eq!(f.binding("10.0.0.1", m(6)).device, f.owner(2));
    assert_eq!(f.count(super::super::super::DAI_ARP_IPS), 0);
}

#[test]
fn a_candidate_over_an_hour_old_does_not_count() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.update_settings(|settings| settings.no_lease_inactivity_secs = 4 * 3600);
    f.observed(A, &arp(1, "10.0.0.1"), m(0), m(0));
    f.observed(A, &arp(2, "10.0.0.1"), m(1), m(1));
    // 61 minutes later: the candidate counts as absent and is written anew.
    f.observed(A, &arp(2, "10.0.0.1"), m(62), m(62));
    assert_eq!(f.spans("10.0.0.1"), [(m(0), None)]);
    let candidate: ArpCandidate =
        super::super::super::deserialize(&f.rows(super::super::super::DAI_ARP_IPS)[0].1).unwrap();
    assert_eq!(
        (
            candidate.mac.as_str(),
            candidate.slot_start,
            candidate.written
        ),
        ("02:00:00:00:00:02", m(60), m(62))
    );
    f.observed(A, &arp(2, "10.0.0.1"), m(67), m(67));
    assert_eq!(f.spans("10.0.0.1"), [(m(0), Some(m(67))), (m(67), None)]);
}

// ---- Recorded decisions ----

#[test]
fn a_late_o20_recomputes_by_the_recorded_decisions() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    f.observed(A, &arp(1, "10.0.0.1"), m(0), m(0));
    f.observed(A, &arp(2, "10.0.0.1"), m(1), m(1));
    f.observed(A, &arp(2, "10.0.0.1"), m(6), m(6));
    let before = f.binding_rows(CUSTOMER);
    let recorded = [decisions(&f, mac_n(1)), decisions(&f, mac_n(2))];

    // The state an O20 decides from changes: MAC 1 is seen with 16 IP
    // addresses, and MAC 2 is a fresh candidate from another slot, so
    // deciding again would exclude the one and switch at the other's first
    // sighting.
    let seen: ArpMacRow = (0..16)
        .map(|i| (ip(&format!("10.9.0.{i}")), m(0)))
        .collect();
    f.put(
        super::super::super::DAI_ARP_MACS,
        &arp_mac_key(CUSTOMER, &site, "02:00:00:00:00:01", None),
        &seen,
    );
    f.put(
        super::super::super::DAI_ARP_IPS,
        &address_key(CUSTOMER, &site, ip("10.0.0.1")),
        &ArpCandidate {
            mac: "02:00:00:00:00:02".to_string(),
            slot_start: NOON - FIVE_MINUTES,
            written: m(0),
        },
    );

    // A late O20 of a third MAC recomputes the address.
    f.observed(A, &arp(3, "10.0.0.1"), m(3), m(3));
    assert_eq!(f.binding_rows(CUSTOMER), before);
    assert_eq!([decisions(&f, mac_n(1)), decisions(&f, mac_n(2))], recorded);
    assert_eq!(
        decisions(&f, mac_n(3)),
        [(
            ip("10.0.0.1"),
            NOON,
            Some(ArpDecision::Evidence { switched: false })
        )]
    );
}

#[test]
fn a_late_o20_decides_against_the_bindings_of_its_time() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.observed(A, &arp(1, "10.0.0.1"), m(0), m(0));
    f.observed(A, &arp(2, "10.0.0.1"), m(1), m(1));
    // Later binding evidence that changes nothing at the address.
    f.applied(A, &Lease::release(m(20), "10.0.0.1", 9));
    // MAC 2 in a second slot, late: decided in its place in the replay,
    // where MAC 1's binding is open and the candidate holds MAC 2, it
    // switches the binding at its time.
    f.observed(A, &arp(2, "10.0.0.1"), m(6), m(6));
    assert_eq!(f.spans("10.0.0.1"), [(m(0), Some(m(6))), (m(6), None)]);
    assert_eq!(f.binding("10.0.0.1", m(6)).device, f.owner(2));
    assert_eq!(
        decisions(&f, mac_n(2))
            .into_iter()
            .map(|(.., decision)| decision)
            .collect::<Vec<_>>(),
        [
            Some(ArpDecision::Evidence { switched: false }),
            Some(ArpDecision::Evidence { switched: true })
        ]
    );
}

#[test]
fn a_merged_o20_moves_its_counted_last_seen_and_decides_nothing_again() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let counting = |f: &Fixture, mac: &str| -> Option<ArpMacRow> {
        f.rows(super::super::super::DAI_ARP_MACS)
            .into_iter()
            .find(|(key, _)| **key == *arp_mac_key(CUSTOMER, &site, mac, None))
            .map(|(_, value)| super::super::super::deserialize(&value).unwrap())
    };
    // `n` other IP addresses of the MAC, counted at the slot's start.
    let others =
        |n: usize| -> ArpMacRow { (0..n).map(|i| (ip(&format!("10.9.0.{i}")), m(0))).collect() };

    // Evidence: a re-send whose last seen time is later moves the IP
    // address's counted time to it, while 16 other addresses in the
    // counting row, which would exclude it if it decided again, change
    // nothing: it extends its binding, closes nothing and is still
    // evidence.
    let mac = "02:00:00:00:00:3c";
    f.observed(A, &arp(60, "10.0.0.1"), m(0), m(0));
    let mut seen = others(16);
    seen.insert(ip("10.0.0.1"), m(0));
    f.put(
        super::super::super::DAI_ARP_MACS,
        &arp_mac_key(CUSTOMER, &site, mac, None),
        &seen,
    );
    f.observed(A, &arp(60, "10.0.0.1"), m(0), m(3));
    assert_eq!(counting(&f, mac).unwrap().get(&ip("10.0.0.1")), Some(&m(3)));
    assert_eq!(f.spans("10.0.0.1"), [(m(0), None)]);
    assert_eq!(f.binding("10.0.0.1", m(0)).last_strong, m(3));
    assert_eq!(exclusion_ends(&f), []);
    assert_eq!(
        decisions(&f, mac_n(60)),
        [(
            ip("10.0.0.1"),
            NOON,
            Some(ArpDecision::Evidence { switched: false })
        )]
    );
    // A re-send whose last seen time is not later leaves the counted time.
    f.observed(A, &arp(60, "10.0.0.1"), m(1), m(2));
    assert_eq!(counting(&f, mac).unwrap().get(&ip("10.0.0.1")), Some(&m(3)));

    // Excluded by the threshold: the re-send moves the counted time too,
    // and with the counting row emptied, where deciding again would bind
    // it, it still binds nothing.
    let mac = "02:00:00:00:00:3d";
    f.put(
        super::super::super::DAI_ARP_MACS,
        &arp_mac_key(CUSTOMER, &site, mac, None),
        &others(15),
    );
    f.observed(A, &arp(61, "10.0.0.2"), m(0), m(0));
    assert_eq!(
        decisions(&f, mac_n(61)),
        [(ip("10.0.0.2"), NOON, Some(ArpDecision::Threshold))]
    );
    f.put(
        super::super::super::DAI_ARP_MACS,
        &arp_mac_key(CUSTOMER, &site, mac, None),
        &ArpMacRow::new(),
    );
    f.observed(A, &arp(61, "10.0.0.2"), m(0), m(4));
    assert_eq!(
        counting(&f, mac),
        Some(ArpMacRow::from([(ip("10.0.0.2"), m(4))]))
    );
    assert_eq!(f.spans("10.0.0.2"), []);
    assert_eq!(
        decisions(&f, mac_n(61)),
        [(ip("10.0.0.2"), NOON, Some(ArpDecision::Threshold))]
    );

    // A virtual MAC was never counted, and its re-send counts nothing.
    let vrrp = [0x00, 0x00, 0x5e, 0x00, 0x01, 0x07];
    f.observed(A, &arp_body(vrrp, "10.0.0.3", None), m(0), m(0));
    f.observed(A, &arp_body(vrrp, "10.0.0.3", None), m(0), m(4));
    assert_eq!(counting(&f, "00:00:5e:00:01:07"), None);
    assert_eq!(
        decisions(&f, vrrp),
        [(ip("10.0.0.3"), NOON, Some(ArpDecision::VirtualMac))]
    );

    // Retention keeps the IP address for 24 hours from its merged time.
    f.retention(m(0) + DAY + 1);
    assert!(
        counting(&f, "02:00:00:00:00:3c")
            .unwrap()
            .contains_key(&ip("10.0.0.1"))
    );
    f.retention(m(3) + DAY + 1);
    assert_eq!(counting(&f, "02:00:00:00:00:3c"), None);
}

// ---- Retention, deletion and backup ----

#[test]
fn retention_expires_the_o20_state() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.observed(A, &arp(50, "10.0.0.1"), m(0), m(0));
    f.observed(A, &arp(51, "10.0.0.1"), m(1), m(1));
    f.observed(A, &arp(51, "10.0.0.2"), m(30), m(30));
    let counts = |f: &Fixture| {
        [
            super::super::super::DAI_ARP_MACS,
            super::super::super::DAI_ARP_IPS,
            super::super::super::DAI_ARP_CREATIONS,
        ]
        .map(|family| f.count(family))
    };
    assert_eq!(counts(&f), [2, 1, 1]);
    // The hour of application time [`NOON`] is in ends at 12:45.
    f.retention(m(44));
    assert_eq!(counts(&f), [2, 1, 1]);
    f.retention(m(1) + HOUR);
    assert_eq!(counts(&f), [2, 1, 0]);
    f.retention(m(1) + HOUR + 1);
    assert_eq!(counts(&f), [2, 0, 0]);
    f.retention(m(0) + DAY);
    assert_eq!(counts(&f), [2, 0, 0]);
    f.retention(m(0) + DAY + 1);
    assert_eq!(counts(&f), [1, 0, 0]);
    f.retention(m(1) + DAY + 1);
    let row: ArpMacRow =
        super::super::super::deserialize(&f.rows(super::super::super::DAI_ARP_MACS)[0].1).unwrap();
    assert_eq!(row, ArpMacRow::from([(ip("10.0.0.2"), m(30))]));
    f.retention(m(30) + DAY + 1);
    assert_eq!(counts(&f), [0, 0, 0]);
}

#[test]
fn customer_deletion_erases_the_o20_state() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    for i in 0..16 {
        f.observed(A, &arp(60, &addr(i)), t(i), t(i));
    }
    f.observed(A, &arp(61, &addr(20)), t(20), t(20));
    f.observed(A, &arp(62, &addr(20)), t(21), t(21));
    let dai = f.dai();
    dai.write(|txn| dai.add_counter(txn, CUSTOMER, DaiCounterKind::ArpDeviceCapExceeded, NOON, 1))
        .unwrap();
    assert_eq!(exclusion_ends(&f).len(), 15);
    for family in [
        super::super::super::DAI_ARP_MACS,
        super::super::super::DAI_ARP_IPS,
        super::super::super::DAI_ARP_CREATIONS,
    ] {
        assert!(!f.rows_of(family, CUSTOMER).is_empty(), "{family}");
    }
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    for family in [
        super::super::super::DAI_ARP_MACS,
        super::super::super::DAI_ARP_IPS,
        super::super::super::DAI_ARP_CREATIONS,
        super::super::super::DAI_EVIDENCE,
    ] {
        assert_eq!(f.rows_of(family, CUSTOMER), [], "{family}");
    }
    assert_eq!(exclusion_ends(&f), []);
    assert_eq!(f.counter(CUSTOMER, DaiCounterKind::ArpDeviceCapExceeded), 0);
}

#[test]
fn backup_online_restore_keeps_the_o20_state() {
    let mut f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.observed(A, &arp(70, "10.0.0.1"), m(0), m(0));
    f.observed(A, &arp(71, "10.0.0.1"), m(1), m(1));
    let families = [
        super::super::super::DAI_ARP_MACS,
        super::super::super::DAI_ARP_IPS,
        super::super::super::DAI_ARP_CREATIONS,
    ];
    let before = families.map(|family| f.rows(family));
    assert!(before.iter().all(|rows| !rows.is_empty()));
    Rc::get_mut(&mut f.store).unwrap().backup(true, 1).unwrap();
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert!(families.iter().all(|family| f.count(family) == 0));
    Rc::get_mut(&mut f.store)
        .unwrap()
        .restore_from_latest_backup()
        .unwrap();
    assert_eq!(families.map(|family| f.rows(family)), before);
}
