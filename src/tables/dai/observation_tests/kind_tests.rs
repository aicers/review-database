//! Tests of the observation kinds a customer turns on and off: storing them,
//! their receipt filters and their cursors.

use review_protocol::types::{
    DaiAccountSource, DaiAcctStatus, DaiDhcpClientMsg, DaiDhcpv6Msg, DaiLocalNameSource,
    DaiNeighborClaim,
};

use super::*;

const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];

/// Writes `customer`'s settings with identification `enabled` and the
/// settable kinds `kinds` on, at `now`.
fn set_kinds(dai: &Dai<'_>, customer: u32, enabled: bool, kinds: &[Kind], now: i64) {
    let revision = dai.settings(customer).unwrap().revision;
    let update = DaiSettingsUpdate {
        observation_kinds: kinds.to_vec(),
        ..settings_update(enabled)
    };
    dai.set_settings(customer, revision, &update, &now).unwrap();
}

/// Every settable kind.
fn all_settable() -> Vec<Kind> {
    SETTABLE_KINDS.to_vec()
}

/// The default kinds without `kind`.
fn defaults_without(kind: Kind) -> Vec<Kind> {
    DaiSettings::default()
        .enabled_observation_kinds()
        .into_iter()
        .filter(|other| *other != kind)
        .collect()
}

fn fingerprint() -> DaiObservationBody {
    DaiObservationBody::DhcpFingerprint {
        mac: MAC,
        msg: DaiDhcpClientMsg::Discover,
        param_req_list: vec![1, 3, 6],
        class_id: b"MSFT 5.0".to_vec(),
        client_id_type: Some(1),
        client_arch: vec![7],
        lease_secs: Some(3600),
        htype: 1,
        hops: 0,
        flags: 0,
        sname: "boot".to_string(),
        file: "pxe".to_string(),
        ip_ttl: Some(128),
        renewing: false,
    }
}

fn account() -> DaiObservationBody {
    DaiObservationBody::AccountString {
        client_ip: ip("10.0.0.2"),
        server_ip: ip("10.0.0.250"),
        source: DaiAccountSource::Ldap,
        account: "alice".to_string(),
        success: Some(true),
    }
}

fn mdns(services: Vec<String>, txt: Vec<String>) -> DaiObservationBody {
    DaiObservationBody::MdnsAdvert {
        ip: ip("10.0.0.3"),
        host: "printer.local".to_string(),
        services,
        txt,
    }
}

fn arp() -> DaiObservationBody {
    DaiObservationBody::ArpPair {
        mac: MAC,
        ip: ip("10.0.0.4"),
        vlan: Some(10),
        gratuitous: false,
    }
}

fn syn(options: Vec<u8>) -> DaiObservationBody {
    DaiObservationBody::SynFingerprint {
        ip: ip("10.0.0.5"),
        mac: Some(MAC),
        ip_ttl: 64,
        df: true,
        tcp_flags: 2,
        window: 64_240,
        window_scale: Some(7),
        mss: Some(1460),
        options,
    }
}

fn radius(time: i64) -> DaiObservationBody {
    DaiObservationBody::RadiusSession {
        time,
        status: DaiAcctStatus::Start,
        session_id: "s1".to_string(),
        user: "bob".to_string(),
        calling_station_id: "02-00-00-00-00-01".to_string(),
        calling_mac: Some(MAC),
        called_station_id: "ap1".to_string(),
        framed_ip: Some(ip("10.0.0.6")),
        nas_ip: ip("10.0.0.240"),
        nas_id: "nas".to_string(),
        nas_port: 1,
        nas_port_id: "port1".to_string(),
        nas_port_type: 19,
        server_ip: ip("10.0.0.241"),
    }
}

fn nbns() -> DaiObservationBody {
    DaiObservationBody::NbnsLlmnrName {
        ip: ip("10.0.0.7"),
        name: "DESKTOP".to_string(),
        source: DaiLocalNameSource::Nbns,
        suffix: Some(0),
        unit_id: None,
    }
}

fn ssdp() -> DaiObservationBody {
    DaiObservationBody::SsdpAdvert {
        ip: ip("10.0.0.8"),
        kind: "upnp:rootdevice".to_string(),
        usn: "uuid:1".to_string(),
        server: "Linux UPnP/1.0".to_string(),
    }
}

fn dhcpv6(time: i64, duid: Vec<u8>, server_duid: Vec<u8>) -> DaiObservationBody {
    DaiObservationBody::Dhcpv6Lease {
        time,
        msg: DaiDhcpv6Msg::Reply,
        duid,
        duid_type: 3,
        duid_mac: Some(MAC),
        iaid: 1,
        ip: ip("fd00::9"),
        prefix_len: None,
        valid_lifetime: 7200,
        preferred_lifetime: 3600,
        server_duid,
        server_ip: ip("fd00::1"),
        link_addr: None,
    }
}

fn ndp(claim: DaiNeighborClaim) -> DaiObservationBody {
    DaiObservationBody::NeighborDiscovery {
        mac: MAC,
        ip: ip("fd00::4"),
        vlan: Some(10),
        claim,
        router: true,
    }
}

/// One body of each settable kind, timed at `time` where it has a time.
fn bodies(time: i64) -> Vec<DaiObservationBody> {
    vec![
        fingerprint(),
        account(),
        mdns(vec!["_ipp._tcp".to_string()], vec!["rp=ipp".to_string()]),
        arp(),
        syn(vec![2, 4, 5, 180]),
        radius(time),
        nbns(),
        ssdp(),
        dhcpv6(time, vec![0, 3, 0, 1, 2, 0, 0, 0, 0, 1], vec![0, 1]),
        ndp(DaiNeighborClaim::Claimed),
    ]
}

fn observation(body: DaiObservationBody, first: i64, last: i64) -> DaiObservation {
    DaiObservation {
        first_seen: first,
        last_seen: last,
        count: 1,
        body,
        channel: None,
    }
}

/// Stores `observations` as one send of (`sensor`, `kind`) in the slot
/// starting at [`at`]`(0)`.
fn send(f: &Fixture, sensor: &str, kind: Kind, observations: Vec<DaiObservation>) {
    f.stored(&f.batch(sensor, kind, at(0), observations), at(6));
}

fn filtered(f: &Fixture) -> u64 {
    f.counter(CUSTOMER, DaiCounterKind::FilteredAtReceipt, at(6))
}

// ---- Storing ----

#[test]
fn every_settable_kind_is_stored_keyed_by_all_its_fields_and_merged() {
    let f = setup();
    set_kinds(&f.dai(), CUSTOMER, true, &all_settable(), at(-50));
    f.cursors(&[A], at(0));
    for body in bodies(at(1)) {
        let kind = super::super::observation::body_kind(&body);
        // The same identifier twice merges into one row with the widest
        // times.
        let (first, last) = if matches!(
            body,
            DaiObservationBody::RadiusSession { .. } | DaiObservationBody::Dhcpv6Lease { .. }
        ) {
            (at(1), at(1))
        } else {
            (at(2), at(3))
        };
        send(
            &f,
            A,
            kind,
            vec![
                observation(body.clone(), first, last),
                observation(body.clone(), at(1), at(1)),
            ],
        );
        let rows: Vec<_> = f
            .observations()
            .into_iter()
            .filter(|(_, row_kind, _, _)| *row_kind == kind)
            .collect();
        assert_eq!(rows.len(), 1, "{kind:?}");
        let (sensor, _, slot, row) = &rows[0];
        assert_eq!((sensor.as_str(), *slot), (A, at(0)));
        assert_eq!(row.body, body);
        assert_eq!((row.first_seen, row.last_seen), (at(1), last));
    }
    assert_eq!(filtered(&f), 0);
    assert_eq!(f.pending().len(), 10);
}

#[test]
#[allow(clippy::too_many_lines)] // One expected tuple per settable kind.
fn the_identifier_of_a_settable_kind_is_every_field() {
    assert_eq!(
        identifier_hash(&fingerprint()).unwrap(),
        expected_hash(&(
            MAC,
            DaiDhcpClientMsg::Discover,
            vec![1_u8, 3, 6],
            b"MSFT 5.0".to_vec(),
            Some(1_u8),
            vec![7_u16],
            Some(3600_u32),
            1_u8,
            0_u8,
            0_u16,
            "boot",
            "pxe",
            Some(128_u8),
            false,
        ))
    );
    assert_eq!(
        identifier_hash(&account()).unwrap(),
        expected_hash(&(
            ip("10.0.0.2"),
            ip("10.0.0.250"),
            DaiAccountSource::Ldap,
            "alice",
            Some(true),
        ))
    );
    assert_eq!(
        identifier_hash(&mdns(vec!["a".to_string()], vec!["b".to_string()])).unwrap(),
        expected_hash(&(ip("10.0.0.3"), "printer.local", vec!["a"], vec!["b"]))
    );
    assert_eq!(
        identifier_hash(&arp()).unwrap(),
        expected_hash(&(MAC, ip("10.0.0.4"), Some(10_u16), false))
    );
    for claim in [
        DaiNeighborClaim::Claimed,
        DaiNeighborClaim::Confirmed,
        DaiNeighborClaim::Tentative,
    ] {
        assert_eq!(
            identifier_hash(&ndp(claim)).unwrap(),
            expected_hash(&(MAC, ip("fd00::4"), Some(10_u16), claim, true))
        );
    }
    assert_eq!(
        identifier_hash(&syn(vec![2, 4])).unwrap(),
        expected_hash(&(
            ip("10.0.0.5"),
            Some(MAC),
            64_u8,
            true,
            2_u8,
            64_240_u16,
            Some(7_u8),
            Some(1460_u16),
            vec![2_u8, 4],
        ))
    );
    assert_eq!(
        identifier_hash(&radius(at(1))).unwrap(),
        expected_hash(&(
            at(1),
            DaiAcctStatus::Start,
            "s1",
            "bob",
            "02-00-00-00-00-01",
            Some(MAC),
            "ap1",
            Some(ip("10.0.0.6")),
            ip("10.0.0.240"),
            "nas",
            1_u32,
            "port1",
            19_u32,
            ip("10.0.0.241"),
        ))
    );
    assert_eq!(
        identifier_hash(&nbns()).unwrap(),
        expected_hash(&(
            ip("10.0.0.7"),
            "DESKTOP",
            DaiLocalNameSource::Nbns,
            Some(0_u8),
            None::<[u8; 6]>,
        ))
    );
    assert_eq!(
        identifier_hash(&ssdp()).unwrap(),
        expected_hash(&(
            ip("10.0.0.8"),
            "upnp:rootdevice",
            "uuid:1",
            "Linux UPnP/1.0"
        ))
    );
    assert_eq!(
        identifier_hash(&dhcpv6(at(1), vec![1], vec![2])).unwrap(),
        expected_hash(&(
            at(1),
            DaiDhcpv6Msg::Reply,
            vec![1_u8],
            3_u16,
            Some(MAC),
            1_u32,
            ip("fd00::9"),
            None::<u8>,
            7200_u32,
            3600_u32,
            vec![2_u8],
            ip("fd00::1"),
            None::<IpAddr>,
        ))
    );
    // The time is part of the identifier.
    assert_ne!(
        identifier_hash(&radius(at(1))).unwrap(),
        identifier_hash(&radius(at(2))).unwrap()
    );
}

// ---- Receipt filters ----

#[test]
#[allow(clippy::too_many_lines)] // Every field the limit covers, at and over it.
fn byte_fields_and_string_list_elements_over_512_bytes_are_dropped() {
    let f = setup();
    set_kinds(&f.dai(), CUSTOMER, true, &all_settable(), at(-50));
    f.cursors(&[A], at(0));
    let at_limit = "x".repeat(512);
    let over = "x".repeat(513);
    let cases: Vec<(Kind, DaiObservationBody, DaiObservationBody)> = vec![
        (
            Kind::MdnsAdvert,
            mdns(vec![at_limit.clone(), "a".to_string()], Vec::new()),
            mdns(vec!["a".to_string(), over.clone()], Vec::new()),
        ),
        (
            Kind::MdnsAdvert,
            mdns(Vec::new(), vec![at_limit.clone()]),
            mdns(Vec::new(), vec!["b".to_string(), over.clone()]),
        ),
        (Kind::SynFingerprint, syn(vec![0; 512]), syn(vec![0; 513])),
        (
            Kind::Dhcpv6Lease,
            dhcpv6(at(1), vec![0; 512], Vec::new()),
            dhcpv6(at(1), vec![0; 513], Vec::new()),
        ),
        (
            Kind::Dhcpv6Lease,
            dhcpv6(at(1), vec![1], vec![0; 512]),
            dhcpv6(at(1), vec![1], vec![0; 513]),
        ),
    ];
    let mut expected_filtered = 0;
    let mut expected_rows = 0;
    for (kind, kept, dropped) in cases {
        send(
            &f,
            A,
            kind,
            vec![
                observation(kept, at(1), at(1)),
                observation(dropped, at(1), at(1)),
            ],
        );
        expected_filtered += 1;
        expected_rows += 1;
        assert_eq!(filtered(&f), expected_filtered, "{kind:?}");
        assert_eq!(f.observations().len(), expected_rows, "{kind:?}");
    }

    // The byte fields of a DHCP lease, and the byte and string fields of a
    // DHCP fingerprint, a RADIUS session and an SSDP advertisement.
    let with_chaddr = |len: usize| {
        let mut observation = lease(at(1), None);
        if let DaiObservationBody::DhcpLease { chaddr, .. } = &mut observation.body {
            *chaddr = vec![0; len];
        }
        observation
    };
    let with_client_id = |len: usize| {
        let mut observation = lease(at(2), None);
        if let DaiObservationBody::DhcpLease { client_id, .. } = &mut observation.body {
            *client_id = Some(vec![0; len]);
        }
        observation.first_seen = at(2);
        observation.last_seen = at(2);
        observation
    };
    send(
        &f,
        A,
        Kind::DhcpLease,
        vec![
            with_chaddr(512),
            with_chaddr(513),
            with_client_id(512),
            with_client_id(513),
        ],
    );
    expected_filtered += 2;
    expected_rows += 2;
    assert_eq!(filtered(&f), expected_filtered);
    assert_eq!(f.observations().len(), expected_rows);

    let fingerprint_with = |change: fn(&mut DaiObservationBody, usize), len| {
        let mut body = fingerprint();
        change(&mut body, len);
        observation(body, at(1), at(1))
    };
    let changes: [fn(&mut DaiObservationBody, usize); 4] = [
        |body, len| {
            if let DaiObservationBody::DhcpFingerprint { param_req_list, .. } = body {
                *param_req_list = vec![0; len];
            }
        },
        |body, len| {
            if let DaiObservationBody::DhcpFingerprint { class_id, .. } = body {
                *class_id = vec![0; len];
            }
        },
        |body, len| {
            if let DaiObservationBody::DhcpFingerprint { sname, .. } = body {
                *sname = "s".repeat(len);
            }
        },
        |body, len| {
            if let DaiObservationBody::DhcpFingerprint { file, .. } = body {
                *file = "f".repeat(len);
            }
        },
    ];
    let mut observations = Vec::new();
    for change in changes {
        observations.push(fingerprint_with(change, 512));
        observations.push(fingerprint_with(change, 513));
    }
    send(&f, A, Kind::DhcpFingerprint, observations);
    expected_filtered += 4;
    expected_rows += 4;
    assert_eq!(filtered(&f), expected_filtered);
    assert_eq!(f.observations().len(), expected_rows);

    let mut long_user = radius(at(1));
    if let DaiObservationBody::RadiusSession { nas_port_id, .. } = &mut long_user {
        *nas_port_id = over.clone();
    }
    let mut long_server = ssdp();
    if let DaiObservationBody::SsdpAdvert { server, .. } = &mut long_server {
        *server = over.clone();
    }
    send(
        &f,
        A,
        Kind::RadiusSession,
        vec![observation(long_user, at(1), at(1))],
    );
    send(
        &f,
        A,
        Kind::SsdpAdvert,
        vec![observation(long_server, at(1), at(1))],
    );
    expected_filtered += 2;
    assert_eq!(filtered(&f), expected_filtered);
    assert_eq!(f.observations().len(), expected_rows);
}

#[test]
fn a_radius_or_dhcpv6_time_outside_the_slot_is_dropped() {
    let f = setup();
    f.cursors(&[A], at(0));
    send(
        &f,
        A,
        Kind::RadiusSession,
        vec![
            observation(radius(at(1)), at(1), at(1)),
            observation(radius(at(5)), at(1), at(1)),
            observation(radius(at(0) - 1), at(1), at(1)),
        ],
    );
    assert_eq!(filtered(&f), 2);
    send(
        &f,
        A,
        Kind::Dhcpv6Lease,
        vec![
            observation(dhcpv6(at(4), vec![1], vec![2]), at(1), at(1)),
            observation(dhcpv6(at(5), vec![1], vec![2]), at(1), at(1)),
        ],
    );
    assert_eq!(filtered(&f), 3);
    let kinds: Vec<Kind> = f
        .observations()
        .into_iter()
        .map(|(_, kind, _, _)| kind)
        .collect();
    assert_eq!(kinds, [Kind::RadiusSession, Kind::Dhcpv6Lease]);
}

#[test]
fn a_part_of_a_disabled_kind_is_dropped_and_counted() {
    let f = setup();
    f.cursors(&[A], at(-30));
    // Turned off after the cursor row was created: the row stays, and a
    // send of the kind is handled as any other, its observations dropped.
    set_kinds(
        &f.dai(),
        CUSTOMER,
        true,
        &defaults_without(Kind::ArpPair),
        at(-20),
    );
    let mut batch = f.batch(
        A,
        Kind::ArpPair,
        at(0),
        vec![
            observation(arp(), at(1), at(1)),
            observation(arp(), at(2), at(2)),
        ],
    );
    batch.late_slots = vec![late(Kind::ArpPair, at(-5), MINUTE)];
    let marks = f.stored(&batch, at(6));
    assert_eq!(marks.len(), 1);
    assert_eq!(filtered(&f), 2);
    assert_eq!(f.observations().len(), 0);
    assert_eq!(f.pending().len(), 0);
    assert_eq!(f.earliest(A, Kind::ArpPair), None);
    let row = f.row(A, Kind::ArpPair).unwrap();
    assert!(row.first_send_finished);
    let dai = f.dai();
    let state: Option<i64> = dai
        .read(|txn| Dai::get_row(txn, &dai.sensor_kind_state, &pair_key(A, Kind::ArpPair)))
        .unwrap();
    assert_eq!(state, None);

    // A disabled kind with no cursor row is resynced, as any other.
    let batch = f.batch(
        A,
        Kind::SynFingerprint,
        at(0),
        vec![observation(syn(Vec::new()), at(1), at(1))],
    );
    assert!(matches!(
        f.store(&batch, at(6)),
        DaiStoreOutcome::Resync { .. }
    ));
    assert_eq!(filtered(&f), 2);
}

// ---- Cursors ----

#[test]
fn a_disabled_kind_gets_no_cursor_entry_and_no_row() {
    let f = setup();
    let cursors = f.cursors(&[A, D], at(0));
    assert!(
        cursors
            .entries
            .iter()
            .all(|entry| entry.kind != Kind::SynFingerprint)
    );
    assert!(
        cursors
            .entries
            .iter()
            .any(|entry| entry.kind == Kind::ArpPair && entry.sensor == A)
    );
    assert_eq!(f.row(A, Kind::SynFingerprint), None);
    assert_eq!(f.row(D, Kind::SynFingerprint), None);

    // Turning ARP off keeps its row as it is and drops its entry.
    let arp_row = f.row(A, Kind::ArpPair).unwrap();
    set_kinds(
        &f.dai(),
        CUSTOMER,
        true,
        &defaults_without(Kind::ArpPair),
        at(10),
    );
    let before = f.dump();
    let cursors = f.cursors(&[A], at(20));
    assert_eq!(f.dump(), before);
    let kinds: Vec<Kind> = cursors.entries.iter().map(|entry| entry.kind).collect();
    let expected: Vec<Kind> = KINDS
        .into_iter()
        .filter(|kind| *kind != Kind::ArpPair && *kind != Kind::SynFingerprint)
        .collect();
    assert_eq!(kinds, expected);
    assert_eq!(f.row(A, Kind::ArpPair), Some(arp_row));
    // The other customer keeps its defaults.
    assert!(
        f.cursors(&[D], at(20))
            .entries
            .iter()
            .any(|entry| entry.kind == Kind::ArpPair)
    );
}

#[test]
fn turning_a_kind_on_moves_its_rows_and_creates_the_missing_ones() {
    let f = setup();
    f.cursors(&[A, D], at(-30));
    let mut batch = f.batch(A, Kind::ArpPair, at(5), Vec::new());
    batch.late_slots = vec![late(Kind::ArpPair, at(-5), MINUTE)];
    f.stored(&batch, at(11));
    let row = f.row(A, Kind::ArpPair).unwrap();
    assert_eq!(row.confirmed.len(), 1);
    assert_eq!(row.marks.len(), 1);
    let dns_row = f.row(A, Kind::DnsName).unwrap();
    let epoch = f.store.dai_sensor_config_epoch(A).unwrap();

    set_kinds(
        &f.dai(),
        CUSTOMER,
        true,
        &defaults_without(Kind::ArpPair),
        at(30),
    );
    assert_eq!(f.row(A, Kind::ArpPair).unwrap(), row);
    let mut on = DaiSettings::default().enabled_observation_kinds();
    on.push(Kind::SynFingerprint);
    set_kinds(&f.dai(), CUSTOMER, true, &on, at(62));
    assert_eq!(f.store.dai_sensor_config_epoch(A).unwrap(), epoch + 2);

    // A's ARP row moves, keeping its delays and finished send.
    let moved = f.row(A, Kind::ArpPair).unwrap();
    assert_eq!(moved.read_floor, at(62));
    assert_eq!(moved.cursor, at(60));
    assert!(moved.confirmed.is_empty(), "{:?}", moved.confirmed);
    assert!(moved.marks.is_empty(), "{:?}", moved.marks);
    assert_eq!(moved.delays, row.delays);
    assert!(moved.first_send_finished);
    // The missing rows of the kinds turned on are created there.
    for (sensor, kind) in [
        (A, Kind::SynFingerprint),
        (B, Kind::ArpPair),
        (B, Kind::SynFingerprint),
    ] {
        let created = f.row(sensor, kind).unwrap();
        assert_eq!(created.read_floor, at(62), "{sensor} {kind:?}");
        assert_eq!(created.cursor, at(60));
        assert!(!created.first_send_finished);
    }
    // Other kinds and other customers stay.
    assert_eq!(f.row(A, Kind::DnsName).unwrap(), dns_row);
    assert_eq!(f.row(D, Kind::ArpPair).unwrap().read_floor, at(-30));
    assert_eq!(f.row(D, Kind::SynFingerprint), None);
    // A name two customers give is no customer sensor: no row is created.
    assert_eq!(f.row(SHARED, Kind::SynFingerprint), None);
    // The entries now include them.
    let cursors = f.cursors(&[A], at(70));
    let entry = cursors
        .entries
        .iter()
        .find(|entry| entry.kind == Kind::SynFingerprint)
        .unwrap();
    assert_eq!((entry.read_floor, entry.cursor), (at(62), at(60)));
}

#[test]
fn turning_a_kind_on_leaves_the_rows_of_a_sensor_another_customer_now_has() {
    let f = setup();
    // C is listed on a site of the customer, reads its cursors, then moves
    // to the other customer; the site still lists it.
    f.dai()
        .create_site(CUSTOMER, "east", &[C.to_string()], &[], &at(-40))
        .unwrap();
    f.cursors(&[A, C], at(-30));
    set_kinds(
        &f.dai(),
        CUSTOMER,
        false,
        &defaults_without(Kind::ArpPair),
        at(-20),
    );
    change_node(&f, "c", OTHER, at(-15));
    let site = f
        .dai()
        .sites(CUSTOMER)
        .unwrap()
        .into_iter()
        .find(|site| site.name == "east")
        .unwrap();
    assert_eq!(site.sensors, [C.to_string()]);
    f.cursors(&[C], at(-10));
    let foreign: Vec<_> = KINDS.into_iter().map(|kind| f.row(C, kind)).collect();
    assert!(f.row(C, Kind::ArpPair).is_some());
    assert_eq!(f.row(C, Kind::SynFingerprint), None);

    // Turning identification, ARP and SYN on together moves A's rows only.
    let mut on = DaiSettings::default().enabled_observation_kinds();
    on.push(Kind::SynFingerprint);
    set_kinds(&f.dai(), CUSTOMER, true, &on, at(62));
    assert_eq!(f.row(A, Kind::ArpPair).unwrap().read_floor, at(62));
    assert_eq!(f.row(A, Kind::DnsName).unwrap().read_floor, at(62));
    assert_eq!(f.row(A, Kind::SynFingerprint).unwrap().read_floor, at(62));
    let after: Vec<_> = KINDS.into_iter().map(|kind| f.row(C, kind)).collect();
    assert_eq!(after, foreign);
}

#[test]
fn turning_identification_on_moves_only_the_rows_of_kinds_on() {
    let f = setup();
    f.cursors(&[A], at(-30));
    set_kinds(
        &f.dai(),
        CUSTOMER,
        false,
        &defaults_without(Kind::ArpPair),
        at(-20),
    );
    let arp_row = f.row(A, Kind::ArpPair).unwrap();
    set_kinds(
        &f.dai(),
        CUSTOMER,
        true,
        &defaults_without(Kind::ArpPair),
        at(62),
    );
    assert_eq!(f.row(A, Kind::ArpPair).unwrap(), arp_row);
    assert_eq!(f.row(A, Kind::DnsName).unwrap().read_floor, at(62));
}

#[test]
fn a_row_created_later_reads_from_its_kind_enable_time() {
    let f = setup();
    let mut on = DaiSettings::default().enabled_observation_kinds();
    on.push(Kind::SynFingerprint);
    set_kinds(&f.dai(), CUSTOMER, true, &on, at(20));
    // A sensor added to the customer after the kind was turned on.
    f.store
        .node_map()
        .put(&node("n", CUSTOMER, "n.example"))
        .unwrap();
    let added = "piglet.n.example";
    let cursors = f.cursors(&[added], at(10));
    for entry in &cursors.entries {
        let expected = if entry.kind == Kind::SynFingerprint {
            at(20)
        } else {
            at(10)
        };
        assert_eq!(entry.read_floor, expected, "{entry:?}");
        assert_eq!(entry.cursor, expected);
    }
    assert!(
        cursors
            .entries
            .iter()
            .any(|entry| entry.kind == Kind::SynFingerprint)
    );
    // The later of the kind's time and the last-enabled time.
    set_kinds(&f.dai(), CUSTOMER, false, &on, at(30));
    set_kinds(&f.dai(), CUSTOMER, true, &on, at(40));
    f.store
        .node_map()
        .put(&node("m", CUSTOMER, "m.example"))
        .unwrap();
    let cursors = f.cursors(&["piglet.m.example"], at(35));
    assert!(
        cursors
            .entries
            .iter()
            .all(|entry| entry.read_floor == at(40))
    );
}

#[test]
fn a_restore_never_moves_a_cursor_before_its_kind_enable_time() {
    let f = setup();
    let base = at(0);
    let mut on = DaiSettings::default().enabled_observation_kinds();
    on.push(Kind::SynFingerprint);
    // Customer turned on an hour before noon; SYN turned on 2 minutes into
    // the slot 30 minutes before noon.
    set_kinds(&f.dai(), CUSTOMER, true, &on, at(-28));
    let dai = f.dai();
    let row = CursorRow {
        cursor: base,
        read_floor: base - 3 * DAY,
        ..CursorRow::default()
    };
    for kind in [Kind::SynFingerprint, Kind::ArpPair, Kind::DnsName] {
        dai.write(|txn| dai.put_cursor(txn, A, kind, &row)).unwrap();
    }
    dai.after_restore(base).unwrap();
    // SYN stops at its own enable time's slot.
    assert_eq!(f.row(A, Kind::SynFingerprint).unwrap().cursor, at(-30));
    // ARP has no enable time of its own, so the customer's: an hour before.
    assert_eq!(f.row(A, Kind::ArpPair).unwrap().cursor, at(-60));
    assert_eq!(f.row(A, Kind::DnsName).unwrap().cursor, at(-60));
}
