use std::collections::{BTreeSet, HashMap};

use jiff::Timestamp;
use review_protocol::types::EndpointRole::{Destination, Source};
use review_protocol::types::{
    ArpDhcpLease, ArpDhcpMismatchDetail, DayTotal, Detail, DetectionEvent, DetectionModel,
    DetectionOrigin, DeviatingSlot, DeviationBasis, DeviationHistory, DeviceHistory,
    FtpBruteForceDetail, LabelDbMatchDetail, PrimarySubject, RawEventBody, RawEventKind,
    RogueDhcpServerDetail, ScenarioGroupBy, ScenarioMethod, SlotDeviation, Target, ThreatRole,
    TimeOfWeekDeviationDetail, TimeSeriesFirstSeenDetail, UnusualDestinationPatternDetail,
    WindowClusterNoveltyDetail, WindowClusterShiftDetail, WindowOutlierDetail, raw_event,
};

use super::{
    DetectionEventStamp, Direction, EVENT_DELETION_BATCH_SIZE, EventDb, EventFilter, InvalidEvent,
    MAX_RAW_EVENT_KEYS, PutOutcome, RawEventKey, StoredDetectionEvent,
    fixture::{
        ENDPOINT_ID, FakeCountryLookup, SENSOR, STAMP_CUSTOMER, arp_body, at, conn_body,
        conn_event, device_history, device_history_events, dns_body, endpoint, endpoint_sensor,
        host, host_time_of_week_event, http_body, ip, netflow5_body, netflow9_body,
        network_connect_body, network_time_of_week_event, range_changed, raw_event_event, related,
        rule_likeness_events, scenario_detail, scenario_event, set_device_history, setup_store,
        setup_store_with_lookup, stamp, stamp_of_customer, subject_event, time,
    },
    network_fixture::{NUMBER_FIELDS, body_of, network_bodies, origin_mut},
};
use crate::{
    ClusteringModelTypeRef, ModelInstance, Store,
    test::acquire_db_permit,
    util::{COUNTRY_CODE_UNKNOWN, COUNTRY_CODE_UNRESOLVED},
};

mod account_ipv6;
mod reverse_connection;
mod rule_likeness;
mod smb;

fn event_at_nanos(nanos: i64) -> DetectionEvent {
    raw_event_event(
        at(nanos),
        SENSOR,
        conn_body(ip("192.0.2.1"), ip("198.51.100.1")),
    )
}

fn event_with_sensor(sensor: Option<&str>, time: Timestamp) -> DetectionEvent {
    let mut event = raw_event_event(time, SENSOR, conn_body(ip("192.0.2.1"), ip("198.51.100.1")));
    event.sensor = sensor.map(str::to_string);
    event
}

fn key_timestamp(key: i128) -> i64 {
    (key >> 64)
        .try_into()
        .expect("the upper half of an event key is an i64 timestamp")
}

fn records(db: &EventDb) -> Vec<(i128, StoredDetectionEvent)> {
    db.iter_forward().map(|item| item.unwrap()).collect()
}

fn codes(record: &StoredDetectionEvent) -> Vec<(std::net::IpAddr, [u8; 2])> {
    record.country_codes().collect()
}

#[test]
fn put_round_trips_a_raw_event_record_and_its_stamp() {
    let (_permit, store) = setup_store();
    let db = store.events();
    assert!(db.iter_forward().next().is_none());

    let event = conn_event("192.0.2.1", "198.51.100.1");
    let key = db.put(&event, &stamp()).unwrap();

    let stored = records(&db);
    assert_eq!(stored.len(), 1);
    let (stored_key, record) = &stored[0];
    assert_eq!(*stored_key, key);
    assert_eq!(record.event(), &event);
    assert_eq!(record.stamp(), &stamp());
    assert_eq!(
        codes(record),
        [
            (ip("192.0.2.1"), COUNTRY_CODE_UNRESOLVED),
            (ip("198.51.100.1"), COUNTRY_CODE_UNRESOLVED),
        ]
    );
    let (event_back, stamp_back) = record.clone().into_parts();
    assert_eq!(event_back, event);
    assert_eq!(stamp_back, stamp());
}

/// An `ArpDhcpMismatch` detection whose representative is `arp`.
pub(super) fn arp_dhcp_mismatch_event(arp: &raw_event::Arp) -> DetectionEvent {
    let mut mismatch = subject_event(host("192.0.2.1"), Vec::new());
    mismatch.detection_model = DetectionModel::ArpDhcpMismatch;
    mismatch.raw_event_kind = RawEventKind::Arp;
    mismatch.detail = Detail::ArpDhcpMismatch(ArpDhcpMismatchDetail {
        lease_conflict: true,
        role_ip_conflict: false,
        claimed_ip: arp.sender_ip,
        claiming_mac: arp.sender_mac,
        expected_macs: vec![arp.target_mac],
        lease: Some(ArpDhcpLease {
            yiaddr: arp.sender_ip,
            chaddr: arp.target_mac.to_vec(),
            xid: 7,
            acked_at: -124,
            lease_time: 600,
            verified: true,
        }),
        eth_src_mac_differs: Some(true),
        representative: arp.clone(),
        representative_time: arp.start_time,
        arp_count: 12,
        reply_count: 10,
        technique_id: "T1557.002".to_owned(),
        truncated_related_ips: 2,
        closed_early: false,
    });
    mismatch
}

#[test]
fn put_round_trips_arp_bodies_and_arp_dhcp_model_details() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let body = arp_body(ip("192.0.2.1"), ip("198.51.100.1"));
    let RawEventBody::Arp(arp) = &body else {
        unreachable!()
    };
    let mismatch = arp_dhcp_mismatch_event(arp);
    let mut rogue = subject_event(host("198.51.100.1"), Vec::new());
    rogue.detection_model = DetectionModel::RogueDhcpServer;
    rogue.raw_event_kind = RawEventKind::Dhcp;
    rogue.detail = Detail::RogueDhcpServer(RogueDhcpServerDetail {
        server_ip: ip("198.51.100.1"),
        src_mac: Some(arp.target_mac),
        server_id: ip("198.51.100.2"),
        giaddr: ip("198.51.100.1"),
        xid: 8,
        relayed: true,
        unknown_server_ip: false,
        mac_mismatch: true,
        server_id_mismatch: false,
        judged_without_mac: false,
        client_chaddrs: vec![arp.sender_mac.to_vec(), vec![255, 128, 0]],
        truncated_client_chaddrs: 3,
        response_count: 10,
        technique_id: "T1557.003".to_owned(),
        truncated_related_ips: 1,
        closed_early: true,
    });
    let events = [raw_event_event(time(), SENSOR, body), mismatch, rogue];
    for event in &events {
        assert!(matches!(
            db.put_unless_stored(event, &stamp()).unwrap(),
            PutOutcome::Stored(_)
        ));
        assert_eq!(
            db.put_unless_stored(event, &stamp()).unwrap(),
            PutOutcome::AlreadyStored
        );
    }
    let stored = records(&db);
    assert_eq!(stored.len(), events.len());
    for ((_, record), event) in stored.iter().zip(&events) {
        assert_eq!(record.event(), event);
        assert_eq!(record.stamp(), &stamp());
    }
    assert_eq!(
        codes(&stored.first().unwrap().1),
        [
            (ip("192.0.2.1"), COUNTRY_CODE_UNRESOLVED),
            (ip("198.51.100.1"), COUNTRY_CODE_UNRESOLVED),
        ]
    );
}

/// Returns events with every kind of origin, one second apart: about each
/// network body with every field filled and with the origin of an untagged
/// event, about a subject with each form of [`DetectionEvent::origin`], and
/// an `ArpDhcpMismatch`.
fn events_with_origins() -> Vec<DetectionEvent> {
    let mut untagged = network_bodies();
    for body in &mut untagged {
        *origin_mut(body) = raw_event::CaptureOrigin::default();
    }
    let RawEventBody::Arp(arp) = arp_body(ip("192.0.2.1"), ip("198.51.100.1")) else {
        unreachable!()
    };
    let mut events: Vec<_> = network_bodies()
        .into_iter()
        .chain(untagged)
        .map(|body| raw_event_event(time(), SENSOR, body))
        .chain(subject_origins().into_iter().map(|origin| {
            let mut event = subject_event(host("192.0.2.9"), Vec::new());
            event.origin = origin;
            event
        }))
        .chain([arp_dhcp_mismatch_event(&arp)])
        .collect();
    for (event, offset) in events.iter_mut().zip(0..) {
        event.time = event
            .time
            .checked_add(jiff::SignedDuration::from_secs(offset))
            .unwrap();
    }
    events
}

/// The forms of [`DetectionEvent::origin`]: absent, with a tagged channel,
/// and with an untagged one.
fn subject_origins() -> [Option<DetectionOrigin>; 3] {
    let tagged = DetectionOrigin {
        input_port: "0000:3b:00.0".to_string(),
        channel_vlan: Some(300),
    };
    let untagged = DetectionOrigin {
        channel_vlan: None,
        ..tagged.clone()
    };
    [None, Some(tagged), Some(untagged)]
}

/// Checks that `store` returns exactly `events`, in their order, in key
/// order and in arrival order.
fn assert_holds(store: &Store, events: &[DetectionEvent]) {
    let db = store.events();
    let by_key: Vec<_> = records(&db)
        .into_iter()
        .map(|(_, record)| record.into_parts().0)
        .collect();
    assert_eq!(by_key, events);
    let all = EventFilter::new(
        None, None, None, None, None, None, None, None, None, None, None, None, None, None, None,
        None, None, None, None,
    );
    let by_arrival: Vec<_> = db
        .read_by_arrival(&all, None, usize::MAX, usize::MAX)
        .unwrap()
        .events
        .into_iter()
        .map(|(_, record)| record.into_parts().0)
        .collect();
    assert_eq!(by_arrival, events);
}

/// Origins and the fields of every network body are returned as received,
/// also after the store is reopened and after a backup is restored.
#[test]
fn origins_and_network_fields_survive_a_reopen_and_a_restore() {
    let events = events_with_origins();
    assert_survive_a_reopen_and_a_restore(&events);
    let Detail::ArpDhcpMismatch(detail) = &events.last().unwrap().detail else {
        panic!("the last event is an ArpDhcpMismatch");
    };
    assert_eq!(
        detail.representative.origin,
        raw_event::CaptureOrigin {
            input_port: "0000:3b:00.1".to_string(),
            channel_vlan: Some(300),
            vlan: Some(42),
        }
    );
}

/// Stores `events`, which are in key order, and checks that they read back
/// equal, also after the store is reopened and after a backup is restored.
fn assert_survive_a_reopen_and_a_restore(events: &[DetectionEvent]) {
    let _permit = acquire_db_permit();
    let data_dir = tempfile::tempdir().unwrap();
    let backup_dir = tempfile::tempdir().unwrap();
    let open = || Store::new(data_dir.path(), backup_dir.path(), None).unwrap();
    {
        let store = open();
        for event in events {
            store.events().put(event, &stamp()).unwrap();
        }
        assert_holds(&store, events);
    }

    let mut store = open();
    assert_holds(&store, events);

    store.backup(true, 1).unwrap();
    store.events().remove_before(Timestamp::MAX).unwrap();
    assert_holds(&store, &[]);
    store.restore_from_backup(1).unwrap();
    assert_holds(&store, events);
}

/// Refused logins are stored as received, independently of the listed users,
/// also after reopening the store and restoring a backup.
#[test]
fn ftp_refused_logins_survive_a_reopen_and_a_restore() {
    let mut events = Vec::new();
    for refused_logins in [0, 1, 300, u64::MAX] {
        for user_list in [Vec::new(), vec!["user-a".to_string(), "user-b".to_string()]] {
            let mut event = subject_event(
                host("192.0.2.1"),
                vec![related("198.51.100.7", Destination)],
            );
            event.detection_model = DetectionModel::FtpBruteForce;
            event.raw_event_kind = RawEventKind::Ftp;
            event.category = Some(review_protocol::types::EventCategory::CredentialAccess);
            event.score = 0.7;
            event.detail = Detail::FtpBruteForce(FtpBruteForceDetail {
                resp_port: 21,
                proto: 6,
                user_list,
                is_internal: false,
                refused_logins,
            });
            assert_eq!(event.validate(), Ok(()));
            events.push(event);
        }
    }
    for (event, offset) in events.iter_mut().zip(0..) {
        event.time = event
            .time
            .checked_add(jiff::SignedDuration::from_secs(offset))
            .unwrap();
    }
    assert_survive_a_reopen_and_a_restore(&events);
}

/// Returns bodies of the kinds with [`NUMBER_FIELDS`], all different: for each
/// such field, the filled body and that body with only the field at its unknown
/// value and at its maximum.
fn bodies_with_number_fields() -> Vec<RawEventBody> {
    let mut bodies = Vec::new();
    for field in &NUMBER_FIELDS {
        for value in [field.filled, field.unknown, field.max] {
            let mut body = body_of(field.kind);
            (field.set)(&mut body, value);
            // A kind with several of the fields has one filled body, and the
            // unknown value of a field can be its maximum.
            if !bodies.contains(&body) {
                bodies.push(body);
            }
        }
    }
    bodies
}

/// Numbers that can be unknown are returned as received, whatever they hold,
/// also after the store is reopened and after a backup is restored.
#[test]
fn number_fields_survive_a_reopen_and_a_restore() {
    let mut events: Vec<_> = bodies_with_number_fields()
        .into_iter()
        .map(|body| raw_event_event(time(), SENSOR, body))
        .collect();
    for (event, offset) in events.iter_mut().zip(0..) {
        event.time = event
            .time
            .checked_add(jiff::SignedDuration::from_secs(offset))
            .unwrap();
    }
    assert_survive_a_reopen_and_a_restore(&events);
}

/// Events that differ only in one of [`NUMBER_FIELDS`] are different events, and
/// each is stored once.
#[test]
fn put_unless_stored_tells_apart_number_fields() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let mut bodies = bodies_with_number_fields();
    // The two counts of a `DceRpc` body, swapped.
    let mut swapped = body_of(RawEventKind::DceRpc);
    if let RawEventBody::DceRpc(body) = &mut swapped {
        std::mem::swap(&mut body.omitted_contexts, &mut body.omitted_requests);
    }
    bodies.push(swapped);
    let events: Vec<_> = bodies
        .into_iter()
        .map(|body| raw_event_event(time(), SENSOR, body))
        .collect();
    for event in &events {
        assert!(matches!(
            db.put_unless_stored(event, &stamp()).unwrap(),
            PutOutcome::Stored(_)
        ));
    }
    for event in &events {
        assert_eq!(
            db.put_unless_stored(event, &stamp()).unwrap(),
            PutOutcome::AlreadyStored
        );
    }
    assert_eq!(db.raw_count(), events.len());
}

/// The time the ranges of a network changed is returned as received, whatever
/// it holds, for a host and for a network, also after the store is reopened and
/// after a backup is restored.
#[test]
fn range_changed_survives_a_reopen_and_a_restore() {
    let mut events: Vec<_> = [
        None,
        Some(range_changed()),
        Some(Timestamp::MIN),
        Some(Timestamp::MAX),
    ]
    .into_iter()
    .flat_map(|changed| {
        [
            host_time_of_week_event(changed),
            network_time_of_week_event(changed),
        ]
    })
    .collect();
    for (event, offset) in events.iter_mut().zip(0..) {
        event.time = event
            .time
            .checked_add(jiff::SignedDuration::from_secs(offset))
            .unwrap();
    }
    for event in &events {
        event.validate().unwrap();
    }
    assert_survive_a_reopen_and_a_restore(&events);
}

/// Events that differ only in the origin of the event, or in one part of the
/// origin of the body, are different events.
#[test]
fn put_unless_stored_tells_apart_origins() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let mut events: Vec<_> = subject_origins()
        .into_iter()
        .map(|origin| {
            let mut event = subject_event(host("192.0.2.9"), Vec::new());
            event.origin = origin;
            event
        })
        .collect();
    let edits: [fn(&mut raw_event::CaptureOrigin); 4] = [
        |_| {},
        |origin| origin.input_port.push('1'),
        |origin| origin.channel_vlan = None,
        |origin| origin.vlan = None,
    ];
    for body in network_bodies() {
        for edit in edits {
            let mut body = body.clone();
            edit(origin_mut(&mut body));
            events.push(raw_event_event(time(), SENSOR, body));
        }
    }
    for event in &events {
        assert!(matches!(
            db.put_unless_stored(event, &stamp()).unwrap(),
            PutOutcome::Stored(_)
        ));
    }
    for event in &events {
        assert_eq!(
            db.put_unless_stored(event, &stamp()).unwrap(),
            PutOutcome::AlreadyStored
        );
    }
    assert_eq!(db.raw_count(), events.len());
}

/// Events about a raw event and about a subject, each without a site, with an
/// empty one and with two others.
fn site_events() -> Vec<DetectionEvent> {
    [
        conn_event("192.0.2.1", "198.51.100.1"),
        subject_event(host("192.0.2.9"), Vec::new()),
    ]
    .into_iter()
    .flat_map(|event| {
        [None, Some(""), Some("k3x9q0ab"), Some("K3X9Q0AB")].map(|site| DetectionEvent {
            site: site.map(str::to_string),
            ..event.clone()
        })
    })
    .collect()
}

/// The site of an event is stored as received, whatever it holds, and reads
/// back in key order and in arrival order, also after a reopen.
#[test]
fn the_site_of_an_event_reads_back_as_received() {
    let _permit = acquire_db_permit();
    let (data, backup) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let events = site_events();
    let filter = EventFilter::new(
        None, None, None, None, None, None, None, None, None, None, None, None, None, None, None,
        None, None, None, None,
    );
    let store = Store::new(data.path(), backup.path(), None).unwrap();
    let mut keys: Vec<_> = events
        .iter()
        .map(|event| (store.events().put(event, &stamp()).unwrap(), event.clone()))
        .collect();
    keys.sort_unstable_by_key(|(key, _)| *key);
    let check = |store: &Store| {
        let db = store.events();
        let stored: Vec<_> = records(&db)
            .into_iter()
            .map(|(key, record)| (key, record.into_parts().0))
            .collect();
        assert_eq!(stored, keys);
        let arrived: Vec<_> = db
            .read_by_arrival(&filter, None, usize::MAX, usize::MAX)
            .unwrap()
            .events
            .into_iter()
            .map(|(_, record)| record.into_parts().0)
            .collect();
        assert_eq!(arrived, events);
    };
    check(&store);
    drop(store);
    check(&Store::new(data.path(), backup.path(), None).unwrap());
}

/// A detection of each scenario model for each method and grouping.
fn scenario_events() -> Vec<DetectionEvent> {
    let methods = [
        ScenarioMethod::EventCount,
        ScenarioMethod::ValueCount,
        ScenarioMethod::ValueSum,
    ];
    let groupings = [
        ScenarioGroupBy::Source,
        ScenarioGroupBy::Destination,
        ScenarioGroupBy::Pair,
    ];
    [
        Detail::ScenarioMatch as fn(_) -> _,
        Detail::PolicyScenarioMatch as fn(_) -> _,
    ]
    .into_iter()
    .flat_map(|model| methods.map(|method| (model, method)))
    .flat_map(|(model, method)| {
        groupings.map(|group_by| scenario_event(model(scenario_detail(9, method, group_by))))
    })
    .zip(0..)
    .map(|(mut event, seconds)| {
        event.time = event
            .time
            .checked_add(jiff::SignedDuration::from_secs(seconds))
            .unwrap();
        event
    })
    .collect()
}

/// Detections of scenarios are returned as received, also after the store is
/// reopened and after a backup is restored.
#[test]
fn scenario_detections_survive_a_reopen_and_a_restore() {
    let _permit = acquire_db_permit();
    let (data, backup) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let open = || Store::new(data.path(), backup.path(), None).unwrap();
    let events = scenario_events();
    assert_eq!(events.len(), 18);
    {
        let store = open();
        for event in &events {
            store.events().put(event, &stamp()).unwrap();
        }
        assert_holds(&store, &events);
        assert_eq!(
            store
                .events()
                .put_unless_stored(&events[0], &stamp())
                .unwrap(),
            PutOutcome::AlreadyStored
        );
    }

    let mut store = open();
    assert_holds(&store, &events);
    store.backup(true, 1).unwrap();
    store.events().remove_before(Timestamp::MAX).unwrap();
    assert_holds(&store, &[]);
    store.restore_from_backup(1).unwrap();
    assert_holds(&store, &events);
}

/// Events that differ only in the site are different events.
#[test]
fn put_unless_stored_tells_apart_sites() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let events = site_events();
    for event in &events {
        assert!(matches!(
            db.put_unless_stored(event, &stamp()).unwrap(),
            PutOutcome::Stored(_)
        ));
    }
    for event in &events {
        assert_eq!(
            db.put_unless_stored(event, &stamp()).unwrap(),
            PutOutcome::AlreadyStored
        );
    }
    assert_eq!(db.raw_count(), events.len());
}

#[test]
fn put_round_trips_every_subject_shape() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let related_ips = vec![
        related("203.0.113.1", Source),
        related("2001:db8::2", Destination),
    ];
    let shapes = [
        host("192.0.2.9"),
        PrimarySubject::Cluster {
            clustering_model: 4,
            cluster_id: 17,
        },
        PrimarySubject::Sensor,
        PrimarySubject::Network {
            customer: 2,
            name: "office".to_string(),
            role: ThreatRole::Target,
        },
    ];
    let mut expected = Vec::new();
    for (offset, primary) in shapes.into_iter().enumerate() {
        let mut event = subject_event(primary, related_ips.clone());
        event.time = at(i64::try_from(offset).unwrap() + 1);
        let mut stamp = stamp();
        stamp.clustering_model_id = Some(u32::try_from(offset).unwrap());
        stamp.trained_at = None;
        stamp.installed_commit = None;
        db.put(&event, &stamp).unwrap();
        expected.push((event, stamp));
    }

    let stored = records(&db);
    assert_eq!(stored.len(), expected.len());
    for ((_, record), (event, stamp)) in stored.iter().zip(&expected) {
        assert_eq!(record.event(), event);
        assert_eq!(record.stamp(), stamp);
    }
    // A host subject's IP comes before the related IPs; the other shapes
    // have the related IPs only.
    assert_eq!(
        codes(&stored[0].1)
            .into_iter()
            .map(|(addr, _)| addr)
            .collect::<Vec<_>>(),
        [ip("192.0.2.9"), ip("203.0.113.1"), ip("2001:db8::2")]
    );
    for (_, record) in &stored[1..] {
        assert_eq!(
            codes(record)
                .into_iter()
                .map(|(addr, _)| addr)
                .collect::<Vec<_>>(),
            [ip("203.0.113.1"), ip("2001:db8::2")]
        );
    }
}

#[test]
fn put_attaches_country_codes_to_exactly_the_endpoint_addresses() {
    let lookup = FakeCountryLookup {
        codes: HashMap::from([
            (ip("192.0.2.1"), *b"US"),
            (ip("198.51.100.1"), *b"KR"),
            (ip("192.0.2.9"), *b"JP"),
            (ip("203.0.113.1"), *b"DE"),
        ]),
    };
    let (_permit, store) = setup_store_with_lookup(lookup);
    let db = store.events();

    // Body addresses.
    db.put(&conn_event("192.0.2.1", "198.51.100.1"), &stamp())
        .unwrap();
    // A host subject and its related IPs; an unknown address is `ZZ`.
    let mut subject = subject_event(
        host("192.0.2.9"),
        vec![
            related("203.0.113.1", Source),
            related("203.0.113.99", Destination),
        ],
    );
    subject.time = subject
        .time
        .checked_add(jiff::SignedDuration::from_secs(1))
        .unwrap();
    db.put(&subject, &stamp()).unwrap();
    // A Sysmon body names its addresses `source_ip` and `destination_ip`,
    // and a Netflow v5 body `src_addr` and `dst_addr`: neither has one.
    for (offset, body) in [
        network_connect_body(ip("192.0.2.1"), ip("198.51.100.1")),
        netflow5_body(ip("192.0.2.1"), ip("198.51.100.1")),
    ]
    .into_iter()
    .enumerate()
    {
        let time = time()
            .checked_add(jiff::SignedDuration::from_secs(
                i64::try_from(offset).unwrap() + 2,
            ))
            .unwrap();
        db.put(&raw_event_event(time, SENSOR, body), &stamp())
            .unwrap();
    }

    let stored = records(&db);
    assert_eq!(
        codes(&stored[0].1),
        [(ip("192.0.2.1"), *b"US"), (ip("198.51.100.1"), *b"KR")]
    );
    assert_eq!(
        codes(&stored[1].1),
        [
            (ip("192.0.2.9"), *b"JP"),
            (ip("203.0.113.1"), *b"DE"),
            (ip("203.0.113.99"), COUNTRY_CODE_UNKNOWN),
        ]
    );
    assert_eq!(codes(&stored[2].1), Vec::new());
    assert_eq!(codes(&stored[3].1), Vec::new());
}

#[test]
fn put_stores_every_call() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let event = conn_event("192.0.2.1", "198.51.100.1");

    let first = db.put(&event, &stamp()).unwrap();
    let second = db.put(&event, &stamp()).unwrap();

    assert_ne!(first, second);
    assert_eq!(db.raw_count(), 2);
    assert_eq!(first >> 32, second >> 32, "same time and model");
}

#[test]
fn put_does_not_validate_the_event() {
    let (_permit, store) = setup_store();
    let db = store.events();
    // The detail belongs to another model, and a raw event target has no
    // sensor: `validate` rejects both, storage takes both.
    let mut event = conn_event("192.0.2.1", "198.51.100.1");
    event.detail = Detail::LockyRansomware;
    event.sensor = None;
    assert!(event.validate().is_err());

    db.put(&event, &stamp()).unwrap();
    assert!(matches!(
        db.put_unless_stored(&event, &stamp()).unwrap(),
        PutOutcome::AlreadyStored
    ));
    assert_eq!(records(&db)[0].1.event(), &event);
}

/// The same event is stored once; another event of the same time and model,
/// or the same event at another time, is stored beside it.
#[test]
fn put_unless_stored_stores_an_event_once() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let event = conn_event("192.0.2.1", "198.51.100.1");

    let PutOutcome::Stored(key) = db.put_unless_stored(&event, &stamp()).unwrap() else {
        panic!("the first put stores the event");
    };
    assert_eq!(
        db.put_unless_stored(&event, &stamp()).unwrap(),
        PutOutcome::AlreadyStored
    );
    assert_eq!(db.raw_count(), 1);
    assert_eq!(records(&db)[0].0, key);

    let other = conn_event("192.0.2.2", "198.51.100.1");
    let PutOutcome::Stored(other_key) = db.put_unless_stored(&other, &stamp()).unwrap() else {
        panic!("an event with another body is stored");
    };
    assert_ne!(other_key, key);
    assert_eq!(
        db.put_unless_stored(&other, &stamp()).unwrap(),
        PutOutcome::AlreadyStored
    );

    let mut later = event.clone();
    later.time = later
        .time
        .checked_add(jiff::SignedDuration::from_secs(1))
        .unwrap();
    assert!(matches!(
        db.put_unless_stored(&later, &stamp()).unwrap(),
        PutOutcome::Stored(_)
    ));
    assert_eq!(db.raw_count(), 3);

    // An event `put` stored is recognized as well.
    let put_only = conn_event("192.0.2.3", "198.51.100.1");
    db.put(&put_only, &stamp()).unwrap();
    assert_eq!(
        db.put_unless_stored(&put_only, &stamp()).unwrap(),
        PutOutcome::AlreadyStored
    );
    assert_eq!(db.raw_count(), 4);
}

#[test]
fn put_unless_stored_ignores_the_receive_time_stamp_fields() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let event = conn_event("192.0.2.1", "198.51.100.1");
    assert!(matches!(
        db.put_unless_stored(&event, &stamp()).unwrap(),
        PutOutcome::Stored(_)
    ));

    let mut revision = stamp();
    revision.config_revision = Some(8);
    let mut version = stamp();
    version.installed_version = Some("2.0.0".to_string());
    version.installed_commit = None;
    let mut trained = stamp();
    trained.trained_at = None;
    let customer = stamp_of_customer(STAMP_CUSTOMER + 1);
    for stamp in [revision, version, trained, customer] {
        assert_eq!(
            db.put_unless_stored(&event, &stamp).unwrap(),
            PutOutcome::AlreadyStored
        );
    }
    assert_eq!(db.raw_count(), 1);
    assert_eq!(records(&db)[0].1.stamp(), &stamp());
}

/// Two puts that differ only in the stamp's clustering model type store one
/// record, the first.
#[test]
fn put_unless_stored_ignores_the_clustering_model_type() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let event = conn_event("192.0.2.1", "198.51.100.1");
    let custom = DetectionEventStamp {
        clustering_model_id: Some(3),
        clustering_model_type: Some(ClusteringModelTypeRef::Custom),
        ..stamp()
    };
    assert!(matches!(
        db.put_unless_stored(&event, &custom).unwrap(),
        PutOutcome::Stored(_)
    ));
    for clustering_model_type in [Some(http_url_v1()), None] {
        let other = DetectionEventStamp {
            clustering_model_type,
            ..custom.clone()
        };
        assert_eq!(
            db.put_unless_stored(&event, &other).unwrap(),
            PutOutcome::AlreadyStored
        );
    }
    assert_eq!(db.raw_count(), 1);
    assert_eq!(records(&db)[0].1.stamp(), &custom);
}

/// The stamp's clustering model type is stored verbatim, whichever it is.
#[test]
fn the_clustering_model_type_of_the_stamp_round_trips() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let types = [
        Some(http_url_v1()),
        Some(ClusteringModelTypeRef::Custom),
        None,
    ];
    for (offset, clustering_model_type) in types.iter().enumerate() {
        let stamp = DetectionEventStamp {
            clustering_model_type: clustering_model_type.clone(),
            ..stamp()
        };
        db.put(&event_at_nanos(i64::try_from(offset).unwrap()), &stamp)
            .unwrap();
    }
    let stored: Vec<_> = records(&db)
        .into_iter()
        .map(|(_, record)| record.stamp().clustering_model_type.clone())
        .collect();
    assert_eq!(stored, types);
}

fn http_url_v1() -> ClusteringModelTypeRef {
    ClusteringModelTypeRef::Catalog {
        id: "http_url".to_string(),
        version: 1,
    }
}

#[test]
fn put_unless_stored_ignores_country_codes() {
    let (_permit, store) = setup_store();
    store
        .events()
        .put(&conn_event("192.0.2.1", "198.51.100.1"), &stamp())
        .unwrap();
    let db = store
        .states
        .events(Some(std::sync::Arc::new(FakeCountryLookup {
            codes: HashMap::from([(ip("192.0.2.1"), *b"US")]),
        })));
    assert_eq!(
        db.put_unless_stored(&conn_event("192.0.2.1", "198.51.100.1"), &stamp())
            .unwrap(),
        PutOutcome::AlreadyStored
    );
    assert_eq!(db.raw_count(), 1);
}

#[test]
fn put_unless_stored_tells_apart_engine_instances_and_clustering_models() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let event = conn_event("192.0.2.1", "198.51.100.1");
    db.put_unless_stored(&event, &stamp()).unwrap();

    let mut instance = stamp();
    instance.engine_instance = ModelInstance {
        node_id: 2,
        agent_key: "semi-supervised".to_string(),
    };
    assert!(matches!(
        db.put_unless_stored(&event, &instance).unwrap(),
        PutOutcome::Stored(_)
    ));
    assert_eq!(db.raw_count(), 2);

    let mut clustering = stamp();
    clustering.clustering_model_id = Some(3);
    assert!(matches!(
        db.put_unless_stored(&event, &clustering).unwrap(),
        PutOutcome::Stored(_)
    ));
    assert_eq!(db.raw_count(), 3);

    for stamp in [stamp(), instance, clustering] {
        assert_eq!(
            db.put_unless_stored(&event, &stamp).unwrap(),
            PutOutcome::AlreadyStored
        );
    }
    assert_eq!(db.raw_count(), 3);
}

/// `-0.0` and `0.0` are equal scores, so the events holding them are the
/// same event.
#[test]
fn put_unless_stored_treats_negative_zero_as_zero() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let mut event = subject_event(host("192.0.2.9"), Vec::new());
    event.detection_model = DetectionModel::UnusualDestinationPattern;
    event.detail = Detail::UnusualDestinationPattern(UnusualDestinationPatternDetail {
        count: 3,
        expected_mean: -0.0,
        std_deviation: 0.0,
        z_score: -0.0,
        truncated_related_ips: 0,
    });
    event.score = -0.0;
    let mut positive = event.clone();
    positive.score = 0.0;
    positive.detail = Detail::UnusualDestinationPattern(UnusualDestinationPatternDetail {
        count: 3,
        expected_mean: 0.0,
        std_deviation: 0.0,
        z_score: 0.0,
        truncated_related_ips: 0,
    });
    assert_eq!(event, positive);

    assert!(matches!(
        db.put_unless_stored(&event, &stamp()).unwrap(),
        PutOutcome::Stored(_)
    ));
    assert_eq!(
        db.put_unless_stored(&positive, &stamp()).unwrap(),
        PutOutcome::AlreadyStored
    );
    assert_eq!(records(&db)[0].1.event(), &positive);
}

fn label_db_match_event(match_score: f32, rule_confidence: Option<f32>) -> DetectionEvent {
    let mut event = raw_event_event(
        time(),
        SENSOR,
        http_body(ip("192.0.2.1"), ip("198.51.100.1")),
    );
    event.detection_model = DetectionModel::LabelDbMatch;
    event.detail = Detail::LabelDbMatch(LabelDbMatchDetail {
        label_db: "synthetic-db".to_owned(),
        rule_id: 7,
        rule_name: "synthetic rule".to_owned(),
        matched_to: "/synthetic/path".to_owned(),
        cluster_id: 3,
        rule_confidence,
        match_score,
    });
    event
}

/// `-0.0` and `0.0` are equal `f32` values in a `LabelDbMatch` detail, so
/// the events holding them encode to the same bytes.
#[test]
fn label_db_match_negative_zeros_encode_as_zeros() {
    let negative = label_db_match_event(-0.0, None);
    let positive = label_db_match_event(0.0, None);
    assert_eq!(negative, positive);
    assert_eq!(
        super::record::encode_event(&negative).unwrap(),
        super::record::encode_event(&positive).unwrap()
    );

    let negative = label_db_match_event(0.5, Some(-0.0));
    let positive = label_db_match_event(0.5, Some(0.0));
    assert_eq!(negative, positive);
    assert_eq!(
        super::record::encode_event(&negative).unwrap(),
        super::record::encode_event(&positive).unwrap()
    );

    // A value other than a zero is kept as is.
    assert_ne!(
        super::record::encode_event(&label_db_match_event(0.5, Some(0.25))).unwrap(),
        super::record::encode_event(&label_db_match_event(0.5, Some(0.0))).unwrap()
    );

    let (_permit, store) = setup_store();
    let db = store.events();
    let negative = label_db_match_event(-0.0, Some(-0.0));
    let positive = label_db_match_event(0.0, Some(0.0));
    assert!(matches!(
        db.put_unless_stored(&negative, &stamp()).unwrap(),
        PutOutcome::Stored(_)
    ));
    assert_eq!(
        db.put_unless_stored(&positive, &stamp()).unwrap(),
        PutOutcome::AlreadyStored
    );
}

fn window_outlier_event(distance: f64, value: f64, centroid_value: f64) -> DetectionEvent {
    let mut event = subject_event(host("192.0.2.9"), Vec::new());
    event.detection_model = DetectionModel::WindowOutlier;
    event.detail = Detail::WindowOutlier(WindowOutlierDetail {
        time_series_id: "7/192.0.2.9".to_owned(),
        window_start: time(),
        nearest_cluster_id: 2,
        distance,
        top_slots: vec![
            SlotDeviation {
                slot_start: time(),
                value: 1.5,
                centroid_value: 2.5,
            },
            SlotDeviation {
                slot_start: time(),
                value,
                centroid_value,
            },
        ],
        truncated: 0,
        pcap_truncated: None,
    });
    event
}

/// `-0.0` and `0.0` are equal values in a `WindowOutlier` detail, so the
/// events holding them encode to the same bytes and are the same event.
#[test]
fn window_outlier_negative_zeros_encode_as_zeros() {
    let negative = window_outlier_event(-0.0, -0.0, -0.0);
    let positive = window_outlier_event(0.0, 0.0, 0.0);
    assert_eq!(negative, positive);
    assert_eq!(
        super::record::encode_event(&negative).unwrap(),
        super::record::encode_event(&positive).unwrap()
    );
    for (distance, value, centroid_value) in [(-0.0, 1.0, 1.0), (1.0, -0.0, 1.0), (1.0, 1.0, -0.0)]
    {
        let negative = window_outlier_event(distance, value, centroid_value);
        let positive = window_outlier_event(distance.abs(), value.abs(), centroid_value.abs());
        assert_eq!(
            super::record::encode_event(&negative).unwrap(),
            super::record::encode_event(&positive).unwrap()
        );
    }

    // A value other than a zero is kept as is.
    assert_ne!(
        super::record::encode_event(&window_outlier_event(0.5, 0.0, 0.0)).unwrap(),
        super::record::encode_event(&window_outlier_event(0.0, 0.0, 0.0)).unwrap()
    );

    let (_permit, store) = setup_store();
    let db = store.events();
    assert!(matches!(
        db.put_unless_stored(&negative, &stamp()).unwrap(),
        PutOutcome::Stored(_)
    ));
    assert_eq!(
        db.put_unless_stored(&positive, &stamp()).unwrap(),
        PutOutcome::AlreadyStored
    );
}

// The number of `f64` values `time_series_event` places in each detail.
const WINDOW_CLUSTER_NOVELTY_FLOATS: usize = 4;
const WINDOW_CLUSTER_SHIFT_FLOATS: usize = 3;
const TIME_OF_WEEK_DEVIATION_FLOATS: usize = 11;
const TIME_SERIES_FIRST_SEEN_FLOATS: usize = 1;

/// Returns an event of `model`, one of the time-series models added with
/// review-protocol 0.50.0, whose detail holds `values`, in order, as its
/// `f64` values, those of nested entries and `Option<f64>`s included.
fn time_series_event(model: DetectionModel, values: &[f64]) -> DetectionEvent {
    let mut values = values.iter().copied();
    let mut next = || values.next().expect("a value for every f64 of the detail");
    let mut event = subject_event(host("192.0.2.9"), Vec::new());
    event.detection_model = model;
    event.detail = match model {
        DetectionModel::WindowClusterNovelty => {
            if let Target::Subject { primary, .. } = &mut event.target {
                *primary = PrimarySubject::Cluster {
                    clustering_model: 3,
                    cluster_id: 4,
                };
            }
            Detail::WindowClusterNovelty(WindowClusterNoveltyDetail {
                time_series_id: "7/192.0.2.9".to_owned(),
                window_start: time(),
                nearest_cluster_id: 2,
                distance: next(),
                eps: next(),
                windows: 5,
                hosts: 3,
                top_slots: vec![SlotDeviation {
                    slot_start: time(),
                    value: next(),
                    centroid_value: next(),
                }],
                truncated_related_ips: 0,
                truncated: 0,
                pcap_truncated: None,
            })
        }
        DetectionModel::WindowClusterShift => {
            Detail::WindowClusterShift(WindowClusterShiftDetail {
                time_series_id: "7/192.0.2.9".to_owned(),
                window_start: time(),
                usual_cluster_id: 2,
                usual_windows: 10,
                history_windows: 14,
                current_cluster_id: None,
                distance: next(),
                top_slots: vec![SlotDeviation {
                    slot_start: time(),
                    value: next(),
                    centroid_value: next(),
                }],
                truncated: 0,
                pcap_truncated: Some(0),
                device_history: None,
            })
        }
        DetectionModel::TimeOfWeekDeviation => {
            Detail::TimeOfWeekDeviation(TimeOfWeekDeviationDetail {
                time_series_id: "7/192.0.2.9".to_owned(),
                window_start: time(),
                basis: DeviationBasis::Slot,
                history: DeviationHistory::SameWeekday,
                history_windows: 3,
                value: next(),
                usual_max: next(),
                usual_mean: next(),
                usual_std_dev: next(),
                slots: vec![DeviatingSlot {
                    slot_start: time(),
                    value: next(),
                    usual_max: next(),
                    score: next(),
                }],
                slot_count: 1,
                day_total: Some(DayTotal {
                    value: next(),
                    usual_max: next(),
                    usual_mean: next(),
                    score: Some(next()),
                }),
                co_deviating_hosts: 0,
                truncated: 0,
                pcap_truncated: None,
                device_history: None,
                range_changed: None,
            })
        }
        DetectionModel::TimeSeriesFirstSeen => {
            Detail::TimeSeriesFirstSeen(TimeSeriesFirstSeenDetail {
                time_series_id: "7/192.0.2.9".to_owned(),
                window_start: time(),
                last_seen: None,
                idle_days: 14,
                first_slot: time(),
                active_slots: 1,
                value: next(),
                new_hosts: 1,
                truncated: 0,
                pcap_truncated: None,
                device_history: None,
            })
        }
        other => panic!("{other:?} is not a time-series model with a new detail"),
    };
    assert_eq!(values.next(), None, "{model:?} uses every value");
    event
}

/// `-0.0` and `0.0` are equal values in the details of `WindowClusterNovelty`,
/// `WindowClusterShift`, `TimeOfWeekDeviation` and `TimeSeriesFirstSeen`,
/// nested entries and `Option<f64>`s included, so two events that differ only
/// in the sign of a zero encode to the same bytes and are the same event.
#[test]
fn time_series_detail_negative_zeros_encode_as_zeros() {
    let encode = |event: &DetectionEvent| super::record::encode_event(event).unwrap();
    for (model, floats) in [
        (
            DetectionModel::WindowClusterNovelty,
            WINDOW_CLUSTER_NOVELTY_FLOATS,
        ),
        (
            DetectionModel::WindowClusterShift,
            WINDOW_CLUSTER_SHIFT_FLOATS,
        ),
        (
            DetectionModel::TimeOfWeekDeviation,
            TIME_OF_WEEK_DEVIATION_FLOATS,
        ),
        (
            DetectionModel::TimeSeriesFirstSeen,
            TIME_SERIES_FIRST_SEEN_FLOATS,
        ),
    ] {
        let negative = time_series_event(model, &vec![-0.0; floats]);
        let positive = time_series_event(model, &vec![0.0; floats]);
        assert_eq!(negative, positive, "{model:?}");
        assert_eq!(encode(&negative), encode(&positive), "{model:?}");

        // Each value on its own, the others not zero.
        for index in 0..floats {
            let mut values = vec![1.0; floats];
            values[index] = -0.0;
            let negative = time_series_event(model, &values);
            values[index] = 0.0;
            let positive = time_series_event(model, &values);
            // The value is one the detail holds.
            assert_ne!(
                &negative.detail,
                &time_series_event(model, &vec![1.0; floats]).detail,
                "{model:?} value {index}"
            );
            assert_eq!(
                encode(&negative),
                encode(&positive),
                "{model:?} value {index}"
            );

            // A value other than a zero is kept as is.
            values[index] = 0.5;
            assert_ne!(
                encode(&time_series_event(model, &values)),
                encode(&positive),
                "{model:?} value {index}"
            );
        }

        let (_permit, store) = setup_store();
        let db = store.events();
        assert!(
            matches!(
                db.put_unless_stored(&negative, &stamp()).unwrap(),
                PutOutcome::Stored(_)
            ),
            "{model:?}"
        );
        assert_eq!(
            db.put_unless_stored(&positive, &stamp()).unwrap(),
            PutOutcome::AlreadyStored,
            "{model:?}"
        );
    }
}

/// The device history of a time-series detail is stored and returned as
/// received, also one [`DetectionEvent::validate`] would refuse.
#[test]
fn a_device_history_reads_back_as_received() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let history = DeviceHistory {
        other_ips: vec![ip("198.51.100.7"); 17],
        other_ip_count: 3,
        shared_adapter: true,
    };
    for (model, floats) in [
        (
            DetectionModel::WindowClusterShift,
            WINDOW_CLUSTER_SHIFT_FLOATS,
        ),
        (
            DetectionModel::TimeOfWeekDeviation,
            TIME_OF_WEEK_DEVIATION_FLOATS,
        ),
        (
            DetectionModel::TimeSeriesFirstSeen,
            TIME_SERIES_FIRST_SEEN_FLOATS,
        ),
    ] {
        let without = time_series_event(model, &vec![1.0; floats]);
        let mut with = without.clone();
        set_device_history(&mut with, Some(history.clone()));
        assert!(with.validate().is_err(), "{model:?}");
        for event in [&without, &with] {
            let outcome = db.put_unless_stored(event, &stamp()).unwrap();
            let PutOutcome::Stored(key) = outcome else {
                panic!("{model:?}: {outcome:?}");
            };
            let (_, record) = records(&db)
                .into_iter()
                .find(|(stored, _)| *stored == key)
                .unwrap();
            assert_eq!(&record.into_parts().0, event, "{model:?}");
        }
    }
}

/// A detection of each model with a device history reads back equal, with one
/// and without, also after the store is reopened and after a backup is
/// restored.
#[test]
fn device_histories_survive_a_reopen_and_a_restore() {
    let mut events: Vec<_> = [None, Some(device_history())]
        .iter()
        .flat_map(|history| device_history_events(history.as_ref()))
        .collect();
    for (event, offset) in events.iter_mut().zip(0..) {
        event.validate().unwrap();
        event.time = event
            .time
            .checked_add(jiff::SignedDuration::from_secs(offset))
            .unwrap();
    }
    assert_survive_a_reopen_and_a_restore(&events);
}

/// The addresses in a device history get no country code, even if the lookup
/// knows them.
#[test]
fn put_attaches_no_country_code_to_the_addresses_of_a_device_history() {
    let history = device_history();
    let mut codes_by_ip = HashMap::from([(ip("192.0.2.9"), *b"JP"), (ip("203.0.113.1"), *b"DE")]);
    codes_by_ip.extend(history.other_ips.iter().map(|&addr| (addr, *b"KR")));
    let (_permit, store) = setup_store_with_lookup(FakeCountryLookup { codes: codes_by_ip });
    let db = store.events();
    for history in [None, Some(&history)] {
        for event in device_history_events(history) {
            db.put(&event, &stamp()).unwrap();
        }
    }
    let stored = records(&db);
    assert_eq!(stored.len(), 6);
    for (_, record) in &stored {
        assert_eq!(
            codes(record),
            [(ip("192.0.2.9"), *b"JP"), (ip("203.0.113.1"), *b"DE")],
            "{:?}",
            record.event().detail
        );
    }
}

/// Concurrent calls for one event store it at most once, also when another
/// event already holds the first key of its time and model.
#[test]
fn put_unless_stored_stores_an_event_once_under_concurrency() {
    const CALLERS: usize = 8;

    let (_permit, store) = setup_store();
    store
        .events()
        .put(&conn_event("192.0.2.1", "198.51.100.1"), &stamp())
        .unwrap();
    let first_key = records(&store.events())[0].0;

    // Each round races on an event not stored yet, so that every round, not
    // only the first, exercises the race.
    for round in 0..10_u8 {
        let event = conn_event(&format!("192.0.2.{}", round + 2), "198.51.100.1");
        assert_eq!(
            super::event_key_base(&event),
            first_key,
            "the other event holds the first key of the time and model"
        );
        let barrier = std::sync::Barrier::new(CALLERS);
        let outcomes: Vec<PutOutcome> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..CALLERS)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        store.events().put_unless_stored(&event, &stamp()).unwrap()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| matches!(outcome, PutOutcome::Stored(_)))
                .count(),
            1,
            "{outcomes:?}"
        );
        assert!(
            outcomes.iter().all(|outcome| matches!(
                outcome,
                PutOutcome::Stored(_) | PutOutcome::AlreadyStored
            )),
            "{outcomes:?}"
        );
        assert_eq!(store.events().raw_count(), usize::from(round) + 2);
    }
}

/// Concurrent calls for one event store it exactly once when no record holds
/// any key of its time and model yet.
#[test]
fn put_unless_stored_stores_an_event_once_under_concurrency_in_an_empty_bucket() {
    const CALLERS: usize = 8;

    let (_permit, store) = setup_store();

    // Each round races on its own time, so that every round starts with the
    // time-and-model bucket empty.
    for round in 0..10_u8 {
        let event = event_at_nanos(i64::from(round));
        let bucket = super::event_key_base(&event) >> 32;
        assert!(
            records(&store.events())
                .iter()
                .all(|(key, _)| key >> 32 != bucket),
            "the time and model of the round hold no record"
        );
        let barrier = std::sync::Barrier::new(CALLERS);
        let outcomes: Vec<PutOutcome> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..CALLERS)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        store.events().put_unless_stored(&event, &stamp()).unwrap()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let stored_keys: Vec<i128> = outcomes
            .iter()
            .filter_map(|outcome| match outcome {
                PutOutcome::Stored(key) => Some(*key),
                _ => None,
            })
            .collect();
        let [stored_key] = stored_keys[..] else {
            panic!("exactly one call stores the event: {outcomes:?}");
        };
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| matches!(outcome, PutOutcome::AlreadyStored))
                .count(),
            CALLERS - 1,
            "{outcomes:?}"
        );

        let in_bucket: Vec<(i128, StoredDetectionEvent)> = records(&store.events())
            .into_iter()
            .filter(|(key, _)| key >> 32 == bucket)
            .collect();
        let [(key, record)] = &in_bucket[..] else {
            panic!("exactly one record in the bucket: {in_bucket:?}");
        };
        assert_eq!(*key, stored_key);
        assert_eq!(record.event(), &event);
        assert_eq!(record.stamp(), &stamp());
        assert_eq!(store.events().raw_count(), usize::from(round) + 1);
    }
}

#[test]
fn iteration_stops_on_corrupt_sst() {
    let _permit = acquire_db_permit();
    let dir = tempfile::tempdir().unwrap();
    let mut options = rocksdb::Options::default();
    options.create_if_missing(true);
    options.create_missing_column_families(true);
    // `put` writes the arrival index and the last arrival time too.
    let families = [crate::tables::DETECTION_EVENT_ARRIVAL, crate::tables::META];
    {
        let raw =
            rocksdb::OptimisticTransactionDB::open_cf(&options, dir.path(), families).unwrap();
        let db = EventDb::new(&raw);
        for nanos in -3..0 {
            db.put(&event_at_nanos(nanos), &stamp()).unwrap();
        }
        for nanos in 0..20_000 {
            db.put(&event_at_nanos(nanos), &stamp()).unwrap();
        }
        let before = crate::test::sst_files(dir.path());
        raw.flush().unwrap();
        drop(raw);
        crate::test::corrupt_new_sst(dir.path(), &before);
    }
    let raw = rocksdb::OptimisticTransactionDB::open_cf(&options, dir.path(), families).unwrap();
    let db = EventDb::new(&raw);
    let mut forward = db.iter_forward();
    for nanos in -3..0 {
        assert_eq!(key_timestamp(forward.next().unwrap().unwrap().0), nanos);
    }
    let error = loop {
        match forward.next().expect("corrupt block must be reached") {
            Ok((key, _)) => assert!(key_timestamp(key) >= 0),
            Err(error) => break error,
        }
    };
    assert!(
        matches!(error, InvalidEvent::Iteration(ref e) if e.kind() == rocksdb::ErrorKind::Corruption)
    );
    assert!(forward.next().is_none());

    let mut reverse = db.iter_reverse();
    let error = loop {
        match reverse.next().expect("corrupt block must be reached") {
            Ok((key, _)) => assert!(key_timestamp(key) >= 0),
            Err(error) => break error,
        }
    };
    assert!(
        matches!(error, InvalidEvent::Iteration(ref e) if e.kind() == rocksdb::ErrorKind::Corruption)
    );
    assert!(reverse.next().is_none());
}

#[test]
fn event_iterators_use_signed_chronological_order() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let timestamps = [i64::MIN, -1, 0, 1, i64::MAX];

    for nanos in [0, i64::MAX, -1, i64::MIN, 1] {
        db.put(&event_at_nanos(nanos), &stamp()).unwrap();
    }

    let forward: Vec<_> = db
        .iter_forward()
        .map(|item| key_timestamp(item.unwrap().0))
        .collect();
    assert_eq!(forward, timestamps);

    let reverse: Vec<_> = db
        .iter_reverse()
        .map(|item| key_timestamp(item.unwrap().0))
        .collect();
    assert_eq!(reverse, timestamps.into_iter().rev().collect::<Vec<_>>());
}

#[test]
fn iter_from_is_inclusive_and_crosses_only_the_later_sign_region() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let mut keys = HashMap::new();
    for nanos in [-5, -1, 0, 4] {
        keys.insert(nanos, db.put(&event_at_nanos(nanos), &stamp()).unwrap());
    }
    let from = |nanos: i64, direction| -> Vec<i64> {
        db.iter_from(keys[&nanos], direction)
            .map(|item| key_timestamp(item.unwrap().0))
            .collect()
    };

    assert_eq!(from(-5, Direction::Forward), [-5, -1, 0, 4]);
    assert_eq!(from(4, Direction::Reverse), [4, 0, -1, -5]);
    assert_eq!(from(0, Direction::Forward), [0, 4]);
    assert_eq!(from(-1, Direction::Reverse), [-1, -5]);

    let missing_negative = i128::from(-3_i64) << 64;
    let forward: Vec<_> = db
        .iter_from(missing_negative, Direction::Forward)
        .map(|item| key_timestamp(item.unwrap().0))
        .collect();
    assert_eq!(forward, [-1, 0, 4]);

    let missing_positive = i128::from(2_i64) << 64;
    let reverse: Vec<_> = db
        .iter_from(missing_positive, Direction::Reverse)
        .map(|item| key_timestamp(item.unwrap().0))
        .collect();
    assert_eq!(reverse, [0, -1, -5]);
}

#[test]
fn iterator_preserves_key_order_with_equal_timestamps() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let event = event_at_nanos(-1);
    let mut other_model = event.clone();
    other_model.detection_model = DetectionModel::LockyRansomware;
    other_model.detail = Detail::LockyRansomware;
    let mut inserted = Vec::new();

    for event in [&other_model, &event, &event] {
        inserted.push(db.put(event, &stamp()).unwrap());
    }
    inserted.sort_unstable();

    let forward: Vec<_> = db.iter_forward().map(|item| item.unwrap().0).collect();
    assert_eq!(forward, inserted);
    let reverse: Vec<_> = db.iter_reverse().map(|item| item.unwrap().0).collect();
    assert_eq!(reverse, inserted.into_iter().rev().collect::<Vec<_>>());
    assert!(forward.iter().all(|key| key_timestamp(*key) == -1));
}

#[test]
fn event_iterator_uses_one_snapshot_across_sign_regions() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let negative_key = db.put(&event_at_nanos(-1), &stamp()).unwrap();
    let non_negative_key = db.put(&event_at_nanos(1), &stamp()).unwrap();
    let mut iter = db.iter_forward();

    assert_eq!(iter.next().unwrap().unwrap().0, negative_key);

    let added_key = db.put(&event_at_nanos(2), &stamp()).unwrap();
    db.inner.delete(non_negative_key.to_be_bytes()).unwrap();

    assert_eq!(
        iter.map(|item| item.unwrap().0).collect::<Vec<_>>(),
        [non_negative_key]
    );
    assert_eq!(
        db.iter_forward()
            .map(|item| item.unwrap().0)
            .collect::<Vec<_>>(),
        [negative_key, added_key]
    );
}

#[test]
fn iterator_skips_unknown_detection_models() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let valid = db.put(&event_at_nanos(2_000_000_000), &stamp()).unwrap();
    let value = db.inner.get(valid.to_be_bytes()).unwrap().unwrap();

    // Models 9 and 68 are the first numbers review-protocol has not assigned.
    for model in [9_i128, 68, 9999, i128::from(u32::MAX)] {
        let key = (1_000_000_000_i128 << 64) | (model << 32);
        db.put_raw(&key.to_be_bytes(), &value);
    }

    let keys: Vec<_> = db.iter_forward().map(|item| item.unwrap().0).collect();
    assert_eq!(keys, [valid]);
    let keys: Vec<_> = db.iter_reverse().map(|item| item.unwrap().0).collect();
    assert_eq!(keys, [valid]);
}

#[test]
fn iterator_returns_none_when_only_unknown_detection_models() {
    let (_permit, store) = setup_store();
    let db = store.events();
    for model in [9999_i128, 10000, 10001] {
        let key = (1_000_000_000_i128 << 64) | (model << 32);
        db.put_raw(&key.to_be_bytes(), b"dummy");
    }
    assert!(db.iter_forward().next().is_none());
}

#[test]
fn iterator_errors_on_malformed_key_and_value() {
    {
        let (_permit, store) = setup_store();
        let db = store.events();
        db.put_raw(&[0xAB; 8], b"dummy");
        assert!(matches!(
            db.iter_forward().next(),
            Some(Err(InvalidEvent::Key(_)))
        ));
    }

    {
        let (_permit, store) = setup_store();
        let db = store.events();
        let key =
            (1_000_000_000_i128 << 64) | (i128::from(u32::from(DetectionModel::PortScan)) << 32);
        db.put_raw(&key.to_be_bytes(), b"dummy");
        assert!(matches!(
            db.iter_forward().next(),
            Some(Err(InvalidEvent::Value(_)))
        ));
    }
}

/// After an undecodable value or a malformed key, the iterator goes on to
/// the next valid record.
#[test]
fn iterator_yields_the_next_record_after_an_invalid_key_or_value() {
    {
        let (_permit, store) = setup_store();
        let db = store.events();
        let before = db.put(&event_at_nanos(1_000_000_000), &stamp()).unwrap();
        let key =
            (2_000_000_000_i128 << 64) | (i128::from(u32::from(DetectionModel::PortScan)) << 32);
        db.put_raw(&key.to_be_bytes(), b"dummy");
        let after = db.put(&event_at_nanos(3_000_000_000), &stamp()).unwrap();

        let mut iter = db.iter_forward();
        assert_eq!(iter.next().unwrap().unwrap().0, before);
        assert!(matches!(iter.next(), Some(Err(InvalidEvent::Value(_)))));
        assert_eq!(iter.next().unwrap().unwrap().0, after);
        assert!(iter.next().is_none());
    }

    {
        let (_permit, store) = setup_store();
        let db = store.events();
        // An 8-byte key in the region of negative keys, followed there by a
        // record whose time starts with the next byte.
        db.put_raw(&[0xAB; 8], b"dummy");
        let next = db
            .put(
                &event_at_nanos(i64::from_be_bytes([0xAC, 0, 0, 0, 0, 0, 0, 0])),
                &stamp(),
            )
            .unwrap();
        let mut iter = db.iter_forward();
        assert!(matches!(iter.next(), Some(Err(InvalidEvent::Key(_)))));
        assert_eq!(iter.next().unwrap().unwrap().0, next);
        assert!(iter.next().is_none());
    }
}

#[test]
fn remove_before_deletes_old_events() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let old = event_with_sensor(Some(SENSOR), crate::test::utc(2020, 1, 1, 0, 0, 0));
    let recent = event_with_sensor(Some(SENSOR), crate::test::utc(2025, 6, 1, 0, 0, 0));
    db.put(&old, &stamp()).unwrap();
    db.put(&recent, &stamp()).unwrap();
    assert_eq!(db.iter_forward().count(), 2);

    let deleted = db
        .remove_before(crate::test::utc(2024, 1, 1, 0, 0, 0))
        .unwrap();
    assert_eq!(deleted, 1);
    let remaining = records(&db);
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].1.event(), &recent);
}

#[test]
fn remove_before_empty_db_and_past_cutoff_delete_nothing() {
    let (_permit, store) = setup_store();
    let db = store.events();
    assert_eq!(db.remove_before(Timestamp::now()).unwrap(), 0);

    db.put(&event_at_nanos(1), &stamp()).unwrap();
    assert_eq!(db.remove_before(at(0)).unwrap(), 0);
    assert_eq!(db.iter_forward().count(), 1);
}

#[test]
fn remove_before_obeys_strict_signed_timestamp_boundaries() {
    let cases = [
        (i64::MIN, Vec::new()),
        (-1, vec![i64::MIN]),
        (0, vec![i64::MIN, -1]),
        (1, vec![i64::MIN, -1, 0]),
        (i64::MAX, vec![i64::MIN, -1, 0, 1]),
    ];

    for (cutoff, expected_deleted) in cases {
        let (_permit, store) = setup_store();
        let db = store.events();
        for nanos in [i64::MAX, 0, i64::MIN, 1, -1] {
            db.put(&event_at_nanos(nanos), &stamp()).unwrap();
        }

        assert_eq!(
            db.remove_before(at(cutoff)).unwrap(),
            u64::try_from(expected_deleted.len()).unwrap()
        );
        let remaining: Vec<_> = db
            .iter_forward()
            .map(|item| key_timestamp(item.unwrap().0))
            .collect();
        let expected_remaining: Vec<_> = [i64::MIN, -1, 0, 1, i64::MAX]
            .into_iter()
            .filter(|nanos| !expected_deleted.contains(nanos))
            .collect();
        assert_eq!(remaining, expected_remaining);
    }
}

#[test]
fn remove_before_out_of_range_cutoffs_delete_none_or_all() {
    let (_permit, store) = setup_store();
    let db = store.events();
    db.put(&event_at_nanos(0), &stamp()).unwrap();
    db.put(&event_at_nanos(i64::MAX), &stamp()).unwrap();

    let far_past =
        Timestamp::from_nanosecond(i128::from(i64::MIN) - 1).expect("valid jiff timestamp");
    assert_eq!(db.remove_before(far_past).unwrap(), 0);
    assert_eq!(db.iter_forward().count(), 2);

    let far_future =
        Timestamp::from_nanosecond(i128::from(i64::MAX) + 1).expect("valid jiff timestamp");
    assert_eq!(db.remove_before(far_future).unwrap(), 2);
    assert_eq!(db.iter_forward().count(), 0);
}

#[test]
fn remove_before_multiple_batches() {
    let (_permit, store) = setup_store();
    let db = store.events();

    // More than one batch in both physical regions, so each region has a
    // full-batch flush and a remainder batch.
    let events_per_region = EVENT_DELETION_BATCH_SIZE + 1;
    for i in 0..events_per_region {
        let offset = i64::try_from(i).expect("small value");
        for nanos in [-offset - 1, offset] {
            db.put(&event_at_nanos(nanos), &stamp()).unwrap();
        }
    }

    let total = events_per_region * 2;
    assert_eq!(db.iter_forward().count(), total);

    let cutoff = at(i64::try_from(events_per_region).expect("small value"));
    let deleted = db.remove_before(cutoff).unwrap();
    assert_eq!(deleted, u64::try_from(total).unwrap());
    assert_eq!(db.iter_forward().count(), 0);
}

/// Deleting by the names of a customer's sensors left its events without a
/// sensor, and found another customer's events of a sensor of the same name.
#[test]
fn remove_by_customer_goes_by_the_customer_and_not_by_the_sensor() {
    let (_permit, store) = setup_store();
    let db = store.events();
    for (nanos, sensor, customer) in [
        (0, Some("a1"), 1),
        (1, None, 1),
        (2, Some("shared"), 1),
        (3, Some("b1"), 2),
        (4, None, 2),
        (5, Some("shared"), 2),
    ] {
        db.put(
            &event_with_sensor(sensor, at(nanos)),
            &stamp_of_customer(customer),
        )
        .unwrap();
    }

    db.remove_by_customer(1).unwrap();
    let left: Vec<_> = records(&db)
        .into_iter()
        .map(|(key, record)| (key_timestamp(key), record.stamp().customer_id))
        .collect();
    assert_eq!(left, [(3, 2), (4, 2), (5, 2)]);
}

/// Each kind of target is stored for two customers, with and without a
/// sensor, at a negative and a non-negative time. Several of these events
/// share their time and detection model.
#[test]
fn remove_by_customer_removes_the_events_about_every_target() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let mut events = vec![conn_event("192.0.2.1", "198.51.100.1")];
    events.extend(
        [
            PrimarySubject::Sensor,
            host("192.0.2.9"),
            PrimarySubject::Cluster {
                clustering_model: 4,
                cluster_id: 17,
            },
            // The customer an event is about is not the one it belongs to.
            PrimarySubject::Network {
                customer: 2,
                name: "office".to_string(),
                role: ThreatRole::Target,
            },
            endpoint(&["10.0.0.1"], None),
        ]
        .map(|primary| subject_event(primary, Vec::new())),
    );
    let mut stored = Vec::new();
    for time in [at(-1), at(0), time()] {
        for event in &events {
            for sensor in [Some(SENSOR.to_string()), None] {
                let event = DetectionEvent {
                    time,
                    sensor,
                    ..event.clone()
                };
                for customer in [1, 2] {
                    let key = db.put(&event, &stamp_of_customer(customer)).unwrap();
                    stored.push((key, customer, event.clone()));
                }
            }
        }
    }
    assert_eq!(db.raw_count(), 72);

    db.remove_by_customer(1).unwrap();
    let mut expected: Vec<_> = stored
        .into_iter()
        .filter(|(_, customer, _)| *customer == 2)
        .collect();
    expected.sort_unstable_by_key(|(key, ..)| *key);
    let left: Vec<_> = records(&db)
        .into_iter()
        .map(|(key, record)| {
            let (event, stamp) = record.into_parts();
            (key, stamp.customer_id, event)
        })
        .collect();
    assert_eq!(left, expected);

    db.remove_by_customer(2).unwrap();
    assert_eq!(db.raw_count(), 0);
}

#[test]
fn remove_by_customer_succeeds_when_it_finds_nothing() {
    let (_permit, store) = setup_store();
    let db = store.events();
    db.remove_by_customer(1).unwrap();

    db.put(&event_at_nanos(0), &stamp_of_customer(2)).unwrap();
    let before = records(&db);
    for customer in [0, 1, 3, u32::MAX] {
        db.remove_by_customer(customer).unwrap();
    }
    assert_eq!(records(&db), before);
}

#[test]
fn remove_by_customer_rejects_invalid_keys_and_values() {
    let key = i128::from(1_000_000_000) << 64;
    for invalid in [&[0xAB; 8][..], &key.to_be_bytes()] {
        let (_permit, store) = setup_store();
        let db = store.events();
        db.put(&event_at_nanos(0), &stamp_of_customer(1)).unwrap();
        db.put_raw(invalid, b"invalid");
        assert!(db.remove_by_customer(1).is_err());
        assert_eq!(db.raw_count(), 2);
    }
}

/// A record the reads skip or refuse, for its detection model or its event,
/// is removed by the customer in its stamp all the same.
#[test]
fn remove_by_customer_removes_records_the_reads_do_not_return() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let kept = db.put(&event_at_nanos(0), &stamp_of_customer(2)).unwrap();
    for (nanos, customer) in [(1_i128, 1), (2, 2)] {
        let value =
            super::record::encode_record(b"no event", &stamp_of_customer(customer), &[]).unwrap();
        let key = (nanos << 64) | (9999 << 32);
        db.put_raw(&key.to_be_bytes(), &value);
    }
    db.remove_by_customer(1).unwrap();
    assert_eq!(db.raw_count(), 2);
    db.remove_by_customer(2).unwrap();
    assert_eq!(db.raw_count(), 0);
    assert!(db.inner.get(kept.to_be_bytes()).unwrap().is_none());
}

/// Checks that every way to read the events returns `expected`, given in key
/// and arrival order, each with its customer.
fn assert_customers(store: &Store, expected: &[(i128, u32)]) {
    let db = store.events();
    let customer = |(key, record): (i128, StoredDetectionEvent)| (key, record.stamp().customer_id);
    let forward: Vec<_> = records(&db).into_iter().map(customer).collect();
    assert_eq!(forward, expected);
    let mut reverse: Vec<_> = db
        .iter_reverse()
        .map(|item| customer(item.unwrap()))
        .collect();
    reverse.reverse();
    assert_eq!(reverse, expected);
    for &(key, id) in expected {
        for direction in [Direction::Forward, Direction::Reverse] {
            let read = db.iter_from(key, direction).next().unwrap().unwrap();
            assert_eq!(customer(read), (key, id));
        }
    }
    let keys: Vec<_> = expected
        .iter()
        .map(|(key, _)| raw_key(RawEventKind::Conn, SENSOR, at(key_timestamp(*key))))
        .collect();
    let by_raw_event: Vec<_> = db
        .find_by_raw_event_keys(&keys)
        .unwrap()
        .into_iter()
        .flatten()
        .map(customer)
        .collect();
    assert_eq!(by_raw_event, expected);
    let all = EventFilter::new(
        None, None, None, None, None, None, None, None, None, None, None, None, None, None, None,
        None, None, None, None,
    );
    let by_arrival: Vec<_> = db
        .read_by_arrival(&all, None, usize::MAX, usize::MAX)
        .unwrap()
        .events
        .into_iter()
        .map(customer)
        .collect();
    assert_eq!(by_arrival, expected);
}

/// Every read returns a record with its customer, also after the store is
/// reopened and after a backup is restored, and the restored records are
/// removed by it.
#[test]
fn the_customer_survives_a_reopen_and_a_restore() {
    let _permit = acquire_db_permit();
    let data_dir = tempfile::tempdir().unwrap();
    let backup_dir = tempfile::tempdir().unwrap();
    let open = || Store::new(data_dir.path(), backup_dir.path(), None).unwrap();
    let expected = {
        let store = open();
        let expected: Vec<_> = [(-2, 1), (-1, u32::MAX), (0, 0), (1, 1)]
            .into_iter()
            .map(|(nanos, customer)| {
                let stamp = stamp_of_customer(customer);
                let key = store.events().put(&event_at_nanos(nanos), &stamp).unwrap();
                (key, customer)
            })
            .collect();
        assert_customers(&store, &expected);
        expected
    };

    let mut store = open();
    assert_customers(&store, &expected);

    store.backup(true, 1).unwrap();
    store.events().remove_by_customer(1).unwrap();
    assert_customers(&store, &expected[1..3]);
    store.restore_from_backup(1).unwrap();
    assert_customers(&store, &expected);
    store.events().remove_by_customer(1).unwrap();
    assert_customers(&store, &expected[1..3]);
}

fn raw_key(kind: RawEventKind, sensor: &str, time: Timestamp) -> RawEventKey {
    RawEventKey {
        raw_event_kind: kind,
        sensor: sensor.to_string(),
        time,
    }
}

/// Returns what a full scan selects for `key`, the oracle of the lookup.
fn scan_for(db: &EventDb, key: &RawEventKey) -> Vec<(i128, StoredDetectionEvent)> {
    records(db)
        .into_iter()
        .filter(|(_, record)| {
            let event = record.event();
            event.time == key.time
                && event.raw_event_kind == key.raw_event_kind
                && event.sensor.as_deref() == Some(key.sensor.as_str())
                && matches!(&event.target, Target::RawEvent { time, .. } if *time == key.time)
        })
        .collect()
}

fn with_model(mut event: DetectionEvent, model: DetectionModel) -> DetectionEvent {
    event.detection_model = model;
    event.detail = match model {
        DetectionModel::LockyRansomware => Detail::LockyRansomware,
        DetectionModel::TorExitNode => Detail::TorExitNode,
        DetectionModel::SuspiciousTlsTraffic => Detail::SuspiciousTlsTraffic,
        _ => Detail::NonBrowser,
    };
    event
}

/// Stores, around one conn raw event, the records the lookup must tell
/// apart, and returns the keys of the records about that raw event.
fn put_lookup_neighbors(db: &EventDb, time: Timestamp) -> Vec<i128> {
    let body = conn_body(ip("192.0.2.1"), ip("198.51.100.1"));
    let mut about = Vec::new();
    for model in [
        DetectionModel::NonBrowser,
        DetectionModel::TorExitNode,
        DetectionModel::LockyRansomware,
    ] {
        let event = with_model(raw_event_event(time, SENSOR, body.clone()), model);
        about.push(db.put(&event, &stamp()).unwrap());
    }
    // Same time, another kind.
    db.put(
        &raw_event_event(time, SENSOR, dns_body(ip("192.0.2.1"), ip("198.51.100.1"))),
        &stamp(),
    )
    .unwrap();
    // Same time and kind, another sensor, and no sensor.
    db.put(&raw_event_event(time, "sensor-2", body.clone()), &stamp())
        .unwrap();
    let mut no_sensor = raw_event_event(time, SENSOR, body.clone());
    no_sensor.sensor = None;
    db.put(&no_sensor, &stamp()).unwrap();
    // A subject record of the same time, kind and sensor.
    let mut subject = subject_event(host("192.0.2.1"), Vec::new());
    subject.time = time;
    db.put(&subject, &stamp()).unwrap();
    // The neighboring nanoseconds.
    for nanos in [-1, 1] {
        let near = time
            .checked_add(jiff::SignedDuration::from_nanos(nanos))
            .unwrap();
        db.put(&raw_event_event(near, SENSOR, body.clone()), &stamp())
            .unwrap();
    }
    about.sort_unstable();
    about
}

#[test]
fn lookup_returns_every_model_for_one_raw_event_and_nothing_else() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let about = put_lookup_neighbors(&db, time());

    let key = raw_key(RawEventKind::Conn, SENSOR, time());
    let found = db
        .find_by_raw_event_keys(std::slice::from_ref(&key))
        .unwrap();
    assert_eq!(found.len(), 1);
    let keys: Vec<_> = found[0].iter().map(|(key, _)| *key).collect();
    assert_eq!(keys, about);
    let models: Vec<_> = found[0]
        .iter()
        .map(|(_, record)| record.event().detection_model)
        .collect();
    assert!(models.contains(&DetectionModel::NonBrowser));
    assert!(models.contains(&DetectionModel::TorExitNode));
    assert!(models.contains(&DetectionModel::LockyRansomware));
    assert_eq!(found[0], scan_for(&db, &key));
}

#[test]
fn lookup_gives_each_key_its_own_list_in_input_order() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let first_time = time();
    let second_time = first_time
        .checked_add(jiff::SignedDuration::from_secs(10))
        .unwrap();
    put_lookup_neighbors(&db, first_time);
    put_lookup_neighbors(&db, second_time);

    let keys = [
        raw_key(RawEventKind::Conn, SENSOR, second_time),
        raw_key(RawEventKind::Dns, SENSOR, first_time),
        raw_key(RawEventKind::Conn, "sensor-2", first_time),
        raw_key(RawEventKind::Http, SENSOR, first_time),
        raw_key(RawEventKind::Conn, SENSOR, first_time),
        raw_key(RawEventKind::Conn, SENSOR, second_time),
    ];
    let found = db.find_by_raw_event_keys(&keys).unwrap();
    assert_eq!(found.len(), keys.len());
    let lengths: Vec<_> = found.iter().map(Vec::len).collect();
    assert_eq!(lengths, [3, 1, 1, 0, 3, 3]);
    for (list, key) in found.iter().zip(&keys) {
        assert_eq!(*list, scan_for(&db, key));
    }
    assert_eq!(found[0], found[5]);
}

#[test]
fn lookup_reads_pre_epoch_nanoseconds() {
    // The last nanosecond before the epoch has an all-`0xff` time prefix:
    // its keys are the last ones, and the next nanosecond's sort first.
    for nanos in [-1_i64, -132_924_303_876_543_211, i64::MIN, 0, i64::MAX] {
        let (_permit, store) = setup_store();
        let db = store.events();
        let time = at(nanos);
        let about = put_lookup_neighbors_in_range(&db, time);

        let key = raw_key(RawEventKind::Conn, SENSOR, time);
        let found = db
            .find_by_raw_event_keys(std::slice::from_ref(&key))
            .unwrap();
        let keys: Vec<_> = found[0].iter().map(|(key, _)| *key).collect();
        assert_eq!(keys, about, "{nanos}");
        assert_eq!(found[0], scan_for(&db, &key), "{nanos}");
    }
}

/// [`put_lookup_neighbors`], without the neighbors outside the `i64`
/// nanosecond range.
fn put_lookup_neighbors_in_range(db: &EventDb, time: Timestamp) -> Vec<i128> {
    let body = conn_body(ip("192.0.2.1"), ip("198.51.100.1"));
    let mut about = Vec::new();
    for model in [DetectionModel::NonBrowser, DetectionModel::TorExitNode] {
        let event = with_model(raw_event_event(time, SENSOR, body.clone()), model);
        about.push(db.put(&event, &stamp()).unwrap());
    }
    db.put(&raw_event_event(time, "sensor-2", body.clone()), &stamp())
        .unwrap();
    for nanos in [-1, 1] {
        let Some(near) = time
            .checked_add(jiff::SignedDuration::from_nanos(nanos))
            .ok()
            .filter(|near| crate::timestamp::to_i64_nanos(*near).is_ok())
        else {
            continue;
        };
        db.put(&raw_event_event(near, SENSOR, body.clone()), &stamp())
            .unwrap();
    }
    about.sort_unstable();
    about
}

#[test]
fn lookup_accepts_up_to_the_maximum_number_of_keys() {
    let (_permit, store) = setup_store();
    let db = store.events();
    db.put(&conn_event("192.0.2.1", "198.51.100.1"), &stamp())
        .unwrap();

    assert_eq!(db.find_by_raw_event_keys(&[]).unwrap().len(), 0);

    let key = raw_key(RawEventKind::Conn, SENSOR, time());
    let keys = vec![key; MAX_RAW_EVENT_KEYS];
    let found = db.find_by_raw_event_keys(&keys).unwrap();
    assert_eq!(found.len(), MAX_RAW_EVENT_KEYS);
    assert!(found.iter().all(|list| list.len() == 1));

    let keys = vec![raw_key(RawEventKind::Conn, SENSOR, time()); MAX_RAW_EVENT_KEYS + 1];
    assert_eq!(MAX_RAW_EVENT_KEYS + 1, 1001);
    assert!(db.find_by_raw_event_keys(&keys).is_err());
}

#[test]
fn lookup_skips_unknown_detection_models() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let event = conn_event("192.0.2.1", "198.51.100.1");
    let valid = db.put(&event, &stamp()).unwrap();
    let value = db.inner.get(valid.to_be_bytes()).unwrap().unwrap();
    let unknown = (valid & !(0xffff_ffff_i128 << 32)) | (9999_i128 << 32);
    db.put_raw(&unknown.to_be_bytes(), &value);

    let found = db
        .find_by_raw_event_keys(&[raw_key(RawEventKind::Conn, SENSOR, time())])
        .unwrap();
    assert_eq!(
        found[0].iter().map(|(key, _)| *key).collect::<Vec<_>>(),
        [valid]
    );
}

#[test]
fn lookup_matches_other_bodies_with_and_without_endpoints() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let time = time();
    for body in [
        http_body(ip("192.0.2.1"), ip("198.51.100.1")),
        netflow9_body(ip("192.0.2.1"), ip("198.51.100.1")),
        network_connect_body(ip("192.0.2.1"), ip("198.51.100.1")),
    ] {
        db.put(&raw_event_event(time, SENSOR, body), &stamp())
            .unwrap();
    }
    let keys = [
        raw_key(RawEventKind::Http, SENSOR, time),
        raw_key(RawEventKind::Netflow9, SENSOR, time),
        raw_key(RawEventKind::NetworkConnect, SENSOR, time),
    ];
    let found = db.find_by_raw_event_keys(&keys).unwrap();
    for (list, key) in found.iter().zip(&keys) {
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].1.event().raw_event_kind, key.raw_event_kind);
    }
}

/// The stamp is stored verbatim, including a `trained_at` outside the `i64`
/// nanosecond range and empty optional fields.
#[test]
fn put_stores_the_stamp_verbatim() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let far = Timestamp::from_nanosecond(i128::from(i64::MAX) + 1).expect("valid jiff timestamp");
    let stamps = [
        DetectionEventStamp {
            trained_at: Some(far),
            ..stamp()
        },
        DetectionEventStamp {
            engine_instance: ModelInstance {
                node_id: u32::MAX,
                agent_key: String::new(),
            },
            customer_id: u32::MAX,
            clustering_model_id: Some(u32::MAX),
            trained_at: None,
            installed_version: None,
            installed_commit: None,
            config_revision: None,
            clustering_model_type: None,
        },
    ];
    for (offset, stamp) in stamps.iter().enumerate() {
        db.put(&event_at_nanos(i64::try_from(offset).unwrap()), stamp)
            .unwrap();
    }
    let stored: Vec<_> = records(&db)
        .into_iter()
        .map(|(_, record)| record.stamp().clone())
        .collect();
    assert_eq!(stored, stamps);
}

fn emerging_pattern_event(values: [f64; 5]) -> DetectionEvent {
    use review_protocol::types::{
        ClusterShape, EmergingPatternDetail, PatternColumn, PatternValue,
    };

    let [usual_records, low, high, usual_low, usual_high] = values;
    let mut event = subject_event(
        PrimarySubject::Cluster {
            clustering_model: 3,
            cluster_id: 4,
        },
        Vec::new(),
    );
    event.detection_model = DetectionModel::EmergingPattern;
    event.category = None;
    event.detail = Detail::EmergingPattern(EmergingPatternDetail {
        records: 12,
        usual_records,
        cluster_records: 20,
        known_records: 100,
        known_since: time(),
        columns: vec![
            PatternColumn {
                name: "duration".to_owned(),
                value: PatternValue::Range {
                    low,
                    high,
                    usual_low,
                    usual_high,
                },
            },
            PatternColumn {
                name: "service".to_owned(),
                value: PatternValue::Same {
                    value: "http".to_owned(),
                },
            },
        ],
        top_sources: vec![("192.0.2.9".to_owned(), 12)],
        top_destinations: Vec::new(),
        truncated_sources: 1,
        truncated_destinations: 0,
        shape: ClusterShape::Profile {
            columns: vec![("duration".to_owned(), "1".to_owned())],
        },
        representatives: Vec::new(),
        truncated: 2,
    });
    event
}

#[test]
fn emerging_pattern_round_trips_filters_and_counts() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let event = emerging_pattern_event([1.0, 2.0, 3.0, 4.0, 5.0]);
    db.put(&event, &stamp()).unwrap();
    let stored = records(&db);
    let record = &stored.first().unwrap().1;
    assert_eq!(record.event(), &event);
    assert_eq!(record.stamp(), &stamp());
    let mut filter = EventFilter::new(
        None, None, None, None, None, None, None, None, None, None, None, None, None, None, None,
        None, None, None, None,
    );
    filter.detection_models = Some(vec![DetectionModel::EmergingPattern]);
    assert!(record.matches(&filter).unwrap().0);
    let mut counts = HashMap::new();
    record.count_detection_model(&mut counts, &filter).unwrap();
    assert_eq!(counts.get(&DetectionModel::EmergingPattern), Some(&1));
    filter.detection_models = Some(vec![DetectionModel::ClusterInflowSurge]);
    assert!(!record.matches(&filter).unwrap().0);
    record.count_detection_model(&mut counts, &filter).unwrap();
    assert_eq!(counts.len(), 1);
}

#[test]
fn emerging_pattern_negative_zeros_encode_as_zeros() {
    let encode = |values| super::record::encode_event(&emerging_pattern_event(values)).unwrap();
    assert_eq!(encode([-0.0; 5]), encode([0.0; 5]));
    for index in 0..5 {
        let mut values = [1.0; 5];
        values[index] = -0.0;
        let negative = encode(values);
        values[index] = 0.0;
        assert_eq!(negative, encode(values));
        values[index] = 0.5;
        assert_ne!(negative, encode(values));
    }
    let (_permit, store) = setup_store();
    let db = store.events();
    assert!(matches!(
        db.put_unless_stored(&emerging_pattern_event([-0.0; 5]), &stamp())
            .unwrap(),
        PutOutcome::Stored(_)
    ));
    assert_eq!(
        db.put_unless_stored(&emerging_pattern_event([0.0; 5]), &stamp())
            .unwrap(),
        PutOutcome::AlreadyStored
    );
}

#[test]
fn emerging_pattern_is_appended_to_the_stored_enums() {
    assert_eq!(
        bincode::serialize(&DetectionModel::EmergingPattern).unwrap(),
        47_u32.to_le_bytes()
    );
    let detail = bincode::serialize(&emerging_pattern_event([1.0; 5]).detail).unwrap();
    assert_eq!(detail.get(..4), Some(46_u32.to_le_bytes().as_slice()));
    assert_eq!(
        bincode::serialize(&Detail::NonBrowser).unwrap(),
        12_u32.to_le_bytes()
    );
    assert_eq!(
        bincode::serialize(&DetectionModel::PolicyScenarioMatch).unwrap(),
        46_u32.to_le_bytes()
    );
}

/// Events exercising the connection and remote administration details.
#[allow(clippy::too_many_lines)]
fn connection_model_events() -> Vec<DetectionEvent> {
    use review_protocol::types::{
        Destination as ExternalDestination, DestinationNameSource, OutboundTransferDetail,
        PeriodicConnectionsDetail, RemoteAction, RemoteAdminChannel, RemoteAdminDetail,
        RemoteInterface, RemoteOperation, TransferBasis,
    };

    let mut events = Vec::new();
    for filled in [false, true] {
        let destination = ExternalDestination {
            name: if filled {
                "example.com"
            } else {
                "198.51.100.0/24"
            }
            .to_owned(),
            name_source: if filled {
                DestinationNameSource::Dns
            } else {
                DestinationNameSource::None
            },
            ports: vec![443, 8443],
            internal_hosts: 8,
            internal_share: 0.25,
            first_seen: -123,
        };
        let periodic = Detail::PeriodicConnections(PeriodicConnectionsDetail {
            destination: destination.clone(),
            port: 443,
            proto: 6,
            check_ins: 17,
            median_interval_secs: 42.5,
            dispersion: 0.125,
            median_sent_bytes: 1024,
            sent_dispersion: 0.375,
            active_hours: 11,
            unanswered_share: 0.5,
            other_hosts: 6,
            repeated: filled,
            suppressed_detections: 9,
            truncated_related_ips: 3,
        });
        let outbound = OutboundTransferDetail {
            basis: if filled {
                TransferBasis::Week
            } else {
                TransferBasis::Day
            },
            destination,
            sent_bytes: 1_234_567,
            received_bytes: 42,
            daily_sent: if filled {
                vec![(-86400, 765_432), (0, 469_135)]
            } else {
                Vec::new()
            },
            previous_daily_max: 500_000,
            host_daily_max: 900_000,
            other_uploading_hosts: 4,
            host_first_seen: -456,
            repeated: filled,
            suppressed_detections: 7,
            truncated_related_ips: 2,
        };
        let remote = RemoteAdminDetail {
            channels: vec![
                RemoteAdminChannel::WinRm,
                RemoteAdminChannel::RemoteExecution,
            ],
            ports: vec![5985, 135],
            operations: if filled {
                vec![RemoteOperation {
                    interface: RemoteInterface::ServiceControl,
                    opnum: 12,
                    action: RemoteAction::Start,
                    technique: "T1569.002".to_owned(),
                }]
            } else {
                Vec::new()
            },
            new_targets: 15,
            usual_targets: 2,
            previous_max: 5,
            source_first_seen: -789,
            target_limit_reached: filled,
            uploaded_file: None,
            repeated: filled,
            suppressed_detections: 13,
            truncated_related_ips: 11,
        };
        for (model, detail) in [
            (DetectionModel::PeriodicConnections, periodic),
            (
                DetectionModel::LargeOutboundTransfer,
                Detail::LargeOutboundTransfer(outbound.clone()),
            ),
            (
                DetectionModel::NewDestinationUpload,
                Detail::NewDestinationUpload(OutboundTransferDetail {
                    basis: TransferBasis::Day,
                    ..outbound
                }),
            ),
            (
                DetectionModel::RemoteExecutionFirstSeen,
                Detail::RemoteExecutionFirstSeen(remote.clone()),
            ),
            (
                DetectionModel::RemoteAdminFirstSeen,
                Detail::RemoteAdminFirstSeen(remote.clone()),
            ),
            (
                DetectionModel::RemoteAdminFanOut,
                Detail::RemoteAdminFanOut(remote),
            ),
        ] {
            let mut event = subject_event(
                host("192.0.2.1"),
                vec![related("198.51.100.1", Destination)],
            );
            event.time = at(1_700_000_000_000_000_000 + i64::try_from(events.len()).unwrap());
            event.detection_model = model;
            event.raw_event_kind = if model == DetectionModel::RemoteExecutionFirstSeen {
                RawEventKind::DceRpc
            } else {
                RawEventKind::Conn
            };
            event.category = Some(match model {
                DetectionModel::PeriodicConnections => {
                    review_protocol::types::EventCategory::CommandAndControl
                }
                DetectionModel::LargeOutboundTransfer | DetectionModel::NewDestinationUpload => {
                    review_protocol::types::EventCategory::Exfiltration
                }
                _ => review_protocol::types::EventCategory::LateralMovement,
            });
            event.detail = detail;
            events.push(event);
        }
    }
    events
}

#[test]
fn connection_models_survive_reopen_and_restore() {
    assert_survive_a_reopen_and_a_restore(&connection_model_events());
}

#[test]
fn connection_models_round_trip_filter_and_count() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let events = connection_model_events();
    for event in &events {
        db.put(event, &stamp()).unwrap();
    }
    let stored = records(&db);
    assert_eq!(stored.len(), events.len());
    for event in &events {
        assert!(stored.iter().any(|(_, record)| record.event() == event));
        let mut filter = EventFilter::new(
            None, None, None, None, None, None, None, None, None, None, None, None, None, None,
            None, None, None, None, None,
        );
        filter.detection_models = Some(vec![event.detection_model]);
        let mut counts = HashMap::new();
        let mut found = 0;
        for (_, record) in &stored {
            if record.matches(&filter).unwrap().0 {
                found += 1;
                assert_eq!(record.event().detection_model, event.detection_model);
            }
            record.count_detection_model(&mut counts, &filter).unwrap();
        }
        assert_eq!(found, 2);
        assert_eq!(counts.len(), 1);
        assert_eq!(counts.get(&event.detection_model), Some(&2));
    }
}

fn connection_detail_floats(event: &mut DetectionEvent) -> Vec<&mut f64> {
    match &mut event.detail {
        Detail::PeriodicConnections(detail) => vec![
            &mut detail.destination.internal_share,
            &mut detail.median_interval_secs,
            &mut detail.dispersion,
            &mut detail.sent_dispersion,
            &mut detail.unanswered_share,
        ],
        Detail::LargeOutboundTransfer(detail) | Detail::NewDestinationUpload(detail) => {
            vec![&mut detail.destination.internal_share]
        }
        _ => Vec::new(),
    }
}

#[test]
fn connection_detail_negative_zeros_encode_as_positive_zeros() {
    use super::record::encode_event;

    for mut event in connection_model_events() {
        let fields = connection_detail_floats(&mut event).len();
        for field in 0..fields {
            let mut negative = event.clone();
            *connection_detail_floats(&mut negative)[field] = -0.0;
            let mut positive = event.clone();
            *connection_detail_floats(&mut positive)[field] = 0.0;
            assert_eq!(
                encode_event(&negative).unwrap(),
                encode_event(&positive).unwrap()
            );
            assert_ne!(
                encode_event(&event).unwrap(),
                encode_event(&positive).unwrap()
            );
        }
        for value in connection_detail_floats(&mut event) {
            *value = -0.0;
        }
        let negative_event = event.clone();
        let negative = encode_event(&event).unwrap();
        for value in connection_detail_floats(&mut event) {
            *value = 0.0;
        }
        assert_eq!(negative, encode_event(&event).unwrap());
        let (_permit, store) = setup_store();
        let db = store.events();
        let mut decoded: DetectionEvent = bincode::deserialize(&negative).unwrap();
        assert!(
            connection_detail_floats(&mut decoded)
                .into_iter()
                .all(|value| value.to_bits() == 0)
        );
        db.put(&negative_event, &stamp()).unwrap();
        assert_eq!(records(&db).first().unwrap().1.event(), &event);
        assert_eq!(
            db.put_unless_stored(&event, &stamp()).unwrap(),
            PutOutcome::AlreadyStored
        );
    }
}

/// The changed Kerberoasting detail and both logon details, with empty and
/// filled collections, optional values, both address families and full counts.
#[allow(clippy::too_many_lines)]
fn logon_model_events() -> Vec<DetectionEvent> {
    use review_protocol::types::{
        KerberoastingDetail, ListedAddressLogonDetail, ListedLogonSource, LogonCount, LogonKind,
        LogonsByKind, RequestedService, RoastedAccountLogonDetail, ServiceBurst, TicketRequester,
    };

    let mut events = Vec::new();
    for filled in [false, true] {
        let kerberos = KerberoastingDetail {
            dc_endpoint_ids: vec![uuid::Uuid::from_u128(1), uuid::Uuid::from_u128(2)],
            account: "user@example.test".to_owned(),
            services: u64::MAX,
            services_requested: if filled {
                vec![
                    RequestedService {
                        name: "service-a".to_owned(),
                        first_time: -123,
                        encryption_type: Some("type-a".to_owned()),
                        reported_before: true,
                    },
                    RequestedService {
                        name: "service-b".to_owned(),
                        first_time: 456,
                        encryption_type: None,
                        reported_before: false,
                    },
                ]
            } else {
                Vec::new()
            },
            burst: ServiceBurst {
                start: -789,
                services: u64::MAX,
                new_services: u64::MAX - 1,
            },
            history_since: -987,
            encryption_types: vec!["type-a".to_owned(), "type-b".to_owned()],
            truncated: u64::MAX,
        };
        let sources = ["198.51.100.9", "2001:db8::9"]
            .into_iter()
            .map(|addr| ListedLogonSource {
                ip: ip(addr),
                first_time: -123,
                last_time: 456,
                logons: u64::MAX,
                list_id: format!("list-{addr}"),
                list_name: format!("name-{addr}"),
                list_score: 0.75,
                indicator: addr.to_owned(),
            })
            .collect();
        let listed = ListedAddressLogonDetail {
            account: "user".to_owned(),
            logon_kind: if filled {
                LogonKind::Ssh
            } else {
                LogonKind::Windows
            },
            sources,
            sources_total: u64::MAX,
            truncated: u64::MAX,
        };
        let count = LogonCount {
            count: u64::MAX,
            first_time: -321,
            last_time: 654,
        };
        let roasted = RoastedAccountLogonDetail {
            account: "user".to_owned(),
            domains: vec!["example.test".to_owned(), "other.test".to_owned()],
            logons_by_kind: LogonsByKind {
                windows: (!filled).then_some(count.clone()),
                kerberos: filled.then_some(count),
            },
            endpoint_ids: vec![uuid::Uuid::from_u128(3), uuid::Uuid::from_u128(4)],
            endpoints_total: u64::MAX,
            first_time: -321,
            last_time: 654,
            requests: if filled {
                ["192.0.2.9", "2001:db8::19"]
                    .into_iter()
                    .map(|addr| TicketRequester {
                        account: format!("requester-{addr}"),
                        client: ip(addr),
                        first_time: -999,
                        last_time: 888,
                    })
                    .collect()
            } else {
                Vec::new()
            },
            requests_truncated: filled,
            same_client: filled,
            truncated: u64::MAX,
        };
        let mut target = endpoint(&["192.0.2.1", "2001:db8::1"], None);
        if let PrimarySubject::Endpoint { role, .. } = &mut target {
            *role = ThreatRole::Target;
        }
        for (primary, detail, kind, category) in [
            (
                host("192.0.2.1"),
                Detail::Kerberoasting(kerberos),
                RawEventKind::WindowsEventLog,
                review_protocol::types::EventCategory::CredentialAccess,
            ),
            (
                target,
                Detail::ListedAddressLogon(listed),
                if filled {
                    RawEventKind::Journald
                } else {
                    RawEventKind::WindowsEventLog
                },
                review_protocol::types::EventCategory::InitialAccess,
            ),
            (
                host("2001:db8::1"),
                Detail::RoastedAccountLogon(roasted),
                RawEventKind::WindowsEventLog,
                review_protocol::types::EventCategory::LateralMovement,
            ),
        ] {
            let mut event = subject_event(primary, vec![related("198.51.100.9", Source)]);
            event.time = at(1_700_000_000_000_000_000 + i64::try_from(events.len()).unwrap());
            event.detection_model = detail.detection_model();
            event.detail = detail;
            event.raw_event_kind = kind;
            event.category = Some(category);
            events.push(event);
        }
    }
    events
}

#[test]
fn logon_models_survive_reopen_and_restore() {
    assert_survive_a_reopen_and_a_restore(&logon_model_events());
}

#[test]
fn logon_models_round_trip_and_filter_by_model() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let events = logon_model_events();
    for event in &events {
        db.put(event, &stamp()).unwrap();
    }
    assert_holds(&store, &events);
    for model in [
        DetectionModel::Kerberoasting,
        DetectionModel::ListedAddressLogon,
        DetectionModel::RoastedAccountLogon,
    ] {
        let mut filter = EventFilter::new(
            None, None, None, None, None, None, None, None, None, None, None, None, None, None,
            None, None, None, None, None,
        );
        filter.detection_models = Some(vec![model]);
        let found: Vec<_> = db
            .read_by_arrival(&filter, None, usize::MAX, usize::MAX)
            .unwrap()
            .events
            .into_iter()
            .map(|(_, record)| record.into_parts().0)
            .collect();
        let expected: Vec<_> = events
            .iter()
            .filter(|event| event.detection_model == model)
            .cloned()
            .collect();
        assert_eq!(found, expected);
        assert_eq!(found.len(), 2);
    }
}

#[test]
fn listed_logon_source_negative_zeros_have_identical_stored_bytes() {
    use super::record::encode_event;

    for event in logon_model_events()
        .into_iter()
        .filter(|event| event.detection_model == DetectionModel::ListedAddressLogon)
    {
        // Exercise either source separately and both together.
        for positions in [&[0][..], &[1][..], &[0, 1][..]] {
            let mut negative = event.clone();
            let mut positive = event.clone();
            for (event, value) in [(&mut negative, -0.0), (&mut positive, 0.0)] {
                let Detail::ListedAddressLogon(detail) = &mut event.detail else {
                    panic!("the event has a listed-address logon detail");
                };
                for &position in positions {
                    detail.sources.get_mut(position).unwrap().list_score = value;
                }
            }
            let bytes = encode_event(&negative).unwrap();
            assert_eq!(bytes, encode_event(&positive).unwrap());
            let decoded: DetectionEvent = bincode::deserialize(&bytes).unwrap();
            assert_eq!(decoded, positive);
            let Detail::ListedAddressLogon(detail) = &decoded.detail else {
                panic!("the decoded event has a listed-address logon detail");
            };
            for &position in positions {
                assert_eq!(
                    detail.sources.get(position).unwrap().list_score.to_bits(),
                    0
                );
            }
            let (_permit, store) = setup_store();
            let db = store.events();
            db.put(&negative, &stamp()).unwrap();
            assert_eq!(records(&db).first().unwrap().1.event(), &positive);
            assert_eq!(
                db.put_unless_stored(&positive, &stamp()).unwrap(),
                PutOutcome::AlreadyStored
            );
            let (key, _) = records(&db).into_iter().next().unwrap();
            let stored_negative = db.inner.get(key.to_be_bytes()).unwrap().unwrap();
            db.remove_before(Timestamp::MAX).unwrap();
            let key = db.put(&positive, &stamp()).unwrap();
            assert_eq!(
                db.inner.get(key.to_be_bytes()).unwrap().unwrap(),
                stored_negative
            );
        }
    }
}

#[test]
fn snort_signature_survives_reopen_restore_and_filtering() {
    use review_protocol::types::{SignatureMatchDetail, SignatureSource};

    let mut event = raw_event_event(
        time(),
        SENSOR,
        http_body(ip("192.0.2.1"), ip("198.51.100.1")),
    );
    event.detection_model = DetectionModel::SnortSignature;
    event.category = None;
    event.detail = Detail::SnortSignature(SignatureMatchDetail {
        source: SignatureSource::SnortCommunity,
        source_version: "2026-12-01".to_owned(),
        converter_version: "1.0.0".to_owned(),
        rule_id: "1000001".to_owned(),
        rule_revision: Some("2".to_owned()),
        rule_title: "Suspicious HTTP request".to_owned(),
        classification: None,
        techniques: Vec::new(),
        severity: "Major".to_owned(),
        author: None,
        matched_fields: vec!["uri".to_owned()],
        home_net_fallback: false,
        event_channel: None,
        event_id: None,
    });
    event.validate().unwrap();
    assert_survive_a_reopen_and_a_restore(std::slice::from_ref(&event));

    let (_permit, store) = setup_store();
    let db = store.events();
    db.put(&conn_event("192.0.2.1", "198.51.100.1"), &stamp())
        .unwrap();
    db.put(&event, &stamp()).unwrap();
    let mut filter = EventFilter::new(
        None, None, None, None, None, None, None, None, None, None, None, None, None, None, None,
        None, None, None, None,
    );
    filter.detection_models = Some(vec![DetectionModel::SnortSignature]);
    let found: Vec<_> = db
        .read_by_arrival(&filter, None, usize::MAX, usize::MAX)
        .unwrap()
        .events
        .into_iter()
        .map(|(_, record)| record.into_parts().0)
        .collect();
    assert_eq!(found, [event]);
    let mut counts = HashMap::new();
    for (_, record) in records(&db) {
        record.count_detection_model(&mut counts, &filter).unwrap();
    }
    assert_eq!(counts, HashMap::from([(DetectionModel::SnortSignature, 1)]));
}

/// Script bytes and rule attribution remain intact, including full-sized
/// content and minimal lists. These names and scripts are synthetic fixtures.
fn yara_events() -> Vec<DetectionEvent> {
    use review_protocol::types::{
        EventCategory, SignatureSource, YaraMatchedRule, YaraMatchedString, YaraRulesByAuthor,
        YaraSignatureDetail,
    };

    let mut events = Vec::new();
    for binary in [false, true] {
        for full_rules in [false, true] {
            let mut body = super::fixture::amsi_body();
            body.content_state = "full".to_owned();
            body.content_text = (!binary).then(|| {
                let script = "Write-Output 'synthetic fixture'\n";
                format!("{script}{}", " ".repeat(128 * 1024 - script.len()))
            });
            body.content_bytes = binary.then(|| {
                [0x00, 0x7f, 0x80, 0xff]
                    .into_iter()
                    .cycle()
                    .take(128 * 1024)
                    .collect()
            });
            body.original_size = 128 * 1024;
            let sensor = body.endpoint.endpoint_id.to_string();
            let truncated = body.truncated;
            let mut event = raw_event_event(
                at(i64::try_from(events.len()).unwrap()),
                &sensor,
                RawEventBody::Amsi(body),
            );
            event.detection_model = DetectionModel::YaraSignature;
            event.category = Some(EventCategory::Execution);
            event.score = if full_rules { 1.0 } else { 0.0 };
            event.detail = Detail::YaraSignature(YaraSignatureDetail {
                source: SignatureSource::YaraForge,
                source_version: "synthetic-1".to_owned(),
                converter_version: "1.0.0".to_owned(),
                rules: (0..if full_rules { 16 } else { 1 })
                    .map(|i| YaraMatchedRule {
                        id: format!("SyntheticRule{i:02}"),
                        title: format!("Synthetic script match {i}"),
                        author: format!("Synthetic Author {}", i % 3),
                        severity: if full_rules { "Major" } else { "Informational" }.to_owned(),
                        score: full_rules.then_some(100),
                        reference: full_rules.then(|| "https://example.org/reference".to_owned()),
                        license_url: "https://example.org/license".to_owned(),
                        strings: (0..if full_rules { 8 } else { 0 })
                            .map(|n| YaraMatchedString {
                                name: format!("$synthetic{n}"),
                                offset: n * 100,
                                length: n + 1,
                            })
                            .collect(),
                    })
                    .collect(),
                other_rules: (0..if full_rules { 3 } else { 0 })
                    .map(|i| YaraRulesByAuthor {
                        author: format!("Other Synthetic Author {i}"),
                        ids: vec![format!("SyntheticOther{i}a"), format!("SyntheticOther{i}b")],
                    })
                    .collect(),
                omitted_rules: if full_rules { u64::MAX } else { 0 },
                scanned_bytes: 128 * 1024,
                truncated,
                endpoint_cap_reached: full_rules,
            });
            event.validate().unwrap();
            events.push(event);
        }
    }
    events
}

#[test]
fn yara_signatures_survive_reopen_restore_and_model_filtering() {
    let events = yara_events();
    assert_survive_a_reopen_and_a_restore(&events);

    let (_permit, store) = setup_store();
    let db = store.events();
    db.put(&conn_event("192.0.2.1", "198.51.100.1"), &stamp())
        .unwrap();
    for event in &events {
        db.put(event, &stamp()).unwrap();
    }
    let mut filter = EventFilter::new(
        None, None, None, None, None, None, None, None, None, None, None, None, None, None, None,
        None, None, None, None,
    );
    filter.detection_models = Some(vec![DetectionModel::YaraSignature]);
    let found: Vec<_> = db
        .read_by_arrival(&filter, None, usize::MAX, usize::MAX)
        .unwrap()
        .events
        .into_iter()
        .map(|(_, record)| record.into_parts().0)
        .collect();
    assert_eq!(found, events);
    let mut counts = HashMap::new();
    for (_, record) in records(&db) {
        record.count_detection_model(&mut counts, &filter).unwrap();
    }
    assert_eq!(counts, HashMap::from([(DetectionModel::YaraSignature, 4)]));
}

#[test]
fn yara_signature_storage_preserves_detail_beyond_producer_limits() {
    let mut event = yara_events().into_iter().next().unwrap();
    let Detail::YaraSignature(detail) = &mut event.detail else {
        panic!("the fixture contains a YaraSignature detail");
    };
    let mut rule = detail.rules.first().unwrap().clone();
    rule.title = "synthetic title ".repeat(32);
    rule.strings = (0..9)
        .map(|offset| review_protocol::types::YaraMatchedString {
            name: format!("$synthetic{offset}"),
            offset,
            length: 1,
        })
        .collect();
    detail.rules = (0..17)
        .rev()
        .map(|i| review_protocol::types::YaraMatchedRule {
            id: format!("SyntheticRule{i:02}"),
            ..rule.clone()
        })
        .collect();
    detail.other_rules = vec![review_protocol::types::YaraRulesByAuthor {
        author: "Synthetic Author ".repeat(4096),
        ids: vec!["SyntheticOther".to_owned()],
    }];
    // The engine owns these limits; storage keeps the detail verbatim.
    event.validate().unwrap();
    assert_survive_a_reopen_and_a_restore(&[event]);
}

#[test]
fn release_deletes_only_new_arrivals_reaching_the_move_and_their_index_rows() {
    for (backup_clock, arrival_clock) in [(100, 400), (500, 100), (100, 100)] {
        let (_permit, store) = setup_store();
        store
            .node_map()
            .put(&crate::Node {
                id: 0,
                name: "sensor".to_string(),
                name_draft: None,
                host_address: None,
                profile: Some(crate::NodeProfile {
                    customer_id: 1,
                    hostname: "moved".to_string(),
                    description: String::new(),
                }),
                profile_draft: None,
                agents: vec![
                    crate::Agent::new(
                        0,
                        "piglet".to_string(),
                        crate::AgentKind::Sensor,
                        crate::AgentStatus::Enabled,
                        None,
                        None,
                    )
                    .unwrap(),
                ],
                external_services: Vec::new(),
                creation_time: Timestamp::now(),
            })
            .unwrap();
        let db = store.events();
        db.arrival
            .set_clock(std::sync::Arc::new(move || Ok(backup_clock)));
        let mut raw = event_at_nanos(250);
        raw.sensor = Some("piglet.moved".to_string());
        let owner = stamp_of_customer(1);
        let backup = db.put(&raw, &owner).unwrap();
        store.record_restore(at(150), at(600)).unwrap();
        db.arrival
            .set_clock(std::sync::Arc::new(move || Ok(arrival_clock)));
        let deleted = db.put(&raw, &owner).unwrap();
        let other_customer = db.put(&raw, &stamp_of_customer(2)).unwrap();
        let mut before = event_at_nanos(199);
        before.sensor = raw.sensor.clone();
        let before = db.put(&before, &owner).unwrap();
        let mut other = raw.clone();
        other.sensor = Some("piglet.other".to_string());
        let other = db.put(&other, &owner).unwrap();
        let mut crossing = subject_event(host("192.0.2.1"), Vec::new());
        crossing.sensor = raw.sensor.clone();
        if let Target::Subject { window, .. } = &mut crossing.target {
            window.start = at(100);
            window.end = at(200);
        }
        let crossing = db.put(&crossing, &owner).unwrap();
        let mut kept_scenarios = Vec::new();
        for mut event in scenario_events() {
            event.sensor = raw.sensor.clone();
            for (time, end) in [(199, 250), (200, 199)] {
                event.time = at(time);
                if let Target::Subject { window, .. } = &mut event.target {
                    window.start = at(100);
                    window.end = at(end);
                }
                let key = db.put(&event, &owner).unwrap();
                if time < 200 {
                    kept_scenarios.push(key);
                }
            }
        }
        store
            .answer_sensor("piglet.moved", crate::SensorAnswer::Moved(Some(200)))
            .unwrap();
        store.release_confirmation_mode().unwrap();
        let remaining: std::collections::BTreeSet<_> =
            records(&db).into_iter().map(|r| r.0).collect();
        assert_eq!(
            remaining,
            [backup, other_customer, before, other]
                .into_iter()
                .chain(kept_scenarios)
                .collect()
        );
        assert!(!remaining.contains(&deleted));
        assert!(!remaining.contains(&crossing));
        let rows = db.arrival_rows(&db.inner.snapshot(), |_| true).unwrap();
        assert_eq!(rows.len(), remaining.len());
        assert!(rows.iter().all(|r| remaining.contains(&r.event_key())));
    }
}

/// Collects JSON pointers to sensor fields, independently of the release selector.
fn detail_sensor_paths(value: &serde_json::Value, path: &str, paths: &mut Vec<String>) {
    match value {
        serde_json::Value::Object(fields) => {
            for (name, value) in fields {
                let path = format!("{path}/{name}");
                if name == "sensor" || name == "network_sensor" {
                    paths.push(path);
                } else {
                    detail_sensor_paths(value, &path, paths);
                }
            }
        }
        serde_json::Value::Array(values) => {
            for (index, value) in values.iter().enumerate() {
                detail_sensor_paths(value, &format!("{path}/{index}"), paths);
            }
        }
        _ => {}
    }
}

fn sensor_detail_events() -> Vec<DetectionEvent> {
    use review_protocol::types::{
        EndpointTelemetryGapDetail, RepresentativeEvent, ReverseConnectionResult, RouterRole,
        SourceConcentratedOutlierDetail,
    };

    let mut events: Vec<_> = account_ipv6::account_details(true)
        .into_iter()
        .chain([
            account_ipv6::router_detail(RouterRole::Router, true),
            account_ipv6::conflict_detail(true),
            smb::encryption_detail(true),
            smb::credential_detail(true),
        ])
        .map(|detail| {
            let mut event = subject_event(host("192.0.2.1"), Vec::new());
            event.detection_model = detail.detection_model();
            event.detail = detail;
            event
        })
        .collect();
    events.extend(rule_likeness_events(None).into_iter().filter(|event| {
        matches!(
            event.detail,
            Detail::ClusterNovelty(_) | Detail::ClusterInflowSurge(_)
        )
    }));
    let representative = RepresentativeEvent {
        sensor: "keep".to_string(),
        time: 1,
    };
    let mut emerging = emerging_pattern_event([1.0; 5]);
    if let Detail::EmergingPattern(detail) = &mut emerging.detail {
        detail.representatives = vec![representative.clone()];
    }
    events.push(emerging);
    let mut concentrated = subject_event(host("192.0.2.1"), Vec::new());
    concentrated.detection_model = DetectionModel::SourceConcentratedOutlier;
    concentrated.detail = Detail::SourceConcentratedOutlier(SourceConcentratedOutlierDetail {
        outliers: 1,
        events: 2,
        base_rate: 0.5,
        distinct_shapes: 1,
        top_shapes: Vec::new(),
        top_destinations: Vec::new(),
        representatives: vec![representative],
    });
    events.push(concentrated);
    events.push(reverse_connection::event(
        ("192.0.2.1", "198.51.100.7", None),
        &[],
        ReverseConnectionResult::Connected,
        true,
    ));
    let mut gap = subject_event(
        PrimarySubject::Endpoint {
            endpoint_id: ENDPOINT_ID,
            ips: Vec::new(),
            default_route_ip: None,
            net_state_source: review_protocol::types::raw_event::NetStateSource::Unknown,
            role: ThreatRole::Target,
        },
        Vec::new(),
    );
    gap.sensor = Some(endpoint_sensor());
    gap.detection_model = DetectionModel::EndpointTelemetryGap;
    gap.detail = Detail::EndpointTelemetryGap(EndpointTelemetryGapDetail {
        last_received: 1,
        quiet_since: 2,
        last_header_time: 1,
        matched_ip: ip("192.0.2.1"),
        network_sensor: "keep".to_string(),
        first_conn_after_gap: 3,
        conn_count: 1,
        truncated: 0,
    });
    events.push(gap);
    for event in &mut events {
        match &mut event.detail {
            Detail::ClusterNovelty(detail) => {
                for representative in &mut detail.representatives {
                    representative.time = 1;
                }
            }
            Detail::ClusterInflowSurge(detail) => {
                for representative in &mut detail.representatives {
                    representative.time = 1;
                }
            }
            _ => {}
        }
    }
    events
}

#[test]
#[allow(clippy::too_many_lines)] // Exercise every sensor-bearing detail field with the same release and index assertions.
fn release_deletes_detections_naming_a_moved_sensor_only_in_detail() {
    let (_permit, store) = setup_store();
    store
        .node_map()
        .put(&crate::Node {
            id: 0,
            name: "sensor".to_string(),
            name_draft: None,
            host_address: None,
            profile: Some(crate::NodeProfile {
                customer_id: 1,
                hostname: "moved".to_string(),
                description: String::new(),
            }),
            profile_draft: None,
            agents: vec![
                crate::Agent::new(
                    0,
                    "piglet".to_string(),
                    crate::AgentKind::Sensor,
                    crate::AgentStatus::Enabled,
                    None,
                    None,
                )
                .unwrap(),
            ],
            external_services: Vec::new(),
            creation_time: at(0),
        })
        .unwrap();
    let db = store.events();
    let mut pairs = Vec::new();
    for mut event in sensor_detail_events() {
        event.time = at(250);
        match &mut event.target {
            Target::RawEvent { time, .. } => *time = at(200),
            Target::Subject { window, .. } => {
                window.start = at(100);
                window.end = at(200);
            }
        }
        let mut detail = serde_json::to_value(&event.detail).unwrap();
        let mut paths = Vec::new();
        detail_sensor_paths(&detail, "", &mut paths);
        assert!(!paths.is_empty(), "{:?}", event.detection_model);
        // Other sensors contribute too; each individual listed entry must count.
        for path in &paths {
            *detail.pointer_mut(path).unwrap() = "keep".into();
        }
        for path in &paths {
            if path.contains("outbound") {
                continue;
            }
            let mut moved = detail.clone();
            *moved.pointer_mut(path).unwrap() = "piglet.moved".into();
            let mut event = event.clone();
            if let Some(sensor) = &mut event.sensor
                && *sensor != endpoint_sensor()
            {
                *sensor = "keep".to_string();
            }
            event.detail = serde_json::from_value(moved).unwrap();
            pairs.push((
                event,
                serde_json::from_value::<Detail>(detail.clone()).unwrap(),
            ));
        }
    }
    let mut kept = BTreeSet::new();
    for (event, _) in &pairs {
        kept.insert(db.put(event, &stamp_of_customer(1)).unwrap());
    }
    store.record_restore(at(300), at(100)).unwrap();
    let mut deleted = BTreeSet::new();
    for (event, other_detail) in &pairs {
        deleted.insert(db.put(event, &stamp_of_customer(1)).unwrap());
        kept.insert(db.put(event, &stamp_of_customer(2)).unwrap());
        let mut other = event.clone();
        other.detail = other_detail.clone();
        kept.insert(db.put(&other, &stamp_of_customer(1)).unwrap());
        let mut earlier = event.clone();
        match &mut earlier.target {
            Target::RawEvent { time, .. } => *time = at(199),
            Target::Subject { window, .. } => window.end = at(199),
        }
        kept.insert(db.put(&earlier, &stamp_of_customer(1)).unwrap());
    }
    store
        .answer_sensor("piglet.moved", crate::SensorAnswer::Moved(Some(200)))
        .unwrap();
    store.release_confirmation_mode().unwrap();
    let remaining: BTreeSet<_> = records(&db).into_iter().map(|r| r.0).collect();
    assert_eq!(remaining, kept);
    assert!(deleted.is_disjoint(&remaining));
    let rows = db.arrival_rows(&db.inner.snapshot(), |_| true).unwrap();
    assert_eq!(rows.len(), remaining.len());
    assert!(rows.iter().all(|r| remaining.contains(&r.event_key())));
}

#[test]
fn restored_removal_reads_only_arrival_rows_after_the_boundary() {
    for boundary in [None, Some(100), Some(101), Some(i64::MAX)] {
        let (_permit, store) = setup_store();
        let db = store.events();
        db.arrival.set_clock(std::sync::Arc::new(|| Ok(100)));
        let first = db.put(&event_at_nanos(1), &stamp()).unwrap();
        let second = db.put(&event_at_nanos(2), &stamp()).unwrap();
        let third = db.put(&event_at_nanos(3), &stamp()).unwrap();
        let _arrival = db.lock_arrival();
        db.remove_restored(boundary, |_| true).unwrap();
        let expected = match boundary {
            None => (3, Vec::new()),
            Some(100) => (2, vec![first]),
            Some(101) => (1, vec![first, second]),
            Some(i64::MAX) => (0, vec![first, second, third]),
            _ => unreachable!(),
        };
        assert_eq!(super::RESTORED_INDEX_ROWS.get(), expected.0);
        assert_eq!(
            records(&db).iter().map(|r| r.0).collect::<Vec<_>>(),
            expected.1
        );
        assert_eq!(
            db.arrival_rows(&db.inner.snapshot(), |_| true)
                .unwrap()
                .len(),
            expected.1.len()
        );
    }
}
