//! Storage of the detections of the model `ReverseConnection`.

use std::net::IpAddr;

use review_protocol::types::{
    EventCategory, ReverseConnectionDetail, ReverseConnectionLeg, ReverseConnectionResult,
    TimeWindow, raw_event::CaptureOrigin,
};

use super::{
    smb::{found, no_filter},
    *,
};
use crate::{HostNetworkGroup, event::TrafficDirection, types::Endpoint};

/// The stored tag of the detail.
const TAG: u32 = 66;

/// The hosts that connected back, each with its peer and with the peer of the
/// inbound connection where that is another.
const ADDRESSES: [(&str, &str, Option<&str>); 3] = [
    ("192.0.2.1", "198.51.100.7", None),
    ("2001:db8::1", "2001:db8:1::7", None),
    ("2001:db8::1", "2001:db8:1::7", Some("2001:db8:1::8")),
];

/// Further peers of a grouped detection.
const OTHER_PEERS: [&str; 2] = ["203.0.113.8", "2001:db8:2::9"];

const RESULTS: [ReverseConnectionResult; 4] = [
    ReverseConnectionResult::Unanswered,
    ReverseConnectionResult::Refused,
    ReverseConnectionResult::Connected,
    ReverseConnectionResult::DataExchanged,
];

/// Returns the legs `inbound` and `outbound`, which differ in every field.
fn legs(filled: bool) -> [ReverseConnectionLeg; 2] {
    let service = |name: &str| if filled { name } else { "" }.to_owned();
    [
        ReverseConnectionLeg {
            orig_port: 11,
            resp_port: 12,
            proto: 6,
            service: service("http"),
            start_time: 1_600_000_000_000_000_013,
            end_time: 1_600_000_000_000_000_014,
            orig_bytes: 15,
            resp_bytes: u64::MAX,
            sensor: "sensor-in".to_owned(),
            origin: CaptureOrigin {
                input_port: "0000:3b:00.0".to_owned(),
                channel_vlan: filled.then_some(16),
                vlan: filled.then_some(17),
            },
        },
        ReverseConnectionLeg {
            orig_port: 21,
            resp_port: u16::MAX,
            proto: 17,
            service: service("dns"),
            start_time: 1_600_000_000_000_000_023,
            end_time: 1_600_000_000_000_000_024,
            orig_bytes: u64::MAX - 1,
            resp_bytes: 25,
            sensor: "sensor-out".to_owned(),
            origin: CaptureOrigin {
                input_port: "0000:3b:00.1".to_owned(),
                channel_vlan: Some(26),
                vlan: Some(27),
            },
        },
    ]
}

/// Returns a detection about `host`, with its optional and empty values filled
/// or not, and `others` as the related IPs after those of its own peers.
pub(super) fn event(
    (host_addr, peer, inbound_peer): (&str, &str, Option<&str>),
    others: &[&str],
    result: ReverseConnectionResult,
    filled: bool,
) -> DetectionEvent {
    let [inbound, outbound] = legs(filled);
    let related_ips = std::iter::once(peer)
        .chain(inbound_peer)
        .chain(others.iter().copied())
        .map(|addr| related(addr, Destination))
        .collect();
    let mut event = subject_event(host(host_addr), related_ips);
    if let Target::Subject { window, .. } = &mut event.target {
        *window = TimeWindow {
            start: at(inbound.start_time),
            end: at(outbound.start_time),
        };
    }
    event.detection_model = DetectionModel::ReverseConnection;
    event.raw_event_kind = RawEventKind::Conn;
    event.category = Some(EventCategory::CommandAndControl);
    event.score = 0.5;
    event.sensor = Some(outbound.sensor.clone());
    event.origin = filled.then(|| DetectionOrigin {
        input_port: outbound.origin.input_port.clone(),
        channel_vlan: outbound.origin.channel_vlan,
    });
    event.site = filled.then(|| "k3x9q0ab".to_owned());
    event.detail = Detail::ReverseConnection(ReverseConnectionDetail {
        peer: ip(peer),
        inbound_peer: inbound_peer.map(ip),
        port: outbound.resp_port,
        proto: outbound.proto,
        inbound,
        outbound,
        result,
        delay_ns: 31,
        inbound_connections: 32,
        new_destinations: 33,
        usual_reverse_connections: 34,
        opened_destinations: 35,
        host_accepting_since: -36,
        limit_reached: filled,
        technique: if filled { "T1071" } else { "" }.to_owned(),
        repeated: !filled,
        suppressed_detections: 37,
        truncated_related_ips: u64::MAX,
    });
    event
}

/// Returns detections of the model in key order: one for each of
/// [`ADDRESSES`], alone and grouped, with each result, filled and not.
fn events() -> Vec<DetectionEvent> {
    let mut events = Vec::new();
    for addresses in ADDRESSES {
        for others in [&[][..], &OTHER_PEERS] {
            for result in RESULTS {
                for filled in [false, true] {
                    events.push(event(addresses, others, result, filled));
                }
            }
        }
    }
    for (event, offset) in events.iter_mut().zip(0..) {
        event.time = at(1_700_000_000_000_000_000 + offset);
        event.validate().unwrap();
    }
    events
}

#[test]
fn events_survive_a_reopen_and_a_restore() {
    assert_survive_a_reopen_and_a_restore(&events());
}

#[test]
fn events_are_found_and_counted_by_model() {
    let (_permit, store) = setup_store();
    let db = store.events();
    db.put(&conn_event("192.0.2.1", "198.51.100.7"), &stamp())
        .unwrap();
    let events = events();
    for event in &events {
        db.put(event, &stamp()).unwrap();
    }
    let stored = records(&db);
    assert_eq!(stored.len(), events.len() + 1);

    let model = DetectionModel::ReverseConnection;
    let mut filter = no_filter();
    filter.detection_models = Some(vec![model]);
    assert_eq!(found(&db, &filter), events);
    let mut counts = HashMap::new();
    for (_, record) in &stored {
        record.count_detection_model(&mut counts, &filter).unwrap();
    }
    assert_eq!(counts, HashMap::from([(model, events.len())]));

    filter.detection_models = Some(vec![DetectionModel::CredentialStoreRead]);
    assert_eq!(found(&db, &filter), []);
}

/// The host is on both sides, and every related IP on the destination's.
#[test]
fn an_event_is_found_by_its_host_and_by_each_related_ip() {
    let (_permit, store) = setup_store();
    let db = store.events();
    db.put(&conn_event("192.0.2.200", "192.0.2.201"), &stamp())
        .unwrap();
    let [.., addresses] = ADDRESSES;
    let (host_addr, peer, inbound_peer) = addresses;
    let event = event(
        addresses,
        &OTHER_PEERS,
        ReverseConnectionResult::Connected,
        true,
    );
    db.put(&event, &stamp()).unwrap();

    let on = |addr: IpAddr, direction| {
        let mut filter = no_filter();
        filter.endpoints = Some(vec![Endpoint {
            direction,
            network: HostNetworkGroup::new(vec![addr], Vec::new(), Vec::new()),
        }]);
        filter
    };
    let related = [peer, inbound_peer.unwrap()]
        .into_iter()
        .chain(OTHER_PEERS)
        .map(|addr| (addr, false, true));
    let others = [(host_addr, true, true), ("203.0.113.99", false, false)];
    for (addr, is_from, is_to) in related.chain(others) {
        let addr = ip(addr);
        let mut originator = no_filter();
        originator.originator = Some(addr);
        let mut responder = no_filter();
        responder.responder = Some(addr);
        for (filter, is_found) in [
            (on(addr, None), is_from || is_to),
            (on(addr, Some(TrafficDirection::From)), is_from),
            (on(addr, Some(TrafficDirection::To)), is_to),
            (originator, is_from),
            (responder, is_to),
        ] {
            let want = if is_found {
                std::slice::from_ref(&event)
            } else {
                &[]
            };
            assert_eq!(found(&db, &filter), want, "{addr}");
        }
    }
}

#[test]
fn the_detail_has_the_tag_after_the_last_earlier_one() {
    for event in events() {
        let bytes = bincode::serialize(&event.detail).unwrap();
        assert!(bytes.starts_with(&TAG.to_le_bytes()));
    }
}
