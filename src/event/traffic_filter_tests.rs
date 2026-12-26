//! Tests of the destination port, protocol, VLAN and channel conditions of an
//! [`EventFilter`].

use std::{collections::HashMap, ops::RangeInclusive};

use review_protocol::types::{
    DetectionEvent, DetectionModel, DetectionOrigin, RawEventBody, raw_event::CaptureOrigin,
};

use super::{
    EventFilter, StoredDetectionEvent,
    fixture::{
        SENSOR, arp_body, conn_body, header_bodies, host, ip, netflow5_body, netflow9_body,
        network_connect_body, raw_event_event, setup_store, stamp, stored, subject_event, time,
    },
    network_fixture::{network_bodies, origin_mut},
    tests::arp_dhcp_mismatch_event,
};
use crate::{ChannelMember, HostNetworkGroup, Network};

const PORT: &str = "0000:3b:00.0";
const OTHER_PORT: &str = "0000:3b:00.1";
const TCP: u8 = 6;
const UDP: u8 = 17;
/// The first of the distinct destination ports, source ports and protocols
/// the bodies of [`cases`] are given.
const FIRST_RESP_PORT: u16 = 20_000;
const FIRST_ORIG_PORT: u16 = 30_000;
const FIRST_PROTO: u8 = 100;

fn empty() -> EventFilter {
    EventFilter::new(
        None, None, None, None, None, None, None, None, None, None, None, None, None, None, None,
        None, None, None, None,
    )
}

fn resp_ports(ranges: &[RangeInclusive<u16>]) -> EventFilter {
    EventFilter {
        resp_ports: Some(ranges.to_vec()),
        ..empty()
    }
}

/// Returns a filter with the one port range `range`.
fn resp_port_range(range: RangeInclusive<u16>) -> EventFilter {
    resp_ports(&[range])
}

fn protocols(protocols: &[u8]) -> EventFilter {
    EventFilter {
        protocols: Some(protocols.to_vec()),
        ..empty()
    }
}

fn vlans(vlans: &[u16]) -> EventFilter {
    EventFilter {
        vlans: Some(vlans.to_vec()),
        ..empty()
    }
}

fn channels(members: &[ChannelMember]) -> EventFilter {
    EventFilter {
        channels: Some(members.to_vec()),
        ..empty()
    }
}

fn member(sensor: &str, input_port: &str, channel_vlan: Option<u16>) -> ChannelMember {
    ChannelMember {
        sensor: sensor.to_string(),
        input_port: input_port.to_string(),
        channel_vlan,
    }
}

fn origin(input_port: &str, channel_vlan: Option<u16>, vlan: Option<u16>) -> CaptureOrigin {
    CaptureOrigin {
        input_port: input_port.to_string(),
        channel_vlan,
        vlan,
    }
}

fn selects(record: &StoredDetectionEvent, filter: &EventFilter) -> bool {
    record.matches(filter).unwrap().0
}

fn about(body: RawEventBody) -> StoredDetectionEvent {
    stored(raw_event_event(time(), SENSOR, body))
}

/// Returns a `Conn` event to port 80 over TCP, captured at `origin`.
fn conn_at(origin: CaptureOrigin) -> StoredDetectionEvent {
    let mut body = conn_body(ip("192.0.2.1"), ip("198.51.100.1"));
    *origin_mut(&mut body) = origin;
    about(body)
}

fn arp_at(origin: CaptureOrigin) -> StoredDetectionEvent {
    let mut body = arp_body(ip("192.0.2.1"), ip("198.51.100.1"));
    *origin_mut(&mut body) = origin;
    about(body)
}

fn subject(sensor: Option<&str>, origin: Option<(&str, Option<u16>)>) -> StoredDetectionEvent {
    let mut event = subject_event(host("192.0.2.9"), Vec::new());
    event.sensor = sensor.map(ToString::to_string);
    event.origin = origin.map(|(input_port, channel_vlan)| DetectionOrigin {
        input_port: input_port.to_string(),
        channel_vlan,
    });
    stored(event)
}

/// An event about a raw event, with the values the conditions are to read.
struct Case {
    record: StoredDetectionEvent,
    resp_port: Option<u16>,
    proto: Option<u8>,
    vlan: Option<u16>,
    channel: Option<ChannelMember>,
}

/// Gives a body `$orig_port`, `$resp_port` and `$proto`, for each of the
/// kinds holding them under these names.
macro_rules! set_connection {
    ($body:expr, $orig_port:expr, $resp_port:expr, $proto:expr, [$($kind:ident),*]) => {
        match $body {
            $(RawEventBody::$kind(b) => {
                b.orig_port = $orig_port;
                b.resp_port = $resp_port;
                b.proto = $proto;
                true
            })*
            _ => false,
        }
    };
}

/// Returns an event about a body of every kind with a port, a protocol or an
/// `origin`, all values distinct, and about bodies of kinds with none.
fn cases() -> Vec<Case> {
    let addrs = || (ip("192.0.2.1"), ip("198.51.100.1"));
    let mut bodies = network_bodies();
    let network_count = bodies.len();
    bodies.extend([
        netflow5_body(addrs().0, addrs().1),
        netflow9_body(addrs().0, addrs().1),
    ]);
    let mut cases = Vec::new();
    for (index, mut body) in bodies.into_iter().enumerate() {
        let offset = u8::try_from(index).unwrap();
        let orig_port = FIRST_ORIG_PORT + u16::from(offset);
        let resp_port = FIRST_RESP_PORT + u16::from(offset);
        let number = FIRST_PROTO + offset;
        let (port, proto) = if set_connection!(
            &mut body,
            orig_port,
            resp_port,
            number,
            [
                Conn,
                Dns,
                MalformedDns,
                Http,
                Rdp,
                Smtp,
                Ntlm,
                Kerberos,
                Ssh,
                DceRpc,
                Ftp,
                Mqtt,
                Ldap,
                Tls,
                Smb,
                Nfs,
                Bootp,
                Dhcp,
                Radius,
                Netflow9
            ]
        ) {
            (Some(resp_port), Some(number))
        } else {
            match &mut body {
                RawEventBody::Icmp(b) => {
                    b.proto = number;
                    (None, Some(number))
                }
                RawEventBody::Arp(_) => (None, None),
                RawEventBody::Netflow5(b) => {
                    b.src_port = orig_port;
                    b.dst_port = resp_port;
                    b.prot = number;
                    (Some(resp_port), Some(number))
                }
                other => panic!("no values for {other:?}"),
            }
        };
        let origin = (index < network_count).then(|| origin_mut(&mut body).clone());
        cases.push(Case {
            record: about(body),
            resp_port: port,
            proto,
            vlan: origin.as_ref().map(|origin| origin.vlan.unwrap()),
            channel: origin.map(|o| member(SENSOR, &o.input_port, o.channel_vlan)),
        });
    }
    cases.push(Case {
        record: about(network_connect_body(addrs().0, addrs().1)),
        resp_port: Some(443),
        proto: Some(TCP),
        vlan: None,
        channel: None,
    });
    cases.extend(
        header_bodies()
            .into_iter()
            .filter(|body| !matches!(body, RawEventBody::NetworkConnect(_)))
            .map(|body| Case {
                record: about(body),
                resp_port: None,
                proto: None,
                vlan: None,
                channel: None,
            }),
    );
    cases
}

/// Asserts that a condition on the value `read` returns for one case selects
/// that case and no other.
fn assert_selects_exactly<T: std::fmt::Debug>(
    cases: &[Case],
    read: impl Fn(&Case) -> Option<T>,
    filter: impl Fn(&T) -> EventFilter,
) {
    for (index, wanted) in cases.iter().enumerate() {
        let Some(value) = read(wanted) else { continue };
        let filter = filter(&value);
        for (other, case) in cases.iter().enumerate() {
            assert_eq!(
                selects(&case.record, &filter),
                index == other,
                "{value:?} on {:?}",
                case.record.event().raw_event_kind
            );
        }
    }
}

#[test]
fn each_condition_reads_the_value_of_every_body_kind() {
    let cases = cases();
    let with = |has: fn(&Case) -> bool| cases.iter().filter(|case| has(case)).count();
    assert_eq!(with(|case| case.resp_port.is_some()), 22);
    assert_eq!(with(|case| case.proto.is_some()), 23);
    assert_eq!(with(|case| case.vlan.is_some()), 21);
    assert_eq!(with(|case| case.channel.is_some()), 21);

    assert_selects_exactly(
        &cases,
        |case| case.resp_port,
        |port| resp_port_range(*port..=*port),
    );
    assert_selects_exactly(&cases, |case| case.proto, |proto| protocols(&[*proto]));
    assert_selects_exactly(&cases, |case| case.vlan, |vlan| vlans(&[*vlan]));
    assert_selects_exactly(
        &cases,
        |case| case.channel.clone(),
        |member| channels(std::slice::from_ref(member)),
    );
}

#[test]
fn an_event_that_lacks_a_value_matches_no_value() {
    let every_port = resp_port_range(0..=u16::MAX);
    let every_protocol = protocols(&(0..=u8::MAX).collect::<Vec<_>>());
    let every_vlan = vlans(&(0..=u16::MAX).collect::<Vec<_>>());
    // With the members a body with no origin could be mistaken for.
    let mut members = vec![member(SENSOR, "", None), member(SENSOR, "", Some(0))];
    members.extend(cases().into_iter().filter_map(|case| case.channel));
    let every_channel = channels(&members);
    for case in cases() {
        let kind = kind_of_record(&case.record);
        assert_eq!(
            selects(&case.record, &every_port),
            case.resp_port.is_some(),
            "{kind}"
        );
        assert_eq!(
            selects(&case.record, &every_protocol),
            case.proto.is_some(),
            "{kind}"
        );
        assert_eq!(
            selects(&case.record, &every_vlan),
            case.vlan.is_some(),
            "{kind}"
        );
        assert_eq!(
            selects(&case.record, &every_channel),
            case.channel.is_some(),
            "{kind}"
        );
    }
}

fn kind_of_record(record: &StoredDetectionEvent) -> String {
    format!("{:?}", record.event().raw_event_kind)
}

#[test]
fn an_empty_list_selects_no_event_and_none_every_event() {
    let mut records: Vec<_> = cases().into_iter().map(|case| case.record).collect();
    records.push(subject(Some(SENSOR), Some((PORT, Some(300)))));
    for record in &records {
        let kind = kind_of_record(record);
        assert!(selects(record, &empty()), "{kind}");
        assert!(!selects(record, &resp_ports(&[])), "{kind}");
        assert!(!selects(record, &protocols(&[])), "{kind}");
        assert!(!selects(record, &vlans(&[])), "{kind}");
        assert!(!selects(record, &channels(&[])), "{kind}");
    }
}

#[test]
fn both_ends_of_a_port_range_match() {
    let to_port = |port| {
        let mut body = conn_body(ip("192.0.2.1"), ip("198.51.100.1"));
        let RawEventBody::Conn(conn) = &mut body else {
            unreachable!("conn_body returns a Conn body")
        };
        conn.resp_port = port;
        about(body)
    };
    // The ports among those below that `ranges` selects.
    let selected = |ranges: &[RangeInclusive<u16>]| {
        [0, 1, 79, 80, 81, 443, 444, 65534, 65535]
            .into_iter()
            .filter(|port| selects(&to_port(*port), &resp_ports(ranges)))
            .collect::<Vec<_>>()
    };
    let one = |range: RangeInclusive<u16>| [range];
    assert_eq!(selected(&one(80..=443)), [80, 81, 443]);
    assert_eq!(selected(&one(80..=80)), [80]);
    assert_eq!(selected(&one(0..=0)), [0]);
    assert_eq!(selected(&one(65535..=65535)), [65535]);
    assert_eq!(selected(&one(0..=79)), [0, 1, 79]);
    assert_eq!(selected(&one(444..=65535)), [444, 65534, 65535]);
    assert_eq!(selected(&one(0..=65535)).len(), 9);
    assert_eq!(selected(&[81..=81, 0..=1, 1..=79]), [0, 1, 79, 81]);
    // A range that ends before it starts holds no port, and does not affect
    // the others.
    assert_eq!(selected(&[RangeInclusive::new(443, 80)]), [0_u16; 0]);
    assert_eq!(selected(&[RangeInclusive::new(443, 80), 80..=80]), [80]);
}

#[test]
fn protocols_match_the_number_of_icmp_and_the_text_of_network_connect() {
    let icmp = |proto| {
        let mut body = network_bodies()
            .into_iter()
            .find(|body| matches!(body, RawEventBody::Icmp(_)))
            .unwrap();
        let RawEventBody::Icmp(icmp) = &mut body else {
            unreachable!("the body found is an Icmp body")
        };
        icmp.proto = proto;
        about(body)
    };
    for (proto, other) in [(1, 58), (58, 1)] {
        assert!(selects(&icmp(proto), &protocols(&[proto])));
        assert!(!selects(&icmp(proto), &protocols(&[other])));
        assert!(selects(&icmp(proto), &protocols(&[other, proto])));
    }

    let connect = |protocol: &str| {
        let mut body = network_connect_body(ip("192.0.2.1"), ip("198.51.100.1"));
        let RawEventBody::NetworkConnect(connect) = &mut body else {
            unreachable!("network_connect_body returns a NetworkConnect body")
        };
        connect.protocol = protocol.to_string();
        about(body)
    };
    for (text, proto, other) in [
        ("tcp", TCP, UDP),
        ("Tcp", TCP, UDP),
        ("udp", UDP, TCP),
        ("UDP", UDP, TCP),
    ] {
        assert!(selects(&connect(text), &protocols(&[proto])), "{text}");
        assert!(!selects(&connect(text), &protocols(&[other])), "{text}");
    }
    let every_protocol = protocols(&(0..=u8::MAX).collect::<Vec<_>>());
    for text in ["", "icmp", "6", " tcp", "tcp6"] {
        assert!(!selects(&connect(text), &every_protocol), "{text:?}");
        // The port does not depend on the protocol.
        assert!(selects(&connect(text), &resp_port_range(443..=443)));
    }
}

#[test]
fn vlans_never_read_the_channel_vlan() {
    let only_vlan = arp_at(origin(PORT, None, Some(42)));
    let only_channel = arp_at(origin(PORT, Some(300), None));
    let both = arp_at(origin(PORT, Some(300), Some(42)));
    let neither = arp_at(origin(PORT, None, None));
    let selected = |filter: &EventFilter| {
        [&only_vlan, &only_channel, &both, &neither].map(|record| selects(record, filter))
    };
    assert_eq!(selected(&vlans(&[42])), [true, false, true, false]);
    assert_eq!(selected(&vlans(&[7, 42])), [true, false, true, false]);
    assert_eq!(selected(&vlans(&[300])), [false; 4]);
    // An untagged event is not in VLAN 0.
    assert_eq!(selected(&vlans(&[0])), [false; 4]);

    let tagged = channels(&[member(SENSOR, PORT, Some(300))]);
    assert_eq!(selected(&tagged), [false, true, true, false]);
    let untagged = channels(&[member(SENSOR, PORT, None)]);
    assert_eq!(selected(&untagged), [true, false, false, true]);
    // The channel condition does not read the VLAN.
    let vlan = channels(&[member(SENSOR, PORT, Some(42))]);
    assert_eq!(selected(&vlan), [false; 4]);
}

/// Asserts which members select a record of `sensor` on the input port
/// `PORT`, tagged 300 in `tagged` and with no tag in `untagged`.
fn assert_only_equal_members_match(tagged: &StoredDetectionEvent, untagged: &StoredDetectionEvent) {
    let matching = member(SENSOR, PORT, Some(300));
    let matching_untagged = member(SENSOR, PORT, None);
    let others = [
        member("sensor-2", PORT, Some(300)),
        member("sensor-2", PORT, None),
        member("", PORT, Some(300)),
        member(SENSOR, OTHER_PORT, Some(300)),
        member(SENSOR, OTHER_PORT, None),
        member(SENSOR, "", Some(300)),
        member(SENSOR, "", None),
        member(SENSOR, PORT, Some(301)),
        member(SENSOR, PORT, Some(0)),
    ];
    let one = |member: &ChannelMember| channels(std::slice::from_ref(member));
    assert!(selects(tagged, &one(&matching)));
    assert!(!selects(untagged, &one(&matching)));
    assert!(!selects(tagged, &one(&matching_untagged)));
    assert!(selects(untagged, &one(&matching_untagged)));
    for other in &others {
        assert!(!selects(tagged, &one(other)), "{other:?}");
        assert!(!selects(untagged, &one(other)), "{other:?}");
    }
    // The parts of different members do not combine.
    assert!(!selects(tagged, &channels(&others)));
    assert!(!selects(untagged, &channels(&others)));

    let mut all = others.to_vec();
    all.push(matching);
    assert!(selects(tagged, &channels(&all)));
    assert!(!selects(untagged, &channels(&all)));
    all.push(matching_untagged);
    assert!(selects(untagged, &channels(&all)));
}

#[test]
fn a_raw_event_matches_a_channel_only_when_all_three_parts_are_equal() {
    assert_only_equal_members_match(
        &conn_at(origin(PORT, Some(300), Some(42))),
        &conn_at(origin(PORT, None, Some(42))),
    );
    // An empty input port equals an empty one only.
    let imported = conn_at(CaptureOrigin::default());
    assert!(selects(&imported, &channels(&[member(SENSOR, "", None)])));
    assert!(!selects(
        &imported,
        &channels(&[member(SENSOR, PORT, None)])
    ));
}

#[test]
fn a_subject_matches_a_channel_through_its_sensor_and_origin() {
    assert_only_equal_members_match(
        &subject(Some(SENSOR), Some((PORT, Some(300)))),
        &subject(Some(SENSOR), Some((PORT, None))),
    );

    let members = channels(&[
        member(SENSOR, PORT, Some(300)),
        member(SENSOR, PORT, None),
        member(SENSOR, "", None),
        member("", PORT, Some(300)),
        member("", "", None),
    ]);
    for record in [
        subject(Some(SENSOR), None),
        subject(None, Some((PORT, Some(300)))),
        subject(None, Some(("", None))),
        subject(None, None),
    ] {
        assert!(!selects(&record, &members), "{:?}", record.event());
    }
}

#[test]
fn a_subject_never_matches_a_port_protocol_or_vlan() {
    // The detail of the port scan holds the ports 22 and 80 and protocol 6,
    // and the representative of the mismatch the VLAN 42.
    let RawEventBody::Arp(arp) = arp_body(ip("192.0.2.1"), ip("198.51.100.1")) else {
        unreachable!("arp_body returns an Arp body")
    };
    let mut mismatch = arp_dhcp_mismatch_event(&arp);
    mismatch.origin = Some(DetectionOrigin {
        input_port: PORT.to_string(),
        channel_vlan: Some(7),
    });
    let mismatch = stored(mismatch);
    for record in [
        &subject(Some(SENSOR), Some((PORT, Some(300)))),
        &subject(Some(SENSOR), None),
        &mismatch,
    ] {
        assert!(!selects(record, &resp_port_range(0..=u16::MAX)));
        assert!(!selects(
            record,
            &protocols(&(0..=u8::MAX).collect::<Vec<_>>())
        ));
        assert!(!selects(
            record,
            &vlans(&(0..=u16::MAX).collect::<Vec<_>>())
        ));
    }

    // The mismatch is of its own channel, not of the representative's.
    assert_eq!(
        arp.origin,
        origin(OTHER_PORT, Some(300), Some(42)),
        "the representative is of another channel"
    );
    assert!(selects(
        &mismatch,
        &channels(&[member(SENSOR, PORT, Some(7))])
    ));
    assert!(!selects(
        &mismatch,
        &channels(&[member(SENSOR, OTHER_PORT, Some(300))])
    ));
}

#[test]
fn only_the_body_origin_of_a_raw_event_counts() {
    let mut record = conn_at(origin(PORT, Some(300), None));
    record.event.origin = Some(DetectionOrigin {
        input_port: OTHER_PORT.to_string(),
        channel_vlan: Some(7),
    });
    let body = channels(&[member(SENSOR, PORT, Some(300))]);
    let own = channels(&[member(SENSOR, OTHER_PORT, Some(7))]);
    assert!(selects(&record, &body));
    assert!(!selects(&record, &own));

    // A body with no origin does not fall back to the event's own.
    let mut netflow = about(netflow9_body(ip("192.0.2.1"), ip("198.51.100.1")));
    netflow.event.origin.clone_from(&record.event.origin);
    assert!(!selects(&netflow, &own));

    // Without a sensor there is no channel; the other values remain.
    record.event.sensor = None;
    assert!(!selects(
        &record,
        &channels(&[member(SENSOR, PORT, Some(300)), member("", PORT, Some(300))])
    ));
    assert!(selects(&record, &resp_port_range(80..=80)));
}

/// Returns a filter with all four conditions, given through
/// [`EventFilter::new`], and the detection model `model`.
fn all_four(
    model: DetectionModel,
    port: u16,
    protocol: u8,
    vlan: u16,
    channel_vlan: u16,
) -> EventFilter {
    EventFilter::new(
        None,
        None,
        None,
        None,
        None,
        None,
        Some(vec![model]),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(vec![RangeInclusive::new(port, port)]),
        Some(vec![protocol]),
        Some(vec![vlan]),
        Some(vec![member(SENSOR, PORT, Some(channel_vlan))]),
        None,
    )
}

#[test]
fn different_conditions_must_all_match() {
    use DetectionModel::{NonBrowser, PortScan};

    let record = conn_at(origin(PORT, Some(300), Some(42)));
    assert!(selects(&record, &all_four(NonBrowser, 80, TCP, 42, 300)));
    for filter in [
        all_four(PortScan, 80, TCP, 42, 300),
        all_four(NonBrowser, 81, TCP, 42, 300),
        all_four(NonBrowser, 80, UDP, 42, 300),
        all_four(NonBrowser, 80, TCP, 43, 300),
        all_four(NonBrowser, 80, TCP, 42, 301),
    ] {
        assert!(!selects(&record, &filter));
    }
}

/// Returns the number of buckets each `count_*` method fills for `record`.
fn count_buckets(record: &StoredDetectionEvent, filter: &EventFilter) -> [usize; 9] {
    let mut network = Network::new(
        "net".to_string(),
        String::new(),
        HostNetworkGroup::new(Vec::new(), vec!["0.0.0.0/0".parse().unwrap()], Vec::new()),
    );
    network.id = 1;
    let mut countries = HashMap::new();
    let mut categories = HashMap::new();
    let mut models = HashMap::new();
    let mut addrs = HashMap::new();
    let mut pairs = HashMap::new();
    let mut pair_models = HashMap::new();
    let mut origs = HashMap::new();
    let mut resps = HashMap::new();
    let mut networks = HashMap::new();
    record.count_country(&mut countries, filter).unwrap();
    record.count_category(&mut categories, filter).unwrap();
    record.count_detection_model(&mut models, filter).unwrap();
    record.count_ip_address(&mut addrs, filter).unwrap();
    record.count_ip_address_pair(&mut pairs, filter).unwrap();
    record
        .count_ip_address_pair_and_detection_model(&mut pair_models, filter)
        .unwrap();
    record
        .count_originator_ip_address(&mut origs, filter)
        .unwrap();
    record
        .count_responder_ip_address(&mut resps, filter)
        .unwrap();
    record
        .count_network(&mut networks, &[network], filter)
        .unwrap();
    [
        countries.len(),
        categories.len(),
        models.len(),
        addrs.len(),
        pairs.len(),
        pair_models.len(),
        origs.len(),
        resps.len(),
        networks.len(),
    ]
}

#[test]
fn the_conditions_apply_to_the_reads_and_every_count() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let wanted: DetectionEvent = conn_at(origin(PORT, Some(300), Some(42))).into_parts().0;
    let other: DetectionEvent = about(netflow5_body(ip("192.0.2.1"), ip("198.51.100.1")))
        .into_parts()
        .0;
    let wanted_key = db.put(&wanted, &stamp()).unwrap();
    let other_key = db.put(&other, &stamp()).unwrap();
    let read = |filter: &EventFilter| {
        db.read_by_arrival(filter, None, usize::MAX, usize::MAX)
            .unwrap()
            .events
    };
    let keys = |filter: &EventFilter| read(filter).iter().map(|(key, _)| *key).collect::<Vec<_>>();
    assert_eq!(keys(&empty()), [wanted_key, other_key]);
    let record = read(&empty()).remove(0).1;
    let counted = count_buckets(&record, &empty());
    assert!(counted.iter().all(|buckets| *buckets > 0));

    for matching in [
        resp_port_range(80..=80),
        vlans(&[42]),
        channels(&[member(SENSOR, PORT, Some(300))]),
    ] {
        assert_eq!(keys(&matching), [wanted_key]);
        assert_eq!(count_buckets(&record, &matching), counted);
    }
    // Both events are TCP.
    assert_eq!(keys(&protocols(&[TCP])), [wanted_key, other_key]);
    assert_eq!(count_buckets(&record, &protocols(&[TCP])), counted);

    for unmatched in [
        resp_port_range(81..=81),
        protocols(&[UDP]),
        vlans(&[300]),
        channels(&[member(SENSOR, PORT, Some(42))]),
        resp_ports(&[]),
        protocols(&[]),
        vlans(&[]),
        channels(&[]),
    ] {
        assert_eq!(keys(&unmatched), [0_i128; 0]);
        assert_eq!(count_buckets(&record, &unmatched), [0; 9]);
    }
}
