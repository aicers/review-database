//! Storage of the detections of account attacks and of `IPv6` spoofing.

use review_protocol::types::{
    AccountEnumerationBasis, AccountEnumerationDetail, AccountForm, AsRepRoastingBasis,
    AsRepRoastingDetail, AuthAccount, AuthProtocol, AuthServer, EventCategory,
    Ipv6AddressConflictBasis, Ipv6AddressConflictDetail, LearnedRouter, NetworkKerberoastingBasis,
    NetworkKerberoastingDetail, NetworkPasswordGuessingBasis, NetworkPasswordGuessingDetail,
    NetworkPasswordSprayBasis, NetworkPasswordSprayDetail, RequestedServiceTicket,
    RogueIpv6RouterBasis, RogueIpv6RouterDetail, RouterRole, SegmentRef,
};

use super::*;
use crate::event::record::encode_event;

/// The models with the stored tag of their detail.
const MODELS: [(DetectionModel, u32); 7] = [
    (DetectionModel::NetworkPasswordSpray, 57),
    (DetectionModel::NetworkPasswordGuessing, 58),
    (DetectionModel::AccountEnumeration, 59),
    (DetectionModel::NetworkKerberoasting, 60),
    (DetectionModel::AsRepRoasting, 61),
    (DetectionModel::RogueIpv6Router, 62),
    (DetectionModel::Ipv6AddressConflict, 63),
];

/// Returns `items` if `filled`, and otherwise an empty list.
fn list<T>(filled: bool, items: Vec<T>) -> Vec<T> {
    if filled { items } else { Vec::new() }
}

fn v6(addr: &str) -> std::net::Ipv6Addr {
    addr.parse().unwrap()
}

fn accounts() -> Vec<AuthAccount> {
    let account = AuthAccount {
        name: "user-a".to_owned(),
        form: AccountForm::Sam,
        domain: Some("EXAMPLE".to_owned()),
        wrong_password: u64::MAX,
        locked: 2,
        unknown: 3,
        last: -123,
        correct_credential_at: Some(i64::MAX),
        possibly_correct: true,
    };
    vec![
        AuthAccount {
            name: "user-b@example.test".to_owned(),
            form: AccountForm::Upn,
            correct_credential_at: None,
            possibly_correct: false,
            ..account.clone()
        },
        AuthAccount {
            name: "cn=user-c,dc=example,dc=test".to_owned(),
            form: AccountForm::Dn,
            domain: None,
            ..account.clone()
        },
        account,
    ]
}

fn servers() -> Vec<AuthServer> {
    [
        ("198.51.100.7", 88, AuthProtocol::Kerberos),
        ("2001:db8::7", 389, AuthProtocol::LdapSimple),
        ("198.51.100.7", 636, AuthProtocol::LdapNtlm),
        ("198.51.100.8", 80, AuthProtocol::HttpNtlm),
        ("198.51.100.8", 445, AuthProtocol::SmbNtlm),
    ]
    .into_iter()
    .map(|(addr, port, protocol)| AuthServer {
        ip: ip(addr),
        port,
        protocol,
        udp: port == 88,
        sensor: format!("sensor-{port}"),
        failures: u64::MAX - u64::from(port),
    })
    .collect()
}

fn segment(filled: bool) -> SegmentRef {
    SegmentRef {
        sensor: SENSOR.to_owned(),
        input_port: "0000:3b:00.0".to_owned(),
        channel_vlan: filled.then_some(300),
        vlan: filled.then_some(42),
    }
}

/// Returns the details about accounts, with their lists and optional fields
/// filled or empty.
pub(super) fn account_details(filled: bool) -> [Detail; 5] {
    let prefix = filled.then(|| ip("2001:db8:1:2::"));
    [
        Detail::NetworkPasswordSpray(NetworkPasswordSprayDetail {
            accounts: 11,
            account_list: list(filled, accounts()),
            servers: list(filled, servers()),
            failures: 12,
            unattributed_failures: 13,
            usual_level: filled.then_some(1.5),
            history_days: 14,
            low_per_account_share: 0.25,
            prefix,
            truncated_accounts: 15,
            truncated_servers: 16,
            basis: NetworkPasswordSprayBasis::HighBaseline,
            repeated: filled,
            suppressed_detections: 17,
            truncated_related_ips: u64::MAX,
        }),
        Detail::NetworkPasswordGuessing(NetworkPasswordGuessingDetail {
            accounts: 21,
            account_list: list(filled, accounts()),
            servers: list(filled, servers()),
            failures: 22,
            sources: 23,
            locked_at: filled.then_some(-24),
            stale: filled,
            same_password: filled.then_some(false),
            last_success_before: filled.then_some(i64::MIN),
            per_hour: 2.5,
            truncated_accounts: 25,
            truncated_servers: 26,
            basis: NetworkPasswordGuessingBasis::Grouped,
            repeated: filled,
            suppressed_detections: 27,
            truncated_related_ips: u64::MAX,
        }),
        Detail::AccountEnumeration(AccountEnumerationDetail {
            names: 31,
            unknown_names: 32,
            existing_names: 33,
            account_list: list(filled, accounts()),
            servers: list(filled, servers()),
            usual_level: filled.then_some(3.5),
            history_days: 34,
            prefix,
            truncated_accounts: 35,
            truncated_servers: 36,
            basis: AccountEnumerationBasis::HighBaseline,
            repeated: filled,
            suppressed_detections: 37,
            truncated_related_ips: u64::MAX,
        }),
        Detail::NetworkKerberoasting(NetworkKerberoastingDetail {
            account: "user-a".to_owned(),
            realm: filled.then(|| "EXAMPLE.TEST".to_owned()),
            services: 41,
            service_list: list(
                filled,
                [("http/a", 23, -42), ("mssql/b", -128, 43)]
                    .into_iter()
                    .map(|(name, encryption_type, first)| RequestedServiceTicket {
                        name: name.to_owned(),
                        encryption_type,
                        first,
                    })
                    .collect(),
            ),
            weak_services: 44,
            truncated_services: 45,
            sources: list(filled, vec![ip("192.0.2.1"), ip("2001:db8::1")]),
            servers: list(filled, servers()),
            truncated_servers: 46,
            basis: NetworkKerberoastingBasis::SingleWeakTicket,
            repeated: filled,
            suppressed_detections: 47,
            truncated_related_ips: u64::MAX,
        }),
        Detail::AsRepRoasting(AsRepRoastingDetail {
            realm: filled.then(|| "EXAMPLE.TEST".to_owned()),
            accounts: 51,
            account_list: list(filled, accounts()),
            encryption_types: list(filled, vec![23, 18, -1]),
            servers: list(filled, servers()),
            realm_accounts: 52,
            realm_without_preauth: 53,
            truncated_accounts: 54,
            truncated_servers: 55,
            basis: AsRepRoastingBasis::WholeRealm,
            repeated: filled,
            suppressed_detections: 56,
            truncated_related_ips: u64::MAX,
        }),
    ]
}

pub(super) fn router_detail(role: RouterRole, filled: bool) -> Detail {
    let learned = [RouterRole::Router, RouterRole::Dhcpv6Server]
        .into_iter()
        .zip([true, false])
        .map(|(role, filled)| LearnedRouter {
            role,
            address: filled.then(|| v6("fe80::2")),
            mac: filled.then_some([2, 0, 0, 0, 0, 2]),
            duid: filled.then(|| vec![0, 1, 0xff]),
            dns_servers: list(filled, vec![v6("2001:db8::53")]),
            segment: segment(filled),
        })
        .collect();
    Detail::RogueIpv6Router(RogueIpv6RouterDetail {
        role,
        address: filled.then(|| v6("fe80::1")),
        mac: filled.then_some([2, 0, 0, 0, 0, 1]),
        option_mac: filled.then_some([2, 0, 0, 0, 0, 3]),
        duid: filled.then(|| vec![0, 3, 0, 1, 0xfe]),
        segments: list(filled, vec![segment(true), segment(false)]),
        segments_total: 61,
        prefixes: list(filled, vec![(v6("2001:db8:1::"), 64), (v6("::"), 0)]),
        dns_servers: list(filled, vec![v6("2001:db8::54"), v6("2001:db8::53")]),
        known_dns_servers: list(filled, vec![v6("2001:db8::55")]),
        managed: filled,
        other_config: !filled,
        router_lifetime: filled.then_some(u16::MAX),
        redirect_target: filled.then(|| v6("2001:db8::66")),
        senders: 62,
        learned: list(filled, learned),
        learned_total: 63,
        basis: RogueIpv6RouterBasis::Learned,
        repeated: filled,
        suppressed_detections: 64,
        truncated_related_ips: u64::MAX,
    })
}

pub(super) fn conflict_detail(filled: bool) -> Detail {
    Detail::Ipv6AddressConflict(Ipv6AddressConflictDetail {
        address: v6("2001:db8::1"),
        owner_mac: filled.then_some([2, 0, 0, 0, 0, 4]),
        claiming_mac: [2, 0, 0, 0, 0, 5],
        addresses: list(filled, vec![v6("2001:db8::1"), v6("fe80::5")]),
        addresses_total: 71,
        claims: 72,
        owner_claims_after: 73,
        is_router: filled,
        is_dns_server: !filled,
        override_seen: filled,
        virtual_mac: !filled,
        mixed_segment: filled,
        segment: segment(filled),
        basis: Ipv6AddressConflictBasis::AddressDenial,
        repeated: filled,
        suppressed_detections: 74,
        truncated_related_ips: u64::MAX,
    })
}

/// Returns events of every model with lists and optional fields empty and
/// filled, those about routers with both of their raw event kinds, in key
/// order.
fn events() -> Vec<DetectionEvent> {
    use EventCategory::{CredentialAccess, Discovery};

    let mut events = Vec::new();
    for filled in [false, true] {
        let logon_kinds = [
            RawEventKind::Kerberos,
            RawEventKind::Ldap,
            RawEventKind::Ntlm,
            RawEventKind::Kerberos,
            RawEventKind::Kerberos,
        ];
        let details = account_details(filled).into_iter().zip(logon_kinds).chain([
            (router_detail(RouterRole::Router, filled), RawEventKind::Ndp),
            (
                router_detail(RouterRole::Dhcpv6Server, filled),
                RawEventKind::Dhcpv6,
            ),
            (conflict_detail(filled), RawEventKind::Ndp),
        ]);
        for (detail, kind) in details {
            let model = detail.detection_model();
            let (primary, related_ips) = match model {
                DetectionModel::RogueIpv6Router => (host("fe80::1"), Vec::new()),
                DetectionModel::Ipv6AddressConflict => (
                    PrimarySubject::Host {
                        ip: ip("2001:db8::1"),
                        role: ThreatRole::Target,
                    },
                    vec![related("fe80::5", Source)],
                ),
                _ => (
                    host("192.0.2.1"),
                    vec![related("198.51.100.7", Destination)],
                ),
            };
            let mut event = subject_event(primary, related_ips);
            event.time = at(1_700_000_000_000_000_000 + i64::try_from(events.len()).unwrap());
            event.detection_model = model;
            event.raw_event_kind = kind;
            event.category = Some(if model == DetectionModel::AccountEnumeration {
                Discovery
            } else {
                CredentialAccess
            });
            event.score = 0.5;
            event.detail = detail;
            event.origin = filled.then(|| DetectionOrigin {
                input_port: "0000:3b:00.0".to_owned(),
                channel_vlan: Some(300),
            });
            event.site = filled.then(|| "k3x9q0ab".to_owned());
            event.validate().unwrap();
            events.push(event);
        }
    }
    events
}

#[test]
fn events_survive_a_reopen_and_a_restore() {
    let events = events();
    for (model, _) in MODELS {
        assert!(events.iter().any(|event| event.detection_model == model));
    }
    assert_survive_a_reopen_and_a_restore(&events);
}

#[test]
fn events_are_found_and_counted_by_model() {
    let (_permit, store) = setup_store();
    let db = store.events();
    db.put(&conn_event("192.0.2.1", "198.51.100.1"), &stamp())
        .unwrap();
    let events = events();
    for event in &events {
        db.put(event, &stamp()).unwrap();
    }
    let stored = records(&db);
    assert_eq!(stored.len(), events.len() + 1);
    for (model, _) in MODELS {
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
        let mut counts = HashMap::new();
        for (_, record) in &stored {
            record.count_detection_model(&mut counts, &filter).unwrap();
        }
        assert_eq!(counts, HashMap::from([(model, expected.len())]));
    }
}

#[test]
fn details_have_the_tags_after_the_last_earlier_one() {
    for event in events() {
        let (_, tag) = MODELS
            .into_iter()
            .find(|(model, _)| *model == event.detection_model)
            .unwrap();
        let bytes = bincode::serialize(&event.detail).unwrap();
        assert!(bytes.starts_with(&tag.to_le_bytes()), "{tag}");
    }
}

/// Returns the fields of the detail that hold a float.
fn floats(event: &mut DetectionEvent) -> Vec<&mut f64> {
    match &mut event.detail {
        Detail::NetworkPasswordSpray(detail) => detail
            .usual_level
            .iter_mut()
            .chain([&mut detail.low_per_account_share])
            .collect(),
        Detail::NetworkPasswordGuessing(detail) => vec![&mut detail.per_hour],
        Detail::AccountEnumeration(detail) => detail.usual_level.iter_mut().collect(),
        _ => Vec::new(),
    }
}

/// Each field alone, and all of a detail together.
#[test]
fn negative_zeros_are_stored_as_positive_ones() {
    let mut checked = Vec::new();
    for event in events() {
        let count = floats(&mut event.clone()).len();
        if count == 0 {
            continue;
        }
        checked.push((event.detection_model, count));
        let alone = (0..count).map(|field| field..field + 1);
        for fields in alone.chain(std::iter::once(0..count)) {
            let with = |zero: f64| {
                let mut event = event.clone();
                for value in floats(&mut event).drain(fields.clone()) {
                    *value = zero;
                }
                event
            };
            let (negative, positive) = (with(-0.0), with(0.0));
            let bytes = encode_event(&positive).unwrap();
            assert_ne!(bytes, encode_event(&event).unwrap());
            assert_eq!(encode_event(&negative).unwrap(), bytes);

            let (_permit, store) = setup_store();
            let db = store.events();
            db.put(&negative, &stamp()).unwrap();
            assert_eq!(
                db.put_unless_stored(&positive, &stamp()).unwrap(),
                PutOutcome::AlreadyStored
            );
            let (_, record) = records(&db).pop().unwrap();
            let (mut read, _) = record.into_parts();
            assert_eq!(read, positive);
            for value in floats(&mut read).drain(fields) {
                assert_eq!(value.to_bits(), 0);
            }
        }
    }
    assert_eq!(
        checked,
        [
            (DetectionModel::NetworkPasswordSpray, 1),
            (DetectionModel::NetworkPasswordGuessing, 1),
            (DetectionModel::NetworkPasswordSpray, 2),
            (DetectionModel::NetworkPasswordGuessing, 1),
            (DetectionModel::AccountEnumeration, 1),
        ]
    );
}
