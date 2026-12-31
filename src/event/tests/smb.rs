//! Storage of the detections of attacks over `SMB`, of the evidence of remote
//! administration, and of events about `SMB` and DCE/RPC records.

use std::net::IpAddr;

use review_protocol::types::{
    AccountForm, AuthAccount, CredentialStoreReadDetail, EndpointRole, EventCategory,
    NetworkPasswordGuessingBasis, NetworkPasswordGuessingDetail, NetworkPasswordSprayBasis,
    NetworkPasswordSprayDetail, RemoteAction, RemoteAdminChannel, RemoteAdminDetail,
    RemoteFileEncryptionBasis, RemoteFileEncryptionDetail, RemoteInterface, RemoteOperation,
    RenamedFile, SmbServer,
};

use super::*;
use crate::{
    HostNetworkGroup,
    event::{TrafficDirection, network_fixture::unknown_smb_and_dce_rpc},
    types::Endpoint,
};

/// The models with the stored tag of their detail.
const MODELS: [(DetectionModel, u32); 2] = [
    (DetectionModel::RemoteFileEncryption, 64),
    (DetectionModel::CredentialStoreRead, 65),
];

/// The host an event is about.
const HOST: &str = "192.0.2.1";

/// The related IP of an event.
const PEER: &str = "198.51.100.7";

/// Returns `items` if `filled`, and otherwise an empty list.
fn list<T>(filled: bool, items: Vec<T>) -> Vec<T> {
    if filled { items } else { Vec::new() }
}

fn servers() -> Vec<SmbServer> {
    [(PEER, u64::MAX), ("2001:db8::7", 2)]
        .into_iter()
        .map(|(address, files)| SmbServer {
            address: ip(address),
            files,
            sensor: format!("sensor-of-{address}"),
        })
        .collect()
}

fn account() -> AuthAccount {
    AuthAccount {
        name: "user-a".to_owned(),
        form: AccountForm::Sam,
        domain: Some("EXAMPLE".to_owned()),
        wrong_password: 0,
        locked: 0,
        unknown: 0,
        last: -123,
        correct_credential_at: None,
        possibly_correct: false,
    }
}

/// Returns a detail with its lists and optional fields filled or empty.
pub(super) fn encryption_detail(filled: bool) -> Detail {
    use RemoteFileEncryptionBasis::{
        Burst, Day, HighBaseline, Hour, HugeFiles, Mass, SameNewSuffix, Server,
    };

    let bases = [
        Burst,
        Hour,
        Day,
        Mass,
        SameNewSuffix,
        Server,
        HugeFiles,
        HighBaseline,
    ];
    Detail::RemoteFileEncryption(RemoteFileEncryptionDetail {
        bases: list(filled, bases.to_vec()),
        lost_files: 11,
        counts: list(filled, bases.into_iter().zip(12..).collect()),
        written_files: 21,
        servers: list(filled, servers()),
        sources: list(filled, vec![ip(HOST), ip("2001:db8::1")]),
        shares: list(filled, vec![r"\\server\share".to_owned(), String::new()]),
        new_suffix: filled.then(|| ".locked".to_owned()),
        examples: list(
            filled,
            [Some(r"docs\a.txt.locked".to_owned()), None]
                .into_iter()
                .map(|new_name| RenamedFile {
                    share: r"\\server\share".to_owned(),
                    name: r"docs\a.txt".to_owned(),
                    new_name,
                })
                .collect(),
        ),
        read_bytes: 22,
        written_bytes: 23,
        usual_level: filled.then_some(u64::MAX),
        history_days: 24,
        account: filled.then(account),
        truncated_servers: 25,
        repeated: filled,
        suppressed_detections: 26,
        truncated_related_ips: u64::MAX,
    })
}

/// Returns a detail with its lists and optional fields filled or empty.
pub(super) fn credential_detail(filled: bool) -> Detail {
    Detail::CredentialStoreRead(CredentialStoreReadDetail {
        servers: list(filled, servers()),
        share: if filled { r"\\server\C$" } else { "" }.to_owned(),
        files: list(filled, vec![r"config\a".to_owned(), r"config\b".to_owned()]),
        registry_save: !filled,
        read_bytes: 31,
        written_bytes: 32,
        account: filled.then(account),
        previous_days: 33,
        truncated_servers: 34,
        repeated: filled,
        suppressed_detections: 35,
        truncated_related_ips: u64::MAX,
    })
}

/// Returns an event about [`HOST`] in `role`, with [`PEER`] on the other side.
fn event(detail: Detail, kind: RawEventKind, role: ThreatRole) -> DetectionEvent {
    let mut event = subject_event(
        PrimarySubject::Host { ip: ip(HOST), role },
        vec![related(
            PEER,
            match role {
                ThreatRole::Actor => Destination,
                ThreatRole::Target => Source,
            },
        )],
    );
    event.detection_model = detail.detection_model();
    event.raw_event_kind = kind;
    event.category = Some(match event.detection_model {
        DetectionModel::RemoteFileEncryption => EventCategory::Impact,
        DetectionModel::RemoteExecutionFirstSeen
        | DetectionModel::RemoteAdminFirstSeen
        | DetectionModel::RemoteAdminFanOut => EventCategory::LateralMovement,
        _ => EventCategory::CredentialAccess,
    });
    event.score = 0.5;
    event.detail = detail;
    event
}

/// Returns `events` one nanosecond apart, and so in key order, after checking
/// that each is valid.
fn in_key_order(mut events: Vec<DetectionEvent>) -> Vec<DetectionEvent> {
    for (event, offset) in events.iter_mut().zip(0..) {
        event.time = at(1_700_000_000_000_000_000 + offset);
        if let Target::RawEvent { time, .. } = &mut event.target {
            *time = event.time;
        }
        event.validate().unwrap();
    }
    events
}

/// Returns events of both new models with lists and optional fields empty and
/// filled, one with either role of its host and the other with either of its
/// raw event kinds.
fn model_events() -> Vec<DetectionEvent> {
    use RawEventKind::{DceRpc, Smb};
    use ThreatRole::{Actor, Target};

    let mut events = Vec::new();
    for filled in [false, true] {
        for mut event in [
            event(encryption_detail(filled), Smb, Actor),
            event(encryption_detail(filled), Smb, Target),
            event(credential_detail(filled), Smb, Actor),
            event(credential_detail(filled), DceRpc, Actor),
        ] {
            event.origin = filled.then(|| DetectionOrigin {
                input_port: "0000:3b:00.0".to_owned(),
                channel_vlan: Some(300),
            });
            event.site = filled.then(|| "k3x9q0ab".to_owned());
            events.push(event);
        }
    }
    in_key_order(events)
}

/// Returns events of the three models with a [`RemoteAdminDetail`], each with
/// every channel and interface, and with and without an uploaded file.
fn remote_admin_events() -> Vec<DetectionEvent> {
    let channels = [
        RemoteAdminChannel::WinRm,
        RemoteAdminChannel::Rdp,
        RemoteAdminChannel::Ssh,
        RemoteAdminChannel::RemoteExecution,
        RemoteAdminChannel::AdminShare,
        RemoteAdminChannel::EncryptedSmb,
    ];
    let interfaces = [
        RemoteInterface::ServiceControl,
        RemoteInterface::TaskScheduler,
        RemoteInterface::Wmi,
        RemoteInterface::LegacyTask,
        RemoteInterface::RemoteRegistry,
    ];
    // Each channel and each interface alone, and all of them together.
    let mut evidence: Vec<_> = channels
        .into_iter()
        .map(|channel| (vec![channel], Vec::new()))
        .collect();
    evidence.extend(interfaces.map(|interface| (Vec::new(), vec![interface])));
    evidence.push((channels.to_vec(), interfaces.to_vec()));

    let mut events = Vec::new();
    for (channels, interfaces) in evidence {
        for uploaded_file in [None, Some(r"Windows\tool.exe".to_owned())] {
            let detail = RemoteAdminDetail {
                channels: channels.clone(),
                ports: vec![445, 135],
                operations: interfaces
                    .iter()
                    .zip(41..)
                    .map(|(&interface, opnum)| RemoteOperation {
                        interface,
                        opnum,
                        action: RemoteAction::Create,
                        technique: "T1021".to_owned(),
                    })
                    .collect(),
                new_targets: 42,
                usual_targets: 43,
                previous_max: 44,
                source_first_seen: -45,
                target_limit_reached: true,
                uploaded_file,
                repeated: false,
                suppressed_detections: 46,
                truncated_related_ips: 47,
            };
            for (detail, kind) in [
                (
                    Detail::RemoteExecutionFirstSeen(detail.clone()),
                    RawEventKind::DceRpc,
                ),
                (
                    Detail::RemoteAdminFirstSeen(detail.clone()),
                    RawEventKind::Smb,
                ),
                (Detail::RemoteAdminFanOut(detail), RawEventKind::Smb),
            ] {
                events.push(event(detail, kind, ThreatRole::Actor));
            }
        }
    }
    in_key_order(events)
}

/// Returns an event about an SMB logon of each password model.
fn password_events() -> Vec<DetectionEvent> {
    let details = [
        Detail::NetworkPasswordSpray(NetworkPasswordSprayDetail {
            accounts: 51,
            account_list: vec![account()],
            servers: Vec::new(),
            failures: 52,
            unattributed_failures: 53,
            usual_level: None,
            history_days: 54,
            low_per_account_share: 0.25,
            prefix: None,
            truncated_accounts: 55,
            truncated_servers: 56,
            basis: NetworkPasswordSprayBasis::HighBaseline,
            repeated: false,
            suppressed_detections: 57,
            truncated_related_ips: 58,
        }),
        Detail::NetworkPasswordGuessing(NetworkPasswordGuessingDetail {
            accounts: 61,
            account_list: vec![account()],
            servers: Vec::new(),
            failures: 62,
            sources: 63,
            locked_at: None,
            stale: false,
            same_password: None,
            last_success_before: None,
            per_hour: 2.5,
            truncated_accounts: 64,
            truncated_servers: 65,
            basis: NetworkPasswordGuessingBasis::Grouped,
            repeated: false,
            suppressed_detections: 66,
            truncated_related_ips: 67,
        }),
    ];
    in_key_order(
        details
            .into_iter()
            .map(|detail| event(detail, RawEventKind::Smb, ThreatRole::Actor))
            .collect(),
    )
}

/// Returns the filled `Smb` and `DceRpc` bodies, each followed by the bodies
/// that differ from it in one of the fields about writes, about the open and
/// about the pipe.
fn bodies_with_one_other_field() -> Vec<RawEventBody> {
    let RawEventBody::Smb(smb) = body_of(RawEventKind::Smb) else {
        unreachable!()
    };
    let RawEventBody::DceRpc(rpc) = body_of(RawEventKind::DceRpc) else {
        unreachable!()
    };
    let of_smb: [fn(&mut raw_event::Smb); 7] = [
        |_| (),
        |smb| smb.min_write_offset += 1,
        |smb| smb.set_file_size += 1,
        |smb| smb.rename_replaces = !smb.rename_replaces,
        |smb| smb.create_options += 1,
        |smb| smb.file_attributes += 1,
        |smb| smb.server_flags += 1,
    ];
    let of_rpc: [fn(&mut raw_event::DceRpc); 5] = [
        |_| (),
        |rpc| rpc.pipe.clear(),
        |rpc| rpc.session_id += 1,
        |rpc| rpc.fid.reverse(),
        |rpc| rpc.server_guid.reverse(),
    ];
    let smb = of_smb.into_iter().map(|change| {
        let mut smb = smb.clone();
        change(&mut smb);
        RawEventBody::Smb(smb)
    });
    let rpc = of_rpc.into_iter().map(|change| {
        let mut rpc = rpc.clone();
        change(&mut rpc);
        RawEventBody::DceRpc(rpc)
    });
    smb.chain(rpc).collect()
}

pub(super) fn no_filter() -> EventFilter {
    EventFilter::new(
        None, None, None, None, None, None, None, None, None, None, None, None, None, None, None,
        None, None, None, None,
    )
}

/// Returns the events of `db` that `filter` selects, in arrival order.
pub(super) fn found(db: &EventDb, filter: &EventFilter) -> Vec<DetectionEvent> {
    db.read_by_arrival(filter, None, usize::MAX, usize::MAX)
        .unwrap()
        .events
        .into_iter()
        .map(|(_, record)| record.into_parts().0)
        .collect()
}

#[test]
fn model_events_survive_a_reopen_and_a_restore() {
    assert_survive_a_reopen_and_a_restore(&model_events());
}

#[test]
fn remote_admin_events_survive_a_reopen_and_a_restore() {
    assert_survive_a_reopen_and_a_restore(&remote_admin_events());
}

#[test]
fn smb_and_dce_rpc_bodies_survive_a_reopen_and_a_restore() {
    let bodies = bodies_with_one_other_field()
        .into_iter()
        .chain(unknown_smb_and_dce_rpc());
    let events = bodies.map(|body| raw_event_event(time(), SENSOR, body));
    assert_survive_a_reopen_and_a_restore(&in_key_order(events.collect()));
}

/// Events that differ only in one field of their body are different events,
/// and each is stored once.
#[test]
fn events_that_differ_in_one_body_field_are_stored_apart() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let events: Vec<_> = bodies_with_one_other_field()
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

#[test]
fn events_are_found_and_counted_by_model() {
    let (_permit, store) = setup_store();
    let db = store.events();
    db.put(&conn_event(HOST, PEER), &stamp()).unwrap();
    let events = model_events();
    for event in &events {
        db.put(event, &stamp()).unwrap();
    }
    let stored = records(&db);
    assert_eq!(stored.len(), events.len() + 1);
    for (model, _) in MODELS {
        let mut filter = no_filter();
        filter.detection_models = Some(vec![model]);
        let expected: Vec<_> = events
            .iter()
            .filter(|event| event.detection_model == model)
            .cloned()
            .collect();
        assert_eq!(expected.len(), 4);
        assert_eq!(found(&db, &filter), expected);
        let mut counts = HashMap::new();
        for (_, record) in &stored {
            record.count_detection_model(&mut counts, &filter).unwrap();
        }
        assert_eq!(counts, HashMap::from([(model, expected.len())]));
    }
}

/// The primary host is on both sides, and the related IP on the side of its
/// role, whichever role the host has.
#[test]
fn encryption_events_are_found_by_their_host_and_their_related_ip() {
    let on = |addr: IpAddr, direction| {
        let mut filter = no_filter();
        filter.endpoints = Some(vec![Endpoint {
            direction,
            network: HostNetworkGroup::new(vec![addr], Vec::new(), Vec::new()),
        }]);
        filter
    };
    for (role, peer_role) in [
        (ThreatRole::Actor, EndpointRole::Destination),
        (ThreatRole::Target, EndpointRole::Source),
    ] {
        let (_permit, store) = setup_store();
        let db = store.events();
        db.put(&conn_event("203.0.113.1", "203.0.113.2"), &stamp())
            .unwrap();
        let event = event(encryption_detail(true), RawEventKind::Smb, role);
        db.put(&event, &stamp()).unwrap();
        let expected = std::slice::from_ref(&event);

        let peer_is_source = peer_role == EndpointRole::Source;
        for (addr, is_from, is_to) in [
            (ip(HOST), true, true),
            (ip(PEER), peer_is_source, !peer_is_source),
            (ip("203.0.113.9"), false, false),
        ] {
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
                let want = if is_found { expected } else { &[] };
                assert_eq!(found(&db, &filter), want, "{role:?} {addr}");
            }
        }
    }
}

#[test]
fn events_of_the_earlier_models_are_found_by_the_smb_kind() {
    let (_permit, store) = setup_store();
    let db = store.events();
    db.put(&conn_event(HOST, PEER), &stamp()).unwrap();
    let mut events = remote_admin_events();
    events.retain(|event| event.raw_event_kind == RawEventKind::Smb);
    events.extend(password_events());
    let events = in_key_order(events);
    for model in [
        DetectionModel::RemoteAdminFirstSeen,
        DetectionModel::RemoteAdminFanOut,
        DetectionModel::NetworkPasswordSpray,
        DetectionModel::NetworkPasswordGuessing,
    ] {
        assert!(events.iter().any(|event| event.detection_model == model));
    }
    for event in &events {
        db.put(event, &stamp()).unwrap();
    }
    let mut filter = no_filter();
    filter.raw_event_kinds = Some(vec![RawEventKind::Smb]);
    assert_eq!(found(&db, &filter), events);
}

#[test]
fn details_have_the_tags_after_the_last_earlier_one() {
    for event in model_events() {
        let (_, tag) = MODELS
            .into_iter()
            .find(|(model, _)| *model == event.detection_model)
            .unwrap();
        let bytes = bincode::serialize(&event.detail).unwrap();
        assert!(bytes.starts_with(&tag.to_le_bytes()), "{tag}");
    }
}
