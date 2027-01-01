//! Stored-format baseline of detection events.
//!
//! The fixtures under `tests/fixtures/detection_event_review_protocol_0_66/`
//! were generated on review-protocol 0.66.0, which appended `rule_likeness` to
//! four details, by the ignored test [`generate_detection_event_fixtures`]:
//!
//! ```sh
//! cargo test --all-features --lib generate_detection_event_fixtures -- --ignored
//! ```
//!
//! Releases 0.67.0, 0.68.0 and 0.69.0 changed none of these bytes.
//!
//! - `<name>.bin` holds the `encode_event` (bincode 1) bytes of the event
//!   [`baseline_events`] names `<name>`;
//! - `data/` and `backup/` are a data directory and its backup directory,
//!   initialized by `migrate_data_dir` (format marker "0.63.0"). Each holds
//!   every one of [`baseline_events`], `backup/` as backup [`BACKUP_ID`] of
//!   `data/`. They were stored with [`EventDb::put`] and the stamp [`stamp`],
//!   one second apart, in [`baseline_events`] order. RocksDB's informational
//!   `LOG` file was deleted from `data/states.db/` before the commit, as was the
//!   empty `data/pretrained/`; nothing reads them. The host name `RocksDB` writes
//!   into its table files was replaced by `localhost` when they were made.
//!
//! The tests compare against the committed files and never regenerate them;
//! the generator stays only to document how they were made.
//!
//! The `.bin` files of [`PREVIOUS_FIXTURES`], [`EARLIER_BODY_FIXTURES`],
//! [`TAGGED_FIXTURES`] and [`EARLIER_FIXTURES`] are older. They hold events of
//! this baseline, and tie the layout to bytes the present types did not produce.
//! Those of the first are compared with the rule likeness put at the end of the
//! detail of a model that has one. Those of the others, which have no such model,
//! are compared with the fields release 0.65.0 added put into an `Smb` or
//! `DceRpc` body ([`with_new_body_fields`]) and, but for the second directory,
//! with the detail tag of today in the place of its own ([`DETAIL_TAGS`]). Every
//! other byte is compared as it is:
//!
//! - `tests/fixtures/detection_event_review_protocol_0_65/` was generated on
//!   review-protocol 0.65.0. It has every event but those with a rule likeness,
//!   and shows that release 0.66.0 changed only the events of the four models
//!   with the field, and those only by it. The events of these models were
//!   generated there when they joined the baseline;
//! - `tests/fixtures/detection_event_review_protocol_0_64/` was generated on
//!   review-protocol 0.64.0, which removed a detail and so lowered the tag of
//!   every later one. It has every event but the [`unknown_events`], and shows
//!   that release 0.65.0 changed only the events about the two bodies, and those
//!   only by the added fields;
//! - `tests/fixtures/detection_event_review_protocol_0_57/` was generated on
//!   review-protocol 0.57.0, and has the same events. It shows that release
//!   0.64.0 changed only the detail tag;
//! - `tests/fixtures/detection_event_review_protocol_0_56/` was generated on
//!   review-protocol 0.56.0. Release 0.57.0 appended `range_changed` to the
//!   `TimeOfWeekDeviation` detail and changed nothing else. So an event of
//!   another model has its bytes from there, and one of that model, without a
//!   time and with neither `origin` nor `site`, has them followed by one zero
//!   byte;
//! - `tests/fixtures/detection_event_review_protocol_0_53/` was generated on
//!   review-protocol 0.53.0. No later release appended a field to
//!   `DetectionEvent`, so an event has its bytes from there. Those about the six
//!   bodies release 0.56.0 changed ([`has_changed_body`]) are not among them;
//! - `tests/fixtures/detection_event_review_protocol_0_52/` was generated on
//!   review-protocol 0.52.0. Release 0.53.0 appended `site` to
//!   `DetectionEvent`, so an event without one has its bytes from there
//!   followed by one zero byte;
//! - `tests/fixtures/detection_event_v0_63/` was generated at commit 266599f,
//!   on review-protocol 0.32.0. Release 0.52.0 appended `origin`, so an event
//!   with neither has its bytes from there followed by two zero bytes.
//!
//! None of them has a data directory or a backup any more: a database of an
//! earlier release holds the earlier details, bodies or tags, and there is no
//! reader for them. The format is deployed by a fresh install.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use jiff::SignedDuration;
use review_protocol::types::{
    Detail, DetectionEvent, DetectionModel, DetectionOrigin, EndpointRole, FtpBruteForceDetail,
    NotComparedReason, PrimarySubject, RawEventBody, RuleLikeness, ScenarioGroupBy, ScenarioMethod,
    Target, ThreatRole, raw_event,
};
use serde_json::Value;

use super::{
    DetectionEventStamp, EventDb, EventFilter,
    fixture::{
        arp_body, compared, compared_without_candidates, conn_body, device_history,
        device_history_events, dns_body, host, host_time_of_week_event, http_body, ip, kind_of,
        netflow5_body, netflow9_body, network_time_of_week_event, range_changed, raw_event_event,
        related, rule_likeness_events, scenario_detail, scenario_event, stamp, subject_event, time,
    },
    network_fixture::{flag_variants, network_bodies, unknown_smb_and_dce_rpc},
    record,
};
use crate::{ClusteringModelTypeRef, ModelInstance, Store};

/// The fixture directory, relative to the crate root.
const FIXTURE_DIR: &str = "tests/fixtures/detection_event_review_protocol_0_66";

/// The fixture directory of the previous baseline, relative to the crate root.
/// It has every one of [`baseline_events`] but those with a rule likeness.
const PREVIOUS_FIXTURES: &str = "tests/fixtures/detection_event_review_protocol_0_65";

/// The fixture directory of the last baseline with the earlier `Smb` and
/// `DceRpc` bodies, relative to the crate root. It has every one of
/// [`baseline_events`] but the [`unknown_events`] and the [`likeness_events`].
const EARLIER_BODY_FIXTURES: &str = "tests/fixtures/detection_event_review_protocol_0_64";

/// The fixture directory of the last baseline with the earlier detail tags,
/// relative to the crate root. It has the events of [`EARLIER_BODY_FIXTURES`].
const TAGGED_FIXTURES: &str = "tests/fixtures/detection_event_review_protocol_0_57";

/// The models of the baseline, each with the tag of its detail in
/// [`TAGGED_FIXTURES`] and [`EARLIER_FIXTURES`] and with that of today.
const DETAIL_TAGS: [(DetectionModel, u32, u32); 5] = [
    (DetectionModel::PortScan, 4, 4),
    (DetectionModel::NonBrowser, 13, 12),
    (DetectionModel::WindowClusterShift, 42, 41),
    (DetectionModel::TimeOfWeekDeviation, 43, 42),
    (DetectionModel::TimeSeriesFirstSeen, 44, 43),
];

/// The fixture directories before [`TAGGED_FIXTURES`], relative to the crate root,
/// each with the bytes later releases appended to an event that has none of the
/// fields they added.
const EARLIER_FIXTURES: [(&str, &[u8]); 4] = [
    ("tests/fixtures/detection_event_review_protocol_0_56", &[]),
    ("tests/fixtures/detection_event_review_protocol_0_53", &[]),
    (
        "tests/fixtures/detection_event_review_protocol_0_52",
        // `site`
        &[0],
    ),
    (
        "tests/fixtures/detection_event_v0_63",
        // `origin` and `site`
        &[0, 0],
    ),
];

/// The events of the oldest directory of [`EARLIER_FIXTURES`]. The newest has
/// every one of [`events_before_time_of_week`] and of [`time_series_events`]. Of
/// the events without a [changed body](has_changed_body), the second has every
/// one of the former, and the third every one of [`events_without_site`].
const OLDEST_EVENTS: [&str; 6] = [
    "subject_host",
    "subject_cluster",
    "subject_sensor",
    "subject_network",
    "body_netflow5",
    "body_netflow9",
];

/// The format marker the data directory was written with.
const FORMAT_MARKER: &str = "0.63.0";

/// The backup of the data directory in the backup directory.
const BACKUP_ID: u32 = 1;

fn crate_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}

/// Returns a `Netflow5` body whose fields all have distinct values.
fn filled_netflow5_body() -> RawEventBody {
    RawEventBody::Netflow5(raw_event::Netflow5 {
        src_addr: ip("192.0.2.1"),
        dst_addr: ip("192.0.2.2"),
        next_hop: ip("192.0.2.3"),
        input: 1,
        output: 2,
        d_pkts: 3,
        d_octets: 4,
        first: 5,
        last: 6,
        src_port: 7,
        dst_port: 8,
        tcp_flags: 9,
        prot: 10,
        tos: 11,
        src_as: 12,
        dst_as: 13,
        src_mask: 14,
        dst_mask: 15,
        sequence: 16,
        engine_type: 17,
        engine_id: 18,
        sampling_mode: 19,
        sampling_rate: 20,
    })
}

/// The events of the baseline, each with its fixture name.
fn baseline_events() -> Vec<(String, DetectionEvent)> {
    let mut events = events_before_time_of_week();
    events.extend(time_series_events());
    events.extend(time_of_week_events());
    events.extend(unknown_events());
    events.extend(likeness_events().map(|(name, event, _)| (name, event)));
    events
}

/// The names of [`rule_likeness_events`] in the baseline, in their order.
const LIKENESS_NAMES: [&str; 4] = [
    "far_outlier",
    "repeated_outlier",
    "cluster_novelty",
    "cluster_inflow_surge",
];

/// The events of the baseline of each model whose detail has a rule likeness,
/// each with that: none, one that was not compared, one that found no similar
/// rule and a full one.
fn likeness_events() -> impl Iterator<Item = (String, DetectionEvent, Option<RuleLikeness>)> {
    let not_compared = RuleLikeness::NotCompared {
        reason: NotComparedReason::TooFewSamples,
    };
    [
        ("", None),
        ("_not_compared", Some(not_compared)),
        ("_no_candidate", Some(compared_without_candidates())),
        ("_compared", Some(compared())),
    ]
    .into_iter()
    .flat_map(|(form, likeness)| {
        LIKENESS_NAMES
            .into_iter()
            .zip(rule_likeness_events(likeness.as_ref()))
            .map(move |(name, event)| (format!("{name}{form}"), event, likeness.clone()))
    })
}

/// The events of the baseline about an `Smb` and a `DceRpc` body whose fields
/// release 0.65.0 added are unknown.
fn unknown_events() -> Vec<(String, DetectionEvent)> {
    unknown_smb_and_dce_rpc()
        .into_iter()
        .map(|body| {
            let name = format!("unknown_{:?}", kind_of(&body)).to_lowercase();
            (name, raw_event_event(time(), "sensor-1", body))
        })
        .collect()
}

/// The `TimeOfWeekDeviation` events of the baseline: about a host and about a
/// network, each without and with the time the ranges of the network changed.
fn time_of_week_events() -> Vec<(String, DetectionEvent)> {
    [
        ("time_of_week_host", host_time_of_week_event(None)),
        (
            "time_of_week_host_range_changed",
            host_time_of_week_event(Some(range_changed())),
        ),
        ("time_of_week_network", network_time_of_week_event(None)),
        (
            "time_of_week_network_range_changed",
            network_time_of_week_event(Some(range_changed())),
        ),
    ]
    .map(|(name, event)| (name.to_string(), event))
    .into()
}

/// The events of the baseline but the [`time_series_events`], the
/// [`time_of_week_events`] and the [`unknown_events`]: those without a site, and
/// two subjects and a network body with one.
fn events_before_time_of_week() -> Vec<(String, DetectionEvent)> {
    let mut events = events_without_site();
    let with_site = [
        ("subject_host", "subject_site"),
        ("subject_origin_tagged", "subject_origin_site"),
        ("filled_conn", "filled_conn_site"),
    ]
    .map(|(name, with_site)| {
        let (_, event) = events
            .iter()
            .find(|(of, _)| of == name)
            .expect("the baseline has the event");
        let mut event = event.clone();
        event.site = Some("k3x9q0ab".to_string());
        (with_site.to_string(), event)
    });
    events.extend(with_site);
    events
}

/// The events of the baseline without a site: four subjects, one of them with
/// each form of the event's own origin, network bodies with unknown values, the
/// Netflow bodies, and every network body with every field filled.
fn events_without_site() -> Vec<(String, DetectionEvent)> {
    let tagged = DetectionOrigin {
        input_port: "0000:3b:00.0".to_string(),
        channel_vlan: Some(300),
    };
    let untagged = DetectionOrigin {
        channel_vlan: None,
        ..tagged.clone()
    };
    let with_origin = |origin| {
        let mut event = subject_event(host("10.0.0.1"), Vec::new());
        event.origin = Some(origin);
        event
    };
    let mut events: Vec<(String, DetectionEvent)> = unfilled_events()
        .into_iter()
        .chain([
            ("subject_origin_tagged", with_origin(tagged)),
            ("subject_origin_untagged", with_origin(untagged)),
            (
                "body_arp",
                raw_event_event(time(), "sensor-1", arp_body(ip("10.0.0.1"), ip("10.0.0.2"))),
            ),
            (
                "filled_netflow5",
                raw_event_event(time(), "sensor-1", filled_netflow5_body()),
            ),
        ])
        .map(|(name, event)| (name.to_string(), event))
        .collect();
    for body in network_bodies() {
        let name = format!("filled_{:?}", kind_of(&body)).to_lowercase();
        events.push((name, raw_event_event(time(), "sensor-1", body)));
    }
    for (body, index) in flag_variants().into_iter().zip(1..) {
        let name = format!("flags_{index}_{:?}", kind_of(&body)).to_lowercase();
        events.push((name, raw_event_event(time(), "sensor-1", body)));
    }
    events
}

/// The events of the baseline that already were in the one on review-protocol
/// 0.32.0, where some fields have no or equal values.
fn unfilled_events() -> Vec<(&'static str, DetectionEvent)> {
    let host_ip = ip("10.0.0.1");
    let peer = ip("198.51.100.7");
    vec![
        (
            "subject_host",
            subject_event(
                host("10.0.0.1"),
                vec![
                    related("198.51.100.7", EndpointRole::Destination),
                    related("203.0.113.9", EndpointRole::Source),
                ],
            ),
        ),
        (
            "subject_cluster",
            subject_event(
                PrimarySubject::Cluster {
                    clustering_model: 12,
                    cluster_id: 34,
                },
                vec![related("192.0.2.44", EndpointRole::Source)],
            ),
        ),
        (
            "subject_sensor",
            subject_event(PrimarySubject::Sensor, Vec::new()),
        ),
        (
            "subject_network",
            subject_event(
                PrimarySubject::Network {
                    customer: 3,
                    name: "office".to_string(),
                    role: ThreatRole::Target,
                },
                vec![related("2001:db8::5", EndpointRole::Destination)],
            ),
        ),
        (
            "body_conn",
            raw_event_event(time(), "sensor-1", conn_body(host_ip, peer)),
        ),
        (
            "body_dns",
            raw_event_event(time(), "sensor-1", dns_body(host_ip, ip("192.0.2.53"))),
        ),
        (
            "body_http",
            raw_event_event(time(), "sensor-2", http_body(ip("2001:db8::1"), peer)),
        ),
        (
            "body_netflow5",
            raw_event_event(time(), "sensor-1", netflow5_body(host_ip, peer)),
        ),
        (
            "body_netflow9",
            raw_event_event(time(), "sensor-1", netflow9_body(host_ip, peer)),
        ),
    ]
}

/// The names of [`device_history_events`] in the baseline, in their order.
const TIME_SERIES_NAMES: [&str; 3] = [
    "window_cluster_shift",
    "time_of_week_deviation",
    "time_series_first_seen",
];

/// The time-series detections of the baseline, one of each model whose detail
/// has a device history, without one and with one.
fn time_series_events() -> Vec<(String, DetectionEvent)> {
    [("no_history", None), ("history", Some(device_history()))]
        .iter()
        .flat_map(|(form, history)| {
            TIME_SERIES_NAMES
                .into_iter()
                .zip(device_history_events(history.as_ref()))
                .map(move |(name, event)| (format!("{name}_{form}"), event))
        })
        .collect()
}

/// Returns the baseline events as stored in the data directory: the
/// `index`-th one at [`time`] plus `index` seconds, in its time and in the
/// time of its raw event or window.
fn stored_baseline_events() -> Vec<DetectionEvent> {
    baseline_events()
        .into_iter()
        .zip(0_i64..)
        .map(|((_, mut event), index)| {
            let shift = SignedDuration::from_secs(index);
            event.time = event.time.checked_add(shift).expect("in range");
            match &mut event.target {
                Target::RawEvent { time, .. } => {
                    *time = time.checked_add(shift).expect("in range");
                }
                Target::Subject { window, .. } => {
                    window.start = window.start.checked_add(shift).expect("in range");
                    window.end = window.end.checked_add(shift).expect("in range");
                }
            }
            event
        })
        .collect()
}

#[test]
#[ignore = "run once to generate tests/fixtures/detection_event_review_protocol_0_66"]
fn generate_detection_event_fixtures() {
    let dir = crate_path(FIXTURE_DIR);
    assert!(!dir.exists(), "remove {} first", dir.display());
    std::fs::create_dir_all(&dir).unwrap();
    for (name, event) in baseline_events() {
        let bytes = record::encode_event(&event).unwrap();
        std::fs::write(dir.join(format!("{name}.bin")), bytes).unwrap();
    }
    let data = dir.join("data");
    let backup = dir.join("backup");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::create_dir_all(&backup).unwrap();
    crate::migrate_data_dir(&data, &backup, None).unwrap();
    let mut store = Store::new(&data, &backup, None).unwrap();
    for event in stored_baseline_events() {
        store.events().put(&event, &stamp()).unwrap();
    }
    store.backup(true, 1).unwrap();
}

/// Returns the names of the `.bin` files in `dir`.
fn fixture_names(dir: &Path) -> BTreeSet<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|entry| {
            let name = entry.unwrap().file_name().into_string().unwrap();
            name.strip_suffix(".bin").map(str::to_string)
        })
        .collect()
}

fn read_fixture(dir: &Path, name: &str) -> Vec<u8> {
    std::fs::read(dir.join(format!("{name}.bin")))
        .unwrap_or_else(|e| panic!("reading fixture {name}: {e}"))
}

#[test]
fn encode_event_matches_the_baseline() {
    let dir = crate_path(FIXTURE_DIR);
    let events = baseline_events();
    let names: BTreeSet<_> = events.iter().map(|(name, _)| name.clone()).collect();
    assert_eq!(names.len(), events.len());
    assert_eq!(fixture_names(&dir), names);
    for (name, event) in events {
        let expected = read_fixture(&dir, &name);
        assert_eq!(
            record::encode_event(&event).unwrap(),
            expected,
            "encode_event bytes of {name}"
        );
        let decoded: DetectionEvent = bincode::deserialize(&expected).unwrap();
        assert_eq!(decoded, event, "decoded fixture {name}");
    }
}

/// The stored FTP detail keeps its earlier fields, followed by the refused
/// login count as a little-endian `u64` (bincode 1).
#[test]
fn ftp_refused_logins_end_the_stored_detail() {
    let detail = FtpBruteForceDetail {
        resp_port: 21,
        proto: 6,
        user_list: vec!["user-a".to_string(), "user-b".to_string()],
        is_internal: false,
        refused_logins: 300,
    };
    let expected = b"\x15\x00\x06\x02\x00\x00\x00\x00\x00\x00\x00\
        \x06\x00\x00\x00\x00\x00\x00\x00user-a\
        \x06\x00\x00\x00\x00\x00\x00\x00user-b\x00\
        \x2c\x01\x00\x00\x00\x00\x00\x00";
    assert_eq!(bincode::serialize(&detail).unwrap(), expected);
    assert_eq!(
        bincode::deserialize::<FtpBruteForceDetail>(expected).unwrap(),
        detail
    );
}

/// Returns whether `event` is about a body whose layout release 0.56.0 changed:
/// it added the part numbers and the counts of omitted entries.
fn has_changed_body(event: &DetectionEvent) -> bool {
    matches!(
        &event.target,
        Target::RawEvent {
            body: RawEventBody::Ftp(_)
                | RawEventBody::Nfs(_)
                | RawEventBody::DceRpc(_)
                | RawEventBody::Ldap(_)
                | RawEventBody::Mqtt(_)
                | RawEventBody::Http(_),
            ..
        }
    )
}

/// Returns `earlier`, the bytes of `event` in an earlier fixture, with the
/// detail tag of today, after checking that they have the earlier one there.
fn with_present_tag(event: &DetectionEvent, earlier: &[u8]) -> Vec<u8> {
    let (_, earlier_tag, tag) = DETAIL_TAGS
        .into_iter()
        .find(|(model, ..)| *model == event.detection_model)
        .unwrap();
    // The fields before `detail`, which end where its tag starts.
    let start = bincode::serialize(&(
        event.time.as_nanosecond(),
        &event.sensor,
        event.detection_model,
        event.raw_event_kind,
        event.category,
        &event.target,
        event.score,
    ))
    .unwrap()
    .len();
    let (before, rest) = earlier.split_at(start);
    let after = rest.strip_prefix(&earlier_tag.to_le_bytes()).unwrap();
    [before, &tag.to_le_bytes(), after].concat()
}

/// Returns the bytes of the fields release 0.65.0 added to the body of `event`,
/// in their order, and the length of the body's `origin`, which they come right
/// before. `None` for a body it did not change and for a subject.
fn new_body_fields(event: &DetectionEvent) -> Option<(Vec<u8>, usize)> {
    let Target::RawEvent { body, .. } = &event.target else {
        return None;
    };
    let (fields, origin) = match body {
        RawEventBody::Smb(smb) => (
            [
                &smb.min_write_offset.to_le_bytes()[..],
                &smb.set_file_size.to_le_bytes(),
                &[u8::from(smb.rename_replaces)],
                &smb.create_options.to_le_bytes(),
                &smb.file_attributes.to_le_bytes(),
                &smb.server_flags.to_le_bytes(),
            ]
            .concat(),
            &smb.origin,
        ),
        RawEventBody::DceRpc(rpc) => (
            [
                &u64::try_from(rpc.pipe.len()).unwrap().to_le_bytes()[..],
                rpc.pipe.as_bytes(),
                &rpc.session_id.to_le_bytes(),
                &rpc.fid,
                &rpc.server_guid,
            ]
            .concat(),
            &rpc.origin,
        ),
        _ => return None,
    };
    Some((fields, bincode::serialize(origin).unwrap().len()))
}

/// Returns `earlier`, the bytes of `event` in an earlier fixture, with the
/// [`new_body_fields`] in their place.
fn with_new_body_fields(event: &DetectionEvent, earlier: Vec<u8>) -> Vec<u8> {
    let Some((fields, origin)) = new_body_fields(event) else {
        return earlier;
    };
    // The body ends the target, so its `origin` ends where the score starts.
    let end = bincode::serialize(&(
        event.time.as_nanosecond(),
        &event.sensor,
        event.detection_model,
        event.raw_event_kind,
        event.category,
        &event.target,
    ))
    .unwrap()
    .len();
    let (before, after) = earlier.split_at(end - origin - fields.len());
    [before, &fields, after].concat()
}

/// An event of a model with a rule likeness differs from the previous baseline
/// by that field alone, the last of its detail, and every other one not at all.
#[test]
fn the_baseline_differs_from_the_previous_one_only_in_the_rule_likeness() {
    let previous = crate_path(PREVIOUS_FIXTURES);
    let present = crate_path(FIXTURE_DIR);
    let mut names = fixture_names(&present);
    for (name, event, likeness) in likeness_events() {
        assert!(names.remove(&name), "{name}");
        let (model_name, _) = LIKENESS_NAMES
            .into_iter()
            .zip(rule_likeness_events(None))
            .find(|(_, plain)| plain.detection_model == event.detection_model)
            .unwrap();
        // The absent `origin` and `site` follow the detail.
        let earlier = read_fixture(&previous, model_name);
        let detail_end = earlier.strip_suffix(&[0, 0]).unwrap();
        let field = bincode::serialize(&likeness).unwrap();
        assert_eq!(likeness.is_none(), field == [0]);
        assert_eq!(
            read_fixture(&present, &name),
            [detail_end, &field, &[0, 0]].concat(),
            "{name}"
        );
        // Without the field, as the earlier release stored it, it is not read.
        assert!(bincode::deserialize::<DetectionEvent>(&earlier).is_err());
    }
    for name in &names {
        assert_eq!(
            read_fixture(&present, name),
            read_fixture(&previous, name),
            "{name}"
        );
    }
    names.extend(LIKENESS_NAMES.map(str::to_string));
    assert_eq!(fixture_names(&previous), names);
}

/// A rule likeness, written out by hand, so that a field of it that is removed,
/// added, moved or retyped shows here by its name.
#[test]
fn a_rule_likeness_has_its_pinned_bytes() {
    let text = |text: &str| {
        let length = u64::try_from(text.len()).unwrap();
        [&length.to_le_bytes(), text.as_bytes()].concat()
    };
    let some = |value: &str| [vec![1], text(value)].concat();
    let count = |count: u64| count.to_le_bytes().to_vec();
    let numbers = |numbers: &[u32]| -> Vec<u8> {
        numbers
            .iter()
            .flat_map(|number| number.to_le_bytes())
            .collect()
    };
    // The four counts of each member, in their order.
    let counts = numbers(&[21, 22, 23, 24]);
    let expected = [
        // `Compared`, then `rules_digest`
        numbers(&[1]),
        (1..=32).collect(),
        // `measured_at`
        1_766_218_150_123_456_789_i64.to_le_bytes().to_vec(),
        // `rules`, `rules_skipped`, `source_samples`, `record_samples`, `total`
        numbers(&[11, 12, 13, 14, 15]),
        // `value_truncated`, `rules_unchecked`, `site_words_known`
        vec![1],
        numbers(&[16]),
        vec![0],
        // `candidates`, the first with its `matched_words` and `matched_total`
        count(2),
        count(2),
        text("powershell"),
        text("downloadstring"),
        numbers(&[17]),
        // `members`: `source`, `rule_id`, `title`, `author`, `classification`,
        // `techniques`, `severity`, `similarity`, `evidence`, the counts,
        // `conditions_unread`, `exclusion_unread`
        count(2),
        numbers(&[1]),
        text("rule-1"),
        text("Synthetic rule 1"),
        some("Synthetic Author"),
        some("synthetic"),
        count(2),
        text("T1059"),
        text("T1105"),
        some("medium"),
        0.75_f64.to_le_bytes().to_vec(),
        12.5_f64.to_le_bytes().to_vec(),
        counts.clone(),
        vec![1, 0],
        numbers(&[0]),
        text("2000001"),
        text("Synthetic rule 2"),
        vec![0],
        some("synthetic"),
        count(2),
        text("T1059"),
        text("T1105"),
        some("low"),
        0.5_f64.to_le_bytes().to_vec(),
        6.25_f64.to_le_bytes().to_vec(),
        counts.clone(),
        vec![1, 1],
        // `members_total`, `members_max_severity`
        numbers(&[18]),
        some("critical"),
        // The second candidate
        count(1),
        text("certutil"),
        numbers(&[1]),
        count(1),
        numbers(&[0]),
        text("rule-3"),
        text("Synthetic rule 3"),
        vec![0, 0],
        count(0),
        vec![0],
        0.5_f64.to_le_bytes().to_vec(),
        6.25_f64.to_le_bytes().to_vec(),
        counts,
        vec![0, 1],
        numbers(&[1]),
        vec![0],
    ]
    .concat();
    assert_eq!(bincode::serialize(&compared()).unwrap(), expected);
    assert_eq!(
        bincode::deserialize::<RuleLikeness>(&expected).unwrap(),
        compared()
    );
}

/// An event about an `Smb` or `DceRpc` body differs from the last baseline with
/// the earlier bodies by the bytes of the added fields alone, and every other one
/// not at all. The baseline before that differs in the detail tag too, which is
/// one lower today for a detail after the removed one.
#[test]
fn the_baseline_differs_from_earlier_ones_only_in_new_body_fields_and_the_detail_tag() {
    let previous = crate_path(EARLIER_BODY_FIXTURES);
    let tagged = crate_path(TAGGED_FIXTURES);
    let present = crate_path(FIXTURE_DIR);
    let mut events: BTreeMap<_, _> = baseline_events().into_iter().collect();
    let later = likeness_events().map(|(name, ..)| name);
    for name in later.chain(unknown_events().into_iter().map(|(name, _)| name)) {
        events.remove(&name).unwrap();
    }
    let names: BTreeSet<_> = events.keys().cloned().collect();
    assert_eq!(fixture_names(&previous), names);
    assert_eq!(fixture_names(&tagged), names);
    let mut changed = Vec::new();
    for (name, event) in &events {
        let bytes = read_fixture(&present, name);
        let earlier = read_fixture(&previous, name);
        if bytes != earlier {
            changed.push(name.as_str());
        }
        assert_eq!(bytes, with_new_body_fields(event, earlier), "{name}");
        let earlier = with_new_body_fields(event, read_fixture(&tagged, name));
        assert_eq!(bytes, with_present_tag(event, &earlier), "{name}");
    }
    assert_eq!(changed, ["filled_dcerpc", "filled_smb", "flags_3_smb"]);
}

/// The layout follows from bytes the present types did not produce.
#[test]
fn an_event_without_later_fields_is_its_earlier_bytes_and_zero_bytes() {
    let events: BTreeMap<_, _> = events_before_time_of_week()
        .into_iter()
        .chain(time_series_events())
        .collect();
    let unchanged = |events: Vec<(String, DetectionEvent)>| {
        events
            .into_iter()
            .filter(|(_, event)| !has_changed_body(event))
            .map(|(name, _)| name)
            .collect()
    };
    let names = [
        events.keys().cloned().collect(),
        unchanged(events_before_time_of_week()),
        unchanged(events_without_site()),
        BTreeSet::from(OLDEST_EVENTS.map(str::to_string)),
    ];
    for ((dir, appended), names) in EARLIER_FIXTURES.into_iter().zip(names) {
        let path = crate_path(dir);
        assert_eq!(fixture_names(&path), names, "{dir}");
        for name in names {
            let event = events.get(&name).unwrap();
            let earlier = with_new_body_fields(event, read_fixture(&path, &name));
            let earlier = with_present_tag(event, &earlier);
            let mut appended = appended.to_vec();
            if matches!(event.detail, Detail::TimeOfWeekDeviation(_)) {
                // `range_changed`
                appended.push(0);
            }
            assert_eq!(
                record::encode_event(event).unwrap(),
                [earlier.as_slice(), &appended].concat(),
                "encode_event bytes of {name} in {dir}"
            );
            assert_eq!(
                bincode::deserialize::<DetectionEvent>(&earlier).is_ok(),
                appended.is_empty(),
                "the bytes of {name} in {dir} decode only if no field came after"
            );
        }
    }
}

/// A device history in the fixtures, written out by hand, so that a field of
/// it that is removed, added, moved or retyped shows here by its name.
#[test]
fn a_device_history_is_its_addresses_their_count_and_the_adapter_flag() {
    let history = [
        // `device_history`
        &[1][..],
        // `other_ips`
        &2_u64.to_le_bytes(),
        &[0, 0, 0, 0, 198, 51, 100, 7],
        &[1, 0, 0, 0, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0],
        &[0, 0, 0, 0, 0, 0, 0, 7],
        // `other_ip_count`
        &[0xf8, 0xf7, 0xf6, 0xf5, 0xf4, 0xf3, 0xf2, 0xf1],
        // `shared_adapter`
        &[1],
    ]
    .concat();
    let dir = crate_path(FIXTURE_DIR);
    for name in TIME_SERIES_NAMES {
        // `origin` and `site`, both `None`, and before them `range_changed` in the
        // only detail that has it.
        let after: &[u8] = if name == "time_of_week_deviation" {
            &[0, 0, 0]
        } else {
            &[0, 0]
        };
        let without = read_fixture(&dir, &format!("{name}_no_history"));
        let before = without
            .strip_suffix(after)
            .and_then(|bytes| bytes.strip_suffix(&[0]))
            .unwrap();
        assert_eq!(
            read_fixture(&dir, &format!("{name}_history")),
            [before, &history, after].concat(),
            "{name}"
        );
    }
}

/// `range_changed` is the last field of its detail, written out by hand: the
/// committed bytes of two events that differ only in it are the same up to it.
#[test]
fn range_changed_ends_the_detail_as_optional_nanoseconds() {
    let dir = crate_path(FIXTURE_DIR);
    let nanos = 1_766_218_150_123_456_789_i128;
    for name in ["time_of_week_host", "time_of_week_network"] {
        let without = read_fixture(&dir, name);
        let with = read_fixture(&dir, &format!("{name}_range_changed"));
        // `range_changed`, and then the absent `origin` and `site`.
        let start = without.strip_suffix(&[0, 0, 0]).unwrap();
        assert_eq!(
            with,
            [start, &[1], &nanos.to_le_bytes(), &[0, 0]].concat(),
            "{name}"
        );
        // Without the field, as an earlier release stored it, it is not read.
        let earlier = [start, &[0, 0]].concat();
        assert!(bincode::deserialize::<DetectionEvent>(&earlier).is_err());
    }
}

/// The stored value of a record, written out by hand, so that a stamp field
/// that is removed, added, moved or retyped shows here by its name.
#[test]
fn a_record_is_its_event_its_stamp_and_its_country_codes() {
    let trained_at = time();
    let stamp = DetectionEventStamp {
        engine_instance: ModelInstance {
            node_id: 0x1112_1314,
            agent_key: "agent".to_string(),
        },
        customer_id: 0x2122_2324,
        clustering_model_id: Some(0x3132_3334),
        trained_at: Some(trained_at),
        installed_version: Some("1.2.3".to_string()),
        installed_commit: Some("0123abcd".to_string()),
        config_revision: Some(0x4142_4344_4546_4748),
        clustering_model_type: Some(ClusteringModelTypeRef::Catalog {
            id: "http_url".to_string(),
            version: 0x5152_5354,
        }),
    };
    // The serialized event is a byte string, whatever its layout.
    let event = b"event";
    let codes = [*b"KR", *b"US"];
    let expected = [
        &5_u64.to_le_bytes()[..],
        b"event",
        // `engine_instance`
        &[0x14, 0x13, 0x12, 0x11],
        &5_u64.to_le_bytes(),
        b"agent",
        // `customer_id`
        &[0x24, 0x23, 0x22, 0x21],
        // `clustering_model_id`
        &[1, 0x34, 0x33, 0x32, 0x31],
        // `trained_at`
        &[1],
        &trained_at.as_nanosecond().to_le_bytes(),
        // `installed_version`
        &[1],
        &5_u64.to_le_bytes(),
        b"1.2.3",
        // `installed_commit`
        &[1],
        &8_u64.to_le_bytes(),
        b"0123abcd",
        // `config_revision`
        &[1, 0x48, 0x47, 0x46, 0x45, 0x44, 0x43, 0x42, 0x41],
        // `clustering_model_type`
        &[1, 0, 0, 0, 0],
        &8_u64.to_le_bytes(),
        b"http_url",
        &[0x54, 0x53, 0x52, 0x51],
        // The country codes
        &2_u64.to_le_bytes(),
        b"KRUS",
    ]
    .concat();
    assert_eq!(
        record::encode_record(event, &stamp, &codes).unwrap(),
        expected
    );
    assert_eq!(
        record::decode_customer_id(&expected).unwrap(),
        stamp.customer_id
    );
}

/// The detections of scenarios, which the fixtures do not have, written out by
/// hand, so that a field that is removed, added, moved or retyped shows here by
/// its name.
#[test]
fn a_scenario_detection_has_its_pinned_bytes() {
    const ID: u128 = 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10;
    let nanos = |time: jiff::Timestamp| time.as_nanosecond().to_le_bytes();
    let start = time().checked_sub(SignedDuration::from_secs(60)).unwrap();
    let field = [&[1][..], &10_u64.to_le_bytes(), b"orig_bytes"].concat();
    let exfiltration = &[1, 7, 0, 0, 0][..];
    // The model with its category and the role of its host, whose peer has the
    // other endpoint role; then the detail's method, field, grouping,
    // `observed_capped` and `repeated`.
    let cases = [
        (
            Detail::ScenarioMatch(scenario_detail(
                ID,
                ScenarioMethod::EventCount,
                ScenarioGroupBy::Source,
            )),
            (45_u32, exfiltration, 0_u32, 1_u32),
            (0_u32, &[0][..], 0_u32, 0, 0),
        ),
        (
            Detail::PolicyScenarioMatch(scenario_detail(
                ID,
                ScenarioMethod::ValueCount,
                ScenarioGroupBy::Destination,
            )),
            (46, &[0], 1, 0),
            (1, &field, 1, 1, 0),
        ),
        (
            Detail::ScenarioMatch(scenario_detail(
                ID,
                ScenarioMethod::ValueSum,
                ScenarioGroupBy::Pair,
            )),
            (45, exfiltration, 0, 1),
            (2, &field, 2, 0, 1),
        ),
    ];
    for (detail, (model, category, role, peer), (method, field, group_by, capped, repeated)) in
        cases
    {
        let event = scenario_event(detail);
        let expected = [
            &nanos(time())[..],
            // `sensor`
            &[1],
            &8_u64.to_le_bytes(),
            b"sensor-1",
            &model.to_le_bytes(),
            // `raw_event_kind`: `Conn`
            &0_u32.to_le_bytes(),
            category,
            // `target`: a subject, whose `primary` is the host 10.0.0.1
            &1_u32.to_le_bytes(),
            &0_u32.to_le_bytes(),
            &[0, 0, 0, 0, 10, 0, 0, 1],
            &role.to_le_bytes(),
            // One related IP, 198.51.100.7
            &1_u64.to_le_bytes(),
            &[0, 0, 0, 0, 198, 51, 100, 7],
            &peer.to_le_bytes(),
            // `window`
            &nanos(start),
            &nanos(time()),
            // `score`
            &2.5_f64.to_le_bytes(),
            // `detail`: the variant, one lower than the model since number 9
            // names none, then `scenario_id`
            &(model - 1).to_le_bytes(),
            &16_u64.to_le_bytes(),
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
            // `scenario_revision`
            &3_u64.to_le_bytes(),
            // `scenario_name`
            &12_u64.to_le_bytes(),
            b"large upload",
            &method.to_le_bytes(),
            field,
            &group_by.to_le_bytes(),
            // `timespan_secs`
            &600_u32.to_le_bytes(),
            // `threshold`
            &40_u64.to_le_bytes(),
            // `observed` and `observed_capped`
            &100_u64.to_le_bytes(),
            &[capped],
            // `record_count`
            &7_u64.to_le_bytes(),
            // `truncated_related_ips`
            &2_u64.to_le_bytes(),
            &[repeated],
            // No `origin`
            &[0],
            // `site`
            &[1],
            &8_u64.to_le_bytes(),
            b"k3x9q0ab",
        ]
        .concat();
        assert_eq!(record::encode_event(&event).unwrap(), expected);
        assert_eq!(
            bincode::deserialize::<DetectionEvent>(&expected).unwrap(),
            event
        );
    }
}

/// Returns whether `value` is one that no zero byte or empty length stands
/// for.
fn is_filled(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(number) => number.as_f64() != Some(0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(fields) => !fields.is_empty(),
    }
}

/// Checks each struct in `values`, which are values of one type: every field
/// is filled in one of them, and every two fields differ in one of them.
fn assert_fields_are_told_apart(values: &[&Value], path: &str) {
    let items: Vec<_> = values
        .iter()
        .filter_map(|value| value.as_array())
        .flatten()
        .collect();
    if !items.is_empty() {
        assert_fields_are_told_apart(&items, &format!("{path}[]"));
    }
    // The variants of an enum have different field names.
    let mut structs: BTreeMap<Vec<&String>, Vec<_>> = BTreeMap::new();
    for fields in values.iter().filter_map(|value| value.as_object()) {
        structs
            .entry(fields.keys().collect())
            .or_default()
            .push(fields);
    }
    for (names, structs) in structs {
        for (index, name) in names.iter().enumerate() {
            let path = format!("{path}.{name}");
            let values: Vec<_> = structs.iter().map(|fields| &fields[*name]).collect();
            assert!(values.iter().any(|value| is_filled(value)), "{path}");
            for other in &names[index + 1..] {
                assert!(
                    structs.iter().any(|fields| fields[*name] != fields[*other]),
                    "{path} and {other} are always equal"
                );
            }
            assert_fields_are_told_apart(&values, &path);
        }
    }
}

/// The baseline shows a field that is removed, added or moved only if its
/// bytes differ from those of its neighbors.
#[test]
fn the_baseline_tells_apart_every_field_of_its_events() {
    let events: Vec<Value> = baseline_events()
        .iter()
        .map(|(_, event)| {
            // Through text, since a `Value` cannot be made from a `u128`.
            serde_json::from_str(&serde_json::to_string(event).unwrap()).unwrap()
        })
        .collect();
    assert_fields_are_told_apart(&events.iter().collect::<Vec<_>>(), "event");
}

/// Copies the directory `from` into `to`, recursively.
fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// A stored record as read: its event, stamp and country codes.
type ReadRecord = (DetectionEvent, DetectionEventStamp, Vec<[u8; 2]>);

/// Checks that `events` holds exactly the stored baseline events, with their
/// stamp and country codes, in key order and in arrival order.
fn assert_holds_the_baseline(events: &EventDb<'_>) {
    let baseline = stored_baseline_events();
    let read: Vec<ReadRecord> = events
        .iter_forward()
        .map(|item| {
            let (_, record) = item.unwrap();
            let codes = record.stored_country_codes().to_vec();
            let (event, stamp) = record.into_parts();
            (event, stamp, codes)
        })
        .collect();
    let expected: Vec<ReadRecord> = baseline
        .iter()
        .map(|event| {
            let codes = record::country_codes(event, None);
            (event.clone(), stamp(), codes)
        })
        .collect();
    assert_eq!(read, expected);

    let arrival: Vec<DetectionEvent> = events
        .read_by_arrival(
            &EventFilter::new(
                None, None, None, None, None, None, None, None, None, None, None, None, None, None,
                None, None, None, None, None,
            ),
            None,
            usize::MAX,
            usize::MAX,
        )
        .unwrap()
        .events
        .into_iter()
        .map(|(_, record)| record.into_parts().0)
        .collect();
    assert_eq!(arrival, baseline);
}

#[test]
fn the_baseline_data_directory_reads_unchanged() {
    let _permit = crate::test::acquire_db_permit();
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let backup = dir.path().join("backup");
    copy_dir(&crate_path(FIXTURE_DIR).join("data"), &data);
    copy_dir(&crate_path(FIXTURE_DIR).join("backup"), &backup);

    crate::migrate_data_dir(&data, &backup, None).unwrap();
    for marker_dir in [&data, &backup] {
        assert_eq!(
            std::fs::read_to_string(marker_dir.join("VERSION"))
                .unwrap()
                .trim(),
            FORMAT_MARKER
        );
    }
    let store = Store::new(&data, &backup, None).unwrap();
    assert_holds_the_baseline(&store.events());
}

/// The backup is restored offline, since an online restore refuses a backup
/// without a column family added after the baseline.
#[test]
fn the_baseline_backup_restores_unchanged() {
    let _permit = crate::test::acquire_db_permit();
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let backup = dir.path().join("backup");
    std::fs::create_dir_all(&data).unwrap();
    copy_dir(&crate_path(FIXTURE_DIR).join("backup"), &backup);

    crate::backup::restore_states_offline(&data, &backup, BACKUP_ID).unwrap();
    let store = Store::new(&data, &backup, None).unwrap();
    assert_holds_the_baseline(&store.events());
}
