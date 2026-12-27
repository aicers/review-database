//! Tests of detection events about the five macOS raw event kinds, and of
//! their triage attributes.

use std::{collections::HashMap, fmt::Display};

use attrievent::attribute::{
    EndpointVerdictAttr, MacosEventAttr, MacosFileAttr, MacosNetworkAttr, MacosProcessExecAttr,
    MacosProcessExitAttr, RawEventAttrKind,
};
use bincode::Options;
use review_protocol::types::{
    DetectionEvent, RawEventBody, RawEventKind,
    raw_event::{self, EndpointVerdictRecord},
};
use serde::Serialize;
use strum::IntoEnumIterator;

use self::Value::{Addr, Bool, List, SInt, Text, UInt};
use super::{
    fixture::{
        MACOS_NETWORK_IPS, endpoint_sensor, header_bodies, ip, kind_of, macos_bodies,
        macos_bodies_with_empty_values, macos_bodies_without_optional_fields, netflow5_body,
        netflow9_body, raw_event_event, stamp, stored, time, verdict_records,
    },
    network_fixture::network_bodies,
    triage::{AttrValue, attr_value},
};
use crate::{
    AttrCmpKind::{self, Contain, Equal, Greater, Less, NotContain, NotEqual, OpenRange},
    PacketAttr, Response, ResponseKind, Store, TriagePolicyInput, ValueKind,
};

/// A text in no value of a fixture.
const OTHER_TEXT: &str = "not in any value";

/// Every comparison a condition can make.
const COMPARISONS: [AttrCmpKind; 16] = [
    AttrCmpKind::Less,
    AttrCmpKind::Equal,
    AttrCmpKind::Greater,
    AttrCmpKind::LessOrEqual,
    AttrCmpKind::GreaterOrEqual,
    AttrCmpKind::Contain,
    AttrCmpKind::OpenRange,
    AttrCmpKind::CloseRange,
    AttrCmpKind::LeftOpenRange,
    AttrCmpKind::RightOpenRange,
    AttrCmpKind::NotEqual,
    AttrCmpKind::NotContain,
    AttrCmpKind::NotOpenRange,
    AttrCmpKind::NotCloseRange,
    AttrCmpKind::NotLeftOpenRange,
    AttrCmpKind::NotRightOpenRange,
];

/// What an attribute reads, or what a condition compares with it.
#[derive(Clone, Copy, Debug)]
enum Value {
    Text(&'static str),
    UInt(u64),
    SInt(i64),
    Bool(bool),
    Addr(&'static str),
    List(&'static [&'static str]),
}

impl Value {
    /// Returns whether `read` has this type and this value.
    fn is(self, read: &AttrValue<'_>) -> bool {
        match (self, read) {
            (Text(want), AttrValue::String(value)) => want == *value,
            (UInt(want), AttrValue::UInt(value)) => want == *value,
            (SInt(want), AttrValue::SInt(value)) => want == *value,
            (Bool(want), AttrValue::Bool(value)) => want == *value,
            (Addr(want), AttrValue::Addr(value)) => ip(want) == *value,
            (List(want), AttrValue::VecString(values)) => want == values.as_ref(),
            _ => false,
        }
    }

    /// Returns the kind and the bytes of this value in a condition.
    fn operand(self) -> (ValueKind, Vec<u8>) {
        match self {
            Text(value) => (ValueKind::String, serialize(&value)),
            UInt(value) => (ValueKind::UInteger, serialize(&value)),
            SInt(value) => (ValueKind::Integer, serialize(&value)),
            Bool(value) => (ValueKind::Bool, serialize(&value)),
            Addr(value) => (ValueKind::IpAddr, serialize(&ip(value))),
            List(_) => panic!("a condition compares one element of a list"),
        }
    }
}

fn serialize<T: Serialize>(value: &T) -> Vec<u8> {
    bincode::DefaultOptions::new()
        .serialize(value)
        .expect("serializable")
}

/// Returns what the attribute of `kind` named `name` reads from `body`.
fn read<'a>(kind: RawEventKind, name: &str, body: &'a RawEventBody) -> Option<AttrValue<'a>> {
    let attr = RawEventAttrKind::from_kind_and_attr_name(&kind, name)
        .unwrap_or_else(|e| panic!("{kind:?} {name}: {e}"));
    attr_value(body, attr)
}

/// Returns whether an event about `body` meets a policy whose one condition
/// compares the attribute `name` with `first` and, for a range, `second`.
fn is_matched(
    body: &RawEventBody,
    name: &str,
    cmp_kind: AttrCmpKind,
    first: Value,
    second: Option<Value>,
) -> bool {
    let (value_kind, first_value) = first.operand();
    let policy = TriagePolicyInput {
        id: 1,
        name: "policy".to_string(),
        creation_time: time(),
        packet_attr: vec![PacketAttr {
            raw_event_kind: kind_of(body),
            attr_name: name.to_string(),
            value_kind,
            cmp_kind,
            first_value,
            second_value: second.map(|value| value.operand().1),
            weight: Some(1.0),
        }],
        score: Vec::new(),
        response: vec![Response {
            minimum_score: 1.0,
            kind: ResponseKind::Manual,
        }],
    };
    let record = stored(raw_event_event(time(), &endpoint_sensor(), body.clone()));
    !record.score_against_policies(&[policy]).is_empty()
}

fn names<A: IntoEnumIterator + Display>() -> Vec<String> {
    A::iter().map(|attr| attr.to_string()).collect()
}

/// Returns the names of the attributes of a macOS kind.
fn attr_names(kind: RawEventKind) -> Vec<String> {
    match kind {
        RawEventKind::MacosProcessExec => names::<MacosProcessExecAttr>(),
        RawEventKind::MacosProcessExit => names::<MacosProcessExitAttr>(),
        RawEventKind::MacosFile => names::<MacosFileAttr>(),
        RawEventKind::MacosNetwork => names::<MacosNetworkAttr>(),
        RawEventKind::MacosEvent => names::<MacosEventAttr>(),
        other => panic!("{other:?} is not a macOS kind"),
    }
}

/// Returns whether the field of the attribute `name` of `kind` is not
/// optional.
fn is_required(kind: RawEventKind, name: &str) -> bool {
    match kind {
        RawEventKind::MacosProcessExec => ["Action", "Arguments"].contains(&name),
        RawEventKind::MacosNetwork => ["Action", "Flow ID"].contains(&name),
        RawEventKind::MacosEvent => ["Senta Kind", "Event", "Fields"].contains(&name),
        _ => name == "Action",
    }
}

/// Checks that `expected` lists every attribute of the kind of `body` in
/// order, and that each reads its value and meets the conditions on it.
fn check(body: &RawEventBody, expected: &[(&str, Value)]) {
    let kind = kind_of(body);
    let listed: Vec<_> = expected.iter().map(|(name, _)| *name).collect();
    assert_eq!(attr_names(kind), listed, "{kind:?}");
    for &(name, want) in expected {
        let value = read(kind, name, body).unwrap_or_else(|| panic!("{kind:?} {name}"));
        assert!(want.is(&value), "{kind:?} {name}");

        let (equal, not_equal) = match want {
            Text(_) | List(_) => (Contain, NotContain),
            _ => (Equal, NotEqual),
        };
        let (own, other) = match want {
            Text(value) => (vec![Text(value)], Text(OTHER_TEXT)),
            List(values) => (values.iter().copied().map(Text).collect(), Text(OTHER_TEXT)),
            UInt(value) => (vec![want], UInt(value ^ 1)),
            SInt(value) => (vec![want], SInt(value ^ 1)),
            Bool(value) => (vec![want], Bool(!value)),
            Addr(_) => (vec![want], Addr("203.0.113.200")),
        };
        for own in own {
            assert!(is_matched(body, name, equal, own, None), "{kind:?} {name}");
            // For a list, the element compared is one that does match.
            assert!(
                !is_matched(body, name, not_equal, own, None),
                "{kind:?} {name}"
            );
        }
        assert!(
            !is_matched(body, name, equal, other, None),
            "{kind:?} {name}"
        );
        assert!(
            is_matched(body, name, not_equal, other, None),
            "{kind:?} {name}"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn every_attribute_reads_its_field_and_meets_conditions_on_it() {
    let [exec, exit, file, network, event] = macos_bodies();
    check(
        &exec,
        &[
            ("Action", Text("exec")),
            ("Process ID", UInt(u64::from(u32::MAX))),
            ("Image", Text("/bin/zsh")),
            ("Signing ID", Text("com.apple.zsh")),
            ("Team ID", Text("TEAM000001")),
            ("Platform Binary", Bool(true)),
            ("User ID", UInt(501)),
            ("User", Text("alice")),
            ("Command Line", Text("zsh -c echo a b")),
            ("Arguments", List(&["zsh", "-c", "echo a b"])),
            ("Arguments Truncated", Bool(false)),
            ("Current Directory", Text("/Users/alice")),
            ("Script Path", Text("/tmp/run me.sh")),
            ("TTY", Text("/dev/ttys001")),
            ("CDHash", Text("cd01")),
            ("SHA-256", Text("5a02")),
            ("Quarantined", Bool(true)),
            ("Previous Process Key", List(&["007fab"])),
            (
                "Parent Process Key",
                List(&["f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"]),
            ),
            ("Parent Process ID", UInt(400)),
            ("Parent Image", Text("/sbin/launchd")),
            ("Parent Command Line", Text("launchd --user")),
            ("Responsible Process Key", List(&["dead"])),
            ("Responsible Image", Text("/Applications/Terminal.app")),
        ],
    );
    check(
        &exit,
        &[
            ("Action", Text("exit")),
            ("Process ID", UInt(601)),
            ("Image", Text("/usr/bin/true")),
            ("Signing ID", Text("com.apple.true")),
            ("Team ID", Text("TEAM000002")),
            ("Platform Binary", Bool(false)),
            ("User ID", UInt(502)),
            ("User", Text("bob")),
            ("Exit Code", SInt(-1)),
            ("Signal", SInt(9)),
        ],
    );
    check(
        &file,
        &[
            ("Action", Text("rename")),
            ("Process ID", UInt(602)),
            ("Image", Text("/bin/mv")),
            ("Signing ID", Text("com.apple.mv")),
            ("Team ID", Text("TEAM000003")),
            ("Platform Binary", Bool(true)),
            ("User ID", UInt(503)),
            ("User", Text("carol")),
            ("Target Filename", Text("/tmp/new name")),
            ("Previous Filename", Text("/tmp/old name")),
        ],
    );
    check(
        &network,
        &[
            ("Action", Text("connect")),
            ("Flow ID", List(&["abcdef01-2345-4678-89ab-cdef01234567"])),
            ("Process ID", UInt(603)),
            ("Image", Text("/usr/bin/curl")),
            ("Signing ID", Text("com.apple.curl")),
            ("Team ID", Text("TEAM000004")),
            ("Platform Binary", Bool(true)),
            ("User ID", UInt(504)),
            ("User", Text("dave")),
            ("Via Process ID", UInt(604)),
            ("Via Image", Text("/usr/libexec/nsurlsessiond")),
            ("Protocol Number", UInt(17)),
            ("Initiated", Bool(false)),
            ("Local IP", Addr(MACOS_NETWORK_IPS[0])),
            ("Local Port", UInt(65535)),
            ("Remote IP", Addr(MACOS_NETWORK_IPS[1])),
            ("Remote Port", UInt(443)),
            ("Remote Hostname", Text("host.example")),
            ("DNS Query", Text("query.example")),
            ("DNS Count", UInt(3)),
            ("End Time", SInt(1_700_000_000_123_456_789)),
            ("Bytes In", UInt(u64::MAX)),
            ("Bytes Out", UInt(u64::MAX - 1)),
        ],
    );
    check(
        &event,
        &[
            ("Senta Kind", UInt(1205)),
            ("Event", Text("login")),
            ("Process ID", UInt(605)),
            ("Image", Text("/usr/bin/login")),
            ("Signing ID", Text("com.apple.login")),
            ("Team ID", Text("TEAM000005")),
            ("Platform Binary", Bool(false)),
            ("User ID", UInt(505)),
            ("User", Text("erin")),
            ("Submitter Image", Text("/usr/libexec/logind")),
            (
                "Fields",
                List(&["path=/first", "raw=007fab", "path=/second one", "empty="]),
            ),
        ],
    );
}

#[test]
fn each_flag_of_a_process_execution_reads_its_own_field() {
    let flags = ["Platform Binary", "Arguments Truncated", "Quarantined"];
    let [RawEventBody::MacosProcessExec(exec), ..] = macos_bodies() else {
        unreachable!("the first macOS body is MacosProcessExec")
    };
    for set in flags {
        let body = RawEventBody::MacosProcessExec(raw_event::MacosProcessExec {
            platform_binary: Some(set == flags[0]),
            args_truncated: Some(set == flags[1]),
            quarantined: Some(set == flags[2]),
            ..exec.clone()
        });
        for name in flags {
            let value = read(RawEventKind::MacosProcessExec, name, &body).unwrap();
            assert!(Bool(name == set).is(&value), "{name} with {set}");
        }
    }
}

#[test]
fn an_absent_field_reads_nothing_and_matches_no_condition() {
    // Each value with the end of a range that starts at it.
    let operands = [
        (Text(""), Text(OTHER_TEXT)),
        (UInt(0), UInt(u64::MAX)),
        (SInt(0), SInt(i64::MAX)),
        (Bool(false), Bool(true)),
        (Addr("0.0.0.0"), Addr("255.255.255.255")),
    ];
    for body in macos_bodies_without_optional_fields() {
        let kind = kind_of(&body);
        for name in attr_names(kind) {
            let value = read(kind, &name, &body);
            assert_eq!(value.is_some(), is_required(kind, &name), "{kind:?} {name}");
            if value.is_some() {
                continue;
            }
            for (first, second) in operands {
                for cmp_kind in COMPARISONS {
                    assert!(
                        !is_matched(&body, &name, cmp_kind, first, Some(second)),
                        "{kind:?} {name} {first:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn a_present_empty_field_reads_as_its_value() {
    for body in macos_bodies_with_empty_values() {
        let kind = kind_of(&body);
        let names = attr_names(kind);
        let expected: Vec<_> = names
            .iter()
            .map(|name| {
                let value = match name.as_str() {
                    "Platform Binary" | "Arguments Truncated" | "Quarantined" | "Initiated" => {
                        Bool(false)
                    }
                    "Process ID" | "User ID" | "Parent Process ID" | "Via Process ID"
                    | "Protocol Number" | "Local Port" | "Remote Port" | "DNS Count"
                    | "Bytes In" | "Bytes Out" | "Senta Kind" => UInt(0),
                    "Exit Code" | "Signal" | "End Time" => SInt(0),
                    "Local IP" | "Remote IP" => Addr("0.0.0.0"),
                    "Flow ID" => List(&["00000000-0000-0000-0000-000000000000"]),
                    "Previous Process Key" | "Parent Process Key" | "Responsible Process Key" => {
                        List(&[""])
                    }
                    "Arguments" | "Fields" => List(&[]),
                    _ => Text(""),
                };
                (name.as_str(), value)
            })
            .collect();
        check(&body, &expected);
    }
}

#[test]
fn unknown_words_and_numbers_are_read_as_they_are() {
    let [exec, exit, file, network, event] = macos_bodies_without_optional_fields();
    for body in [exec, exit, file, network] {
        assert!(is_matched(
            &body,
            "Action",
            Contain,
            Text("future-action"),
            None
        ));
    }
    assert!(is_matched(
        &event,
        "Event",
        Contain,
        Text("future-event"),
        None
    ));
    assert!(is_matched(&event, "Senta Kind", Equal, UInt(65535), None));
}

#[test]
fn a_list_condition_matches_one_entry() {
    let [exec, .., event] = macos_bodies();
    let has = |body: &RawEventBody, name: &str, text| is_matched(body, name, Contain, text, None);
    // Both entries named `path`, and the one of bytes.
    for entry in ["path=/first", "path=/second one", "raw=007fab"] {
        assert!(has(&event, "Fields", Text(entry)), "{entry}");
    }
    // No condition spans two entries, or takes the value of another name.
    for entry in ["path=/firstraw=007fab", "path=/first raw", "raw=/first"] {
        assert!(!has(&event, "Fields", Text(entry)), "{entry}");
    }
    assert!(has(&exec, "Arguments", Text("echo a b")));
    // The arguments are not joined.
    assert!(!has(&exec, "Arguments", Text("-c echo")));
    assert!(has(&exec, "Command Line", Text("-c echo")));
}

#[test]
fn signed_attributes_compare_negative_numbers() {
    let [_, RawEventBody::MacosProcessExit(exit), ..] = macos_bodies() else {
        unreachable!("the second macOS body is MacosProcessExit")
    };
    for code in [i32::MIN, -1, 0, i32::MAX] {
        let body = RawEventBody::MacosProcessExit(raw_event::MacosProcessExit {
            exit_code: Some(code),
            ..exit.clone()
        });
        let code = i64::from(code);
        let matched =
            |cmp_kind, first, second| is_matched(&body, "Exit Code", cmp_kind, SInt(first), second);
        assert!(matched(Equal, code, None));
        assert_eq!(matched(Less, 0, None), code < 0);
        assert_eq!(matched(Greater, 0, None), code > 0);
        assert_eq!(matched(OpenRange, -2, Some(SInt(0))), code == -1);
    }
}

#[test]
fn network_addresses_of_both_families_match_a_triage_condition() {
    let [.., RawEventBody::MacosNetwork(network), _] = macos_bodies() else {
        unreachable!("the fourth macOS body is MacosNetwork")
    };
    let [v4, v6] = MACOS_NETWORK_IPS;
    for (local, remote) in [(v4, v6), (v6, v4)] {
        let body = RawEventBody::MacosNetwork(raw_event::MacosNetwork {
            local_ip: Some(ip(local)),
            remote_ip: Some(ip(remote)),
            ..network.clone()
        });
        for (name, own, other) in [("Local IP", local, remote), ("Remote IP", remote, local)] {
            assert!(is_matched(&body, name, Equal, Addr(own), None), "{name}");
            assert!(!is_matched(&body, name, Equal, Addr(other), None), "{name}");
        }
    }
}

/// The body of a verdict record of a kind that no other fixture has.
fn sysmon_body(record: EndpointVerdictRecord) -> Option<RawEventBody> {
    use EndpointVerdictRecord as Record;
    Some(match record {
        Record::FileCreateTime(b) => RawEventBody::FileCreateTime(*b),
        Record::ProcessTerminate(b) => RawEventBody::ProcessTerminate(*b),
        Record::ImageLoad(b) => RawEventBody::ImageLoad(*b),
        Record::FileCreate(b) => RawEventBody::FileCreate(*b),
        Record::RegistryValueSet(b) => RawEventBody::RegistryValueSet(*b),
        Record::RegistryKeyRename(b) => RawEventBody::RegistryKeyRename(*b),
        Record::FileCreateStreamHash(b) => RawEventBody::FileCreateStreamHash(*b),
        Record::PipeEvent(b) => RawEventBody::PipeEvent(*b),
        Record::DnsQuery(b) => RawEventBody::DnsQuery(*b),
        Record::FileDelete(b) => RawEventBody::FileDelete(*b),
        Record::ProcessTamper(b) => RawEventBody::ProcessTamper(*b),
        Record::FileDeleteDetected(b) => RawEventBody::FileDeleteDetected(*b),
        _ => return None,
    })
}

/// The attributes of the other kinds against these bodies are in
/// `endpoint_attributes_read_nothing_from_a_body_of_another_kind`.
#[test]
fn attributes_read_nothing_from_a_body_of_another_kind() {
    let (orig, resp) = (ip("192.0.2.1"), ip("198.51.100.1"));
    let sysmon: Vec<_> = verdict_records()
        .into_iter()
        .filter_map(sysmon_body)
        .collect();
    assert_eq!(sysmon.len(), 12);
    let bodies: Vec<_> = header_bodies()
        .into_iter()
        .chain(network_bodies())
        .chain([netflow5_body(orig, resp), netflow9_body(orig, resp)])
        .chain(sysmon)
        .collect();
    for own in &macos_bodies() {
        let kind = kind_of(own);
        for name in attr_names(kind) {
            let reads = bodies
                .iter()
                .filter(|body| read(kind, &name, body).is_some());
            // The one body of the kind itself is among them.
            assert_eq!(reads.count(), 1, "{kind:?} {name}");
        }
        for attr in EndpointVerdictAttr::iter() {
            assert!(attr_value(own, RawEventAttrKind::EndpointVerdict(attr)).is_none());
        }
    }
}

#[test]
fn events_read_back_equal_also_after_the_store_is_reopened() {
    fn assert_stored(store: &Store, expected: &[(i128, DetectionEvent)]) {
        let read: HashMap<_, _> = store.events().iter_forward().map(Result::unwrap).collect();
        assert_eq!(read.len(), expected.len());
        for (key, event) in expected {
            let record = &read[key];
            assert_eq!(record.event(), event);
            assert_eq!(record.stamp(), &stamp());
            assert_eq!(record.country_codes().count(), 0);
        }
    }

    let _permit = crate::test::acquire_db_permit();
    let data = tempfile::tempdir().unwrap();
    let backup = tempfile::tempdir().unwrap();
    let store = Store::new(data.path(), backup.path(), None).unwrap();
    let expected: Vec<_> = macos_bodies()
        .into_iter()
        .chain(macos_bodies_without_optional_fields())
        .chain(macos_bodies_with_empty_values())
        .map(|body| {
            let event = raw_event_event(time(), &endpoint_sensor(), body);
            (store.events().put(&event, &stamp()).unwrap(), event)
        })
        .collect();
    assert_eq!(expected.len(), 15);
    assert_stored(&store, &expected);

    drop(store);
    let store = Store::new(data.path(), backup.path(), None).unwrap();
    assert_stored(&store, &expected);
}
