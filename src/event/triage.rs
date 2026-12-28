//! Triage-policy scoring of stored detection events, and the raw event
//! attributes `packet_attr` entries compare.

use std::{
    borrow::Cow,
    fmt::{self, Formatter, Write as _},
    net::IpAddr,
};

use attrievent::attribute::{
    AmsiAttr, ArpAttr, AuditdAttr, BootpAttr, ConnAttr, CreateRemoteThreadAttr, DceRpcAttr,
    DhcpAttr, DnsAttr, DnsQueryAttr, DriverLoadAttr, EndpointVerdictAttr,
    EndpointVerdictRecordAttr, EtwAttr, FileCreateAttr, FileCreateStreamHashAttr,
    FileCreateTimeAttr, FileDeleteAttr, FileDeleteDetectedAttr, FtpAttr, HttpAttr, IcmpAttr,
    ImageLoadAttr, JournaldAttr, KerberosAttr, LdapAttr, MacosEventAttr, MacosFileAttr,
    MacosNetworkAttr, MacosProcessExecAttr, MacosProcessExitAttr, MalformedDnsAttr, MqttAttr,
    Netflow5Attr, Netflow9Attr, NetworkConnectAttr, NfsAttr, NtlmAttr, PipeEventAttr,
    ProcessAccessAttr, ProcessCreateAttr, ProcessTamperAttr, ProcessTerminateAttr, RadiusAttr,
    RawAccessReadAttr, RawEventAttrKind, RdpAttr, RegistryKeyRenameAttr, RegistryObjectAddDelAttr,
    RegistryValueSetAttr, SmbAttr, SmtpAttr, SshAttr, SysmonConfigChangeAttr, SysmonErrorAttr,
    SysmonServiceStateChangeAttr, TlsAttr, WindowsEventLogAttr,
};
use bincode::Options;
use review_protocol::types::{
    RawEventBody, RawEventKind, Target,
    raw_event::{self, AuditRecord, EndpointVerdictRecord, EventData, LogField, LogValue},
};
use serde::{Deserialize, Serialize};

use super::StoredDetectionEvent;
use crate::{AttrCmpKind, PacketAttr, ScoreCondition, TriagePolicyInput, ValueKind};

/// The separator between the context ID and the operation number of a
/// DCE/RPC request entry.
const REQUEST_SEPARATOR: char = ':';

/// The score a triage policy gave a detection event.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TriageScore {
    pub policy_id: u32,
    pub score: f64,
}

impl fmt::Display for TriageScore {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        write!(f, "{}:{:.2}", self.policy_id, self.score)
    }
}

impl StoredDetectionEvent {
    /// Scores the event against each of `policies`.
    ///
    /// A policy's score is the sum of its `packet_attr` part and its `score`
    /// part:
    ///
    /// - Each `packet_attr` entry adds its `weight` (default 0) when its
    ///   attribute matches, and the total is truncated to two decimals. An
    ///   entry can match only a [`Target::RawEvent`] whose `raw_event_kind`
    ///   is the entry's, and an attribute name unknown for that kind never
    ///   matches.
    /// - Each [`ScoreCondition`] adds its `weight` (default 1.0) when its
    ///   `threat_category` is the event's category, its `detection_model` is
    ///   the event's, and the event's `score` is at least its `score`.
    ///
    /// A policy qualifies, and yields a [`TriageScore`], when its score
    /// reaches the `minimum_score` of at least one of its `response` entries;
    /// a policy with no `response` entries never qualifies.
    #[must_use]
    pub fn score_against_policies(&self, policies: &[TriagePolicyInput]) -> Vec<TriageScore> {
        policies
            .iter()
            .filter_map(|policy| {
                let score = self.score_by_packet_attr(&policy.packet_attr)
                    + self.score_by_conditions(&policy.score);
                policy
                    .response
                    .iter()
                    .any(|response| score >= response.minimum_score)
                    .then_some(TriageScore {
                        policy_id: policy.id,
                        score,
                    })
            })
            .collect()
    }

    /// Returns the sum of the weights of the matching `packet_attr` entries,
    /// truncated to two decimals.
    fn score_by_packet_attr(&self, packet_attr: &[PacketAttr]) -> f64 {
        let Target::RawEvent { body, .. } = &self.event.target else {
            return 0.0;
        };
        let total: f64 = packet_attr
            .iter()
            .filter(|attr| attr.raw_event_kind == self.event.raw_event_kind)
            .filter_map(|attr| {
                let kind = raw_event_attribute(attr.raw_event_kind, &attr.attr_name).ok()?;
                let value = attr_value(body, kind)?;
                is_attr_matched(value, attr).then(|| attr.weight.unwrap_or_default())
            })
            .sum();
        (total * 100.0).trunc() / 100.0
    }

    /// Returns the sum of the weights of the score conditions the event
    /// meets.
    fn score_by_conditions(&self, conditions: &[ScoreCondition]) -> f64 {
        let category = self.category();
        conditions
            .iter()
            .filter(|condition| {
                condition.threat_category == category
                    && condition.detection_model == self.event.detection_model
                    && self.event.score >= condition.score
            })
            .map(|condition| condition.weight.unwrap_or(1.0))
            .sum()
    }
}

/// Resolves the display name of an attribute for a raw event kind.
fn raw_event_attribute(kind: RawEventKind, name: &str) -> anyhow::Result<RawEventAttrKind> {
    RawEventAttrKind::from_kind_and_attr_name(&kind, name)
}

/// A value read from a raw event body, in the form its comparison takes.
pub(super) enum AttrValue<'a> {
    Addr(IpAddr),
    Bool(bool),
    SInt(i64),
    UInt(u64),
    String(&'a str),
    VecAddr(Cow<'a, [IpAddr]>),
    VecBool(Cow<'a, [bool]>),
    VecSInt(Cow<'a, [i64]>),
    VecUInt(Cow<'a, [u64]>),
    VecString(Cow<'a, [String]>),
    VecRaw(&'a [u8]),
    VecRawList(Cow<'a, [&'a [u8]]>),
}

/// Formats a DCE/RPC UUID, stored in its wire byte order, as canonical text.
fn format_dce_uuid(value: u128) -> String {
    let b = value.to_be_bytes();

    let g1 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let g2 = u16::from_le_bytes([b[4], b[5]]);
    let g3 = u16::from_le_bytes([b[6], b[7]]);

    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g1, g2, g3, b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// Returns the context IDs, or the operation numbers, of DCE/RPC request
/// entries; `None` when there is no entry or one is malformed.
fn collect_request_part(request: &[String], want_context_id: bool) -> Option<Vec<u64>> {
    if request.is_empty() {
        return None;
    }

    request
        .iter()
        .map(|entry| {
            let (context_id, opnum) = entry.split_once(REQUEST_SEPARATOR)?;
            let target = if want_context_id { context_id } else { opnum };
            target.parse::<u64>().ok()
        })
        .collect::<Option<Vec<_>>>()
}

/// Returns the values `f` reads from each of `items`, or `None` when there
/// is no item.
fn non_empty<T, U>(items: &[T], f: impl FnMut(&T) -> U) -> Option<Vec<U>> {
    if items.is_empty() {
        None
    } else {
        Some(items.iter().map(f).collect())
    }
}

/// Returns `values` widened to `u64`.
fn widened<T: Copy + Into<u64>>(values: &[T]) -> Cow<'static, [u64]> {
    Cow::Owned(values.iter().map(|&value| value.into()).collect())
}

/// One element of a list field of an endpoint log body, read by a triage
/// attribute as one string.
#[derive(Clone, Copy)]
pub(super) enum ListElement<'a> {
    /// An element of `WindowsEventLog.event_data`.
    EventData(&'a EventData),
    /// An element of `Journald.fields`, `Etw.properties` or `MacosEvent.fields`,
    /// or an [`AuditRecord`] field.
    LogField(&'a LogField),
    /// An element of `Auditd.records`.
    AuditRecord(&'a AuditRecord),
}

/// Returns the string a triage attribute reads for one element of a list
/// field.
///
/// The value is kept as it is, with no substitution for an empty value and
/// with tabs and newlines kept:
///
/// - an [`EventData`] is `name=value`, or `=value` when it has no name;
/// - a [`LogField`] is `name=` followed by its text, or by its bytes as
///   lowercase hex;
/// - an [`AuditRecord`] is `record_type:` followed by each of its fields as
///   a [`LogField`] is written, joined by one space.
pub(super) fn list_element_string(element: ListElement<'_>) -> String {
    match element {
        ListElement::EventData(data) => {
            format!(
                "{}={}",
                data.name.as_deref().unwrap_or_default(),
                data.value
            )
        }
        ListElement::LogField(field) => {
            let mut text = format!("{}=", field.name);
            match &field.value {
                LogValue::Text(value) => text.push_str(value),
                LogValue::Bytes(bytes) => {
                    for byte in bytes {
                        write!(text, "{byte:02x}").expect("writing to a String does not fail");
                    }
                }
            }
            text
        }
        ListElement::AuditRecord(record) => {
            let fields: Vec<String> = record
                .fields
                .iter()
                .map(|field| list_element_string(ListElement::LogField(field)))
                .collect();
            format!("{}:{}", record.record_type, fields.join(" "))
        }
    }
}

/// Returns the strings a triage attribute reads from a list field: one per
/// element, built by `element`, and none when the field is `None`.
fn list_strings<'a, T>(
    items: Option<&'a [T]>,
    element: impl Fn(&'a T) -> ListElement<'a>,
) -> AttrValue<'a> {
    AttrValue::VecString(Cow::Owned(
        items
            .unwrap_or_default()
            .iter()
            .map(|item| list_element_string(element(item)))
            .collect(),
    ))
}

/// Returns `bytes` in their order as one string of lowercase hexadecimal
/// digits without separators, empty when there is no byte.
fn hex_text<'a>(bytes: &[u8]) -> AttrValue<'a> {
    AttrValue::VecString(Cow::Owned(vec![data_encoding::HEXLOWER.encode(bytes)]))
}

/// Expands to a `match` over a network attribute enum, with the arms for the
/// connection fields and the capture origin every network body shares followed
/// by `$rest`.
macro_rules! network_attr {
    ($attr:expr, $kind:ident, $body:ident, { $($rest:tt)* }) => {
        match $attr {
            $kind::SrcAddr => AttrValue::Addr($body.orig_addr),
            $kind::SrcPort => AttrValue::UInt($body.orig_port.into()),
            $kind::DstAddr => AttrValue::Addr($body.resp_addr),
            $kind::DstPort => AttrValue::UInt($body.resp_port.into()),
            $kind::Proto => AttrValue::UInt($body.proto.into()),
            $kind::Duration => AttrValue::SInt($body.duration),
            $kind::OrigPkts => AttrValue::UInt($body.orig_pkts),
            $kind::RespPkts => AttrValue::UInt($body.resp_pkts),
            $kind::OrigL2Bytes => AttrValue::UInt($body.orig_l2_bytes),
            $kind::RespL2Bytes => AttrValue::UInt($body.resp_l2_bytes),
            $kind::InputPort => AttrValue::String(&$body.origin.input_port),
            $kind::ChannelVlan => AttrValue::UInt($body.origin.channel_vlan?.into()),
            $kind::Vlan => AttrValue::UInt($body.origin.vlan?.into()),
            $($rest)*
        }
    };
}

fn process_create_attr<'a>(
    b: &'a raw_event::ProcessCreate,
    attr: &ProcessCreateAttr,
) -> Option<AttrValue<'a>> {
    Some(match attr {
        ProcessCreateAttr::AgentName => AttrValue::String(&b.agent_name),
        ProcessCreateAttr::AgentId => AttrValue::String(&b.agent_id),
        ProcessCreateAttr::ProcessGuid => AttrValue::String(&b.process_guid),
        ProcessCreateAttr::ProcessId => AttrValue::UInt(b.process_id.into()),
        ProcessCreateAttr::Image => AttrValue::String(&b.image),
        ProcessCreateAttr::FileVersion => AttrValue::String(&b.file_version),
        ProcessCreateAttr::Description => AttrValue::String(&b.description),
        ProcessCreateAttr::Product => AttrValue::String(&b.product),
        ProcessCreateAttr::Company => AttrValue::String(&b.company),
        ProcessCreateAttr::OriginalFileName => AttrValue::String(&b.original_file_name),
        ProcessCreateAttr::CommandLine => AttrValue::String(&b.command_line),
        ProcessCreateAttr::CurrentDirectory => AttrValue::String(&b.current_directory),
        ProcessCreateAttr::User => AttrValue::String(&b.user),
        ProcessCreateAttr::LogonGuid => AttrValue::String(&b.logon_guid),
        ProcessCreateAttr::LogonId => AttrValue::UInt(b.logon_id.into()),
        ProcessCreateAttr::TerminalSessionId => AttrValue::UInt(b.terminal_session_id.into()),
        ProcessCreateAttr::IntegrityLevel => AttrValue::String(&b.integrity_level),
        ProcessCreateAttr::Hashes => AttrValue::VecString(Cow::Borrowed(&b.hashes)),
        ProcessCreateAttr::ParentProcessGuid => AttrValue::String(&b.parent_process_guid),
        ProcessCreateAttr::ParentProcessId => AttrValue::UInt(b.parent_process_id.into()),
        ProcessCreateAttr::ParentImage => AttrValue::String(&b.parent_image),
        ProcessCreateAttr::ParentCommandLine => AttrValue::String(&b.parent_command_line),
        ProcessCreateAttr::ParentUser => AttrValue::String(&b.parent_user),
        ProcessCreateAttr::LogonIdFull => AttrValue::UInt(b.logon_id_full?),
    })
}

fn file_create_time_attr<'a>(
    b: &'a raw_event::FileCreateTime,
    attr: &FileCreateTimeAttr,
) -> AttrValue<'a> {
    match attr {
        FileCreateTimeAttr::AgentName => AttrValue::String(&b.agent_name),
        FileCreateTimeAttr::AgentId => AttrValue::String(&b.agent_id),
        FileCreateTimeAttr::ProcessGuid => AttrValue::String(&b.process_guid),
        FileCreateTimeAttr::ProcessId => AttrValue::UInt(b.process_id.into()),
        FileCreateTimeAttr::Image => AttrValue::String(&b.image),
        FileCreateTimeAttr::TargetFilename => AttrValue::String(&b.target_filename),
        FileCreateTimeAttr::CreationUtcTime => AttrValue::SInt(b.creation_utc_time),
        FileCreateTimeAttr::PreviousCreationUtcTime => {
            AttrValue::SInt(b.previous_creation_utc_time)
        }
        FileCreateTimeAttr::User => AttrValue::String(&b.user),
    }
}

fn network_connect_attr<'a>(
    b: &'a raw_event::NetworkConnect,
    attr: &NetworkConnectAttr,
) -> AttrValue<'a> {
    match attr {
        NetworkConnectAttr::AgentName => AttrValue::String(&b.agent_name),
        NetworkConnectAttr::AgentId => AttrValue::String(&b.agent_id),
        NetworkConnectAttr::ProcessGuid => AttrValue::String(&b.process_guid),
        NetworkConnectAttr::ProcessId => AttrValue::UInt(b.process_id.into()),
        NetworkConnectAttr::Image => AttrValue::String(&b.image),
        NetworkConnectAttr::User => AttrValue::String(&b.user),
        NetworkConnectAttr::Protocol => AttrValue::String(&b.protocol),
        NetworkConnectAttr::Initiated => AttrValue::Bool(b.initiated),
        NetworkConnectAttr::SourceIsIpv6 => AttrValue::Bool(b.source_is_ipv6),
        NetworkConnectAttr::SourceIp => AttrValue::Addr(b.source_ip),
        NetworkConnectAttr::SourceHostname => AttrValue::String(&b.source_hostname),
        NetworkConnectAttr::SourcePort => AttrValue::UInt(b.source_port.into()),
        NetworkConnectAttr::SourcePortName => AttrValue::String(&b.source_port_name),
        NetworkConnectAttr::DestinationIsIpv6 => AttrValue::Bool(b.destination_is_ipv6),
        NetworkConnectAttr::DestinationIp => AttrValue::Addr(b.destination_ip),
        NetworkConnectAttr::DestinationHostname => AttrValue::String(&b.destination_hostname),
        NetworkConnectAttr::DestinationPort => AttrValue::UInt(b.destination_port.into()),
        NetworkConnectAttr::DestinationPortName => AttrValue::String(&b.destination_port_name),
    }
}

fn process_terminate_attr<'a>(
    b: &'a raw_event::ProcessTerminate,
    attr: &ProcessTerminateAttr,
) -> AttrValue<'a> {
    match attr {
        ProcessTerminateAttr::AgentName => AttrValue::String(&b.agent_name),
        ProcessTerminateAttr::AgentId => AttrValue::String(&b.agent_id),
        ProcessTerminateAttr::ProcessGuid => AttrValue::String(&b.process_guid),
        ProcessTerminateAttr::ProcessId => AttrValue::UInt(b.process_id.into()),
        ProcessTerminateAttr::Image => AttrValue::String(&b.image),
        ProcessTerminateAttr::User => AttrValue::String(&b.user),
    }
}

fn driver_load_attr<'a>(b: &'a raw_event::DriverLoad, attr: &DriverLoadAttr) -> AttrValue<'a> {
    match attr {
        DriverLoadAttr::AgentName => AttrValue::String(&b.agent_name),
        DriverLoadAttr::AgentId => AttrValue::String(&b.agent_id),
        DriverLoadAttr::ImageLoaded => AttrValue::String(&b.image_loaded),
        DriverLoadAttr::Hashes => AttrValue::VecString(Cow::Borrowed(&b.hashes)),
        DriverLoadAttr::Signed => AttrValue::Bool(b.signed),
        DriverLoadAttr::Signature => AttrValue::String(&b.signature),
        DriverLoadAttr::SignatureStatus => AttrValue::String(&b.signature_status),
    }
}

fn image_load_attr<'a>(b: &'a raw_event::ImageLoad, attr: &ImageLoadAttr) -> AttrValue<'a> {
    match attr {
        ImageLoadAttr::AgentName => AttrValue::String(&b.agent_name),
        ImageLoadAttr::AgentId => AttrValue::String(&b.agent_id),
        ImageLoadAttr::ProcessGuid => AttrValue::String(&b.process_guid),
        ImageLoadAttr::ProcessId => AttrValue::UInt(b.process_id.into()),
        ImageLoadAttr::Image => AttrValue::String(&b.image),
        ImageLoadAttr::ImageLoaded => AttrValue::String(&b.image_loaded),
        ImageLoadAttr::FileVersion => AttrValue::String(&b.file_version),
        ImageLoadAttr::Description => AttrValue::String(&b.description),
        ImageLoadAttr::Product => AttrValue::String(&b.product),
        ImageLoadAttr::Company => AttrValue::String(&b.company),
        ImageLoadAttr::OriginalFileName => AttrValue::String(&b.original_file_name),
        ImageLoadAttr::Hashes => AttrValue::VecString(Cow::Borrowed(&b.hashes)),
        ImageLoadAttr::Signed => AttrValue::Bool(b.signed),
        ImageLoadAttr::Signature => AttrValue::String(&b.signature),
        ImageLoadAttr::SignatureStatus => AttrValue::String(&b.signature_status),
        ImageLoadAttr::User => AttrValue::String(&b.user),
    }
}

fn create_remote_thread_attr<'a>(
    b: &'a raw_event::CreateRemoteThread,
    attr: &CreateRemoteThreadAttr,
) -> AttrValue<'a> {
    match attr {
        CreateRemoteThreadAttr::AgentName => AttrValue::String(&b.agent_name),
        CreateRemoteThreadAttr::AgentId => AttrValue::String(&b.agent_id),
        CreateRemoteThreadAttr::SourceProcessGuid => AttrValue::String(&b.source_process_guid),
        CreateRemoteThreadAttr::SourceProcessId => AttrValue::UInt(b.source_process_id.into()),
        CreateRemoteThreadAttr::SourceImage => AttrValue::String(&b.source_image),
        CreateRemoteThreadAttr::TargetProcessGuid => AttrValue::String(&b.target_process_guid),
        CreateRemoteThreadAttr::TargetProcessId => AttrValue::UInt(b.target_process_id.into()),
        CreateRemoteThreadAttr::TargetImage => AttrValue::String(&b.target_image),
        CreateRemoteThreadAttr::NewThreadId => AttrValue::UInt(b.new_thread_id.into()),
        CreateRemoteThreadAttr::StartAddress => AttrValue::String(&b.start_address),
        CreateRemoteThreadAttr::StartModule => AttrValue::String(&b.start_module),
        CreateRemoteThreadAttr::StartFunction => AttrValue::String(&b.start_function),
        CreateRemoteThreadAttr::SourceUser => AttrValue::String(&b.source_user),
        CreateRemoteThreadAttr::TargetUser => AttrValue::String(&b.target_user),
    }
}

fn raw_access_read_attr<'a>(
    b: &'a raw_event::RawAccessRead,
    attr: &RawAccessReadAttr,
) -> AttrValue<'a> {
    match attr {
        RawAccessReadAttr::AgentName => AttrValue::String(&b.agent_name),
        RawAccessReadAttr::AgentId => AttrValue::String(&b.agent_id),
        RawAccessReadAttr::ProcessGuid => AttrValue::String(&b.process_guid),
        RawAccessReadAttr::ProcessId => AttrValue::UInt(b.process_id.into()),
        RawAccessReadAttr::Image => AttrValue::String(&b.image),
        RawAccessReadAttr::Device => AttrValue::String(&b.device),
        RawAccessReadAttr::User => AttrValue::String(&b.user),
    }
}

fn process_access_attr<'a>(
    b: &'a raw_event::ProcessAccess,
    attr: &ProcessAccessAttr,
) -> AttrValue<'a> {
    match attr {
        ProcessAccessAttr::AgentName => AttrValue::String(&b.agent_name),
        ProcessAccessAttr::AgentId => AttrValue::String(&b.agent_id),
        ProcessAccessAttr::SourceProcessGuid => AttrValue::String(&b.source_process_guid),
        ProcessAccessAttr::SourceProcessId => AttrValue::UInt(b.source_process_id.into()),
        ProcessAccessAttr::SourceThreadId => AttrValue::UInt(b.source_thread_id.into()),
        ProcessAccessAttr::SourceImage => AttrValue::String(&b.source_image),
        ProcessAccessAttr::TargetProcessGuid => AttrValue::String(&b.target_process_guid),
        ProcessAccessAttr::TargetProcessId => AttrValue::UInt(b.target_process_id.into()),
        ProcessAccessAttr::TargetImage => AttrValue::String(&b.target_image),
        ProcessAccessAttr::GrantedAccess => AttrValue::UInt(b.granted_access),
        ProcessAccessAttr::CallTrace => AttrValue::String(&b.call_trace),
        ProcessAccessAttr::SourceUser => AttrValue::String(&b.source_user),
        ProcessAccessAttr::TargetUser => AttrValue::String(&b.target_user),
    }
}

fn file_create_attr<'a>(b: &'a raw_event::FileCreate, attr: &FileCreateAttr) -> AttrValue<'a> {
    match attr {
        FileCreateAttr::AgentName => AttrValue::String(&b.agent_name),
        FileCreateAttr::AgentId => AttrValue::String(&b.agent_id),
        FileCreateAttr::ProcessGuid => AttrValue::String(&b.process_guid),
        FileCreateAttr::ProcessId => AttrValue::UInt(b.process_id.into()),
        FileCreateAttr::Image => AttrValue::String(&b.image),
        FileCreateAttr::TargetFilename => AttrValue::String(&b.target_filename),
        FileCreateAttr::CreationUtcTime => AttrValue::SInt(b.creation_utc_time),
        FileCreateAttr::User => AttrValue::String(&b.user),
    }
}

fn registry_object_add_del_attr<'a>(
    b: &'a raw_event::RegistryObjectAddDel,
    attr: &RegistryObjectAddDelAttr,
) -> AttrValue<'a> {
    match attr {
        RegistryObjectAddDelAttr::AgentName => AttrValue::String(&b.agent_name),
        RegistryObjectAddDelAttr::AgentId => AttrValue::String(&b.agent_id),
        RegistryObjectAddDelAttr::EventType => AttrValue::String(&b.event_type),
        RegistryObjectAddDelAttr::ProcessGuid => AttrValue::String(&b.process_guid),
        RegistryObjectAddDelAttr::ProcessId => AttrValue::UInt(b.process_id.into()),
        RegistryObjectAddDelAttr::Image => AttrValue::String(&b.image),
        RegistryObjectAddDelAttr::TargetObject => AttrValue::String(&b.target_object),
        RegistryObjectAddDelAttr::User => AttrValue::String(&b.user),
    }
}

fn registry_value_set_attr<'a>(
    b: &'a raw_event::RegistryValueSet,
    attr: &RegistryValueSetAttr,
) -> AttrValue<'a> {
    match attr {
        RegistryValueSetAttr::AgentName => AttrValue::String(&b.agent_name),
        RegistryValueSetAttr::AgentId => AttrValue::String(&b.agent_id),
        RegistryValueSetAttr::EventType => AttrValue::String(&b.event_type),
        RegistryValueSetAttr::ProcessGuid => AttrValue::String(&b.process_guid),
        RegistryValueSetAttr::ProcessId => AttrValue::UInt(b.process_id.into()),
        RegistryValueSetAttr::Image => AttrValue::String(&b.image),
        RegistryValueSetAttr::TargetObject => AttrValue::String(&b.target_object),
        RegistryValueSetAttr::Details => AttrValue::String(&b.details),
        RegistryValueSetAttr::User => AttrValue::String(&b.user),
    }
}

fn registry_key_rename_attr<'a>(
    b: &'a raw_event::RegistryKeyRename,
    attr: &RegistryKeyRenameAttr,
) -> AttrValue<'a> {
    match attr {
        RegistryKeyRenameAttr::AgentName => AttrValue::String(&b.agent_name),
        RegistryKeyRenameAttr::AgentId => AttrValue::String(&b.agent_id),
        RegistryKeyRenameAttr::EventType => AttrValue::String(&b.event_type),
        RegistryKeyRenameAttr::ProcessGuid => AttrValue::String(&b.process_guid),
        RegistryKeyRenameAttr::ProcessId => AttrValue::UInt(b.process_id.into()),
        RegistryKeyRenameAttr::Image => AttrValue::String(&b.image),
        RegistryKeyRenameAttr::TargetObject => AttrValue::String(&b.target_object),
        RegistryKeyRenameAttr::NewName => AttrValue::String(&b.new_name),
        RegistryKeyRenameAttr::User => AttrValue::String(&b.user),
    }
}

fn file_create_stream_hash_attr<'a>(
    b: &'a raw_event::FileCreateStreamHash,
    attr: &FileCreateStreamHashAttr,
) -> AttrValue<'a> {
    match attr {
        FileCreateStreamHashAttr::AgentName => AttrValue::String(&b.agent_name),
        FileCreateStreamHashAttr::AgentId => AttrValue::String(&b.agent_id),
        FileCreateStreamHashAttr::ProcessGuid => AttrValue::String(&b.process_guid),
        FileCreateStreamHashAttr::ProcessId => AttrValue::UInt(b.process_id.into()),
        FileCreateStreamHashAttr::Image => AttrValue::String(&b.image),
        FileCreateStreamHashAttr::TargetFilename => AttrValue::String(&b.target_filename),
        FileCreateStreamHashAttr::CreationUtcTime => AttrValue::SInt(b.creation_utc_time),
        FileCreateStreamHashAttr::Hash => AttrValue::VecString(Cow::Borrowed(&b.hash)),
        FileCreateStreamHashAttr::Contents => AttrValue::String(&b.contents),
        FileCreateStreamHashAttr::User => AttrValue::String(&b.user),
    }
}

fn pipe_event_attr<'a>(b: &'a raw_event::PipeEvent, attr: &PipeEventAttr) -> AttrValue<'a> {
    match attr {
        PipeEventAttr::AgentName => AttrValue::String(&b.agent_name),
        PipeEventAttr::AgentId => AttrValue::String(&b.agent_id),
        PipeEventAttr::EventType => AttrValue::String(&b.event_type),
        PipeEventAttr::ProcessGuid => AttrValue::String(&b.process_guid),
        PipeEventAttr::ProcessId => AttrValue::UInt(b.process_id.into()),
        PipeEventAttr::PipeName => AttrValue::String(&b.pipe_name),
        PipeEventAttr::Image => AttrValue::String(&b.image),
        PipeEventAttr::User => AttrValue::String(&b.user),
    }
}

fn dns_query_attr<'a>(b: &'a raw_event::DnsQuery, attr: &DnsQueryAttr) -> AttrValue<'a> {
    match attr {
        DnsQueryAttr::AgentName => AttrValue::String(&b.agent_name),
        DnsQueryAttr::AgentId => AttrValue::String(&b.agent_id),
        DnsQueryAttr::ProcessGuid => AttrValue::String(&b.process_guid),
        DnsQueryAttr::ProcessId => AttrValue::UInt(b.process_id.into()),
        DnsQueryAttr::QueryName => AttrValue::String(&b.query_name),
        DnsQueryAttr::QueryStatus => AttrValue::UInt(b.query_status.into()),
        DnsQueryAttr::QueryResults => AttrValue::VecString(Cow::Borrowed(&b.query_results)),
        DnsQueryAttr::Image => AttrValue::String(&b.image),
        DnsQueryAttr::User => AttrValue::String(&b.user),
    }
}

fn file_delete_attr<'a>(b: &'a raw_event::FileDelete, attr: &FileDeleteAttr) -> AttrValue<'a> {
    match attr {
        FileDeleteAttr::AgentName => AttrValue::String(&b.agent_name),
        FileDeleteAttr::AgentId => AttrValue::String(&b.agent_id),
        FileDeleteAttr::ProcessGuid => AttrValue::String(&b.process_guid),
        FileDeleteAttr::ProcessId => AttrValue::UInt(b.process_id.into()),
        FileDeleteAttr::User => AttrValue::String(&b.user),
        FileDeleteAttr::Image => AttrValue::String(&b.image),
        FileDeleteAttr::TargetFilename => AttrValue::String(&b.target_filename),
        FileDeleteAttr::Hashes => AttrValue::VecString(Cow::Borrowed(&b.hashes)),
        FileDeleteAttr::IsExecutable => AttrValue::Bool(b.is_executable),
        FileDeleteAttr::Archived => AttrValue::Bool(b.archived),
    }
}

fn process_tamper_attr<'a>(
    b: &'a raw_event::ProcessTamper,
    attr: &ProcessTamperAttr,
) -> AttrValue<'a> {
    match attr {
        ProcessTamperAttr::AgentName => AttrValue::String(&b.agent_name),
        ProcessTamperAttr::AgentId => AttrValue::String(&b.agent_id),
        ProcessTamperAttr::ProcessGuid => AttrValue::String(&b.process_guid),
        ProcessTamperAttr::ProcessId => AttrValue::UInt(b.process_id.into()),
        ProcessTamperAttr::Image => AttrValue::String(&b.image),
        ProcessTamperAttr::TamperType => AttrValue::String(&b.tamper_type),
        ProcessTamperAttr::User => AttrValue::String(&b.user),
    }
}

fn file_delete_detected_attr<'a>(
    b: &'a raw_event::FileDeleteDetected,
    attr: &FileDeleteDetectedAttr,
) -> AttrValue<'a> {
    match attr {
        FileDeleteDetectedAttr::AgentName => AttrValue::String(&b.agent_name),
        FileDeleteDetectedAttr::AgentId => AttrValue::String(&b.agent_id),
        FileDeleteDetectedAttr::ProcessGuid => AttrValue::String(&b.process_guid),
        FileDeleteDetectedAttr::ProcessId => AttrValue::UInt(b.process_id.into()),
        FileDeleteDetectedAttr::User => AttrValue::String(&b.user),
        FileDeleteDetectedAttr::Image => AttrValue::String(&b.image),
        FileDeleteDetectedAttr::TargetFilename => AttrValue::String(&b.target_filename),
        FileDeleteDetectedAttr::Hashes => AttrValue::VecString(Cow::Borrowed(&b.hashes)),
        FileDeleteDetectedAttr::IsExecutable => AttrValue::Bool(b.is_executable),
    }
}

fn sysmon_service_state_change_attr<'a>(
    b: &'a raw_event::SysmonServiceStateChange,
    attr: &SysmonServiceStateChangeAttr,
) -> AttrValue<'a> {
    match attr {
        SysmonServiceStateChangeAttr::AgentName => AttrValue::String(&b.agent_name),
        SysmonServiceStateChangeAttr::AgentId => AttrValue::String(&b.agent_id),
        SysmonServiceStateChangeAttr::State => AttrValue::String(&b.state),
        SysmonServiceStateChangeAttr::Version => AttrValue::String(&b.version),
        SysmonServiceStateChangeAttr::SchemaVersion => AttrValue::String(&b.schema_version),
    }
}

fn sysmon_config_change_attr<'a>(
    b: &'a raw_event::SysmonConfigChange,
    attr: &SysmonConfigChangeAttr,
) -> AttrValue<'a> {
    match attr {
        SysmonConfigChangeAttr::AgentName => AttrValue::String(&b.agent_name),
        SysmonConfigChangeAttr::AgentId => AttrValue::String(&b.agent_id),
        SysmonConfigChangeAttr::Configuration => AttrValue::String(&b.configuration),
        SysmonConfigChangeAttr::ConfigurationFileHash => {
            AttrValue::String(&b.configuration_file_hash)
        }
    }
}

fn sysmon_error_attr<'a>(b: &'a raw_event::SysmonError, attr: &SysmonErrorAttr) -> AttrValue<'a> {
    match attr {
        SysmonErrorAttr::AgentName => AttrValue::String(&b.agent_name),
        SysmonErrorAttr::AgentId => AttrValue::String(&b.agent_id),
        SysmonErrorAttr::Id => AttrValue::String(&b.id),
        SysmonErrorAttr::Description => AttrValue::String(&b.description),
    }
}

fn windows_event_log_attr<'a>(
    b: &'a raw_event::WindowsEventLog,
    attr: &WindowsEventLogAttr,
) -> Option<AttrValue<'a>> {
    Some(match attr {
        WindowsEventLogAttr::Channel => AttrValue::String(b.channel.as_deref()?),
        WindowsEventLogAttr::Provider => AttrValue::String(b.provider.as_deref()?),
        WindowsEventLogAttr::EventId => AttrValue::UInt(b.event_id?.into()),
        WindowsEventLogAttr::Version => AttrValue::UInt(b.version?.into()),
        WindowsEventLogAttr::Level => AttrValue::UInt(b.level?.into()),
        WindowsEventLogAttr::Task => AttrValue::UInt(b.task?.into()),
        WindowsEventLogAttr::Opcode => AttrValue::UInt(b.opcode?.into()),
        WindowsEventLogAttr::Keywords => AttrValue::UInt(b.keywords?),
        WindowsEventLogAttr::RecordId => AttrValue::UInt(b.record_id?),
        WindowsEventLogAttr::Computer => AttrValue::String(b.computer.as_deref()?),
        WindowsEventLogAttr::UserSid => AttrValue::String(b.user_sid.as_deref()?),
        WindowsEventLogAttr::EventData => {
            list_strings(b.event_data.as_deref(), ListElement::EventData)
        }
        WindowsEventLogAttr::UserDataXml => AttrValue::String(b.user_data_xml.as_deref()?),
    })
}

fn journald_attr<'a>(b: &'a raw_event::Journald, attr: &JournaldAttr) -> AttrValue<'a> {
    match attr {
        JournaldAttr::Fields => list_strings(b.fields.as_deref(), ListElement::LogField),
    }
}

fn auditd_attr<'a>(b: &'a raw_event::Auditd, attr: &AuditdAttr) -> Option<AttrValue<'a>> {
    Some(match attr {
        AuditdAttr::Serial => AttrValue::UInt(b.serial?),
        AuditdAttr::Records => list_strings(b.records.as_deref(), ListElement::AuditRecord),
    })
}

fn amsi_attr<'a>(b: &'a raw_event::Amsi, attr: &AmsiAttr) -> Option<AttrValue<'a>> {
    Some(match attr {
        AmsiAttr::AppName => AttrValue::String(&b.app_name),
        AmsiAttr::AppFamily => AttrValue::String(&b.app_family),
        AmsiAttr::ContentName => AttrValue::String(b.content_name.as_deref()?),
        AmsiAttr::Session => AttrValue::UInt(b.session?),
        AmsiAttr::ProcessId => AttrValue::UInt(b.process_id?.into()),
        AmsiAttr::ProcessStartTime => AttrValue::SInt(b.process_start_time?),
        AmsiAttr::ProcessImage => AttrValue::String(b.process_image.as_deref()?),
        AmsiAttr::UserSid => AttrValue::String(b.user_sid.as_deref()?),
        AmsiAttr::ContentState => AttrValue::String(&b.content_state),
        AmsiAttr::ContentText => AttrValue::String(b.content_text.as_deref()?),
        AmsiAttr::ContentBytes => hex_text(b.content_bytes.as_deref()?),
        AmsiAttr::OriginalSize => AttrValue::UInt(b.original_size),
        AmsiAttr::Truncated => AttrValue::Bool(b.truncated),
        AmsiAttr::ContentSha256 => AttrValue::String(&b.content_sha256),
        AmsiAttr::StoredSha256 => AttrValue::String(b.stored_sha256.as_deref()?),
        AmsiAttr::SuppressedCount => AttrValue::UInt(b.suppressed_count?),
        AmsiAttr::ProviderDropped => AttrValue::UInt(b.provider_dropped),
    })
}

fn macos_process_exec_attr<'a>(
    b: &'a raw_event::MacosProcessExec,
    attr: &MacosProcessExecAttr,
) -> Option<AttrValue<'a>> {
    Some(match attr {
        MacosProcessExecAttr::Action => AttrValue::String(&b.action),
        MacosProcessExecAttr::ProcessId => AttrValue::UInt(b.process_id?.into()),
        MacosProcessExecAttr::Image => AttrValue::String(b.image.as_deref()?),
        MacosProcessExecAttr::SigningId => AttrValue::String(b.signing_id.as_deref()?),
        MacosProcessExecAttr::TeamId => AttrValue::String(b.team_id.as_deref()?),
        MacosProcessExecAttr::PlatformBinary => AttrValue::Bool(b.platform_binary?),
        MacosProcessExecAttr::UserId => AttrValue::UInt(b.user_id?.into()),
        MacosProcessExecAttr::User => AttrValue::String(b.user.as_deref()?),
        MacosProcessExecAttr::CommandLine => AttrValue::String(b.command_line.as_deref()?),
        MacosProcessExecAttr::Args => AttrValue::VecString(Cow::Borrowed(&b.args)),
        MacosProcessExecAttr::ArgsTruncated => AttrValue::Bool(b.args_truncated?),
        MacosProcessExecAttr::CurrentDirectory => {
            AttrValue::String(b.current_directory.as_deref()?)
        }
        MacosProcessExecAttr::ScriptPath => AttrValue::String(b.script_path.as_deref()?),
        MacosProcessExecAttr::Tty => AttrValue::String(b.tty.as_deref()?),
        MacosProcessExecAttr::Cdhash => AttrValue::String(b.cdhash.as_deref()?),
        MacosProcessExecAttr::Sha256 => AttrValue::String(b.sha256.as_deref()?),
        MacosProcessExecAttr::Quarantined => AttrValue::Bool(b.quarantined?),
        MacosProcessExecAttr::PreviousProcessKey => hex_text(b.previous_process_key.as_deref()?),
        MacosProcessExecAttr::ParentProcessKey => hex_text(b.parent_process_key.as_deref()?),
        MacosProcessExecAttr::ParentProcessId => AttrValue::UInt(b.parent_process_id?.into()),
        MacosProcessExecAttr::ParentImage => AttrValue::String(b.parent_image.as_deref()?),
        MacosProcessExecAttr::ParentCommandLine => {
            AttrValue::String(b.parent_command_line.as_deref()?)
        }
        MacosProcessExecAttr::ResponsibleProcessKey => {
            hex_text(b.responsible_process_key.as_deref()?)
        }
        MacosProcessExecAttr::ResponsibleImage => {
            AttrValue::String(b.responsible_image.as_deref()?)
        }
    })
}

fn macos_process_exit_attr<'a>(
    b: &'a raw_event::MacosProcessExit,
    attr: &MacosProcessExitAttr,
) -> Option<AttrValue<'a>> {
    Some(match attr {
        MacosProcessExitAttr::Action => AttrValue::String(&b.action),
        MacosProcessExitAttr::ProcessId => AttrValue::UInt(b.process_id?.into()),
        MacosProcessExitAttr::Image => AttrValue::String(b.image.as_deref()?),
        MacosProcessExitAttr::SigningId => AttrValue::String(b.signing_id.as_deref()?),
        MacosProcessExitAttr::TeamId => AttrValue::String(b.team_id.as_deref()?),
        MacosProcessExitAttr::PlatformBinary => AttrValue::Bool(b.platform_binary?),
        MacosProcessExitAttr::UserId => AttrValue::UInt(b.user_id?.into()),
        MacosProcessExitAttr::User => AttrValue::String(b.user.as_deref()?),
        MacosProcessExitAttr::ExitCode => AttrValue::SInt(b.exit_code?.into()),
        MacosProcessExitAttr::Signal => AttrValue::SInt(b.signal?.into()),
    })
}

fn macos_file_attr<'a>(b: &'a raw_event::MacosFile, attr: &MacosFileAttr) -> Option<AttrValue<'a>> {
    Some(match attr {
        MacosFileAttr::Action => AttrValue::String(&b.action),
        MacosFileAttr::ProcessId => AttrValue::UInt(b.process_id?.into()),
        MacosFileAttr::Image => AttrValue::String(b.image.as_deref()?),
        MacosFileAttr::SigningId => AttrValue::String(b.signing_id.as_deref()?),
        MacosFileAttr::TeamId => AttrValue::String(b.team_id.as_deref()?),
        MacosFileAttr::PlatformBinary => AttrValue::Bool(b.platform_binary?),
        MacosFileAttr::UserId => AttrValue::UInt(b.user_id?.into()),
        MacosFileAttr::User => AttrValue::String(b.user.as_deref()?),
        MacosFileAttr::TargetFilename => AttrValue::String(b.target_filename.as_deref()?),
        MacosFileAttr::PreviousFilename => AttrValue::String(b.previous_filename.as_deref()?),
    })
}

fn macos_network_attr<'a>(
    b: &'a raw_event::MacosNetwork,
    attr: &MacosNetworkAttr,
) -> Option<AttrValue<'a>> {
    Some(match attr {
        MacosNetworkAttr::Action => AttrValue::String(&b.action),
        MacosNetworkAttr::FlowId => AttrValue::VecString(Cow::Owned(vec![b.flow_id.to_string()])),
        MacosNetworkAttr::ProcessId => AttrValue::UInt(b.process_id?.into()),
        MacosNetworkAttr::Image => AttrValue::String(b.image.as_deref()?),
        MacosNetworkAttr::SigningId => AttrValue::String(b.signing_id.as_deref()?),
        MacosNetworkAttr::TeamId => AttrValue::String(b.team_id.as_deref()?),
        MacosNetworkAttr::PlatformBinary => AttrValue::Bool(b.platform_binary?),
        MacosNetworkAttr::UserId => AttrValue::UInt(b.user_id?.into()),
        MacosNetworkAttr::User => AttrValue::String(b.user.as_deref()?),
        MacosNetworkAttr::ViaProcessId => AttrValue::UInt(b.via_process_id?.into()),
        MacosNetworkAttr::ViaImage => AttrValue::String(b.via_image.as_deref()?),
        MacosNetworkAttr::Protocol => AttrValue::UInt(b.protocol?.into()),
        MacosNetworkAttr::Initiated => AttrValue::Bool(b.initiated?),
        MacosNetworkAttr::LocalIp => AttrValue::Addr(b.local_ip?),
        MacosNetworkAttr::LocalPort => AttrValue::UInt(b.local_port?.into()),
        MacosNetworkAttr::RemoteIp => AttrValue::Addr(b.remote_ip?),
        MacosNetworkAttr::RemotePort => AttrValue::UInt(b.remote_port?.into()),
        MacosNetworkAttr::RemoteHostname => AttrValue::String(b.remote_hostname.as_deref()?),
        MacosNetworkAttr::DnsQuery => AttrValue::String(b.dns_query.as_deref()?),
        MacosNetworkAttr::DnsCount => AttrValue::UInt(b.dns_count?.into()),
        MacosNetworkAttr::EndedAt => AttrValue::SInt(b.ended_at?),
        MacosNetworkAttr::BytesIn => AttrValue::UInt(b.bytes_in?),
        MacosNetworkAttr::BytesOut => AttrValue::UInt(b.bytes_out?),
    })
}

fn macos_event_attr<'a>(
    b: &'a raw_event::MacosEvent,
    attr: &MacosEventAttr,
) -> Option<AttrValue<'a>> {
    Some(match attr {
        MacosEventAttr::SentaKind => AttrValue::UInt(b.senta_kind.into()),
        MacosEventAttr::Event => AttrValue::String(&b.event),
        MacosEventAttr::ProcessId => AttrValue::UInt(b.process_id?.into()),
        MacosEventAttr::Image => AttrValue::String(b.image.as_deref()?),
        MacosEventAttr::SigningId => AttrValue::String(b.signing_id.as_deref()?),
        MacosEventAttr::TeamId => AttrValue::String(b.team_id.as_deref()?),
        MacosEventAttr::PlatformBinary => AttrValue::Bool(b.platform_binary?),
        MacosEventAttr::UserId => AttrValue::UInt(b.user_id?.into()),
        MacosEventAttr::User => AttrValue::String(b.user.as_deref()?),
        MacosEventAttr::SubmitterImage => AttrValue::String(b.submitter_image.as_deref()?),
        MacosEventAttr::Fields => list_strings(Some(&b.fields), ListElement::LogField),
    })
}

/// Reads the attribute `attr` from `body`.
///
/// Returns `None` when `attr` belongs to another kind than `body`, for
/// the list attributes that read no value from an empty list, and for an
/// optional scalar field that is `None`. A list field of an endpoint log
/// body (`WindowsEventLog.event_data`, `Journald.fields`, `Etw.properties`,
/// `Auditd.records`, `MacosEvent.fields`) reads as one string per element,
/// built by [`list_element_string`], and as an empty list when it is empty or
/// `None`. `MacosProcessExec.args` reads as its arguments, and as an empty
/// list when it is empty.
/// No attribute reads a body's host header.
///
/// Every kind and every attribute has its own arm, with no wildcard, so
/// that an attribute added to attrievent fails to compile here until it is
/// handled.
#[allow(clippy::too_many_lines)]
pub(super) fn attr_value(body: &RawEventBody, attr: RawEventAttrKind) -> Option<AttrValue<'_>> {
    let value = match attr {
        RawEventAttrKind::EndpointVerdict(attr) => {
            let RawEventBody::EndpointVerdict(b) = body else {
                return None;
            };
            match attr {
                EndpointVerdictAttr::VerdictId => {
                    AttrValue::VecString(Cow::Owned(vec![b.verdict_id.to_string()]))
                }
                EndpointVerdictAttr::Reason => {
                    AttrValue::VecString(Cow::Owned(vec![b.reason.to_string()]))
                }
                EndpointVerdictAttr::Action => {
                    AttrValue::VecString(Cow::Owned(vec![b.action.as_ref()?.to_string()]))
                }
                EndpointVerdictAttr::PackSha256 => AttrValue::String(&b.pack_sha256),
                EndpointVerdictAttr::PackVersion => AttrValue::UInt(b.pack_version),
                EndpointVerdictAttr::HogRevision => AttrValue::UInt(b.hog_revision),
                EndpointVerdictAttr::MatchedKind => AttrValue::UInt(b.matched_kind?.into()),
                EndpointVerdictAttr::EventRecordId => AttrValue::UInt(b.event_record_id?),
                EndpointVerdictAttr::RuleSource => AttrValue::String(&b.rule.as_ref()?.source),
                EndpointVerdictAttr::RuleId => AttrValue::String(&b.rule.as_ref()?.source_rule_id),
                EndpointVerdictAttr::RuleVersion => {
                    AttrValue::String(&b.rule.as_ref()?.source_version)
                }
                EndpointVerdictAttr::RuleTitle => AttrValue::String(&b.rule.as_ref()?.title),
                EndpointVerdictAttr::RuleSeverity => AttrValue::String(&b.rule.as_ref()?.severity),
                EndpointVerdictAttr::RuleAuthor => {
                    AttrValue::String(b.rule.as_ref()?.author.as_deref()?)
                }
                EndpointVerdictAttr::RuleLicense => {
                    AttrValue::String(b.rule.as_ref()?.license.as_deref()?)
                }
                EndpointVerdictAttr::RuleTechniques => {
                    AttrValue::VecString(Cow::Borrowed(&b.rule.as_ref()?.techniques))
                }
                EndpointVerdictAttr::RuleTactics => {
                    AttrValue::VecString(Cow::Borrowed(&b.rule.as_ref()?.tactics))
                }
                EndpointVerdictAttr::MatchedFields => {
                    AttrValue::VecString(Cow::Borrowed(&b.matched_fields))
                }
                EndpointVerdictAttr::ValueTruncated => AttrValue::Bool(b.value_truncated?),
                EndpointVerdictAttr::RecordTruncated => AttrValue::Bool(b.record_truncated?),
                EndpointVerdictAttr::DedupKey => AttrValue::VecRaw(b.dedup_key.as_deref()?),
                EndpointVerdictAttr::ProcessGuid => AttrValue::String(b.process_guid.as_deref()?),
                EndpointVerdictAttr::ParentProcessGuid => {
                    AttrValue::String(b.parent_process_guid.as_deref()?)
                }
                EndpointVerdictAttr::Image => AttrValue::String(b.image.as_deref()?),
                EndpointVerdictAttr::TargetFilename => {
                    AttrValue::String(b.target_filename.as_deref()?)
                }
                EndpointVerdictAttr::Sha256 => AttrValue::String(b.sha256.as_deref()?),
                EndpointVerdictAttr::Record(attr) => {
                    return match attr {
                        EndpointVerdictRecordAttr::ProcessCreate(attr) => {
                            let EndpointVerdictRecord::ProcessCreate(record) = b.record.as_ref()?
                            else {
                                return None;
                            };
                            process_create_attr(record, &attr)
                        }
                        EndpointVerdictRecordAttr::FileCreateTime(attr) => {
                            let EndpointVerdictRecord::FileCreateTime(record) =
                                b.record.as_ref()?
                            else {
                                return None;
                            };
                            Some(file_create_time_attr(record, &attr))
                        }
                        EndpointVerdictRecordAttr::NetworkConnect(attr) => {
                            let EndpointVerdictRecord::NetworkConnect(record) =
                                b.record.as_ref()?
                            else {
                                return None;
                            };
                            Some(network_connect_attr(record, &attr))
                        }
                        EndpointVerdictRecordAttr::ProcessTerminate(attr) => {
                            let EndpointVerdictRecord::ProcessTerminate(record) =
                                b.record.as_ref()?
                            else {
                                return None;
                            };
                            Some(process_terminate_attr(record, &attr))
                        }
                        EndpointVerdictRecordAttr::DriverLoad(attr) => {
                            let EndpointVerdictRecord::DriverLoad(record) = b.record.as_ref()?
                            else {
                                return None;
                            };
                            Some(driver_load_attr(record, &attr))
                        }
                        EndpointVerdictRecordAttr::ImageLoad(attr) => {
                            let EndpointVerdictRecord::ImageLoad(record) = b.record.as_ref()?
                            else {
                                return None;
                            };
                            Some(image_load_attr(record, &attr))
                        }
                        EndpointVerdictRecordAttr::CreateRemoteThread(attr) => {
                            let EndpointVerdictRecord::CreateRemoteThread(record) =
                                b.record.as_ref()?
                            else {
                                return None;
                            };
                            Some(create_remote_thread_attr(record, &attr))
                        }
                        EndpointVerdictRecordAttr::RawAccessRead(attr) => {
                            let EndpointVerdictRecord::RawAccessRead(record) = b.record.as_ref()?
                            else {
                                return None;
                            };
                            Some(raw_access_read_attr(record, &attr))
                        }
                        EndpointVerdictRecordAttr::ProcessAccess(attr) => {
                            let EndpointVerdictRecord::ProcessAccess(record) = b.record.as_ref()?
                            else {
                                return None;
                            };
                            Some(process_access_attr(record, &attr))
                        }
                        EndpointVerdictRecordAttr::FileCreate(attr) => {
                            let EndpointVerdictRecord::FileCreate(record) = b.record.as_ref()?
                            else {
                                return None;
                            };
                            Some(file_create_attr(record, &attr))
                        }
                        EndpointVerdictRecordAttr::RegistryObjectAddDel(attr) => {
                            let EndpointVerdictRecord::RegistryObjectAddDel(record) =
                                b.record.as_ref()?
                            else {
                                return None;
                            };
                            Some(registry_object_add_del_attr(record, &attr))
                        }
                        EndpointVerdictRecordAttr::RegistryValueSet(attr) => {
                            let EndpointVerdictRecord::RegistryValueSet(record) =
                                b.record.as_ref()?
                            else {
                                return None;
                            };
                            Some(registry_value_set_attr(record, &attr))
                        }
                        EndpointVerdictRecordAttr::RegistryKeyRename(attr) => {
                            let EndpointVerdictRecord::RegistryKeyRename(record) =
                                b.record.as_ref()?
                            else {
                                return None;
                            };
                            Some(registry_key_rename_attr(record, &attr))
                        }
                        EndpointVerdictRecordAttr::FileCreateStreamHash(attr) => {
                            let EndpointVerdictRecord::FileCreateStreamHash(record) =
                                b.record.as_ref()?
                            else {
                                return None;
                            };
                            Some(file_create_stream_hash_attr(record, &attr))
                        }
                        EndpointVerdictRecordAttr::PipeEvent(attr) => {
                            let EndpointVerdictRecord::PipeEvent(record) = b.record.as_ref()?
                            else {
                                return None;
                            };
                            Some(pipe_event_attr(record, &attr))
                        }
                        EndpointVerdictRecordAttr::DnsQuery(attr) => {
                            let EndpointVerdictRecord::DnsQuery(record) = b.record.as_ref()? else {
                                return None;
                            };
                            Some(dns_query_attr(record, &attr))
                        }
                        EndpointVerdictRecordAttr::FileDelete(attr) => {
                            let EndpointVerdictRecord::FileDelete(record) = b.record.as_ref()?
                            else {
                                return None;
                            };
                            Some(file_delete_attr(record, &attr))
                        }
                        EndpointVerdictRecordAttr::ProcessTamper(attr) => {
                            let EndpointVerdictRecord::ProcessTamper(record) = b.record.as_ref()?
                            else {
                                return None;
                            };
                            Some(process_tamper_attr(record, &attr))
                        }
                        EndpointVerdictRecordAttr::FileDeleteDetected(attr) => {
                            let EndpointVerdictRecord::FileDeleteDetected(record) =
                                b.record.as_ref()?
                            else {
                                return None;
                            };
                            Some(file_delete_detected_attr(record, &attr))
                        }
                        EndpointVerdictRecordAttr::SysmonServiceStateChange(attr) => {
                            let EndpointVerdictRecord::SysmonServiceStateChange(record) =
                                b.record.as_ref()?
                            else {
                                return None;
                            };
                            Some(sysmon_service_state_change_attr(record, &attr))
                        }
                        EndpointVerdictRecordAttr::SysmonConfigChange(attr) => {
                            let EndpointVerdictRecord::SysmonConfigChange(record) =
                                b.record.as_ref()?
                            else {
                                return None;
                            };
                            Some(sysmon_config_change_attr(record, &attr))
                        }
                        EndpointVerdictRecordAttr::SysmonError(attr) => {
                            let EndpointVerdictRecord::SysmonError(record) = b.record.as_ref()?
                            else {
                                return None;
                            };
                            Some(sysmon_error_attr(record, &attr))
                        }
                        EndpointVerdictRecordAttr::WindowsEventLog(attr) => {
                            let EndpointVerdictRecord::WindowsEventLog(record) =
                                b.record.as_ref()?
                            else {
                                return None;
                            };
                            windows_event_log_attr(record, &attr)
                        }
                        EndpointVerdictRecordAttr::Journald(attr) => {
                            let EndpointVerdictRecord::Journald(record) = b.record.as_ref()? else {
                                return None;
                            };
                            Some(journald_attr(record, &attr))
                        }
                        EndpointVerdictRecordAttr::Auditd(attr) => {
                            let EndpointVerdictRecord::Auditd(record) = b.record.as_ref()? else {
                                return None;
                            };
                            auditd_attr(record, &attr)
                        }
                        EndpointVerdictRecordAttr::Amsi(attr) => {
                            let EndpointVerdictRecord::Amsi(record) = b.record.as_ref()? else {
                                return None;
                            };
                            amsi_attr(record, &attr)
                        }
                    };
                }
            }
        }
        RawEventAttrKind::HostState(attr) => match attr {},
        RawEventAttrKind::Dhcpv6(attr) => match attr {},
        RawEventAttrKind::Ndp(attr) => match attr {},
        RawEventAttrKind::Arp(attr) => {
            let RawEventBody::Arp(b) = body else {
                return None;
            };
            match attr {
                ArpAttr::StartTime => AttrValue::SInt(b.start_time),
                ArpAttr::Op => AttrValue::UInt(b.op.into()),
                ArpAttr::SenderMac => AttrValue::VecRaw(&b.sender_mac),
                ArpAttr::SenderIp => AttrValue::Addr(b.sender_ip),
                ArpAttr::TargetMac => AttrValue::VecRaw(&b.target_mac),
                ArpAttr::TargetIp => AttrValue::Addr(b.target_ip),
                ArpAttr::InputPort => AttrValue::String(&b.origin.input_port),
                ArpAttr::ChannelVlan => AttrValue::UInt(b.origin.channel_vlan?.into()),
                ArpAttr::Vlan => AttrValue::UInt(b.origin.vlan?.into()),
                ArpAttr::EthSrcMac => AttrValue::VecRaw(b.eth_src_mac.as_ref()?),
                ArpAttr::EthDstMac => AttrValue::VecRaw(b.eth_dst_mac.as_ref()?),
                ArpAttr::Gratuitous => AttrValue::Bool(b.gratuitous),
            }
        }
        RawEventAttrKind::Conn(attr) => {
            let RawEventBody::Conn(b) = body else {
                return None;
            };
            network_attr!(attr, ConnAttr, b, {
                ConnAttr::ConnState => AttrValue::String(&b.conn_state),
                ConnAttr::Service => AttrValue::String(&b.service),
                ConnAttr::OrigBytes => AttrValue::UInt(b.orig_bytes),
                ConnAttr::RespBytes => AttrValue::UInt(b.resp_bytes),
                ConnAttr::Continued => AttrValue::Bool(b.continued),
                ConnAttr::OrigMissedBytes => AttrValue::UInt(b.orig_missed_bytes),
                ConnAttr::RespMissedBytes => AttrValue::UInt(b.resp_missed_bytes),
            })
        }
        RawEventAttrKind::Dns(attr) => {
            let RawEventBody::Dns(b) = body else {
                return None;
            };
            network_attr!(attr, DnsAttr, b, {
                DnsAttr::Query => AttrValue::String(&b.query),
                DnsAttr::Answer => AttrValue::VecString(Cow::Owned(b.answer_texts())),
                DnsAttr::TransId => AttrValue::UInt(b.trans_id.into()),
                DnsAttr::Rtt => AttrValue::SInt(b.rtt),
                DnsAttr::QClass => AttrValue::UInt(b.qclass.into()),
                DnsAttr::QType => AttrValue::UInt(b.qtype.into()),
                DnsAttr::RCode => AttrValue::UInt(b.rcode.into()),
                DnsAttr::AA => AttrValue::Bool(b.aa_flag),
                DnsAttr::TC => AttrValue::Bool(b.tc_flag),
                DnsAttr::RD => AttrValue::Bool(b.rd_flag),
                DnsAttr::RA => AttrValue::Bool(b.ra_flag),
                DnsAttr::Ttl => AttrValue::VecSInt(Cow::Owned(
                    b.answer_ttls().into_iter().map(i64::from).collect(),
                )),
            })
        }
        RawEventAttrKind::Http(attr) => {
            let RawEventBody::Http(b) = body else {
                return None;
            };
            network_attr!(attr, HttpAttr, b, {
                HttpAttr::Method => AttrValue::String(&b.method),
                HttpAttr::Host => AttrValue::String(&b.host),
                HttpAttr::Uri => AttrValue::String(&b.uri),
                HttpAttr::Referer => AttrValue::String(&b.referer),
                HttpAttr::Version => AttrValue::String(&b.version),
                HttpAttr::UserAgent => AttrValue::String(&b.user_agent),
                HttpAttr::RequestLen => AttrValue::UInt(u64::try_from(b.request_len).ok()?),
                HttpAttr::ResponseLen => AttrValue::UInt(u64::try_from(b.response_len).ok()?),
                HttpAttr::StatusCode => AttrValue::UInt(b.status_code.into()),
                HttpAttr::StatusMsg => AttrValue::String(&b.status_msg),
                HttpAttr::Username => AttrValue::String(&b.username),
                HttpAttr::Password => AttrValue::String(&b.password),
                HttpAttr::Cookie => AttrValue::String(&b.cookie),
                HttpAttr::ContentEncoding => AttrValue::String(&b.content_encoding),
                HttpAttr::ContentType => AttrValue::String(&b.content_type),
                HttpAttr::CacheControl => AttrValue::String(&b.cache_control),
                HttpAttr::Filenames => AttrValue::VecString(Cow::Borrowed(&b.filenames)),
                HttpAttr::MimeTypes => AttrValue::VecString(Cow::Borrowed(&b.mime_types)),
                HttpAttr::Body => AttrValue::VecRaw(&b.body),
                HttpAttr::State => AttrValue::String(&b.state),
                HttpAttr::FileSha256 => AttrValue::VecString(Cow::Borrowed(&b.file_sha256)),
                HttpAttr::OmittedFiles => AttrValue::UInt(b.omitted_files),
            })
        }
        RawEventAttrKind::Rdp(attr) => {
            let RawEventBody::Rdp(b) = body else {
                return None;
            };
            network_attr!(attr, RdpAttr, b, {
                RdpAttr::Cookie => AttrValue::String(&b.cookie),
            })
        }
        RawEventAttrKind::Smtp(attr) => {
            let RawEventBody::Smtp(b) = body else {
                return None;
            };
            network_attr!(attr, SmtpAttr, b, {
                SmtpAttr::MailFrom => AttrValue::String(&b.mailfrom),
                SmtpAttr::Date => AttrValue::String(&b.date),
                SmtpAttr::From => AttrValue::String(&b.from),
                SmtpAttr::To => AttrValue::String(&b.to),
                SmtpAttr::Subject => AttrValue::String(&b.subject),
                SmtpAttr::Agent => AttrValue::String(&b.agent),
                SmtpAttr::State => AttrValue::String(&b.state),
                SmtpAttr::MessageSha256 => AttrValue::String(&b.message_sha256),
            })
        }
        RawEventAttrKind::Ntlm(attr) => {
            let RawEventBody::Ntlm(b) = body else {
                return None;
            };
            network_attr!(attr, NtlmAttr, b, {
                NtlmAttr::Protocol => AttrValue::String(&b.protocol),
                NtlmAttr::Username => AttrValue::String(&b.username),
                NtlmAttr::Hostname => AttrValue::String(&b.hostname),
                NtlmAttr::Domainname => AttrValue::String(&b.domainname),
                NtlmAttr::Success => AttrValue::String(&b.success),
            })
        }
        RawEventAttrKind::Kerberos(attr) => {
            let RawEventBody::Kerberos(b) = body else {
                return None;
            };
            network_attr!(attr, KerberosAttr, b, {
                KerberosAttr::ClientTime => AttrValue::SInt(b.client_time),
                KerberosAttr::ServerTime => AttrValue::SInt(b.server_time),
                KerberosAttr::ErrorCode => AttrValue::UInt(b.error_code.into()),
                KerberosAttr::ClientRealm => AttrValue::String(&b.client_realm),
                KerberosAttr::CnameType => AttrValue::UInt(b.cname_type.into()),
                KerberosAttr::ClientName => AttrValue::VecString(Cow::Borrowed(&b.cname)),
                KerberosAttr::Realm => AttrValue::String(&b.realm),
                KerberosAttr::SnameType => AttrValue::UInt(b.sname_type.into()),
                KerberosAttr::ServiceName => AttrValue::VecString(Cow::Borrowed(&b.sname)),
            })
        }
        RawEventAttrKind::Ssh(attr) => {
            let RawEventBody::Ssh(b) = body else {
                return None;
            };
            network_attr!(attr, SshAttr, b, {
                SshAttr::Client => AttrValue::String(&b.client),
                SshAttr::Server => AttrValue::String(&b.server),
                SshAttr::CipherAlg => AttrValue::String(&b.cipher_alg),
                SshAttr::MacAlg => AttrValue::String(&b.mac_alg),
                SshAttr::CompressionAlg => AttrValue::String(&b.compression_alg),
                SshAttr::KexAlg => AttrValue::String(&b.kex_alg),
                SshAttr::HostKeyAlg => AttrValue::String(&b.host_key_alg),
                SshAttr::HasshAlgorithms => AttrValue::String(&b.hassh_algorithms),
                SshAttr::Hassh => AttrValue::String(&b.hassh),
                SshAttr::HasshServerAlgorithms => AttrValue::String(&b.hassh_server_algorithms),
                SshAttr::HasshServer => AttrValue::String(&b.hassh_server),
                SshAttr::ClientShka => AttrValue::String(&b.client_shka),
                SshAttr::ServerShka => AttrValue::String(&b.server_shka),
            })
        }
        RawEventAttrKind::DceRpc(attr) => {
            let RawEventBody::DceRpc(b) = body else {
                return None;
            };
            network_attr!(attr, DceRpcAttr, b, {
                DceRpcAttr::ContextId => AttrValue::VecUInt(Cow::Owned(
                    non_empty(&b.context, |c| u64::from(c.id))?,
                )),
                DceRpcAttr::AbstractSyntax => AttrValue::VecString(Cow::Owned(
                    non_empty(&b.context, |c| format_dce_uuid(c.abstract_syntax))?,
                )),
                DceRpcAttr::AbstractMajor => AttrValue::VecUInt(Cow::Owned(
                    non_empty(&b.context, |c| u64::from(c.abstract_major))?,
                )),
                DceRpcAttr::AbstractMinor => AttrValue::VecUInt(Cow::Owned(
                    non_empty(&b.context, |c| u64::from(c.abstract_minor))?,
                )),
                DceRpcAttr::TransferSyntax => AttrValue::VecString(Cow::Owned(
                    non_empty(&b.context, |c| format_dce_uuid(c.transfer_syntax))?,
                )),
                DceRpcAttr::TransferMajor => AttrValue::VecUInt(Cow::Owned(
                    non_empty(&b.context, |c| u64::from(c.transfer_major))?,
                )),
                DceRpcAttr::TransferMinor => AttrValue::VecUInt(Cow::Owned(
                    non_empty(&b.context, |c| u64::from(c.transfer_minor))?,
                )),
                DceRpcAttr::Acceptance => AttrValue::VecUInt(Cow::Owned(
                    non_empty(&b.context, |c| u64::from(c.acceptance))?,
                )),
                DceRpcAttr::Reason => AttrValue::VecUInt(Cow::Owned(
                    non_empty(&b.context, |c| u64::from(c.reason))?,
                )),
                DceRpcAttr::RequestContextId => AttrValue::VecUInt(Cow::Owned(
                    collect_request_part(&b.request, true)?,
                )),
                DceRpcAttr::RequestOpnum => AttrValue::VecUInt(Cow::Owned(
                    collect_request_part(&b.request, false)?,
                )),
                DceRpcAttr::OmittedContexts => AttrValue::UInt(b.omitted_contexts),
                DceRpcAttr::OmittedRequests => AttrValue::UInt(b.omitted_requests),
                DceRpcAttr::Pipe => AttrValue::String(&b.pipe),
                DceRpcAttr::SessionId => AttrValue::UInt(b.session_id),
                DceRpcAttr::Fid => hex_text(&b.fid),
                DceRpcAttr::ServerGuid => hex_text(&b.server_guid),
            })
        }
        RawEventAttrKind::Ftp(attr) => {
            let RawEventBody::Ftp(b) = body else {
                return None;
            };
            network_attr!(attr, FtpAttr, b, {
                FtpAttr::User => AttrValue::String(&b.user),
                FtpAttr::Password => AttrValue::String(&b.password),
                FtpAttr::Command => AttrValue::VecString(Cow::Owned(
                    non_empty(&b.commands, |c| c.command.clone())?,
                )),
                FtpAttr::ReplyCode => AttrValue::VecString(Cow::Owned(
                    non_empty(&b.commands, |c| c.reply_code.clone())?,
                )),
                FtpAttr::ReplyMsg => AttrValue::VecString(Cow::Owned(
                    non_empty(&b.commands, |c| c.reply_msg.clone())?,
                )),
                FtpAttr::DataPassive => AttrValue::VecBool(Cow::Owned(
                    non_empty(&b.commands, |c| c.data_passive)?,
                )),
                FtpAttr::DataOrigAddr => AttrValue::VecAddr(Cow::Owned(
                    non_empty(&b.commands, |c| c.data_orig_addr)?,
                )),
                FtpAttr::DataRespAddr => AttrValue::VecAddr(Cow::Owned(
                    non_empty(&b.commands, |c| c.data_resp_addr)?,
                )),
                FtpAttr::DataRespPort => AttrValue::VecUInt(Cow::Owned(
                    non_empty(&b.commands, |c| u64::from(c.data_resp_port))?,
                )),
                FtpAttr::File => AttrValue::VecString(Cow::Owned(
                    non_empty(&b.commands, |c| c.file.clone())?,
                )),
                FtpAttr::FileSize => AttrValue::VecUInt(Cow::Owned(
                    non_empty(&b.commands, |c| c.file_size)?,
                )),
                FtpAttr::FileId => AttrValue::VecString(Cow::Owned(
                    non_empty(&b.commands, |c| c.file_id.clone())?,
                )),
                FtpAttr::CommandTime => AttrValue::VecSInt(Cow::Owned(
                    non_empty(&b.commands, |c| c.time)?,
                )),
                FtpAttr::FileSha256 => AttrValue::VecString(Cow::Owned(
                    non_empty(&b.commands, |c| c.file_sha256.clone())?,
                )),
                FtpAttr::CommandUser => AttrValue::VecString(Cow::Owned(
                    non_empty(&b.commands, |c| c.user.clone())?,
                )),
                FtpAttr::Part => AttrValue::UInt(b.part.into()),
            })
        }
        RawEventAttrKind::Mqtt(attr) => {
            let RawEventBody::Mqtt(b) = body else {
                return None;
            };
            network_attr!(attr, MqttAttr, b, {
                MqttAttr::Protocol => AttrValue::String(&b.protocol),
                MqttAttr::Version => AttrValue::UInt(b.version.into()),
                MqttAttr::ClientId => AttrValue::String(&b.client_id),
                MqttAttr::ConnackReason => AttrValue::UInt(b.connack_reason.into()),
                MqttAttr::Subscribe => AttrValue::VecString(Cow::Borrowed(&b.subscribe)),
                MqttAttr::SubackReason => AttrValue::VecUInt(widened(&b.suback_reason)),
                MqttAttr::OmittedSubscriptions => AttrValue::UInt(b.omitted_subscriptions),
            })
        }
        RawEventAttrKind::Ldap(attr) => {
            let RawEventBody::Ldap(b) = body else {
                return None;
            };
            network_attr!(attr, LdapAttr, b, {
                LdapAttr::MessageId => AttrValue::UInt(b.message_id.into()),
                LdapAttr::Version => AttrValue::UInt(b.version.into()),
                LdapAttr::Opcode => AttrValue::VecString(Cow::Borrowed(&b.opcode)),
                LdapAttr::Result => AttrValue::VecString(Cow::Borrowed(&b.result)),
                LdapAttr::DiagnosticMessage => {
                    AttrValue::VecString(Cow::Borrowed(&b.diagnostic_message))
                }
                LdapAttr::Object => AttrValue::VecString(Cow::Borrowed(&b.object)),
                LdapAttr::Argument => AttrValue::VecString(Cow::Borrowed(&b.argument)),
                LdapAttr::Times => AttrValue::VecSInt(Cow::Borrowed(&b.times)),
                LdapAttr::OmittedOperations => AttrValue::UInt(b.omitted_operations),
            })
        }
        RawEventAttrKind::Tls(attr) => {
            let RawEventBody::Tls(b) = body else {
                return None;
            };
            network_attr!(attr, TlsAttr, b, {
                TlsAttr::ServerName => AttrValue::String(&b.server_name),
                // The per-kind TLS mapping this replaces read `server_name` here; the
                // attribute names the ALPN protocol, so it reads that field.
                TlsAttr::AlpnProtocol => AttrValue::String(&b.alpn_protocol),
                TlsAttr::Ja3 => AttrValue::String(&b.ja3),
                TlsAttr::Version => AttrValue::String(&b.version),
                TlsAttr::ClientCipherSuites => AttrValue::VecUInt(widened(&b.client_cipher_suites)),
                TlsAttr::ClientExtensions => AttrValue::VecUInt(widened(&b.client_extensions)),
                TlsAttr::Cipher => AttrValue::UInt(b.cipher.into()),
                TlsAttr::Extensions => AttrValue::VecUInt(widened(&b.extensions)),
                TlsAttr::Ja3s => AttrValue::String(&b.ja3s),
                TlsAttr::Serial => AttrValue::String(&b.serial),
                TlsAttr::SubjectCountry => AttrValue::String(&b.subject_country),
                TlsAttr::SubjectOrgName => AttrValue::String(&b.subject_org_name),
                TlsAttr::SubjectCommonName => AttrValue::String(&b.subject_common_name),
                TlsAttr::ValidityNotBefore => AttrValue::SInt(b.validity_not_before),
                TlsAttr::ValidityNotAfter => AttrValue::SInt(b.validity_not_after),
                TlsAttr::SubjectAltName => AttrValue::String(&b.subject_alt_name),
                TlsAttr::IssuerCountry => AttrValue::String(&b.issuer_country),
                TlsAttr::IssuerOrgName => AttrValue::String(&b.issuer_org_name),
                TlsAttr::IssuerOrgUnitName => AttrValue::String(&b.issuer_org_unit_name),
                TlsAttr::IssuerCommonName => AttrValue::String(&b.issuer_common_name),
                TlsAttr::LastAlert => AttrValue::UInt(b.last_alert.into()),
                TlsAttr::Ja4 => AttrValue::String(&b.ja4),
            })
        }
        RawEventAttrKind::Smb(attr) => {
            let RawEventBody::Smb(b) = body else {
                return None;
            };
            network_attr!(attr, SmbAttr, b, {
                SmbAttr::Command => AttrValue::UInt(b.command.into()),
                SmbAttr::Path => AttrValue::String(&b.path),
                SmbAttr::Service => AttrValue::String(&b.service),
                SmbAttr::FileName => AttrValue::String(&b.file_name),
                SmbAttr::FileSize => AttrValue::UInt(b.file_size),
                SmbAttr::ResourceType => AttrValue::UInt(b.resource_type.into()),
                SmbAttr::Fid => hex_text(&b.fid),
                SmbAttr::CreateTime => AttrValue::SInt(b.create_time),
                SmbAttr::AccessTime => AttrValue::SInt(b.access_time),
                SmbAttr::WriteTime => AttrValue::SInt(b.write_time),
                SmbAttr::ChangeTime => AttrValue::SInt(b.change_time),
                SmbAttr::Dialect => AttrValue::UInt(b.dialect.into()),
                SmbAttr::Status => AttrValue::UInt(b.status.into()),
                SmbAttr::SessionId => AttrValue::UInt(b.session_id),
                SmbAttr::TreeId => AttrValue::UInt(b.tree_id.into()),
                SmbAttr::User => AttrValue::String(&b.user),
                SmbAttr::Domain => AttrValue::String(&b.domain),
                SmbAttr::DesiredAccess => AttrValue::UInt(b.desired_access.into()),
                SmbAttr::CreateDisposition => AttrValue::UInt(b.create_disposition.into()),
                SmbAttr::CreateAction => AttrValue::UInt(b.create_action.into()),
                SmbAttr::ReadBytes => AttrValue::UInt(b.read_bytes),
                SmbAttr::WriteBytes => AttrValue::UInt(b.write_bytes),
                SmbAttr::NewFileName => AttrValue::String(&b.new_file_name),
                SmbAttr::Deleted => AttrValue::Bool(b.deleted),
                SmbAttr::Encrypted => AttrValue::Bool(b.encrypted),
                SmbAttr::Continued => AttrValue::Bool(b.continued),
                SmbAttr::PreviousSessionId => AttrValue::UInt(b.previous_session_id),
                SmbAttr::ServerGuid => hex_text(&b.server_guid),
                SmbAttr::MinWriteOffset => AttrValue::UInt(b.min_write_offset),
                SmbAttr::SetFileSize => AttrValue::UInt(b.set_file_size),
                SmbAttr::RenameReplaces => AttrValue::Bool(b.rename_replaces),
                SmbAttr::CreateOptions => AttrValue::UInt(b.create_options.into()),
                SmbAttr::FileAttributes => AttrValue::UInt(b.file_attributes.into()),
                SmbAttr::ServerFlags => AttrValue::UInt(b.server_flags.into()),
            })
        }
        RawEventAttrKind::Nfs(attr) => {
            let RawEventBody::Nfs(b) = body else {
                return None;
            };
            network_attr!(attr, NfsAttr, b, {
                NfsAttr::ReadFiles => AttrValue::VecString(Cow::Borrowed(&b.read_files)),
                NfsAttr::WriteFiles => AttrValue::VecString(Cow::Borrowed(&b.write_files)),
                NfsAttr::Part => AttrValue::UInt(b.part.into()),
            })
        }
        RawEventAttrKind::Bootp(attr) => {
            let RawEventBody::Bootp(b) = body else {
                return None;
            };
            network_attr!(attr, BootpAttr, b, {
                BootpAttr::Op => AttrValue::UInt(b.op.into()),
                BootpAttr::Htype => AttrValue::UInt(b.htype.into()),
                BootpAttr::Hops => AttrValue::UInt(b.hops.into()),
                BootpAttr::Xid => AttrValue::UInt(b.xid.into()),
                BootpAttr::CiAddr => AttrValue::Addr(b.ciaddr),
                BootpAttr::YiAddr => AttrValue::Addr(b.yiaddr),
                BootpAttr::SiAddr => AttrValue::Addr(b.siaddr),
                BootpAttr::GiAddr => AttrValue::Addr(b.giaddr),
                BootpAttr::ChAddr => AttrValue::VecRaw(&b.chaddr),
                BootpAttr::SName => AttrValue::String(&b.sname),
                BootpAttr::File => AttrValue::String(&b.file),
            })
        }
        RawEventAttrKind::Dhcp(attr) => {
            let RawEventBody::Dhcp(b) = body else {
                return None;
            };
            network_attr!(attr, DhcpAttr, b, {
                DhcpAttr::MsgType => AttrValue::UInt(b.msg_type.into()),
                DhcpAttr::CiAddr => AttrValue::Addr(b.ciaddr),
                DhcpAttr::YiAddr => AttrValue::Addr(b.yiaddr),
                DhcpAttr::SiAddr => AttrValue::Addr(b.siaddr),
                DhcpAttr::GiAddr => AttrValue::Addr(b.giaddr),
                DhcpAttr::SubNetMask => AttrValue::Addr(b.subnet_mask),
                DhcpAttr::Router => AttrValue::VecAddr(Cow::Borrowed(&b.router)),
                DhcpAttr::DomainNameServer => {
                    AttrValue::VecAddr(Cow::Borrowed(&b.domain_name_server))
                }
                DhcpAttr::ReqIpAddr => AttrValue::Addr(b.req_ip_addr),
                DhcpAttr::LeaseTime => AttrValue::UInt(b.lease_time.into()),
                DhcpAttr::ServerId => AttrValue::Addr(b.server_id),
                DhcpAttr::ParamReqList => AttrValue::VecUInt(widened(&b.param_req_list)),
                DhcpAttr::Message => AttrValue::String(&b.message),
                DhcpAttr::RenewalTime => AttrValue::UInt(b.renewal_time.into()),
                DhcpAttr::RebindingTime => AttrValue::UInt(b.rebinding_time.into()),
                DhcpAttr::ClassId => AttrValue::VecRaw(&b.class_id),
                DhcpAttr::ClientIdType => AttrValue::UInt(b.client_id_type.into()),
                DhcpAttr::ClientId => AttrValue::VecRaw(&b.client_id),
                DhcpAttr::OptionCode => AttrValue::VecUInt(Cow::Owned(
                    b.options.iter().map(|(code, _)| u64::from(*code)).collect(),
                )),
                DhcpAttr::OptionData => AttrValue::VecRawList(Cow::Owned(
                    b.options.iter().map(|(_, data)| data.as_slice()).collect(),
                )),
            })
        }
        RawEventAttrKind::Radius(attr) => {
            let RawEventBody::Radius(b) = body else {
                return None;
            };
            network_attr!(attr, RadiusAttr, b, {
                RadiusAttr::Id => AttrValue::UInt(b.id.into()),
                RadiusAttr::Code => AttrValue::UInt(b.code.into()),
                RadiusAttr::RespCode => AttrValue::UInt(b.resp_code.into()),
                RadiusAttr::Auth => AttrValue::String(&b.auth),
                RadiusAttr::RespAuth => AttrValue::String(&b.resp_auth),
                RadiusAttr::UserName => AttrValue::VecRaw(&b.user_name),
                RadiusAttr::UserPasswd => AttrValue::VecRaw(&b.user_passwd),
                RadiusAttr::ChapPasswd => AttrValue::VecRaw(&b.chap_passwd),
                RadiusAttr::NasIp => AttrValue::Addr(b.nas_ip),
                RadiusAttr::NasPort => AttrValue::UInt(b.nas_port.into()),
                RadiusAttr::State => AttrValue::VecRaw(&b.state),
                RadiusAttr::NasId => AttrValue::VecRaw(&b.nas_id),
                RadiusAttr::NasPortType => AttrValue::UInt(b.nas_port_type.into()),
                RadiusAttr::Message => AttrValue::String(&b.message),
            })
        }
        RawEventAttrKind::MalformedDns(attr) => {
            let RawEventBody::MalformedDns(b) = body else {
                return None;
            };
            network_attr!(attr, MalformedDnsAttr, b, {
                MalformedDnsAttr::StartTime => AttrValue::SInt(b.start_time),
                MalformedDnsAttr::TransId => AttrValue::UInt(b.trans_id.into()),
                MalformedDnsAttr::Flags => AttrValue::UInt(b.flags.into()),
                MalformedDnsAttr::QuestionCount => AttrValue::UInt(b.question_count.into()),
                MalformedDnsAttr::AnswerCount => AttrValue::UInt(b.answer_count.into()),
                MalformedDnsAttr::AuthorityCount => AttrValue::UInt(b.authority_count.into()),
                MalformedDnsAttr::AdditionalCount => AttrValue::UInt(b.additional_count.into()),
                MalformedDnsAttr::QueryCount => AttrValue::UInt(b.query_count.into()),
                MalformedDnsAttr::RespCount => AttrValue::UInt(b.resp_count.into()),
                MalformedDnsAttr::QueryBytes => AttrValue::UInt(b.query_bytes),
                MalformedDnsAttr::RespBytes => AttrValue::UInt(b.resp_bytes),
                MalformedDnsAttr::QueryBody => AttrValue::VecRawList(Cow::Owned(
                    b.query_body.iter().map(Vec::as_slice).collect(),
                )),
                MalformedDnsAttr::RespBody => AttrValue::VecRawList(Cow::Owned(
                    b.resp_body.iter().map(Vec::as_slice).collect(),
                )),
            })
        }
        RawEventAttrKind::Icmp(attr) => {
            let RawEventBody::Icmp(b) = body else {
                return None;
            };
            match attr {
                IcmpAttr::SrcAddr => AttrValue::Addr(b.orig_addr),
                IcmpAttr::DstAddr => AttrValue::Addr(b.resp_addr),
                IcmpAttr::Proto => AttrValue::UInt(b.proto.into()),
                IcmpAttr::StartTime => AttrValue::SInt(b.start_time),
                IcmpAttr::Duration => AttrValue::SInt(b.duration),
                IcmpAttr::OrigPkts => AttrValue::UInt(b.orig_pkts),
                IcmpAttr::RespPkts => AttrValue::UInt(b.resp_pkts),
                IcmpAttr::OrigL2Bytes => AttrValue::UInt(b.orig_l2_bytes),
                IcmpAttr::RespL2Bytes => AttrValue::UInt(b.resp_l2_bytes),
                IcmpAttr::IcmpType => AttrValue::UInt(b.icmp_type.into()),
                IcmpAttr::IcmpCode => AttrValue::UInt(b.icmp_code.into()),
                IcmpAttr::Id => AttrValue::UInt(b.id.into()),
                IcmpAttr::SeqNum => AttrValue::UInt(b.seq_num.into()),
                IcmpAttr::DataLen => AttrValue::UInt(b.data_len.into()),
                IcmpAttr::Payload => AttrValue::VecRaw(&b.payload),
                IcmpAttr::InputPort => AttrValue::String(&b.origin.input_port),
                IcmpAttr::ChannelVlan => AttrValue::UInt(b.origin.channel_vlan?.into()),
                IcmpAttr::Vlan => AttrValue::UInt(b.origin.vlan?.into()),
            }
        }
        RawEventAttrKind::ProcessCreate(attr) => {
            let RawEventBody::ProcessCreate(b) = body else {
                return None;
            };
            return process_create_attr(b, &attr);
        }
        RawEventAttrKind::FileCreateTime(attr) => {
            let RawEventBody::FileCreateTime(b) = body else {
                return None;
            };
            return Some(file_create_time_attr(b, &attr));
        }
        RawEventAttrKind::NetworkConnect(attr) => {
            let RawEventBody::NetworkConnect(b) = body else {
                return None;
            };
            return Some(network_connect_attr(b, &attr));
        }
        RawEventAttrKind::ProcessTerminate(attr) => {
            let RawEventBody::ProcessTerminate(b) = body else {
                return None;
            };
            return Some(process_terminate_attr(b, &attr));
        }
        RawEventAttrKind::ImageLoad(attr) => {
            let RawEventBody::ImageLoad(b) = body else {
                return None;
            };
            return Some(image_load_attr(b, &attr));
        }
        RawEventAttrKind::FileCreate(attr) => {
            let RawEventBody::FileCreate(b) = body else {
                return None;
            };
            return Some(file_create_attr(b, &attr));
        }
        RawEventAttrKind::RegistryValueSet(attr) => {
            let RawEventBody::RegistryValueSet(b) = body else {
                return None;
            };
            return Some(registry_value_set_attr(b, &attr));
        }
        RawEventAttrKind::RegistryKeyRename(attr) => {
            let RawEventBody::RegistryKeyRename(b) = body else {
                return None;
            };
            return Some(registry_key_rename_attr(b, &attr));
        }
        RawEventAttrKind::FileCreateStreamHash(attr) => {
            let RawEventBody::FileCreateStreamHash(b) = body else {
                return None;
            };
            return Some(file_create_stream_hash_attr(b, &attr));
        }
        RawEventAttrKind::PipeEvent(attr) => {
            let RawEventBody::PipeEvent(b) = body else {
                return None;
            };
            return Some(pipe_event_attr(b, &attr));
        }
        RawEventAttrKind::DnsQuery(attr) => {
            let RawEventBody::DnsQuery(b) = body else {
                return None;
            };
            return Some(dns_query_attr(b, &attr));
        }
        RawEventAttrKind::FileDelete(attr) => {
            let RawEventBody::FileDelete(b) = body else {
                return None;
            };
            return Some(file_delete_attr(b, &attr));
        }
        RawEventAttrKind::ProcessTamper(attr) => {
            let RawEventBody::ProcessTamper(b) = body else {
                return None;
            };
            return Some(process_tamper_attr(b, &attr));
        }
        RawEventAttrKind::FileDeleteDetected(attr) => {
            let RawEventBody::FileDeleteDetected(b) = body else {
                return None;
            };
            return Some(file_delete_detected_attr(b, &attr));
        }
        RawEventAttrKind::Netflow5(attr) => {
            let RawEventBody::Netflow5(b) = body else {
                return None;
            };
            match attr {
                Netflow5Attr::SrcAddr => AttrValue::Addr(b.src_addr),
                Netflow5Attr::DstAddr => AttrValue::Addr(b.dst_addr),
                Netflow5Attr::NextHop => AttrValue::Addr(b.next_hop),
                Netflow5Attr::Input => AttrValue::UInt(b.input.into()),
                Netflow5Attr::Output => AttrValue::UInt(b.output.into()),
                Netflow5Attr::DPkts => AttrValue::UInt(b.d_pkts.into()),
                Netflow5Attr::DOctets => AttrValue::UInt(b.d_octets.into()),
                Netflow5Attr::First => AttrValue::UInt(b.first.into()),
                Netflow5Attr::Last => AttrValue::UInt(b.last.into()),
                Netflow5Attr::SrcPort => AttrValue::UInt(b.src_port.into()),
                Netflow5Attr::DstPort => AttrValue::UInt(b.dst_port.into()),
                Netflow5Attr::TcpFlags => AttrValue::UInt(b.tcp_flags.into()),
                Netflow5Attr::Prot => AttrValue::UInt(b.prot.into()),
                Netflow5Attr::Tos => AttrValue::UInt(b.tos.into()),
                Netflow5Attr::SrcAs => AttrValue::UInt(b.src_as.into()),
                Netflow5Attr::DstAs => AttrValue::UInt(b.dst_as.into()),
                Netflow5Attr::SrcMask => AttrValue::UInt(b.src_mask.into()),
                Netflow5Attr::DstMask => AttrValue::UInt(b.dst_mask.into()),
                Netflow5Attr::Sequence => AttrValue::UInt(b.sequence.into()),
                Netflow5Attr::EngineType => AttrValue::UInt(b.engine_type.into()),
                Netflow5Attr::EngineId => AttrValue::UInt(b.engine_id.into()),
                Netflow5Attr::SamplingMode => AttrValue::UInt(b.sampling_mode.into()),
                Netflow5Attr::SamplingRate => AttrValue::UInt(b.sampling_rate.into()),
            }
        }
        RawEventAttrKind::Netflow9(attr) => {
            let RawEventBody::Netflow9(b) = body else {
                return None;
            };
            match attr {
                Netflow9Attr::Sequence => AttrValue::UInt(b.sequence.into()),
                Netflow9Attr::SourceId => AttrValue::UInt(b.source_id.into()),
                Netflow9Attr::TemplateId => AttrValue::UInt(b.template_id.into()),
                Netflow9Attr::SrcAddr => AttrValue::Addr(b.orig_addr),
                Netflow9Attr::SrcPort => AttrValue::UInt(b.orig_port.into()),
                Netflow9Attr::DstAddr => AttrValue::Addr(b.resp_addr),
                Netflow9Attr::DstPort => AttrValue::UInt(b.resp_port.into()),
                Netflow9Attr::Proto => AttrValue::UInt(b.proto.into()),
                Netflow9Attr::Contents => AttrValue::String(&b.contents),
            }
        }
        RawEventAttrKind::DriverLoad(attr) => {
            let RawEventBody::DriverLoad(b) = body else {
                return None;
            };
            return Some(driver_load_attr(b, &attr));
        }
        RawEventAttrKind::CreateRemoteThread(attr) => {
            let RawEventBody::CreateRemoteThread(b) = body else {
                return None;
            };
            return Some(create_remote_thread_attr(b, &attr));
        }
        RawEventAttrKind::RawAccessRead(attr) => {
            let RawEventBody::RawAccessRead(b) = body else {
                return None;
            };
            return Some(raw_access_read_attr(b, &attr));
        }
        RawEventAttrKind::ProcessAccess(attr) => {
            let RawEventBody::ProcessAccess(b) = body else {
                return None;
            };
            return Some(process_access_attr(b, &attr));
        }
        RawEventAttrKind::RegistryObjectAddDel(attr) => {
            let RawEventBody::RegistryObjectAddDel(b) = body else {
                return None;
            };
            return Some(registry_object_add_del_attr(b, &attr));
        }
        RawEventAttrKind::WindowsEventLog(attr) => {
            let RawEventBody::WindowsEventLog(b) = body else {
                return None;
            };
            return windows_event_log_attr(b, &attr);
        }
        RawEventAttrKind::Journald(attr) => {
            let RawEventBody::Journald(b) = body else {
                return None;
            };
            return Some(journald_attr(b, &attr));
        }
        RawEventAttrKind::SysmonServiceStateChange(attr) => {
            let RawEventBody::SysmonServiceStateChange(b) = body else {
                return None;
            };
            return Some(sysmon_service_state_change_attr(b, &attr));
        }
        RawEventAttrKind::SysmonConfigChange(attr) => {
            let RawEventBody::SysmonConfigChange(b) = body else {
                return None;
            };
            return Some(sysmon_config_change_attr(b, &attr));
        }
        RawEventAttrKind::SysmonError(attr) => {
            let RawEventBody::SysmonError(b) = body else {
                return None;
            };
            return Some(sysmon_error_attr(b, &attr));
        }
        RawEventAttrKind::Amsi(attr) => {
            let RawEventBody::Amsi(b) = body else {
                return None;
            };
            return amsi_attr(b, &attr);
        }
        RawEventAttrKind::Etw(attr) => {
            let RawEventBody::Etw(b) = body else {
                return None;
            };
            match attr {
                EtwAttr::Provider => AttrValue::String(&b.provider),
                EtwAttr::ProviderGuid => {
                    AttrValue::VecString(Cow::Owned(vec![b.provider_guid.to_string()]))
                }
                EtwAttr::EventId => AttrValue::UInt(b.event_id.into()),
                EtwAttr::Version => AttrValue::UInt(b.version.into()),
                EtwAttr::Level => AttrValue::UInt(b.level.into()),
                EtwAttr::Opcode => AttrValue::UInt(b.opcode.into()),
                EtwAttr::Task => AttrValue::UInt(b.task.into()),
                EtwAttr::Keywords => AttrValue::UInt(b.keywords),
                EtwAttr::ProcessId => AttrValue::UInt(b.process_id.into()),
                EtwAttr::ThreadId => AttrValue::UInt(b.thread_id.into()),
                EtwAttr::ProcessStartTime => AttrValue::SInt(b.process_start_time?),
                EtwAttr::ProcessImage => AttrValue::String(b.process_image.as_deref()?),
                EtwAttr::Properties => list_strings(Some(&b.properties), ListElement::LogField),
            }
        }
        RawEventAttrKind::Auditd(attr) => {
            let RawEventBody::Auditd(b) = body else {
                return None;
            };
            return auditd_attr(b, &attr);
        }
        RawEventAttrKind::MacosProcessExec(attr) => {
            let RawEventBody::MacosProcessExec(b) = body else {
                return None;
            };
            return macos_process_exec_attr(b, &attr);
        }
        RawEventAttrKind::MacosProcessExit(attr) => {
            let RawEventBody::MacosProcessExit(b) = body else {
                return None;
            };
            return macos_process_exit_attr(b, &attr);
        }
        RawEventAttrKind::MacosFile(attr) => {
            let RawEventBody::MacosFile(b) = body else {
                return None;
            };
            return macos_file_attr(b, &attr);
        }
        RawEventAttrKind::MacosNetwork(attr) => {
            let RawEventBody::MacosNetwork(b) = body else {
                return None;
            };
            return macos_network_attr(b, &attr);
        }
        RawEventAttrKind::MacosEvent(attr) => {
            let RawEventBody::MacosEvent(b) = body else {
                return None;
            };
            return macos_event_attr(b, &attr);
        }
    };
    Some(value)
}

fn is_matching_list<T, F>(attr_val: &[T], packet_attr: &PacketAttr, compare_fn: F) -> bool
where
    F: Fn(&T, &PacketAttr) -> bool,
{
    match packet_attr.cmp_kind {
        AttrCmpKind::NotEqual | AttrCmpKind::NotContain => {
            attr_val.iter().all(|x| compare_fn(x, packet_attr))
        }
        _ => attr_val.iter().any(|x| compare_fn(x, packet_attr)),
    }
}

/// Returns whether `target_value` meets the comparison of `attr`.
pub(super) fn is_attr_matched(target_value: AttrValue, attr: &PacketAttr) -> bool {
    match target_value {
        AttrValue::Addr(ip_addr) => matches_addr_attr(&ip_addr, attr),
        AttrValue::Bool(bool_val) => matches_bool_attr(bool_val, attr),
        AttrValue::SInt(signed_int_val) => matches_number_attr::<_, i64>(&signed_int_val, attr),
        AttrValue::UInt(unsigned_int_val) => matches_number_attr::<_, u64>(&unsigned_int_val, attr),
        AttrValue::String(str_val) => matches_string_attr(str_val, attr),
        AttrValue::VecAddr(vec_addr_val) => {
            is_matching_list(vec_addr_val.as_ref(), attr, matches_addr_attr)
        }
        AttrValue::VecBool(vec_bool_val) => {
            is_matching_list(vec_bool_val.as_ref(), attr, |val: &bool, attr| {
                matches_bool_attr(*val, attr)
            })
        }
        AttrValue::VecSInt(vec_sint_val) => {
            is_matching_list(vec_sint_val.as_ref(), attr, matches_number_attr::<_, i64>)
        }
        AttrValue::VecUInt(vec_uint_val) => {
            is_matching_list(vec_uint_val.as_ref(), attr, matches_number_attr::<_, u64>)
        }
        AttrValue::VecString(vec_str_val) => {
            is_matching_list(vec_str_val.as_ref(), attr, |val: &String, attr| {
                matches_string_attr(val.as_str(), attr)
            })
        }
        AttrValue::VecRaw(vec_raw_val) => matches_vec_raw_attr(vec_raw_val, attr),
        AttrValue::VecRawList(list) => is_matching_list(list.as_ref(), attr, |val, packet_attr| {
            matches_vec_raw_attr(val, packet_attr)
        }),
    }
}

fn deserialize<'de, T>(value: &'de [u8]) -> Option<T>
where
    T: Deserialize<'de>,
{
    bincode::DefaultOptions::new().deserialize::<T>(value).ok()
}

fn check_second_value<'de, T, K>(kind: AttrCmpKind, value: Option<&'de Vec<u8>>) -> Option<T>
where
    T: TryFrom<K> + std::cmp::PartialOrd,
    K: Deserialize<'de>,
{
    match kind {
        AttrCmpKind::OpenRange
        | AttrCmpKind::CloseRange
        | AttrCmpKind::LeftOpenRange
        | AttrCmpKind::RightOpenRange
        | AttrCmpKind::NotOpenRange
        | AttrCmpKind::NotCloseRange
        | AttrCmpKind::NotLeftOpenRange
        | AttrCmpKind::NotRightOpenRange => {
            let value = value.as_ref()?;
            let de_second_value: K = deserialize(value)?;
            T::try_from(de_second_value).ok()
        }
        _ => None,
    }
}

fn matches_attr<T>(
    cmp_kind: AttrCmpKind,
    attr_val: &T,
    first_val: &T,
    second_val: Option<T>,
) -> bool
where
    T: PartialOrd,
{
    match (cmp_kind, second_val) {
        (AttrCmpKind::Less, _) => attr_val < first_val,
        (AttrCmpKind::LessOrEqual, _) => attr_val <= first_val,
        (AttrCmpKind::Equal, _) => attr_val == first_val,
        (AttrCmpKind::NotEqual, _) => attr_val != first_val,
        (AttrCmpKind::Greater, _) => attr_val > first_val,
        (AttrCmpKind::GreaterOrEqual, _) => attr_val >= first_val,
        (AttrCmpKind::OpenRange, Some(second_val)) => {
            (first_val < attr_val) && (second_val > *attr_val)
        }
        (AttrCmpKind::CloseRange, Some(second_val)) => {
            (first_val <= attr_val) && (second_val >= *attr_val)
        }
        (AttrCmpKind::LeftOpenRange, Some(second_val)) => {
            (first_val < attr_val) && (second_val >= *attr_val)
        }
        (AttrCmpKind::RightOpenRange, Some(second_val)) => {
            (first_val <= attr_val) && (second_val > *attr_val)
        }
        (AttrCmpKind::NotOpenRange, Some(second_val)) => {
            !((first_val < attr_val) && (second_val > *attr_val))
        }
        (AttrCmpKind::NotCloseRange, Some(second_val)) => {
            !((first_val <= attr_val) && (second_val >= *attr_val))
        }
        (AttrCmpKind::NotLeftOpenRange, Some(second_val)) => {
            !((first_val < attr_val) && (second_val >= *attr_val))
        }
        (AttrCmpKind::NotRightOpenRange, Some(second_val)) => {
            !((first_val <= attr_val) && (second_val > *attr_val))
        }
        _ => false,
    }
}

fn matches_bool_attr(attr_val: bool, packet_attr: &PacketAttr) -> bool {
    deserialize::<bool>(&packet_attr.first_value).is_some_and(|compare_val| {
        match packet_attr.cmp_kind {
            AttrCmpKind::Equal => attr_val == compare_val,
            AttrCmpKind::NotEqual => attr_val != compare_val,
            _ => false,
        }
    })
}

fn matches_string_attr(attr_val: &str, packet_attr: &PacketAttr) -> bool {
    deserialize::<String>(&packet_attr.first_value).is_some_and(|compare_val| {
        let cmp_result = attr_val.contains(&compare_val);
        match packet_attr.cmp_kind {
            AttrCmpKind::Contain => cmp_result,
            AttrCmpKind::NotContain => !cmp_result,
            _ => false,
        }
    })
}

fn matches_addr_attr(attr_val: &IpAddr, packet_attr: &PacketAttr) -> bool {
    if let Some(first_val) = deserialize::<IpAddr>(&packet_attr.first_value) {
        let second_val = packet_attr
            .second_value
            .as_ref()
            .and_then(|serde_val| deserialize::<IpAddr>(serde_val));
        return matches_attr(packet_attr.cmp_kind, attr_val, &first_val, second_val);
    }
    false
}

fn matches_number_attr<T, K>(attr_val: &T, packet_attr: &PacketAttr) -> bool
where
    T: TryFrom<K> + PartialOrd,
    K: for<'de> Deserialize<'de>,
{
    if let Some(first_val) = deserialize::<K>(&packet_attr.first_value)
        && let Ok(first_val) = T::try_from(first_val)
    {
        let second_val =
            check_second_value::<T, K>(packet_attr.cmp_kind, packet_attr.second_value.as_ref());
        return matches_attr(packet_attr.cmp_kind, attr_val, &first_val, second_val);
    }
    false
}

fn matches_vec_raw_attr(attr_val: &[u8], packet_attr: &PacketAttr) -> bool {
    match packet_attr.value_kind {
        ValueKind::String => {
            deserialize::<String>(&packet_attr.first_value).is_some_and(|compare_val| {
                matches_byte_attr(packet_attr.cmp_kind, attr_val, compare_val.as_bytes())
            })
        }
        ValueKind::Vector => {
            matches_byte_attr(packet_attr.cmp_kind, attr_val, &packet_attr.first_value)
        }
        _ => false,
    }
}

fn matches_byte_attr(cmp_kind: AttrCmpKind, target_val: &[u8], compare_val: &[u8]) -> bool {
    let cmp_result = memchr::memmem::find(target_val, compare_val);
    match cmp_kind {
        AttrCmpKind::Contain => cmp_result.is_some(),
        AttrCmpKind::NotContain => cmp_result.is_none(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::{borrow::Cow, fmt::Display, net::IpAddr};

    use attrievent::attribute::{
        AmsiAttr, ArpAttr, AuditdAttr, BootpAttr, ConnAttr, CreateRemoteThreadAttr, DceRpcAttr,
        DhcpAttr, DnsAttr, DriverLoadAttr, EndpointVerdictAttr, EndpointVerdictRecordAttr, EtwAttr,
        FtpAttr, HttpAttr, IcmpAttr, JournaldAttr, KerberosAttr, LdapAttr, MalformedDnsAttr,
        MqttAttr, Netflow5Attr, Netflow9Attr, NetworkConnectAttr, NfsAttr, NtlmAttr,
        ProcessAccessAttr, ProcessCreateAttr, RadiusAttr, RawAccessReadAttr, RawEventAttrKind,
        RdpAttr, RegistryObjectAddDelAttr, SmbAttr, SmtpAttr, SshAttr, SysmonConfigChangeAttr,
        SysmonErrorAttr, SysmonServiceStateChangeAttr, TlsAttr, WindowsEventLogAttr,
    };
    use bincode::Options;
    use review_protocol::types::{
        DetectionModel, EndpointRole::Destination, RawEventBody, RawEventKind, raw_event,
    };
    use serde::Serialize;
    use strum::IntoEnumIterator;

    use super::{
        AttrValue, ListElement, attr_value, is_attr_matched, list_element_string,
        raw_event_attribute,
    };
    use crate::{
        AttrCmpKind, EventCategory, PacketAttr, Response, ResponseKind, ScoreCondition,
        TriagePolicyInput, ValueKind,
        event::{
            StoredDetectionEvent,
            fixture::{
                SENSOR, amsi_body, arp_body, auditd_body, bytes_field, conn_body,
                create_remote_thread_body, device_history, device_history_events, dns_body,
                driver_load_body, endpoint_sensor, etw_body, header_bodies, host, http_body, ip,
                journald_body, kind_of, netflow5_body, netflow9_body, network_connect_body,
                process_access_body, process_create_body, raw_access_read_body, raw_event_event,
                registry_object_add_del_body, related, stored, subject_event,
                sysmon_config_change_body, sysmon_error_body, sysmon_service_state_change_body,
                text_field, time, windows_event_log_body,
            },
            network_fixture::network_bodies,
        },
    };

    fn serialize<T: Serialize>(value: &T) -> Vec<u8> {
        bincode::DefaultOptions::new()
            .serialize(value)
            .expect("serializable")
    }

    fn attr(
        kind: RawEventKind,
        name: impl Display,
        value_kind: ValueKind,
        cmp_kind: AttrCmpKind,
        first_value: Vec<u8>,
        weight: Option<f64>,
    ) -> PacketAttr {
        PacketAttr {
            raw_event_kind: kind,
            attr_name: name.to_string(),
            value_kind,
            cmp_kind,
            first_value,
            second_value: None,
            weight,
        }
    }

    fn addr_equal(kind: RawEventKind, name: impl Display, addr: &str, weight: f64) -> PacketAttr {
        attr(
            kind,
            name,
            ValueKind::IpAddr,
            AttrCmpKind::Equal,
            serialize(&ip(addr)),
            Some(weight),
        )
    }

    fn policy(
        id: u32,
        packet_attr: Vec<PacketAttr>,
        score: Vec<ScoreCondition>,
        minimum_score: f64,
    ) -> TriagePolicyInput {
        TriagePolicyInput {
            id,
            name: format!("policy-{id}"),
            creation_time: time(),
            packet_attr,
            score,
            response: vec![Response {
                minimum_score,
                kind: ResponseKind::Manual,
            }],
        }
    }

    /// Returns the score `policy` gives `record`, whatever its responses.
    fn score_of(record: &StoredDetectionEvent, mut policy: TriagePolicyInput) -> f64 {
        policy.response = vec![Response {
            minimum_score: f64::MIN,
            kind: ResponseKind::Manual,
        }];
        let scores = record.score_against_policies(&[policy]);
        assert_eq!(scores.len(), 1);
        scores[0].score
    }

    fn assert_score(actual: f64, expected: f64) {
        assert!(
            (actual - expected).abs() < 1e-9,
            "score {actual}, expected {expected}"
        );
    }

    fn on(body: RawEventBody) -> StoredDetectionEvent {
        stored(raw_event_event(time(), SENSOR, body))
    }

    fn condition(
        category: Option<EventCategory>,
        model: DetectionModel,
        score: f64,
        weight: Option<f64>,
    ) -> ScoreCondition {
        ScoreCondition {
            threat_category: category,
            detection_model: model,
            score,
            weight,
        }
    }

    /// Makes a comparison policy for a scalar or one element of a list.
    fn verdict_comparison(name: &str, value: AttrValue<'_>) -> PacketAttr {
        let (kind, bytes) = match value {
            AttrValue::String(v) => (ValueKind::String, serialize(&v)),
            AttrValue::VecString(v) => (ValueKind::String, serialize(v.first().unwrap())),
            AttrValue::UInt(v) => (ValueKind::UInteger, serialize(&v)),
            AttrValue::SInt(v) => (ValueKind::Integer, serialize(&v)),
            AttrValue::Bool(v) => (ValueKind::Bool, serialize(&v)),
            AttrValue::Addr(v) => (ValueKind::IpAddr, serialize(&v)),
            AttrValue::VecRaw(v) => (ValueKind::Vector, v.to_vec()),
            _ => panic!("unexpected verdict comparison type"),
        };
        let comparison = if matches!(kind, ValueKind::Vector | ValueKind::String) {
            AttrCmpKind::Contain
        } else {
            AttrCmpKind::Equal
        };
        attr(
            RawEventKind::EndpointVerdict,
            name,
            kind,
            comparison,
            bytes,
            Some(1.0),
        )
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn verdict_fields_score_their_values_and_skip_absent_fields() {
        use crate::event::fixture::endpoint_verdict_body;
        let body = RawEventBody::EndpointVerdict(endpoint_verdict_body());
        let expected = [
            ("Verdict ID", endpoint_verdict_body().verdict_id.to_string()),
            ("Reason", "not_sent".into()),
            ("Action", "none".into()),
            ("Pack SHA-256", "pack-hash".into()),
            ("Pack Version", "7".into()),
            ("Hog Revision", "8".into()),
            ("Rule Source", "sigma_hq".into()),
            ("Rule ID", "rule-id".into()),
            ("Rule Version", "rule-version".into()),
            ("Rule Title", "rule-title".into()),
            ("Rule Severity", "high".into()),
            ("Rule Author", "author".into()),
            ("Rule License", "license".into()),
            ("Rule Techniques", "T1234".into()),
            ("Rule Tactics", "execution".into()),
            ("Matched Kind", "1".into()),
            ("Matched Fields", "Image".into()),
            ("Value Truncated", "true".into()),
            ("Dedup Key", "[1, 2, 3]".into()),
            ("Process GUID", "process-guid".into()),
            ("Parent Process GUID", "parent-guid".into()),
            ("Image", "image".into()),
            ("Target Filename", "target".into()),
            ("SHA-256", "sha256".into()),
            ("Event Record ID", "9".into()),
            ("Record Truncated", "false".into()),
        ];
        assert_eq!(
            EndpointVerdictAttr::iter()
                .filter(|a| !matches!(a, EndpointVerdictAttr::Record(_)))
                .count(),
            expected.len()
        );
        for (name, want) in expected {
            let parsed = raw_event_attribute(RawEventKind::EndpointVerdict, name).unwrap();
            assert_eq!(text(attr_value(&body, parsed).unwrap()), want, "{name}");
            let value = attr_value(
                &body,
                raw_event_attribute(RawEventKind::EndpointVerdict, name).unwrap(),
            )
            .unwrap();
            let entry = verdict_comparison(name, value);
            assert_score(
                score_of(
                    &on(body.clone()),
                    policy(1, vec![entry.clone()], vec![], 0.0),
                ),
                1.0,
            );
            let mut wrong = entry;
            wrong.first_value = match wrong.value_kind {
                ValueKind::Bool => serialize(&(want != "true")),
                ValueKind::UInteger => serialize(&999_u64),
                ValueKind::Vector => vec![255],
                _ => serialize(&"different"),
            };
            assert_score(
                score_of(&on(body.clone()), policy(1, vec![wrong], vec![], 0.0)),
                0.0,
            );
        }
        let mut summary = endpoint_verdict_body();
        summary.rule = None;
        summary.matched_kind = None;
        summary.action = None;
        summary.value_truncated = None;
        summary.dedup_key = None;
        summary.process_guid = None;
        summary.parent_process_guid = None;
        summary.image = None;
        summary.target_filename = None;
        summary.sha256 = None;
        summary.event_record_id = None;
        summary.record_truncated = None;
        let summary = RawEventBody::EndpointVerdict(summary);
        for a in EndpointVerdictAttr::iter() {
            if a.to_string().starts_with("Rule ")
                || matches!(
                    a,
                    EndpointVerdictAttr::MatchedKind
                        | EndpointVerdictAttr::Action
                        | EndpointVerdictAttr::ValueTruncated
                        | EndpointVerdictAttr::DedupKey
                        | EndpointVerdictAttr::ProcessGuid
                        | EndpointVerdictAttr::ParentProcessGuid
                        | EndpointVerdictAttr::Image
                        | EndpointVerdictAttr::TargetFilename
                        | EndpointVerdictAttr::Sha256
                        | EndpointVerdictAttr::EventRecordId
                        | EndpointVerdictAttr::RecordTruncated
                )
            {
                assert!(attr_value(&summary, RawEventAttrKind::EndpointVerdict(a)).is_none());
            }
        }
        for wire in ["future_value", ""] {
            let mut b = endpoint_verdict_body();
            b.reason = raw_event::EndpointVerdictReason::from(wire);
            b.action = Some(raw_event::EndpointVerdictAction::from(wire));
            let b = RawEventBody::EndpointVerdict(b);
            for a in [EndpointVerdictAttr::Reason, EndpointVerdictAttr::Action] {
                assert_eq!(
                    text(attr_value(&b, RawEventAttrKind::EndpointVerdict(a)).unwrap()),
                    wire
                );
            }
        }
    }

    #[test]
    fn verdict_optional_metadata_and_empty_lists_keep_comparison_semantics() {
        let mut verdict = crate::event::fixture::endpoint_verdict_body();
        let rule = verdict.rule.as_mut().unwrap();
        rule.author = None;
        rule.license = None;
        rule.techniques.clear();
        rule.tactics.clear();
        verdict.matched_fields.clear();
        let body = RawEventBody::EndpointVerdict(verdict);
        for (name, is_list) in [
            ("Rule Author", false),
            ("Rule License", false),
            ("Rule Techniques", true),
            ("Rule Tactics", true),
            ("Matched Fields", true),
        ] {
            for comparison in [AttrCmpKind::Contain, AttrCmpKind::NotContain] {
                let entry = attr(
                    RawEventKind::EndpointVerdict,
                    name,
                    ValueKind::String,
                    comparison,
                    serialize(&""),
                    Some(1.0),
                );
                assert_score(
                    score_of(&on(body.clone()), policy(1, vec![entry], vec![], 0.0)),
                    // Empty lists satisfy negative comparisons, as for other kinds;
                    // absent scalar fields never participate in comparisons.
                    if is_list && comparison == AttrCmpKind::NotContain {
                        1.0
                    } else {
                        0.0
                    },
                );
            }
        }
    }

    #[test]
    fn verdict_nested_attributes_score_only_the_matching_record_kind() {
        use crate::event::fixture::{endpoint_verdict_body, verdict_records};
        let records = verdict_records();
        assert_eq!(records.len(), 26);
        for (index, record) in records.iter().enumerate() {
            let kind = record.raw_event_kind();
            let prefix = format!("Record {kind:?}: ");
            let mut verdict = endpoint_verdict_body();
            verdict.record = Some(record.clone());
            let body = RawEventBody::EndpointVerdict(verdict);
            let mut absent = endpoint_verdict_body();
            absent.record = None;
            let absent = RawEventBody::EndpointVerdict(absent);
            let mut other = endpoint_verdict_body();
            other.record = Some(records.get((index + 1) % records.len()).unwrap().clone());
            let other = RawEventBody::EndpointVerdict(other);
            let mut checked = 0;
            for a in EndpointVerdictRecordAttr::iter() {
                let name = format!("Record {a}");
                if !name.starts_with(&prefix) {
                    continue;
                }
                checked += 1;
                let parsed = raw_event_attribute(RawEventKind::EndpointVerdict, &name).unwrap();
                let value = attr_value(&body, parsed).unwrap();
                let entry = verdict_comparison(&name, value);
                assert_score(
                    score_of(
                        &on(body.clone()),
                        policy(1, vec![entry.clone()], vec![], 0.0),
                    ),
                    1.0,
                );
                for missing in [&absent, &other] {
                    assert!(
                        attr_value(
                            missing,
                            raw_event_attribute(RawEventKind::EndpointVerdict, &name).unwrap()
                        )
                        .is_none(),
                        "{name}"
                    );
                    assert_score(
                        score_of(
                            &on(missing.clone()),
                            policy(1, vec![entry.clone()], vec![], 0.0),
                        ),
                        0.0,
                    );
                }
            }
            assert!(checked > 0, "{kind:?}");
        }
        let process =
            RawEventBody::ProcessCreate(crate::event::fixture::process_create_body(Some(1)));
        let mut verdict = endpoint_verdict_body();
        verdict.record = Some(raw_event::EndpointVerdictRecord::ProcessCreate(Box::new(
            crate::event::fixture::process_create_body(Some(1)),
        )));
        let verdict = RawEventBody::EndpointVerdict(verdict);
        for (kind, name, body) in [
            (
                RawEventKind::EndpointVerdict,
                "Record ProcessCreate: Image",
                process,
            ),
            (RawEventKind::ProcessCreate, "Image", verdict),
        ] {
            let entry = attr(
                kind,
                name,
                ValueKind::String,
                AttrCmpKind::Contain,
                serialize(&"C:\\synthetic.exe"),
                Some(1.0),
            );
            assert_score(
                score_of(&on(body), policy(1, vec![entry], vec![], 0.0)),
                0.0,
            );
        }
    }

    #[test]
    fn score_conditions_require_category_model_and_score_threshold() {
        // The record is NonBrowser, CommandAndControl, scoring 0.75.
        let record = on(conn_body(ip("192.0.2.1"), ip("198.51.100.1")));
        let c2 = Some(EventCategory::CommandAndControl);
        let model = DetectionModel::NonBrowser;
        let score = |conditions| score_of(&record, policy(1, Vec::new(), conditions, 0.0));

        assert_score(score(vec![condition(c2, model, 0.5, Some(2.0))]), 2.0);
        // The threshold is inclusive and exact.
        assert_score(score(vec![condition(c2, model, 0.75, Some(2.0))]), 2.0);
        assert_score(
            score(vec![condition(c2, model, 0.750_000_1, Some(2.0))]),
            0.0,
        );
        // Another category, no category, or another model adds nothing.
        assert_score(
            score(vec![condition(
                Some(EventCategory::Impact),
                model,
                0.5,
                None,
            )]),
            0.0,
        );
        assert_score(score(vec![condition(None, model, 0.5, None)]), 0.0);
        assert_score(
            score(vec![condition(c2, DetectionModel::PortScan, 0.5, None)]),
            0.0,
        );
        // The default weight is 1.0, and weights add up.
        assert_score(score(vec![condition(c2, model, 0.5, None)]), 1.0);
        assert_score(
            score(vec![
                condition(c2, model, 0.5, None),
                condition(c2, model, 0.1, Some(0.25)),
                condition(c2, model, 0.9, Some(5.0)),
            ]),
            1.25,
        );

        // A `None` category condition matches an event with no category.
        let mut uncategorized = raw_event_event(
            time(),
            SENSOR,
            conn_body(ip("192.0.2.1"), ip("198.51.100.1")),
        );
        uncategorized.category = None;
        let uncategorized = stored(uncategorized);
        assert_score(
            score_of(
                &uncategorized,
                policy(1, Vec::new(), vec![condition(None, model, 0.5, None)], 0.0),
            ),
            1.0,
        );
        assert_score(
            score_of(
                &uncategorized,
                policy(1, Vec::new(), vec![condition(c2, model, 0.5, None)], 0.0),
            ),
            0.0,
        );
    }

    /// A time-series detection scores the same with and without a device
    /// history, and a policy looking for one of its addresses finds nothing.
    #[test]
    fn a_device_history_scores_nothing() {
        let history = device_history();
        let other_ip = history.other_ips[0].to_string();
        let attrs = vec![
            addr_equal(RawEventKind::Conn, ConnAttr::SrcAddr, &other_ip, 5.0),
            addr_equal(RawEventKind::Conn, ConnAttr::DstAddr, &other_ip, 5.0),
        ];
        for history in [None, Some(&history)] {
            for event in device_history_events(history) {
                let category = event.category.map(EventCategory::from);
                let conditions = vec![condition(category, event.detection_model, 3.0, Some(1.5))];
                let record = stored(event);
                assert_eq!(
                    record.score_against_policies(&[policy(1, attrs.clone(), Vec::new(), 0.01)]),
                    Vec::new()
                );
                assert_score(
                    score_of(&record, policy(2, attrs.clone(), conditions, 0.0)),
                    1.5,
                );
            }
        }
    }

    #[test]
    fn a_policy_qualifies_when_its_score_reaches_a_response() {
        let record = on(conn_body(ip("192.0.2.1"), ip("198.51.100.1")));
        let conditions = vec![condition(
            Some(EventCategory::CommandAndControl),
            DetectionModel::NonBrowser,
            0.5,
            Some(1.5),
        )];
        let attrs = vec![addr_equal(
            RawEventKind::Conn,
            ConnAttr::SrcAddr,
            "192.0.2.1",
            0.5,
        )];

        let reached = policy(1, attrs.clone(), conditions.clone(), 2.0);
        let missed = policy(2, attrs.clone(), conditions.clone(), 2.01);
        let mut no_response = policy(3, attrs.clone(), conditions.clone(), 0.0);
        no_response.response.clear();
        let mut any_response = policy(4, attrs, conditions, 9.0);
        any_response.response.push(Response {
            minimum_score: 1.0,
            kind: ResponseKind::Watchlist,
        });

        let scores = record.score_against_policies(&[reached, missed, no_response, any_response]);
        let ids: Vec<_> = scores.iter().map(|score| score.policy_id).collect();
        assert_eq!(ids, [1, 4]);
        for score in &scores {
            assert_score(score.score, 2.0);
        }
        assert_eq!(scores[0].to_string(), "1:2.00");
    }

    #[test]
    fn packet_attr_matches_network_bodies() {
        let conn = on(conn_body(ip("192.0.2.1"), ip("198.51.100.1")));
        let mut close_range = attr(
            RawEventKind::Conn,
            ConnAttr::SrcAddr,
            ValueKind::IpAddr,
            AttrCmpKind::CloseRange,
            serialize(&ip("192.0.2.0")),
            Some(0.1),
        );
        close_range.second_value = Some(serialize(&ip("192.0.2.1")));
        let service = attr(
            RawEventKind::Conn,
            ConnAttr::Service,
            ValueKind::String,
            AttrCmpKind::Contain,
            serialize(&"htt"),
            Some(0.2),
        );
        let resp_port = attr(
            RawEventKind::Conn,
            ConnAttr::DstPort,
            ValueKind::UInteger,
            AttrCmpKind::Equal,
            serialize(&80_u64),
            Some(0.4),
        );
        let missed = attr(
            RawEventKind::Conn,
            ConnAttr::DstPort,
            ValueKind::UInteger,
            AttrCmpKind::Greater,
            serialize(&80_u64),
            Some(8.0),
        );
        assert_score(
            score_of(
                &conn,
                policy(
                    1,
                    vec![close_range, service, resp_port, missed],
                    Vec::new(),
                    0.0,
                ),
            ),
            0.7,
        );

        let http = on(http_body(ip("192.0.2.1"), ip("198.51.100.1")));
        let uri = attr(
            RawEventKind::Http,
            HttpAttr::Uri,
            ValueKind::String,
            AttrCmpKind::Contain,
            serialize(&"index"),
            Some(0.5),
        );
        let body = attr(
            RawEventKind::Http,
            HttpAttr::Body,
            ValueKind::Vector,
            AttrCmpKind::Contain,
            b"body".to_vec(),
            Some(0.25),
        );
        let mime = attr(
            RawEventKind::Http,
            HttpAttr::MimeTypes,
            ValueKind::String,
            AttrCmpKind::NotContain,
            serialize(&"image"),
            Some(0.125),
        );
        // 0.875 truncates to two decimals.
        assert_score(
            score_of(&http, policy(1, vec![uri, body, mime], Vec::new(), 0.0)),
            0.87,
        );

        let dns = on(dns_body(ip("192.0.2.1"), ip("198.51.100.1")));
        let ttl = attr(
            RawEventKind::Dns,
            DnsAttr::Ttl,
            ValueKind::Integer,
            AttrCmpKind::GreaterOrEqual,
            serialize(&120_i64),
            Some(1.0),
        );
        let rd = attr(
            RawEventKind::Dns,
            DnsAttr::RD,
            ValueKind::Bool,
            AttrCmpKind::Equal,
            serialize(&true),
            Some(1.0),
        );
        assert_score(
            score_of(&dns, policy(1, vec![ttl, rd], Vec::new(), 0.0)),
            2.0,
        );
    }

    #[test]
    fn dns_attributes_and_policies_read_only_the_answer_section() {
        let body = dns_with_response_sections();
        let RawEventBody::Dns(dns) = &body else {
            unreachable!()
        };
        let Some(AttrValue::VecString(Cow::Owned(answers))) =
            attr_value(&body, RawEventAttrKind::Dns(DnsAttr::Answer))
        else {
            panic!("DNS answers are owned strings");
        };
        assert_eq!(answers, dns.answer_texts());
        assert_eq!(
            answers,
            ["alias.example.com", "10 mail.example.com", "192.0.2.80"]
        );
        let Some(AttrValue::VecSInt(ttls)) = attr_value(&body, RawEventAttrKind::Dns(DnsAttr::Ttl))
        else {
            panic!("DNS TTLs are signed integers");
        };
        assert_eq!(
            ttls.as_ref(),
            dns.answer_ttls()
                .into_iter()
                .map(i64::from)
                .collect::<Vec<_>>()
        );
        assert_eq!(ttls.as_ref(), [120, i64::from(u32::MAX), 60]);

        let record = on(body);
        for (answer, expected_score) in [
            ("alias.example.com", 1.0),
            ("10 mail.example.com", 1.0),
            ("192.0.2.80", 1.0),
            ("ns.example.com", 0.0),
            ("192.0.2.53", 0.0),
        ] {
            let comparison = attr(
                RawEventKind::Dns,
                DnsAttr::Answer,
                ValueKind::String,
                AttrCmpKind::Contain,
                serialize(&answer),
                Some(1.0),
            );
            assert_score(
                score_of(&record, policy(1, vec![comparison], Vec::new(), 0.0)),
                expected_score,
            );
        }
        for (ttl, expected_score) in [
            (120_i64, 1.0),
            (i64::from(u32::MAX), 1.0),
            (60, 1.0),
            (600, 0.0),
            (900, 0.0),
        ] {
            let comparison = attr(
                RawEventKind::Dns,
                DnsAttr::Ttl,
                ValueKind::Integer,
                AttrCmpKind::Equal,
                serialize(&ttl),
                Some(1.0),
            );
            assert_score(
                score_of(&record, policy(1, vec![comparison], Vec::new(), 0.0)),
                expected_score,
            );
        }
    }

    #[test]
    fn dns_attributes_are_empty_without_answers() {
        let mut body = dns_with_response_sections();
        let RawEventBody::Dns(dns) = &mut body else {
            unreachable!()
        };
        dns.answers.clear();
        assert_eq!(dns.authorities.len(), 1);
        assert_eq!(dns.additionals.len(), 1);
        assert!(matches!(
            attr_value(&body, RawEventAttrKind::Dns(DnsAttr::Answer)),
            Some(AttrValue::VecString(values)) if values.is_empty()
        ));
        assert!(matches!(
            attr_value(&body, RawEventAttrKind::Dns(DnsAttr::Ttl)),
            Some(AttrValue::VecSInt(values)) if values.is_empty()
        ));
    }

    fn dns_with_response_sections() -> RawEventBody {
        let RawEventBody::Dns(mut dns) = dns_body(ip("192.0.2.1"), ip("198.51.100.1")) else {
            unreachable!()
        };
        let record = |rtype, ttl, data| raw_event::DnsResourceRecord {
            name: "example.com".to_string(),
            rtype,
            class: 1,
            ttl,
            data,
        };
        dns.answers = vec![
            record(
                5,
                120,
                raw_event::DnsRecordData::Name("alias.example.com".to_string()),
            ),
            record(
                15,
                u32::MAX,
                raw_event::DnsRecordData::Mx {
                    preference: 10,
                    exchange: "mail.example.com".to_string(),
                },
            ),
            record(1, 60, raw_event::DnsRecordData::Address(ip("192.0.2.80"))),
        ];
        dns.authorities = vec![record(
            2,
            600,
            raw_event::DnsRecordData::Name("ns.example.com".to_string()),
        )];
        dns.additionals = vec![record(
            1,
            900,
            raw_event::DnsRecordData::Address(ip("192.0.2.53")),
        )];
        RawEventBody::Dns(dns)
    }

    #[test]
    fn packet_attr_matches_arp_fields_and_skips_absent_optional_fields() {
        let mut body = arp_body(ip("192.0.2.1"), ip("198.51.100.1"));
        let comparisons = [
            (ArpAttr::StartTime, ValueKind::Integer, serialize(&-123_i64)),
            (ArpAttr::Op, ValueKind::UInteger, serialize(&2_u64)),
            (
                ArpAttr::SenderMac,
                ValueKind::Vector,
                vec![0, 1, 2, 3, 4, 255],
            ),
            (
                ArpAttr::SenderIp,
                ValueKind::IpAddr,
                serialize(&ip("192.0.2.1")),
            ),
            (
                ArpAttr::TargetMac,
                ValueKind::Vector,
                vec![6, 7, 8, 9, 10, 254],
            ),
            (
                ArpAttr::TargetIp,
                ValueKind::IpAddr,
                serialize(&ip("198.51.100.1")),
            ),
            (ArpAttr::Vlan, ValueKind::UInteger, serialize(&42_u64)),
            (
                ArpAttr::ChannelVlan,
                ValueKind::UInteger,
                serialize(&300_u64),
            ),
            (
                ArpAttr::InputPort,
                ValueKind::String,
                serialize(&"0000:3b:00.1"),
            ),
            (
                ArpAttr::EthSrcMac,
                ValueKind::Vector,
                vec![12, 13, 14, 15, 16, 253],
            ),
            (
                ArpAttr::EthDstMac,
                ValueKind::Vector,
                vec![18, 19, 20, 21, 22, 252],
            ),
            (ArpAttr::Gratuitous, ValueKind::Bool, serialize(&true)),
        ];
        let attrs = comparisons
            .into_iter()
            .map(|(name, kind, value)| {
                let cmp = if matches!(kind, ValueKind::Vector | ValueKind::String) {
                    AttrCmpKind::Contain
                } else {
                    AttrCmpKind::Equal
                };
                attr(RawEventKind::Arp, name, kind, cmp, value, Some(1.0))
            })
            .collect();
        let policy = policy(1, attrs, Vec::new(), 0.0);
        assert_score(score_of(&on(body.clone()), policy.clone()), 12.0);
        let RawEventBody::Arp(arp) = &mut body else {
            unreachable!()
        };
        arp.origin.vlan = None;
        arp.origin.channel_vlan = None;
        arp.eth_src_mac = None;
        arp.eth_dst_mac = None;
        assert_score(score_of(&on(body), policy), 8.0);
    }

    #[test]
    fn packet_attr_matches_netflow_bodies() {
        let netflow5 = on(netflow5_body(ip("192.0.2.1"), ip("198.51.100.1")));
        let attrs = vec![
            addr_equal(
                RawEventKind::Netflow5,
                Netflow5Attr::SrcAddr,
                "192.0.2.1",
                1.0,
            ),
            addr_equal(
                RawEventKind::Netflow5,
                Netflow5Attr::DstAddr,
                "198.51.100.1",
                2.0,
            ),
            attr(
                RawEventKind::Netflow5,
                Netflow5Attr::DOctets,
                ValueKind::UInteger,
                AttrCmpKind::Greater,
                serialize(&1000_u64),
                Some(4.0),
            ),
        ];
        assert_score(score_of(&netflow5, policy(1, attrs, Vec::new(), 0.0)), 7.0);

        let netflow9 = on(netflow9_body(ip("192.0.2.1"), ip("198.51.100.1")));
        let attrs = vec![
            addr_equal(
                RawEventKind::Netflow9,
                Netflow9Attr::SrcAddr,
                "192.0.2.1",
                1.0,
            ),
            attr(
                RawEventKind::Netflow9,
                Netflow9Attr::Contents,
                ValueKind::String,
                AttrCmpKind::Contain,
                serialize(&"synthetic"),
                Some(2.0),
            ),
        ];
        assert_score(score_of(&netflow9, policy(1, attrs, Vec::new(), 0.0)), 3.0);
    }

    #[test]
    fn packet_attr_reads_sysmon_fields_outside_the_endpoint_addresses() {
        let sysmon = on(network_connect_body(ip("192.0.2.1"), ip("198.51.100.1")));
        // The record contributes no address bucket.
        let mut addrs = std::collections::HashMap::new();
        let filter = crate::event::EventFilter::new(
            None, None, None, None, None, None, None, None, None, None, None, None, None, None,
            None, None, None, None, None,
        );
        sysmon.count_ip_address(&mut addrs, &filter).unwrap();
        assert!(addrs.is_empty());

        let attrs = vec![
            addr_equal(
                RawEventKind::NetworkConnect,
                NetworkConnectAttr::SourceIp,
                "192.0.2.1",
                1.0,
            ),
            addr_equal(
                RawEventKind::NetworkConnect,
                NetworkConnectAttr::DestinationIp,
                "198.51.100.1",
                2.0,
            ),
            attr(
                RawEventKind::NetworkConnect,
                NetworkConnectAttr::Initiated,
                ValueKind::Bool,
                AttrCmpKind::Equal,
                serialize(&true),
                Some(4.0),
            ),
            attr(
                RawEventKind::NetworkConnect,
                NetworkConnectAttr::DestinationPort,
                ValueKind::UInteger,
                AttrCmpKind::Equal,
                serialize(&443_u64),
                Some(8.0),
            ),
        ];
        assert_score(score_of(&sysmon, policy(1, attrs, Vec::new(), 0.0)), 15.0);
    }

    #[test]
    fn packet_attr_never_matches_another_kind_an_unknown_name_or_a_subject() {
        let conn = on(conn_body(ip("192.0.2.1"), ip("198.51.100.1")));
        let http_src = addr_equal(RawEventKind::Http, HttpAttr::SrcAddr, "192.0.2.1", 1.0);
        let unknown = addr_equal(RawEventKind::Conn, "No Such Attribute", "192.0.2.1", 1.0);
        // "Query" names a DNS attribute, not a conn one.
        let other_kind_name = attr(
            RawEventKind::Conn,
            DnsAttr::Query,
            ValueKind::String,
            AttrCmpKind::Contain,
            serialize(&""),
            Some(1.0),
        );
        assert_score(
            score_of(
                &conn,
                policy(1, vec![http_src, unknown, other_kind_name], Vec::new(), 0.0),
            ),
            0.0,
        );

        // A body of another kind than the header's never matches either.
        let mut mismatched = raw_event_event(
            time(),
            SENSOR,
            conn_body(ip("192.0.2.1"), ip("198.51.100.1")),
        );
        mismatched.raw_event_kind = RawEventKind::Http;
        let mismatched = stored(mismatched);
        assert_score(
            score_of(
                &mismatched,
                policy(
                    1,
                    vec![
                        addr_equal(RawEventKind::Http, HttpAttr::SrcAddr, "192.0.2.1", 1.0),
                        addr_equal(RawEventKind::Conn, ConnAttr::SrcAddr, "192.0.2.1", 1.0),
                    ],
                    Vec::new(),
                    0.0,
                ),
            ),
            0.0,
        );

        // A subject target, whatever its addresses, never matches.
        let subject = stored(subject_event(
            host("192.0.2.1"),
            vec![related("198.51.100.1", Destination)],
        ));
        assert_score(
            score_of(
                &subject,
                policy(
                    1,
                    vec![
                        addr_equal(RawEventKind::Conn, ConnAttr::SrcAddr, "192.0.2.1", 1.0),
                        addr_equal(RawEventKind::Conn, ConnAttr::DstAddr, "198.51.100.1", 1.0),
                    ],
                    Vec::new(),
                    0.0,
                ),
            ),
            0.0,
        );
    }

    #[test]
    fn packet_attr_weight_defaults_to_zero() {
        let conn = on(conn_body(ip("192.0.2.1"), ip("198.51.100.1")));
        let mut unweighted = addr_equal(RawEventKind::Conn, ConnAttr::SrcAddr, "192.0.2.1", 0.0);
        unweighted.weight = None;
        let record_score = score_of(&conn, policy(1, vec![unweighted.clone()], Vec::new(), 0.0));
        assert_score(record_score, 0.0);
        // It still qualifies a policy whose minimum is zero, as any score does.
        assert_eq!(
            conn.score_against_policies(&[policy(1, vec![unweighted], Vec::new(), 0.0)])
                .len(),
            1
        );
    }

    #[test]
    fn watchlist_and_exclusion_list_responses_qualify_like_manual() {
        let conn = on(conn_body(ip("192.0.2.1"), ip("198.51.100.1")));
        let attrs = vec![addr_equal(
            RawEventKind::Conn,
            ConnAttr::SrcAddr,
            "192.0.2.1",
            0.5,
        )];
        let conditions = vec![condition(
            Some(EventCategory::CommandAndControl),
            DetectionModel::NonBrowser,
            0.5,
            None,
        )];
        let with_kind = |id, minimum_score, kind| {
            let mut input = policy(id, attrs.clone(), conditions.clone(), minimum_score);
            input.response = vec![Response {
                minimum_score,
                kind,
            }];
            input
        };

        // Each kind qualifies at the policy's score and not above it.
        let policies = [
            with_kind(1, 1.5, ResponseKind::Manual),
            with_kind(2, 1.5, ResponseKind::Watchlist),
            with_kind(3, 1.5, ResponseKind::ExclusionList),
            with_kind(4, 1.51, ResponseKind::Manual),
            with_kind(5, 1.51, ResponseKind::Watchlist),
            with_kind(6, 1.51, ResponseKind::ExclusionList),
        ];
        let scores = conn.score_against_policies(&policies);
        let ids: Vec<_> = scores.iter().map(|score| score.policy_id).collect();
        assert_eq!(ids, [1, 2, 3]);
        for score in &scores {
            assert_score(score.score, 1.5);
        }

        // Mixed kinds in one policy qualify when any one is reached.
        let mut mixed = with_kind(7, 9.0, ResponseKind::Watchlist);
        mixed.response.push(Response {
            minimum_score: 1.0,
            kind: ResponseKind::ExclusionList,
        });
        mixed.response.push(Response {
            minimum_score: 8.0,
            kind: ResponseKind::Manual,
        });
        let scores = conn.score_against_policies(&[mixed]);
        assert_eq!(scores.len(), 1);
        assert_score(scores[0].score, 1.5);
    }

    #[test]
    fn response_kind_keeps_its_stored_positions() {
        // `Watchlist` and `ExclusionList` take the variant indexes the
        // previous names held, so stored responses decode unchanged.
        for (kind, index) in [
            (ResponseKind::Manual, 0_u32),
            (ResponseKind::Watchlist, 1),
            (ResponseKind::ExclusionList, 2),
        ] {
            let bytes = bincode::serialize(&kind).unwrap();
            assert_eq!(bytes, index.to_le_bytes());
            let back: ResponseKind = bincode::deserialize(&bytes).unwrap();
            assert!(back == kind);
        }
    }

    /// Every attribute of a kind attrievent names resolves and reads a value
    /// from a body of that kind, and none from a body of another kind.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn every_attribute_of_the_fixture_kinds_reads_its_body() {
        fn check<A: IntoEnumIterator + Display>(kind: RawEventKind, body: &RawEventBody) {
            for attr in A::iter() {
                let name = attr.to_string();
                let parsed = raw_event_attribute(kind, &name)
                    .unwrap_or_else(|e| panic!("{kind:?} {name}: {e}"));
                assert!(attr_value(body, parsed).is_some(), "{kind:?} {name}");
                let other = raw_event_attribute(kind, &name).unwrap();
                let other_body = if kind == RawEventKind::Conn {
                    dns_body(ip("192.0.2.1"), ip("198.51.100.1"))
                } else {
                    conn_body(ip("192.0.2.1"), ip("198.51.100.1"))
                };
                assert!(attr_value(&other_body, other).is_none(), "{kind:?} {name}");
            }
        }

        for body in network_bodies() {
            let kind = kind_of(&body);
            match kind {
                RawEventKind::Conn => check::<ConnAttr>(kind, &body),
                RawEventKind::Dns => check::<DnsAttr>(kind, &body),
                RawEventKind::MalformedDns => check::<MalformedDnsAttr>(kind, &body),
                RawEventKind::Http => check::<HttpAttr>(kind, &body),
                RawEventKind::Rdp => check::<RdpAttr>(kind, &body),
                RawEventKind::Smtp => check::<SmtpAttr>(kind, &body),
                RawEventKind::Ntlm => check::<NtlmAttr>(kind, &body),
                RawEventKind::Kerberos => check::<KerberosAttr>(kind, &body),
                RawEventKind::Ssh => check::<SshAttr>(kind, &body),
                RawEventKind::DceRpc => check::<DceRpcAttr>(kind, &body),
                RawEventKind::Ftp => check::<FtpAttr>(kind, &body),
                RawEventKind::Mqtt => check::<MqttAttr>(kind, &body),
                RawEventKind::Ldap => check::<LdapAttr>(kind, &body),
                RawEventKind::Tls => check::<TlsAttr>(kind, &body),
                RawEventKind::Smb => check::<SmbAttr>(kind, &body),
                RawEventKind::Nfs => check::<NfsAttr>(kind, &body),
                RawEventKind::Bootp => check::<BootpAttr>(kind, &body),
                RawEventKind::Dhcp => check::<DhcpAttr>(kind, &body),
                RawEventKind::Radius => check::<RadiusAttr>(kind, &body),
                RawEventKind::Icmp => check::<IcmpAttr>(kind, &body),
                RawEventKind::Arp => check::<ArpAttr>(kind, &body),
                other => panic!("{other:?} is not a network kind"),
            }
        }
        let (orig, resp) = (ip("192.0.2.1"), ip("198.51.100.1"));
        check::<Netflow5Attr>(RawEventKind::Netflow5, &netflow5_body(orig, resp));
        check::<Netflow9Attr>(RawEventKind::Netflow9, &netflow9_body(orig, resp));
        check::<NetworkConnectAttr>(
            RawEventKind::NetworkConnect,
            &network_connect_body(orig, resp),
        );
    }

    #[test]
    fn arp_attributes_read_typed_body_fields() {
        let body = arp_body(ip("192.0.2.1"), ip("198.51.100.1"));
        check_values(
            RawEventKind::Arp,
            &body,
            &[
                (ArpAttr::StartTime, "-123"),
                (ArpAttr::Op, "2"),
                (ArpAttr::SenderMac, "[0, 1, 2, 3, 4, 255]"),
                (ArpAttr::SenderIp, "192.0.2.1"),
                (ArpAttr::TargetMac, "[6, 7, 8, 9, 10, 254]"),
                (ArpAttr::TargetIp, "198.51.100.1"),
                (ArpAttr::Vlan, "42"),
                (ArpAttr::EthSrcMac, "[12, 13, 14, 15, 16, 253]"),
                (ArpAttr::EthDstMac, "[18, 19, 20, 21, 22, 252]"),
                (ArpAttr::Gratuitous, "true"),
                (ArpAttr::InputPort, "0000:3b:00.1"),
                (ArpAttr::ChannelVlan, "300"),
            ],
        );
        assert_eq!(ArpAttr::iter().count(), 12);
        for attr in ArpAttr::iter() {
            let parsed = raw_event_attribute(RawEventKind::Arp, &attr.to_string()).unwrap();
            let value = attr_value(&body, parsed).unwrap();
            let correct_type = match attr {
                ArpAttr::StartTime => matches!(value, AttrValue::SInt(_)),
                ArpAttr::Op | ArpAttr::Vlan | ArpAttr::ChannelVlan => {
                    matches!(value, AttrValue::UInt(_))
                }
                ArpAttr::InputPort => matches!(value, AttrValue::String(_)),
                ArpAttr::SenderMac
                | ArpAttr::TargetMac
                | ArpAttr::EthSrcMac
                | ArpAttr::EthDstMac => matches!(value, AttrValue::VecRaw(_)),
                ArpAttr::SenderIp | ArpAttr::TargetIp => matches!(value, AttrValue::Addr(_)),
                ArpAttr::Gratuitous => matches!(value, AttrValue::Bool(_)),
            };
            assert!(correct_type, "{attr}");
        }
        assert!(attr_value(&body, RawEventAttrKind::Conn(ConnAttr::SrcAddr)).is_none());
        let RawEventBody::Arp(mut arp) = body else {
            unreachable!()
        };
        arp.origin.vlan = Some(0);
        arp.gratuitous = false;
        let body = RawEventBody::Arp(arp.clone());
        assert!(matches!(
            attr_value(&body, RawEventAttrKind::Arp(ArpAttr::Vlan)),
            Some(AttrValue::UInt(0))
        ));
        assert!(matches!(
            attr_value(&body, RawEventAttrKind::Arp(ArpAttr::Gratuitous)),
            Some(AttrValue::Bool(false))
        ));
        arp.origin.vlan = None;
        arp.origin.channel_vlan = None;
        arp.eth_src_mac = None;
        arp.eth_dst_mac = None;
        let body = RawEventBody::Arp(arp);
        for attr in [
            ArpAttr::Vlan,
            ArpAttr::ChannelVlan,
            ArpAttr::EthSrcMac,
            ArpAttr::EthDstMac,
        ] {
            assert!(attr_value(&body, RawEventAttrKind::Arp(attr)).is_none());
        }
    }

    #[test]
    fn tls_alpn_protocol_reads_the_alpn_protocol_field() {
        let body = RawEventBody::Tls(raw_event::Tls {
            orig_addr: ip("192.0.2.1"),
            orig_port: 50000,
            resp_addr: ip("198.51.100.1"),
            resp_port: 443,
            proto: 6,
            start_time: 0,
            duration: 0,
            orig_pkts: 0,
            resp_pkts: 0,
            orig_l2_bytes: 0,
            resp_l2_bytes: 0,
            server_name: "server.example".to_string(),
            alpn_protocol: "h2".to_string(),
            ja3: String::new(),
            version: "TLSv1.3".to_string(),
            client_cipher_suites: vec![4865],
            client_extensions: Vec::new(),
            cipher: 4865,
            extensions: Vec::new(),
            ja3s: String::new(),
            serial: String::new(),
            subject_country: String::new(),
            subject_org_name: String::new(),
            subject_common_name: String::new(),
            validity_not_before: 0,
            validity_not_after: 0,
            subject_alt_name: String::new(),
            issuer_country: String::new(),
            issuer_org_name: String::new(),
            issuer_org_unit_name: String::new(),
            issuer_common_name: String::new(),
            last_alert: 0,
            ja4: String::new(),
            origin: raw_event::CaptureOrigin::default(),
        });
        let Some(AttrValue::String(alpn)) =
            attr_value(&body, RawEventAttrKind::Tls(TlsAttr::AlpnProtocol))
        else {
            panic!("ALPN protocol is a string");
        };
        assert_eq!(alpn, "h2");
    }

    #[test]
    fn list_attributes_follow_the_list_comparison_rules() {
        let strings = vec!["alpha".to_string(), "beta".to_string()];
        let string_attr = |cmp_kind, value: &str| {
            attr(
                RawEventKind::Http,
                HttpAttr::MimeTypes,
                ValueKind::String,
                cmp_kind,
                serialize(&value),
                None,
            )
        };
        let borrowed = || AttrValue::VecString(Cow::Borrowed(&strings));
        assert!(is_attr_matched(
            borrowed(),
            &string_attr(AttrCmpKind::Contain, "beta")
        ));
        assert!(!is_attr_matched(
            borrowed(),
            &string_attr(AttrCmpKind::Contain, "gamma")
        ));
        // A negated comparison must hold for every element.
        assert!(is_attr_matched(
            borrowed(),
            &string_attr(AttrCmpKind::NotContain, "gamma")
        ));
        assert!(!is_attr_matched(
            borrowed(),
            &string_attr(AttrCmpKind::NotContain, "beta")
        ));

        let ports = || AttrValue::VecUInt(Cow::Owned(vec![100, 200]));
        let port_attr = |cmp_kind, value: u64| {
            attr(
                RawEventKind::Conn,
                ConnAttr::DstPort,
                ValueKind::UInteger,
                cmp_kind,
                serialize(&value),
                None,
            )
        };
        assert!(is_attr_matched(
            ports(),
            &port_attr(AttrCmpKind::Equal, 200)
        ));
        assert!(is_attr_matched(
            ports(),
            &port_attr(AttrCmpKind::NotEqual, 300)
        ));
        assert!(!is_attr_matched(
            ports(),
            &port_attr(AttrCmpKind::NotEqual, 200)
        ));

        let mut range = port_attr(AttrCmpKind::OpenRange, 100);
        range.second_value = Some(serialize(&200_u64));
        assert!(!is_attr_matched(AttrValue::UInt(100), &range));
        assert!(is_attr_matched(AttrValue::UInt(150), &range));
        range.cmp_kind = AttrCmpKind::CloseRange;
        assert!(is_attr_matched(AttrValue::UInt(100), &range));
        assert!(is_attr_matched(AttrValue::UInt(200), &range));
        range.cmp_kind = AttrCmpKind::NotCloseRange;
        assert!(is_attr_matched(AttrValue::UInt(201), &range));
        // A range without its second value never matches.
        range.second_value = None;
        assert!(!is_attr_matched(AttrValue::UInt(150), &range));
    }

    #[test]
    fn raw_byte_attributes_compare_as_strings_or_byte_vectors() {
        let options: Vec<Vec<u8>> = vec![vec![1], vec![0x01, 0x02, 0x03]];
        let slices: Vec<&[u8]> = options.iter().map(Vec::as_slice).collect();
        let data_attr = |value_kind, cmp_kind, first_value| {
            attr(
                RawEventKind::Dhcp,
                DhcpAttr::OptionData,
                value_kind,
                cmp_kind,
                first_value,
                None,
            )
        };
        let list = || AttrValue::VecRawList(Cow::Borrowed(&slices));
        assert!(is_attr_matched(
            list(),
            &data_attr(ValueKind::Vector, AttrCmpKind::Contain, vec![0x02, 0x03])
        ));
        assert!(is_attr_matched(
            list(),
            &data_attr(ValueKind::Vector, AttrCmpKind::NotContain, vec![0xff])
        ));
        assert!(!is_attr_matched(
            list(),
            &data_attr(ValueKind::Vector, AttrCmpKind::NotContain, vec![0x01])
        ));

        let raw = AttrValue::VecRaw(b"synthetic payload");
        assert!(is_attr_matched(
            raw,
            &data_attr(
                ValueKind::String,
                AttrCmpKind::Contain,
                serialize(&"payload")
            )
        ));
        // Any other value kind never matches raw bytes.
        assert!(!is_attr_matched(
            AttrValue::VecRaw(b"synthetic payload"),
            &data_attr(ValueKind::UInteger, AttrCmpKind::Contain, serialize(&1_u64))
        ));
    }

    #[test]
    fn ftp_and_dcerpc_lists_read_nothing_when_empty() {
        let ftp = RawEventBody::Ftp(raw_event::Ftp {
            orig_addr: ip("192.0.2.1"),
            orig_port: 50000,
            resp_addr: ip("198.51.100.1"),
            resp_port: 21,
            proto: 6,
            start_time: 0,
            duration: 0,
            orig_pkts: 0,
            resp_pkts: 0,
            orig_l2_bytes: 0,
            resp_l2_bytes: 0,
            user: "anonymous".to_string(),
            password: "synthetic".to_string(),
            commands: Vec::new(),
            part: 1,
            origin: raw_event::CaptureOrigin::default(),
        });
        assert!(
            attr_value(
                &ftp,
                RawEventAttrKind::Ftp(attrievent::attribute::FtpAttr::Command)
            )
            .is_none()
        );
        assert!(matches!(
            attr_value(
                &ftp,
                RawEventAttrKind::Ftp(attrievent::attribute::FtpAttr::User)
            ),
            Some(AttrValue::String("anonymous"))
        ));
    }

    #[test]
    fn format_dce_uuid_produces_canonical_text() {
        // Wire bytes for UUID 12345678-1234-5678-1234-56789abcdef0 in DCE/RPC layout.
        let wire = [
            0x78, 0x56, 0x34, 0x12, 0x34, 0x12, 0x78, 0x56, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc,
            0xde, 0xf0,
        ];
        assert_eq!(
            super::format_dce_uuid(u128::from_be_bytes(wire)),
            "12345678-1234-5678-1234-56789abcdef0"
        );
    }

    #[test]
    fn collect_request_part_splits_and_rejects_malformed_entries() {
        let request = vec!["0:1".to_string(), "2:3".to_string()];
        assert_eq!(
            super::collect_request_part(&request, true),
            Some(vec![0, 2])
        );
        assert_eq!(
            super::collect_request_part(&request, false),
            Some(vec![1, 3])
        );
        let malformed = vec!["0:1".to_string(), "invalid".to_string()];
        assert_eq!(super::collect_request_part(&malformed, true), None);
        assert_eq!(super::collect_request_part(&[], true), None);
    }

    #[test]
    fn addresses_compare_by_value() {
        let addr: IpAddr = ip("192.0.2.1");
        let equal = addr_equal(RawEventKind::Conn, ConnAttr::SrcAddr, "192.0.2.1", 1.0);
        assert!(is_attr_matched(AttrValue::Addr(addr), &equal));
        assert!(!is_attr_matched(AttrValue::Addr(ip("192.0.2.2")), &equal));
    }

    /// Returns `value` as text: a scalar as it prints, a list as its
    /// elements joined by `|`.
    fn text(value: AttrValue<'_>) -> String {
        fn join<T: ToString>(items: &[T]) -> String {
            items
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("|")
        }
        match value {
            AttrValue::Addr(addr) => addr.to_string(),
            AttrValue::Bool(value) => value.to_string(),
            AttrValue::SInt(value) => value.to_string(),
            AttrValue::UInt(value) => value.to_string(),
            AttrValue::String(value) => value.to_string(),
            AttrValue::VecAddr(items) => join(&items),
            AttrValue::VecBool(items) => join(&items),
            AttrValue::VecSInt(items) => join(&items),
            AttrValue::VecUInt(items) => join(&items),
            AttrValue::VecString(items) => join(&items),
            AttrValue::VecRaw(bytes) => format!("{bytes:?}"),
            AttrValue::VecRawList(items) => format!("{items:?}"),
        }
    }

    /// Asserts that each attribute of `A` reads, from `body` of `kind`, the
    /// text `expected` gives for it, and that `expected` names every
    /// attribute of `A`.
    fn check_values<A>(kind: RawEventKind, body: &RawEventBody, expected: &[(A, &str)])
    where
        A: IntoEnumIterator + Display + PartialEq,
    {
        for attr in A::iter() {
            let name = attr.to_string();
            let (_, want) = expected
                .iter()
                .find(|(listed, _)| *listed == attr)
                .unwrap_or_else(|| panic!("{kind:?} {name} has no expected value"));
            let parsed =
                raw_event_attribute(kind, &name).unwrap_or_else(|e| panic!("{kind:?} {name}: {e}"));
            let value = attr_value(body, parsed).unwrap_or_else(|| panic!("{kind:?} {name}"));
            assert_eq!(text(value), *want, "{kind:?} {name}");
        }
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn each_attribute_of_the_endpoint_kinds_reads_its_field() {
        use CreateRemoteThreadAttr as Crt;
        use DriverLoadAttr as Dl;
        use ProcessAccessAttr as Pa;
        use ProcessCreateAttr as Pc;
        use RawAccessReadAttr as Rar;
        use RegistryObjectAddDelAttr as Roa;
        use WindowsEventLogAttr as Wel;
        check_values(
            RawEventKind::ProcessCreate,
            &RawEventBody::ProcessCreate(process_create_body(Some(0x1_0000_0001))),
            &[
                (Pc::AgentName, "agent"),
                (Pc::AgentId, "agent-id"),
                (Pc::ProcessGuid, "{process}"),
                (Pc::ProcessId, "100"),
                (Pc::Image, "C:\\synthetic.exe"),
                (Pc::FileVersion, "1.0"),
                (Pc::Description, "synthetic"),
                (Pc::Product, "product"),
                (Pc::Company, "company"),
                (Pc::OriginalFileName, "synthetic.exe"),
                (Pc::CommandLine, "synthetic.exe /run"),
                (Pc::CurrentDirectory, "C:\\"),
                (Pc::User, "user"),
                (Pc::LogonGuid, "{logon}"),
                (Pc::LogonId, "4294967295"),
                (Pc::TerminalSessionId, "1"),
                (Pc::IntegrityLevel, "High"),
                (Pc::Hashes, "SHA256=00"),
                (Pc::ParentProcessGuid, "{parent}"),
                (Pc::ParentProcessId, "99"),
                (Pc::ParentImage, "C:\\parent.exe"),
                (Pc::ParentCommandLine, "parent.exe"),
                (Pc::ParentUser, "user"),
                (Pc::LogonIdFull, "4294967297"),
            ],
        );
        check_values(
            RawEventKind::DriverLoad,
            &RawEventBody::DriverLoad(driver_load_body()),
            &[
                (Dl::AgentName, "agent"),
                (Dl::AgentId, "agent-id"),
                (Dl::ImageLoaded, "C:\\driver.sys"),
                (Dl::Hashes, "SHA256=01|MD5=02"),
                (Dl::Signed, "true"),
                (Dl::Signature, "Vendor"),
                (Dl::SignatureStatus, "Valid"),
            ],
        );
        check_values(
            RawEventKind::CreateRemoteThread,
            &RawEventBody::CreateRemoteThread(create_remote_thread_body()),
            &[
                (Crt::AgentName, "agent"),
                (Crt::AgentId, "agent-id"),
                (Crt::SourceProcessGuid, "{source}"),
                (Crt::SourceProcessId, "11"),
                (Crt::SourceImage, "C:\\source.exe"),
                (Crt::TargetProcessGuid, "{target}"),
                (Crt::TargetProcessId, "12"),
                (Crt::TargetImage, "C:\\target.exe"),
                (Crt::NewThreadId, "13"),
                (Crt::StartAddress, "0x7ff0"),
                (Crt::StartModule, "kernel32.dll"),
                (Crt::StartFunction, "LoadLibraryW"),
                (Crt::SourceUser, "source-user"),
                (Crt::TargetUser, "target-user"),
            ],
        );
        check_values(
            RawEventKind::RawAccessRead,
            &RawEventBody::RawAccessRead(raw_access_read_body()),
            &[
                (Rar::AgentName, "agent"),
                (Rar::AgentId, "agent-id"),
                (Rar::ProcessGuid, "{process}"),
                (Rar::ProcessId, "21"),
                (Rar::Image, "C:\\reader.exe"),
                (Rar::Device, "\\Device\\HarddiskVolume2"),
                (Rar::User, "user"),
            ],
        );
        check_values(
            RawEventKind::ProcessAccess,
            &RawEventBody::ProcessAccess(process_access_body()),
            &[
                (Pa::AgentName, "agent"),
                (Pa::AgentId, "agent-id"),
                (Pa::SourceProcessGuid, "{source}"),
                (Pa::SourceProcessId, "31"),
                (Pa::SourceThreadId, "32"),
                (Pa::SourceImage, "C:\\source.exe"),
                (Pa::TargetProcessGuid, "{target}"),
                (Pa::TargetProcessId, "33"),
                (Pa::TargetImage, "C:\\lsass.exe"),
                (Pa::GrantedAccess, "4294971408"),
                (Pa::CallTrace, "ntdll.dll+9d204"),
                (Pa::SourceUser, "source-user"),
                (Pa::TargetUser, "target-user"),
            ],
        );
        check_values(
            RawEventKind::RegistryObjectAddDel,
            &RawEventBody::RegistryObjectAddDel(registry_object_add_del_body()),
            &[
                (Roa::AgentName, "agent"),
                (Roa::AgentId, "agent-id"),
                (Roa::EventType, "CreateKey"),
                (Roa::ProcessGuid, "{process}"),
                (Roa::ProcessId, "41"),
                (Roa::Image, "C:\\reg.exe"),
                (Roa::TargetObject, "HKLM\\Software\\Synthetic"),
                (Roa::User, "user"),
            ],
        );
        check_values(
            RawEventKind::WindowsEventLog,
            &RawEventBody::WindowsEventLog(windows_event_log_body()),
            &[
                (Wel::Channel, "Security"),
                (Wel::Provider, "Microsoft-Windows-Security-Auditing"),
                (Wel::EventId, "4624"),
                (Wel::Version, "2"),
                (Wel::Level, "4"),
                (Wel::Task, "12544"),
                (Wel::Opcode, "0"),
                (Wel::Keywords, "9232379236109516800"),
                (Wel::RecordId, "123456789012"),
                (Wel::Computer, "endpoint-host"),
                (Wel::UserSid, "S-1-5-18"),
                (
                    Wel::EventData,
                    "TargetUserName=alice|=line 1\n\tline 2|Empty=",
                ),
                (Wel::UserDataXml, "<UserData/>"),
            ],
        );
        check_values(
            RawEventKind::Journald,
            &RawEventBody::Journald(journald_body()),
            &[(
                JournaldAttr::Fields,
                "MESSAGE=session opened|_BOOT_ID=0abcff|EMPTY=",
            )],
        );
        check_values(
            RawEventKind::Auditd,
            &RawEventBody::Auditd(auditd_body()),
            &[
                (AuditdAttr::Serial, "9001"),
                (AuditdAttr::Records, "SYSCALL:arch=c000003e syscall=59|EOE:"),
            ],
        );
    }

    /// Checks display-name lookup, complete enum coverage, value and type.
    fn check_typed_values<'a, A>(
        kind: RawEventKind,
        body: &'a RawEventBody,
        expected: &[(A, AttrValue<'a>)],
    ) where
        A: IntoEnumIterator + Display + PartialEq,
    {
        assert_eq!(A::iter().count(), expected.len(), "{kind:?}");
        for attribute in A::iter() {
            let name = attribute.to_string();
            let (_, want) = expected.iter().find(|(a, _)| *a == attribute).unwrap();
            let parsed = raw_event_attribute(kind, &name).unwrap();
            let value = attr_value(body, parsed).unwrap();
            let equal = match (&value, want) {
                (AttrValue::String(a), AttrValue::String(b)) => a == b,
                (AttrValue::UInt(a), AttrValue::UInt(b)) => a == b,
                (AttrValue::SInt(a), AttrValue::SInt(b)) => a == b,
                (AttrValue::Bool(a), AttrValue::Bool(b)) => a == b,
                (AttrValue::VecString(a), AttrValue::VecString(b)) => a == b,
                _ => false,
            };
            assert!(equal, "{kind:?} {name}: {}", text(value));
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn sysmon_amsi_etw_attributes_read_their_fields_and_types() {
        use AmsiAttr as A;
        use AttrValue::{Bool, SInt, String as Str, UInt, VecString};
        use EtwAttr as E;
        use SysmonConfigChangeAttr as C;
        use SysmonErrorAttr as Error;
        use SysmonServiceStateChangeAttr as S;
        check_typed_values(
            RawEventKind::SysmonServiceStateChange,
            &RawEventBody::SysmonServiceStateChange(sysmon_service_state_change_body()),
            &[
                (S::AgentName, Str("service-agent")),
                (S::AgentId, Str("service-agent-id")),
                (S::State, Str("Started")),
                (S::Version, Str("15.15")),
                (S::SchemaVersion, Str("4.90")),
            ],
        );
        check_typed_values(
            RawEventKind::SysmonConfigChange,
            &RawEventBody::SysmonConfigChange(sysmon_config_change_body()),
            &[
                (C::AgentName, Str("config-agent")),
                (C::AgentId, Str("config-agent-id")),
                (C::Configuration, Str("C:\\sysmon.xml")),
                (C::ConfigurationFileHash, Str("SHA256=abcdef")),
            ],
        );
        check_typed_values(
            RawEventKind::SysmonError,
            &RawEventBody::SysmonError(sysmon_error_body()),
            &[
                (Error::AgentName, Str("error-agent")),
                (Error::AgentId, Str("error-agent-id")),
                (Error::Id, Str("255")),
                (Error::Description, Str("error description\n\tdetail")),
            ],
        );
        check_typed_values(
            RawEventKind::Amsi,
            &RawEventBody::Amsi(amsi_body()),
            &[
                (A::AppName, Str("PowerShell")),
                (A::AppFamily, Str("script")),
                (A::ContentName, Str("script.ps1")),
                (A::Session, UInt(u64::MAX)),
                (A::ProcessId, UInt(u64::from(u32::MAX))),
                (A::ProcessStartTime, SInt(-123)),
                (A::ProcessImage, Str("C:\\powershell.exe")),
                (A::UserSid, Str("S-1-5-18")),
                (A::ContentState, Str("captured")),
                (A::ContentText, Str("Write-Host 'hello'\n\t")),
                (
                    A::ContentBytes,
                    VecString(Cow::Owned(vec!["007fab".to_string()])),
                ),
                (A::OriginalSize, UInt(u64::MAX - 1)),
                (A::Truncated, Bool(true)),
                (A::ContentSha256, Str("content-hash")),
                (A::StoredSha256, Str("stored-hash")),
                (A::SuppressedCount, UInt(u64::MAX - 2)),
                (A::ProviderDropped, UInt(u64::MAX - 3)),
            ],
        );
        check_typed_values(
            RawEventKind::Etw,
            &RawEventBody::Etw(etw_body()),
            &[
                (E::Provider, Str("Microsoft-Windows-Synthetic")),
                (
                    E::ProviderGuid,
                    VecString(Cow::Owned(vec![
                        "11223344-5566-7788-99aa-bbccddeeff00".to_string(),
                    ])),
                ),
                (E::EventId, UInt(u64::from(u16::MAX))),
                (E::Version, UInt(u64::from(u8::MAX))),
                (E::Level, UInt(4)),
                (E::Opcode, UInt(2)),
                (E::Task, UInt(1234)),
                (E::Keywords, UInt(u64::MAX)),
                (E::ProcessId, UInt(u64::from(u32::MAX))),
                (E::ThreadId, UInt(u64::from(u32::MAX - 1))),
                (E::ProcessStartTime, SInt(-456)),
                (E::ProcessImage, Str("C:\\provider.exe")),
                (
                    E::Properties,
                    VecString(Cow::Owned(vec![
                        "Message=line 1\n\tline 2".to_string(),
                        "Bytes=007fab".to_string(),
                        "Empty=".to_string(),
                        "EmptyBytes=".to_string(),
                        "=unnamed".to_string(),
                    ])),
                ),
            ],
        );
    }

    #[test]
    fn computed_strings_match_conditions_and_preserve_empty_values() {
        let mut amsi = amsi_body();
        for (bytes, expected) in [(vec![0x00, 0x7f, 0xab], "007fab"), (vec![], "")] {
            amsi.content_bytes = Some(bytes);
            let body = RawEventBody::Amsi(amsi.clone());
            let value = attr_value(&body, RawEventAttrKind::Amsi(AmsiAttr::ContentBytes)).unwrap();
            let AttrValue::VecString(values) = &value else {
                panic!("hex string expected")
            };
            assert_eq!(values.as_ref(), &[expected]);
            let condition = string_attr(
                RawEventKind::Amsi,
                AmsiAttr::ContentBytes,
                AttrCmpKind::Contain,
                expected,
                1.0,
            );
            assert!(is_attr_matched(value, &condition));
            assert_score(
                score_of(
                    &on_endpoint(body),
                    policy(1, vec![condition], Vec::new(), 0.0),
                ),
                1.0,
            );
            let body = RawEventBody::Amsi(amsi.clone());
            for cmp in [AttrCmpKind::Contain, AttrCmpKind::NotContain] {
                let condition =
                    string_attr(RawEventKind::Amsi, AmsiAttr::ContentBytes, cmp, "ff", 1.0);
                assert_score(
                    score_of(
                        &on_endpoint(body.clone()),
                        policy(1, vec![condition], Vec::new(), 0.0),
                    ),
                    if cmp == AttrCmpKind::NotContain {
                        1.0
                    } else {
                        0.0
                    },
                );
            }
        }
        let body = RawEventBody::Etw(etw_body());
        let condition = string_attr(
            RawEventKind::Etw,
            EtwAttr::ProviderGuid,
            AttrCmpKind::Contain,
            "11223344-5566-7788-99aa-bbccddeeff00",
            1.0,
        );
        assert!(is_attr_matched(
            attr_value(&body, RawEventAttrKind::Etw(EtwAttr::ProviderGuid)).unwrap(),
            &condition
        ));
        let properties = string_attr(
            RawEventKind::Etw,
            EtwAttr::Properties,
            AttrCmpKind::Contain,
            "Bytes=007fab",
            1.0,
        );
        assert_score(
            score_of(
                &on_endpoint(body),
                policy(1, vec![condition, properties], Vec::new(), 0.0),
            ),
            2.0,
        );
        let mut etw = etw_body();
        etw.properties.clear();
        let body = RawEventBody::Etw(etw);
        let value = attr_value(&body, RawEventAttrKind::Etw(EtwAttr::Properties)).unwrap();
        assert!(matches!(value, AttrValue::VecString(values) if values.is_empty()));
    }

    #[test]
    fn absent_amsi_etw_fields_read_nothing_and_match_no_condition() {
        use AmsiAttr as A;
        use EtwAttr as E;
        let mut amsi = amsi_body();
        amsi.content_name = None;
        amsi.session = None;
        amsi.process_id = None;
        amsi.process_start_time = None;
        amsi.process_image = None;
        amsi.user_sid = None;
        amsi.content_text = None;
        amsi.content_bytes = None;
        amsi.stored_sha256 = None;
        amsi.suppressed_count = None;
        let mut etw = etw_body();
        etw.process_start_time = None;
        etw.process_image = None;
        let amsi_attrs = [
            (A::ContentName.to_string(), ValueKind::String),
            (A::Session.to_string(), ValueKind::UInteger),
            (A::ProcessId.to_string(), ValueKind::UInteger),
            (A::ProcessStartTime.to_string(), ValueKind::Integer),
            (A::ProcessImage.to_string(), ValueKind::String),
            (A::UserSid.to_string(), ValueKind::String),
            (A::ContentText.to_string(), ValueKind::String),
            (A::ContentBytes.to_string(), ValueKind::String),
            (A::StoredSha256.to_string(), ValueKind::String),
            (A::SuppressedCount.to_string(), ValueKind::UInteger),
        ];
        let etw_attrs = [
            (E::ProcessStartTime.to_string(), ValueKind::Integer),
            (E::ProcessImage.to_string(), ValueKind::String),
        ];
        for (body, attributes) in [
            (RawEventBody::Amsi(amsi), amsi_attrs.as_slice()),
            (RawEventBody::Etw(etw), etw_attrs.as_slice()),
        ] {
            let kind = kind_of(&body);
            for (name, _) in attributes {
                assert!(
                    attr_value(&body, raw_event_attribute(kind, name).unwrap()).is_none(),
                    "{kind:?} {name}"
                );
            }
            let record = on_endpoint(body);
            for (name, value_kind) in attributes {
                let value = match value_kind {
                    ValueKind::String => serialize(&""),
                    ValueKind::Integer => serialize(&0_i64),
                    ValueKind::UInteger => serialize(&0_u64),
                    _ => unreachable!("only string and integer fields are optional here"),
                };
                let comparisons = if *value_kind == ValueKind::String {
                    [AttrCmpKind::Contain, AttrCmpKind::NotContain]
                } else {
                    [AttrCmpKind::Equal, AttrCmpKind::NotEqual]
                };
                for cmp in comparisons {
                    let condition = attr(kind, name, *value_kind, cmp, value.clone(), Some(1.0));
                    assert_score(
                        score_of(&record, policy(1, vec![condition], Vec::new(), 0.0)),
                        0.0,
                    );
                }
            }
        }
    }

    #[test]
    fn kinds_without_a_body_have_no_attributes() {
        assert!(raw_event_attribute(RawEventKind::WindowsEventLog, "Event ID").is_ok());
        assert!(raw_event_attribute(RawEventKind::Dhcp, "VLAN").is_ok());
        for kind in [
            RawEventKind::HostState,
            RawEventKind::Dhcpv6,
            RawEventKind::Ndp,
        ] {
            for name in ["Event ID", "Input Port", "Channel VLAN", "VLAN", ""] {
                assert!(raw_event_attribute(kind, name).is_err(), "{kind:?} {name}");
            }
        }
    }

    #[test]
    fn endpoint_attributes_read_nothing_from_a_body_of_another_kind() {
        fn check<A: IntoEnumIterator + Display>(kind: RawEventKind) {
            let mut bodies = header_bodies();
            bodies.extend([
                conn_body(ip("192.0.2.1"), ip("198.51.100.1")),
                http_body(ip("192.0.2.1"), ip("198.51.100.1")),
                dns_body(ip("192.0.2.1"), ip("198.51.100.1")),
                arp_body(ip("192.0.2.1"), ip("198.51.100.1")),
                netflow5_body(ip("192.0.2.1"), ip("198.51.100.1")),
                netflow9_body(ip("192.0.2.1"), ip("198.51.100.1")),
            ]);
            for body in bodies {
                if kind_of(&body) == kind {
                    continue;
                }
                for attr in A::iter() {
                    let name = attr.to_string();
                    let parsed = raw_event_attribute(kind, &name).unwrap();
                    assert!(attr_value(&body, parsed).is_none(), "{kind:?} {name}");
                }
            }
        }
        check::<attrievent::attribute::ConnAttr>(RawEventKind::Conn);
        check::<attrievent::attribute::DnsAttr>(RawEventKind::Dns);
        check::<attrievent::attribute::HttpAttr>(RawEventKind::Http);
        check::<attrievent::attribute::RdpAttr>(RawEventKind::Rdp);
        check::<attrievent::attribute::SmtpAttr>(RawEventKind::Smtp);
        check::<attrievent::attribute::NtlmAttr>(RawEventKind::Ntlm);
        check::<attrievent::attribute::KerberosAttr>(RawEventKind::Kerberos);
        check::<attrievent::attribute::SshAttr>(RawEventKind::Ssh);
        check::<attrievent::attribute::DceRpcAttr>(RawEventKind::DceRpc);
        check::<attrievent::attribute::FtpAttr>(RawEventKind::Ftp);
        check::<attrievent::attribute::MqttAttr>(RawEventKind::Mqtt);
        check::<attrievent::attribute::LdapAttr>(RawEventKind::Ldap);
        check::<attrievent::attribute::TlsAttr>(RawEventKind::Tls);
        check::<attrievent::attribute::SmbAttr>(RawEventKind::Smb);
        check::<attrievent::attribute::NfsAttr>(RawEventKind::Nfs);
        check::<attrievent::attribute::BootpAttr>(RawEventKind::Bootp);
        check::<attrievent::attribute::DhcpAttr>(RawEventKind::Dhcp);
        check::<attrievent::attribute::RadiusAttr>(RawEventKind::Radius);
        check::<attrievent::attribute::MalformedDnsAttr>(RawEventKind::MalformedDns);
        check::<attrievent::attribute::IcmpAttr>(RawEventKind::Icmp);
        check::<attrievent::attribute::ProcessCreateAttr>(RawEventKind::ProcessCreate);
        check::<attrievent::attribute::FileCreateTimeAttr>(RawEventKind::FileCreateTime);
        check::<attrievent::attribute::NetworkConnectAttr>(RawEventKind::NetworkConnect);
        check::<attrievent::attribute::ProcessTerminateAttr>(RawEventKind::ProcessTerminate);
        check::<attrievent::attribute::DriverLoadAttr>(RawEventKind::DriverLoad);
        check::<attrievent::attribute::ImageLoadAttr>(RawEventKind::ImageLoad);
        check::<attrievent::attribute::CreateRemoteThreadAttr>(RawEventKind::CreateRemoteThread);
        check::<attrievent::attribute::RawAccessReadAttr>(RawEventKind::RawAccessRead);
        check::<attrievent::attribute::ProcessAccessAttr>(RawEventKind::ProcessAccess);
        check::<attrievent::attribute::FileCreateAttr>(RawEventKind::FileCreate);
        check::<attrievent::attribute::RegistryObjectAddDelAttr>(
            RawEventKind::RegistryObjectAddDel,
        );
        check::<attrievent::attribute::RegistryValueSetAttr>(RawEventKind::RegistryValueSet);
        check::<attrievent::attribute::RegistryKeyRenameAttr>(RawEventKind::RegistryKeyRename);
        check::<attrievent::attribute::FileCreateStreamHashAttr>(
            RawEventKind::FileCreateStreamHash,
        );
        check::<attrievent::attribute::PipeEventAttr>(RawEventKind::PipeEvent);
        check::<attrievent::attribute::DnsQueryAttr>(RawEventKind::DnsQuery);
        check::<attrievent::attribute::FileDeleteAttr>(RawEventKind::FileDelete);
        check::<attrievent::attribute::ProcessTamperAttr>(RawEventKind::ProcessTamper);
        check::<attrievent::attribute::FileDeleteDetectedAttr>(RawEventKind::FileDeleteDetected);
        check::<attrievent::attribute::SysmonServiceStateChangeAttr>(
            RawEventKind::SysmonServiceStateChange,
        );
        check::<attrievent::attribute::SysmonConfigChangeAttr>(RawEventKind::SysmonConfigChange);
        check::<attrievent::attribute::SysmonErrorAttr>(RawEventKind::SysmonError);
        check::<attrievent::attribute::AmsiAttr>(RawEventKind::Amsi);
        check::<attrievent::attribute::EtwAttr>(RawEventKind::Etw);
        check::<attrievent::attribute::HostStateAttr>(RawEventKind::HostState);
        check::<attrievent::attribute::Dhcpv6Attr>(RawEventKind::Dhcpv6);
        check::<attrievent::attribute::NdpAttr>(RawEventKind::Ndp);
        check::<attrievent::attribute::Netflow5Attr>(RawEventKind::Netflow5);
        check::<attrievent::attribute::Netflow9Attr>(RawEventKind::Netflow9);
        check::<attrievent::attribute::WindowsEventLogAttr>(RawEventKind::WindowsEventLog);
        check::<attrievent::attribute::JournaldAttr>(RawEventKind::Journald);
        check::<attrievent::attribute::AuditdAttr>(RawEventKind::Auditd);
        check::<attrievent::attribute::MacosProcessExecAttr>(RawEventKind::MacosProcessExec);
        check::<attrievent::attribute::MacosProcessExitAttr>(RawEventKind::MacosProcessExit);
        check::<attrievent::attribute::MacosFileAttr>(RawEventKind::MacosFile);
        check::<attrievent::attribute::MacosNetworkAttr>(RawEventKind::MacosNetwork);
        check::<attrievent::attribute::MacosEventAttr>(RawEventKind::MacosEvent);
        check::<attrievent::attribute::ArpAttr>(RawEventKind::Arp);
    }

    #[test]
    fn list_elements_are_written_without_substitutions() {
        let unnamed = raw_event::EventData {
            name: None,
            value: "v\tw".to_string(),
        };
        assert_eq!(
            list_element_string(ListElement::EventData(&unnamed)),
            "=v\tw"
        );
        let named = raw_event::EventData {
            name: Some("n".to_string()),
            value: String::new(),
        };
        assert_eq!(list_element_string(ListElement::EventData(&named)), "n=");

        let text = text_field("k", "a b\n");
        assert_eq!(list_element_string(ListElement::LogField(&text)), "k=a b\n");
        let bytes = bytes_field("k", &[0x00, 0x7f, 0xab]);
        assert_eq!(
            list_element_string(ListElement::LogField(&bytes)),
            "k=007fab"
        );
        let empty = bytes_field("k", &[]);
        assert_eq!(list_element_string(ListElement::LogField(&empty)), "k=");

        let record = raw_event::AuditRecord {
            record_type: "PATH".to_string(),
            fields: vec![text_field("name", "/bin/sh"), bytes_field("raw", &[0x0f])],
        };
        assert_eq!(
            list_element_string(ListElement::AuditRecord(&record)),
            "PATH:name=/bin/sh raw=0f"
        );
        let bare = raw_event::AuditRecord {
            record_type: "EOE".to_string(),
            fields: Vec::new(),
        };
        assert_eq!(list_element_string(ListElement::AuditRecord(&bare)), "EOE:");
    }

    fn string_attr(
        kind: RawEventKind,
        name: impl Display,
        cmp_kind: AttrCmpKind,
        value: &str,
        weight: f64,
    ) -> PacketAttr {
        attr(
            kind,
            name,
            ValueKind::String,
            cmp_kind,
            serialize(&value),
            Some(weight),
        )
    }

    fn on_endpoint(body: RawEventBody) -> StoredDetectionEvent {
        stored(raw_event_event(time(), &endpoint_sensor(), body))
    }

    #[test]
    fn a_list_attribute_matches_when_one_element_matches() {
        let journald = on_endpoint(RawEventBody::Journald(journald_body()));
        let fields = |cmp_kind, value: &str, weight| {
            string_attr(
                RawEventKind::Journald,
                JournaldAttr::Fields,
                cmp_kind,
                value,
                weight,
            )
        };
        let attrs = vec![
            fields(AttrCmpKind::Contain, "_BOOT_ID=0abcff", 1.0),
            fields(AttrCmpKind::Contain, "MESSAGE=session", 2.0),
            fields(AttrCmpKind::Contain, "MESSAGE=closed", 4.0),
            fields(AttrCmpKind::NotContain, "MESSAGE=closed", 8.0),
            fields(AttrCmpKind::NotContain, "EMPTY=", 16.0),
        ];
        assert_score(score_of(&journald, policy(1, attrs, Vec::new(), 0.0)), 11.0);

        let auditd = on_endpoint(RawEventBody::Auditd(auditd_body()));
        let attrs = vec![
            string_attr(
                RawEventKind::Auditd,
                AuditdAttr::Records,
                AttrCmpKind::Contain,
                "SYSCALL:arch=c000003e syscall=59",
                1.0,
            ),
            string_attr(
                RawEventKind::Auditd,
                AuditdAttr::Records,
                AttrCmpKind::Contain,
                "EOE:",
                2.0,
            ),
            attr(
                RawEventKind::Auditd,
                AuditdAttr::Serial,
                ValueKind::UInteger,
                AttrCmpKind::Equal,
                serialize(&9001_u64),
                Some(4.0),
            ),
        ];
        assert_score(score_of(&auditd, policy(1, attrs, Vec::new(), 0.0)), 7.0);

        let windows = on_endpoint(RawEventBody::WindowsEventLog(windows_event_log_body()));
        let attrs = vec![string_attr(
            RawEventKind::WindowsEventLog,
            WindowsEventLogAttr::EventData,
            AttrCmpKind::Contain,
            "=line 1\n\tline 2",
            1.0,
        )];
        assert_score(score_of(&windows, policy(1, attrs, Vec::new(), 0.0)), 1.0);
    }

    #[test]
    fn a_none_scalar_field_matches_no_condition() {
        let mut body = windows_event_log_body();
        body.channel = None;
        body.provider = None;
        body.event_id = None;
        body.version = None;
        body.level = None;
        body.task = None;
        body.opcode = None;
        body.keywords = None;
        body.record_id = None;
        body.computer = None;
        body.user_sid = None;
        body.user_data_xml = None;
        let body = RawEventBody::WindowsEventLog(body);
        for attr in WindowsEventLogAttr::iter() {
            let is_list = attr == WindowsEventLogAttr::EventData;
            let name = attr.to_string();
            let read = attr_value(&body, RawEventAttrKind::WindowsEventLog(attr));
            // Only the list attribute still reads a value.
            assert_eq!(read.is_some(), is_list, "{name}");
        }
        let windows = on_endpoint(body);
        let attrs = vec![
            string_attr(
                RawEventKind::WindowsEventLog,
                WindowsEventLogAttr::Channel,
                AttrCmpKind::Contain,
                "",
                1.0,
            ),
            string_attr(
                RawEventKind::WindowsEventLog,
                WindowsEventLogAttr::Channel,
                AttrCmpKind::NotContain,
                "Security",
                2.0,
            ),
        ];
        assert_score(score_of(&windows, policy(1, attrs, Vec::new(), 0.0)), 0.0);

        let process = on_endpoint(RawEventBody::ProcessCreate(process_create_body(None)));
        let logon = |cmp_kind, value: u64, weight| {
            attr(
                RawEventKind::ProcessCreate,
                ProcessCreateAttr::LogonIdFull,
                ValueKind::UInteger,
                cmp_kind,
                serialize(&value),
                Some(weight),
            )
        };
        let attrs = vec![
            logon(AttrCmpKind::Equal, 0, 1.0),
            logon(AttrCmpKind::NotEqual, 0, 2.0),
            logon(AttrCmpKind::Greater, 0, 4.0),
        ];
        assert_score(score_of(&process, policy(1, attrs, Vec::new(), 0.0)), 0.0);
        let process = on_endpoint(RawEventBody::ProcessCreate(process_create_body(Some(7))));
        let attrs = vec![logon(AttrCmpKind::Equal, 7, 1.0)];
        assert_score(score_of(&process, policy(1, attrs, Vec::new(), 0.0)), 1.0);

        let mut auditd = auditd_body();
        auditd.serial = None;
        assert!(
            attr_value(
                &RawEventBody::Auditd(auditd),
                RawEventAttrKind::Auditd(AuditdAttr::Serial)
            )
            .is_none()
        );
    }

    #[test]
    fn a_none_list_field_reads_as_an_empty_list() {
        let mut windows = windows_event_log_body();
        windows.event_data = None;
        let mut journald = journald_body();
        journald.fields = None;
        let mut auditd = auditd_body();
        auditd.records = None;
        let cases = [
            (
                RawEventBody::WindowsEventLog(windows),
                RawEventAttrKind::WindowsEventLog(WindowsEventLogAttr::EventData),
            ),
            (
                RawEventBody::Journald(journald),
                RawEventAttrKind::Journald(JournaldAttr::Fields),
            ),
            (
                RawEventBody::Auditd(auditd),
                RawEventAttrKind::Auditd(AuditdAttr::Records),
            ),
        ];
        for (body, attr_kind) in cases {
            let Some(AttrValue::VecString(items)) = attr_value(&body, attr_kind) else {
                panic!("a list attribute reads a list of strings");
            };
            assert_eq!(items.len(), 0);
        }
    }
}
