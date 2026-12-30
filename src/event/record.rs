//! The stored form of a detection event: the event, its stamp and the
//! country codes of its endpoint addresses.

use std::{borrow::Cow, net::IpAddr};

use anyhow::{Context, Result, bail};
use review_protocol::types::{
    Detail, DetectionEvent, EmergingPatternDetail, EndpointRole, FarOutlierDetail, PatternValue,
    PrimarySubject, RawEventBody, RelatedIp, RuleLikeness, SlotDeviation, Target,
    raw_event::CaptureOrigin,
};
use serde::{Deserialize, Serialize};

use super::RawEventKey;
use crate::{ClusteringModelTypeRef, EventCategory, ModelInstance, geo::CountryLookup};

/// The bit pattern of `-0.0_f64`.
const NEGATIVE_ZERO_BITS: u64 = 0x8000_0000_0000_0000;

/// The bit pattern of `-0.0_f32`.
const NEGATIVE_ZERO_BITS_F32: u32 = 0x8000_0000;

/// The IP protocol number of TCP.
const PROTO_TCP: u8 = 6;

/// The IP protocol number of UDP.
const PROTO_UDP: u8 = 17;

/// What the receiver of a detection event records about it at receive time.
///
/// It is stored verbatim with the event and never changes afterwards.
/// [`EventDb::put`] and [`EventDb::put_unless_stored`] check nothing in it;
/// [`Store::put_endpoint_detection_event`] and
/// [`Store::put_endpoint_detection_event_unless_stored`] refuse a stamp of
/// another customer than the endpoint's.
///
/// [`EventDb::put`]: super::EventDb::put
/// [`EventDb::put_unless_stored`]: super::EventDb::put_unless_stored
/// [`Store::put_endpoint_detection_event`]: crate::Store::put_endpoint_detection_event
/// [`Store::put_endpoint_detection_event_unless_stored`]: crate::Store::put_endpoint_detection_event_unless_stored
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DetectionEventStamp {
    /// The engine instance that sent the event.
    pub engine_instance: ModelInstance,
    /// The customer the event belongs to, as the caller determines it when it
    /// stores the event.
    ///
    /// This crate checks it only for endpoint detection events. It stays as
    /// stored when the node, the sensor, the endpoint or the policy later
    /// moves to another customer or is removed.
    ///
    /// It decides who sees the event and with whose data it is deleted: the
    /// `customers` condition of an [`EventFilter`](super::EventFilter) and
    /// [`EventDb::remove_by_customer`](super::EventDb::remove_by_customer)
    /// find a customer's events by this field alone. So an event stored with
    /// a wrong customer is seen by that one and deleted with its data, and
    /// neither with its own customer's.
    pub customer_id: u32,
    /// The clustering model the event is about, if one.
    pub clustering_model_id: Option<u32>,
    /// When the model that made the detection was trained, if known.
    #[serde(with = "optional_i128_nanoseconds")]
    pub trained_at: Option<jiff::Timestamp>,
    /// The version of the engine installed when the event was received.
    pub installed_version: Option<String>,
    /// The commit of the engine installed when the event was received.
    pub installed_commit: Option<String>,
    /// The revision of the engine configuration in effect.
    pub config_revision: Option<u64>,
    /// The clustering model type of the model that produced the event, as
    /// the caller decided it at receive time; `None` for an event not
    /// produced by a clustering model. It stays as stored when the model is
    /// later retrained as another type.
    pub clustering_model_type: Option<ClusteringModelTypeRef>,
}

/// Serde adapter for an optional timestamp as optional `i128` epoch
/// nanoseconds, which holds every timestamp exactly.
///
/// jiff's own optional nanosecond adapter writes an `i128` but reads an
/// `i64`, which a format that is not self-describing, such as bincode,
/// cannot decode.
mod optional_i128_nanoseconds {
    use jiff::Timestamp;
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};

    #[allow(clippy::ref_option)] // `serde(with)` passes the field by reference.
    pub(super) fn serialize<S: Serializer>(
        time: &Option<Timestamp>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        time.map(Timestamp::as_nanosecond).serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Timestamp>, D::Error> {
        Option::<i128>::deserialize(deserializer)?
            .map(Timestamp::from_nanosecond)
            .transpose()
            .map_err(D::Error::custom)
    }
}

/// A stored detection event: the event, the stamp recorded with it, and the
/// country code of each of its endpoint addresses.
///
/// The endpoint addresses are the `orig_addr` and `resp_addr` of a
/// [`Target::RawEvent`] body that has both fields, and, for a
/// [`Target::Subject`], the host addresses of its primary subject (the IP of
/// a [`PrimarySubject::Host`], or every element of the `ips` of a
/// [`PrimarySubject::Endpoint`]) and every related IP. A body without both
/// fields, such as a Sysmon, an endpoint log, a macOS or a Netflow v5 body, has
/// no endpoint address; the addresses in a body's host header never count.
///
/// The `device_history` of a [`WindowClusterShiftDetail`], a
/// [`TimeOfWeekDeviationDetail`] or a [`TimeSeriesFirstSeenDetail`] is stored
/// and returned as received: it is not checked, cut or sorted. It is what the
/// engine was told about the device when it judged, so a later lookup of the
/// device can give another answer, and it only explains the detection. The
/// addresses in its `other_ips` are not endpoint addresses: they get no
/// country code, and no filter, count, triage policy or DAI read considers
/// them.
///
/// The `rule_likeness` of a [`FarOutlierDetail::Prefix`], a
/// [`RepeatedOutlierDetail`], a [`ClusterNoveltyDetail`] and a
/// [`ClusterInflowSurgeDetail`] is stored and returned as received too, but for
/// a negative zero in a `similarity` or an `evidence`, which becomes a positive
/// one. It is no rule match, and no filter, count, score or triage policy
/// considers it. Whether it was made with the rules now in use is for the
/// reader to tell, with [`Store::rule_outlines_digest`].
///
/// [`ClusterInflowSurgeDetail`]: review_protocol::types::ClusterInflowSurgeDetail
/// [`ClusterNoveltyDetail`]: review_protocol::types::ClusterNoveltyDetail
/// [`RepeatedOutlierDetail`]: review_protocol::types::RepeatedOutlierDetail
/// [`Store::rule_outlines_digest`]: crate::Store::rule_outlines_digest
/// [`TimeOfWeekDeviationDetail`]: review_protocol::types::TimeOfWeekDeviationDetail
/// [`TimeSeriesFirstSeenDetail`]: review_protocol::types::TimeSeriesFirstSeenDetail
/// [`WindowClusterShiftDetail`]: review_protocol::types::WindowClusterShiftDetail
#[derive(Clone, Debug, PartialEq)]
pub struct StoredDetectionEvent {
    pub(super) event: DetectionEvent,
    pub(super) stamp: DetectionEventStamp,
    /// One code per endpoint address, in [`endpoint_addresses`] order.
    pub(super) country_codes: Vec<[u8; 2]>,
}

impl StoredDetectionEvent {
    /// Returns the detection event.
    #[must_use]
    pub fn event(&self) -> &DetectionEvent {
        &self.event
    }

    /// Returns the stamp recorded with the event.
    #[must_use]
    pub fn stamp(&self) -> &DetectionEventStamp {
        &self.stamp
    }

    /// Returns each endpoint address with the country code stored for it.
    ///
    /// A host subject's IP, or an endpoint subject's `ips` in their order,
    /// comes first, then the related IPs in their order; for a raw event
    /// body, `orig_addr` comes before `resp_addr`.
    pub fn country_codes(&self) -> impl Iterator<Item = (IpAddr, [u8; 2])> + '_ {
        endpoint_addresses(&self.event).zip(self.country_codes.iter().copied())
    }

    /// Returns the detection event and the stamp, consuming the record.
    #[must_use]
    pub fn into_parts(self) -> (DetectionEvent, DetectionEventStamp) {
        (self.event, self.stamp)
    }

    /// Returns the event's category as the crate's [`EventCategory`].
    pub(super) fn category(&self) -> Option<EventCategory> {
        self.event.category.map(EventCategory::from)
    }

    /// Returns the originator-side endpoint addresses: a body's `orig_addr`,
    /// or a subject's host addresses and its related IPs observed as the
    /// source.
    pub(super) fn originator_addrs(&self) -> impl Iterator<Item = IpAddr> + '_ {
        side_addrs(&self.event, EndpointRole::Source)
    }

    /// Returns the responder-side endpoint addresses: a body's `resp_addr`,
    /// or a subject's host addresses and its related IPs observed as the
    /// destination.
    pub(super) fn responder_addrs(&self) -> impl Iterator<Item = IpAddr> + '_ {
        side_addrs(&self.event, EndpointRole::Destination)
    }

    /// Returns the `ips` and the related IPs of an endpoint subject, or
    /// `None` when the event is not about an endpoint.
    pub(super) fn endpoint_subject(&self) -> Option<(&[IpAddr], &[RelatedIp])> {
        match &self.event.target {
            Target::Subject {
                primary: PrimarySubject::Endpoint { ips, .. },
                related_ips,
                ..
            } => Some((ips, related_ips)),
            _ => None,
        }
    }

    /// Returns the stored country codes of the endpoint addresses.
    pub(super) fn stored_country_codes(&self) -> &[[u8; 2]] {
        &self.country_codes
    }

    /// Returns the ports, protocol and capture point the event is filtered by.
    ///
    /// An event about a raw event has those of the body, whose `origin` alone
    /// is read and not the event's own. An event about a subject has no more
    /// than a capture point, that of the event's `origin`: nothing in its
    /// detail is read.
    pub(super) fn traffic(&self) -> Traffic<'_> {
        match &self.event.target {
            Target::RawEvent { body, .. } => body_traffic(body),
            Target::Subject { .. } => Traffic {
                capture_point: self
                    .event
                    .origin
                    .as_ref()
                    .map(|origin| (origin.input_port.as_str(), origin.channel_vlan)),
                ..Traffic::default()
            },
        }
    }

    /// Returns whether the record is about `raw_event`.
    pub(super) fn is_about_raw_event(&self, raw_event: &RawEventKey) -> bool {
        let event = &self.event;
        event.time == raw_event.time
            && event.raw_event_kind == raw_event.raw_event_kind
            && event.sensor.as_deref() == Some(raw_event.sensor.as_str())
            && matches!(&event.target, Target::RawEvent { time, .. } if *time == raw_event.time)
    }
}

/// Returns the source and destination addresses of a body with endpoints.
///
/// The match has no wildcard, so a body added to review-protocol must be
/// placed here.
pub(super) fn body_endpoints(body: &RawEventBody) -> Option<(IpAddr, IpAddr)> {
    match body {
        RawEventBody::Arp(b) => Some((b.sender_ip, b.target_ip)),
        RawEventBody::Conn(b) => Some((b.orig_addr, b.resp_addr)),
        RawEventBody::Dns(b) => Some((b.orig_addr, b.resp_addr)),
        RawEventBody::Http(b) => Some((b.orig_addr, b.resp_addr)),
        RawEventBody::Rdp(b) => Some((b.orig_addr, b.resp_addr)),
        RawEventBody::Smtp(b) => Some((b.orig_addr, b.resp_addr)),
        RawEventBody::Ntlm(b) => Some((b.orig_addr, b.resp_addr)),
        RawEventBody::Kerberos(b) => Some((b.orig_addr, b.resp_addr)),
        RawEventBody::Ssh(b) => Some((b.orig_addr, b.resp_addr)),
        RawEventBody::DceRpc(b) => Some((b.orig_addr, b.resp_addr)),
        RawEventBody::Ftp(b) => Some((b.orig_addr, b.resp_addr)),
        RawEventBody::Mqtt(b) => Some((b.orig_addr, b.resp_addr)),
        RawEventBody::Ldap(b) => Some((b.orig_addr, b.resp_addr)),
        RawEventBody::Tls(b) => Some((b.orig_addr, b.resp_addr)),
        RawEventBody::Smb(b) => Some((b.orig_addr, b.resp_addr)),
        RawEventBody::Nfs(b) => Some((b.orig_addr, b.resp_addr)),
        RawEventBody::Bootp(b) => Some((b.orig_addr, b.resp_addr)),
        RawEventBody::Dhcp(b) => Some((b.orig_addr, b.resp_addr)),
        RawEventBody::Radius(b) => Some((b.orig_addr, b.resp_addr)),
        RawEventBody::MalformedDns(b) => Some((b.orig_addr, b.resp_addr)),
        RawEventBody::Icmp(b) => Some((b.orig_addr, b.resp_addr)),
        RawEventBody::Netflow9(b) => Some((b.orig_addr, b.resp_addr)),
        RawEventBody::ProcessCreate(_)
        | RawEventBody::FileCreateTime(_)
        | RawEventBody::NetworkConnect(_)
        | RawEventBody::ProcessTerminate(_)
        | RawEventBody::ImageLoad(_)
        | RawEventBody::FileCreate(_)
        | RawEventBody::RegistryValueSet(_)
        | RawEventBody::RegistryKeyRename(_)
        | RawEventBody::FileCreateStreamHash(_)
        | RawEventBody::PipeEvent(_)
        | RawEventBody::DnsQuery(_)
        | RawEventBody::FileDelete(_)
        | RawEventBody::ProcessTamper(_)
        | RawEventBody::FileDeleteDetected(_)
        | RawEventBody::Netflow5(_)
        | RawEventBody::DriverLoad(_)
        | RawEventBody::CreateRemoteThread(_)
        | RawEventBody::RawAccessRead(_)
        | RawEventBody::ProcessAccess(_)
        | RawEventBody::RegistryObjectAddDel(_)
        | RawEventBody::WindowsEventLog(_)
        | RawEventBody::Journald(_)
        | RawEventBody::SysmonServiceStateChange(_)
        | RawEventBody::SysmonConfigChange(_)
        | RawEventBody::SysmonError(_)
        | RawEventBody::Amsi(_)
        | RawEventBody::Etw(_)
        | RawEventBody::Auditd(_)
        | RawEventBody::EndpointVerdict(_)
        | RawEventBody::MacosProcessExec(_)
        | RawEventBody::MacosProcessExit(_)
        | RawEventBody::MacosFile(_)
        | RawEventBody::MacosNetwork(_)
        | RawEventBody::MacosEvent(_) => None,
    }
}

/// The destination port, transport protocol, VLAN and capture point of an
/// event, each `None` when the event has no such value.
#[derive(Debug, Default, Eq, PartialEq)]
pub(super) struct Traffic<'a> {
    pub(super) resp_port: Option<u16>,
    pub(super) proto: Option<u8>,
    pub(super) vlan: Option<u16>,
    /// The input port and the channel VLAN tag, which with the event's sensor
    /// are its capture channel. An inner `None` is traffic with no channel
    /// tag.
    pub(super) capture_point: Option<(&'a str, Option<u16>)>,
}

impl<'a> Traffic<'a> {
    /// Creates the values of a network body captured at `origin`.
    fn captured(resp_port: Option<u16>, proto: Option<u8>, origin: &'a CaptureOrigin) -> Self {
        Self {
            resp_port,
            proto,
            vlan: origin.vlan,
            capture_point: Some((&origin.input_port, origin.channel_vlan)),
        }
    }

    /// Creates the values of a body with no origin.
    fn uncaptured(resp_port: u16, proto: Option<u8>) -> Self {
        Self {
            resp_port: Some(resp_port),
            proto,
            ..Self::default()
        }
    }
}

/// Returns the destination port, transport protocol, VLAN and capture point
/// of a body, as stored.
///
/// The match has no wildcard, so a body added to review-protocol must be
/// placed here.
pub(super) fn body_traffic(body: &RawEventBody) -> Traffic<'_> {
    match body {
        RawEventBody::Conn(b) => Traffic::captured(Some(b.resp_port), Some(b.proto), &b.origin),
        RawEventBody::Dns(b) => Traffic::captured(Some(b.resp_port), Some(b.proto), &b.origin),
        RawEventBody::MalformedDns(b) => {
            Traffic::captured(Some(b.resp_port), Some(b.proto), &b.origin)
        }
        RawEventBody::Http(b) => Traffic::captured(Some(b.resp_port), Some(b.proto), &b.origin),
        RawEventBody::Rdp(b) => Traffic::captured(Some(b.resp_port), Some(b.proto), &b.origin),
        RawEventBody::Smtp(b) => Traffic::captured(Some(b.resp_port), Some(b.proto), &b.origin),
        RawEventBody::Ntlm(b) => Traffic::captured(Some(b.resp_port), Some(b.proto), &b.origin),
        RawEventBody::Kerberos(b) => Traffic::captured(Some(b.resp_port), Some(b.proto), &b.origin),
        RawEventBody::Ssh(b) => Traffic::captured(Some(b.resp_port), Some(b.proto), &b.origin),
        RawEventBody::DceRpc(b) => Traffic::captured(Some(b.resp_port), Some(b.proto), &b.origin),
        RawEventBody::Ftp(b) => Traffic::captured(Some(b.resp_port), Some(b.proto), &b.origin),
        RawEventBody::Mqtt(b) => Traffic::captured(Some(b.resp_port), Some(b.proto), &b.origin),
        RawEventBody::Ldap(b) => Traffic::captured(Some(b.resp_port), Some(b.proto), &b.origin),
        RawEventBody::Tls(b) => Traffic::captured(Some(b.resp_port), Some(b.proto), &b.origin),
        RawEventBody::Smb(b) => Traffic::captured(Some(b.resp_port), Some(b.proto), &b.origin),
        RawEventBody::Nfs(b) => Traffic::captured(Some(b.resp_port), Some(b.proto), &b.origin),
        RawEventBody::Bootp(b) => Traffic::captured(Some(b.resp_port), Some(b.proto), &b.origin),
        RawEventBody::Dhcp(b) => Traffic::captured(Some(b.resp_port), Some(b.proto), &b.origin),
        RawEventBody::Radius(b) => Traffic::captured(Some(b.resp_port), Some(b.proto), &b.origin),
        RawEventBody::Icmp(b) => Traffic::captured(None, Some(b.proto), &b.origin),
        RawEventBody::Arp(b) => Traffic::captured(None, None, &b.origin),
        RawEventBody::Netflow5(b) => Traffic::uncaptured(b.dst_port, Some(b.prot)),
        RawEventBody::Netflow9(b) => Traffic::uncaptured(b.resp_port, Some(b.proto)),
        RawEventBody::NetworkConnect(b) => {
            Traffic::uncaptured(b.destination_port, protocol_number(&b.protocol))
        }
        RawEventBody::ProcessCreate(_)
        | RawEventBody::FileCreateTime(_)
        | RawEventBody::ProcessTerminate(_)
        | RawEventBody::ImageLoad(_)
        | RawEventBody::FileCreate(_)
        | RawEventBody::RegistryValueSet(_)
        | RawEventBody::RegistryKeyRename(_)
        | RawEventBody::FileCreateStreamHash(_)
        | RawEventBody::PipeEvent(_)
        | RawEventBody::DnsQuery(_)
        | RawEventBody::FileDelete(_)
        | RawEventBody::ProcessTamper(_)
        | RawEventBody::FileDeleteDetected(_)
        | RawEventBody::DriverLoad(_)
        | RawEventBody::CreateRemoteThread(_)
        | RawEventBody::RawAccessRead(_)
        | RawEventBody::ProcessAccess(_)
        | RawEventBody::RegistryObjectAddDel(_)
        | RawEventBody::WindowsEventLog(_)
        | RawEventBody::Journald(_)
        | RawEventBody::SysmonServiceStateChange(_)
        | RawEventBody::SysmonConfigChange(_)
        | RawEventBody::SysmonError(_)
        | RawEventBody::Amsi(_)
        | RawEventBody::Etw(_)
        | RawEventBody::Auditd(_)
        | RawEventBody::EndpointVerdict(_)
        | RawEventBody::MacosProcessExec(_)
        | RawEventBody::MacosProcessExit(_)
        | RawEventBody::MacosFile(_)
        | RawEventBody::MacosNetwork(_)
        | RawEventBody::MacosEvent(_) => Traffic::default(),
    }
}

/// Returns the protocol number of the `protocol` text of a Sysmon
/// network-connect body, `tcp` or `udp` in any case, or `None` for any other
/// text.
fn protocol_number(protocol: &str) -> Option<u8> {
    if protocol.eq_ignore_ascii_case("tcp") {
        Some(PROTO_TCP)
    } else if protocol.eq_ignore_ascii_case("udp") {
        Some(PROTO_UDP)
    } else {
        None
    }
}

/// Returns the host addresses of a primary subject: the IP of a host, every
/// element of the `ips` of an endpoint in their order, and none for any
/// other subject.
///
/// An endpoint's `default_route_ip` is not added: it is expected to be one
/// of its `ips`, and one that is not is no host address.
fn host_ip(primary: &PrimarySubject) -> &[IpAddr] {
    match primary {
        PrimarySubject::Host { ip, .. } => std::slice::from_ref(ip),
        PrimarySubject::Endpoint { ips, .. } => ips,
        PrimarySubject::Cluster { .. }
        | PrimarySubject::Sensor
        | PrimarySubject::Network { .. } => &[],
    }
}

/// Returns the endpoint addresses of `event`, in the order their country
/// codes are stored.
fn endpoint_addresses(event: &DetectionEvent) -> impl Iterator<Item = IpAddr> + '_ {
    let (body, host, related): (Option<(IpAddr, IpAddr)>, &[IpAddr], &[RelatedIp]) =
        match &event.target {
            Target::RawEvent { body, .. } => (body_endpoints(body), &[], &[]),
            Target::Subject {
                primary,
                related_ips,
                ..
            } => (None, host_ip(primary), related_ips),
        };
    body.into_iter()
        .flat_map(|(orig, resp)| [orig, resp])
        .chain(host.iter().copied())
        .chain(related.iter().map(|related| related.ip))
}

/// Returns the endpoint addresses of one side of `event`.
///
/// The host addresses of a subject are on both sides; a related IP is on
/// the side of its endpoint role.
fn side_addrs(event: &DetectionEvent, role: EndpointRole) -> impl Iterator<Item = IpAddr> + '_ {
    let (body, host, related): (Option<IpAddr>, &[IpAddr], &[RelatedIp]) = match &event.target {
        Target::RawEvent { body, .. } => (
            body_endpoints(body).map(|(orig, resp)| match role {
                EndpointRole::Source => orig,
                EndpointRole::Destination => resp,
            }),
            &[],
            &[],
        ),
        Target::Subject {
            primary,
            related_ips,
            ..
        } => (None, host_ip(primary), related_ips),
    };
    body.into_iter().chain(host.iter().copied()).chain(
        related
            .iter()
            .filter(move |related| related.role == role)
            .map(|related| related.ip),
    )
}

/// Returns the country code of each endpoint address of `event`, looked up
/// with `lookup`, or [`crate::COUNTRY_CODE_UNRESOLVED`] for every one
/// without a lookup.
pub(super) fn country_codes(
    event: &DetectionEvent,
    lookup: Option<&dyn CountryLookup>,
) -> Vec<[u8; 2]> {
    endpoint_addresses(event)
        .map(|addr| {
            lookup.map_or(crate::util::COUNTRY_CODE_UNRESOLVED, |lookup| {
                lookup.lookup_country_code(addr)
            })
        })
        .collect()
}

/// Returns `value`, with a negative zero replaced by a positive one.
fn positive_zero(value: f64) -> f64 {
    if value.to_bits() == NEGATIVE_ZERO_BITS {
        0.0
    } else {
        value
    }
}

/// Returns whether `value` is a negative zero.
fn is_negative_zero(value: f64) -> bool {
    value.to_bits() == NEGATIVE_ZERO_BITS
}

/// Returns `value`, with a negative zero replaced by a positive one.
fn positive_zero_f32(value: f32) -> f32 {
    if is_negative_zero_f32(value) {
        0.0
    } else {
        value
    }
}

/// Returns whether `value` is a negative zero.
fn is_negative_zero_f32(value: f32) -> bool {
    value.to_bits() == NEGATIVE_ZERO_BITS_F32
}

/// Returns whether a value of a slot in `slots` is a negative zero.
fn slot_deviations_have_negative_zero(slots: &[SlotDeviation]) -> bool {
    slots
        .iter()
        .any(|slot| is_negative_zero(slot.value) || is_negative_zero(slot.centroid_value))
}

/// Replaces every negative zero among the values of `slots` by a positive one.
fn positive_zero_slot_deviations(slots: &mut [SlotDeviation]) {
    for slot in slots {
        slot.value = positive_zero(slot.value);
        slot.centroid_value = positive_zero(slot.centroid_value);
    }
}

/// Returns whether an emerging pattern detail contains a negative zero.
fn emerging_pattern_has_negative_zero(detail: &EmergingPatternDetail) -> bool {
    is_negative_zero(detail.usual_records)
        || detail.columns.iter().any(|column| match &column.value {
            PatternValue::Same { .. } => false,
            PatternValue::Range {
                low,
                high,
                usual_low,
                usual_high,
            } => [*low, *high, *usual_low, *usual_high]
                .into_iter()
                .any(is_negative_zero),
        })
}

/// Replaces negative zeros in an emerging pattern detail by positive zeros.
fn positive_zero_emerging_pattern(detail: &mut EmergingPatternDetail) {
    detail.usual_records = positive_zero(detail.usual_records);
    for column in &mut detail.columns {
        if let PatternValue::Range {
            low,
            high,
            usual_low,
            usual_high,
        } = &mut column.value
        {
            *low = positive_zero(*low);
            *high = positive_zero(*high);
            *usual_low = positive_zero(*usual_low);
            *usual_high = positive_zero(*usual_high);
        }
    }
}

/// Returns whether the similarity or evidence of a rule in `likeness` is a
/// negative zero.
fn rule_likeness_has_negative_zero(likeness: Option<&RuleLikeness>) -> bool {
    let Some(RuleLikeness::Compared { candidates, .. }) = likeness else {
        return false;
    };
    candidates
        .iter()
        .flat_map(|candidate| &candidate.members)
        .any(|member| is_negative_zero(member.similarity) || is_negative_zero(member.evidence))
}

/// Replaces every negative zero among the similarities and evidences of the
/// rules in `likeness` by a positive one.
fn positive_zero_rule_likeness(likeness: &mut Option<RuleLikeness>) {
    let Some(RuleLikeness::Compared { candidates, .. }) = likeness else {
        return;
    };
    for member in candidates
        .iter_mut()
        .flat_map(|candidate| &mut candidate.members)
    {
        member.similarity = positive_zero(member.similarity);
        member.evidence = positive_zero(member.evidence);
    }
}

/// Returns `event` with every negative zero replaced by a positive one.
///
/// `-0.0` and `0.0` are equal values with different bytes; replacing one by
/// the other keeps equal events at equal bytes.
#[allow(clippy::too_many_lines)]
fn without_negative_zeros(event: &DetectionEvent) -> Cow<'_, DetectionEvent> {
    let detail_has_negative_zero = match &event.detail {
        Detail::UnusualDestinationPattern(detail) => {
            is_negative_zero(detail.expected_mean)
                || is_negative_zero(detail.std_deviation)
                || is_negative_zero(detail.z_score)
        }
        Detail::LabelDbMatch(detail) => {
            is_negative_zero_f32(detail.match_score)
                || detail.rule_confidence.is_some_and(is_negative_zero_f32)
        }
        Detail::WindowOutlier(detail) => {
            is_negative_zero(detail.distance)
                || slot_deviations_have_negative_zero(&detail.top_slots)
        }
        Detail::WindowClusterNovelty(detail) => {
            is_negative_zero(detail.distance)
                || is_negative_zero(detail.eps)
                || slot_deviations_have_negative_zero(&detail.top_slots)
        }
        Detail::WindowClusterShift(detail) => {
            is_negative_zero(detail.distance)
                || slot_deviations_have_negative_zero(&detail.top_slots)
        }
        Detail::TimeOfWeekDeviation(detail) => {
            is_negative_zero(detail.value)
                || is_negative_zero(detail.usual_max)
                || is_negative_zero(detail.usual_mean)
                || is_negative_zero(detail.usual_std_dev)
                || detail.slots.iter().any(|slot| {
                    is_negative_zero(slot.value)
                        || is_negative_zero(slot.usual_max)
                        || is_negative_zero(slot.score)
                })
                || detail.day_total.as_ref().is_some_and(|total| {
                    is_negative_zero(total.value)
                        || is_negative_zero(total.usual_max)
                        || is_negative_zero(total.usual_mean)
                        || total.score.is_some_and(is_negative_zero)
                })
        }
        Detail::PeriodicConnections(detail) => [
            detail.destination.internal_share,
            detail.median_interval_secs,
            detail.dispersion,
            detail.sent_dispersion,
            detail.unanswered_share,
        ]
        .into_iter()
        .any(is_negative_zero),
        Detail::LargeOutboundTransfer(detail) | Detail::NewDestinationUpload(detail) => {
            is_negative_zero(detail.destination.internal_share)
        }
        Detail::ListedAddressLogon(detail) => detail
            .sources
            .iter()
            .any(|source| is_negative_zero(source.list_score)),
        Detail::EmergingPattern(detail) => emerging_pattern_has_negative_zero(detail),
        Detail::TimeSeriesFirstSeen(detail) => is_negative_zero(detail.value),
        Detail::NetworkPasswordSpray(detail) => {
            detail.usual_level.is_some_and(is_negative_zero)
                || is_negative_zero(detail.low_per_account_share)
        }
        Detail::NetworkPasswordGuessing(detail) => is_negative_zero(detail.per_hour),
        Detail::AccountEnumeration(detail) => detail.usual_level.is_some_and(is_negative_zero),
        Detail::FarOutlier(FarOutlierDetail::Prefix { rule_likeness, .. }) => {
            rule_likeness_has_negative_zero(rule_likeness.as_ref())
        }
        Detail::RepeatedOutlier(detail) => {
            rule_likeness_has_negative_zero(detail.rule_likeness.as_ref())
        }
        Detail::ClusterNovelty(detail) => {
            rule_likeness_has_negative_zero(detail.rule_likeness.as_ref())
        }
        Detail::ClusterInflowSurge(detail) => {
            rule_likeness_has_negative_zero(detail.rule_likeness.as_ref())
        }
        _ => false,
    };
    if !is_negative_zero(event.score) && !detail_has_negative_zero {
        return Cow::Borrowed(event);
    }
    let mut event = event.clone();
    event.score = positive_zero(event.score);
    match &mut event.detail {
        Detail::UnusualDestinationPattern(detail) => {
            detail.expected_mean = positive_zero(detail.expected_mean);
            detail.std_deviation = positive_zero(detail.std_deviation);
            detail.z_score = positive_zero(detail.z_score);
        }
        Detail::LabelDbMatch(detail) => {
            detail.match_score = positive_zero_f32(detail.match_score);
            detail.rule_confidence = detail.rule_confidence.map(positive_zero_f32);
        }
        Detail::WindowOutlier(detail) => {
            detail.distance = positive_zero(detail.distance);
            positive_zero_slot_deviations(&mut detail.top_slots);
        }
        Detail::WindowClusterNovelty(detail) => {
            detail.distance = positive_zero(detail.distance);
            detail.eps = positive_zero(detail.eps);
            positive_zero_slot_deviations(&mut detail.top_slots);
        }
        Detail::WindowClusterShift(detail) => {
            detail.distance = positive_zero(detail.distance);
            positive_zero_slot_deviations(&mut detail.top_slots);
        }
        Detail::TimeOfWeekDeviation(detail) => {
            detail.value = positive_zero(detail.value);
            detail.usual_max = positive_zero(detail.usual_max);
            detail.usual_mean = positive_zero(detail.usual_mean);
            detail.usual_std_dev = positive_zero(detail.usual_std_dev);
            for slot in &mut detail.slots {
                slot.value = positive_zero(slot.value);
                slot.usual_max = positive_zero(slot.usual_max);
                slot.score = positive_zero(slot.score);
            }
            if let Some(total) = &mut detail.day_total {
                total.value = positive_zero(total.value);
                total.usual_max = positive_zero(total.usual_max);
                total.usual_mean = positive_zero(total.usual_mean);
                total.score = total.score.map(positive_zero);
            }
        }
        Detail::PeriodicConnections(detail) => {
            detail.destination.internal_share = positive_zero(detail.destination.internal_share);
            detail.median_interval_secs = positive_zero(detail.median_interval_secs);
            detail.dispersion = positive_zero(detail.dispersion);
            detail.sent_dispersion = positive_zero(detail.sent_dispersion);
            detail.unanswered_share = positive_zero(detail.unanswered_share);
        }
        Detail::LargeOutboundTransfer(detail) | Detail::NewDestinationUpload(detail) => {
            detail.destination.internal_share = positive_zero(detail.destination.internal_share);
        }
        Detail::ListedAddressLogon(detail) => {
            for source in &mut detail.sources {
                source.list_score = positive_zero(source.list_score);
            }
        }
        Detail::EmergingPattern(detail) => positive_zero_emerging_pattern(detail),
        Detail::TimeSeriesFirstSeen(detail) => {
            detail.value = positive_zero(detail.value);
        }
        Detail::NetworkPasswordSpray(detail) => {
            detail.usual_level = detail.usual_level.map(positive_zero);
            detail.low_per_account_share = positive_zero(detail.low_per_account_share);
        }
        Detail::NetworkPasswordGuessing(detail) => {
            detail.per_hour = positive_zero(detail.per_hour);
        }
        Detail::AccountEnumeration(detail) => {
            detail.usual_level = detail.usual_level.map(positive_zero);
        }
        Detail::FarOutlier(FarOutlierDetail::Prefix { rule_likeness, .. }) => {
            positive_zero_rule_likeness(rule_likeness);
        }
        Detail::RepeatedOutlier(detail) => {
            positive_zero_rule_likeness(&mut detail.rule_likeness);
        }
        Detail::ClusterNovelty(detail) => {
            positive_zero_rule_likeness(&mut detail.rule_likeness);
        }
        Detail::ClusterInflowSurge(detail) => {
            positive_zero_rule_likeness(&mut detail.rule_likeness);
        }
        _ => {}
    }
    Cow::Owned(event)
}

/// Serializes `event` deterministically: equal events give equal bytes.
pub(super) fn encode_event(event: &DetectionEvent) -> Result<Vec<u8>> {
    bincode::serialize(without_negative_zeros(event).as_ref())
        .context("failed to serialize detection event")
}

/// The stored value of a record, as written.
#[derive(Serialize)]
struct RecordOut<'a> {
    #[serde(with = "serde_bytes")]
    event: &'a [u8],
    stamp: &'a DetectionEventStamp,
    country_codes: &'a [[u8; 2]],
}

/// The stored value of a record, as read, with the event still serialized.
#[derive(Deserialize)]
struct RecordIn<'a> {
    #[serde(borrow, with = "serde_bytes")]
    event: &'a [u8],
    stamp: DetectionEventStamp,
    country_codes: Vec<[u8; 2]>,
}

/// Serializes a record from the serialized event, its stamp and its country
/// codes.
pub(super) fn encode_record(
    event: &[u8],
    stamp: &DetectionEventStamp,
    country_codes: &[[u8; 2]],
) -> Result<Vec<u8>> {
    bincode::serialize(&RecordOut {
        event,
        stamp,
        country_codes,
    })
    .context("failed to serialize event record")
}

/// Decodes a stored record.
pub(super) fn decode_record(value: &[u8]) -> Result<StoredDetectionEvent> {
    let record: RecordIn = bincode::deserialize(value).context("invalid event record")?;
    let event: DetectionEvent =
        bincode::deserialize(record.event).context("invalid detection event")?;
    let addresses = endpoint_addresses(&event).count();
    if addresses != record.country_codes.len() {
        bail!(
            "{} country codes stored for {addresses} endpoint addresses",
            record.country_codes.len()
        );
    }
    Ok(StoredDetectionEvent {
        event,
        stamp: record.stamp,
        country_codes: record.country_codes,
    })
}

/// Returns the customer in the stamp of the stored record `value`.
///
/// The event is not decoded, so the customer of a record whose event cannot
/// be decoded is returned as well.
pub(super) fn decode_customer_id(value: &[u8]) -> Result<u32> {
    let record: RecordIn = bincode::deserialize(value).context("invalid event record")?;
    Ok(record.stamp.customer_id)
}

/// Returns whether the stored record `value` holds the event serialized as
/// `event` with the same engine instance and clustering model as `stamp`.
///
/// A record that cannot be decoded holds no event.
pub(super) fn is_same_event(value: &[u8], event: &[u8], stamp: &DetectionEventStamp) -> bool {
    bincode::deserialize::<RecordIn>(value).is_ok_and(|stored| {
        stored.event == event
            && stored.stamp.engine_instance == stamp.engine_instance
            && stored.stamp.clustering_model_id == stamp.clustering_model_id
    })
}

#[cfg(test)]
mod tests {
    use super::body_endpoints;
    use crate::event::fixture::{arp_body, ip};

    #[test]
    fn arp_endpoints_are_sender_then_target() {
        let sender = ip("192.0.2.1");
        let target = ip("198.51.100.2");
        assert_eq!(
            body_endpoints(&arp_body(sender, target)),
            Some((sender, target))
        );
    }
}
