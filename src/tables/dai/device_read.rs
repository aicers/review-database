//! The device reads of device identification: the device list, the IP
//! device rows and their `IPv6` networks, the device detail, the change history
//! of a device and search.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use anyhow::{Context, Result};
use ipnet::IpNet;
use review_protocol::types::{DaiObservationKind, DaiSide, DaiSoftwareSource};
use thiserror::Error;
use uuid::Uuid;

use super::{
    Dai, DaiDeviceCheck, DaiIdentifier, DaiIpActiveQuery, DaiRead, DaiVerdict, KeyReader, Snapshot,
    apply::{side_number, software_source_number},
    context::{ContextFilter, DaiCriticality},
    coverage::{DaiIpv6Visibility, subnet_of},
    cursor::DAY,
    customer_key,
    device::{
        Activity, AliasReason, AliasRow, BindingRow, ChangeEntry, ChangeKind, ChangeOp,
        ChangeReason, ChangeSource, DeviceName, DeviceRow, FixedIpRow, Identifier, IdentifierKind,
        IdentifierRow, NameSource, Origin, SeenTimes, ServiceRow, Verdict, address_key,
        binding_key, decode_address_key, decode_device_binding_key, decode_device_key,
        decode_identifier_key, decode_service_key, decode_software_key, device_key, device_prefix,
        identifier_key,
    },
    kind_from_number,
    observation::ActivityRow,
    view::{CustomerView, in_effect_at, reported_end},
};
use crate::classification::{
    DaiClassificationSummary, DaiDeviceClassification, DaiDeviceRole, DaiDeviceType,
    DaiOperatorClassification, DaiOsFamily, PackVersion,
};

/// How long an IP device row stays listed after its last seen time: 30
/// days.
const IP_DEVICE_DAYS: i64 = 30 * DAY;
/// How long after its last seen time a service is shown as not seen: 30
/// days.
const SERVICE_NOT_SEEN_AFTER: i64 = 30 * DAY;
/// The most matches one search returns.
pub const DAI_SEARCH_MAX_MATCHES: usize = 100;

/// The most ids one [`Store::dai_devices_by_id`](crate::Store::dai_devices_by_id) call takes.
pub const DAI_DEVICES_BY_ID_MAX_IDS: usize = 1_000;

/// A refusal of a whole by-id device read, returned inside `anyhow::Error`
/// so callers can use `downcast_ref`.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum DaiDevicesByIdError {
    /// The call has more than [`DAI_DEVICES_BY_ID_MAX_IDS`] ids.
    #[error("a by-id device read takes at most {DAI_DEVICES_BY_ID_MAX_IDS} ids, not {count}")]
    TooManyIds { count: usize },
}

/// Whether a device is seen.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DaiActivity {
    /// Seen within the last 90 days, or not expired yet.
    Active,
    /// Not seen for 90 days.
    NotSeen,
    /// Hidden by an operator.
    Hidden,
}

impl From<Activity> for DaiActivity {
    fn from(activity: Activity) -> Self {
        match activity {
            Activity::Active => Self::Active,
            Activity::NotSeen => Self::NotSeen,
            Activity::Hidden => Self::Hidden,
        }
    }
}

impl From<Verdict> for DaiVerdict {
    fn from(verdict: Verdict) -> Self {
        match verdict {
            Verdict::Observed => Self::Observed,
            Verdict::Confirmed => Self::Confirmed,
            Verdict::Ignored => Self::Ignored,
        }
    }
}

/// How a device came to be.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DaiOrigin {
    /// Created by an observation.
    Observation,
    /// Created by an operator import.
    Import,
}

impl From<Origin> for DaiOrigin {
    fn from(origin: Origin) -> Self {
        match origin {
            Origin::Observation => Self::Observation,
            Origin::Import => Self::Import,
        }
    }
}

/// The source of a name of a device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DaiNameSource {
    /// A DNS query name.
    DnsQuery,
    /// A DNS canonical name.
    DnsCanonical,
    /// A DNS reverse lookup name.
    DnsPtr,
    /// An NBNS name.
    Nbns,
    /// An LLMNR name.
    Llmnr,
    /// An mDNS host name.
    Mdns,
    /// A DHCP hostname.
    Dhcp,
    /// A name an operator set.
    Operator,
    /// The host name an endpoint sent with its host state tables. It counts
    /// more than a DHCP hostname and less than the name an operator set.
    Host,
}

impl From<NameSource> for DaiNameSource {
    fn from(source: NameSource) -> Self {
        match source {
            NameSource::DnsQuery => Self::DnsQuery,
            NameSource::DnsCanonical => Self::DnsCanonical,
            NameSource::DnsPtr => Self::DnsPtr,
            NameSource::Nbns => Self::Nbns,
            NameSource::Llmnr => Self::Llmnr,
            NameSource::Mdns => Self::Mdns,
            NameSource::Dhcp => Self::Dhcp,
            NameSource::Operator => Self::Operator,
            NameSource::Host => Self::Host,
        }
    }
}

/// Why a device id became an alias of another.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DaiAliasReason {
    /// The device was merged into the current one.
    Merged,
    /// An import replaced the device by the current one.
    Imported,
}

impl From<AliasReason> for DaiAliasReason {
    fn from(reason: AliasReason) -> Self {
        match reason {
            AliasReason::Merged => Self::Merged,
            AliasReason::Imported => Self::Imported,
        }
    }
}

/// The kind of a device change.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DaiChangeKind {
    Created,
    Changed,
    Merged,
    Split,
}

impl From<ChangeKind> for DaiChangeKind {
    fn from(kind: ChangeKind) -> Self {
        match kind {
            ChangeKind::Created => Self::Created,
            ChangeKind::Changed => Self::Changed,
            ChangeKind::Merged => Self::Merged,
            ChangeKind::Split => Self::Split,
        }
    }
}

/// The operation of a changed field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DaiChangeOp {
    Set,
    Add,
    Remove,
}

impl From<ChangeOp> for DaiChangeOp {
    fn from(op: ChangeOp) -> Self {
        match op {
            ChangeOp::Set => Self::Set,
            ChangeOp::Add => Self::Add,
            ChangeOp::Remove => Self::Remove,
        }
    }
}

/// What made a device change.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DaiChangeSource {
    /// An observation of the kind; `None` for a kind number no kind has. The
    /// reports of an endpoint are of the kind `EndpointReport`.
    Observation(Option<DaiObservationKind>),
    /// An operator import.
    Import,
    /// Another operator operation.
    Operator,
    /// Retention.
    Expiry,
    /// The recompute after a classification pack was applied, which changed
    /// the device's classification.
    RuleRecompute {
        /// The version the replaced classification was computed with; `None`
        /// if it was never computed or computed with no pack applied.
        from: Option<PackVersion>,
        /// The version applied.
        to: PackVersion,
    },
    /// The rule that detaches an endpoint from its device when its hardware
    /// turns out to be cloned, see
    /// [`Store::process_dai_endpoints`](crate::Store::process_dai_endpoints),
    /// or the merge of a queued pair of devices, see
    /// [`Store::merge_dai_queued_devices`](crate::Store::merge_dai_queued_devices).
    Automatic,
}

impl From<ChangeSource> for DaiChangeSource {
    fn from(source: ChangeSource) -> Self {
        match source {
            ChangeSource::Observation(number) => Self::Observation(kind_from_number(number)),
            ChangeSource::Import => Self::Import,
            ChangeSource::Operator => Self::Operator,
            ChangeSource::Expiry => Self::Expiry,
            ChangeSource::RuleRecompute { from, to } => Self::RuleRecompute { from, to },
            ChangeSource::Automatic => Self::Automatic,
        }
    }
}

/// A closed time range, `[from, to]`, in nanoseconds since the UNIX epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaiTimeRange {
    pub from: i64,
    pub to: i64,
}

impl DaiTimeRange {
    /// Returns whether `[first, last]` overlaps the range.
    pub(super) fn overlaps(self, first: i64, last: i64) -> bool {
        first <= self.to && last >= self.from
    }
}

/// The direction a page is read in from its starting key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DaiPageDirection {
    /// The rows after the starting key, in order.
    Forward,
    /// The rows before the starting key, the nearest ones, returned in
    /// order.
    Backward,
}

/// A page to read: up to `limit` rows from the key `from`, exclusive, in
/// `direction`; with no key, from the first row forward or the last row
/// backward.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiPageRequest<K> {
    pub from: Option<K>,
    pub direction: DaiPageDirection,
    pub limit: usize,
}

/// A page of rows, in order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiPage<T> {
    pub rows: Vec<T>,
    /// Whether more matching rows lie beyond the page in its direction.
    pub has_more: bool,
    /// The number of matching rows, on every page.
    pub total: usize,
}

/// Returns the page `request` selects of `rows`, which are in key order.
pub(super) fn page<K: Ord, T>(rows: Vec<(K, T)>, request: &DaiPageRequest<K>) -> DaiPage<T> {
    let total = rows.len();
    let limit = request.limit;
    match request.direction {
        DaiPageDirection::Forward => {
            let mut after: Vec<T> = rows
                .into_iter()
                .filter(|(key, _)| request.from.as_ref().is_none_or(|from| key > from))
                .map(|(_, row)| row)
                .collect();
            let has_more = after.len() > limit;
            after.truncate(limit);
            DaiPage {
                rows: after,
                has_more,
                total,
            }
        }
        DaiPageDirection::Backward => {
            let mut before: Vec<T> = rows
                .into_iter()
                .filter(|(key, _)| request.from.as_ref().is_none_or(|from| key < from))
                .map(|(_, row)| row)
                .collect();
            let has_more = before.len() > limit;
            let rows = before.split_off(before.len().saturating_sub(limit));
            DaiPage {
                rows,
                has_more,
                total,
            }
        }
    }
}

/// The filter of the device list; each field absent matches every device.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DaiDeviceFilter {
    /// Matches membership in the unknown fingerprint device index.
    pub fingerprint: Option<(super::DaiFingerprintKind, String)>,
    /// The site tokens; matched against the device's current IPs, or its
    /// latest binding when it has none.
    pub sites: Option<Vec<String>>,
    pub verdicts: Option<Vec<DaiVerdict>>,
    pub activities: Option<Vec<DaiActivity>>,
    /// A network; matched like `sites`, a location matching both when both
    /// are given.
    pub network: Option<IpNet>,
    /// Matches a device whose `[first seen, last seen]` overlaps it; a
    /// device with no seen times never matches.
    pub seen: Option<DaiTimeRange>,
    /// The device types, of any origin. Like OS family and vendor filters, it
    /// matches no empty or conflicting field.
    pub device_types: Option<Vec<DaiDeviceType>>,
    /// Matches at least one stored role, of any grade or origin.
    pub roles: Option<Vec<DaiDeviceRole>>,
    /// The OS families.
    pub os_families: Option<Vec<DaiOsFamily>>,
    /// A part of the vendor, ignoring case and surrounding whitespace; an
    /// empty one matches every device.
    pub vendor: Option<String>,
    /// `true` matches the devices whose type is empty or in conflict,
    /// `false` the others.
    pub type_unknown: Option<bool>,
    /// `true` matches the devices named in at least one identifier conflict
    /// in the state [`Open`](crate::DaiConflictState::Open), as the holder
    /// of the identifier or as one that claimed it, `false` the others.
    pub open_conflict: Option<bool>,
    /// Matches a device with at least one of the tags, ignoring case and
    /// surrounding whitespace.
    pub tags: Option<Vec<String>>,
    /// The criticalities; [`DaiCriticality::Normal`] also matches a device
    /// without one.
    pub criticalities: Option<Vec<DaiCriticality>>,
    /// A part of the owner, matched like `vendor`.
    pub owner: Option<String>,
    /// `true` matches the devices without an owner, `false` the others.
    pub without_owner: Option<bool>,
    /// Matches a device that matches at least one of the checks, as
    /// [`Store::dai_check_matches`](crate::Store::dai_check_matches) lists
    /// them; a check that is off is matched by none, and neither is
    /// [`DaiDeviceCheck::PrivilegedGroupAdded`].
    pub checks: Option<Vec<DaiDeviceCheck>>,
}

/// An IP address a device holds now.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiCurrentIp {
    pub site: String,
    pub ip: IpAddr,
    /// The start of the binding in effect now.
    pub start: i64,
}

/// A binding of a device, with its end as reads report it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiBindingSpan {
    pub site: String,
    pub ip: IpAddr,
    pub start: i64,
    /// The effective end; `None` while the binding is open.
    pub end: Option<i64>,
    /// Whether `end` is an estimate rather than a stored close.
    pub end_estimated: bool,
}

/// A row of the device list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiDeviceListRow {
    pub device: Uuid,
    /// Every old id leading to this device, ordered by alias time, then id.
    pub alias_ids: Vec<Uuid>,
    pub verdict: DaiVerdict,
    pub activity: DaiActivity,
    pub representative_name: Option<String>,
    /// `None` for a device no observation has applied to.
    pub first_seen: Option<i64>,
    pub last_seen: Option<i64>,
    /// The bindings in effect now, ordered by site, IP and start.
    pub current_ips: Vec<DaiCurrentIp>,
    /// The binding with the latest start, for a device with no current IP
    /// that has a binding.
    pub latest_binding: Option<DaiBindingSpan>,
    /// The type, OS, vendor and roles.
    pub classification: DaiClassificationSummary,
    /// The tags an operator set, ordered ignoring case.
    pub tags: Vec<String>,
    /// The person in charge an operator set.
    pub owner: Option<String>,
    /// The criticality an operator set; `None` if it is not set.
    pub criticality: Option<DaiCriticality>,
    /// The checks the device matched when they were last evaluated, without
    /// those that are off.
    pub checks: BTreeSet<DaiDeviceCheck>,
}

/// The filter of the IP device rows; each field absent matches every row.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DaiIpDeviceFilter {
    pub sites: Option<Vec<String>>,
    pub network: Option<IpNet>,
    /// Matches a row whose `[first seen, last seen]` overlaps it.
    pub seen: Option<DaiTimeRange>,
    /// Matches a row whose address is of the family.
    pub family: Option<DaiIpFamily>,
}

/// The family of an IP address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DaiIpFamily {
    /// `IPv4`.
    V4,
    /// `IPv6`.
    V6,
}

impl DaiIpFamily {
    /// Returns whether `ip` is of the family.
    fn contains(self, ip: IpAddr) -> bool {
        match self {
            Self::V4 => ip.is_ipv4(),
            Self::V6 => ip.is_ipv6(),
        }
    }
}

/// An address active with no device: a `dai ip activity` row with no
/// binding in effect at its last seen time.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiIpDeviceRow {
    /// Display-only active query answers and progress at the read time.
    pub active_query: DaiIpActiveQuery,
    pub site: String,
    pub ip: IpAddr,
    pub first_seen: i64,
    pub last_seen: i64,
}

/// The IP device rows of one `IPv6` /64 network of a site, as
/// [`Store::dai_ip_only_networks`](crate::Store::dai_ip_only_networks) groups
/// them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiIpOnlyNetwork {
    /// The site token.
    pub site: String,
    /// The /64 network, also if the filter names a smaller one.
    pub network: IpNet,
    /// The number of IP device rows grouped.
    pub address_count: usize,
    /// The earliest first seen time of the rows grouped.
    pub first_seen: i64,
    /// The latest last seen time of the rows grouped.
    pub last_seen: i64,
    /// The visibility of the network, by all its active IPs, not only by the
    /// rows grouped; `None` if it has no active IP.
    pub visibility: Option<DaiIpv6Visibility>,
}

/// A strong identifier a device holds, with when it was last confirmed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiDeviceIdentifier {
    /// The account with this canonical machine account name, from the same snapshot; otherwise none.
    pub account: Option<Uuid>,
    pub identifier: DaiIdentifier,
    /// `None` if the identifier has no ownership row.
    pub last_confirmed: Option<i64>,
    /// Whether it is a MAC that endpoints of two or more devices reported in the
    /// last 30 days, as [`Store::dai_shared_macs`](crate::Store::dai_shared_macs)
    /// counts them: that of an adapter several computers use, such as a docking
    /// station. The device that holds it need not have an endpoint. `false` for
    /// every other kind.
    pub shared_adapter: bool,
    /// The devices that held it before, the latest first, and of two it left
    /// at the same time the one that held it later first.
    ///
    /// A device is listed once for each time it held it, also the device
    /// that holds it now.
    pub earlier_owners: Vec<DaiEarlierOwner>,
}

/// A device that held an identifier before.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaiEarlierOwner {
    /// The current device id.
    pub device: Uuid,
    /// When the identifier left the device.
    pub left: i64,
}

/// A strong identifier a device held before and does not hold now.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiEarlierIdentifier {
    pub identifier: DaiIdentifier,
    /// When it last left the device.
    pub left: i64,
}

/// A name of a device.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiDeviceName {
    pub value: String,
    pub source: DaiNameSource,
    pub last_seen: i64,
}

impl From<&DeviceName> for DaiDeviceName {
    fn from(name: &DeviceName) -> Self {
        Self {
            value: name.value.clone(),
            source: name.source.into(),
            last_seen: name.last_seen,
        }
    }
}

/// A binding in a device's IP history.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiDeviceBinding {
    pub site: String,
    pub ip: IpAddr,
    pub start: i64,
    /// The effective end; `None` while the binding is open.
    pub end: Option<i64>,
    pub end_estimated: bool,
    /// The kind of the observation that started it, `EndpointReport` for a
    /// report of an endpoint; `None` for a kind number no kind has.
    pub evidence_kind: Option<DaiObservationKind>,
    /// The identifier that observation bound. It is the MAC also where endpoints
    /// of several devices reported that and one of them was chosen, so that the
    /// device need not hold it; see "MACs several devices share" in the module
    /// documentation of `dai`. It is the `EndpointId` of an endpoint for a `DHCPv6`
    /// lease whose client id (DUID) was linked to that; see "DUIDs of endpoints"
    /// there. It is the MAC that showed the device if `device_by_ndp`.
    pub evidence_identifier: DaiIdentifier,
    /// Whether that observation carried a MAC that endpoints of several devices
    /// had, and whose it was is not decided: the binding is of the device that
    /// held the MAC then, and another may have used the address. It is `false` if
    /// one of the endpoints was chosen, although the MAC is shared, and stays `true`
    /// while reports of the device's own endpoint extend the binding.
    pub shared_adapter: bool,
    /// Whether the binding is of a `DHCPv6` lease whose device neighbor discovery
    /// showed, as the client id (DUID) did not tell it: `evidence_kind` is
    /// `Dhcpv6Lease`, but the device is no more certain than by neighbor discovery.
    /// See "`DHCPv6` leases" in the module documentation of `dai`.
    pub device_by_ndp: bool,
}

/// A service of a device.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiService {
    pub port: u16,
    /// The IP protocol number.
    pub protocol: u8,
    pub external_client: bool,
    pub first_seen: i64,
    pub last_seen: i64,
    /// Whether an operator removed it.
    pub removed: bool,
    /// Whether it was last seen more than 30 days before now.
    pub not_seen: bool,
}

/// A software string of a device.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiSoftware {
    pub side: DaiSide,
    pub source: DaiSoftwareSource,
    pub text: String,
    pub first_seen: i64,
    pub last_seen: i64,
}

/// A canonical software product inferred from the device's current strings.
///
/// Storage holds one row per device and canonical product, with each distinct
/// version (including no version) occurring once. Equal product/version results
/// from multiple software strings coalesce. Each stored product row records the
/// pack version used for the device computation, matching that computation's
/// classification pack version; this type does not expose it as a field.
///
/// The software installed on the hosts of the device makes no product; see
/// [`Store::dai_device_software`](crate::Store::dai_device_software).
///
/// Product rows do not store seen times. Version times are derived from source
/// strings in the same snapshot as the rest of the device detail, so sightings
/// that only widen times are reflected without rebuilding products. See
/// [`Store::dai_device`](crate::Store::dai_device) for extraction and rebuild rules.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiSoftwareProduct {
    /// The canonical name yielded by the pack.
    pub name: String,
    /// The applied pack's display name, falling back to the canonical name.
    pub display: String,
    /// The distinct versions the hosts of the device report for the product, in
    /// text order: those of the rows of its endpoints' usable software tables
    /// whose name equals the display name the pack gives, ignoring case. Empty
    /// if the pack gives none. They come before the observed `versions`.
    pub host_versions: Vec<String>,
    /// Distinct versions, newest last seen first, then version text with absent
    /// text last. An absent version is represented by `None` and occurs at most
    /// once.
    pub versions: Vec<DaiSoftwareProductVersion>,
}

/// A product version and the combined seen times of its source strings.
///
/// Each stored version retains every distinct source identity
/// `(side, source, text)` of the software string rows that yielded it; this type
/// does not expose those identities as fields. Its earliest first and latest
/// last seen times are derived from those source strings in the same snapshot
/// as the rest of the device detail, rather than stored in the product row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiSoftwareProductVersion {
    /// Absent when the matching rule yielded no version.
    pub version: Option<String>,
    pub first_seen: i64,
    pub last_seen: i64,
}

/// A field a device change changed, its values as JSON text, `null` for
/// none.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiFieldChange {
    pub path: String,
    pub op: DaiChangeOp,
    pub before: String,
    pub after: String,
}

/// An entry of a device's change history.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiDeviceChange {
    /// The id of the device the entry was recorded under: an old id of the
    /// current device for an entry of a device merged into it.
    pub device: Uuid,
    /// The version the change gave the device it was recorded under.
    pub version: u64,
    pub kind: DaiChangeKind,
    /// The other device of the change, as its current device id. A merge
    /// entry therefore names the device itself; the absorbed ids are in
    /// the detail's aliases.
    pub related_device: Option<Uuid>,
    pub fields: Vec<DaiFieldChange>,
    pub time: i64,
    pub source: DaiChangeSource,
    /// Why the devices were merged without an operator; `None` for any other
    /// change.
    pub reason: Option<DaiChangeReason>,
}

/// What led to a merge of two devices without an operator: an endpoint on one
/// of them reported a MAC address the other one held.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiChangeReason {
    /// The endpoint.
    pub endpoint: Uuid,
    /// The MAC address, as lowercase colon-separated hex.
    pub mac: String,
}

impl From<ChangeReason> for DaiChangeReason {
    fn from(reason: ChangeReason) -> Self {
        Self {
            endpoint: reason.endpoint,
            mac: reason.mac,
        }
    }
}

impl DaiDeviceChange {
    /// Returns the entry's position in the change history, to page from.
    #[must_use]
    pub fn key(&self) -> DaiDeviceChangeKey {
        DaiDeviceChangeKey {
            time: self.time,
            device: self.device,
            version: self.version,
        }
    }
}

/// The position of an entry in a device's change history, which it orders:
/// the newest time first, then the id the entry was recorded under, then the
/// highest version first.
///
/// It never changes, also when the device is merged into another.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaiDeviceChangeKey {
    pub time: i64,
    /// The id of the device the entry was recorded under.
    pub device: Uuid,
    pub version: u64,
}

impl Ord for DaiDeviceChangeKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (Reverse(self.time), self.device, Reverse(self.version)).cmp(&(
            Reverse(other.time),
            other.device,
            Reverse(other.version),
        ))
    }
}

impl PartialOrd for DaiDeviceChangeKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// An old device id that now names the device.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiDeviceAlias {
    pub device: Uuid,
    /// When it became an alias.
    pub time: i64,
    pub reason: DaiAliasReason,
}

/// A device in detail.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiDeviceDetail {
    /// The id asked for.
    pub requested: Uuid,
    /// The current device id.
    pub device: Uuid,
    /// Whether `requested` is an old id followed through its alias.
    pub alias_followed: bool,
    /// The identifiers the device holds, machine accounts included, in the
    /// order they were added.
    pub identifiers: Vec<DaiDeviceIdentifier>,
    /// The identifiers the device held before and does not hold now, each
    /// once, those no device holds now included: the one that left it last
    /// first, and those that left at the same time by kind and value.
    pub earlier_identifiers: Vec<DaiEarlierIdentifier>,
    pub names: Vec<DaiDeviceName>,
    pub representative_name: Option<String>,
    /// Whether the device was seen as a DHCP server. This ends with the
    /// customer's history: retention clears it once the device was last seen
    /// as one longer ago than the history period, and a later observation
    /// sets it again.
    pub was_dhcp_server: bool,
    pub verdict: DaiVerdict,
    pub activity: DaiActivity,
    pub origin: DaiOrigin,
    pub operator_asset_id: Option<String>,
    /// The tags an operator set, ordered ignoring case.
    pub tags: Vec<String>,
    /// The person in charge an operator set.
    pub owner: Option<String>,
    /// The criticality an operator set; `None` if it is not set.
    pub criticality: Option<DaiCriticality>,
    /// The checks the device matched when they were last evaluated, without
    /// those that are off.
    pub checks: BTreeSet<DaiDeviceCheck>,
    /// Empty for none.
    pub memo: String,
    pub version: u64,
    pub first_seen: Option<i64>,
    pub last_seen: Option<i64>,
    /// The addresses fixed to the device, as (site token, IP), in order.
    pub fixed_ips: Vec<(String, IpAddr)>,
    /// Every binding of the device, newest start first.
    pub ip_history: Vec<DaiDeviceBinding>,
    /// Ordered by port and protocol.
    pub services: Vec<DaiService>,
    pub software: Vec<DaiSoftware>,
    /// Canonical products in name order; versions newest last sighting first.
    ///
    /// See [`DaiSoftwareProduct`] for the stored product contract and
    /// [`Store::dai_device`](crate::Store::dai_device) for extraction rules.
    pub software_products: Vec<DaiSoftwareProduct>,
    /// DHCP fingerprints of every held MAC, newest last sighting first.
    pub dhcp_fingerprints: Vec<super::DaiDhcpFingerprint>,
    /// Observed attributes, by kind number then newest last sighting first.
    pub observed_attributes: Vec<super::DaiObservedAttribute>,
    /// The type, OS and vendor of the device; empty if it was never
    /// computed.
    pub classification: DaiDeviceClassification,
    /// What an operator set of the classification, as it is stored: with a
    /// set OS name, its family is set too.
    pub operator_classification: DaiOperatorClassification,
    /// The old ids aliased to it, ordered by time and then id.
    pub aliases: Vec<DaiDeviceAlias>,
}

/// What a search text matched.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DaiSearchMatchKind {
    /// An account canonical name or stored form.
    Account,
    Ip,
    Mac,
    AssetId,
    DeviceId,
    OldDeviceId,
    Name,
    /// A valid PTR, NBNS computer or mDNS host name of an IP device row.
    ActiveQueryName,
}

/// What a search match names.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DaiSearchTarget {
    /// A current account id.
    Account(Uuid),
    /// A current device id.
    Device(Uuid),
    /// An address active with no binding in effect at its last seen time.
    IpDevice {
        site: String,
        ip: IpAddr,
        last_seen: i64,
    },
}

/// One search match.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiSearchMatch {
    pub matched: DaiSearchMatchKind,
    pub target: DaiSearchTarget,
    /// The representative name of the device `target` names; `None` if it
    /// has no name or `target` names no device.
    pub device_name: Option<String>,
}

/// The result of a search.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DaiSearchResult {
    /// At most [`DAI_SEARCH_MAX_MATCHES`] matches.
    pub matches: Vec<DaiSearchMatch>,
    /// Whether more matches were found than returned.
    pub truncated: bool,
}

/// A binding of a device as the reads hold it: (site, IP, start, row).
pub(super) type DeviceBinding = (String, IpAddr, i64, BindingRow);

/// Returns the bindings of `bindings` in effect at `now`, in their order.
pub(super) fn current_ips(bindings: &[DeviceBinding], now: i64) -> Vec<DaiCurrentIp> {
    bindings
        .iter()
        .filter(|(_, _, start, row)| in_effect_at(*start, row, now))
        .map(|(site, ip, start, _)| DaiCurrentIp {
            site: site.clone(),
            ip: *ip,
            start: *start,
        })
        .collect()
}

/// Returns whether a location (site, IP) matches the site and network
/// filters.
fn location_matches(
    sites: Option<&[String]>,
    network: Option<&IpNet>,
    site: &str,
    ip: IpAddr,
) -> bool {
    sites.is_none_or(|sites| sites.iter().any(|s| s == site))
        && network.is_none_or(|network| network.contains(&ip))
}

/// Returns whether a device classified as `classification` matches the
/// fields of `filter` on it.
fn classification_matches(
    filter: &DaiDeviceFilter,
    classification: &DaiClassificationSummary,
) -> bool {
    let device_type = classification.device_type.value();
    let vendor_part = filter.vendor.as_deref().unwrap_or_default();
    let vendor_part = vendor_part.trim().to_lowercase();
    filter
        .device_types
        .as_ref()
        .is_none_or(|types| device_type.is_some_and(|value| types.contains(value)))
        && filter.roles.as_ref().is_none_or(|roles| {
            classification
                .roles
                .iter()
                .any(|role| roles.contains(&role.value))
        })
        && filter.os_families.as_ref().is_none_or(|families| {
            let family = classification.os_family.value();
            family.is_some_and(|value| families.contains(value))
        })
        && (vendor_part.is_empty()
            || classification
                .vendor
                .value()
                .is_some_and(|vendor| vendor.to_lowercase().contains(&vendor_part)))
        && filter
            .type_unknown
            .is_none_or(|unknown| unknown == device_type.is_none())
}

/// Returns the MAC address `text` spells as `aa:bb:cc:dd:ee:ff`,
/// `aa-bb-cc-dd-ee-ff` or `aabb.ccdd.eeff`, in any case, as lowercase
/// colon-separated hex, or `None` if it spells none.
fn parse_mac(text: &str) -> Option<String> {
    let groups: Vec<&str> = if text.contains(':') {
        text.split(':').collect()
    } else if text.contains('-') {
        text.split('-').collect()
    } else {
        text.split('.').collect()
    };
    let group_len = match groups.len() {
        6 => 2,
        3 if text.contains('.') => 4,
        _ => return None,
    };
    let mut hex = String::with_capacity(12);
    for group in groups {
        if group.len() != group_len || !group.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        hex.push_str(&group.to_ascii_lowercase());
    }
    let pairs: Vec<&str> = (0..6).filter_map(|i| hex.get(i * 2..i * 2 + 2)).collect();
    Some(pairs.join(":"))
}

/// Returns the side whose `dai software strings` key byte is `number`.
pub(super) fn side_from_number(number: u8) -> Result<DaiSide> {
    [DaiSide::Client, DaiSide::Server]
        .into_iter()
        .find(|side| side_number(*side) == number)
        .with_context(|| format!("invalid DAI software side {number}"))
}

/// Returns the source whose `dai software strings` key byte is `number`.
pub(super) fn source_from_number(number: u8) -> Result<DaiSoftwareSource> {
    [
        DaiSoftwareSource::Ssh,
        DaiSoftwareSource::HttpUserAgent,
        DaiSoftwareSource::TlsCertSubject,
    ]
    .into_iter()
    .find(|source| software_source_number(*source) == number)
    .with_context(|| format!("invalid DAI software source {number}"))
}

impl Dai<'_> {
    /// Returns the customer's devices as `snapshot` holds them, in id
    /// order.
    pub(super) fn devices_in(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
    ) -> Result<Vec<(Uuid, DeviceRow)>> {
        Self::scan(&self.devices, snapshot, &customer_key(customer))?
            .into_iter()
            .map(|(key, value)| {
                let (_, device) = decode_device_key(&key)?;
                Ok((device, super::super::deserialize(&value)?))
            })
            .collect()
    }

    /// Returns every binding of `device` as `snapshot` holds it, ordered by
    /// site, IP and start.
    pub(super) fn device_bindings_in(
        &self,
        snapshot: &(impl DaiRead + ?Sized),
        customer: u32,
        device: Uuid,
    ) -> Result<Vec<DeviceBinding>> {
        let mut bindings = Vec::new();
        for (key, _) in Self::scan(
            &self.device_bindings,
            snapshot,
            &device_prefix(customer, device),
        )? {
            let (_, _, site, ip, start) = decode_device_binding_key(&key)?;
            if let Some(row) = Self::value_in::<BindingRow>(
                snapshot,
                &self.bindings,
                &binding_key(customer, &site, ip, start),
            )? {
                bindings.push((site, ip, start, row));
            }
        }
        Ok(bindings)
    }

    /// Returns the customer's devices that match `filter`, at `now`, as the
    /// page `request` selects, as
    /// [`Store::dai_devices`](crate::Store::dai_devices) describes.
    pub(crate) fn device_list(
        &self,
        customer: u32,
        filter: &DaiDeviceFilter,
        request: &DaiPageRequest<Uuid>,
        now: i64,
    ) -> Result<DaiPage<DaiDeviceListRow>> {
        let snapshot = self.db.snapshot();
        #[cfg(test)]
        super::unknown_fingerprints::run_after_read_snapshot_hook(self.db);
        // A starting id is followed through its alias like any other device
        // id, so a page from an old id starts where the current device is.
        let request = DaiPageRequest {
            from: request
                .from
                .map(|from| self.current_or_same(&snapshot, customer, from))
                .transpose()?,
            direction: request.direction,
            limit: request.limit,
        };
        let aliases = self.alias_ids_in(&snapshot, customer)?;
        let conflicting = match filter.open_conflict {
            Some(named) => Some((named, self.openly_conflicting_devices(&snapshot, customer)?)),
            None => None,
        };
        let sites = filter.sites.as_deref();
        let network = filter.network.as_ref();
        let context = ContextFilter::new(filter);
        let check_settings = self.check_settings_in(&snapshot, customer)?;
        let mut rows = Vec::new();
        for (device, row) in self.devices_in(&snapshot, customer)? {
            if let Some((kind, hash)) = &filter.fingerprint
                && !self.fingerprint_has_device(&snapshot, customer, *kind, hash, device)?
            {
                continue;
            }
            if let Some((named, devices)) = &conflicting
                && devices.contains(&device) != *named
            {
                continue;
            }
            let verdict = DaiVerdict::from(row.verdict);
            let activity = DaiActivity::from(row.activity);
            if filter
                .verdicts
                .as_ref()
                .is_some_and(|verdicts| !verdicts.contains(&verdict))
                || filter
                    .activities
                    .as_ref()
                    .is_some_and(|activities| !activities.contains(&activity))
            {
                continue;
            }
            if !context.matches(&row) {
                continue;
            }
            if let Some(range) = filter.seen {
                let (Some(first), Some(last)) = (row.first_seen, row.last_seen) else {
                    continue;
                };
                if !range.overlaps(first, last) {
                    continue;
                }
            }
            let checks = self.device_checks_in(&snapshot, customer, device, &check_settings)?;
            if filter
                .checks
                .as_ref()
                .is_some_and(|wanted| !wanted.iter().any(|check| checks.contains(check)))
            {
                continue;
            }
            let listed =
                self.device_list_row(&snapshot, customer, (device, &row), checks, &aliases, now)?;
            if !classification_matches(filter, &listed.classification) {
                continue;
            }
            let current_ips = &listed.current_ips;
            let latest_binding = &listed.latest_binding;
            if sites.is_some() || network.is_some() {
                let matched = if current_ips.is_empty() {
                    latest_binding
                        .as_ref()
                        .is_some_and(|b| location_matches(sites, network, &b.site, b.ip))
                } else {
                    current_ips
                        .iter()
                        .any(|c| location_matches(sites, network, &c.site, c.ip))
                };
                if !matched {
                    continue;
                }
            }
            rows.push((device, listed));
        }
        Ok(page(rows, &request))
    }

    /// Returns all alias ids grouped by their current device, ordered by
    /// alias time and then id. Merges already re-point aliases to survivors.
    fn alias_ids_in(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
    ) -> Result<BTreeMap<Uuid, Vec<Uuid>>> {
        let mut grouped: BTreeMap<Uuid, Vec<(i64, Uuid)>> = BTreeMap::new();
        for (key, value) in Self::scan(&self.aliases, snapshot, &customer_key(customer))? {
            let alias: AliasRow = super::super::deserialize(&value)?;
            let (_, old) = decode_device_key(&key)?;
            grouped
                .entry(alias.current)
                .or_default()
                .push((alias.time, old));
        }
        Ok(grouped
            .into_iter()
            .map(|(current, mut aliases)| {
                aliases.sort_unstable();
                (current, aliases.into_iter().map(|(_, id)| id).collect())
            })
            .collect())
    }

    /// Builds one list row from the same snapshot as its device and aliases.
    fn device_list_row(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        (device, row): (Uuid, &DeviceRow),
        checks: BTreeSet<DaiDeviceCheck>,
        aliases: &BTreeMap<Uuid, Vec<Uuid>>,
        now: i64,
    ) -> Result<DaiDeviceListRow> {
        let bindings = self.device_bindings_in(snapshot, customer, device)?;
        let current_ips = current_ips(&bindings, now);
        let latest_binding = if current_ips.is_empty() {
            bindings
                .iter()
                .max_by(|a, b| (a.2, &a.0, a.1).cmp(&(b.2, &b.0, b.1)))
                .map(|(site, ip, start, row)| {
                    let (end, end_estimated) = reported_end(row, now);
                    DaiBindingSpan {
                        site: site.clone(),
                        ip: *ip,
                        start: *start,
                        end,
                        end_estimated,
                    }
                })
        } else {
            None
        };
        Ok(DaiDeviceListRow {
            device,
            alias_ids: aliases.get(&device).cloned().unwrap_or_default(),
            verdict: row.verdict.into(),
            activity: row.activity.into(),
            representative_name: row.representative_name().map(str::to_string),
            first_seen: row.first_seen,
            last_seen: row.last_seen,
            current_ips,
            latest_binding,
            classification: self.classification_summary(snapshot, customer, device)?,
            tags: row.tags.clone(),
            owner: row.owner.clone(),
            criticality: row.criticality,
            checks,
        })
    }

    /// Returns a list row for each asked id, following aliases, from one snapshot.
    pub(crate) fn devices_by_id(
        &self,
        customer: u32,
        ids: &[Uuid],
        now: i64,
    ) -> Result<Vec<(Uuid, Option<DaiDeviceListRow>)>> {
        if ids.len() > DAI_DEVICES_BY_ID_MAX_IDS {
            return Err(DaiDevicesByIdError::TooManyIds { count: ids.len() }.into());
        }
        let snapshot = self.db.snapshot();
        let aliases = self.alias_ids_in(&snapshot, customer)?;
        let settings = self.check_settings_in(&snapshot, customer)?;
        ids.iter()
            .map(|&requested| {
                let Some(current) = self.current_device_in(&snapshot, customer, requested)? else {
                    return Ok((requested, None));
                };
                let row = Self::value_in::<DeviceRow>(
                    &snapshot,
                    &self.devices,
                    &device_key(customer, current),
                )?
                .map(|row| {
                    let checks = self.device_checks_in(&snapshot, customer, current, &settings)?;
                    self.device_list_row(
                        &snapshot,
                        customer,
                        (current, &row),
                        checks,
                        &aliases,
                        now,
                    )
                })
                .transpose()?;
                Ok((requested, row))
            })
            .collect()
    }

    /// Returns the customer's IP device rows that match `filter`, at `now`,
    /// as the page `request` selects, as
    /// [`Store::dai_ip_only_devices`](crate::Store::dai_ip_only_devices)
    /// describes.
    pub(crate) fn ip_device_list(
        &self,
        customer: u32,
        filter: &DaiIpDeviceFilter,
        request: &DaiPageRequest<(String, IpAddr)>,
        now: i64,
    ) -> Result<DaiPage<DaiIpDeviceRow>> {
        let snapshot = self.db.snapshot();
        let view = self.customer_view(&snapshot, customer)?;
        let mut rows: Vec<_> = self
            .ip_only_activity(&snapshot, customer, filter, now)?
            .into_iter()
            .map(|(site, ip, activity)| ((site.clone(), ip), (site, ip, activity)))
            .collect();
        rows.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        let selected = page(rows, request);
        // Answer histories are needed only for the rows returned on this page.
        let rows = selected
            .rows
            .into_iter()
            .map(|(site, ip, activity)| {
                Ok(DaiIpDeviceRow {
                    active_query: self.ip_active_query_in(&snapshot, &view, &site, ip, now)?,
                    site,
                    ip,
                    first_seen: activity.first_seen,
                    last_seen: activity.last_seen,
                })
            })
            .collect::<Result<_>>()?;
        Ok(DaiPage {
            rows,
            has_more: selected.has_more,
            total: selected.total,
        })
    }

    /// Returns the site, the address and the activity of each of the customer's
    /// IP device rows that match `filter`, at `now`, as `snapshot` holds them.
    fn ip_only_activity(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        filter: &DaiIpDeviceFilter,
        now: i64,
    ) -> Result<Vec<(String, IpAddr, ActivityRow)>> {
        let oldest = now.saturating_sub(IP_DEVICE_DAYS);
        let mut rows = Vec::new();
        for (key, value) in Self::scan(&self.ip_activity, snapshot, &customer_key(customer))? {
            let (_, site, ip) = decode_address_key(&key)?;
            let activity: ActivityRow = super::super::deserialize(&value)?;
            if !(oldest..=now).contains(&activity.last_seen)
                || filter.family.is_some_and(|family| !family.contains(ip))
                || !location_matches(filter.sites.as_deref(), filter.network.as_ref(), &site, ip)
                || filter
                    .seen
                    .is_some_and(|range| !range.overlaps(activity.first_seen, activity.last_seen))
            {
                continue;
            }
            if self.bound_at(snapshot, customer, &site, ip, activity.last_seen)? {
                continue;
            }
            rows.push((site, ip, activity));
        }
        Ok(rows)
    }

    /// Returns the customer's `IPv6` IP device rows that match `filter`, at
    /// `now`, grouped by site and /64, as the page `request` selects, as
    /// [`Store::dai_ip_only_networks`](crate::Store::dai_ip_only_networks)
    /// describes.
    pub(crate) fn ip_only_networks(
        &self,
        customer: u32,
        filter: &DaiIpDeviceFilter,
        request: &DaiPageRequest<(String, IpNet)>,
        now: i64,
    ) -> Result<DaiPage<DaiIpOnlyNetwork>> {
        let snapshot = self.db.snapshot();
        let mut networks: BTreeMap<(String, IpNet), DaiIpOnlyNetwork> = BTreeMap::new();
        if filter.family != Some(DaiIpFamily::V4) {
            let filter = DaiIpDeviceFilter {
                family: Some(DaiIpFamily::V6),
                ..filter.clone()
            };
            for (site, ip, activity) in self.ip_only_activity(&snapshot, customer, &filter, now)? {
                let network = subnet_of(ip)?;
                let row =
                    networks
                        .entry((site.clone(), network))
                        .or_insert_with(|| DaiIpOnlyNetwork {
                            site,
                            network,
                            address_count: 0,
                            first_seen: activity.first_seen,
                            last_seen: activity.last_seen,
                            visibility: None,
                        });
                row.address_count += 1;
                row.first_seen = row.first_seen.min(activity.first_seen);
                row.last_seen = row.last_seen.max(activity.last_seen);
            }
        }
        let mut selected = page(networks.into_iter().collect(), request);
        // Only the networks returned on this page need their other addresses.
        for row in &mut selected.rows {
            if let IpNet::V6(network) = row.network {
                row.visibility =
                    self.ipv6_visibility(&snapshot, customer, &row.site, network.network(), now)?;
            }
        }
        Ok(selected)
    }

    /// Returns whether a binding of (`customer`, `site`, `ip`) is in effect
    /// at `time` as `snapshot` holds them.
    fn bound_at(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        site: &str,
        ip: IpAddr,
        time: i64,
    ) -> Result<bool> {
        Ok(self
            .address_bindings(snapshot, customer, site, ip)?
            .iter()
            .any(|(start, row)| in_effect_at(*start, row, time)))
    }

    /// Returns the current device `device` names, in detail, at `now`, or
    /// `None` if it names no device of the customer, as
    /// [`Store::dai_device`](crate::Store::dai_device) describes.
    pub(crate) fn device_detail(
        &self,
        customer: u32,
        device: Uuid,
        now: i64,
    ) -> Result<Option<DaiDeviceDetail>> {
        let (snapshot, tables) = self
            .packs
            .context("the DAI tables were opened without the classification packs")?
            .snapshot_with_tables(self.db);
        let Some(current) = self.current_device_in(&snapshot, customer, device)? else {
            return Ok(None);
        };
        let Some(row) =
            Self::value_in::<DeviceRow>(&snapshot, &self.devices, &device_key(customer, current))?
        else {
            return Ok(None);
        };

        let identifiers = self.device_identifiers(&snapshot, customer, &row.identifiers, now)?;

        let mut ip_history: Vec<DaiDeviceBinding> = self
            .device_bindings_in(&snapshot, customer, current)?
            .into_iter()
            .map(|(site, ip, start, binding)| {
                let (end, end_estimated) = reported_end(&binding, now);
                DaiDeviceBinding {
                    site,
                    ip,
                    start,
                    end,
                    end_estimated,
                    evidence_kind: kind_from_number(binding.evidence_kind),
                    evidence_identifier: DaiIdentifier::from(&binding.evidence_identifier),
                    shared_adapter: binding.shared_mac,
                    device_by_ndp: binding.device_by_ndp,
                }
            })
            .collect();
        ip_history.sort_unstable_by(|a, b| {
            b.start
                .cmp(&a.start)
                .then_with(|| a.site.cmp(&b.site))
                .then_with(|| a.ip.cmp(&b.ip))
        });

        let prefix = device_prefix(customer, current);
        let (services, software) = self.device_services(&snapshot, &prefix, now)?;
        let (dhcp_fingerprints, observed_attributes) =
            self.device_observed(&snapshot, customer, &prefix, &row.identifiers)?;
        let check_settings = self.check_settings_in(&snapshot, customer)?;
        let aliases = self.device_aliases(&snapshot, customer, current)?;
        let ids: BTreeSet<Uuid> = aliases
            .iter()
            .map(|alias| alias.device)
            .chain([current])
            .collect();

        Ok(Some(DaiDeviceDetail {
            requested: device,
            device: current,
            alias_followed: current != device,
            identifiers,
            earlier_identifiers: self.earlier_identifiers(&snapshot, customer, &ids)?,
            names: row.names.iter().map(DaiDeviceName::from).collect(),
            representative_name: row.representative_name().map(str::to_string),
            was_dhcp_server: row.dhcp_server_seen.is_some(),
            verdict: row.verdict.into(),
            activity: row.activity.into(),
            origin: row.origin.into(),
            operator_asset_id: row.operator_asset_id.clone(),
            tags: row.tags.clone(),
            owner: row.owner.clone(),
            criticality: row.criticality,
            checks: self.device_checks_in(&snapshot, customer, current, &check_settings)?,
            memo: row.memo.clone(),
            version: row.version,
            first_seen: row.first_seen,
            last_seen: row.last_seen,
            fixed_ips: row.fixed_ips.iter().cloned().collect(),
            ip_history,
            services,
            software_products: self.device_software_products(
                &snapshot,
                (customer, &prefix),
                &row.endpoints()?,
                &tables,
                now,
            )?,
            software,
            dhcp_fingerprints,
            observed_attributes,
            classification: self.classification_in(&snapshot, customer, current)?,
            operator_classification: row.operator_classification,
            aliases,
        }))
    }

    /// Returns the identifiers `held` of a device in detail at `now`, in their
    /// order.
    fn device_identifiers(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        held: &[Identifier],
        now: i64,
    ) -> Result<Vec<DaiDeviceIdentifier>> {
        held.iter()
            .map(|id| {
                let row: Option<IdentifierRow> =
                    Self::value_in(snapshot, &self.identifiers, &identifier_key(customer, id))?;
                let mut earlier_owners = Vec::new();
                // Stored in the order they held it, so that reversing keeps
                // the later of two with the same time first.
                for owner in row.iter().flat_map(|row| row.earlier_owners.iter().rev()) {
                    earlier_owners.push(DaiEarlierOwner {
                        device: self.current_or_same(snapshot, customer, owner.device)?,
                        left: owner.left,
                    });
                }
                earlier_owners.sort_by_key(|owner| Reverse(owner.left));
                Ok(DaiDeviceIdentifier {
                    account: if id.kind == IdentifierKind::MachineAccount {
                        self.account_named_seen_by(snapshot, customer, &id.value)?
                    } else {
                        None
                    },
                    identifier: DaiIdentifier::from(id),
                    last_confirmed: row.map(|row| row.last_confirmed),
                    shared_adapter: id.kind == IdentifierKind::Mac
                        && self.is_lately_shared(snapshot, customer, &id.value, now)?,
                    earlier_owners,
                })
            })
            .collect()
    }

    /// Returns the identifiers the device with the ids `ids`, its current
    /// one and its old ones, held before and does not hold now, the latest
    /// to leave first, then by kind and value.
    ///
    /// The ownership history is stored by identifier only, so this reads
    /// every identifier of the customer.
    fn earlier_identifiers(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        ids: &BTreeSet<Uuid>,
    ) -> Result<Vec<DaiEarlierIdentifier>> {
        let mut earlier = Vec::new();
        for (key, value) in Self::scan(&self.identifiers, snapshot, &customer_key(customer))? {
            let row: IdentifierRow = super::super::deserialize(&value)?;
            if row.device.is_some_and(|device| ids.contains(&device)) {
                continue;
            }
            let left = row
                .earlier_owners
                .iter()
                .filter(|owner| ids.contains(&owner.device))
                .map(|owner| owner.left)
                .max();
            if let Some(left) = left {
                let (_, id) = decode_identifier_key(&key)?;
                earlier.push(DaiEarlierIdentifier {
                    identifier: DaiIdentifier::from(&id),
                    left,
                });
            }
        }
        earlier.sort_unstable_by(|a, b| {
            (Reverse(a.left), &a.identifier).cmp(&(Reverse(b.left), &b.identifier))
        });
        Ok(earlier)
    }

    /// Reads both observed-body lists from the same device-detail snapshot.
    fn device_observed(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        prefix: &[u8],
        identifiers: &[Identifier],
    ) -> Result<(
        Vec<super::DaiDhcpFingerprint>,
        Vec<super::DaiObservedAttribute>,
    )> {
        let mut dhcp_fingerprints = Vec::new();
        for id in identifiers
            .iter()
            .filter(|id| id.kind == IdentifierKind::Mac)
        {
            for (_, value) in Self::scan(
                &self.fingerprints,
                snapshot,
                &super::observed::fingerprint_prefix(customer, &id.value),
            )? {
                let stored: super::observed::ObservedRow = super::super::deserialize(&value)?;
                dhcp_fingerprints.push(super::DaiDhcpFingerprint {
                    mac: id.value.clone(),
                    body: stored.body,
                    first_seen: stored.first_seen,
                    last_seen: stored.last_seen,
                });
            }
        }
        dhcp_fingerprints.sort_unstable_by_key(|r| std::cmp::Reverse(r.last_seen));
        let mut observed_attributes = Vec::new();
        for (_, value) in Self::scan(&self.attributes, snapshot, prefix)? {
            let stored: super::observed::AttributeRow = super::super::deserialize(&value)?;
            observed_attributes.push(super::DaiObservedAttribute {
                kind: super::observation::body_kind(&stored.observed.body),
                body: stored.observed.body,
                site: stored.site,
                ip: stored.ip,
                first_seen: stored.observed.first_seen,
                last_seen: stored.observed.last_seen,
            });
        }
        observed_attributes
            .sort_unstable_by_key(|r| (super::kind_number(r.kind), std::cmp::Reverse(r.last_seen)));
        Ok((dhcp_fingerprints, observed_attributes))
    }

    /// Returns the services and software strings of the device whose rows
    /// have the key prefix `prefix`, each service not seen when last seen
    /// more than 30 days before `now`.
    fn device_services(
        &self,
        snapshot: &Snapshot<'_>,
        prefix: &[u8],
        now: i64,
    ) -> Result<(Vec<DaiService>, Vec<DaiSoftware>)> {
        let not_seen_before = now.saturating_sub(SERVICE_NOT_SEEN_AFTER);
        let mut services = Vec::new();
        for (key, value) in Self::scan(&self.services, snapshot, prefix)? {
            let (_, port, protocol) = decode_service_key(&key)?;
            let service: ServiceRow = super::super::deserialize(&value)?;
            services.push(DaiService {
                port,
                protocol,
                external_client: service.external_client,
                first_seen: service.first_seen,
                last_seen: service.last_seen,
                removed: service.removed,
                not_seen: service.last_seen < not_seen_before,
            });
        }
        let mut software = Vec::new();
        for (key, value) in Self::scan(&self.software, snapshot, prefix)? {
            let (_, side, source, text) = decode_software_key(&key)?;
            let times: SeenTimes = super::super::deserialize(&value)?;
            software.push(DaiSoftware {
                side: side_from_number(side)?,
                source: source_from_number(source)?,
                text,
                first_seen: times.first_seen,
                last_seen: times.last_seen,
            });
        }
        Ok((services, software))
    }

    /// Returns the page `request` selects of the change history of the
    /// device `device` names, as
    /// [`Store::dai_device_changes`](crate::Store::dai_device_changes)
    /// describes.
    pub(crate) fn device_changes(
        &self,
        customer: u32,
        device: Uuid,
        request: &DaiPageRequest<DaiDeviceChangeKey>,
    ) -> Result<DaiPage<DaiDeviceChange>> {
        let snapshot = self.db.snapshot();
        let mut rows = Vec::new();
        if let Some(current) = self.current_device_in(&snapshot, customer, device)? {
            let old = self.device_aliases(&snapshot, customer, current)?;
            for recorded in old.iter().map(|alias| alias.device).chain([current]) {
                let prefix = device_prefix(customer, recorded);
                for (key, value) in Self::scan(&self.changes, &snapshot, &prefix)? {
                    let mut reader = KeyReader::new(&key);
                    reader.u32()?;
                    let device = reader.uuid()?;
                    let version = reader.u64()?;
                    reader.finish()?;
                    let entry = ChangeEntry::decode(&value)?;
                    let position = DaiDeviceChangeKey {
                        time: entry.time,
                        device,
                        version,
                    };
                    rows.push((position, (position, entry)));
                }
            }
        }
        rows.sort_unstable_by_key(|(position, _)| *position);
        let selected = page(rows, request);
        let rows = selected
            .rows
            .into_iter()
            .map(|(position, entry)| {
                Ok(DaiDeviceChange {
                    device: position.device,
                    version: position.version,
                    kind: entry.kind.into(),
                    related_device: entry
                        .related_device
                        .map(|device| self.current_or_same(&snapshot, customer, device))
                        .transpose()?,
                    fields: entry
                        .fields
                        .into_iter()
                        .map(|field| DaiFieldChange {
                            path: field.path,
                            op: field.op.into(),
                            before: field.before,
                            after: field.after,
                        })
                        .collect(),
                    time: entry.time,
                    source: entry.source.into(),
                    reason: entry.reason.map(DaiChangeReason::from),
                })
            })
            .collect::<Result<_>>()?;
        Ok(DaiPage {
            rows,
            has_more: selected.has_more,
            total: selected.total,
        })
    }

    /// Returns the old ids aliased to `current`, ordered by time and then
    /// id.
    fn device_aliases(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        current: Uuid,
    ) -> Result<Vec<DaiDeviceAlias>> {
        let mut aliases = Vec::new();
        for (key, value) in Self::scan(&self.aliases, snapshot, &customer_key(customer))? {
            let alias: AliasRow = super::super::deserialize(&value)?;
            if alias.current == current {
                let (_, old) = decode_device_key(&key)?;
                aliases.push(DaiDeviceAlias {
                    device: old,
                    time: alias.time,
                    reason: alias.reason.into(),
                });
            }
        }
        aliases.sort_unstable_by_key(|alias| (alias.time, alias.device));
        Ok(aliases)
    }

    /// Searches the customer's devices and IP device rows for `text`, as
    /// [`Store::dai_search`](crate::Store::dai_search) describes.
    pub(crate) fn search(
        &self,
        customer: u32,
        text: &str,
        include_accounts: bool,
        now: i64,
    ) -> Result<DaiSearchResult> {
        if text.is_empty() {
            return Ok(DaiSearchResult::default());
        }
        let snapshot = self.db.snapshot();
        let mut result = self.search_in(&snapshot, customer, text, include_accounts, now)?;
        // Only the matches returned need a name.
        for found in &mut result.matches {
            if let DaiSearchTarget::Device(device) = found.target {
                found.device_name = self.device_name_in(&snapshot, customer, device)?;
            }
        }
        Ok(result)
    }

    /// Returns the representative name of the device whose current id is
    /// `device` as `snapshot` holds it, or `None` if it has none.
    fn device_name_in(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        device: Uuid,
    ) -> Result<Option<String>> {
        let row: Option<DeviceRow> =
            Self::value_in(snapshot, &self.devices, &device_key(customer, device))?;
        Ok(row.and_then(|row| row.representative_name().map(str::to_string)))
    }

    /// Returns the matches of [`search`](Self::search) for the text `text`,
    /// which is not empty, in `snapshot`, without the names of their devices.
    fn search_in(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        text: &str,
        include_accounts: bool,
        now: i64,
    ) -> Result<DaiSearchResult> {
        let view = self.customer_view(snapshot, customer)?;
        let mut found = Found::default();
        // An operator asset id is stored as imported, surrounding spaces
        // included, so it is matched against the text as given; every
        // other rule takes the text trimmed.
        let given = text;
        let text = text.trim();

        if let Ok(ip) = text.parse::<IpAddr>() {
            self.search_ip(snapshot, &view, ip, now, &mut found)?;
        }
        if let Some(mac) = parse_mac(text) {
            self.search_identifier(snapshot, customer, &Identifier::mac(&mac), &mut found)?;
        }
        self.search_identifier(
            snapshot,
            customer,
            &Identifier {
                kind: IdentifierKind::OperatorAssetId,
                value: given.to_string(),
            },
            &mut found,
        )?;
        if text.is_empty() {
            return Ok(found.finish());
        }
        if let Ok(id) = Uuid::parse_str(text) {
            if snapshot
                .value(&self.devices, &device_key(customer, id))
                .context("cannot read DAI devices")?
                .is_some()
            {
                found.push(DaiSearchMatchKind::DeviceId, DaiSearchTarget::Device(id));
            } else if let Some(current) = self.current_device_in(snapshot, customer, id)? {
                found.push(
                    DaiSearchMatchKind::OldDeviceId,
                    DaiSearchTarget::Device(current),
                );
            }
        }
        let needle = text.to_lowercase();
        for (device, row) in self.devices_in(snapshot, customer)? {
            if row
                .names
                .iter()
                .any(|name| name.value.to_lowercase().contains(&needle))
            {
                found.push(DaiSearchMatchKind::Name, DaiSearchTarget::Device(device));
            }
        }
        for (key, value) in Self::scan(&self.ip_activity, snapshot, &customer_key(customer))? {
            let (_, site, ip) = decode_address_key(&key)?;
            let activity: ActivityRow = super::super::deserialize(&value)?;
            if !(now.saturating_sub(IP_DEVICE_DAYS)..=now).contains(&activity.last_seen)
                || self.bound_at(snapshot, customer, &site, ip, activity.last_seen)?
            {
                continue;
            }
            let answers = self.active_answers_at(snapshot, customer, &site, ip, now)?;
            if answers.iter().any(|answer| {
                use super::{DaiActiveQueryResult, DaiActiveQueryValue};
                let DaiActiveQueryResult::Value(value) = &answer.value else {
                    return false;
                };
                match value {
                    DaiActiveQueryValue::Ptr(names) => names
                        .iter()
                        .any(|name| name.to_lowercase().contains(&needle)),
                    DaiActiveQueryValue::Nbns(value) => value
                        .computer_name
                        .as_ref()
                        .is_some_and(|name| name.to_lowercase().contains(&needle)),
                    DaiActiveQueryValue::Mdns(value) => value
                        .host_name
                        .as_ref()
                        .is_some_and(|name| name.to_lowercase().contains(&needle)),
                    DaiActiveQueryValue::Ssdp(_) => false,
                }
            }) {
                found.push(
                    DaiSearchMatchKind::ActiveQueryName,
                    DaiSearchTarget::IpDevice {
                        site,
                        ip,
                        last_seen: activity.last_seen,
                    },
                );
            }
        }
        let mut result = found.finish();
        if include_accounts
            && text.chars().count() >= super::account_read::DAI_ACCOUNT_SEARCH_MIN_CHARS
        {
            self.append_account_matches(snapshot, customer, &needle, &mut result)?;
        }
        Ok(result)
    }

    fn append_account_matches(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        needle: &str,
        result: &mut DaiSearchResult,
    ) -> Result<()> {
        let mut accounts = Vec::new();
        for (id, row) in self.accounts_in(snapshot, customer)? {
            let names = std::iter::once(&row.name).chain(row.forms.iter());
            let mut matched = false;
            let mut exact = false;
            for name in names {
                let name = name.to_lowercase();
                matched |= name.contains(needle);
                exact |= name == needle;
            }
            if matched {
                accounts.push((!exact, row.name, id));
            }
        }
        accounts.sort_unstable();
        result.truncated |= accounts.len() > super::account_read::DAI_SEARCH_MAX_ACCOUNTS;
        accounts.truncate(super::account_read::DAI_SEARCH_MAX_ACCOUNTS);
        let capacity = DAI_SEARCH_MAX_MATCHES - accounts.len();
        result.truncated |= result.matches.len() > capacity;
        result.matches.truncate(capacity);
        result
            .matches
            .extend(accounts.into_iter().map(|(_, _, id)| DaiSearchMatch {
                matched: DaiSearchMatchKind::Account,
                target: DaiSearchTarget::Account(id),
                device_name: None,
            }));
        Ok(())
    }

    /// Adds the matches of the IP `ip` to `found`: the devices with a
    /// binding or a fixed IP at it in any site, removed sites included, and
    /// its IP device rows at `now`.
    fn search_ip(
        &self,
        snapshot: &Snapshot<'_>,
        view: &CustomerView,
        ip: IpAddr,
        now: i64,
        found: &mut Found,
    ) -> Result<()> {
        let customer = view.customer;
        let oldest = now.saturating_sub(IP_DEVICE_DAYS);
        // Every site a row of the IP may be stored under: the stored sites
        // and any token the address-keyed tables still hold, such as that
        // of a site removed after its bindings were made.
        let mut sites: BTreeSet<String> =
            view.sites.iter().map(|site| site.token.clone()).collect();
        for map in [&self.bindings, &self.fixed_ips, &self.ip_activity] {
            sites.extend(Self::sites_of_rows(snapshot, map, customer)?);
        }
        let mut ip_rows = Vec::new();
        for site in &sites {
            let key = address_key(customer, site, ip);
            let bindings = self.address_bindings(snapshot, customer, site, ip)?;
            let mut devices = BTreeSet::new();
            for (_, row) in &bindings {
                devices.insert(self.current_or_same(snapshot, customer, row.device)?);
            }
            if let Some(fixed) = Self::value_in::<FixedIpRow>(snapshot, &self.fixed_ips, &key)? {
                devices.insert(self.current_or_same(snapshot, customer, fixed)?);
            }
            for device in devices {
                found.push(DaiSearchMatchKind::Ip, DaiSearchTarget::Device(device));
            }
            if let Some(activity) =
                Self::value_in::<ActivityRow>(snapshot, &self.ip_activity, &key)?
                && (oldest..=now).contains(&activity.last_seen)
                && !bindings
                    .iter()
                    .any(|(start, row)| in_effect_at(*start, row, activity.last_seen))
            {
                ip_rows.push(DaiSearchTarget::IpDevice {
                    site: site.clone(),
                    ip,
                    last_seen: activity.last_seen,
                });
            }
        }
        for target in ip_rows {
            found.push(DaiSearchMatchKind::Ip, target);
        }
        Ok(())
    }

    /// Adds the device holding `id` now, if any, to `found`.
    fn search_identifier(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        id: &Identifier,
        found: &mut Found,
    ) -> Result<()> {
        let held: Option<IdentifierRow> =
            Self::value_in(snapshot, &self.identifiers, &identifier_key(customer, id))?;
        if let Some(device) = held.and_then(|held| held.device) {
            let matched = match id.kind {
                IdentifierKind::Mac => DaiSearchMatchKind::Mac,
                IdentifierKind::OperatorAssetId => DaiSearchMatchKind::AssetId,
                IdentifierKind::MachineAccount
                | IdentifierKind::EndpointId
                | IdentifierKind::MachineIdHash
                | IdentifierKind::Smbios => return Ok(()),
            };
            let device = self.current_or_same(snapshot, customer, device)?;
            found.push(matched, DaiSearchTarget::Device(device));
        }
        Ok(())
    }
}

/// The matches of a search so far, each once, in the order found, up to
/// one past [`DAI_SEARCH_MAX_MATCHES`]: enough to tell the result was
/// truncated without collecting, and comparing against, every match a short
/// name substring finds.
#[derive(Default)]
struct Found {
    matches: Vec<DaiSearchMatch>,
}

impl Found {
    fn push(&mut self, matched: DaiSearchMatchKind, target: DaiSearchTarget) {
        if self.matches.len() > DAI_SEARCH_MAX_MATCHES {
            return;
        }
        let found = DaiSearchMatch {
            matched,
            target,
            device_name: None,
        };
        if !self.matches.contains(&found) {
            self.matches.push(found);
        }
    }

    fn finish(mut self) -> DaiSearchResult {
        let truncated = self.matches.len() > DAI_SEARCH_MAX_MATCHES;
        self.matches.truncate(DAI_SEARCH_MAX_MATCHES);
        DaiSearchResult {
            matches: self.matches,
            truncated,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_formats() {
        for text in [
            "aa:bb:cc:dd:ee:0f",
            "AA-BB-CC-DD-EE-0F",
            "aabb.ccdd.ee0f",
            "AaBb.CcDd.Ee0F",
        ] {
            assert_eq!(
                parse_mac(text).as_deref(),
                Some("aa:bb:cc:dd:ee:0f"),
                "{text}"
            );
        }
        for text in [
            "aa:bb:cc:dd:ee",
            "aa:bb:cc:dd:ee:0g",
            "aabbccddee0f",
            "aa-bb-cc:dd-ee-0f",
            "aab.bccdd.ee0f",
            "a:bb:cc:dd:ee:0ff",
            "",
        ] {
            assert_eq!(parse_mac(text), None, "{text}");
        }
    }

    #[test]
    fn pages_both_ways() {
        let rows: Vec<(u8, u8)> = (1..=5).map(|n| (n, n)).collect();
        let request = |from, direction, limit| DaiPageRequest {
            from,
            direction,
            limit,
        };
        let forward = page(rows.clone(), &request(None, DaiPageDirection::Forward, 2));
        assert_eq!(
            (forward.rows, forward.has_more, forward.total),
            (vec![1, 2], true, 5)
        );
        let forward = page(
            rows.clone(),
            &request(Some(2), DaiPageDirection::Forward, 2),
        );
        assert_eq!((forward.rows, forward.has_more), (vec![3, 4], true));
        let forward = page(
            rows.clone(),
            &request(Some(4), DaiPageDirection::Forward, 2),
        );
        assert_eq!((forward.rows, forward.has_more), (vec![5], false));
        let backward = page(rows.clone(), &request(None, DaiPageDirection::Backward, 2));
        assert_eq!((backward.rows, backward.has_more), (vec![4, 5], true));
        let backward = page(
            rows.clone(),
            &request(Some(4), DaiPageDirection::Backward, 2),
        );
        assert_eq!((backward.rows, backward.has_more), (vec![2, 3], true));
        let backward = page(rows, &request(Some(2), DaiPageDirection::Backward, 2));
        assert_eq!(
            (backward.rows, backward.has_more, backward.total),
            (vec![1], false, 5)
        );
    }
}
