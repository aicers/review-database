//! The static properties of every detection model, and the completion of the
//! `[detection_models]` part of an engine configuration document.
//!
//! review-protocol names detection models with [`DetectionModel`] and keeps
//! nothing else about them. What a model means lives in the table
//! [`properties`] returns. It is code, never stored in the database.

mod source_removal;
mod time_series;
pub(crate) use source_removal::remove_sources;
mod unsupervised;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::LazyLock;

use review_protocol::types::{DetectionModel, RawEventKind, ThreatRole};
use thiserror::Error;
use toml_edit::{Array, ArrayOfTables, Document, InlineTable, Item, Table, Value};

pub(crate) use self::time_series::time_series_source_ids;
pub(crate) use self::unsupervised::{detector_models, source_policy_ids};
use crate::clustering_model_type::raw_event_kinds_of;
use crate::event::LearningMethod;
use crate::{AgentKind, ClusteringModelTypeRef, EventCategory, TimeSeriesGenerationPolicy};

/// The key of the table holding one section per detection model in an engine
/// configuration document.
const DETECTION_MODELS: &str = "detection_models";

/// The name of the operator value every model has, turning the model on or
/// off.
const ENABLED: &str = "enabled";

/// The key of a detector's rule likeness table, beside `detection_models`.
const RULE_LIKENESS: &str = "rule_likeness";

/// Every detection model, in number order.
const ALL_MODELS: [DetectionModel; 67] = [
    DetectionModel::WatchlistMatch,
    DetectionModel::CryptocurrencyMiningPool,
    DetectionModel::LockyRansomware,
    DetectionModel::SuspiciousTlsTraffic,
    DetectionModel::PortScan,
    DetectionModel::MultiHostPortScan,
    DetectionModel::ExternalDdos,
    DetectionModel::RdpBruteForce,
    DetectionModel::FtpBruteForce,
    DetectionModel::RepeatedHttpSessions,
    DetectionModel::FtpPlainText,
    DetectionModel::LdapPlainText,
    DetectionModel::NonBrowser,
    DetectionModel::TorExitNode,
    DetectionModel::DomainGenerationAlgorithm,
    DetectionModel::DnsCovertChannel,
    DetectionModel::UnusualDestinationPattern,
    DetectionModel::LabelDbMatch,
    DetectionModel::FarOutlier,
    DetectionModel::WindowOutlier,
    DetectionModel::EtSignature,
    DetectionModel::EtPolicySignature,
    DetectionModel::SigmaSignature,
    DetectionModel::ThreatFeedMatch,
    DetectionModel::AgenticAttackSignature,
    DetectionModel::AgenticAttackIndicator,
    DetectionModel::ArpDhcpMismatch,
    DetectionModel::RogueDhcpServer,
    DetectionModel::HostLogonBruteForce,
    DetectionModel::PasswordSpray,
    DetectionModel::DefenderAlert,
    DetectionModel::Kerberoasting,
    DetectionModel::HostStateChange,
    DetectionModel::EndpointTelemetryGap,
    DetectionModel::RepeatedOutlier,
    DetectionModel::SourceConcentratedOutlier,
    DetectionModel::ClusterNovelty,
    DetectionModel::ClusterInflowSurge,
    DetectionModel::EndpointVerdict,
    DetectionModel::CustomerFirstSeenBinary,
    DetectionModel::WindowClusterNovelty,
    DetectionModel::WindowClusterShift,
    DetectionModel::TimeOfWeekDeviation,
    DetectionModel::TimeSeriesFirstSeen,
    DetectionModel::ScenarioMatch,
    DetectionModel::PolicyScenarioMatch,
    DetectionModel::EmergingPattern,
    DetectionModel::PeriodicConnections,
    DetectionModel::LargeOutboundTransfer,
    DetectionModel::NewDestinationUpload,
    DetectionModel::RemoteExecutionFirstSeen,
    DetectionModel::RemoteAdminFirstSeen,
    DetectionModel::RemoteAdminFanOut,
    DetectionModel::ListedAddressLogon,
    DetectionModel::RoastedAccountLogon,
    DetectionModel::SnortSignature,
    DetectionModel::YaraSignature,
    DetectionModel::NetworkPasswordSpray,
    DetectionModel::NetworkPasswordGuessing,
    DetectionModel::AccountEnumeration,
    DetectionModel::NetworkKerberoasting,
    DetectionModel::AsRepRoasting,
    DetectionModel::RogueIpv6Router,
    DetectionModel::Ipv6AddressConflict,
    DetectionModel::RemoteFileEncryption,
    DetectionModel::CredentialStoreRead,
    DetectionModel::ReverseConnection,
];

/// Every event category, in number order.
const ALL_CATEGORIES: [EventCategory; 14] = [
    EventCategory::Reconnaissance,
    EventCategory::InitialAccess,
    EventCategory::Execution,
    EventCategory::CredentialAccess,
    EventCategory::Discovery,
    EventCategory::LateralMovement,
    EventCategory::CommandAndControl,
    EventCategory::Exfiltration,
    EventCategory::Impact,
    EventCategory::Collection,
    EventCategory::DefenseEvasion,
    EventCategory::Persistence,
    EventCategory::PrivilegeEscalation,
    EventCategory::ResourceDevelopment,
];

/// The operator values of a model that can only be turned on or off.
const ENABLED_ONLY: &[OperatorValueSpec] = &[OperatorValueSpec {
    name: ENABLED,
    kind: OperatorValueKind::Bool { default: true },
}];

/// The operator values of models like `ClusterInflowSurge`, `EtPolicySignature`
/// and `YaraSignature`, off unless an operator turns them on.
const DISABLED_BY_DEFAULT: &[OperatorValueSpec] = &[OperatorValueSpec {
    name: ENABLED,
    kind: OperatorValueKind::Bool { default: false },
}];

const ARP_DHCP_MISMATCH_VALUES: &[OperatorValueSpec] = &[
    OperatorValueSpec {
        name: ENABLED,
        kind: OperatorValueKind::Bool { default: true },
    },
    OperatorValueSpec {
        name: "learning_days",
        kind: OperatorValueKind::Integer {
            min: 1,
            max: 90,
            default: 14,
        },
    },
    OperatorValueSpec {
        name: "role_ips",
        kind: OperatorValueKind::StringList { default: &[] },
    },
    OperatorValueSpec {
        name: "proxy_arp_macs",
        kind: OperatorValueKind::StringList { default: &[] },
    },
    OperatorValueSpec {
        name: "site_wide",
        kind: OperatorValueKind::Bool { default: true },
    },
];

const ROGUE_DHCP_SERVER_VALUES: &[OperatorValueSpec] = &[
    OperatorValueSpec {
        name: ENABLED,
        kind: OperatorValueKind::Bool { default: true },
    },
    OperatorValueSpec {
        name: "learning_days",
        kind: OperatorValueKind::Integer {
            min: 1,
            max: 90,
            default: 14,
        },
    },
    OperatorValueSpec {
        name: "allowed_servers",
        kind: OperatorValueKind::StringList { default: &[] },
    },
    OperatorValueSpec {
        name: "allowed_relayed_servers",
        kind: OperatorValueKind::StringList { default: &[] },
    },
    OperatorValueSpec {
        name: "allowed_servers_only",
        kind: OperatorValueKind::Bool { default: false },
    },
    OperatorValueSpec {
        name: "site_wide",
        kind: OperatorValueKind::Bool { default: true },
    },
];

const ROGUE_IPV6_ROUTER_VALUES: &[OperatorValueSpec] = &[
    OperatorValueSpec {
        name: ENABLED,
        kind: OperatorValueKind::Bool { default: true },
    },
    OperatorValueSpec {
        name: "allowed_routers",
        kind: OperatorValueKind::StringList { default: &[] },
    },
    OperatorValueSpec {
        name: "allowed_dhcpv6_servers",
        kind: OperatorValueKind::StringList { default: &[] },
    },
    OperatorValueSpec {
        name: "allowed_dns_servers",
        kind: OperatorValueKind::StringList { default: &[] },
    },
    OperatorValueSpec {
        name: "allowed_only",
        kind: OperatorValueKind::Bool { default: false },
    },
];

const IPV6_ADDRESS_CONFLICT_VALUES: &[OperatorValueSpec] = &[
    OperatorValueSpec {
        name: ENABLED,
        kind: OperatorValueKind::Bool { default: true },
    },
    OperatorValueSpec {
        name: "allowed_address_macs",
        kind: OperatorValueKind::StringList { default: &[] },
    },
];

/// What the score of a model for account attacks, `IPv6` spoofing, attacks over
/// `SMB` or reverse connections measures.
const SUSPICION_SCORE_MEANING: &str = "From 0 to 1; higher is more suspicious.";

/// What the score of a signature model measures.
const SIGNATURE_SCORE_MEANING: &str = "Severity of the matched rule";

/// The raw event kinds an ET or agentic attack signature model can report.
const ET_SIGNATURE_KINDS: &[RawEventKind] = &[
    RawEventKind::Http,
    RawEventKind::Dns,
    RawEventKind::Tls,
    RawEventKind::Ssh,
    RawEventKind::Conn,
];

/// The 19 network raw event kinds an indicator model can report; `Arp` is not
/// among them.
const INDICATOR_KINDS: &[RawEventKind] = &[
    RawEventKind::Bootp,
    RawEventKind::Conn,
    RawEventKind::DceRpc,
    RawEventKind::Dns,
    RawEventKind::Dhcp,
    RawEventKind::Kerberos,
    RawEventKind::Http,
    RawEventKind::Ftp,
    RawEventKind::Nfs,
    RawEventKind::MalformedDns,
    RawEventKind::Mqtt,
    RawEventKind::Ldap,
    RawEventKind::Smb,
    RawEventKind::Radius,
    RawEventKind::Rdp,
    RawEventKind::Ntlm,
    RawEventKind::Tls,
    RawEventKind::Ssh,
    RawEventKind::Smtp,
];

/// Network and host records that can carry threat-feed indicators.
const THREAT_FEED_KINDS: &[RawEventKind] = &[
    RawEventKind::Bootp,
    RawEventKind::Conn,
    RawEventKind::DceRpc,
    RawEventKind::Dns,
    RawEventKind::Dhcp,
    RawEventKind::Kerberos,
    RawEventKind::Http,
    RawEventKind::Ftp,
    RawEventKind::Nfs,
    RawEventKind::MalformedDns,
    RawEventKind::Mqtt,
    RawEventKind::Ldap,
    RawEventKind::Smb,
    RawEventKind::Radius,
    RawEventKind::Rdp,
    RawEventKind::Ntlm,
    RawEventKind::Tls,
    RawEventKind::Ssh,
    RawEventKind::Smtp,
    RawEventKind::ProcessCreate,
    RawEventKind::DriverLoad,
    RawEventKind::ImageLoad,
    RawEventKind::FileCreateStreamHash,
    RawEventKind::FileDelete,
    RawEventKind::FileDeleteDetected,
];

/// What the score of a detection scenario measures.
const SCENARIO_SCORE_MEANING: &str = "The observed value divided by the threshold";

/// The raw event kinds a detection scenario can watch.
const SCENARIO_KINDS: &[RawEventKind] = &[
    RawEventKind::Conn,
    RawEventKind::Dns,
    RawEventKind::Http,
    RawEventKind::Tls,
    RawEventKind::Ssh,
    RawEventKind::Smb,
    RawEventKind::Rdp,
    RawEventKind::Ldap,
    RawEventKind::Kerberos,
    RawEventKind::Ntlm,
    RawEventKind::DceRpc,
    RawEventKind::Ftp,
];

/// The detection technique a model belongs to.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum DetectionFamily {
    /// Matches traffic against a list of known threats.
    KnownThreat,
    /// Applies a classifier trained before deployment.
    PretrainedClassifier,
    /// Counts a behavior and reports when the count reaches a threshold.
    BehaviorThreshold,
    /// Reports traffic that breaks a policy.
    PolicyViolation,
    /// Measures how random a name is.
    Randomness,
    /// Reports a deviation from a learned baseline.
    BaselineDeviation,
    /// Reports what clustering finds anomalous.
    ClusteringAnomaly,
}

/// Where the threat role of a model's primary subject comes from.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum RoleSource {
    /// The model always assigns this role.
    Fixed(ThreatRole),
    /// Each detection event sets the role.
    PerEvent,
    /// The time-series type sets the role.
    TimeSeriesType,
}

/// The kind of the primary subject a model's detection events are about.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum PrimarySubjectKind {
    /// No primary subject: the detection is about a raw event.
    RawEvent,
    /// A host, with the source of its threat role.
    Host(RoleSource),
    /// A cluster.
    Cluster,
    /// A sensor.
    Sensor,
    /// A network, with the source of its threat role.
    Network(RoleSource),
    /// An endpoint, a host running Clumit Endpoint, with the source of its
    /// threat role.
    Endpoint(RoleSource),
    /// The subject named by the source column of the clustering model type
    /// the model ran on, with the source of its threat role: a `Host` when
    /// the source is an IP, an `Endpoint` when it is an endpoint.
    ///
    /// It exists for models that report a host on network types and an
    /// endpoint on host-record types, which `Host` or `Endpoint` alone cannot
    /// express.
    Source(RoleSource),
}

/// The type of an operator value or of a cell of a table-list entry, without
/// its default or range.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum OperatorValueType {
    /// A boolean.
    Bool,
    /// A 64-bit signed integer.
    Integer,
    /// A 64-bit float.
    Float,
    /// A list of strings.
    StringList,
    /// A list of tables, each with the cells its specification names.
    TableList,
    /// A non-empty list of 64-bit signed integers; only a cell has this type.
    IntegerList,
    /// A non-empty string; only a cell has this type.
    NonEmptyString,
}

impl fmt::Display for OperatorValueType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Bool => "a boolean",
            Self::Integer => "an integer",
            Self::Float => "a float",
            Self::StringList => "a list of strings",
            Self::TableList => "a list of tables",
            Self::IntegerList => "a non-empty list of integers",
            Self::NonEmptyString => "a non-empty string",
        })
    }
}

/// The type of an operator value, with its default and, for a number, the
/// range an operator may set it within.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum OperatorValueKind {
    /// A boolean.
    Bool { default: bool },
    /// An integer within `min..=max`.
    Integer { min: i64, max: i64, default: i64 },
    /// A float within `min..=max`, or, when `min_exclusive` is set, greater
    /// than `min` and at most `max`.
    Float {
        min: f64,
        max: f64,
        min_exclusive: bool,
        default: f64,
    },
    /// A list of strings.
    StringList { default: &'static [&'static str] },
    /// A list of tables, each with exactly the cells of `cells`, less those
    /// left out that have a default. The default is an empty list.
    TableList { cells: &'static [CellSpec] },
}

impl OperatorValueKind {
    /// Returns the type of the value, without its default or range.
    #[must_use]
    pub fn value_type(&self) -> OperatorValueType {
        match self {
            Self::Bool { .. } => OperatorValueType::Bool,
            Self::Integer { .. } => OperatorValueType::Integer,
            Self::Float { .. } => OperatorValueType::Float,
            Self::StringList { .. } => OperatorValueType::StringList,
            Self::TableList { .. } => OperatorValueType::TableList,
        }
    }

    /// Returns the default as a TOML value.
    fn default_value(&self) -> Value {
        match *self {
            Self::Bool { default } => default.into(),
            Self::Integer { default, .. } => default.into(),
            Self::Float { default, .. } => default.into(),
            Self::StringList { default } => default.iter().copied().collect::<Array>().into(),
            Self::TableList { .. } => Array::new().into(),
        }
    }
}

/// The type of a cell of a table-list entry, with its range where one applies
/// and its default where one applies. A cell without a default must be
/// present in every entry.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum CellKind {
    /// A boolean.
    Bool { default: Option<bool> },
    /// An integer within `min..=max`.
    Integer {
        min: i64,
        max: i64,
        default: Option<i64>,
    },
    /// A float within `min..=max`, or, when `min_exclusive` is set, greater
    /// than `min` and at most `max`.
    Float {
        min: f64,
        max: f64,
        min_exclusive: bool,
        default: Option<f64>,
    },
    /// A list of strings.
    StringList {
        default: Option<&'static [&'static str]>,
    },
    /// A non-empty list of integers, each within `min..=max`.
    IntegerList {
        min: i64,
        max: i64,
        default: Option<&'static [i64]>,
    },
    /// A non-empty string.
    NonEmptyString { default: Option<&'static str> },
}

impl CellKind {
    /// Returns the type of the cell, without its default or range.
    #[must_use]
    pub fn value_type(&self) -> OperatorValueType {
        match self {
            Self::Bool { .. } => OperatorValueType::Bool,
            Self::Integer { .. } => OperatorValueType::Integer,
            Self::Float { .. } => OperatorValueType::Float,
            Self::StringList { .. } => OperatorValueType::StringList,
            Self::IntegerList { .. } => OperatorValueType::IntegerList,
            Self::NonEmptyString { .. } => OperatorValueType::NonEmptyString,
        }
    }

    /// Returns whether the cell has a default, which completion fills in
    /// when the cell is left out.
    #[must_use]
    pub fn has_default(&self) -> bool {
        match self {
            Self::Bool { default } => default.is_some(),
            Self::Integer { default, .. } => default.is_some(),
            Self::Float { default, .. } => default.is_some(),
            Self::StringList { default } => default.is_some(),
            Self::IntegerList { default, .. } => default.is_some(),
            Self::NonEmptyString { default } => default.is_some(),
        }
    }
}

/// A cell of the entries of a table-list operator value.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CellSpec {
    /// The key of the cell in an entry.
    pub name: &'static str,
    /// The type of the cell, with its range and default.
    pub kind: CellKind,
}

/// A value an operator may set for a detection model, in that model's section
/// of an engine configuration document.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct OperatorValueSpec {
    /// The key of the value in the model's section.
    pub name: &'static str,
    /// The type of the value, with its default and range.
    pub kind: OperatorValueKind,
}

/// What a detection model means: the static properties shared by every
/// detection event it reports.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DetectionModelProperties {
    /// The detection technique.
    pub family: DetectionFamily,
    /// The MITRE tactics; empty when no tactic applies.
    pub categories: &'static [EventCategory],
    /// The engine that runs the model.
    pub learning_method: LearningMethod,
    /// The kinds of the raw events the model can report.
    pub raw_event_kinds: &'static [RawEventKind],
    /// What the model's detection events are about.
    ///
    /// `TimeOfWeekDeviation` keeps `Host` here because this table has one
    /// value per model. On a type grouped by customer network, its detections
    /// are about a network, with the threat role of the time-series type.
    pub primary_subject: PrimarySubjectKind,
    /// What the score measures, in one line. A higher score always means more
    /// suspicious.
    pub score_meaning: &'static str,
    /// Whether the model needs device and account identification.
    pub requires_device_account_identification: bool,
    /// Whether triage considers the model's detections. It only describes the
    /// model: nothing in this crate behaves differently because of it.
    pub used_in_triage: bool,
    /// Whether each detection scenario counts as a model of its own wherever
    /// detection models are counted or compared. It only describes the model:
    /// nothing in this crate behaves differently because of it.
    pub counted_per_scenario: bool,
    /// The values an operator may set, in the order completion adds them. A
    /// model without any has no section in an engine configuration document.
    pub operator_values: &'static [OperatorValueSpec],
}

/// Returns the row of a model run by the Semi-supervised Engine that an
/// operator can only turn on or off.
const fn semi_supervised(
    family: DetectionFamily,
    categories: &'static [EventCategory],
    raw_event_kinds: &'static [RawEventKind],
    primary_subject: PrimarySubjectKind,
    score_meaning: &'static str,
) -> DetectionModelProperties {
    DetectionModelProperties {
        family,
        categories,
        learning_method: LearningMethod::SemiSupervised,
        raw_event_kinds,
        primary_subject,
        score_meaning,
        requires_device_account_identification: false,
        used_in_triage: true,
        counted_per_scenario: false,
        operator_values: ENABLED_ONLY,
    }
}

/// The cells of an entry of `LabelDbMatch`'s `columns`.
const LABEL_DB_MATCH_COLUMNS: &[CellSpec] = &[
    CellSpec {
        name: "column_ids",
        kind: CellKind::IntegerList {
            min: 0,
            max: i64::MAX,
            default: None,
        },
    },
    CellSpec {
        name: "db",
        kind: CellKind::NonEmptyString { default: None },
    },
    CellSpec {
        name: "min_score",
        kind: CellKind::Float {
            min: 0.0,
            max: 1.0,
            min_exclusive: true,
            default: Some(0.7),
        },
    },
];

/// The operator values of `LabelDbMatch`.
const LABEL_DB_MATCH_VALUES: &[OperatorValueSpec] = &[
    OperatorValueSpec {
        name: ENABLED,
        kind: OperatorValueKind::Bool { default: true },
    },
    OperatorValueSpec {
        name: "event_range",
        kind: OperatorValueKind::Integer {
            min: 1,
            max: 100,
            default: 100,
        },
    },
    OperatorValueSpec {
        name: "min_events_ratio",
        kind: OperatorValueKind::Integer {
            min: 0,
            max: 100,
            default: 10,
        },
    },
    OperatorValueSpec {
        name: "columns",
        kind: OperatorValueKind::TableList {
            cells: LABEL_DB_MATCH_COLUMNS,
        },
    },
];

/// The operator values of `WindowOutlier`, and of every other model that
/// runs on time-series types: `WindowClusterNovelty`, `WindowClusterShift`,
/// `TimeOfWeekDeviation` and `TimeSeriesFirstSeen`. `pcap_sessions` caps the
/// sessions requested as PCAP per detection event. Its default is a starting
/// value until a measurement settles it.
const WINDOW_OUTLIER_VALUES: &[OperatorValueSpec] = &[
    OperatorValueSpec {
        name: ENABLED,
        kind: OperatorValueKind::Bool { default: true },
    },
    OperatorValueSpec {
        name: "pcap_sessions",
        kind: OperatorValueKind::Integer {
            min: 1,
            max: 1000,
            default: 100,
        },
    },
];

/// The raw event kinds of `LabelDbMatch`, from the clustering model type and
/// time-series type catalogs.
static LABEL_DB_MATCH_KINDS: LazyLock<Vec<RawEventKind>> =
    LazyLock::new(|| raw_event_kinds_of(DetectionModel::LabelDbMatch));

/// The raw event kinds of `FarOutlier`, from the clustering model type and
/// time-series type catalogs.
static FAR_OUTLIER_KINDS: LazyLock<Vec<RawEventKind>> =
    LazyLock::new(|| raw_event_kinds_of(DetectionModel::FarOutlier));

/// The raw event kinds of `WindowOutlier`, from the clustering model type and
/// time-series type catalogs.
static WINDOW_OUTLIER_KINDS: LazyLock<Vec<RawEventKind>> =
    LazyLock::new(|| raw_event_kinds_of(DetectionModel::WindowOutlier));

static LABEL_DB_MATCH: LazyLock<DetectionModelProperties> =
    LazyLock::new(|| DetectionModelProperties {
        family: DetectionFamily::KnownThreat,
        categories: &ALL_CATEGORIES,
        learning_method: LearningMethod::Unsupervised,
        raw_event_kinds: LABEL_DB_MATCH_KINDS.as_slice(),
        primary_subject: PrimarySubjectKind::RawEvent,
        score_meaning: "Rule confidence if the rule has one, otherwise the match score (share \
                        of rule tokens matched for token rules, 1.0 for exact, URL, IP and \
                        regex rules).",
        requires_device_account_identification: false,
        used_in_triage: true,
        counted_per_scenario: false,
        operator_values: LABEL_DB_MATCH_VALUES,
    });

static FAR_OUTLIER: LazyLock<DetectionModelProperties> = LazyLock::new(|| {
    DetectionModelProperties {
        family: DetectionFamily::ClusteringAnomaly,
        categories: &[],
        learning_method: LearningMethod::Unsupervised,
        raw_event_kinds: FAR_OUTLIER_KINDS.as_slice(),
        primary_subject: PrimarySubjectKind::RawEvent,
        score_meaning: "Prefix approach: token distance of the outlier pattern to the nearest \
                        cluster (1 \u{2212} matched share, 0\u{2013}1); centroid approach: distance \
                        to the nearest cluster divided by the radius of that cluster (1 or \
                        more); joint-distance approach: distance to the nearest cluster divided \
                        by the type's eps (0 or more).",
        requires_device_account_identification: false,
        used_in_triage: true,
        counted_per_scenario: false,
        operator_values: ENABLED_ONLY,
    }
});

static WINDOW_OUTLIER: LazyLock<DetectionModelProperties> =
    LazyLock::new(|| DetectionModelProperties {
        family: DetectionFamily::ClusteringAnomaly,
        categories: &[],
        learning_method: LearningMethod::Unsupervised,
        raw_event_kinds: WINDOW_OUTLIER_KINDS.as_slice(),
        primary_subject: PrimarySubjectKind::Host(RoleSource::TimeSeriesType),
        score_meaning: "Euclidean distance from the window, after the type's input transform, \
                        to the nearest cluster centroid",
        requires_device_account_identification: false,
        used_in_triage: true,
        counted_per_scenario: false,
        operator_values: WINDOW_OUTLIER_VALUES,
    });

/// The raw event kinds of `WindowClusterNovelty`, from the clustering model
/// type and time-series type catalogs.
static WINDOW_CLUSTER_NOVELTY_KINDS: LazyLock<Vec<RawEventKind>> =
    LazyLock::new(|| raw_event_kinds_of(DetectionModel::WindowClusterNovelty));

/// The raw event kinds of `WindowClusterShift`, from the clustering model
/// type and time-series type catalogs.
static WINDOW_CLUSTER_SHIFT_KINDS: LazyLock<Vec<RawEventKind>> =
    LazyLock::new(|| raw_event_kinds_of(DetectionModel::WindowClusterShift));

/// The raw event kinds of `TimeOfWeekDeviation`, from the clustering model
/// type and time-series type catalogs.
static TIME_OF_WEEK_DEVIATION_KINDS: LazyLock<Vec<RawEventKind>> =
    LazyLock::new(|| raw_event_kinds_of(DetectionModel::TimeOfWeekDeviation));

/// The raw event kinds of `TimeSeriesFirstSeen`, from the clustering model
/// type and time-series type catalogs.
static TIME_SERIES_FIRST_SEEN_KINDS: LazyLock<Vec<RawEventKind>> =
    LazyLock::new(|| raw_event_kinds_of(DetectionModel::TimeSeriesFirstSeen));

static WINDOW_CLUSTER_NOVELTY: LazyLock<DetectionModelProperties> =
    LazyLock::new(|| DetectionModelProperties {
        family: DetectionFamily::ClusteringAnomaly,
        categories: &[],
        learning_method: LearningMethod::Unsupervised,
        raw_event_kinds: WINDOW_CLUSTER_NOVELTY_KINDS.as_slice(),
        primary_subject: PrimarySubjectKind::Cluster,
        score_meaning: "Distance from the new cluster's centroid to the nearest pre-existing \
                        cluster centroid, divided by the radius of that pre-existing cluster \
                        (0 or more).",
        requires_device_account_identification: false,
        used_in_triage: true,
        counted_per_scenario: false,
        operator_values: WINDOW_OUTLIER_VALUES,
    });

static WINDOW_CLUSTER_SHIFT: LazyLock<DetectionModelProperties> =
    LazyLock::new(|| DetectionModelProperties {
        family: DetectionFamily::BaselineDeviation,
        categories: &[],
        learning_method: LearningMethod::Unsupervised,
        raw_event_kinds: WINDOW_CLUSTER_SHIFT_KINDS.as_slice(),
        primary_subject: PrimarySubjectKind::Host(RoleSource::TimeSeriesType),
        score_meaning: "Distance from the window to the centroid of the host's usual cluster.",
        requires_device_account_identification: false,
        used_in_triage: true,
        counted_per_scenario: false,
        operator_values: WINDOW_OUTLIER_VALUES,
    });

static TIME_OF_WEEK_DEVIATION: LazyLock<DetectionModelProperties> =
    LazyLock::new(|| DetectionModelProperties {
        family: DetectionFamily::BaselineDeviation,
        categories: &[],
        learning_method: LearningMethod::SemiSupervised,
        raw_event_kinds: TIME_OF_WEEK_DEVIATION_KINDS.as_slice(),
        primary_subject: PrimarySubjectKind::Host(RoleSource::TimeSeriesType),
        score_meaning: "\u{2212}log10 of the negative binomial tail probability of the value \
                        under the subject's usual values, at most 300.",
        requires_device_account_identification: false,
        used_in_triage: true,
        counted_per_scenario: false,
        operator_values: WINDOW_OUTLIER_VALUES,
    });

static TIME_SERIES_FIRST_SEEN: LazyLock<DetectionModelProperties> =
    LazyLock::new(|| DetectionModelProperties {
        family: DetectionFamily::BaselineDeviation,
        categories: &[],
        learning_method: LearningMethod::SemiSupervised,
        raw_event_kinds: TIME_SERIES_FIRST_SEEN_KINDS.as_slice(),
        primary_subject: PrimarySubjectKind::Host(RoleSource::TimeSeriesType),
        score_meaning: "Days without activity before the window.",
        requires_device_account_identification: false,
        used_in_triage: true,
        counted_per_scenario: false,
        operator_values: WINDOW_OUTLIER_VALUES,
    });

/// The raw event kinds of `RepeatedOutlier`, from the clustering model type
/// and time-series type catalogs.
static REPEATED_OUTLIER_KINDS: LazyLock<Vec<RawEventKind>> =
    LazyLock::new(|| raw_event_kinds_of(DetectionModel::RepeatedOutlier));

/// The raw event kinds of `SourceConcentratedOutlier`, from the clustering
/// model type and time-series type catalogs.
static SOURCE_CONCENTRATED_OUTLIER_KINDS: LazyLock<Vec<RawEventKind>> =
    LazyLock::new(|| raw_event_kinds_of(DetectionModel::SourceConcentratedOutlier));

/// The raw event kinds of `ClusterNovelty`, from the clustering model type
/// and time-series type catalogs.
static CLUSTER_NOVELTY_KINDS: LazyLock<Vec<RawEventKind>> =
    LazyLock::new(|| raw_event_kinds_of(DetectionModel::ClusterNovelty));

/// The raw event kinds of `ClusterInflowSurge`, from the clustering model
/// type and time-series type catalogs.
static CLUSTER_INFLOW_SURGE_KINDS: LazyLock<Vec<RawEventKind>> =
    LazyLock::new(|| raw_event_kinds_of(DetectionModel::ClusterInflowSurge));

/// The raw event kinds of `EmergingPattern`, from the centroid catalog types.
static EMERGING_PATTERN_KINDS: LazyLock<Vec<RawEventKind>> =
    LazyLock::new(|| raw_event_kinds_of(DetectionModel::EmergingPattern));

static REPEATED_OUTLIER: LazyLock<DetectionModelProperties> =
    LazyLock::new(|| DetectionModelProperties {
        family: DetectionFamily::ClusteringAnomaly,
        categories: &[],
        learning_method: LearningMethod::Unsupervised,
        raw_event_kinds: REPEATED_OUTLIER_KINDS.as_slice(),
        primary_subject: PrimarySubjectKind::RawEvent,
        score_meaning: "Number of analysis rounds the token pattern has appeared in as an \
                        outlier.",
        requires_device_account_identification: false,
        used_in_triage: true,
        counted_per_scenario: false,
        operator_values: ENABLED_ONLY,
    });

static SOURCE_CONCENTRATED_OUTLIER: LazyLock<DetectionModelProperties> =
    LazyLock::new(|| DetectionModelProperties {
        family: DetectionFamily::ClusteringAnomaly,
        categories: &[],
        learning_method: LearningMethod::Unsupervised,
        raw_event_kinds: SOURCE_CONCENTRATED_OUTLIER_KINDS.as_slice(),
        primary_subject: PrimarySubjectKind::Source(RoleSource::Fixed(ThreatRole::Actor)),
        score_meaning: "\u{2212}log10 of the binomial tail probability of this many outliers \
                        from the source at the round's outlier rate.",
        requires_device_account_identification: false,
        used_in_triage: true,
        counted_per_scenario: false,
        operator_values: ENABLED_ONLY,
    });

static CLUSTER_NOVELTY: LazyLock<DetectionModelProperties> =
    LazyLock::new(|| DetectionModelProperties {
        family: DetectionFamily::ClusteringAnomaly,
        categories: &[],
        learning_method: LearningMethod::Unsupervised,
        raw_event_kinds: CLUSTER_NOVELTY_KINDS.as_slice(),
        primary_subject: PrimarySubjectKind::Cluster,
        score_meaning: "exp(\u{2212}age/\u{3c4}) of a cluster created after training, \
                        \u{3c4} = 7 days.",
        requires_device_account_identification: false,
        used_in_triage: true,
        counted_per_scenario: false,
        operator_values: ENABLED_ONLY,
    });

static CLUSTER_INFLOW_SURGE: LazyLock<DetectionModelProperties> =
    LazyLock::new(|| DetectionModelProperties {
        family: DetectionFamily::ClusteringAnomaly,
        categories: &[],
        learning_method: LearningMethod::Unsupervised,
        raw_event_kinds: CLUSTER_INFLOW_SURGE_KINDS.as_slice(),
        primary_subject: PrimarySubjectKind::Cluster,
        score_meaning: "\u{2212}log10 of the negative binomial tail probability of this inflow \
                        under the forgetting Gamma\u{2013}Poisson rate.",
        requires_device_account_identification: false,
        used_in_triage: true,
        counted_per_scenario: false,
        operator_values: DISABLED_BY_DEFAULT,
    });

static EMERGING_PATTERN: LazyLock<DetectionModelProperties> =
    LazyLock::new(|| DetectionModelProperties {
        family: DetectionFamily::ClusteringAnomaly,
        categories: &[],
        learning_method: LearningMethod::Unsupervised,
        raw_event_kinds: EMERGING_PATTERN_KINDS.as_slice(),
        primary_subject: PrimarySubjectKind::Cluster,
        score_meaning: "how unlikely so many raw events in one place of a cluster are if it is \
                        no busier than before, as −log10 of a probability, at most 300",
        requires_device_account_identification: false,
        used_in_triage: true,
        counted_per_scenario: false,
        operator_values: ENABLED_ONLY,
    });

/// Returns the static properties of a detection model.
///
/// The raw event kinds of a model the Unsupervised Engine runs are those of
/// the clustering model types, then of the time-series types, that allow it,
/// each kind once.
///
/// The match is exhaustive with no wildcard arm on purpose: a model added by a
/// later review-protocol release fails to compile until its row exists.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn properties(model: DetectionModel) -> &'static DetectionModelProperties {
    use DetectionFamily::{
        BaselineDeviation, BehaviorThreshold, KnownThreat, PolicyViolation, PretrainedClassifier,
        Randomness,
    };
    use PrimarySubjectKind::{Endpoint, Host, RawEvent, Sensor};
    use RoleSource::{Fixed, PerEvent};
    use ThreatRole::{Actor, Target};

    use crate::types::EventCategoryV0_42::{
        Collection, CommandAndControl, CredentialAccess, DefenseEvasion, Discovery, Execution,
        Exfiltration, Impact, InitialAccess, LateralMovement, Persistence, Reconnaissance,
    };

    match model {
        DetectionModel::WatchlistMatch => {
            const {
                &semi_supervised(
                    KnownThreat,
                    &[InitialAccess],
                    &[
                        RawEventKind::Conn,
                        RawEventKind::Dns,
                        RawEventKind::MalformedDns,
                        RawEventKind::DceRpc,
                        RawEventKind::Ftp,
                        RawEventKind::Http,
                        RawEventKind::Kerberos,
                        RawEventKind::Ldap,
                        RawEventKind::Mqtt,
                        RawEventKind::Nfs,
                        RawEventKind::Ntlm,
                        RawEventKind::Radius,
                        RawEventKind::Rdp,
                        RawEventKind::Smb,
                        RawEventKind::Smtp,
                        RawEventKind::Ssh,
                        RawEventKind::Tls,
                        RawEventKind::Bootp,
                        RawEventKind::Dhcp,
                    ],
                    Host(PerEvent),
                    "Always 1.0: a watchlist entry matched an endpoint of the raw event.",
                )
            }
        }
        DetectionModel::CryptocurrencyMiningPool => {
            const {
                &semi_supervised(
                    KnownThreat,
                    &[CommandAndControl],
                    &[RawEventKind::Dns],
                    RawEvent,
                    "Always 1.0: the DNS query named a known mining pool.",
                )
            }
        }
        DetectionModel::LockyRansomware => {
            const {
                &semi_supervised(
                    PretrainedClassifier,
                    &[Impact],
                    &[RawEventKind::Dns],
                    RawEvent,
                    "Always 0.85: the pretrained Locky classifier flagged the DNS query.",
                )
            }
        }
        DetectionModel::SuspiciousTlsTraffic => {
            const {
                &semi_supervised(
                    PretrainedClassifier,
                    &[CommandAndControl],
                    &[RawEventKind::Tls],
                    RawEvent,
                    "Always 0.85: the pretrained TLS classifier flagged the session.",
                )
            }
        }
        DetectionModel::PortScan => {
            const {
                &semi_supervised(
                    BehaviorThreshold,
                    &[Reconnaissance],
                    &[RawEventKind::Conn],
                    Host(Fixed(Actor)),
                    "0.3, 0.5 or 0.7 as the count of distinct responder ports one originator \
                 probed on one responder reaches the threshold, 1.5 times it, or twice it.",
                )
            }
        }
        DetectionModel::MultiHostPortScan => {
            const {
                &semi_supervised(
                    BehaviorThreshold,
                    &[Reconnaissance],
                    &[RawEventKind::Conn],
                    Host(Fixed(Actor)),
                    "0.3, 0.5 or 0.7 as the count of distinct responder hosts one originator \
                 probed on one port reaches the threshold, 1.5 times it, or twice it.",
                )
            }
        }
        DetectionModel::ExternalDdos => {
            const {
                &semi_supervised(
                    BehaviorThreshold,
                    &[Impact],
                    &[RawEventKind::Conn],
                    Host(Fixed(Target)),
                    "0.3, 0.5 or 0.7 as the count of distinct originator hosts contacting one \
                 responder reaches the threshold, 1.5 times it, or twice it.",
                )
            }
        }
        DetectionModel::RdpBruteForce => {
            const {
                &semi_supervised(
                    BehaviorThreshold,
                    &[Discovery],
                    &[RawEventKind::Rdp],
                    Host(Fixed(Actor)),
                    "0.3, 0.5 or 0.7 as the count of distinct responder hosts one originator \
                 tried over RDP reaches the threshold, 1.5 times it, or twice it.",
                )
            }
        }
        DetectionModel::FtpBruteForce => {
            const {
                &semi_supervised(
                    BehaviorThreshold,
                    &[CredentialAccess],
                    &[RawEventKind::Ftp],
                    Host(Fixed(Actor)),
                    "0.3, 0.5 or 0.7 as the count of logins the server refused reaches the \
                 threshold, 1.5 times it, or twice it.",
                )
            }
        }
        DetectionModel::RepeatedHttpSessions => {
            const {
                &semi_supervised(
                    BehaviorThreshold,
                    &[Exfiltration],
                    &[RawEventKind::Http],
                    Host(Fixed(Actor)),
                    "0.3, 0.5 or 0.7 as the total sessions between one originator and \
                 responder across the window reaches the threshold, 1.5 times it, or \
                 twice it; the pair qualifies only when it occupies at least the \
                 threshold number of time buckets.",
                )
            }
        }
        DetectionModel::FtpPlainText => {
            const {
                &semi_supervised(
                    PolicyViolation,
                    &[LateralMovement],
                    &[RawEventKind::Ftp],
                    RawEvent,
                    "Always 1.0: a non-anonymous FTP session carried a password in plain text.",
                )
            }
        }
        DetectionModel::LdapPlainText => {
            const {
                &semi_supervised(
                    PolicyViolation,
                    &[LateralMovement],
                    &[RawEventKind::Ldap],
                    RawEvent,
                    "Always 1.0: an LDAP request carried a password in plain text.",
                )
            }
        }
        DetectionModel::NonBrowser => {
            const {
                &semi_supervised(
                    PolicyViolation,
                    &[CommandAndControl],
                    &[RawEventKind::Http],
                    RawEvent,
                    "Always 1.0: an HTTP request's user agent is not on the trusted user-agent \
                 list.",
                )
            }
        }
        DetectionModel::TorExitNode => {
            const {
                &semi_supervised(
                    PolicyViolation,
                    &[CommandAndControl],
                    &[RawEventKind::Http, RawEventKind::Conn],
                    RawEvent,
                    "Always 1.0: an endpoint of the HTTP or Conn session is on the Tor exit \
                 node list.",
                )
            }
        }
        DetectionModel::DomainGenerationAlgorithm => {
            const {
                &semi_supervised(
                    Randomness,
                    &[CommandAndControl],
                    &[RawEventKind::Http],
                    RawEvent,
                    "Randomness of the HTTP host name's first label, 0.5 or above.",
                )
            }
        }
        DetectionModel::DnsCovertChannel => {
            const {
                &semi_supervised(
                    Randomness,
                    &[CommandAndControl, Exfiltration],
                    &[RawEventKind::Dns],
                    RawEvent,
                    "Randomness of the DNS query's first label, 0.5 or above.",
                )
            }
        }
        DetectionModel::UnusualDestinationPattern => {
            const {
                &semi_supervised(
                    BaselineDeviation,
                    &[Reconnaissance],
                    &[RawEventKind::Conn],
                    Sensor,
                    "0.3, 0.5 or 0.7 as the z-score of the session count in a sampled \
                 destination bucket reaches the z threshold, one step above it, or two \
                 steps above it.",
                )
            }
        }
        DetectionModel::LabelDbMatch => &LABEL_DB_MATCH,
        DetectionModel::FarOutlier => &FAR_OUTLIER,
        DetectionModel::WindowOutlier => &WINDOW_OUTLIER,
        DetectionModel::RepeatedOutlier => &REPEATED_OUTLIER,
        DetectionModel::SourceConcentratedOutlier => &SOURCE_CONCENTRATED_OUTLIER,
        DetectionModel::ClusterNovelty => &CLUSTER_NOVELTY,
        DetectionModel::ClusterInflowSurge => &CLUSTER_INFLOW_SURGE,
        DetectionModel::EmergingPattern => &EMERGING_PATTERN,
        DetectionModel::WindowClusterNovelty => &WINDOW_CLUSTER_NOVELTY,
        DetectionModel::WindowClusterShift => &WINDOW_CLUSTER_SHIFT,
        DetectionModel::TimeOfWeekDeviation => &TIME_OF_WEEK_DEVIATION,
        DetectionModel::TimeSeriesFirstSeen => &TIME_SERIES_FIRST_SEEN,
        // Agentic attack signatures share the ET row: every category, the
        // same five kinds and the rule's severity as score.
        DetectionModel::EtSignature | DetectionModel::AgenticAttackSignature => {
            const {
                &semi_supervised(
                    KnownThreat,
                    &ALL_CATEGORIES,
                    ET_SIGNATURE_KINDS,
                    RawEvent,
                    SIGNATURE_SCORE_MEANING,
                )
            }
        }
        DetectionModel::SnortSignature => {
            const {
                &semi_supervised(
                    KnownThreat,
                    &ALL_CATEGORIES,
                    &[RawEventKind::Http],
                    RawEvent,
                    SIGNATURE_SCORE_MEANING,
                )
            }
        }
        DetectionModel::YaraSignature => {
            const {
                &DetectionModelProperties {
                    operator_values: DISABLED_BY_DEFAULT,
                    ..semi_supervised(
                        KnownThreat,
                        &[EventCategory::Execution],
                        &[RawEventKind::Amsi],
                        RawEvent,
                        "Highest score among the matched rules, divided by 100",
                    )
                }
            }
        }
        DetectionModel::EtPolicySignature => {
            const {
                &DetectionModelProperties {
                    operator_values: DISABLED_BY_DEFAULT,
                    ..semi_supervised(
                        PolicyViolation,
                        &ALL_CATEGORIES,
                        ET_SIGNATURE_KINDS,
                        RawEvent,
                        SIGNATURE_SCORE_MEANING,
                    )
                }
            }
        }
        DetectionModel::SigmaSignature => {
            const {
                &semi_supervised(
                    KnownThreat,
                    &ALL_CATEGORIES,
                    &[
                        RawEventKind::Http,
                        RawEventKind::Dns,
                        RawEventKind::Tls,
                        RawEventKind::Conn,
                        RawEventKind::ProcessCreate,
                        RawEventKind::FileCreateTime,
                        RawEventKind::NetworkConnect,
                        RawEventKind::SysmonServiceStateChange,
                        RawEventKind::ProcessTerminate,
                        RawEventKind::DriverLoad,
                        RawEventKind::ImageLoad,
                        RawEventKind::CreateRemoteThread,
                        RawEventKind::RawAccessRead,
                        RawEventKind::ProcessAccess,
                        RawEventKind::FileCreate,
                        RawEventKind::RegistryObjectAddDel,
                        RawEventKind::RegistryValueSet,
                        RawEventKind::RegistryKeyRename,
                        RawEventKind::FileCreateStreamHash,
                        RawEventKind::SysmonConfigChange,
                        RawEventKind::PipeEvent,
                        RawEventKind::DnsQuery,
                        RawEventKind::FileDelete,
                        RawEventKind::ProcessTamper,
                        RawEventKind::FileDeleteDetected,
                        RawEventKind::SysmonError,
                        RawEventKind::WindowsEventLog,
                        RawEventKind::Journald,
                        RawEventKind::Auditd,
                        RawEventKind::Amsi,
                        RawEventKind::MacosProcessExec,
                        RawEventKind::MacosFile,
                    ],
                    RawEvent,
                    SIGNATURE_SCORE_MEANING,
                )
            }
        }
        DetectionModel::ThreatFeedMatch => {
            const {
                &semi_supervised(
                    KnownThreat,
                    &[CommandAndControl, InitialAccess, Execution],
                    THREAT_FEED_KINDS,
                    RawEvent,
                    "Severity assigned to the matched list",
                )
            }
        }
        DetectionModel::AgenticAttackIndicator => {
            const {
                &semi_supervised(
                    KnownThreat,
                    &[CommandAndControl, InitialAccess],
                    INDICATOR_KINDS,
                    RawEvent,
                    "Confidence of the matched indicator",
                )
            }
        }
        DetectionModel::ArpDhcpMismatch => {
            const {
                &DetectionModelProperties {
                    operator_values: ARP_DHCP_MISMATCH_VALUES,
                    ..semi_supervised(
                        BaselineDeviation,
                        &[CredentialAccess, Collection],
                        &[RawEventKind::Arp],
                        Host(PerEvent),
                        "0.5 + 0.25 * min(1, n / 10) + 0.25 * min(1, d / 10 minutes), where n is the \
                         group's reply_count (its conflicting ARPs that are replies or gratuitous) and d \
                         is the group's window, from its first to its last event.",
                    )
                }
            }
        }
        DetectionModel::RogueDhcpServer => {
            const {
                &DetectionModelProperties {
                    operator_values: ROGUE_DHCP_SERVER_VALUES,
                    ..semi_supervised(
                        BaselineDeviation,
                        &[CredentialAccess, Collection],
                        &[RawEventKind::Dhcp],
                        Host(Fixed(Actor)),
                        "0.5 + 0.5 * min(1, c / 10), where c is the number of distinct client chaddrs \
                         among the group's conflicting OFFER and ACK responses, including those the \
                         detail truncates.",
                    )
                }
            }
        }
        DetectionModel::HostLogonBruteForce => {
            const {
                &semi_supervised(
                    BehaviorThreshold,
                    &[CredentialAccess],
                    &[RawEventKind::WindowsEventLog, RawEventKind::Journald],
                    Endpoint(Fixed(Target)),
                    "0.3, 0.5 or 0.7 as the failed logons to one endpoint from one remote address for one \
                     account reach the threshold, 1.5 times it, or twice it; 0.9 when a logon succeeded \
                     after the failures.",
                )
            }
        }
        DetectionModel::PasswordSpray => {
            const {
                &semi_supervised(
                    BehaviorThreshold,
                    &[CredentialAccess],
                    &[RawEventKind::WindowsEventLog, RawEventKind::Journald],
                    Host(Fixed(Actor)),
                    "0.3, 0.5 or 0.7 as the distinct accounts one remote address failed to log on to \
                     across the customer's endpoints reach the threshold, 1.5 times it, or twice it; 0.9 \
                     when a logon succeeded after the spray.",
                )
            }
        }
        DetectionModel::DefenderAlert => {
            const {
                &semi_supervised(
                    KnownThreat,
                    &[Execution],
                    &[RawEventKind::WindowsEventLog],
                    RawEvent,
                    "Severity Microsoft Defender assigned to the threat.",
                )
            }
        }
        DetectionModel::Kerberoasting => {
            const {
                &semi_supervised(
                    BehaviorThreshold,
                    &[CredentialAccess],
                    &[RawEventKind::WindowsEventLog],
                    Host(Fixed(Actor)),
                    "0.3, 0.5 or 0.7 as the distinct services one account requested service tickets for \
                     from one client address reach the threshold, 1.5 times it, or twice it. \
                     RC4-encrypted tickets have a lower threshold of their own, and the higher score counts.",
                )
            }
        }
        DetectionModel::HostStateChange => {
            const {
                &semi_supervised(
                    BaselineDeviation,
                    &[Persistence, CommandAndControl, DefenseEvasion],
                    &[RawEventKind::HostState],
                    Endpoint(Fixed(Target)),
                    "Fixed per host state table and kind of change.",
                )
            }
        }
        DetectionModel::EndpointVerdict => {
            const {
                &semi_supervised(
                    KnownThreat,
                    &ALL_CATEGORIES,
                    &[RawEventKind::EndpointVerdict],
                    RawEvent,
                    SIGNATURE_SCORE_MEANING,
                )
            }
        }
        DetectionModel::CustomerFirstSeenBinary => {
            const {
                &semi_supervised(
                    BaselineDeviation,
                    &[Execution, Persistence],
                    &[RawEventKind::ProcessCreate, RawEventKind::DriverLoad],
                    RawEvent,
                    "Fixed.",
                )
            }
        }
        DetectionModel::EndpointTelemetryGap => {
            const {
                &semi_supervised(
                    BaselineDeviation,
                    &[DefenseEvasion],
                    &[RawEventKind::Conn],
                    Endpoint(Fixed(Target)),
                    "Fixed.",
                )
            }
        }
        DetectionModel::PeriodicConnections => {
            const {
                &semi_supervised(
                    BehaviorThreshold,
                    &[CommandAndControl],
                    &[RawEventKind::Conn],
                    Host(Fixed(Actor)),
                    "From 0 to 1; higher is more suspicious.",
                )
            }
        }
        DetectionModel::LargeOutboundTransfer | DetectionModel::NewDestinationUpload => {
            const {
                &semi_supervised(
                    BehaviorThreshold,
                    &[Exfiltration],
                    &[RawEventKind::Conn],
                    Host(Fixed(Actor)),
                    "From 0 to 1; higher is more suspicious.",
                )
            }
        }
        DetectionModel::RemoteExecutionFirstSeen => {
            const {
                &semi_supervised(
                    BaselineDeviation,
                    &[LateralMovement],
                    &[RawEventKind::DceRpc],
                    Host(Fixed(Actor)),
                    "From 0 to 1; higher is more suspicious.",
                )
            }
        }
        DetectionModel::RemoteAdminFirstSeen | DetectionModel::RemoteAdminFanOut => {
            const {
                &semi_supervised(
                    BaselineDeviation,
                    &[LateralMovement],
                    &[
                        RawEventKind::Http,
                        RawEventKind::Conn,
                        RawEventKind::DceRpc,
                        RawEventKind::Smb,
                    ],
                    Host(Fixed(Actor)),
                    "From 0 to 1; higher is more suspicious.",
                )
            }
        }
        DetectionModel::ListedAddressLogon => {
            const {
                &semi_supervised(
                    KnownThreat,
                    &[InitialAccess],
                    &[RawEventKind::WindowsEventLog, RawEventKind::Journald],
                    Endpoint(Fixed(Target)),
                    "The score of the matched indicator, or of its list if the indicator has \
                        none of its own; the highest one if several source addresses matched.",
                )
            }
        }
        DetectionModel::RoastedAccountLogon => {
            const {
                &semi_supervised(
                    BaselineDeviation,
                    &[LateralMovement],
                    &[RawEventKind::WindowsEventLog],
                    Host(Fixed(Actor)),
                    "One of two fixed values: the higher one if the source address had requested \
                        a service ticket for the account before, the lower one if the address is \
                        only new for the account.",
                )
            }
        }
        DetectionModel::NetworkPasswordSpray | DetectionModel::NetworkPasswordGuessing => {
            const {
                &semi_supervised(
                    BehaviorThreshold,
                    &[CredentialAccess],
                    &[
                        RawEventKind::Kerberos,
                        RawEventKind::Ldap,
                        RawEventKind::Ntlm,
                        RawEventKind::Smb,
                    ],
                    Host(Fixed(Actor)),
                    SUSPICION_SCORE_MEANING,
                )
            }
        }
        DetectionModel::AccountEnumeration => {
            const {
                &semi_supervised(
                    BehaviorThreshold,
                    &[Discovery],
                    &[
                        RawEventKind::Kerberos,
                        RawEventKind::Ldap,
                        RawEventKind::Ntlm,
                    ],
                    Host(Fixed(Actor)),
                    SUSPICION_SCORE_MEANING,
                )
            }
        }
        DetectionModel::NetworkKerberoasting | DetectionModel::AsRepRoasting => {
            const {
                &semi_supervised(
                    BehaviorThreshold,
                    &[CredentialAccess],
                    &[RawEventKind::Kerberos],
                    Host(Fixed(Actor)),
                    SUSPICION_SCORE_MEANING,
                )
            }
        }
        DetectionModel::RogueIpv6Router => {
            const {
                &DetectionModelProperties {
                    operator_values: ROGUE_IPV6_ROUTER_VALUES,
                    ..semi_supervised(
                        BaselineDeviation,
                        &[CredentialAccess],
                        &[RawEventKind::Ndp, RawEventKind::Dhcpv6],
                        Host(Fixed(Actor)),
                        SUSPICION_SCORE_MEANING,
                    )
                }
            }
        }
        DetectionModel::Ipv6AddressConflict => {
            const {
                &DetectionModelProperties {
                    operator_values: IPV6_ADDRESS_CONFLICT_VALUES,
                    ..semi_supervised(
                        BaselineDeviation,
                        &[CredentialAccess],
                        &[RawEventKind::Ndp],
                        Host(Fixed(Target)),
                        SUSPICION_SCORE_MEANING,
                    )
                }
            }
        }
        DetectionModel::RemoteFileEncryption => {
            const {
                &semi_supervised(
                    BehaviorThreshold,
                    &[Impact],
                    &[RawEventKind::Smb],
                    Host(PerEvent),
                    SUSPICION_SCORE_MEANING,
                )
            }
        }
        DetectionModel::CredentialStoreRead => {
            const {
                &semi_supervised(
                    BehaviorThreshold,
                    &[CredentialAccess],
                    &[RawEventKind::Smb, RawEventKind::DceRpc],
                    Host(Fixed(Actor)),
                    SUSPICION_SCORE_MEANING,
                )
            }
        }
        DetectionModel::ReverseConnection => {
            const {
                &semi_supervised(
                    BaselineDeviation,
                    &[CommandAndControl],
                    &[RawEventKind::Conn],
                    Host(Fixed(Actor)),
                    SUSPICION_SCORE_MEANING,
                )
            }
        }
        // The scenario list alone turns scenarios on and off, so neither
        // scenario model has an operator value.
        DetectionModel::ScenarioMatch => {
            const {
                &DetectionModelProperties {
                    counted_per_scenario: true,
                    operator_values: &[],
                    ..semi_supervised(
                        BehaviorThreshold,
                        &ALL_CATEGORIES,
                        SCENARIO_KINDS,
                        Host(PerEvent),
                        SCENARIO_SCORE_MEANING,
                    )
                }
            }
        }
        DetectionModel::PolicyScenarioMatch => {
            const {
                &DetectionModelProperties {
                    used_in_triage: false,
                    counted_per_scenario: true,
                    operator_values: &[],
                    ..semi_supervised(
                        PolicyViolation,
                        &[],
                        SCENARIO_KINDS,
                        Host(PerEvent),
                        SCENARIO_SCORE_MEANING,
                    )
                }
            }
        }
    }
}

/// Returns the name of a model's section under `[detection_models]`: the
/// variant name in snake case.
pub(crate) fn section_name(model: DetectionModel) -> &'static str {
    match model {
        DetectionModel::WatchlistMatch => "watchlist_match",
        DetectionModel::CryptocurrencyMiningPool => "cryptocurrency_mining_pool",
        DetectionModel::LockyRansomware => "locky_ransomware",
        DetectionModel::SuspiciousTlsTraffic => "suspicious_tls_traffic",
        DetectionModel::PortScan => "port_scan",
        DetectionModel::MultiHostPortScan => "multi_host_port_scan",
        DetectionModel::ExternalDdos => "external_ddos",
        DetectionModel::RdpBruteForce => "rdp_brute_force",
        DetectionModel::FtpBruteForce => "ftp_brute_force",
        DetectionModel::RepeatedHttpSessions => "repeated_http_sessions",
        DetectionModel::FtpPlainText => "ftp_plain_text",
        DetectionModel::LdapPlainText => "ldap_plain_text",
        DetectionModel::NonBrowser => "non_browser",
        DetectionModel::TorExitNode => "tor_exit_node",
        DetectionModel::DomainGenerationAlgorithm => "domain_generation_algorithm",
        DetectionModel::DnsCovertChannel => "dns_covert_channel",
        DetectionModel::UnusualDestinationPattern => "unusual_destination_pattern",
        DetectionModel::LabelDbMatch => "label_db_match",
        DetectionModel::FarOutlier => "far_outlier",
        DetectionModel::WindowOutlier => "window_outlier",
        DetectionModel::EtSignature => "et_signature",
        DetectionModel::SnortSignature => "snort_signature",
        DetectionModel::YaraSignature => "yara_signature",
        DetectionModel::EtPolicySignature => "et_policy_signature",
        DetectionModel::SigmaSignature => "sigma_signature",
        DetectionModel::ThreatFeedMatch => "threat_feed_match",
        DetectionModel::AgenticAttackSignature => "agentic_attack_signature",
        DetectionModel::AgenticAttackIndicator => "agentic_attack_indicator",
        DetectionModel::ArpDhcpMismatch => "arp_dhcp_mismatch",
        DetectionModel::RogueDhcpServer => "rogue_dhcp_server",
        DetectionModel::HostLogonBruteForce => "host_logon_brute_force",
        DetectionModel::PasswordSpray => "password_spray",
        DetectionModel::DefenderAlert => "defender_alert",
        DetectionModel::Kerberoasting => "kerberoasting",
        DetectionModel::HostStateChange => "host_state_change",
        DetectionModel::EndpointTelemetryGap => "endpoint_telemetry_gap",
        DetectionModel::RepeatedOutlier => "repeated_outlier",
        DetectionModel::SourceConcentratedOutlier => "source_concentrated_outlier",
        DetectionModel::ClusterNovelty => "cluster_novelty",
        DetectionModel::ClusterInflowSurge => "cluster_inflow_surge",
        DetectionModel::EmergingPattern => "emerging_pattern",
        DetectionModel::PeriodicConnections => "periodic_connections",
        DetectionModel::LargeOutboundTransfer => "large_outbound_transfer",
        DetectionModel::NewDestinationUpload => "new_destination_upload",
        DetectionModel::RemoteExecutionFirstSeen => "remote_execution_first_seen",
        DetectionModel::RemoteAdminFirstSeen => "remote_admin_first_seen",
        DetectionModel::RemoteAdminFanOut => "remote_admin_fan_out",
        DetectionModel::ListedAddressLogon => "listed_address_logon",
        DetectionModel::RoastedAccountLogon => "roasted_account_logon",
        DetectionModel::EndpointVerdict => "endpoint_verdict",
        DetectionModel::CustomerFirstSeenBinary => "customer_first_seen_binary",
        DetectionModel::WindowClusterNovelty => "window_cluster_novelty",
        DetectionModel::WindowClusterShift => "window_cluster_shift",
        DetectionModel::TimeOfWeekDeviation => "time_of_week_deviation",
        DetectionModel::TimeSeriesFirstSeen => "time_series_first_seen",
        DetectionModel::ScenarioMatch => "scenario_match",
        DetectionModel::PolicyScenarioMatch => "policy_scenario_match",
        DetectionModel::NetworkPasswordSpray => "network_password_spray",
        DetectionModel::NetworkPasswordGuessing => "network_password_guessing",
        DetectionModel::AccountEnumeration => "account_enumeration",
        DetectionModel::NetworkKerberoasting => "network_kerberoasting",
        DetectionModel::AsRepRoasting => "as_rep_roasting",
        DetectionModel::RogueIpv6Router => "rogue_ipv6_router",
        DetectionModel::Ipv6AddressConflict => "ipv6_address_conflict",
        DetectionModel::RemoteFileEncryption => "remote_file_encryption",
        DetectionModel::CredentialStoreRead => "credential_store_read",
        DetectionModel::ReverseConnection => "reverse_connection",
    }
}

/// The reason the `[detection_models]` part of an engine configuration
/// document was rejected.
#[derive(Clone, Debug, Error, PartialEq)]
pub enum DetectionModelsSectionError {
    /// The document is not valid TOML.
    #[error("the engine document is not valid TOML: {0}")]
    InvalidToml(String),
    /// `detection_models` is present but not a table.
    #[error("`detection_models` is not a table")]
    NotATable,
    /// An entry under `detection_models` is not a table.
    #[error("`detection_models.{section}` is not a table")]
    SectionNotATable { section: String },
    /// An entry under `detection_models` names no detection model.
    #[error("`detection_models.{section}` names no detection model")]
    UnknownModel { section: String },
    /// An entry under `detection_models` names a model another engine runs.
    #[error(
        "`detection_models.{section}` names a model of the {model_engine:?} engine, \
         not of the {document_engine:?} engine"
    )]
    ModelOfAnotherEngine {
        section: String,
        model_engine: LearningMethod,
        document_engine: LearningMethod,
    },
    /// An entry under `detection_models` names a model of the document's
    /// engine that has no section, because it has no operator value.
    #[error(
        "`detection_models.{section}` names a model that has no settings in an engine document"
    )]
    ModelWithoutSection { section: String },
    /// A key in a model's section is not one of that model's operator values.
    #[error("`detection_models.{section}` has no operator value `{key}`")]
    UnknownKey { section: String, key: String },
    /// A value's type does not match its specification.
    #[error("`detection_models.{section}.{key}` must be {expected}")]
    TypeMismatch {
        section: String,
        key: String,
        expected: OperatorValueType,
    },
    /// A number is outside its specification's range. An exclusive `min` is
    /// followed by ` (exclusive)`.
    #[error("`detection_models.{section}.{key}` is {value}, outside the range {min} to {max}")]
    OutOfRange {
        section: String,
        key: String,
        value: String,
        min: String,
        max: String,
    },
    /// An entry of a table-list value, at the 0-based position `index`, is
    /// not a table.
    #[error("`detection_models.{section}.{key}[{index}]` is not a table")]
    EntryNotATable {
        section: String,
        key: String,
        index: usize,
    },
    /// A cell of a table-list entry was rejected.
    #[error("{0}")]
    Cell(Box<CellError>),
    /// `detectors` is present but not an array of tables written with
    /// `[[detectors]]` headers. Only an Unsupervised Engine document is
    /// rejected for it.
    #[error("`detectors` is not an array of tables")]
    DetectorsNotAnArrayOfTables,
    /// A detector's `model` is missing or not a string. It is reported inside
    /// [`DetectionModelsSectionError::Detector`].
    #[error("`model` is missing or not a string")]
    ModelNotAString,
    /// An entry under `detection_models` names a model of the Unsupervised
    /// Engine that the clustering model type of the detector's model does not
    /// allow. It is reported inside [`DetectionModelsSectionError::Detector`].
    #[error(
        "`detection_models.{section}` names a model the clustering model type of the detector's \
         model does not allow"
    )]
    DisallowedModel { section: String },
    /// A detector has a `rule_likeness` though the type of its model has no
    /// rule likeness. It is reported inside
    /// [`DetectionModelsSectionError::Detector`].
    #[error("the type of the detector's model has no `rule_likeness`")]
    DisallowedRuleLikeness,
    /// A detector's `rule_likeness` is not a table. It is reported inside
    /// [`DetectionModelsSectionError::Detector`].
    #[error("`rule_likeness` is not a table")]
    RuleLikenessNotATable,
    /// A key in a detector's `rule_likeness` is not `enabled`. It is reported
    /// inside [`DetectionModelsSectionError::Detector`].
    #[error("`rule_likeness` has no value `{key}`")]
    UnknownRuleLikenessKey { key: String },
    /// The `enabled` in a detector's `rule_likeness` is not a boolean. It is
    /// reported inside [`DetectionModelsSectionError::Detector`].
    #[error("`rule_likeness.enabled` must be a boolean")]
    RuleLikenessEnabledNotABoolean,
    /// A `[[detectors]]` entry of an Unsupervised Engine document was
    /// rejected; every rejection of such a document other than
    /// [`InvalidToml`](Self::InvalidToml) and
    /// [`DetectorsNotAnArrayOfTables`](Self::DetectorsNotAnArrayOfTables) is
    /// reported this way.
    #[error("{0}")]
    Detector(Box<DetectorError>),
    /// `time_series_sources` is present but not an array. Only a
    /// Semi-supervised Engine document is rejected for it.
    #[error("`time_series_sources` is not an array")]
    TimeSeriesSourcesNotAnArray,
    /// An entry of `time_series_sources`, at the 0-based position `index`,
    /// is not a string. Only a Semi-supervised Engine document is rejected
    /// for it.
    #[error("`time_series_sources[{index}]` is not a string")]
    TimeSeriesSourceNotAString { index: usize },
    /// `time_series_policies` is present but not a table. Only a
    /// Semi-supervised Engine document is rejected for it.
    #[error("`time_series_policies` is not a table")]
    TimeSeriesPoliciesNotATable,
}

/// The reason a `[[detectors]]` entry of an Unsupervised Engine document was
/// rejected, with where the offence is and the offending value.
#[derive(Clone, Debug, PartialEq)]
pub struct DetectorError {
    /// The 0-based position of the entry in `detectors`.
    pub index: usize,
    /// What was rejected, located within the entry:
    /// [`ModelNotAString`](DetectionModelsSectionError::ModelNotAString) for
    /// its `model`, and any other variant, other than
    /// [`InvalidToml`](DetectionModelsSectionError::InvalidToml),
    /// [`DetectorsNotAnArrayOfTables`](DetectionModelsSectionError::DetectorsNotAnArrayOfTables)
    /// and [`Detector`](DetectionModelsSectionError::Detector), as it locates
    /// the offence within the entry's `detection_models` table or its
    /// `rule_likeness`.
    pub error: DetectionModelsSectionError,
    /// The offending value as TOML text, for a value, `detection_models`
    /// table, section, list entry or cell of the wrong type, out of its range
    /// or empty, for a `model` that is not a string, and for a
    /// `rule_likeness` or an `enabled` in it of the wrong type; a number in a
    /// list that is out of range is given alone. `None` for every other error.
    pub value: Option<String>,
}

impl DetectorError {
    /// Returns the dotted path of the offence from the document root, with
    /// list positions, such as
    /// `detectors[0].detection_models.label_db_match.columns[1].db`.
    #[must_use]
    pub fn path(&self) -> String {
        use DetectionModelsSectionError as E;

        let key = |name: &str| toml_edit::Key::new(name).display_repr().into_owned();
        let detector = format!("detectors[{}]", self.index);
        let container = format!("{detector}.{DETECTION_MODELS}");
        match &self.error {
            E::ModelNotAString => format!("{detector}.model"),
            E::NotATable => container,
            E::DisallowedRuleLikeness | E::RuleLikenessNotATable => {
                format!("{detector}.{RULE_LIKENESS}")
            }
            E::UnknownRuleLikenessKey { key: name } => {
                format!("{detector}.{RULE_LIKENESS}.{}", key(name))
            }
            E::RuleLikenessEnabledNotABoolean => {
                format!("{detector}.{RULE_LIKENESS}.{ENABLED}")
            }
            E::SectionNotATable { section }
            | E::UnknownModel { section }
            | E::ModelOfAnotherEngine { section, .. }
            | E::ModelWithoutSection { section }
            | E::DisallowedModel { section } => format!("{container}.{}", key(section)),
            E::UnknownKey { section, key: name }
            | E::TypeMismatch {
                section, key: name, ..
            }
            | E::OutOfRange {
                section, key: name, ..
            } => format!("{container}.{}.{}", key(section), key(name)),
            E::EntryNotATable {
                section,
                key: name,
                index,
            } => format!("{container}.{}.{}[{index}]", key(section), key(name)),
            E::Cell(cell) => format!(
                "{container}.{}.{}[{}].{}",
                key(&cell.section),
                key(&cell.key),
                cell.index,
                key(&cell.cell)
            ),
            E::InvalidToml(_)
            | E::DetectorsNotAnArrayOfTables
            | E::Detector(_)
            | E::TimeSeriesSourcesNotAnArray
            | E::TimeSeriesSourceNotAString { .. }
            | E::TimeSeriesPoliciesNotATable => detector,
        }
    }
}

impl fmt::Display for DetectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "`detectors[{}]`: {}", self.index, self.error)?;
        if let Some(value) = &self.value {
            write!(f, " (found `{value}`)")?;
        }
        Ok(())
    }
}

impl std::error::Error for DetectorError {}

/// How [`complete_engine_document`] treats a section of an Unsupervised
/// Engine document that the catalog type of its detector's model does not
/// allow, be it one of a detection model or `rule_likeness`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum CompletionMode {
    /// Refuses the section: the mode of a write that applies a document.
    Apply,
    /// Removes the section: the mode of completing a stored applied document
    /// again, after the type of a model it names may have changed.
    Recomplete,
}

/// The reason a cell of a table-list entry was rejected, with where the cell
/// is.
#[derive(Clone, Debug, PartialEq)]
pub struct CellError {
    /// The model's section under `detection_models`.
    pub section: String,
    /// The table-list operator value.
    pub key: String,
    /// The 0-based position of the entry in the list.
    pub index: usize,
    /// The name of the cell.
    pub cell: String,
    /// What is wrong with the cell.
    pub kind: CellErrorKind,
}

/// What is wrong with a cell of a table-list entry.
#[derive(Clone, Debug, PartialEq)]
pub enum CellErrorKind {
    /// The entry has a cell its specification does not name.
    Unknown,
    /// The entry lacks a cell that has no default.
    Missing,
    /// The cell's type does not match its specification.
    TypeMismatch { expected: OperatorValueType },
    /// The cell's number, or a number in the cell's list, is outside the
    /// cell's range. An exclusive `min` is followed by ` (exclusive)`.
    OutOfRange {
        value: String,
        min: String,
        max: String,
    },
    /// The cell, a list or a string that must not be empty, is empty.
    Empty,
}

impl fmt::Display for CellError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            section,
            key,
            index,
            cell,
            kind,
        } = self;
        let entry = format!("`{DETECTION_MODELS}.{section}.{key}[{index}]");
        match kind {
            CellErrorKind::Unknown => write!(f, "{entry}` has no cell `{cell}`"),
            CellErrorKind::Missing => {
                write!(f, "{entry}` lacks the cell `{cell}`, which has no default")
            }
            CellErrorKind::TypeMismatch { expected } => {
                write!(f, "{entry}.{cell}` must be {expected}")
            }
            CellErrorKind::OutOfRange { value, min, max } => write!(
                f,
                "{entry}.{cell}` has {value}, outside the range {min} to {max}"
            ),
            CellErrorKind::Empty => write!(f, "{entry}.{cell}` must not be empty"),
        }
    }
}

impl std::error::Error for CellError {}

/// Checks the detection model sections of an engine configuration document
/// and completes them with the defaults of the property table.
///
/// For [`AgentKind::SemiSupervised`], the `[detection_models]` table is
/// checked and completed the same way in both modes, and `model_type` is
/// never called: every missing section of a model the Semi-supervised Engine
/// runs is appended at the end of the document, in model number order, as a
/// standard `[detection_models.<section>]` table, and every missing operator
/// value is appended at the end of its section. When `detection_models` is
/// an inline table, missing sections are appended inside it instead, since
/// TOML cannot extend an inline table with a header.
///
/// The models of detection scenarios, [`DetectionModel::ScenarioMatch`] and
/// [`DetectionModel::PolicyScenarioMatch`], are the exception: only a
/// customer's scenario list turns scenarios on and off, so completion never
/// adds a section for them, and a Semi-supervised Engine document that has
/// one, even an empty one, is refused in both modes. In an Unsupervised
/// Engine document they are models of another engine like any other.
///
/// A Semi-supervised Engine document also gets, in both modes, two keys of
/// its root table that select the time series generation policies the
/// engine reads. `time_series_sources` is the operator's list of policy ids,
/// as decimal strings; a present one is kept as written, and a missing one
/// is added as `time_series_sources = []` after the last value of the root
/// table or, if it has none, before the first table header and the comment
/// lines directly above it. `time_series_policies` is written by completion
/// alone: a table with one entry per used `time_series_sources` entry, keyed
/// by the entry's string. An entry is used if it is a string that parses as
/// a `u32`, `policy` finds a policy of that id made from a time-series type
/// the catalog has (the version is not compared), and no entry with the same
/// string was used before it; `policy` is called with the id of each entry
/// that parses, except one repeating a used string. Each entry holds, in
/// this order, the policy's `type` and `version`, its `raw_event_kind`,
/// `measure` (`count`, `sum_duration`, `sum_orig_bytes`, `sum_resp_bytes`,
/// `sum_orig_pkts` or `sum_resp_pkts`) and `group_by` as snake-case names,
/// its `group_by_unit` (`ip` or `owned_network`) and integer `customer` id,
/// its `slot_size` and `window_size` in seconds, its `counterpart_scope`,
/// the catalog type's `threat_role`, the policy's `utc_offset` in seconds,
/// its `sensors` in the policy's order, and in `models` the section names of
/// the Semi-supervised Engine models among the type's detection models, in
/// model number order. A policy whose raw event kind is not a network kind,
/// or which has no `group_by`, as no policy made from a type can be stored,
/// gets no entry. A present `time_series_policies` that holds the same
/// entries with the same values, whatever its key order and formatting, is
/// kept as it is; any other is removed, and the new value is written as
/// `time_series_policies = {}` where a missing `time_series_sources` would
/// be added if it has no entry, or as one `[time_series_policies.<entry>]`
/// table per entry at the end of the document.
///
/// For [`AgentKind::Unsupervised`], each `[[detectors]]` entry has a
/// `detection_models` table with one section per detection model, such as
/// `[detectors.detection_models.far_outlier]`. `model_type` maps the name of
/// the model a detector runs, its `model`, to the type the model was trained
/// as, `None` if no model has that name. A catalog type,
/// [`ClusteringModelTypeRef::Catalog`], allows the detection models of the
/// current clustering model type of its id or, if no clustering model type
/// has that id, the models of the Unsupervised Engine among those of the
/// current time-series type of that id, whatever version the model was
/// trained with, and none if neither catalog has such an entry; a custom
/// model, and a missing one, allow none. Each allowed model missing
/// its section gets one with every value at its default, each missing value
/// of an allowed section, or cell with a default of a `columns` entry, is
/// added at its default, and every value present is kept and checked. A
/// section of a model the detector does not allow (an unknown section name,
/// a model of another engine, or a model of the Unsupervised Engine the type
/// does not allow) is refused in [`CompletionMode::Apply`] and removed in
/// [`CompletionMode::Recomplete`]. A detector that allows no model is left
/// with no `detection_models` table: an empty one is removed in both modes.
/// New sections follow the form of the detector's `detection_models`: a
/// header table after everything written for the detector, a dotted key
/// after its last value, or, for an inline table, which is written again as
/// a whole with the values it holds, an entry of it. A document with no
/// `detectors` is returned unchanged.
///
/// Beside `detection_models`, a detector whose model's type is a clustering
/// model type with rule likeness
/// ([`ClusteringModelType::rule_likeness`](crate::ClusteringModelType::rule_likeness)),
/// whatever version the model was trained with, has a table `rule_likeness`
/// with the single key `enabled`, a boolean that turns the comparison with the
/// words of the public signature rules on or off:
///
/// ```toml
/// [detectors.rule_likeness]
/// enabled = false
/// ```
///
/// In both modes, a missing `enabled` is added at the default of the type
/// ([`ClusteringModelType::rule_likeness_default`](crate::ClusteringModelType::rule_likeness_default)),
/// in the form the table is written in, and a missing table is added as a
/// header table after everything else written for the detector. A present
/// value is kept, so a later change of a default reaches only the documents
/// without the value. The `rule_likeness` of any other detector (one whose
/// model is of a type without rule likeness, of a time-series type or custom,
/// or does not exist) is refused in [`CompletionMode::Apply`] and removed in
/// [`CompletionMode::Recomplete`], whatever it holds.
///
/// In both modes, a detector whose model's type is a time-series type gets a
/// `source_sensors` key: an inline table from each source policy id to the
/// sensors of that policy, in the policy's order, such as
/// `source_sensors = { "42" = ["s1", "s2"] }`. `policy` maps a time series
/// generation policy id to the stored policy, `None` if no policy has that
/// id; its `sensors` are the ones taken. The keys are the detector's
/// `sources` entries in their order, each written as the entry is written:
/// an entry is used only if it is a string that parses as a `u32` and
/// `policy` finds that id,
/// and not if its string equals that of an entry already used. With no
/// entry used, the value is `{}`. A present `source_sensors` is kept as it
/// is if it holds the same keys, each with the same list in the same order,
/// whatever its key order and formatting, and replaced otherwise; a new one
/// follows the detector's last value. The `source_sensors` of any other
/// detector is left as it is.
///
/// In both kinds, everything outside the detection model sections,
/// `rule_likeness`, `source_sensors`, `time_series_sources` and
/// `time_series_policies` is kept byte for byte, and a complete document is
/// returned unchanged, so completing any output again in either mode is a
/// no-op. Every other kind is returned unchanged without being checked.
///
/// # Errors
///
/// For [`AgentKind::SemiSupervised`], returns an error if the document is not
/// valid TOML; if `detection_models` is not a table; or if an entry under it
/// is not a table, names no detection model or a model of another engine,
/// is a section of [`DetectionModel::ScenarioMatch`] or
/// [`DetectionModel::PolicyScenarioMatch`]
/// ([`DetectionModelsSectionError::ModelWithoutSection`]),
/// has a key that is not one of the model's operator values, or has a value
/// whose type or range does not match its specification. A table-list value
/// is also rejected if an entry is not a table, or if an entry has a cell its
/// specification does not name, lacks a cell that has no default, or has a
/// cell whose type, range or emptiness does not match its specification.
/// Once the `[detection_models]` table passes, returns
/// [`DetectionModelsSectionError::TimeSeriesSourcesNotAnArray`] if
/// `time_series_sources` is present and not an array value,
/// [`DetectionModelsSectionError::TimeSeriesSourceNotAString`] for its first
/// entry that is not a string, and
/// [`DetectionModelsSectionError::TimeSeriesPoliciesNotATable`] if
/// `time_series_policies` is present and not a table.
///
/// For [`AgentKind::Unsupervised`], returns
/// [`DetectionModelsSectionError::InvalidToml`] if the document is not valid
/// TOML, [`DetectionModelsSectionError::DetectorsNotAnArrayOfTables`] if
/// `detectors` is not an array of tables written with `[[detectors]]`
/// headers, and otherwise a [`DetectionModelsSectionError::Detector`] naming
/// the entry, if its `model` is missing or not a string, or for any of the
/// rejections listed for [`AgentKind::SemiSupervised`] in its
/// `detection_models` table, with a section of a model the detector does not
/// allow rejected in [`CompletionMode::Apply`] only, as
/// [`DetectionModelsSectionError::DisallowedModel`] for a model of the
/// Unsupervised Engine. The `rule_likeness` of an entry is rejected before its
/// `detection_models`: as [`DetectionModelsSectionError::DisallowedRuleLikeness`]
/// in [`CompletionMode::Apply`] if the detector's model has no rule likeness,
/// and otherwise, in both modes, as
/// [`DetectionModelsSectionError::RuleLikenessNotATable`],
/// [`DetectionModelsSectionError::UnknownRuleLikenessKey`] or
/// [`DetectionModelsSectionError::RuleLikenessEnabledNotABoolean`].
/// In [`CompletionMode::Recomplete`] any other error is returned even when the
/// document also holds a section to remove.
pub fn complete_engine_document(
    kind: AgentKind,
    document: &str,
    model_type: &dyn Fn(&str) -> Option<ClusteringModelTypeRef>,
    policy: &dyn Fn(u32) -> Option<TimeSeriesGenerationPolicy>,
    mode: CompletionMode,
) -> Result<String, DetectionModelsSectionError> {
    match kind {
        AgentKind::SemiSupervised => {
            let models = complete(
                document,
                LearningMethod::SemiSupervised,
                &ALL_MODELS,
                properties,
            )?;
            time_series::complete(&models, policy)
        }
        AgentKind::Unsupervised => unsupervised::complete(document, model_type, policy, mode),
        AgentKind::Sensor | AgentKind::TimeSeriesGenerator | AgentKind::LogCollector => {
            Ok(document.to_owned())
        }
    }
}

/// Returns the line ending of `document`: that of its first line, so a CRLF
/// inside a multi-line string of an LF document does not decide it.
fn newline_of(document: &str) -> &'static str {
    match document.split_once('\n') {
        Some((first_line, _)) if first_line.ends_with('\r') => "\r\n",
        _ => "\n",
    }
}

/// A TOML table, as a standard or dotted table or as an inline table.
#[derive(Clone, Copy)]
enum Node<'a> {
    Table(&'a Table),
    Inline(&'a InlineTable),
}

/// An entry of a [`Node`].
enum Child<'a> {
    Node(Node<'a>),
    Value(&'a Value),
    /// An array of tables.
    Tables(&'a ArrayOfTables),
    /// Nothing.
    Other,
}

impl<'a> Child<'a> {
    fn from_item(item: &'a Item) -> Self {
        match item {
            Item::Table(t) => Self::Node(Node::Table(t)),
            Item::Value(v) => Self::from_value(v),
            Item::ArrayOfTables(t) => Self::Tables(t),
            Item::None => Self::Other,
        }
    }

    fn from_value(value: &'a Value) -> Self {
        match value {
            Value::InlineTable(t) => Self::Node(Node::Inline(t)),
            v => Self::Value(v),
        }
    }
}

impl<'a> Node<'a> {
    fn entries(self) -> Vec<(&'a str, Child<'a>)> {
        match self {
            Self::Table(t) => t.iter().map(|(k, v)| (k, Child::from_item(v))).collect(),
            Self::Inline(t) => t.iter().map(|(k, v)| (k, Child::from_value(v))).collect(),
        }
    }

    fn contains_key(self, key: &str) -> bool {
        match self {
            Self::Table(t) => t.contains_key(key),
            Self::Inline(t) => t.contains_key(key),
        }
    }

    fn is_dotted(self) -> bool {
        match self {
            Self::Table(t) => t.is_dotted(),
            Self::Inline(t) => t.is_dotted(),
        }
    }

    /// Returns the offset just past the last value written in this table's
    /// body, or `None` if it has none. A header table under it is written
    /// elsewhere in the document and does not count.
    fn last_value_end(self) -> Option<usize> {
        self.entries()
            .into_iter()
            .filter_map(|(_, child)| match child {
                Child::Value(v) => v.span().map(|s| s.end),
                Child::Node(node) if node.is_dotted() => node.last_value_end(),
                Child::Node(Node::Inline(t)) => t.span().map(|s| s.end),
                Child::Node(Node::Table(_)) | Child::Tables(_) | Child::Other => None,
            })
            .max()
    }
}

/// A model section found in the document, with the operator values it lacks.
struct IncompleteSection<'a> {
    name: &'a str,
    node: Node<'a>,
    missing: Vec<&'static OperatorValueSpec>,
}

/// Checks and completes `document` for the engine running `engine` models.
///
/// `models` is every model a section may name, in number order, and
/// `properties` returns the row of each.
fn complete<'p>(
    document: &str,
    engine: LearningMethod,
    models: &[DetectionModel],
    properties: impl Fn(DetectionModel) -> &'p DetectionModelProperties,
) -> Result<String, DetectionModelsSectionError> {
    let parsed = Document::parse(document)
        .map_err(|e| DetectionModelsSectionError::InvalidToml(e.to_string()))?;
    let container = match parsed.as_table().get(DETECTION_MODELS) {
        None => None,
        Some(item) => match Child::from_item(item) {
            Child::Node(node) => Some(node),
            Child::Value(_) | Child::Tables(_) | Child::Other => {
                return Err(DetectionModelsSectionError::NotATable);
            }
        },
    };
    let incomplete = check_sections(container, engine, models, &properties)?;
    let missing_models: Vec<_> = models
        .iter()
        .copied()
        .filter(|m| {
            properties(*m).learning_method == engine
                && has_section(properties(*m))
                && !container.is_some_and(|c| c.contains_key(section_name(*m)))
        })
        .collect();
    if incomplete.is_empty() && missing_models.is_empty() {
        return Ok(document.to_owned());
    }

    let newline = newline_of(document);
    // Text to insert, by offset into `document`. Insertions at the same offset
    // keep the order they were added in.
    let mut inserts: BTreeMap<usize, String> = BTreeMap::new();
    let container_is_dotted = container.is_some_and(Node::is_dotted);
    // A section that exists only through a header under it, such as
    // `[[detection_models.<section>.<key>]]`, has no body of its own: its
    // values would land in that header's table. It gets a header of its own
    // after the document, which TOML allows after the headers under it, and
    // only once every insertion is made, so that values inserted at the end
    // of another section never follow it.
    let (headerless, incomplete): (Vec<_>, Vec<_>) = incomplete.into_iter().partition(
        |section| matches!(section.node, Node::Table(t) if t.is_implicit() && !t.is_dotted()),
    );
    for section in &incomplete {
        let (offset, text) = section_insert(document, section, container_is_dotted, newline);
        inserts.entry(offset).or_default().push_str(&text);
    }
    if let Some(Node::Inline(table)) = container
        && !missing_models.is_empty()
    {
        let entries = missing_models.iter().map(|m| {
            let values = properties(*m).operator_values.iter().collect::<Vec<_>>();
            format!("{} = {{ {} }}", section_name(*m), inline_pairs(&values))
        });
        let (offset, text) = inline_insert(document, table, entries);
        inserts.entry(offset).or_default().push_str(&text);
    }

    let mut completed = String::with_capacity(document.len());
    let mut copied = 0;
    for (offset, text) in &inserts {
        completed.push_str(document.get(copied..*offset).unwrap_or_default());
        completed.push_str(text);
        copied = *offset;
    }
    completed.push_str(document.get(copied..).unwrap_or_default());
    for section in &headerless {
        append_section(
            &mut completed,
            &section.name_key(),
            section.missing.iter().copied(),
            newline,
        );
    }
    if !matches!(container, Some(Node::Inline(_))) {
        for model in missing_models {
            append_section(
                &mut completed,
                section_name(model),
                properties(model).operator_values.iter(),
                newline,
            );
        }
    }
    Ok(completed)
}

/// Returns whether a model with `properties` has a section in the document of
/// its engine: only one that an operator can set a value of.
fn has_section(properties: &DetectionModelProperties) -> bool {
    !properties.operator_values.is_empty()
}

/// Checks every section under `detection_models`, and returns those that
/// lack an operator value.
fn check_sections<'a, 'p>(
    container: Option<Node<'a>>,
    engine: LearningMethod,
    models: &[DetectionModel],
    properties: &impl Fn(DetectionModel) -> &'p DetectionModelProperties,
) -> Result<Vec<IncompleteSection<'a>>, DetectionModelsSectionError> {
    let mut incomplete = Vec::new();
    for (name, child) in container.map_or_default(Node::entries) {
        let Child::Node(node) = child else {
            return Err(DetectionModelsSectionError::SectionNotATable {
                section: name.to_owned(),
            });
        };
        let Some(model) = models.iter().copied().find(|m| section_name(*m) == name) else {
            return Err(DetectionModelsSectionError::UnknownModel {
                section: name.to_owned(),
            });
        };
        let props = properties(model);
        if props.learning_method != engine {
            return Err(DetectionModelsSectionError::ModelOfAnotherEngine {
                section: name.to_owned(),
                model_engine: props.learning_method,
                document_engine: engine,
            });
        }
        if !has_section(props) {
            return Err(DetectionModelsSectionError::ModelWithoutSection {
                section: name.to_owned(),
            });
        }
        for (key, child) in node.entries() {
            let Some(spec) = props.operator_values.iter().find(|s| s.name == key) else {
                return Err(DetectionModelsSectionError::UnknownKey {
                    section: name.to_owned(),
                    key: key.to_owned(),
                });
            };
            check_value(name, spec, &child)?;
        }
        let missing: Vec<_> = props
            .operator_values
            .iter()
            .filter(|spec| !node.contains_key(spec.name))
            .collect();
        if !missing.is_empty() {
            incomplete.push(IncompleteSection {
                name,
                node,
                missing,
            });
        }
    }
    Ok(incomplete)
}

/// Appends the section `name_key`, a TOML key, with the operator values
/// `specs` at their defaults, as a standard table at the end of `document`.
fn append_section<'s>(
    document: &mut String,
    name_key: &str,
    specs: impl Iterator<Item = &'s OperatorValueSpec>,
    newline: &str,
) {
    if !document.is_empty() {
        if !document.ends_with('\n') {
            document.push_str(newline);
        }
        document.push_str(newline);
    }
    document.push('[');
    document.push_str(DETECTION_MODELS);
    document.push('.');
    document.push_str(name_key);
    document.push(']');
    document.push_str(newline);
    for spec in specs {
        document.push_str(&assignment(spec));
        document.push_str(newline);
    }
}

/// Returns whether `value` is within `min..=max`, or, when `min_exclusive`
/// is set, greater than `min` and at most `max`. `NaN` is within no range.
fn float_in_range(value: f64, min: f64, max: f64, min_exclusive: bool) -> bool {
    let above_min = if min_exclusive {
        value > min
    } else {
        value >= min
    };
    above_min && value <= max
}

/// Returns the lower bound of a float range as an error states it.
fn float_min_text(min: f64, min_exclusive: bool) -> String {
    if min_exclusive {
        format!("{min} (exclusive)")
    } else {
        min.to_string()
    }
}

/// Checks a value against its specification.
fn check_value(
    section: &str,
    spec: &OperatorValueSpec,
    child: &Child<'_>,
) -> Result<(), DetectionModelsSectionError> {
    let out_of_range =
        |value: String, min: String, max: String| DetectionModelsSectionError::OutOfRange {
            section: section.to_owned(),
            key: spec.name.to_owned(),
            value,
            min,
            max,
        };

    if let OperatorValueKind::TableList { cells } = spec.kind {
        return check_table_list(section, spec, cells, child);
    }
    let Child::Value(value) = child else {
        return Err(type_mismatch(section, spec));
    };
    match (spec.kind, value) {
        (OperatorValueKind::Bool { .. }, Value::Boolean(_)) => Ok(()),
        (OperatorValueKind::Integer { min, max, .. }, Value::Integer(v)) => {
            let v = *v.value();
            if (min..=max).contains(&v) {
                Ok(())
            } else {
                Err(out_of_range(
                    v.to_string(),
                    min.to_string(),
                    max.to_string(),
                ))
            }
        }
        (
            OperatorValueKind::Float {
                min,
                max,
                min_exclusive,
                ..
            },
            Value::Float(v),
        ) => {
            let v = *v.value();
            if float_in_range(v, min, max, min_exclusive) {
                Ok(())
            } else {
                Err(out_of_range(
                    v.to_string(),
                    float_min_text(min, min_exclusive),
                    max.to_string(),
                ))
            }
        }
        (OperatorValueKind::StringList { .. }, Value::Array(items))
            if items.iter().all(|item| matches!(item, Value::String(_))) =>
        {
            Ok(())
        }
        _ => Err(type_mismatch(section, spec)),
    }
}

/// Checks a table-list value against the cells of its specification.
///
/// Both an array of inline tables and an array of tables are a list of
/// tables.
fn check_table_list(
    section: &str,
    spec: &OperatorValueSpec,
    cells: &[CellSpec],
    child: &Child<'_>,
) -> Result<(), DetectionModelsSectionError> {
    let entries: Vec<Option<Node<'_>>> = match child {
        Child::Value(Value::Array(items)) => items
            .iter()
            .map(|item| match item {
                Value::InlineTable(t) => Some(Node::Inline(t)),
                _ => None,
            })
            .collect(),
        Child::Tables(tables) => tables.iter().map(|t| Some(Node::Table(t))).collect(),
        _ => return Err(type_mismatch(section, spec)),
    };
    for (index, entry) in entries.into_iter().enumerate() {
        let Some(entry) = entry else {
            return Err(DetectionModelsSectionError::EntryNotATable {
                section: section.to_owned(),
                key: spec.name.to_owned(),
                index,
            });
        };
        let at = CellAt {
            section,
            key: spec.name,
            index,
        };
        for (name, child) in entry.entries() {
            let Some(cell) = cells.iter().find(|c| c.name == name) else {
                return Err(at.error(name, CellErrorKind::Unknown));
            };
            at.check(cell, &child)?;
        }
        if let Some(cell) = cells
            .iter()
            .find(|c| !c.kind.has_default() && !entry.contains_key(c.name))
        {
            return Err(at.error(cell.name, CellErrorKind::Missing));
        }
    }
    Ok(())
}

/// Where a cell is: its section, its table-list value and its entry.
struct CellAt<'a> {
    section: &'a str,
    key: &'a str,
    index: usize,
}

impl CellAt<'_> {
    /// Returns the error of the cell `cell` of this entry.
    fn error(&self, cell: &str, kind: CellErrorKind) -> DetectionModelsSectionError {
        DetectionModelsSectionError::Cell(Box::new(CellError {
            section: self.section.to_owned(),
            key: self.key.to_owned(),
            index: self.index,
            cell: cell.to_owned(),
            kind,
        }))
    }

    /// Checks a cell against its specification.
    fn check(&self, cell: &CellSpec, child: &Child<'_>) -> Result<(), DetectionModelsSectionError> {
        let out_of_range = |value: String, min: String, max: String| {
            self.error(cell.name, CellErrorKind::OutOfRange { value, min, max })
        };
        let empty = || self.error(cell.name, CellErrorKind::Empty);
        let mismatch = || {
            self.error(
                cell.name,
                CellErrorKind::TypeMismatch {
                    expected: cell.kind.value_type(),
                },
            )
        };

        let Child::Value(value) = child else {
            return Err(mismatch());
        };
        match (cell.kind, value) {
            (CellKind::Bool { .. }, Value::Boolean(_)) => Ok(()),
            (CellKind::Integer { min, max, .. }, Value::Integer(v)) => {
                let v = *v.value();
                if (min..=max).contains(&v) {
                    Ok(())
                } else {
                    Err(out_of_range(
                        v.to_string(),
                        min.to_string(),
                        max.to_string(),
                    ))
                }
            }
            (
                CellKind::Float {
                    min,
                    max,
                    min_exclusive,
                    ..
                },
                Value::Float(v),
            ) => {
                let v = *v.value();
                if float_in_range(v, min, max, min_exclusive) {
                    Ok(())
                } else {
                    Err(out_of_range(
                        v.to_string(),
                        float_min_text(min, min_exclusive),
                        max.to_string(),
                    ))
                }
            }
            (CellKind::StringList { .. }, Value::Array(items))
                if items.iter().all(|item| matches!(item, Value::String(_))) =>
            {
                Ok(())
            }
            (CellKind::IntegerList { min, max, .. }, Value::Array(items)) => {
                let mut integers = Vec::with_capacity(items.len());
                for item in items {
                    let Value::Integer(v) = item else {
                        return Err(mismatch());
                    };
                    integers.push(*v.value());
                }
                if integers.is_empty() {
                    return Err(empty());
                }
                match integers.into_iter().find(|v| !(min..=max).contains(v)) {
                    None => Ok(()),
                    Some(v) => Err(out_of_range(
                        v.to_string(),
                        min.to_string(),
                        max.to_string(),
                    )),
                }
            }
            (CellKind::NonEmptyString { .. }, Value::String(v)) => {
                if v.value().is_empty() {
                    Err(empty())
                } else {
                    Ok(())
                }
            }
            _ => Err(mismatch()),
        }
    }
}

fn type_mismatch(section: &str, spec: &OperatorValueSpec) -> DetectionModelsSectionError {
    DetectionModelsSectionError::TypeMismatch {
        section: section.to_owned(),
        key: spec.name.to_owned(),
        expected: spec.kind.value_type(),
    }
}

/// Returns `key = default` for an operator value.
fn assignment(spec: &OperatorValueSpec) -> String {
    format!(
        "{} = {}",
        spec.name,
        spec.kind.default_value().decorated("", "")
    )
}

/// Returns `key = default` pairs separated by commas, as inside an inline
/// table.
fn inline_pairs(specs: &[&OperatorValueSpec]) -> String {
    specs
        .iter()
        .map(|spec| assignment(spec))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Returns where and what to insert to add a section's missing values at the
/// end of the section, which has a body of its own.
fn section_insert(
    document: &str,
    section: &IncompleteSection<'_>,
    container_is_dotted: bool,
    newline: &str,
) -> (usize, String) {
    match section.node {
        Node::Inline(table) if !table.is_dotted() => inline_insert(
            document,
            table,
            section.missing.iter().map(|spec| assignment(spec)),
        ),
        Node::Inline(_) => {
            // Dotted keys inside an inline `detection_models` table.
            let offset = section
                .node
                .last_value_end()
                .expect("a dotted table has at least one value, each with a span");
            let key = section.name_key();
            let mut text = String::new();
            for spec in &section.missing {
                text.push_str(", ");
                text.push_str(&key);
                text.push('.');
                text.push_str(&assignment(spec));
            }
            (offset, text)
        }
        Node::Table(table) => {
            let prefix = if !table.is_dotted() {
                String::new()
            } else if container_is_dotted {
                format!("{DETECTION_MODELS}.{}.", section.name_key())
            } else {
                format!("{}.", section.name_key())
            };
            let anchor = section
                .node
                .last_value_end()
                .unwrap_or_else(|| table.span().expect("a parsed table header has a span").end);
            let (offset, at_eof) = match document.get(anchor..).and_then(|rest| rest.find('\n')) {
                Some(i) => (anchor + i + 1, false),
                None => (document.len(), true),
            };
            let mut text = String::new();
            if at_eof {
                text.push_str(newline);
            }
            for spec in &section.missing {
                text.push_str(&prefix);
                text.push_str(&assignment(spec));
                text.push_str(newline);
            }
            (offset, text)
        }
    }
}

impl IncompleteSection<'_> {
    /// Returns the section's name as a TOML key.
    fn name_key(&self) -> String {
        toml_edit::Key::new(self.name).display_repr().into_owned()
    }
}

/// Returns where and what to insert to append `entries` at the end of an
/// inline table.
fn inline_insert(
    document: &str,
    table: &InlineTable,
    entries: impl Iterator<Item = String>,
) -> (usize, String) {
    let entries: Vec<_> = entries.collect();
    if let Some(end) = Node::Inline(table).last_value_end() {
        let text = entries.iter().fold(String::new(), |mut text, entry| {
            text.push_str(", ");
            text.push_str(entry);
            text
        });
        return (end, text);
    }
    let closing = table
        .span()
        .expect("a parsed inline table has a span")
        .end
        .saturating_sub(1);
    let before = document.get(..closing).unwrap_or_default();
    let lead = if before.ends_with(char::is_whitespace) {
        ""
    } else {
        " "
    };
    (closing, format!("{lead}{} ", entries.join(", ")))
}

#[cfg(test)]
mod tests {
    use std::fmt::Write;

    use review_protocol::types::{DetectionModel, RawEventKind as R, ThreatRole};

    use super::*;
    use crate::types::EventCategoryV0_42 as C;

    const ENABLED_TRUE: &[OperatorValueSpec] = &[OperatorValueSpec {
        name: "enabled",
        kind: OperatorValueKind::Bool { default: true },
    }];

    const ENABLED_FALSE: &[OperatorValueSpec] = &[OperatorValueSpec {
        name: "enabled",
        kind: OperatorValueKind::Bool { default: false },
    }];

    /// Completes `document` as a Semi-supervised Engine document in both
    /// modes with `policy`, asserting that the two agree, that the model
    /// lookup is never called, and that a completed document is a fixed
    /// point in both modes.
    fn hog(
        document: &str,
        policy: &dyn Fn(u32) -> Option<TimeSeriesGenerationPolicy>,
    ) -> Result<String, DetectionModelsSectionError> {
        let lookup = |name: &str| -> Option<ClusteringModelTypeRef> {
            panic!("the lookup was called for {name:?}")
        };
        let run = |document: &str, mode| {
            complete_engine_document(AgentKind::SemiSupervised, document, &lookup, policy, mode)
        };
        let apply = run(document, CompletionMode::Apply);
        let recomplete = run(document, CompletionMode::Recomplete);
        assert_eq!(apply, recomplete, "the modes differ for {document:?}");
        if let Ok(output) = &apply {
            assert!(Document::parse(output).is_ok(), "invalid output:\n{output}");
            for mode in [CompletionMode::Apply, CompletionMode::Recomplete] {
                assert_eq!(
                    run(output, mode).as_deref(),
                    Ok(output.as_str()),
                    "not a fixed point in {mode:?}:\n{output}"
                );
            }
        }
        apply
    }

    /// Completes `document` as a Semi-supervised Engine document in both
    /// modes with a policy lookup that must never be called, as [`hog`]
    /// does, and returns it with only its `[detection_models]` sections
    /// completed, asserting that the rest of the completion is that of
    /// `time_series_sources` and `time_series_policies`.
    fn semi(document: &str) -> Result<String, DetectionModelsSectionError> {
        let lookup = |name: &str| -> Option<ClusteringModelTypeRef> {
            panic!("the lookup was called for {name:?}")
        };
        let full = |mode| {
            complete_engine_document(
                AgentKind::SemiSupervised,
                document,
                &lookup,
                &no_policy,
                mode,
            )
        };
        let apply = full(CompletionMode::Apply);
        assert_eq!(
            apply,
            full(CompletionMode::Recomplete),
            "the modes differ for {document:?}"
        );
        let models = complete(
            document,
            LearningMethod::SemiSupervised,
            &ALL_MODELS,
            properties,
        );
        match &models {
            Ok(models) => assert_eq!(apply, time_series::complete(models, &no_policy)),
            Err(_) => assert_eq!(apply, models),
        }
        models
    }

    /// A policy lookup that must never be called.
    fn no_policy(id: u32) -> Option<TimeSeriesGenerationPolicy> {
        panic!("the policy lookup was called for {id}")
    }

    /// The models of detection scenarios, which have no section.
    const SCENARIO_MODELS: [DetectionModel; 2] = [
        DetectionModel::ScenarioMatch,
        DetectionModel::PolicyScenarioMatch,
    ];

    /// Returns every model with a section in the document of the
    /// Semi-supervised Engine, in number order.
    fn semi_models() -> impl Iterator<Item = DetectionModel> {
        ALL_MODELS.into_iter().filter(|m| {
            properties(*m).learning_method == LearningMethod::SemiSupervised
                && !SCENARIO_MODELS.contains(m)
        })
    }

    /// Returns the model at the place in the list of all models that `number`
    /// has there. Number 9 names no model, so those after it are one earlier.
    fn model_numbered(number: usize) -> Option<&'static DetectionModel> {
        static MODELS: [DetectionModel; ALL_MODELS.len()] = ALL_MODELS;
        assert_ne!(number, 9);
        MODELS.get(number - usize::from(number > 9))
    }

    /// Returns the default of a Semi-supervised Engine model's `enabled`.
    fn default_enabled(model: DetectionModel) -> bool {
        let spec = properties(model)
            .operator_values
            .iter()
            .find(|s| s.name == "enabled")
            .unwrap();
        match spec.kind {
            OperatorValueKind::Bool { default } => default,
            other => panic!("{model:?} has enabled kind {other:?}"),
        }
    }

    /// Returns every section completion appends to an empty document.
    fn all_sections() -> String {
        sections_without(&[])
    }

    /// Returns the sections completion appends, without `skip`.
    fn sections_without(skip: &[&str]) -> String {
        semi_models()
            .filter(|m| !skip.contains(&section_name(*m)))
            .map(|m| {
                let mut section = format!("[detection_models.{}]\n", section_name(m));
                for spec in properties(m).operator_values {
                    writeln!(section, "{} = {}", spec.name, spec.kind.default_value()).unwrap();
                }
                section
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn assert_complete(output: &str) {
        assert!(Document::parse(output).is_ok(), "invalid output:\n{output}");
        assert_eq!(semi(output).unwrap(), output, "not a fixed point");
    }

    /// A row of the issue's tables: model, section name, family, categories,
    /// raw event kinds, primary subject and score meaning.
    type Row = (
        DetectionModel,
        &'static str,
        DetectionFamily,
        &'static [EventCategory],
        &'static [R],
        PrimarySubjectKind,
        &'static str,
    );

    #[test]
    #[allow(clippy::too_many_lines)]
    fn connection_and_logon_model_properties() {
        use DetectionFamily::{BaselineDeviation, BehaviorThreshold, KnownThreat};
        use PrimarySubjectKind::{Endpoint, Host};
        use RoleSource::Fixed;

        let rows: &[Row] = &[
            (
                DetectionModel::PeriodicConnections,
                "periodic_connections",
                BehaviorThreshold,
                &[C::CommandAndControl],
                &[R::Conn],
                Host(Fixed(ThreatRole::Actor)),
                "From 0 to 1; higher is more suspicious.",
            ),
            (
                DetectionModel::LargeOutboundTransfer,
                "large_outbound_transfer",
                BehaviorThreshold,
                &[C::Exfiltration],
                &[R::Conn],
                Host(Fixed(ThreatRole::Actor)),
                "From 0 to 1; higher is more suspicious.",
            ),
            (
                DetectionModel::NewDestinationUpload,
                "new_destination_upload",
                BehaviorThreshold,
                &[C::Exfiltration],
                &[R::Conn],
                Host(Fixed(ThreatRole::Actor)),
                "From 0 to 1; higher is more suspicious.",
            ),
            (
                DetectionModel::RemoteExecutionFirstSeen,
                "remote_execution_first_seen",
                BaselineDeviation,
                &[C::LateralMovement],
                &[R::DceRpc],
                Host(Fixed(ThreatRole::Actor)),
                "From 0 to 1; higher is more suspicious.",
            ),
            (
                DetectionModel::RemoteAdminFirstSeen,
                "remote_admin_first_seen",
                BaselineDeviation,
                &[C::LateralMovement],
                &[R::Http, R::Conn, R::DceRpc, R::Smb],
                Host(Fixed(ThreatRole::Actor)),
                "From 0 to 1; higher is more suspicious.",
            ),
            (
                DetectionModel::RemoteAdminFanOut,
                "remote_admin_fan_out",
                BaselineDeviation,
                &[C::LateralMovement],
                &[R::Http, R::Conn, R::DceRpc, R::Smb],
                Host(Fixed(ThreatRole::Actor)),
                "From 0 to 1; higher is more suspicious.",
            ),
            (
                DetectionModel::ListedAddressLogon,
                "listed_address_logon",
                KnownThreat,
                &[C::InitialAccess],
                &[R::WindowsEventLog, R::Journald],
                Endpoint(Fixed(ThreatRole::Target)),
                "The score of the matched indicator, or of its list if the indicator has none of \
                    its own; the highest one if several source addresses matched.",
            ),
            (
                DetectionModel::RoastedAccountLogon,
                "roasted_account_logon",
                BaselineDeviation,
                &[C::LateralMovement],
                &[R::WindowsEventLog],
                Host(Fixed(ThreatRole::Actor)),
                "One of two fixed values: the higher one if the source address had requested a \
                    service ticket for the account before, the lower one if the address is only new \
                    for the account.",
            ),
        ];
        assert_eq!(ALL_MODELS.len(), 67);
        for (number, model) in (0_u32..).filter(|n| *n != 9).zip(ALL_MODELS) {
            assert_eq!(u32::from(model), number);
        }
        for &(
            model,
            section,
            family,
            categories,
            raw_event_kinds,
            primary_subject,
            score_meaning,
        ) in rows
        {
            assert_eq!(section_name(model), section);
            assert_eq!(
                properties(model),
                &DetectionModelProperties {
                    family,
                    categories,
                    raw_event_kinds,
                    primary_subject,
                    score_meaning,
                    learning_method: LearningMethod::SemiSupervised,
                    requires_device_account_identification: false,
                    used_in_triage: true,
                    counted_per_scenario: false,
                    operator_values: ENABLED_TRUE,
                },
                "{model:?}"
            );
        }
    }

    #[test]
    fn connection_and_logon_sections_are_completed_and_validated() {
        let sections = [
            "periodic_connections",
            "large_outbound_transfer",
            "new_destination_upload",
            "remote_execution_first_seen",
            "remote_admin_first_seen",
            "remote_admin_fan_out",
            "listed_address_logon",
            "roasted_account_logon",
        ];
        for document in [
            String::new(),
            "[detection_models.periodic_connections]\nenabled = false\n".to_owned(),
            "[detection_models.remote_admin_fan_out]\n[detection_models.listed_address_logon]\nenabled = false\n".to_owned(),
        ] {
            let output = semi(&document).unwrap();
            assert_complete(&output);
            let parsed: toml::Table = output.parse().unwrap();
            for section in sections {
                let expected = !document.contains(&format!("[detection_models.{section}]\nenabled = false"));
                assert_eq!(parsed["detection_models"][section]["enabled"].as_bool(), Some(expected));
                assert_eq!(parsed["detection_models"][section].as_table().unwrap().len(), 1);
            }
        }
        for section in sections {
            let document = format!("[detection_models.{section}]\nextra = 1\n");
            assert_eq!(
                semi(&document),
                Err(DetectionModelsSectionError::UnknownKey {
                    section: section.to_owned(),
                    key: "extra".to_owned(),
                })
            );
        }
    }

    #[test]
    fn logon_sections_complete_existing_documents_and_preserve_disabled_values() {
        let sections = ["listed_address_logon", "roasted_account_logon"];
        for document in [
            sections_without(&sections),
            format!(
                "{}\n[detection_models.listed_address_logon]\nenabled = false\n",
                sections_without(&sections)
            ),
            format!(
                "{}\n[detection_models.roasted_account_logon]\nenabled = false\n",
                sections_without(&sections)
            ),
        ] {
            let completed = semi(&document).unwrap();
            assert_complete(&completed);
            let parsed: toml::Table = completed.parse().unwrap();
            for section in sections {
                assert_eq!(
                    parsed["detection_models"][section]["enabled"].as_bool(),
                    Some(
                        !document
                            .contains(&format!("[detection_models.{section}]\nenabled = false"))
                    )
                );
                assert_eq!(
                    parsed["detection_models"][section]
                        .as_table()
                        .unwrap()
                        .len(),
                    1
                );
            }
        }
    }

    #[test]
    fn emerging_pattern_properties() {
        let model = DetectionModel::EmergingPattern;
        assert_eq!(section_name(model), "emerging_pattern");
        assert_eq!(model_numbered(47), Some(&model));
        assert_eq!(
            properties(model),
            &DetectionModelProperties {
                family: DetectionFamily::ClusteringAnomaly,
                categories: &[],
                learning_method: LearningMethod::Unsupervised,
                raw_event_kinds: &[R::Conn, R::Http],
                primary_subject: PrimarySubjectKind::Cluster,
                score_meaning: "how unlikely so many raw events in one place of a cluster are if it is \
                            no busier than before, as −log10 of a probability, at most 300",
                requires_device_account_identification: false,
                used_in_triage: true,
                counted_per_scenario: false,
                operator_values: ENABLED_ONLY,
            }
        );
        assert_eq!(properties(model).raw_event_kinds, raw_event_kinds_of(model));
    }

    #[test]
    fn endpoint_subject_models() {
        let models: Vec<_> = ALL_MODELS
            .into_iter()
            .filter(|model| {
                matches!(
                    properties(*model).primary_subject,
                    PrimarySubjectKind::Endpoint(_)
                )
            })
            .collect();
        assert_eq!(
            models,
            [
                DetectionModel::HostLogonBruteForce,
                DetectionModel::HostStateChange,
                DetectionModel::EndpointTelemetryGap,
                DetectionModel::ListedAddressLogon
            ]
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn properties_match_the_table() {
        use DetectionFamily::{
            BaselineDeviation, BehaviorThreshold, KnownThreat, PolicyViolation,
            PretrainedClassifier, Randomness,
        };
        use PrimarySubjectKind::{Host, RawEvent, Sensor};
        use RoleSource::{Fixed, PerEvent};

        let rows: [Row; 17] = [
            (
                DetectionModel::WatchlistMatch,
                "watchlist_match",
                KnownThreat,
                &[C::InitialAccess],
                &[
                    R::Conn,
                    R::Dns,
                    R::MalformedDns,
                    R::DceRpc,
                    R::Ftp,
                    R::Http,
                    R::Kerberos,
                    R::Ldap,
                    R::Mqtt,
                    R::Nfs,
                    R::Ntlm,
                    R::Radius,
                    R::Rdp,
                    R::Smb,
                    R::Smtp,
                    R::Ssh,
                    R::Tls,
                    R::Bootp,
                    R::Dhcp,
                ],
                Host(PerEvent),
                "Always 1.0: a watchlist entry matched an endpoint of the raw event.",
            ),
            (
                DetectionModel::CryptocurrencyMiningPool,
                "cryptocurrency_mining_pool",
                KnownThreat,
                &[C::CommandAndControl],
                &[R::Dns],
                RawEvent,
                "Always 1.0: the DNS query named a known mining pool.",
            ),
            (
                DetectionModel::LockyRansomware,
                "locky_ransomware",
                PretrainedClassifier,
                &[C::Impact],
                &[R::Dns],
                RawEvent,
                "Always 0.85: the pretrained Locky classifier flagged the DNS query.",
            ),
            (
                DetectionModel::SuspiciousTlsTraffic,
                "suspicious_tls_traffic",
                PretrainedClassifier,
                &[C::CommandAndControl],
                &[R::Tls],
                RawEvent,
                "Always 0.85: the pretrained TLS classifier flagged the session.",
            ),
            (
                DetectionModel::PortScan,
                "port_scan",
                BehaviorThreshold,
                &[C::Reconnaissance],
                &[R::Conn],
                Host(Fixed(ThreatRole::Actor)),
                "0.3, 0.5 or 0.7 as the count of distinct responder ports one originator probed \
                 on one responder reaches the threshold, 1.5 times it, or twice it.",
            ),
            (
                DetectionModel::MultiHostPortScan,
                "multi_host_port_scan",
                BehaviorThreshold,
                &[C::Reconnaissance],
                &[R::Conn],
                Host(Fixed(ThreatRole::Actor)),
                "0.3, 0.5 or 0.7 as the count of distinct responder hosts one originator probed \
                 on one port reaches the threshold, 1.5 times it, or twice it.",
            ),
            (
                DetectionModel::ExternalDdos,
                "external_ddos",
                BehaviorThreshold,
                &[C::Impact],
                &[R::Conn],
                Host(Fixed(ThreatRole::Target)),
                "0.3, 0.5 or 0.7 as the count of distinct originator hosts contacting one \
                 responder reaches the threshold, 1.5 times it, or twice it.",
            ),
            (
                DetectionModel::RdpBruteForce,
                "rdp_brute_force",
                BehaviorThreshold,
                &[C::Discovery],
                &[R::Rdp],
                Host(Fixed(ThreatRole::Actor)),
                "0.3, 0.5 or 0.7 as the count of distinct responder hosts one originator tried \
                 over RDP reaches the threshold, 1.5 times it, or twice it.",
            ),
            (
                DetectionModel::FtpBruteForce,
                "ftp_brute_force",
                BehaviorThreshold,
                &[C::CredentialAccess],
                &[R::Ftp],
                Host(Fixed(ThreatRole::Actor)),
                "0.3, 0.5 or 0.7 as the count of logins the server refused reaches the \
                 threshold, 1.5 times it, or twice it.",
            ),
            (
                DetectionModel::RepeatedHttpSessions,
                "repeated_http_sessions",
                BehaviorThreshold,
                &[C::Exfiltration],
                &[R::Http],
                Host(Fixed(ThreatRole::Actor)),
                "0.3, 0.5 or 0.7 as the total sessions between one originator and responder \
                 across the window reaches the threshold, 1.5 times it, or twice it; the pair \
                 qualifies only when it occupies at least the threshold number of time buckets.",
            ),
            (
                DetectionModel::FtpPlainText,
                "ftp_plain_text",
                PolicyViolation,
                &[C::LateralMovement],
                &[R::Ftp],
                RawEvent,
                "Always 1.0: a non-anonymous FTP session carried a password in plain text.",
            ),
            (
                DetectionModel::LdapPlainText,
                "ldap_plain_text",
                PolicyViolation,
                &[C::LateralMovement],
                &[R::Ldap],
                RawEvent,
                "Always 1.0: an LDAP request carried a password in plain text.",
            ),
            (
                DetectionModel::NonBrowser,
                "non_browser",
                PolicyViolation,
                &[C::CommandAndControl],
                &[R::Http],
                RawEvent,
                "Always 1.0: an HTTP request's user agent is not on the trusted user-agent list.",
            ),
            (
                DetectionModel::TorExitNode,
                "tor_exit_node",
                PolicyViolation,
                &[C::CommandAndControl],
                &[R::Http, R::Conn],
                RawEvent,
                "Always 1.0: an endpoint of the HTTP or Conn session is on the Tor exit node list.",
            ),
            (
                DetectionModel::DomainGenerationAlgorithm,
                "domain_generation_algorithm",
                Randomness,
                &[C::CommandAndControl],
                &[R::Http],
                RawEvent,
                "Randomness of the HTTP host name's first label, 0.5 or above.",
            ),
            (
                DetectionModel::DnsCovertChannel,
                "dns_covert_channel",
                Randomness,
                &[C::CommandAndControl, C::Exfiltration],
                &[R::Dns],
                RawEvent,
                "Randomness of the DNS query's first label, 0.5 or above.",
            ),
            (
                DetectionModel::UnusualDestinationPattern,
                "unusual_destination_pattern",
                BaselineDeviation,
                &[C::Reconnaissance],
                &[R::Conn],
                Sensor,
                "0.3, 0.5 or 0.7 as the z-score of the session count in a sampled destination \
                 bucket reaches the z threshold, one step above it, or two steps above it.",
            ),
        ];

        for (i, (model, section, family, categories, kinds, subject, meaning)) in
            rows.into_iter().enumerate()
        {
            // Number 9 names no model.
            let number = i + usize::from(i >= 9);
            assert_eq!(u32::from(model), u32::try_from(number).unwrap());
            assert_eq!(ALL_MODELS.get(i), Some(&model));
            assert_eq!(section_name(model), section);
            let expected = DetectionModelProperties {
                family,
                categories,
                learning_method: LearningMethod::SemiSupervised,
                raw_event_kinds: kinds,
                primary_subject: subject,
                score_meaning: meaning,
                requires_device_account_identification: false,
                used_in_triage: true,
                counted_per_scenario: false,
                operator_values: ENABLED_TRUE,
            };
            assert_eq!(properties(model), &expected, "{model:?}");
        }
    }

    #[test]
    fn arp_dhcp_model_rows() {
        let rows = [
            (
                27,
                27,
                DetectionModel::ArpDhcpMismatch,
                "arp_dhcp_mismatch",
                R::Arp,
                PrimarySubjectKind::Host(RoleSource::PerEvent),
                "0.5 + 0.25 * min(1, n / 10) + 0.25 * min(1, d / 10 minutes), where n is the \
                         group's reply_count (its conflicting ARPs that are replies or gratuitous) and d \
                         is the group's window, from its first to its last event.",
                vec![
                    "enabled",
                    "learning_days",
                    "role_ips",
                    "proxy_arp_macs",
                    "site_wide",
                ],
            ),
            (
                28,
                28,
                DetectionModel::RogueDhcpServer,
                "rogue_dhcp_server",
                R::Dhcp,
                PrimarySubjectKind::Host(RoleSource::Fixed(ThreatRole::Actor)),
                "0.5 + 0.5 * min(1, c / 10), where c is the number of distinct client chaddrs \
                         among the group's conflicting OFFER and ACK responses, including those the \
                         detail truncates.",
                vec![
                    "enabled",
                    "learning_days",
                    "allowed_servers",
                    "allowed_relayed_servers",
                    "allowed_servers_only",
                    "site_wide",
                ],
            ),
        ];
        for (index, number, model, section, kind, subject, meaning, keys) in rows {
            assert_eq!(model_numbered(index), Some(&model));
            assert_eq!(u32::from(model), number);
            assert_eq!(section_name(model), section);
            let values = keys
                .into_iter()
                .map(|name| OperatorValueSpec {
                    name,
                    kind: match name {
                        "enabled" | "site_wide" => OperatorValueKind::Bool { default: true },
                        "learning_days" => OperatorValueKind::Integer {
                            min: 1,
                            max: 90,
                            default: 14,
                        },
                        "allowed_servers_only" => OperatorValueKind::Bool { default: false },
                        _ => OperatorValueKind::StringList { default: &[] },
                    },
                })
                .collect::<Vec<_>>();
            let p = properties(model);
            assert_eq!(p.family, DetectionFamily::BaselineDeviation);
            assert_eq!(p.categories, &[C::CredentialAccess, C::Collection]);
            assert_eq!(p.learning_method, LearningMethod::SemiSupervised);
            assert_eq!(p.raw_event_kinds, &[kind]);
            assert_eq!(p.primary_subject, subject);
            assert_eq!(p.score_meaning, meaning);
            assert!(!p.requires_device_account_identification);
            assert!(p.used_in_triage);
            assert!(!p.counted_per_scenario);
            assert_eq!(p.operator_values, values);
        }
    }

    #[test]
    fn arp_dhcp_completion_preserves_values_and_inserts_defaults_in_order() {
        let arp = "[detection_models.arp_dhcp_mismatch]\n\
         enabled = true\n\
         learning_days = 14\n\
         role_ips = []\n\
         proxy_arp_macs = []\n\
         site_wide = true\n";
        let rogue = "[detection_models.rogue_dhcp_server]\n\
         enabled = true\n\
         learning_days = 14\n\
         allowed_servers = []\n\
         allowed_relayed_servers = []\n\
         allowed_servers_only = false\n\
         site_wide = true\n";
        let empty = semi("").unwrap();
        assert!(empty.contains(&format!(
            "{arp}\n{rogue}\n[detection_models.host_logon_brute_force]\n"
        )));
        for document in [arp, rogue] {
            let output = semi(document).unwrap();
            assert!(output.starts_with(document));
            assert!(output.contains(arp));
            assert!(output.contains(rogue));
            assert_complete(&output);
        }
        for (document, expected) in [
            (
                "[detection_models.arp_dhcp_mismatch]\nrole_ips = ['anything', '']\n",
                "[detection_models.arp_dhcp_mismatch]\n\
                 role_ips = ['anything', '']\n\
                 enabled = true\n\
                 learning_days = 14\n\
                 proxy_arp_macs = []\n\
                 site_wide = true\n",
            ),
            (
                "[detection_models.rogue_dhcp_server]\n\
                 allowed_servers_only = true\n\
                 learning_days = 90\n\
                 allowed_servers = ['not an IP']\n",
                "[detection_models.rogue_dhcp_server]\n\
                 allowed_servers_only = true\n\
                 learning_days = 90\n\
                 allowed_servers = ['not an IP']\n\
                 enabled = true\n\
                 allowed_relayed_servers = []\n\
                 site_wide = true\n",
            ),
        ] {
            let output = semi(document).unwrap();
            assert!(output.starts_with(expected), "{output}");
            assert_complete(&output);
        }
        let custom = "[detection_models.arp_dhcp_mismatch]\n\
         enabled = false\n\
         learning_days = 1\n\
         role_ips = ['?']\n\
         proxy_arp_macs = ['invalid MAC']\n\
         site_wide = true\n\
         \n\
         [detection_models.rogue_dhcp_server]\n\
         enabled = false\n\
         learning_days = 90\n\
         allowed_servers = ['']\n\
         allowed_relayed_servers = ['sensor|arbitrary']\n\
         allowed_servers_only = true\n\
         site_wide = true\n";
        let output = semi(custom).unwrap();
        assert!(output.starts_with(custom));
        assert_complete(&output);
    }

    #[test]
    fn arp_dhcp_operator_value_validation() {
        use DetectionModelsSectionError as E;
        for section in ["arp_dhcp_mismatch", "rogue_dhcp_server"] {
            let check = |key: &str, value: &str| {
                semi(&format!("[detection_models.{section}]\n{key} = {value}\n"))
            };
            for value in ["1", "90"] {
                assert!(check("learning_days", value).is_ok());
            }
            for value in ["-1", "0", "91"] {
                assert!(matches!(
                    check("learning_days", value),
                    Err(E::OutOfRange { .. })
                ));
            }
            let list_keys: &[&str] = if section == "arp_dhcp_mismatch" {
                &["role_ips", "proxy_arp_macs"]
            } else {
                &["allowed_servers", "allowed_relayed_servers"]
            };
            for key in list_keys {
                for value in [
                    "[]",
                    "['']",
                    "['not an IP', 'not a MAC', 'sensor|bad entry']",
                ] {
                    assert!(check(key, value).is_ok(), "{section}.{key} = {value}");
                }
                for value in ["'string'", "1", "{}", "[1]", "['ok', false]", "['ok', 1]"] {
                    assert_eq!(
                        check(key, value),
                        Err(E::TypeMismatch {
                            section: section.to_owned(),
                            key: (*key).to_owned(),
                            expected: OperatorValueType::StringList,
                        })
                    );
                }
            }
            for (key, expected) in [
                ("enabled", OperatorValueType::Bool),
                ("learning_days", OperatorValueType::Integer),
            ] {
                for value in ["'14'", "14.0", "[]", "{}"] {
                    assert_eq!(
                        check(key, value),
                        Err(E::TypeMismatch {
                            section: section.to_owned(),
                            key: key.to_owned(),
                            expected,
                        })
                    );
                }
            }
            assert!(check("enabled", "true").is_ok());
            assert!(check("enabled", "false").is_ok());
            assert!(matches!(check("enabled", "1"), Err(E::TypeMismatch { .. })));
            assert!(matches!(
                check("learning_days", "true"),
                Err(E::TypeMismatch { .. })
            ));
            for key in ["unknown", "allow_list"] {
                assert_eq!(
                    check(key, "[]"),
                    Err(E::UnknownKey {
                        section: section.to_owned(),
                        key: key.to_owned()
                    })
                );
            }
        }
        for value in ["true", "false"] {
            assert!(
                semi(&format!(
                    "[detection_models.rogue_dhcp_server]\nallowed_servers_only = {value}"
                ))
                .is_ok()
            );
        }
        for value in ["1", "'false'", "[]", "{}", "1.0"] {
            assert!(matches!(
                semi(&format!(
                    "[detection_models.rogue_dhcp_server]\nallowed_servers_only = {value}"
                )),
                Err(E::TypeMismatch {
                    expected: OperatorValueType::Bool,
                    ..
                })
            ));
        }
    }

    #[test]
    fn arp_dhcp_site_wide_preserves_explicit_values_independently() {
        let sections = ["arp_dhcp_mismatch", "rogue_dhcp_server"];
        for values in [[false, true], [true, false], [false, false], [true, true]] {
            // Omit the other section when only one switch is off, so its
            // default must be supplied independently.
            let document = sections
                .iter()
                .zip(values)
                .filter(|(_, value)| !value || values == [true, true])
                .map(|(section, value)| {
                    format!(
                        "[detection_models.{section}]\n\
                         'site_wide' = {value} # keep this setting\n"
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            let output = hog(&document, &no_policy).unwrap();
            let parsed: toml::Table = toml::from_str(&output).unwrap();
            for (section, value) in sections.into_iter().zip(values) {
                assert_eq!(
                    parsed
                        .get("detection_models")
                        .and_then(|t| t.get(section))
                        .and_then(|t| t.get("site_wide"))
                        .and_then(toml::Value::as_bool),
                    Some(value),
                    "{section} in {output}"
                );
                if !value || values == [true, true] {
                    assert!(output.contains(&format!(
                        "[detection_models.{section}]\n\
                         'site_wide' = {value} # keep this setting\n"
                    )));
                }
            }
        }
    }

    #[test]
    fn arp_dhcp_site_wide_requires_a_boolean() {
        for section in ["arp_dhcp_mismatch", "rogue_dhcp_server"] {
            for value in ["1", "'false'", "[]", "{}"] {
                let document = format!("[detection_models.{section}]\nsite_wide = {value}\n");
                assert_eq!(
                    hog(&document, &no_policy),
                    Err(DetectionModelsSectionError::TypeMismatch {
                        section: section.to_owned(),
                        key: "site_wide".to_owned(),
                        expected: OperatorValueType::Bool,
                    }),
                    "{document}"
                );
            }
            let document = format!("[detection_models.{section}.site_wide]\n");
            assert_eq!(
                hog(&document, &no_policy),
                Err(DetectionModelsSectionError::TypeMismatch {
                    section: section.to_owned(),
                    key: "site_wide".to_owned(),
                    expected: OperatorValueType::Bool,
                })
            );
        }
    }

    #[test]
    fn arp_dhcp_site_wide_is_unknown_to_other_models() {
        for model in ALL_MODELS.into_iter().filter(|model| {
            !matches!(
                model,
                DetectionModel::ArpDhcpMismatch | DetectionModel::RogueDhcpServer
            )
        }) {
            assert!(
                properties(model)
                    .operator_values
                    .iter()
                    .all(|spec| spec.name != "site_wide"),
                "{model:?}"
            );
        }
        for model in semi_models().filter(|model| {
            !matches!(
                model,
                DetectionModel::ArpDhcpMismatch | DetectionModel::RogueDhcpServer
            )
        }) {
            let section = section_name(model);
            let document = format!("[detection_models.{section}]\nsite_wide = true\n");
            assert_eq!(
                hog(&document, &no_policy),
                Err(DetectionModelsSectionError::UnknownKey {
                    section: section.to_owned(),
                    key: "site_wide".to_owned(),
                }),
                "{model:?}"
            );
        }
    }

    #[test]
    fn all_models_names_every_model_in_number_order() {
        for n in 0..=4096_u32 {
            if let Ok(model) = DetectionModel::try_from(n) {
                assert!(ALL_MODELS.contains(&model), "{model:?} is missing");
            }
        }
        assert!(
            ALL_MODELS
                .windows(2)
                .all(|w| u32::from(w[0]) < u32::from(w[1]))
        );
        assert!(DetectionModel::try_from(9_u32).is_err());
        assert!(ALL_MODELS.iter().all(|model| u32::from(*model) != 9));
    }

    #[test]
    fn empty_document_gets_every_section() {
        let output = semi("").unwrap();
        assert_eq!(output, all_sections());
        assert!(output.starts_with("[detection_models.watchlist_match]\nenabled = true\n\n"));
        assert!(output.contains(
            "\n\n[detection_models.unusual_destination_pattern]\nenabled = true\n\n\
             [detection_models.et_signature]\nenabled = true\n\n\
             [detection_models.et_policy_signature]\nenabled = false\n\n\
             [detection_models.sigma_signature]\nenabled = true\n"
        ));
        assert_complete(&output);
    }

    #[test]
    fn missing_sections_are_appended_and_given_values_kept() {
        let document = "\
# engine settings
[server]
address = \"127.0.0.1\" # local

[detection_models.port_scan]
enabled = false # turned off

[detection_models.locky_ransomware]
enabled = true

[logging]
level = \"info\"
# trailing comment
";
        let output = semi(document).unwrap();
        assert_eq!(
            output,
            format!(
                "{document}\n{}",
                sections_without(&["port_scan", "locky_ransomware"])
            )
        );
        assert_complete(&output);
    }

    #[test]
    fn missing_enabled_is_added_at_the_end_of_its_section() {
        let document = "\
title = \"engine\"

# models
[detection_models.port_scan] # no values yet

# between
[detection_models.external_ddos]

[other]
key = 1
";
        let output = semi(document).unwrap();
        let expected_head = "\
title = \"engine\"

# models
[detection_models.port_scan] # no values yet
enabled = true

# between
[detection_models.external_ddos]
enabled = true

[other]
key = 1
";
        assert_eq!(
            output,
            format!(
                "{expected_head}\n{}",
                sections_without(&["port_scan", "external_ddos"])
            )
        );
        assert_complete(&output);
    }

    #[test]
    fn complete_document_is_returned_byte_for_byte() {
        let mut document = String::from("# header comment\nkey   =   'value'  \n\n");
        for (i, model) in semi_models().enumerate() {
            let enabled = i % 2 == 0;
            writeln!(
                document,
                "[detection_models.{}]   # c{i}\n  enabled=  {enabled}\n",
                section_name(model)
            )
            .unwrap();
            for spec in properties(model)
                .operator_values
                .iter()
                .filter(|s| s.name != "enabled")
            {
                writeln!(document, "{} = {}", spec.name, spec.kind.default_value()).unwrap();
            }
        }
        document.push_str("[tail]\nx = [1, 2,\n  3]\n# end");
        assert_eq!(semi(&document).unwrap(), document);
    }

    #[test]
    fn document_without_trailing_newline() {
        let document = "[detection_models.port_scan]";
        let output = semi(document).unwrap();
        assert_eq!(
            output,
            format!(
                "[detection_models.port_scan]\nenabled = true\n\n{}",
                sections_without(&["port_scan"])
            )
        );
        assert_complete(&output);

        let document = "a = 1 # no newline";
        let output = semi(document).unwrap();
        assert_eq!(output, format!("a = 1 # no newline\n\n{}", all_sections()));
        assert_complete(&output);
    }

    #[test]
    fn crlf_document_keeps_crlf() {
        let document = "a = 1\r\n[detection_models.port_scan]\r\n";
        let output = semi(document).unwrap();
        assert!(
            output.starts_with("a = 1\r\n[detection_models.port_scan]\r\nenabled = true\r\n\r\n")
        );
        assert!(!output.replace("\r\n", "").contains('\n'));
        assert_complete(&output);

        let document = "a = 1\nb = \"\"\"\r\nx\"\"\"\n";
        let output = semi(document).unwrap();
        assert_eq!(output, format!("{document}\n{}", all_sections()));
        assert_complete(&output);
    }

    #[test]
    fn inline_and_dotted_sections_count_as_tables() {
        let document = "\
[detection_models]
port_scan = {}
external_ddos = { enabled = false }
rdp_brute_force.enabled = false
";
        let output = semi(document).unwrap();
        assert_eq!(
            output,
            format!(
                "\
[detection_models]
port_scan = {{ enabled = true }}
external_ddos = {{ enabled = false }}
rdp_brute_force.enabled = false

{}",
                sections_without(&["port_scan", "external_ddos", "rdp_brute_force"])
            )
        );
        assert_complete(&output);
    }

    #[test]
    fn root_dotted_detection_models() {
        let document = "detection_models.port_scan.enabled = false\n";
        let output = semi(document).unwrap();
        assert_eq!(
            output,
            format!("{document}\n{}", sections_without(&["port_scan"]))
        );
        assert_complete(&output);
    }

    #[test]
    fn inline_detection_models_is_completed_inside_its_braces() {
        let document = "detection_models = { port_scan = { enabled = false } }\nafter = 1\n";
        let output = semi(document).unwrap();
        let added = semi_models()
            .filter(|m| *m != DetectionModel::PortScan)
            .fold(String::new(), |mut added, m| {
                let name = section_name(m);
                let values = properties(m)
                    .operator_values
                    .iter()
                    .map(|s| {
                        let value = if s.name == "enabled" {
                            Value::from(default_enabled(m))
                        } else {
                            s.kind.default_value()
                        };
                        format!("{} = {value}", s.name)
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                write!(added, ", {name} = {{ {values} }}").unwrap();
                added
            });
        assert_eq!(
            output,
            format!(
                "detection_models = {{ port_scan = {{ enabled = false }}{added} }}\nafter = 1\n"
            )
        );
        assert_complete(&output);

        let output = semi("detection_models = {}").unwrap();
        assert!(output.starts_with("detection_models = { watchlist_match = { enabled = true }, "));
        assert!(output.contains(
            ", unusual_destination_pattern = { enabled = true }, \
             et_signature = { enabled = true }, \
             et_policy_signature = { enabled = false }, \
             sigma_signature = { enabled = true },"
        ));
        assert_complete(&output);
    }

    #[test]
    fn invalid_toml_carries_the_parser_diagnostic() {
        let document = "[detection_models.port_scan\nenabled = true\n";
        let diagnostic = Document::parse(document).unwrap_err().to_string();
        assert_ne!(diagnostic, "");
        assert_eq!(
            semi(document),
            Err(DetectionModelsSectionError::InvalidToml(diagnostic))
        );
    }

    #[test]
    fn rejections() {
        let section = |s: &str| s.to_owned();
        let cases = [
            (
                "detection_models = 1",
                DetectionModelsSectionError::NotATable,
            ),
            (
                "[[detection_models]]\nport_scan = {}",
                DetectionModelsSectionError::NotATable,
            ),
            (
                "[detection_models]\nport_scan = true",
                DetectionModelsSectionError::SectionNotATable {
                    section: section("port_scan"),
                },
            ),
            (
                "[[detection_models.port_scan]]\nenabled = true",
                DetectionModelsSectionError::SectionNotATable {
                    section: section("port_scan"),
                },
            ),
            (
                "[detection_models.no_such_model]\nenabled = true",
                DetectionModelsSectionError::UnknownModel {
                    section: section("no_such_model"),
                },
            ),
            (
                "[detection_models.PortScan]\nenabled = true",
                DetectionModelsSectionError::UnknownModel {
                    section: section("PortScan"),
                },
            ),
            (
                "[detection_models.port_scan]\nthreshold = 3",
                DetectionModelsSectionError::UnknownKey {
                    section: section("port_scan"),
                    key: "threshold".to_owned(),
                },
            ),
            (
                "[detection_models.port_scan]\nenabled = 1",
                DetectionModelsSectionError::TypeMismatch {
                    section: section("port_scan"),
                    key: "enabled".to_owned(),
                    expected: OperatorValueType::Bool,
                },
            ),
            (
                "[detection_models.port_scan]\nenabled = \"true\"",
                DetectionModelsSectionError::TypeMismatch {
                    section: section("port_scan"),
                    key: "enabled".to_owned(),
                    expected: OperatorValueType::Bool,
                },
            ),
            (
                "[detection_models.port_scan.enabled]\nx = true",
                DetectionModelsSectionError::TypeMismatch {
                    section: section("port_scan"),
                    key: "enabled".to_owned(),
                    expected: OperatorValueType::Bool,
                },
            ),
        ];
        for (document, expected) in cases {
            let error = semi(document).unwrap_err();
            assert_eq!(error, expected, "{document}");
        }
    }

    #[test]
    fn error_messages_name_what_was_rejected() {
        let error = semi("[detection_models.port_scan]\nthreshold = 3").unwrap_err();
        let message = error.to_string();
        assert!(message.contains("port_scan") && message.contains("threshold"));
        let error = semi("[detection_models.port_scan]\nenabled = 1").unwrap_err();
        assert_eq!(
            error.to_string(),
            "`detection_models.port_scan.enabled` must be a boolean"
        );
    }

    #[test]
    fn other_kinds_are_returned_unchanged() {
        let lookup = |name: &str| -> Option<ClusteringModelTypeRef> {
            panic!("the lookup was called for {name:?}")
        };
        for document in [
            "",
            "[detection_models.port_scan]",
            "not [valid toml",
            "x = 1\n",
            "[[detectors]]\nmodel = 1\n",
        ] {
            for kind in [
                AgentKind::Sensor,
                AgentKind::TimeSeriesGenerator,
                AgentKind::LogCollector,
            ] {
                for mode in [CompletionMode::Apply, CompletionMode::Recomplete] {
                    assert_eq!(
                        complete_engine_document(kind, document, &lookup, &no_policy, mode)
                            .as_deref(),
                        Ok(document)
                    );
                }
            }
        }
    }

    // Synthetic properties exercising what the real table cannot reach: a
    // model of another engine, and integer, float and string-list values.

    const SYNTHETIC_MODELS: [DetectionModel; 2] =
        [DetectionModel::PortScan, DetectionModel::ExternalDdos];

    const SYNTHETIC_VALUES: &[OperatorValueSpec] = &[
        OperatorValueSpec {
            name: "enabled",
            kind: OperatorValueKind::Bool { default: true },
        },
        OperatorValueSpec {
            name: "threshold",
            kind: OperatorValueKind::Integer {
                min: 1,
                max: 100,
                default: 10,
            },
        },
        OperatorValueSpec {
            name: "ratio",
            kind: OperatorValueKind::Float {
                min: 0.25,
                max: 0.75,
                min_exclusive: false,
                default: 0.5,
            },
        },
        OperatorValueSpec {
            name: "names",
            kind: OperatorValueKind::StringList {
                default: &["alpha", "beta"],
            },
        },
    ];

    const SYNTHETIC_SEMI: DetectionModelProperties = DetectionModelProperties {
        family: DetectionFamily::BehaviorThreshold,
        categories: &[],
        learning_method: LearningMethod::SemiSupervised,
        raw_event_kinds: &[R::Conn],
        primary_subject: PrimarySubjectKind::Cluster,
        score_meaning: "Synthetic.",
        requires_device_account_identification: true,
        used_in_triage: true,
        counted_per_scenario: false,
        operator_values: SYNTHETIC_VALUES,
    };

    const SYNTHETIC_UNSUPERVISED: DetectionModelProperties = DetectionModelProperties {
        family: DetectionFamily::ClusteringAnomaly,
        categories: &[],
        learning_method: LearningMethod::Unsupervised,
        raw_event_kinds: &[],
        primary_subject: PrimarySubjectKind::Network(RoleSource::TimeSeriesType),
        score_meaning: "Synthetic.",
        requires_device_account_identification: false,
        used_in_triage: true,
        counted_per_scenario: false,
        operator_values: ENABLED_TRUE,
    };

    fn synthetic(model: DetectionModel) -> &'static DetectionModelProperties {
        if model == DetectionModel::PortScan {
            &SYNTHETIC_SEMI
        } else {
            &SYNTHETIC_UNSUPERVISED
        }
    }

    fn complete_synthetic(document: &str) -> Result<String, DetectionModelsSectionError> {
        complete(
            document,
            LearningMethod::SemiSupervised,
            &SYNTHETIC_MODELS,
            synthetic,
        )
    }

    const SYNTHETIC_DEFAULTS: &str =
        "enabled = true\nthreshold = 10\nratio = 0.5\nnames = [\"alpha\", \"beta\"]\n";

    #[test]
    fn synthetic_model_of_another_engine_is_rejected() {
        assert_eq!(
            complete_synthetic("[detection_models.external_ddos]\nenabled = true\n"),
            Err(DetectionModelsSectionError::ModelOfAnotherEngine {
                section: "external_ddos".to_owned(),
                model_engine: LearningMethod::Unsupervised,
                document_engine: LearningMethod::SemiSupervised,
            })
        );
    }

    #[test]
    fn synthetic_completion_adds_only_models_of_the_engine() {
        let output = complete_synthetic("").unwrap();
        assert_eq!(
            output,
            format!("[detection_models.port_scan]\n{SYNTHETIC_DEFAULTS}")
        );
        assert_eq!(complete_synthetic(&output).unwrap(), output);
    }

    #[test]
    fn synthetic_missing_values_follow_operator_value_order() {
        let document = "[detection_models.port_scan]\nratio = 0.3\n\n[x]\ny = 1\n";
        let output = complete_synthetic(document).unwrap();
        assert_eq!(
            output,
            "[detection_models.port_scan]\nratio = 0.3\nenabled = true\nthreshold = 10\n\
             names = [\"alpha\", \"beta\"]\n\n[x]\ny = 1\n"
        );
        assert_eq!(complete_synthetic(&output).unwrap(), output);

        let document = "[detection_models]\nport_scan = { names = [] }\n";
        let output = complete_synthetic(document).unwrap();
        assert_eq!(
            output,
            "[detection_models]\nport_scan = { names = [], enabled = true, threshold = 10, \
             ratio = 0.5 }\n"
        );
        assert_eq!(complete_synthetic(&output).unwrap(), output);

        let document = "[detection_models]\nport_scan.threshold = 5 # five\nother = 1\n";
        // `other` is not a table, so the document is rejected before completion.
        assert!(matches!(
            complete_synthetic(document),
            Err(DetectionModelsSectionError::SectionNotATable { .. })
        ));
        let document = "[detection_models]\nport_scan.threshold = 5 # five\n[z]\n";
        let output = complete_synthetic(document).unwrap();
        assert_eq!(
            output,
            "[detection_models]\nport_scan.threshold = 5 # five\nport_scan.enabled = true\n\
             port_scan.ratio = 0.5\nport_scan.names = [\"alpha\", \"beta\"]\n[z]\n"
        );
        assert_eq!(complete_synthetic(&output).unwrap(), output);

        let document = "detection_models.port_scan.enabled = false";
        let output = complete_synthetic(document).unwrap();
        assert_eq!(
            output,
            "detection_models.port_scan.enabled = false\n\
             detection_models.port_scan.threshold = 10\n\
             detection_models.port_scan.ratio = 0.5\n\
             detection_models.port_scan.names = [\"alpha\", \"beta\"]\n"
        );
        assert_eq!(complete_synthetic(&output).unwrap(), output);

        let document = "detection_models = { port_scan.enabled = false }";
        let output = complete_synthetic(document).unwrap();
        assert_eq!(
            output,
            "detection_models = { port_scan.enabled = false, port_scan.threshold = 10, \
             port_scan.ratio = 0.5, port_scan.names = [\"alpha\", \"beta\"] }"
        );
        assert_eq!(complete_synthetic(&output).unwrap(), output);
    }

    fn synthetic_check(line: &str) -> Result<String, DetectionModelsSectionError> {
        complete_synthetic(&format!("[detection_models.port_scan]\n{line}\n"))
    }

    fn mismatch(key: &str, expected: OperatorValueType) -> DetectionModelsSectionError {
        DetectionModelsSectionError::TypeMismatch {
            section: "port_scan".to_owned(),
            key: key.to_owned(),
            expected,
        }
    }

    fn out_of_range(key: &str, value: &str, min: &str, max: &str) -> DetectionModelsSectionError {
        DetectionModelsSectionError::OutOfRange {
            section: "port_scan".to_owned(),
            key: key.to_owned(),
            value: value.to_owned(),
            min: min.to_owned(),
            max: max.to_owned(),
        }
    }

    #[test]
    fn synthetic_integer_checks() {
        assert!(synthetic_check("threshold = 1").is_ok());
        assert!(synthetic_check("threshold = 100").is_ok());
        assert_eq!(
            synthetic_check("threshold = 0"),
            Err(out_of_range("threshold", "0", "1", "100"))
        );
        assert_eq!(
            synthetic_check("threshold = 101"),
            Err(out_of_range("threshold", "101", "1", "100"))
        );
        for value in ["1.0", "\"5\"", "true", "[1]"] {
            assert_eq!(
                synthetic_check(&format!("threshold = {value}")),
                Err(mismatch("threshold", OperatorValueType::Integer)),
                "{value}"
            );
        }
    }

    #[test]
    fn synthetic_float_checks() {
        assert!(synthetic_check("ratio = 0.25").is_ok());
        assert!(synthetic_check("ratio = 0.75").is_ok());
        assert_eq!(
            synthetic_check("ratio = 0.2499"),
            Err(out_of_range("ratio", "0.2499", "0.25", "0.75"))
        );
        assert_eq!(
            synthetic_check("ratio = 0.7501"),
            Err(out_of_range("ratio", "0.7501", "0.25", "0.75"))
        );
        assert!(matches!(
            synthetic_check("ratio = nan"),
            Err(DetectionModelsSectionError::OutOfRange { .. })
        ));
        for value in ["1", "\"0.5\"", "false"] {
            assert_eq!(
                synthetic_check(&format!("ratio = {value}")),
                Err(mismatch("ratio", OperatorValueType::Float)),
                "{value}"
            );
        }
    }

    #[test]
    fn synthetic_string_list_checks() {
        assert!(synthetic_check("names = []").is_ok());
        assert!(synthetic_check("names = [\"a\", 'b']").is_ok());
        for value in ["\"a\"", "[\"a\", 1]", "[[\"a\"]]", "{ a = \"b\" }"] {
            assert_eq!(
                synthetic_check(&format!("names = {value}")),
                Err(mismatch("names", OperatorValueType::StringList)),
                "{value}"
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn label_db_match_row() {
        assert_eq!(model_numbered(18), Some(&DetectionModel::LabelDbMatch));
        assert_eq!(section_name(DetectionModel::LabelDbMatch), "label_db_match");
        let expected = DetectionModelProperties {
            family: DetectionFamily::KnownThreat,
            categories: &[
                C::Reconnaissance,
                C::InitialAccess,
                C::Execution,
                C::CredentialAccess,
                C::Discovery,
                C::LateralMovement,
                C::CommandAndControl,
                C::Exfiltration,
                C::Impact,
                C::Collection,
                C::DefenseEvasion,
                C::Persistence,
                C::PrivilegeEscalation,
                C::ResourceDevelopment,
            ],
            learning_method: LearningMethod::Unsupervised,
            raw_event_kinds: &[R::Http],
            primary_subject: PrimarySubjectKind::RawEvent,
            score_meaning: "Rule confidence if the rule has one, otherwise the match score \
                            (share of rule tokens matched for token rules, 1.0 for exact, URL, \
                            IP and regex rules).",
            requires_device_account_identification: false,
            used_in_triage: true,
            counted_per_scenario: false,
            operator_values: &[
                OperatorValueSpec {
                    name: "enabled",
                    kind: OperatorValueKind::Bool { default: true },
                },
                OperatorValueSpec {
                    name: "event_range",
                    kind: OperatorValueKind::Integer {
                        min: 1,
                        max: 100,
                        default: 100,
                    },
                },
                OperatorValueSpec {
                    name: "min_events_ratio",
                    kind: OperatorValueKind::Integer {
                        min: 0,
                        max: 100,
                        default: 10,
                    },
                },
                OperatorValueSpec {
                    name: "columns",
                    kind: OperatorValueKind::TableList {
                        cells: &[
                            CellSpec {
                                name: "column_ids",
                                kind: CellKind::IntegerList {
                                    min: 0,
                                    max: i64::MAX,
                                    default: None,
                                },
                            },
                            CellSpec {
                                name: "db",
                                kind: CellKind::NonEmptyString { default: None },
                            },
                            CellSpec {
                                name: "min_score",
                                kind: CellKind::Float {
                                    min: 0.0,
                                    max: 1.0,
                                    min_exclusive: true,
                                    default: Some(0.7),
                                },
                            },
                        ],
                    },
                },
            ],
        };
        let row = properties(DetectionModel::LabelDbMatch);
        assert_eq!(row, &expected);
        assert_eq!(row.categories.len(), 14);
        assert!(
            row.categories
                .windows(2)
                .all(|w| (w[0] as u8) < (w[1] as u8))
        );

        let Some(OperatorValueKind::TableList { cells }) = row
            .operator_values
            .iter()
            .find(|v| v.name == "columns")
            .map(|v| v.kind)
        else {
            panic!("columns is not a table list");
        };
        let defaults: Vec<_> = cells
            .iter()
            .map(|c| (c.name, c.kind.has_default()))
            .collect();
        assert_eq!(
            defaults,
            [("column_ids", false), ("db", false), ("min_score", true)]
        );
        let min_score = cells.iter().find(|c| c.name == "min_score").unwrap();
        assert!(matches!(
            min_score.kind,
            CellKind::Float {
                default: Some(d),
                ..
            } if d.to_bits() == 0.7_f64.to_bits()
        ));
        let types: Vec<_> = cells.iter().map(|c| c.kind.value_type()).collect();
        assert_eq!(
            types,
            [
                OperatorValueType::IntegerList,
                OperatorValueType::NonEmptyString,
                OperatorValueType::Float,
            ]
        );
        assert_eq!(
            row.operator_values
                .iter()
                .map(|v| v.kind.value_type())
                .collect::<Vec<_>>(),
            [
                OperatorValueType::Bool,
                OperatorValueType::Integer,
                OperatorValueType::Integer,
                OperatorValueType::TableList,
            ]
        );
    }

    #[test]
    fn far_outlier_row() {
        assert_eq!(model_numbered(19), Some(&DetectionModel::FarOutlier));
        assert_eq!(section_name(DetectionModel::FarOutlier), "far_outlier");
        let expected = DetectionModelProperties {
            family: DetectionFamily::ClusteringAnomaly,
            categories: &[],
            learning_method: LearningMethod::Unsupervised,
            raw_event_kinds: &[R::Http, R::Tls, R::Conn, R::Dns, R::ProcessCreate],
            primary_subject: PrimarySubjectKind::RawEvent,
            score_meaning: "Prefix approach: token distance of the outlier pattern to the \
                            nearest cluster (1 \u{2212} matched share, 0\u{2013}1); centroid \
                            approach: distance to the nearest cluster divided by the radius of \
                            that cluster (1 or more); joint-distance approach: distance to the \
                            nearest cluster divided by the type's eps (0 or more).",
            requires_device_account_identification: false,
            used_in_triage: true,
            counted_per_scenario: false,
            operator_values: ENABLED_TRUE,
        };
        assert_eq!(properties(DetectionModel::FarOutlier), &expected);
    }

    #[test]
    fn raw_event_clustering_model_rows() {
        let rows = [
            (
                DetectionModel::RepeatedOutlier,
                "repeated_outlier",
                PrimarySubjectKind::RawEvent,
                "Number of analysis rounds the token pattern has appeared in as an outlier.",
            ),
            (
                DetectionModel::SourceConcentratedOutlier,
                "source_concentrated_outlier",
                PrimarySubjectKind::Source(RoleSource::Fixed(ThreatRole::Actor)),
                "\u{2212}log10 of the binomial tail probability of this many outliers from the \
                 source at the round's outlier rate.",
            ),
            (
                DetectionModel::ClusterNovelty,
                "cluster_novelty",
                PrimarySubjectKind::Cluster,
                "exp(\u{2212}age/\u{3c4}) of a cluster created after training, \u{3c4} = 7 days.",
            ),
            (
                DetectionModel::ClusterInflowSurge,
                "cluster_inflow_surge",
                PrimarySubjectKind::Cluster,
                "\u{2212}log10 of the negative binomial tail probability of this inflow under \
                 the forgetting Gamma\u{2013}Poisson rate.",
            ),
        ];
        assert_eq!(
            ALL_MODELS.get(34..38),
            Some(&rows.map(|(model, ..)| model)[..])
        );
        for (model, section, primary_subject, score_meaning) in rows {
            assert_eq!(section_name(model), section, "{model:?}");
            // `RepeatedOutlier` needs a token pattern, which the centroid
            // types of Conn do not have.
            let raw_event_kinds: &[R] = if model == DetectionModel::RepeatedOutlier {
                &[R::Http, R::Tls, R::Dns, R::ProcessCreate]
            } else {
                &[R::Http, R::Tls, R::Conn, R::Dns, R::ProcessCreate]
            };
            let expected = DetectionModelProperties {
                family: DetectionFamily::ClusteringAnomaly,
                categories: &[],
                learning_method: LearningMethod::Unsupervised,
                raw_event_kinds,
                primary_subject,
                score_meaning,
                requires_device_account_identification: false,
                used_in_triage: true,
                counted_per_scenario: false,
                operator_values: if model == DetectionModel::ClusterInflowSurge {
                    ENABLED_FALSE
                } else {
                    ENABLED_TRUE
                },
            };
            assert_eq!(properties(model), &expected, "{model:?}");
        }
    }

    #[test]
    fn source_subject_models() {
        let models: Vec<_> = ALL_MODELS
            .into_iter()
            .filter(|model| {
                matches!(
                    properties(*model).primary_subject,
                    PrimarySubjectKind::Source(_)
                )
            })
            .collect();
        assert_eq!(models, [DetectionModel::SourceConcentratedOutlier]);
    }

    #[test]
    fn window_outlier_row() {
        assert_eq!(model_numbered(20), Some(&DetectionModel::WindowOutlier));
        assert_eq!(
            section_name(DetectionModel::WindowOutlier),
            "window_outlier"
        );
        let expected = DetectionModelProperties {
            family: DetectionFamily::ClusteringAnomaly,
            categories: &[],
            learning_method: LearningMethod::Unsupervised,
            raw_event_kinds: &[R::Conn, R::Dns, R::Rdp, R::Http, R::Tls],
            primary_subject: PrimarySubjectKind::Host(RoleSource::TimeSeriesType),
            score_meaning: "Euclidean distance from the window, after the type's input \
                            transform, to the nearest cluster centroid",
            requires_device_account_identification: false,
            used_in_triage: true,
            counted_per_scenario: false,
            operator_values: &[
                OperatorValueSpec {
                    name: "enabled",
                    kind: OperatorValueKind::Bool { default: true },
                },
                OperatorValueSpec {
                    name: "pcap_sessions",
                    kind: OperatorValueKind::Integer {
                        min: 1,
                        max: 1000,
                        default: 100,
                    },
                },
            ],
        };
        assert_eq!(properties(DetectionModel::WindowOutlier), &expected);
    }

    #[test]
    fn time_series_model_rows() {
        // Model, section name, family, learning method, raw event kinds,
        // primary subject and score meaning.
        type TimeSeriesRow = (
            DetectionModel,
            &'static str,
            DetectionFamily,
            LearningMethod,
            &'static [R],
            PrimarySubjectKind,
            &'static str,
        );
        const ALL_KINDS: &[R] = &[R::Conn, R::Dns, R::Rdp, R::Http, R::Tls];
        const HOST: PrimarySubjectKind = PrimarySubjectKind::Host(RoleSource::TimeSeriesType);
        let rows: [TimeSeriesRow; 4] = [
            (
                DetectionModel::WindowClusterNovelty,
                "window_cluster_novelty",
                DetectionFamily::ClusteringAnomaly,
                LearningMethod::Unsupervised,
                ALL_KINDS,
                PrimarySubjectKind::Cluster,
                "Distance from the new cluster's centroid to the nearest pre-existing cluster \
                 centroid, divided by the radius of that pre-existing cluster (0 or more).",
            ),
            (
                DetectionModel::WindowClusterShift,
                "window_cluster_shift",
                DetectionFamily::BaselineDeviation,
                LearningMethod::Unsupervised,
                ALL_KINDS,
                HOST,
                "Distance from the window to the centroid of the host's usual cluster.",
            ),
            (
                DetectionModel::TimeOfWeekDeviation,
                "time_of_week_deviation",
                DetectionFamily::BaselineDeviation,
                LearningMethod::SemiSupervised,
                ALL_KINDS,
                HOST,
                "\u{2212}log10 of the negative binomial tail probability of the value under the \
                 subject's usual values, at most 300.",
            ),
            (
                DetectionModel::TimeSeriesFirstSeen,
                "time_series_first_seen",
                DetectionFamily::BaselineDeviation,
                LearningMethod::SemiSupervised,
                &[R::Conn, R::Rdp, R::Tls],
                HOST,
                "Days without activity before the window.",
            ),
        ];
        assert_eq!(
            ALL_MODELS.get(40..44),
            Some(&rows.map(|(model, ..)| model)[..])
        );
        for (number, (model, section, family, learning_method, kinds, subject, meaning)) in
            (41_u32..).zip(rows)
        {
            assert_eq!(u32::from(model), number, "{model:?}");
            assert_eq!(section_name(model), section, "{model:?}");
            let expected = DetectionModelProperties {
                family,
                categories: &[],
                learning_method,
                raw_event_kinds: kinds,
                primary_subject: subject,
                score_meaning: meaning,
                requires_device_account_identification: false,
                used_in_triage: true,
                counted_per_scenario: false,
                operator_values: &[
                    OperatorValueSpec {
                        name: "enabled",
                        kind: OperatorValueKind::Bool { default: true },
                    },
                    OperatorValueSpec {
                        name: "pcap_sessions",
                        kind: OperatorValueKind::Integer {
                            min: 1,
                            max: 1000,
                            default: 100,
                        },
                    },
                ],
            };
            assert_eq!(properties(model), &expected, "{model:?}");
            assert_eq!(
                properties(model).operator_values,
                properties(DetectionModel::WindowOutlier).operator_values,
                "{model:?}"
            );
        }
    }

    /// A Semi-supervised Engine document completed from empty gets the
    /// sections of the Semi-supervised Engine's time-series models last, in
    /// model number order, with `enabled` and `pcap_sessions` at their
    /// defaults; the Unsupervised Engine's time-series models are refused
    /// there.
    #[test]
    fn semi_supervised_completion_adds_the_time_series_models() {
        let output = semi("").unwrap();
        assert!(
            output.contains(
                "[detection_models.customer_first_seen_binary]\nenabled = true\n\n\
                 [detection_models.time_of_week_deviation]\nenabled = true\npcap_sessions = 100\n\n\
                 [detection_models.time_series_first_seen]\nenabled = true\npcap_sessions = 100\n"
            ),
            "{output}"
        );
        assert!(!output.contains("window_outlier"));
        assert!(!output.contains("window_cluster_novelty"));
        assert!(!output.contains("window_cluster_shift"));
        assert_complete(&output);

        for section in [
            "window_outlier",
            "window_cluster_novelty",
            "window_cluster_shift",
        ] {
            assert_eq!(
                semi(&format!(
                    "[detection_models.{section}]\nenabled = true\npcap_sessions = 100\n"
                )),
                Err(DetectionModelsSectionError::ModelOfAnotherEngine {
                    section: section.to_owned(),
                    model_engine: LearningMethod::Unsupervised,
                    document_engine: LearningMethod::SemiSupervised,
                }),
                "{section}"
            );
        }
    }

    /// The fourteen categories, in number order, as the signature rows list
    /// them.
    const FOURTEEN: &[EventCategory] = &[
        C::Reconnaissance,
        C::InitialAccess,
        C::Execution,
        C::CredentialAccess,
        C::Discovery,
        C::LateralMovement,
        C::CommandAndControl,
        C::Exfiltration,
        C::Impact,
        C::Collection,
        C::DefenseEvasion,
        C::Persistence,
        C::PrivilegeEscalation,
        C::ResourceDevelopment,
    ];

    /// Number, model, section name, family, raw event kinds and the
    /// default of `enabled`.
    type SignatureRow = (
        usize,
        DetectionModel,
        &'static str,
        DetectionFamily,
        &'static [R],
        bool,
    );

    #[test]
    #[allow(clippy::too_many_lines)]
    fn host_model_rows_and_completion() {
        let rows: [Row; 6] = [
            (
                DetectionModel::HostLogonBruteForce,
                "host_logon_brute_force",
                DetectionFamily::BehaviorThreshold,
                &[C::CredentialAccess],
                &[R::WindowsEventLog, R::Journald],
                PrimarySubjectKind::Endpoint(RoleSource::Fixed(ThreatRole::Target)),
                "0.3, 0.5 or 0.7 as the failed logons to one endpoint from one remote address for one \
                 account reach the threshold, 1.5 times it, or twice it; 0.9 when a logon succeeded \
                 after the failures.",
            ),
            (
                DetectionModel::PasswordSpray,
                "password_spray",
                DetectionFamily::BehaviorThreshold,
                &[C::CredentialAccess],
                &[R::WindowsEventLog, R::Journald],
                PrimarySubjectKind::Host(RoleSource::Fixed(ThreatRole::Actor)),
                "0.3, 0.5 or 0.7 as the distinct accounts one remote address failed to log on to \
                 across the customer's endpoints reach the threshold, 1.5 times it, or twice it; 0.9 \
                 when a logon succeeded after the spray.",
            ),
            (
                DetectionModel::DefenderAlert,
                "defender_alert",
                DetectionFamily::KnownThreat,
                &[C::Execution],
                &[R::WindowsEventLog],
                PrimarySubjectKind::RawEvent,
                "Severity Microsoft Defender assigned to the threat.",
            ),
            (
                DetectionModel::Kerberoasting,
                "kerberoasting",
                DetectionFamily::BehaviorThreshold,
                &[C::CredentialAccess],
                &[R::WindowsEventLog],
                PrimarySubjectKind::Host(RoleSource::Fixed(ThreatRole::Actor)),
                "0.3, 0.5 or 0.7 as the distinct services one account requested service tickets for \
                 from one client address reach the threshold, 1.5 times it, or twice it. \
                 RC4-encrypted tickets have a lower threshold of their own, and the higher score counts.",
            ),
            (
                DetectionModel::HostStateChange,
                "host_state_change",
                DetectionFamily::BaselineDeviation,
                &[C::Persistence, C::CommandAndControl, C::DefenseEvasion],
                &[R::HostState],
                PrimarySubjectKind::Endpoint(RoleSource::Fixed(ThreatRole::Target)),
                "Fixed per host state table and kind of change.",
            ),
            (
                DetectionModel::EndpointTelemetryGap,
                "endpoint_telemetry_gap",
                DetectionFamily::BaselineDeviation,
                &[C::DefenseEvasion],
                &[R::Conn],
                PrimarySubjectKind::Endpoint(RoleSource::Fixed(ThreatRole::Target)),
                "Fixed.",
            ),
        ];
        let empty = Document::parse(semi("").unwrap()).unwrap();
        for (model, section, family, categories, kinds, subject, score) in rows {
            assert_eq!(section_name(model), section);
            assert_eq!(
                properties(model),
                &DetectionModelProperties {
                    family,
                    categories,
                    learning_method: LearningMethod::SemiSupervised,
                    raw_event_kinds: kinds,
                    primary_subject: subject,
                    score_meaning: score,
                    requires_device_account_identification: false,
                    used_in_triage: true,
                    counted_per_scenario: false,
                    operator_values: ENABLED_TRUE,
                }
            );
            assert_eq!(
                empty["detection_models"][section]["enabled"].as_bool(),
                Some(true)
            );
            let disabled = format!("[detection_models.{section}]\nenabled = false\n");
            let completed = Document::parse(semi(&disabled).unwrap()).unwrap();
            assert_eq!(
                completed["detection_models"][section]["enabled"].as_bool(),
                Some(false)
            );
            let unknown = format!("[detection_models.{section}]\nthreshold = 1\n");
            assert_eq!(
                semi(&unknown),
                Err(DetectionModelsSectionError::UnknownKey {
                    section: section.to_owned(),
                    key: "threshold".to_owned(),
                })
            );
        }
    }

    #[test]
    fn yara_signature_row() {
        let model = DetectionModel::YaraSignature;
        assert_eq!(u32::from(model), 57);
        assert_eq!(model_numbered(57), Some(&model));
        assert_eq!(section_name(model), "yara_signature");
        assert_eq!(
            properties(model),
            &DetectionModelProperties {
                family: DetectionFamily::KnownThreat,
                categories: &[EventCategory::Execution],
                learning_method: LearningMethod::SemiSupervised,
                raw_event_kinds: &[R::Amsi],
                primary_subject: PrimarySubjectKind::RawEvent,
                score_meaning: "Highest score among the matched rules, divided by 100",
                requires_device_account_identification: false,
                used_in_triage: true,
                counted_per_scenario: false,
                operator_values: ENABLED_FALSE,
            }
        );
    }

    /// The sections of the models for account attacks and `IPv6` spoofing, as
    /// completion adds them.
    const ACCOUNT_AND_IPV6_SECTIONS: &str = "\
[detection_models.network_password_spray]
enabled = true

[detection_models.network_password_guessing]
enabled = true

[detection_models.account_enumeration]
enabled = true

[detection_models.network_kerberoasting]
enabled = true

[detection_models.as_rep_roasting]
enabled = true

[detection_models.rogue_ipv6_router]
enabled = true
allowed_routers = []
allowed_dhcpv6_servers = []
allowed_dns_servers = []
allowed_only = false

[detection_models.ipv6_address_conflict]
enabled = true
allowed_address_macs = []
";

    const ACCOUNT_AND_IPV6_NAMES: [&str; 7] = [
        "network_password_spray",
        "network_password_guessing",
        "account_enumeration",
        "network_kerberoasting",
        "as_rep_roasting",
        "rogue_ipv6_router",
        "ipv6_address_conflict",
    ];

    /// The string lists of the models for `IPv6` spoofing, with their sections.
    const IPV6_LISTS: [(&str, &str); 4] = [
        ("rogue_ipv6_router", "allowed_routers"),
        ("rogue_ipv6_router", "allowed_dhcpv6_servers"),
        ("rogue_ipv6_router", "allowed_dns_servers"),
        ("ipv6_address_conflict", "allowed_address_macs"),
    ];

    #[test]
    #[allow(clippy::too_many_lines)]
    fn account_and_ipv6_model_rows() {
        use DetectionFamily::{BaselineDeviation, BehaviorThreshold};
        use ThreatRole::{Actor, Target};

        const fn list(name: &'static str) -> OperatorValueSpec {
            OperatorValueSpec {
                name,
                kind: OperatorValueKind::StringList { default: &[] },
            }
        }
        const ON: OperatorValueSpec = OperatorValueSpec {
            name: "enabled",
            kind: OperatorValueKind::Bool { default: true },
        };
        const ROUTER: &[OperatorValueSpec] = &[
            ON,
            list("allowed_routers"),
            list("allowed_dhcpv6_servers"),
            list("allowed_dns_servers"),
            OperatorValueSpec {
                name: "allowed_only",
                kind: OperatorValueKind::Bool { default: false },
            },
        ];
        const CONFLICT: &[OperatorValueSpec] = &[ON, list("allowed_address_macs")];
        const LOGONS: &[R] = &[R::Kerberos, R::Ldap, R::Ntlm];
        const PASSWORDS: &[R] = &[R::Kerberos, R::Ldap, R::Ntlm, R::Smb];

        let rows = [
            (
                DetectionModel::NetworkPasswordSpray,
                BehaviorThreshold,
                &[C::CredentialAccess][..],
                PASSWORDS,
                Actor,
                ENABLED_TRUE,
            ),
            (
                DetectionModel::NetworkPasswordGuessing,
                BehaviorThreshold,
                &[C::CredentialAccess][..],
                PASSWORDS,
                Actor,
                ENABLED_TRUE,
            ),
            (
                DetectionModel::AccountEnumeration,
                BehaviorThreshold,
                &[C::Discovery],
                LOGONS,
                Actor,
                ENABLED_TRUE,
            ),
            (
                DetectionModel::NetworkKerberoasting,
                BehaviorThreshold,
                &[C::CredentialAccess][..],
                &[R::Kerberos],
                Actor,
                ENABLED_TRUE,
            ),
            (
                DetectionModel::AsRepRoasting,
                BehaviorThreshold,
                &[C::CredentialAccess][..],
                &[R::Kerberos],
                Actor,
                ENABLED_TRUE,
            ),
            (
                DetectionModel::RogueIpv6Router,
                BaselineDeviation,
                &[C::CredentialAccess][..],
                &[R::Ndp, R::Dhcpv6],
                Actor,
                ROUTER,
            ),
            (
                DetectionModel::Ipv6AddressConflict,
                BaselineDeviation,
                &[C::CredentialAccess][..],
                &[R::Ndp],
                Target,
                CONFLICT,
            ),
        ];
        assert_eq!(
            ALL_MODELS.get(57..64),
            Some(&rows.map(|(model, ..)| model)[..])
        );
        for (((model, family, categories, kinds, role, values), section), number) in
            rows.into_iter().zip(ACCOUNT_AND_IPV6_NAMES).zip(58_u32..)
        {
            assert_eq!(u32::from(model), number);
            assert_eq!(section_name(model), section);
            assert_eq!(
                properties(model),
                &DetectionModelProperties {
                    family,
                    categories,
                    learning_method: LearningMethod::SemiSupervised,
                    raw_event_kinds: kinds,
                    primary_subject: PrimarySubjectKind::Host(RoleSource::Fixed(role)),
                    score_meaning: "From 0 to 1; higher is more suspicious.",
                    requires_device_account_identification: false,
                    used_in_triage: true,
                    counted_per_scenario: false,
                    operator_values: values,
                },
                "{model:?}"
            );
        }
    }

    #[test]
    fn account_and_ipv6_sections_are_completed_in_order() {
        assert!(semi("").unwrap().contains(&format!(
            "[detection_models.yara_signature]\nenabled = false\n\n{ACCOUNT_AND_IPV6_SECTIONS}\n["
        )));
        let others = sections_without(&ACCOUNT_AND_IPV6_NAMES);
        let complete = format!("{others}\n{ACCOUNT_AND_IPV6_SECTIONS}");
        assert_eq!(semi(&others).as_ref(), Ok(&complete));
        assert_eq!(semi(&complete).as_ref(), Ok(&complete));
    }

    #[test]
    fn account_and_ipv6_sections_keep_given_values() {
        // One section present and turned off: the other six are added.
        for name in ACCOUNT_AND_IPV6_NAMES {
            let given = format!("[detection_models.{name}]\nenabled = false\n");
            let output = semi(&given).unwrap();
            assert!(output.starts_with(&given), "{output}");
            assert_complete(&output);
            for section in ACCOUNT_AND_IPV6_NAMES {
                let header = format!("[detection_models.{section}]\n");
                assert_eq!(output.matches(&header).count(), 1, "{section}");
                assert_eq!(
                    output.contains(&format!("{header}enabled = false\n")),
                    section == name,
                    "{section}"
                );
            }
        }
        for (given, added) in [
            (
                "[detection_models.rogue_ipv6_router]\n\
                 allowed_only = true\n\
                 allowed_dns_servers = ['b', 'a']\n",
                "enabled = true\nallowed_routers = []\nallowed_dhcpv6_servers = []\n",
            ),
            (
                "[detection_models.ipv6_address_conflict]\nallowed_address_macs = ['x']\n",
                "enabled = true\n",
            ),
            (
                "[detection_models.rogue_ipv6_router]\n\
                 allowed_only = true\n\
                 allowed_dns_servers = ['']\n\
                 allowed_dhcpv6_servers = ['?']\n\
                 allowed_routers = ['a', 'a']\n\
                 enabled = false\n",
                "",
            ),
        ] {
            let output = semi(given).unwrap();
            assert!(
                output.starts_with(&format!("{given}{added}\n[")),
                "{output}"
            );
            assert_complete(&output);
        }
    }

    #[test]
    fn account_and_ipv6_values_are_checked() {
        use DetectionModelsSectionError as E;

        let check = |section: &str, key: &str, value: &str| {
            let given = format!("[detection_models.{section}]\n{key} = {value}\n");
            let output = semi(&given)?;
            assert!(output.starts_with(&given), "{output}");
            Ok(())
        };
        let mismatch = |section: &str, key: &str, expected| {
            Err(E::TypeMismatch {
                section: section.to_owned(),
                key: key.to_owned(),
                expected,
            })
        };
        for (section, key) in IPV6_LISTS {
            for value in ["[]", "['']", "['not an address', '\u{e9} | , ', 'a', 'a']"] {
                assert_eq!(check(section, key, value), Ok(()), "{key} = {value}");
            }
            for value in ["'a'", "1", "true", "{}", "[1]", "['a', false]", "[['a']]"] {
                assert_eq!(
                    check(section, key, value),
                    mismatch(section, key, OperatorValueType::StringList),
                    "{key} = {value}"
                );
            }
        }
        for (section, key) in ACCOUNT_AND_IPV6_NAMES
            .map(|section| (section, "enabled"))
            .into_iter()
            .chain([("rogue_ipv6_router", "allowed_only")])
        {
            for value in ["true", "false"] {
                assert_eq!(check(section, key, value), Ok(()), "{section}.{key}");
            }
            for value in ["1", "0.0", "'true'", "[]", "[true]", "{}"] {
                assert_eq!(
                    check(section, key, value),
                    mismatch(section, key, OperatorValueType::Bool),
                    "{section}.{key} = {value}"
                );
            }
        }
        for section in ACCOUNT_AND_IPV6_NAMES {
            for key in ["threshold", "allowed_servers"] {
                assert_eq!(
                    check(section, key, "[]"),
                    Err(E::UnknownKey {
                        section: section.to_owned(),
                        key: key.to_owned(),
                    })
                );
            }
        }
    }

    /// `semi` checks both completion modes.
    #[test]
    fn a_section_of_the_removed_ldap_model_names_no_model() {
        let section = "ldap_brute_force";
        for body in ["", "enabled = true\n", "enabled = false\n"] {
            for others in [String::new(), all_sections()] {
                assert_eq!(
                    semi(&format!("{others}\n[detection_models.{section}]\n{body}")),
                    Err(DetectionModelsSectionError::UnknownModel {
                        section: section.to_owned(),
                    })
                );
            }
        }
        let completed = semi("").unwrap();
        assert!(!completed.contains(section));
        assert!(completed.contains("[detection_models.ldap_plain_text]\nenabled = true\n"));
    }

    /// The sections of the models for attacks over `SMB`, as completion adds
    /// them.
    const SMB_SECTIONS: &str = "\
[detection_models.remote_file_encryption]
enabled = true

[detection_models.credential_store_read]
enabled = true
";

    const SMB_NAMES: [&str; 2] = ["remote_file_encryption", "credential_store_read"];

    #[test]
    fn smb_model_rows() {
        let rows = [
            (
                DetectionModel::RemoteFileEncryption,
                &[C::Impact][..],
                &[R::Smb][..],
                RoleSource::PerEvent,
            ),
            (
                DetectionModel::CredentialStoreRead,
                &[C::CredentialAccess],
                &[R::Smb, R::DceRpc],
                RoleSource::Fixed(ThreatRole::Actor),
            ),
        ];
        assert_eq!(
            ALL_MODELS.get(64..66),
            Some(&rows.map(|(model, ..)| model)[..])
        );
        for (((model, categories, kinds, role), section), number) in
            rows.into_iter().zip(SMB_NAMES).zip(65_u32..)
        {
            assert_eq!(u32::from(model), number);
            assert_eq!(section_name(model), section);
            assert_eq!(
                properties(model),
                &DetectionModelProperties {
                    family: DetectionFamily::BehaviorThreshold,
                    categories,
                    learning_method: LearningMethod::SemiSupervised,
                    raw_event_kinds: kinds,
                    primary_subject: PrimarySubjectKind::Host(role),
                    score_meaning: "From 0 to 1; higher is more suspicious.",
                    requires_device_account_identification: false,
                    used_in_triage: true,
                    counted_per_scenario: false,
                    operator_values: ENABLED_TRUE,
                },
                "{model:?}"
            );
        }
    }

    /// `semi` checks both completion modes, and that a completed document is
    /// left as it is.
    #[test]
    fn smb_sections_are_completed_and_keep_given_values() {
        assert!(
            semi("")
                .unwrap()
                .contains(&format!("\n\n{SMB_SECTIONS}\n["))
        );
        let others = sections_without(&SMB_NAMES);
        let complete = format!("{others}\n{SMB_SECTIONS}");
        assert_eq!(semi(&others).as_ref(), Ok(&complete));
        assert_eq!(semi(&complete).as_ref(), Ok(&complete));

        for (name, other) in SMB_NAMES.into_iter().zip(SMB_NAMES.into_iter().rev()) {
            let added = format!("[detection_models.{other}]\nenabled = true\n");
            for given in ["enabled = true\n", "enabled = false\n"] {
                let given = format!("{others}\n[detection_models.{name}]\n{given}");
                assert_eq!(semi(&given), Ok(format!("{given}\n{added}")));
            }
            // An empty section gets the default.
            let given = format!("{others}\n[detection_models.{name}]\n");
            assert_eq!(
                semi(&given),
                Ok(format!("{given}enabled = true\n\n{added}"))
            );
        }
    }

    #[test]
    fn smb_sections_take_only_a_boolean_enabled() {
        for section in SMB_NAMES {
            for key in ["threshold", "allowed_servers", "Enabled"] {
                for enabled in ["", "enabled = true\n"] {
                    assert_eq!(
                        semi(&format!(
                            "[detection_models.{section}]\n{enabled}{key} = true\n"
                        )),
                        Err(DetectionModelsSectionError::UnknownKey {
                            section: section.to_owned(),
                            key: key.to_owned(),
                        })
                    );
                }
            }
            for value in ["1", "'true'", "[]", "[true]", "{}"] {
                assert_eq!(
                    semi(&format!(
                        "[detection_models.{section}]\nenabled = {value}\n"
                    )),
                    Err(DetectionModelsSectionError::TypeMismatch {
                        section: section.to_owned(),
                        key: "enabled".to_owned(),
                        expected: OperatorValueType::Bool,
                    })
                );
            }
        }
    }

    const REVERSE_CONNECTION: &str = "reverse_connection";

    /// The section of `ReverseConnection`, as completion adds it.
    const REVERSE_CONNECTION_SECTION: &str = "\
[detection_models.reverse_connection]
enabled = true
";

    #[test]
    fn reverse_connection_row() {
        let model = DetectionModel::ReverseConnection;
        assert_eq!(ALL_MODELS.last(), Some(&model));
        assert_eq!(u32::from(model), 67);
        // The list has every model of the pinned release.
        assert!(DetectionModel::try_from(68).is_err());
        assert_eq!(section_name(model), REVERSE_CONNECTION);
        assert_eq!(
            properties(model),
            &DetectionModelProperties {
                family: DetectionFamily::BaselineDeviation,
                categories: &[C::CommandAndControl],
                learning_method: LearningMethod::SemiSupervised,
                raw_event_kinds: &[R::Conn],
                primary_subject: PrimarySubjectKind::Host(RoleSource::Fixed(ThreatRole::Actor)),
                score_meaning: "From 0 to 1; higher is more suspicious.",
                requires_device_account_identification: false,
                used_in_triage: true,
                counted_per_scenario: false,
                operator_values: ENABLED_TRUE,
            }
        );
    }

    /// `semi` checks both completion modes; each result is completed again, and
    /// must be left as it is.
    #[test]
    fn reverse_connection_section_is_completed_and_keeps_given_values() {
        assert!(
            semi("")
                .unwrap()
                .ends_with(&format!("\n\n{REVERSE_CONNECTION_SECTION}"))
        );
        let others = sections_without(&[REVERSE_CONNECTION]);
        let complete = format!("{others}\n{REVERSE_CONNECTION_SECTION}");
        assert_eq!(semi(&others).as_ref(), Ok(&complete));
        assert_complete(&complete);

        // An empty section gets the default.
        let empty = format!("{others}\n[detection_models.{REVERSE_CONNECTION}]\n");
        assert_eq!(semi(&empty).as_ref(), Ok(&complete));

        assert_complete(&format!("{empty}enabled = false\n"));
    }

    #[test]
    fn reverse_connection_section_takes_only_a_boolean_enabled() {
        let section = REVERSE_CONNECTION;
        for key in ["threshold", "allowed_peers", "Enabled"] {
            for enabled in ["", "enabled = true\n"] {
                assert_eq!(
                    semi(&format!(
                        "[detection_models.{section}]\n{enabled}{key} = true\n"
                    )),
                    Err(DetectionModelsSectionError::UnknownKey {
                        section: section.to_owned(),
                        key: key.to_owned(),
                    })
                );
            }
        }
        for value in ["1", "'true'", "[]", "[true]", "{}"] {
            assert_eq!(
                semi(&format!(
                    "[detection_models.{section}]\nenabled = {value}\n"
                )),
                Err(DetectionModelsSectionError::TypeMismatch {
                    section: section.to_owned(),
                    key: "enabled".to_owned(),
                    expected: OperatorValueType::Bool,
                })
            );
        }
    }

    #[test]
    fn signature_rows() {
        assert_eq!(model_numbered(23), Some(&DetectionModel::SigmaSignature));
        let rows: [SignatureRow; 5] = [
            (
                21,
                DetectionModel::EtSignature,
                "et_signature",
                DetectionFamily::KnownThreat,
                &[R::Http, R::Dns, R::Tls, R::Ssh, R::Conn],
                true,
            ),
            (
                22,
                DetectionModel::EtPolicySignature,
                "et_policy_signature",
                DetectionFamily::PolicyViolation,
                &[R::Http, R::Dns, R::Tls, R::Ssh, R::Conn],
                false,
            ),
            (
                23,
                DetectionModel::SigmaSignature,
                "sigma_signature",
                DetectionFamily::KnownThreat,
                &[
                    R::Http,
                    R::Dns,
                    R::Tls,
                    R::Conn,
                    R::ProcessCreate,
                    R::FileCreateTime,
                    R::NetworkConnect,
                    R::SysmonServiceStateChange,
                    R::ProcessTerminate,
                    R::DriverLoad,
                    R::ImageLoad,
                    R::CreateRemoteThread,
                    R::RawAccessRead,
                    R::ProcessAccess,
                    R::FileCreate,
                    R::RegistryObjectAddDel,
                    R::RegistryValueSet,
                    R::RegistryKeyRename,
                    R::FileCreateStreamHash,
                    R::SysmonConfigChange,
                    R::PipeEvent,
                    R::DnsQuery,
                    R::FileDelete,
                    R::ProcessTamper,
                    R::FileDeleteDetected,
                    R::SysmonError,
                    R::WindowsEventLog,
                    R::Journald,
                    R::Auditd,
                    R::Amsi,
                    R::MacosProcessExec,
                    R::MacosFile,
                ],
                true,
            ),
            (
                25,
                DetectionModel::AgenticAttackSignature,
                "agentic_attack_signature",
                DetectionFamily::KnownThreat,
                &[R::Http, R::Dns, R::Tls, R::Ssh, R::Conn],
                true,
            ),
            (
                56,
                DetectionModel::SnortSignature,
                "snort_signature",
                DetectionFamily::KnownThreat,
                &[R::Http],
                true,
            ),
        ];
        for (index, model, section, family, kinds, enabled) in rows {
            assert_eq!(u32::from(model), u32::try_from(index).unwrap());
            assert_eq!(model_numbered(index), Some(&model));
            assert_eq!(section_name(model), section);
            let expected = DetectionModelProperties {
                family,
                categories: FOURTEEN,
                learning_method: LearningMethod::SemiSupervised,
                raw_event_kinds: kinds,
                primary_subject: PrimarySubjectKind::RawEvent,
                score_meaning: "Severity of the matched rule",
                requires_device_account_identification: false,
                used_in_triage: true,
                counted_per_scenario: false,
                operator_values: if enabled { ENABLED_TRUE } else { ENABLED_FALSE },
            };
            assert_eq!(properties(model), &expected, "{model:?}");
        }
    }

    /// The nineteen network kinds the indicator models report, `Arp` not
    /// among them.
    const NETWORK_KINDS: [R; 19] = [
        R::Bootp,
        R::Conn,
        R::DceRpc,
        R::Dns,
        R::Dhcp,
        R::Kerberos,
        R::Http,
        R::Ftp,
        R::Nfs,
        R::MalformedDns,
        R::Mqtt,
        R::Ldap,
        R::Smb,
        R::Radius,
        R::Rdp,
        R::Ntlm,
        R::Tls,
        R::Ssh,
        R::Smtp,
    ];

    #[test]
    fn endpoint_verdict_and_first_seen_binary_rows_and_sections() {
        for (number, model, section, family, categories, kinds, meaning) in [
            (
                39,
                DetectionModel::EndpointVerdict,
                "endpoint_verdict",
                DetectionFamily::KnownThreat,
                ALL_CATEGORIES.as_slice(),
                &[R::EndpointVerdict][..],
                SIGNATURE_SCORE_MEANING,
            ),
            (
                40,
                DetectionModel::CustomerFirstSeenBinary,
                "customer_first_seen_binary",
                DetectionFamily::BaselineDeviation,
                &[C::Execution, C::Persistence][..],
                &[R::ProcessCreate, R::DriverLoad][..],
                "Fixed.",
            ),
        ] {
            assert_eq!(u32::from(model), number);
            assert_eq!(
                model_numbered(usize::try_from(number).unwrap()),
                Some(&model)
            );
            assert_eq!(section_name(model), section);
            assert_eq!(
                properties(model),
                &DetectionModelProperties {
                    family,
                    categories,
                    raw_event_kinds: kinds,
                    learning_method: LearningMethod::SemiSupervised,
                    primary_subject: PrimarySubjectKind::RawEvent,
                    score_meaning: meaning,
                    requires_device_account_identification: false,
                    used_in_triage: true,
                    counted_per_scenario: false,
                    operator_values: ENABLED_TRUE,
                }
            );
            let completed = semi("").unwrap();
            let document = Document::parse(&completed).unwrap();
            assert_eq!(
                document["detection_models"][section]["enabled"].as_bool(),
                Some(true)
            );
            let disabled = format!("[detection_models.{section}]\nenabled = false\n");
            let completed = semi(&disabled).unwrap();
            let document = Document::parse(&completed).unwrap();
            assert_eq!(
                document["detection_models"][section]["enabled"].as_bool(),
                Some(false)
            );
        }
        let mut expected = NETWORK_KINDS.to_vec();
        expected.extend([
            R::ProcessCreate,
            R::DriverLoad,
            R::ImageLoad,
            R::FileCreateStreamHash,
            R::FileDelete,
            R::FileDeleteDetected,
        ]);
        assert_eq!(
            properties(DetectionModel::ThreatFeedMatch).raw_event_kinds,
            expected
        );
    }

    #[test]
    fn threat_feed_and_agentic_attack_rows() {
        let indicator_categories: &[EventCategory] = &[C::CommandAndControl, C::InitialAccess];
        let rows: [Row; 3] = [
            (
                DetectionModel::ThreatFeedMatch,
                "threat_feed_match",
                DetectionFamily::KnownThreat,
                &[C::CommandAndControl, C::InitialAccess, C::Execution],
                THREAT_FEED_KINDS,
                PrimarySubjectKind::RawEvent,
                "Severity assigned to the matched list",
            ),
            (
                DetectionModel::AgenticAttackSignature,
                "agentic_attack_signature",
                DetectionFamily::KnownThreat,
                FOURTEEN,
                &[R::Http, R::Dns, R::Tls, R::Ssh, R::Conn],
                PrimarySubjectKind::RawEvent,
                "Severity of the matched rule",
            ),
            (
                DetectionModel::AgenticAttackIndicator,
                "agentic_attack_indicator",
                DetectionFamily::KnownThreat,
                indicator_categories,
                &NETWORK_KINDS,
                PrimarySubjectKind::RawEvent,
                "Confidence of the matched indicator",
            ),
        ];
        for (offset, (model, section, family, categories, kinds, subject, meaning)) in
            rows.into_iter().enumerate()
        {
            let index = 24 + offset;
            assert_eq!(u32::from(model), u32::try_from(index).unwrap());
            assert_eq!(model_numbered(index), Some(&model));
            assert_eq!(section_name(model), section);
            let expected = DetectionModelProperties {
                family,
                categories,
                learning_method: LearningMethod::SemiSupervised,
                raw_event_kinds: kinds,
                primary_subject: subject,
                score_meaning: meaning,
                requires_device_account_identification: false,
                used_in_triage: true,
                counted_per_scenario: false,
                operator_values: ENABLED_TRUE,
            };
            assert_eq!(properties(model), &expected, "{model:?}");
        }
        let kinds: std::collections::BTreeSet<u32> =
            NETWORK_KINDS.iter().map(|k| u32::from(*k)).collect();
        assert_eq!(kinds.len(), 19);
        assert!(!NETWORK_KINDS.contains(&R::Arp));
    }

    #[test]
    fn threat_feed_and_agentic_attack_sections_keep_given_values() {
        let sections = [
            "threat_feed_match",
            "agentic_attack_signature",
            "agentic_attack_indicator",
        ];
        let output = semi("").unwrap();
        assert!(output.contains(
            "[detection_models.sigma_signature]\nenabled = true\n\n\
             [detection_models.threat_feed_match]\nenabled = true\n\n\
             [detection_models.agentic_attack_signature]\nenabled = true\n\n\
             [detection_models.agentic_attack_indicator]\nenabled = true\n\n\
             [detection_models.arp_dhcp_mismatch]\n"
        ));
        assert_complete(&output);

        // An explicit `false` is kept by both completion modes, and the other
        // sections are added with their defaults.
        for section in sections {
            let document = format!("[detection_models.{section}]\nenabled = false\n");
            let output = semi(&document).unwrap();
            assert!(output.starts_with(&document), "{output}");
            for other in sections.iter().filter(|s| **s != section) {
                assert!(
                    output.contains(&format!("[detection_models.{other}]\nenabled = true\n")),
                    "{output}"
                );
            }
            assert_complete(&output);

            // A section without `enabled` gets the default, true.
            let output = semi(&format!("[detection_models.{section}]\n")).unwrap();
            assert!(output.starts_with(&format!("[detection_models.{section}]\nenabled = true\n")));
        }

        // All three turned off at once stay off.
        let document = sections
            .iter()
            .map(|s| format!("[detection_models.{s}]\nenabled = false\n"))
            .collect::<Vec<_>>()
            .join("\n");
        let output = semi(&document).unwrap();
        assert!(output.starts_with(&document));
        let parsed: toml::Table = toml::from_str(&output).unwrap();
        for section in sections {
            assert_eq!(
                parsed
                    .get("detection_models")
                    .and_then(|t| t.get(section))
                    .and_then(|t| t.get("enabled"))
                    .and_then(toml::Value::as_bool),
                Some(false),
                "{section}"
            );
        }
    }

    #[test]
    fn yara_section_defaults_to_disabled_and_preserves_given_values() {
        let section = "yara_signature";
        for (document, enabled) in [
            (sections_without(&[section]), false),
            (format!("[detection_models.{section}]\n"), false),
            (
                format!("[detection_models.{section}]\nenabled = false\n"),
                false,
            ),
            (
                format!("[detection_models.{section}]\nenabled = true\n"),
                true,
            ),
        ] {
            let completed = semi(&document).unwrap();
            assert_complete(&completed);
            let parsed: toml::Table = completed.parse().unwrap();
            let table = parsed
                .get("detection_models")
                .and_then(|t| t.get(section))
                .and_then(toml::Value::as_table)
                .unwrap();
            assert_eq!(table.len(), 1);
            assert_eq!(
                table.get("enabled").and_then(toml::Value::as_bool),
                Some(enabled)
            );
        }
        assert_eq!(
            semi("[detection_models.yara_signature]\nthreshold = 1\n"),
            Err(DetectionModelsSectionError::UnknownKey {
                section: section.to_owned(),
                key: "threshold".to_owned(),
            })
        );
    }

    #[test]
    fn snort_section_completes_and_preserves_disabled_values() {
        let section = "snort_signature";
        for document in [
            sections_without(&[section]),
            format!("[detection_models.{section}]\nenabled = false\n"),
            format!("[detection_models.{section}]\n"),
        ] {
            let completed = semi(&document).unwrap();
            assert_complete(&completed);
            let parsed: toml::Table = completed.parse().unwrap();
            let table = parsed["detection_models"][section].as_table().unwrap();
            assert_eq!(table.len(), 1);
            assert_eq!(
                table["enabled"].as_bool(),
                Some(!document.contains("[detection_models.snort_signature]\nenabled = false"))
            );
        }
        assert_eq!(
            semi("[detection_models.snort_signature]\nthreshold = 1\n"),
            Err(DetectionModelsSectionError::UnknownKey {
                section: section.to_owned(),
                key: "threshold".to_owned(),
            })
        );
    }

    #[test]
    fn signature_sections_are_completed_with_their_defaults() {
        let output = semi("").unwrap();
        for (section, enabled) in [
            ("et_signature", true),
            ("et_policy_signature", false),
            ("sigma_signature", true),
            ("snort_signature", true),
            ("yara_signature", false),
        ] {
            let parsed: toml::Table = toml::from_str(&output).unwrap();
            let value = parsed
                .get("detection_models")
                .and_then(|t| t.get(section))
                .and_then(|t| t.get("enabled"))
                .and_then(toml::Value::as_bool);
            assert_eq!(value, Some(enabled), "{section}");
            assert!(output.contains(&format!(
                "[detection_models.{section}]\nenabled = {enabled}\n"
            )));
        }

        // A given value is kept, whatever the default.
        let document = "[detection_models.et_policy_signature]\nenabled = true\n\n\
                        [detection_models.et_signature]\nenabled = false\n";
        let output = semi(document).unwrap();
        assert!(output.starts_with(document));
        assert!(output.contains("[detection_models.sigma_signature]\nenabled = true\n"));
        assert_complete(&output);

        // A section without `enabled` gets the default of its model.
        let output = semi("[detection_models.et_policy_signature]\n").unwrap();
        assert!(output.starts_with("[detection_models.et_policy_signature]\nenabled = false\n"));
        assert_complete(&output);
    }

    #[test]
    fn unsupervised_raw_event_kinds_come_from_both_catalogs() {
        for model in [
            DetectionModel::LabelDbMatch,
            DetectionModel::FarOutlier,
            DetectionModel::WindowOutlier,
            DetectionModel::WindowClusterNovelty,
            DetectionModel::WindowClusterShift,
        ] {
            let clustering = crate::clustering_model_types()
                .iter()
                .map(|t| (t.detection_models, t.raw_event_kind));
            let series = crate::time_series_types()
                .iter()
                .map(|t| (t.detection_models, t.raw_event_kind));
            let mut from_catalogs = Vec::new();
            for (models, kind) in clustering.chain(series) {
                if models.contains(&model) && !from_catalogs.contains(&kind) {
                    from_catalogs.push(kind);
                }
            }
            assert_eq!(
                properties(model).raw_event_kinds,
                from_catalogs,
                "{model:?}"
            );
        }
        for model in [
            DetectionModel::WindowOutlier,
            DetectionModel::WindowClusterNovelty,
            DetectionModel::WindowClusterShift,
        ] {
            assert_eq!(
                properties(model).raw_event_kinds,
                [R::Conn, R::Dns, R::Rdp, R::Http, R::Tls],
                "{model:?}"
            );
        }
    }

    /// The time-series detection models are listed by the time-series types
    /// only and read exactly their raw event kinds, and every model a
    /// time-series type lists is one of them. Every one of them but
    /// `WindowClusterNovelty`, which reports a cluster, has `Host` as its
    /// primary subject property, with the role given by the time-series type;
    /// no other model does. `TimeOfWeekDeviation` detections on a type grouped
    /// by customer network are about a network instead.
    #[test]
    fn time_series_detection_models_agree_with_the_time_series_catalog() {
        let time_series_models = [
            DetectionModel::WindowOutlier,
            DetectionModel::WindowClusterNovelty,
            DetectionModel::WindowClusterShift,
            DetectionModel::TimeOfWeekDeviation,
            DetectionModel::TimeSeriesFirstSeen,
        ];
        let host_of_type = PrimarySubjectKind::Host(RoleSource::TimeSeriesType);
        for model in time_series_models {
            let expected = if model == DetectionModel::WindowClusterNovelty {
                PrimarySubjectKind::Cluster
            } else {
                host_of_type
            };
            assert_eq!(properties(model).primary_subject, expected, "{model:?}");
        }
        for model in ALL_MODELS {
            if !time_series_models.contains(&model) {
                assert_ne!(properties(model).primary_subject, host_of_type, "{model:?}");
            }
        }

        for model in time_series_models {
            let listing: Vec<_> = crate::time_series_types()
                .iter()
                .filter(|t| t.detection_models.contains(&model))
                .collect();
            assert!(!listing.is_empty(), "{model:?}");
            assert!(
                crate::clustering_model_types()
                    .iter()
                    .all(|t| !t.detection_models.contains(&model)),
                "{model:?}"
            );
            let mut from_catalog = Vec::new();
            for t in listing {
                if !from_catalog.contains(&t.raw_event_kind) {
                    from_catalog.push(t.raw_event_kind);
                }
            }
            assert_eq!(properties(model).raw_event_kinds, from_catalog, "{model:?}");
            let expected: &[R] = if model == DetectionModel::TimeSeriesFirstSeen {
                &[R::Conn, R::Rdp, R::Tls]
            } else {
                &[R::Conn, R::Dns, R::Rdp, R::Http, R::Tls]
            };
            assert_eq!(properties(model).raw_event_kinds, expected, "{model:?}");
        }

        for t in crate::time_series_types() {
            for model in t.detection_models {
                assert!(
                    time_series_models.contains(model),
                    "{} lists {model:?}",
                    t.id
                );
            }
        }
    }

    #[test]
    fn unsupervised_raw_event_kinds_come_from_the_catalog() {
        for model in [
            DetectionModel::LabelDbMatch,
            DetectionModel::FarOutlier,
            DetectionModel::RepeatedOutlier,
            DetectionModel::SourceConcentratedOutlier,
            DetectionModel::ClusterNovelty,
            DetectionModel::ClusterInflowSurge,
        ] {
            let mut from_catalog = Vec::new();
            for t in crate::clustering_model_types() {
                if t.detection_models.contains(&model) && !from_catalog.contains(&t.raw_event_kind)
                {
                    from_catalog.push(t.raw_event_kind);
                }
            }
            assert_eq!(properties(model).raw_event_kinds, from_catalog, "{model:?}");
            assert_eq!(
                properties(model).raw_event_kinds,
                match model {
                    DetectionModel::LabelDbMatch => &[R::Http][..],
                    DetectionModel::RepeatedOutlier => {
                        &[R::Http, R::Tls, R::Dns, R::ProcessCreate][..]
                    }
                    _ => &[R::Http, R::Tls, R::Conn, R::Dns, R::ProcessCreate][..],
                },
                "{model:?}"
            );
        }
    }

    #[test]
    fn only_the_unsupervised_rows_are_unsupervised() {
        let unsupervised: Vec<_> = ALL_MODELS
            .into_iter()
            .filter(|m| properties(*m).learning_method == LearningMethod::Unsupervised)
            .collect();
        assert_eq!(
            unsupervised,
            [
                DetectionModel::LabelDbMatch,
                DetectionModel::FarOutlier,
                DetectionModel::WindowOutlier,
                DetectionModel::RepeatedOutlier,
                DetectionModel::SourceConcentratedOutlier,
                DetectionModel::ClusterNovelty,
                DetectionModel::ClusterInflowSurge,
                DetectionModel::WindowClusterNovelty,
                DetectionModel::WindowClusterShift,
                DetectionModel::EmergingPattern,
            ]
        );
        assert_eq!(semi_models().count(), 55);
    }

    #[test]
    fn semi_supervised_completion_leaves_out_unsupervised_models() {
        let output = semi("").unwrap();
        let headers: Vec<_> = output
            .lines()
            .filter(|line| line.starts_with('['))
            .collect();
        assert_eq!(headers.len(), 55);
        assert!(!output.contains("label_db_match"));
        assert!(!output.contains("far_outlier"));
        let output = semi("detection_models = {}").unwrap();
        assert!(!output.contains("label_db_match") && !output.contains("far_outlier"));
    }

    #[test]
    fn scenario_model_rows() {
        let threat = DetectionModelProperties {
            family: DetectionFamily::BehaviorThreshold,
            categories: &[
                C::Reconnaissance,
                C::InitialAccess,
                C::Execution,
                C::CredentialAccess,
                C::Discovery,
                C::LateralMovement,
                C::CommandAndControl,
                C::Exfiltration,
                C::Impact,
                C::Collection,
                C::DefenseEvasion,
                C::Persistence,
                C::PrivilegeEscalation,
                C::ResourceDevelopment,
            ],
            learning_method: LearningMethod::SemiSupervised,
            raw_event_kinds: &[
                R::Conn,
                R::Dns,
                R::Http,
                R::Tls,
                R::Ssh,
                R::Smb,
                R::Rdp,
                R::Ldap,
                R::Kerberos,
                R::Ntlm,
                R::DceRpc,
                R::Ftp,
            ],
            primary_subject: PrimarySubjectKind::Host(RoleSource::PerEvent),
            score_meaning: "The observed value divided by the threshold",
            requires_device_account_identification: false,
            used_in_triage: true,
            counted_per_scenario: true,
            operator_values: &[],
        };
        assert_eq!(properties(DetectionModel::ScenarioMatch), &threat);
        assert_eq!(
            properties(DetectionModel::PolicyScenarioMatch),
            &DetectionModelProperties {
                family: DetectionFamily::PolicyViolation,
                categories: &[],
                used_in_triage: false,
                ..threat
            }
        );
        assert_eq!(
            SCENARIO_MODELS.map(section_name),
            ["scenario_match", "policy_scenario_match"]
        );
    }

    #[test]
    fn only_scenario_models_are_left_out_of_triage_or_counted_per_scenario() {
        for model in ALL_MODELS {
            let row = properties(model);
            assert_eq!(
                row.used_in_triage,
                model != DetectionModel::PolicyScenarioMatch,
                "{model:?}"
            );
            assert_eq!(
                row.counted_per_scenario,
                SCENARIO_MODELS.contains(&model),
                "{model:?}"
            );
        }
    }

    #[test]
    fn semi_supervised_completion_leaves_out_the_scenario_models() {
        for document in [
            "",
            "detection_models = {}",
            "[detection_models.port_scan]\nenabled = false\n",
        ] {
            let output = semi(document).unwrap();
            assert!(!output.contains("scenario_match"), "{output}");
            assert_eq!(semi(&output).unwrap(), output);
        }
    }

    /// [`semi`] completes in both modes.
    #[test]
    fn semi_supervised_document_with_a_section_of_a_scenario_model_is_rejected() {
        let complete = all_sections();
        for section in SCENARIO_MODELS.map(section_name) {
            for document in [
                format!("[detection_models.{section}]\n"),
                format!("[detection_models.{section}]\nenabled = true\n"),
                format!("[detection_models]\n{section} = {{}}\n"),
                format!("[detection_models]\n{section} = {{ enabled = false }}\n"),
                format!("[detection_models]\n{section}.enabled = true\n"),
                format!("detection_models.{section}.enabled = true\n"),
                format!("detection_models = {{ {section} = {{}} }}\n"),
                format!("{complete}\n[detection_models.{section}]\n"),
            ] {
                let error = semi(&document).unwrap_err();
                assert_eq!(
                    error,
                    DetectionModelsSectionError::ModelWithoutSection {
                        section: section.to_owned(),
                    },
                    "{document}"
                );
                assert_eq!(
                    error.to_string(),
                    format!(
                        "`detection_models.{section}` names a model that has no settings in an \
                         engine document"
                    )
                );
            }
        }
    }

    #[test]
    fn semi_supervised_document_with_an_unsupervised_section_is_rejected() {
        for section in [
            "label_db_match",
            "far_outlier",
            "cluster_novelty",
            "window_cluster_novelty",
            "window_cluster_shift",
        ] {
            for document in [
                format!("[detection_models.{section}]\nenabled = true\n"),
                format!("[detection_models]\n{section} = {{}}\n"),
            ] {
                assert_eq!(
                    semi(&document),
                    Err(DetectionModelsSectionError::ModelOfAnotherEngine {
                        section: section.to_owned(),
                        model_engine: LearningMethod::Unsupervised,
                        document_engine: LearningMethod::SemiSupervised,
                    }),
                    "{document}"
                );
            }
        }
    }

    // Table lists, checked with LabelDbMatch's real `columns` specification.

    /// Checks `body` as the `label_db_match` section of an Unsupervised
    /// document.
    fn check_label_db_match(body: &str) -> Result<(), DetectionModelsSectionError> {
        let document = format!("[detection_models.label_db_match]\n{body}\n");
        let parsed = Document::parse(&document).unwrap();
        let Some(Child::Node(container)) = parsed.get(DETECTION_MODELS).map(Child::from_item)
        else {
            panic!("no detection_models table");
        };
        check_sections(
            Some(container),
            LearningMethod::Unsupervised,
            &ALL_MODELS,
            &properties,
        )
        .map(|_| ())
    }

    /// Returns the cell error `error` carries, or panics.
    fn cell_of(error: &DetectionModelsSectionError) -> &CellError {
        match error {
            DetectionModelsSectionError::Cell(cell) => cell,
            other => panic!("not a cell error: {other:?}"),
        }
    }

    fn cell_error(
        section: &str,
        key: &str,
        index: usize,
        cell: &str,
        kind: CellErrorKind,
    ) -> DetectionModelsSectionError {
        DetectionModelsSectionError::Cell(Box::new(CellError {
            section: section.to_owned(),
            key: key.to_owned(),
            index,
            cell: cell.to_owned(),
            kind,
        }))
    }

    /// The name of the variant of a [`CellErrorKind`].
    fn kind_name(kind: &CellErrorKind) -> &'static str {
        match kind {
            CellErrorKind::Unknown => "unknown",
            CellErrorKind::Missing => "missing",
            CellErrorKind::TypeMismatch { .. } => "type",
            CellErrorKind::OutOfRange { .. } => "range",
            CellErrorKind::Empty => "empty",
        }
    }

    #[test]
    fn table_list_accepts_valid_and_empty_lists() {
        for body in [
            "columns = []",
            "columns = [{ column_ids = [14, 15], db = \"urls\", min_score = 0.5 }]",
            "columns = [{ column_ids = [0], db = \"urls\" }, { column_ids = [9223372036854775807], \
             db = \"x\", min_score = 1.0 }]",
            "columns = [\n  { column_ids = [1], db = \"a\" },\n  { db = \"b\", column_ids = [2, 3] },\n]",
            "enabled = false\nevent_range = 50\nmin_events_ratio = 0\ncolumns = []",
            "enabled = true\n\n[[detection_models.label_db_match.columns]]\ncolumn_ids = [14]\n\
             db = \"urls\"\n\n[[detection_models.label_db_match.columns]]\ncolumn_ids = [15]\n\
             db = \"paths\"\nmin_score = 0.9",
        ] {
            assert_eq!(check_label_db_match(body), Ok(()), "{body}");
        }
    }

    #[test]
    fn table_list_rejects_a_value_that_is_not_a_list() {
        for value in [
            "1",
            "\"columns\"",
            "true",
            "{ column_ids = [1], db = \"a\" }",
        ] {
            assert_eq!(
                check_label_db_match(&format!("columns = {value}")),
                Err(DetectionModelsSectionError::TypeMismatch {
                    section: "label_db_match".to_owned(),
                    key: "columns".to_owned(),
                    expected: OperatorValueType::TableList,
                }),
                "{value}"
            );
        }
        assert_eq!(
            check_label_db_match("[detection_models.label_db_match.columns]\ndb = \"a\""),
            Err(DetectionModelsSectionError::TypeMismatch {
                section: "label_db_match".to_owned(),
                key: "columns".to_owned(),
                expected: OperatorValueType::TableList,
            })
        );
    }

    #[test]
    fn table_list_rejects_an_entry_that_is_not_a_table() {
        for (value, index) in [
            ("[1]", 0),
            ("[{ column_ids = [1], db = \"a\" }, \"b\"]", 1),
            (
                "[{ column_ids = [1], db = \"a\" }, { column_ids = [2], db = \"b\" }, [3]]",
                2,
            ),
        ] {
            assert_eq!(
                check_label_db_match(&format!("columns = {value}")),
                Err(DetectionModelsSectionError::EntryNotATable {
                    section: "label_db_match".to_owned(),
                    key: "columns".to_owned(),
                    index,
                }),
                "{value}"
            );
        }
    }

    #[test]
    fn table_list_rejects_cell_errors() {
        const OK: &str = "{ column_ids = [1], db = \"a\" }";
        let cases: &[(&str, &str, &str)] = &[
            (
                "{ column_ids = [1], db = \"a\", extra = 1 }",
                "unknown",
                "extra",
            ),
            ("{ db = \"a\" }", "missing", "column_ids"),
            ("{ column_ids = [1] }", "missing", "db"),
            ("{ min_score = 0.5 }", "missing", "column_ids"),
            ("{ column_ids = [], db = \"a\" }", "empty", "column_ids"),
            (
                "{ column_ids = [1, -1], db = \"a\" }",
                "range",
                "column_ids",
            ),
            ("{ column_ids = [-5], db = \"a\" }", "range", "column_ids"),
            ("{ column_ids = [1], db = \"\" }", "empty", "db"),
            (
                "{ column_ids = [1], db = \"a\", min_score = 0.0 }",
                "range",
                "min_score",
            ),
            (
                "{ column_ids = [1], db = \"a\", min_score = -0.0 }",
                "range",
                "min_score",
            ),
            (
                "{ column_ids = [1], db = \"a\", min_score = -0.5 }",
                "range",
                "min_score",
            ),
            (
                "{ column_ids = [1], db = \"a\", min_score = 1.0000001 }",
                "range",
                "min_score",
            ),
            (
                "{ column_ids = [1], db = \"a\", min_score = 2.0 }",
                "range",
                "min_score",
            ),
            (
                "{ column_ids = [1], db = \"a\", min_score = nan }",
                "range",
                "min_score",
            ),
            (
                "{ column_ids = [1], db = \"a\", min_score = 1 }",
                "type",
                "min_score",
            ),
            (
                "{ column_ids = [1], db = \"a\", min_score = \"0.5\" }",
                "type",
                "min_score",
            ),
            ("{ column_ids = 1, db = \"a\" }", "type", "column_ids"),
            ("{ column_ids = [1.0], db = \"a\" }", "type", "column_ids"),
            (
                "{ column_ids = [1, \"2\"], db = \"a\" }",
                "type",
                "column_ids",
            ),
            ("{ column_ids = [1], db = 1 }", "type", "db"),
            ("{ column_ids = [1], db = [\"a\"] }", "type", "db"),
            ("{ column_ids = [1], db = { name = \"a\" } }", "type", "db"),
            ("{ column_ids = [1], db.name = \"a\" }", "type", "db"),
        ];
        for (entry, kind, cell) in cases {
            for (value, index) in [(format!("[{entry}]"), 0), (format!("[{OK}, {entry}]"), 1)] {
                let error = check_label_db_match(&format!("columns = {value}")).unwrap_err();
                let error = cell_of(&error);
                assert_eq!(
                    (
                        error.section.as_str(),
                        error.key.as_str(),
                        error.index,
                        error.cell.as_str(),
                        kind_name(&error.kind),
                    ),
                    ("label_db_match", "columns", index, *cell, *kind),
                    "{value}"
                );
            }
        }

        // The same checks reach an array of tables.
        let error = check_label_db_match(
            "[[detection_models.label_db_match.columns]]\ncolumn_ids = [1]\ndb = \"a\"\n\
             [[detection_models.label_db_match.columns]]\ncolumn_ids = [1]\ndb = \"\"",
        )
        .unwrap_err();
        assert_eq!(
            error,
            cell_error("label_db_match", "columns", 1, "db", CellErrorKind::Empty)
        );
    }

    #[test]
    fn table_list_cell_errors_carry_their_details() {
        let error = |cell: &str, kind| cell_error("label_db_match", "columns", 0, cell, kind);
        assert_eq!(
            check_label_db_match("columns = [{ column_ids = [3, -2], db = \"a\" }]"),
            Err(error(
                "column_ids",
                CellErrorKind::OutOfRange {
                    value: "-2".to_owned(),
                    min: "0".to_owned(),
                    max: i64::MAX.to_string(),
                }
            ))
        );
        assert_eq!(
            check_label_db_match("columns = [{ column_ids = [3], db = \"a\", min_score = 0.0 }]"),
            Err(error(
                "min_score",
                CellErrorKind::OutOfRange {
                    value: "0".to_owned(),
                    min: "0 (exclusive)".to_owned(),
                    max: "1".to_owned(),
                }
            ))
        );
        assert_eq!(
            check_label_db_match("columns = [{ column_ids = [3], db = 7 }]"),
            Err(error(
                "db",
                CellErrorKind::TypeMismatch {
                    expected: OperatorValueType::NonEmptyString,
                }
            ))
        );
        assert_eq!(
            check_label_db_match("columns = [{ column_ids = [3], db = \"a\", min_score = 1.5 }]")
                .unwrap_err()
                .to_string(),
            "`detection_models.label_db_match.columns[0].min_score` has 1.5, outside the range \
             0 (exclusive) to 1"
        );
        assert_eq!(
            check_label_db_match("columns = [{ column_ids = [3], db = [] }]")
                .unwrap_err()
                .to_string(),
            "`detection_models.label_db_match.columns[0].db` must be a non-empty string"
        );
        assert_eq!(
            check_label_db_match("columns = [{ column_ids = [3], db = \"a\", x = 1 }]")
                .unwrap_err()
                .to_string(),
            "`detection_models.label_db_match.columns[0]` has no cell `x`"
        );
        assert_eq!(
            check_label_db_match("columns = [{ db = \"a\" }]")
                .unwrap_err()
                .to_string(),
            "`detection_models.label_db_match.columns[0]` lacks the cell `column_ids`, which \
             has no default"
        );
        assert_eq!(
            check_label_db_match("columns = [{ column_ids = [], db = \"a\" }]")
                .unwrap_err()
                .to_string(),
            "`detection_models.label_db_match.columns[0].column_ids` must not be empty"
        );
        assert_eq!(
            check_label_db_match("columns = [{ column_ids = [1], db = \"a\" }, 2]")
                .unwrap_err()
                .to_string(),
            "`detection_models.label_db_match.columns[1]` is not a table"
        );
        assert_eq!(
            check_label_db_match("columns = 2").unwrap_err().to_string(),
            "`detection_models.label_db_match.columns` must be a list of tables"
        );
    }

    #[test]
    fn min_score_open_lower_bound() {
        let check = |v: f64| {
            check_label_db_match(&format!(
                "columns = [{{ column_ids = [1], db = \"a\", min_score = {v:?} }}]"
            ))
        };
        let smallest_above_zero = f64::from_bits(1);
        assert!(check(0.0).is_err());
        assert_eq!(check(smallest_above_zero), Ok(()));
        assert_eq!(check(1e-9), Ok(()));
        assert_eq!(check(0.7), Ok(()));
        assert_eq!(check(1.0), Ok(()));
        assert!(check(f64::from_bits(1.0_f64.to_bits() + 1)).is_err());
    }

    // Synthetic table lists, exercising the cell types LabelDbMatch does not
    // use, and an open lower bound on an operator value itself.

    const SYNTHETIC_CELLS: &[CellSpec] = &[
        CellSpec {
            name: "flag",
            kind: CellKind::Bool {
                default: Some(false),
            },
        },
        CellSpec {
            name: "count",
            kind: CellKind::Integer {
                min: 1,
                max: 10,
                default: None,
            },
        },
        CellSpec {
            name: "ratio",
            kind: CellKind::Float {
                min: 0.25,
                max: 0.75,
                min_exclusive: false,
                default: Some(0.5),
            },
        },
        CellSpec {
            name: "names",
            kind: CellKind::StringList {
                default: Some(&["alpha"]),
            },
        },
        CellSpec {
            name: "ids",
            kind: CellKind::IntegerList {
                min: -3,
                max: 3,
                default: Some(&[0]),
            },
        },
        CellSpec {
            name: "label",
            kind: CellKind::NonEmptyString { default: Some("x") },
        },
    ];

    const SYNTHETIC_TABLE_VALUES: &[OperatorValueSpec] = &[
        OperatorValueSpec {
            name: "rows",
            kind: OperatorValueKind::TableList {
                cells: SYNTHETIC_CELLS,
            },
        },
        OperatorValueSpec {
            name: "share",
            kind: OperatorValueKind::Float {
                min: 0.5,
                max: 2.0,
                min_exclusive: true,
                default: 1.0,
            },
        },
    ];

    const SYNTHETIC_TABLE: DetectionModelProperties = DetectionModelProperties {
        operator_values: SYNTHETIC_TABLE_VALUES,
        ..SYNTHETIC_SEMI
    };

    fn complete_synthetic_document(document: &str) -> Result<String, DetectionModelsSectionError> {
        complete(
            document,
            LearningMethod::SemiSupervised,
            &[DetectionModel::PortScan],
            |_| &SYNTHETIC_TABLE,
        )
    }

    fn complete_synthetic_table(line: &str) -> Result<String, DetectionModelsSectionError> {
        complete_synthetic_document(&format!("[detection_models.port_scan]\n{line}\n"))
    }

    #[test]
    fn synthetic_table_list_cells() {
        assert!(complete_synthetic_table("rows = []").is_ok());
        assert!(complete_synthetic_table("rows = [{ count = 1 }]").is_ok());
        assert!(
            complete_synthetic_table(
                "rows = [{ count = 10, flag = true, ratio = 0.25, names = [], ids = [-3, 3], \
                 label = \"y\" }, { count = 5, ratio = 0.75, names = [\"a\", 'b'] }]"
            )
            .is_ok()
        );
        let check = |line: &str, index: usize, cell: &str, kind: &str| {
            let error = complete_synthetic_table(line).unwrap_err();
            let error = cell_of(&error);
            assert_eq!(
                (
                    error.section.as_str(),
                    error.key.as_str(),
                    error.index,
                    error.cell.as_str(),
                    kind_name(&error.kind),
                ),
                ("port_scan", "rows", index, cell, kind),
                "{line}"
            );
        };
        for (line, cell) in [
            ("rows = [{ count = 1, flag = 1 }]", "flag"),
            ("rows = [{ count = 1, ratio = 1 }]", "ratio"),
            ("rows = [{ count = 1, names = [1] }]", "names"),
            ("rows = [{ count = 1, names = \"a\" }]", "names"),
            ("rows = [{ count = 1, ids = [true] }]", "ids"),
            ("rows = [{ count = 1, label = 2 }]", "label"),
            ("rows = [{ count = 1.0 }]", "count"),
        ] {
            check(line, 0, cell, "type");
        }
        for (line, cell) in [
            ("rows = [{ count = 0 }]", "count"),
            ("rows = [{ count = 11 }]", "count"),
            ("rows = [{ count = 1, ratio = 0.2 }]", "ratio"),
            ("rows = [{ count = 1, ratio = 0.8 }]", "ratio"),
            ("rows = [{ count = 1, ids = [4] }]", "ids"),
            ("rows = [{ count = 1, ids = [0, -4] }]", "ids"),
        ] {
            check(line, 0, cell, "range");
        }
        check("rows = [{ count = 1, ids = [] }]", 0, "ids", "empty");
        check("rows = [{ count = 1, label = '' }]", 0, "label", "empty");
        check(
            "rows = [{ count = 1 }, { flag = true }]",
            1,
            "count",
            "missing",
        );
        check("rows = [{ count = 1, other = 1 }]", 0, "other", "unknown");
    }

    #[test]
    fn synthetic_table_list_completion_defaults_to_an_empty_list() {
        let output = complete_synthetic_document("").unwrap();
        assert_eq!(
            output,
            "[detection_models.port_scan]\nrows = []\nshare = 1.0\n"
        );
        assert_eq!(complete_synthetic_document(&output).unwrap(), output);
    }

    /// A section holding an array of tables gets its missing values in its
    /// own body, never in an entry of the array.
    #[test]
    fn synthetic_table_list_as_array_of_tables_is_completed_outside_it() {
        for (document, expected) in [
            (
                "[[detection_models.port_scan.rows]]\ncount = 1\n",
                "[[detection_models.port_scan.rows]]\ncount = 1\n\n\
                 [detection_models.port_scan]\nshare = 1.0\n",
            ),
            (
                "[[detection_models.port_scan.rows]]\ncount = 1",
                "[[detection_models.port_scan.rows]]\ncount = 1\n\n\
                 [detection_models.port_scan]\nshare = 1.0\n",
            ),
            (
                "[detection_models.port_scan]\n[[detection_models.port_scan.rows]]\ncount = 1\n",
                "[detection_models.port_scan]\nshare = 1.0\n\
                 [[detection_models.port_scan.rows]]\ncount = 1\n",
            ),
            (
                "[[detection_models.port_scan.rows]]\ncount = 1\n[detection_models.port_scan]\n",
                "[[detection_models.port_scan.rows]]\ncount = 1\n[detection_models.port_scan]\n\
                 share = 1.0\n",
            ),
        ] {
            let output = complete_synthetic_document(document).unwrap();
            assert_eq!(output, expected, "{document}");
            assert_eq!(
                complete_synthetic_document(&output).unwrap(),
                output,
                "{document}"
            );
        }
    }

    /// A section that exists only through an array of tables gets its header
    /// after the values inserted at the end of the section that closes the
    /// document, so those values stay in their own section.
    #[test]
    fn array_of_tables_section_header_follows_the_last_section() {
        let complete_two = |document: &str| {
            complete(
                document,
                LearningMethod::SemiSupervised,
                &[DetectionModel::PortScan, DetectionModel::RdpBruteForce],
                |_| &SYNTHETIC_TABLE,
            )
        };
        for (document, expected) in [
            (
                "[[detection_models.port_scan.rows]]\ncount = 1\n\
                 [detection_models.rdp_brute_force]\nrows = []\n",
                "[[detection_models.port_scan.rows]]\ncount = 1\n\
                 [detection_models.rdp_brute_force]\nrows = []\nshare = 1.0\n\n\
                 [detection_models.port_scan]\nshare = 1.0\n",
            ),
            (
                "[[detection_models.port_scan.rows]]\ncount = 1\n\
                 [detection_models.rdp_brute_force]\nrows = []",
                "[[detection_models.port_scan.rows]]\ncount = 1\n\
                 [detection_models.rdp_brute_force]\nrows = []\nshare = 1.0\n\n\
                 [detection_models.port_scan]\nshare = 1.0\n",
            ),
            (
                "[[detection_models.port_scan.rows]]\ncount = 1\n\
                 [[detection_models.rdp_brute_force.rows]]\ncount = 2",
                "[[detection_models.port_scan.rows]]\ncount = 1\n\
                 [[detection_models.rdp_brute_force.rows]]\ncount = 2\n\n\
                 [detection_models.port_scan]\nshare = 1.0\n\n\
                 [detection_models.rdp_brute_force]\nshare = 1.0\n",
            ),
            (
                "[[detection_models.port_scan.rows]]\ncount = 1\n",
                "[[detection_models.port_scan.rows]]\ncount = 1\n\n\
                 [detection_models.port_scan]\nshare = 1.0\n\n\
                 [detection_models.rdp_brute_force]\nrows = []\nshare = 1.0\n",
            ),
        ] {
            let output = complete_two(document).unwrap();
            assert_eq!(output, expected, "{document}");
            assert_eq!(complete_two(&output).unwrap(), output, "{document}");
        }
    }

    #[test]
    fn synthetic_open_lower_bound() {
        let smallest_above = f64::from_bits(0.5_f64.to_bits() + 1);
        assert!(complete_synthetic_table(&format!("share = {smallest_above:?}")).is_ok());
        assert!(complete_synthetic_table("share = 2.0").is_ok());
        assert_eq!(
            complete_synthetic_table("share = 0.5"),
            Err(DetectionModelsSectionError::OutOfRange {
                section: "port_scan".to_owned(),
                key: "share".to_owned(),
                value: "0.5".to_owned(),
                min: "0.5 (exclusive)".to_owned(),
                max: "2".to_owned(),
            })
        );
        assert!(complete_synthetic_table("share = 0.4").is_err());
        assert!(
            complete_synthetic_table(&format!(
                "share = {:?}",
                f64::from_bits(2.0_f64.to_bits() + 1)
            ))
            .is_err()
        );
        // An inclusive range still accepts its lower bound.
        assert!(synthetic_check("ratio = 0.25").is_ok());
    }

    // The completion of `time_series_sources` and `time_series_policies`.

    /// The lines completion adds to a document with neither key.
    const NO_SOURCES: &str = "time_series_sources = []\ntime_series_policies = {}\n";

    /// The `time_series_policies` entry of policy 42, without its header.
    const ENTRY_42: &str = "type = \"server_daily_rdp\"\nversion = 1\nraw_event_kind = \
                            \"rdp\"\nmeasure = \"count\"\ngroup_by = \"destination\"\n\
                            group_by_unit = \"ip\"\ncustomer = 1\n\
                            slot_size = 300\nwindow_size = 86400\ncounterpart_scope = \
                            \"any\"\nthreat_role = \"target\"\nutc_offset = 32400\nsensors \
                            = [\"s1\"]\nmodels = [\"time_of_week_deviation\", \
                            \"time_series_first_seen\"]\n";

    /// The `time_series_policies` entry of policy 43, without its header.
    const ENTRY_43: &str = "type = \"host_daily_sent_bytes\"\nversion = 1\nraw_event_kind = \
                            \"conn\"\nmeasure = \"sum_orig_bytes\"\ngroup_by = \"source\"\n\
                            group_by_unit = \"ip\"\ncustomer = 1\n\
                            slot_size = 300\nwindow_size = 86400\ncounterpart_scope = \
                            \"any\"\nthreat_role = \"actor\"\nutc_offset = 0\nsensors = \
                            [\"s2\", \"s3\"]\nmodels = [\"time_of_week_deviation\"]\n";

    /// Returns a policy `id` made from the catalog type `type_id`, with the
    /// type's values, reading `sensors`.
    fn typed_policy(
        id: u32,
        type_id: &str,
        sensors: &[&str],
        utc_offset: i32,
    ) -> TimeSeriesGenerationPolicy {
        let t = crate::time_series_type::time_series_type(type_id).unwrap();
        TimeSeriesGenerationPolicy {
            raw_event_kind: t.raw_event_kind,
            measure: t.measure,
            group_by: Some(t.group_by),
            group_by_unit: t.group_by_unit,
            counterpart_scope: t.counterpart_scope,
            slot_size: t.slot_size,
            window_size: t.window_size,
            utc_offset,
            time_series_type: Some(review_protocol::types::TimeSeriesTypeRef {
                id: type_id.to_owned(),
                version: t.version,
            }),
            ..time_series::test_policy(id, sensors)
        }
    }

    /// Policy 42 of `server_daily_rdp`, 43 of `host_daily_sent_bytes`, 44 a
    /// custom policy and 45 of a type the catalog does not have; no other
    /// policy exists.
    fn policies(id: u32) -> Option<TimeSeriesGenerationPolicy> {
        match id {
            42 => Some(typed_policy(42, "server_daily_rdp", &["s1"], 32_400)),
            43 => Some(typed_policy(43, "host_daily_sent_bytes", &["s2", "s3"], 0)),
            44 => Some(time_series::test_policy(44, &["s1"])),
            45 => Some(TimeSeriesGenerationPolicy {
                time_series_type: Some(review_protocol::types::TimeSeriesTypeRef {
                    id: "no_such_type".to_owned(),
                    version: 1,
                }),
                ..typed_policy(45, "server_daily_rdp", &["s1"], 0)
            }),
            _ => None,
        }
    }

    /// Returns the `time_series_policies` entry `key` with `body`.
    fn entry(key: &str, body: &str) -> String {
        format!("[time_series_policies.{key}]\n{body}")
    }

    #[test]
    fn a_hog_document_without_time_series_sources_gets_both_keys() {
        assert_eq!(
            hog("", &policies).unwrap(),
            format!("{NO_SOURCES}\n{}", all_sections())
        );
        assert_eq!(
            hog("data_store_port = 1\n", &policies).unwrap(),
            format!("data_store_port = 1\n{NO_SOURCES}\n{}", all_sections())
        );
        // With no root value, the keys go before the first header and the
        // comments directly above it.
        let commented = format!("# Hog\n\n# Models\n{}", all_sections());
        assert_eq!(
            hog(&commented, &policies).unwrap(),
            format!("# Hog\n\n{NO_SOURCES}\n# Models\n{}", all_sections())
        );
        // A document with neither a root value nor a header gets them at
        // its end.
        assert_eq!(
            time_series::complete("# Hog", &policies).unwrap(),
            format!("# Hog\n{NO_SOURCES}")
        );
    }

    #[test]
    fn an_empty_time_series_sources_gets_an_empty_time_series_policies() {
        let document = format!("time_series_sources = []\n\n{}", all_sections());
        assert_eq!(
            hog(&document, &policies).unwrap(),
            format!("{NO_SOURCES}\n{}", all_sections())
        );
    }

    #[test]
    fn selected_policies_get_entries_beside_default_filled_sections() {
        let document = "time_series_sources = [\"42\", \"43\"]\n";
        assert_eq!(
            hog(document, &policies).unwrap(),
            format!(
                "{document}\n{}\n{}\n{}",
                all_sections(),
                entry("42", ENTRY_42),
                entry("43", ENTRY_43)
            )
        );
        // Sections an operator wrote are kept and completed as before.
        let document = "data_store_port = 1\ntime_series_sources = [\"42\"]\n\n\
                        [detection_models.port_scan]\n";
        assert_eq!(
            hog(document, &policies).unwrap(),
            format!(
                "data_store_port = 1\ntime_series_sources = [\"42\"]\n\n\
                 [detection_models.port_scan]\nenabled = true\n\n{}\n{}",
                sections_without(&["port_scan"]),
                entry("42", ENTRY_42)
            )
        );
    }

    #[test]
    fn a_completed_hog_document_is_kept_whatever_its_formatting() {
        let completed = hog("time_series_sources = [\"42\", \"43\"]\n", &policies).unwrap();
        assert_eq!(hog(&completed, &policies).unwrap(), completed);

        // The same entries, in another key order and inline.
        let reversed = |body: &str| {
            let mut pairs: Vec<_> = body.lines().collect();
            pairs.reverse();
            format!("{{ {} }}", pairs.join(", "))
        };
        let document = format!(
            "time_series_sources = ['42', \"43\"]\ntime_series_policies = {{ \"43\" = {}, 42 = \
             {} }}\n\n{}",
            reversed(ENTRY_43),
            reversed(ENTRY_42),
            all_sections()
        );
        assert_eq!(hog(&document, &policies).unwrap(), document);
    }

    #[test]
    fn a_changed_policy_value_rewrites_its_entry() {
        let document = "time_series_sources = [\"42\", \"43\"]\n";
        let completed = hog(document, &policies).unwrap();
        let changed = |id| match id {
            42 => Some(typed_policy(42, "server_daily_rdp", &["s1", "s4"], 32_400)),
            id => policies(id),
        };
        assert_eq!(
            hog(&completed, &changed).unwrap(),
            format!(
                "{document}\n{}\n{}\n{}",
                all_sections(),
                entry("42", &ENTRY_42.replace("[\"s1\"]", "[\"s1\", \"s4\"]")),
                entry("43", ENTRY_43)
            )
        );
        // A policy deleted since leaves no entry.
        let deleted = |id| if id == 42 { None } else { policies(id) };
        assert_eq!(
            hog(&completed, &deleted).unwrap(),
            format!("{document}\n{}\n{}", all_sections(), entry("43", ENTRY_43))
        );
    }

    #[test]
    fn unusable_sources_get_no_entry() {
        let document = format!(
            "time_series_sources = [\"999\", \"44\", \"45\", \"abc\", \"-1\", \"42\", \"42\"]\n\n{}",
            all_sections()
        );
        assert_eq!(
            hog(&document, &policies).unwrap(),
            format!("{document}\n{}", entry("42", ENTRY_42))
        );
        let document = format!(
            "time_series_sources = [\"999\", \"44\"]\n\n{}",
            all_sections()
        );
        assert_eq!(
            hog(&document, &policies).unwrap(),
            format!(
                "time_series_sources = [\"999\", \"44\"]\ntime_series_policies = {{}}\n\n{}",
                all_sections()
            )
        );
        // An entry is keyed by its string, so another spelling of a used id
        // gets an entry of its own.
        let document = format!(
            "time_series_sources = [\"42\", \"042\"]\n\n{}",
            all_sections()
        );
        assert_eq!(
            hog(&document, &policies).unwrap(),
            format!(
                "{document}\n{}\n{}",
                entry("42", ENTRY_42),
                entry("042", ENTRY_42)
            )
        );
    }

    #[test]
    fn an_operator_written_time_series_policies_is_replaced() {
        let inline = format!(
            "time_series_sources = [\"42\"]\ntime_series_policies = {{ 42 = {{ type = \"x\" }} \
             }}\n\n{}",
            all_sections()
        );
        let expected = format!(
            "time_series_sources = [\"42\"]\n\n{}\n{}",
            all_sections(),
            entry("42", ENTRY_42)
        );
        assert_eq!(hog(&inline, &policies).unwrap(), expected);

        let headers = format!(
            "time_series_sources = [\"42\"]\n\n{}\n[time_series_policies.43]\ntype = \"y\"\n",
            all_sections()
        );
        assert_eq!(hog(&headers, &policies).unwrap(), expected);

        // An entry with a key of its own is not the completed one.
        let extra = format!("{expected}extra = 1\n");
        assert_eq!(hog(&extra, &policies).unwrap(), expected);

        let unused = format!(
            "time_series_sources = [\"999\"]\n\n{}\n{}",
            all_sections(),
            entry("42", ENTRY_42)
        );
        assert_eq!(
            hog(&unused, &policies).unwrap(),
            format!(
                "time_series_sources = [\"999\"]\ntime_series_policies = {{}}\n\n{}",
                all_sections()
            )
        );
    }

    #[test]
    fn malformed_time_series_keys_are_refused() {
        use DetectionModelsSectionError as E;

        for (document, error) in [
            (
                "time_series_sources = \"42\"",
                E::TimeSeriesSourcesNotAnArray,
            ),
            (
                "time_series_sources = { a = 1 }",
                E::TimeSeriesSourcesNotAnArray,
            ),
            ("[[time_series_sources]]", E::TimeSeriesSourcesNotAnArray),
            (
                "time_series_sources = [\"42\", 43]",
                E::TimeSeriesSourceNotAString { index: 1 },
            ),
            (
                "time_series_sources = [[\"42\"]]",
                E::TimeSeriesSourceNotAString { index: 0 },
            ),
            (
                "time_series_policies = 1\ntime_series_sources = []",
                E::TimeSeriesPoliciesNotATable,
            ),
            ("time_series_policies = []", E::TimeSeriesPoliciesNotATable),
            ("[[time_series_policies]]", E::TimeSeriesPoliciesNotATable),
        ] {
            assert_eq!(hog(document, &policies), Err(error), "{document}");
        }
        // A rejected `[detection_models]` table is reported first.
        assert_eq!(
            hog(
                "time_series_sources = 1\n[detection_models.port_scan]\nenabled = 1",
                &policies
            ),
            Err(E::TypeMismatch {
                section: "port_scan".to_owned(),
                key: "enabled".to_owned(),
                expected: OperatorValueType::Bool,
            })
        );
        assert_eq!(
            E::TimeSeriesSourceNotAString { index: 2 }.to_string(),
            "`time_series_sources[2]` is not a string"
        );
    }

    #[test]
    fn external_sent_bytes_policy_completes_with_its_measure_and_only_model() {
        let policy = typed_policy(42, "host_daily_external_sent_bytes", &["s1"], 0);
        let output = hog("time_series_sources = [\"42\"]\n", &|_| {
            Some(policy.clone())
        })
        .unwrap();
        let parsed: toml::Table = output.parse().unwrap();
        let entry = &parsed["time_series_policies"]["42"];
        assert_eq!(entry["measure"].as_str(), Some("sum_orig_bytes"));
        assert_eq!(
            entry["models"].as_array().unwrap(),
            &[toml::Value::String("time_of_week_deviation".to_owned())]
        );
    }

    #[test]
    fn measure_names_and_models_follow_the_policy_and_its_type() {
        use review_protocol::types::{ConnField, Measure};

        let measure_of = |measure| {
            let policy = TimeSeriesGenerationPolicy {
                measure,
                ..typed_policy(42, "server_daily_rdp", &["s1"], 0)
            };
            let output = time_series::complete("time_series_sources = [\"42\"]\n", &|_| {
                Some(policy.clone())
            })
            .unwrap();
            let parsed: toml::Table = output.parse().unwrap();
            parsed["time_series_policies"]["42"]["measure"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        for (measure, name) in [
            (Measure::Count, "count"),
            (Measure::Sum(ConnField::Duration), "sum_duration"),
            (Measure::Sum(ConnField::OrigBytes), "sum_orig_bytes"),
            (Measure::Sum(ConnField::RespBytes), "sum_resp_bytes"),
            (Measure::Sum(ConnField::OrigPkts), "sum_orig_pkts"),
            (Measure::Sum(ConnField::RespPkts), "sum_resp_pkts"),
        ] {
            assert_eq!(measure_of(measure), name);
        }

        // Every catalog type gives its Semi-supervised Engine models.
        for t in crate::time_series_type::time_series_types() {
            let policy = typed_policy(1, t.id, &["s1"], 0);
            let output =
                time_series::complete("time_series_sources = [\"1\"]\n", &|_| Some(policy.clone()))
                    .unwrap();
            let parsed: toml::Table = output.parse().unwrap();
            let models: Vec<_> = parsed["time_series_policies"]["1"]["models"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| m.as_str().unwrap().to_owned())
                .collect();
            let expected: Vec<_> = semi_models()
                .filter(|m| t.detection_models.contains(m))
                .map(|m| section_name(m).to_owned())
                .collect();
            assert_eq!(models, expected, "{}", t.id);
            assert!(!models.is_empty(), "{}", t.id);
        }
    }

    #[test]
    fn policy_entries_use_each_policys_unit_customer_and_threat_role() {
        use review_protocol::types::{GroupByUnit, ThreatRole};

        for t in crate::time_series_types() {
            let mut network = typed_policy(43, t.id, &["network-sensor"], 3600);
            network.customer_id = u32::MAX;
            let lookup = |id| match id {
                42 => policies(id),
                43 => Some(network.clone()),
                _ => None,
            };
            let output = hog("time_series_sources = ['42', '43']\n", &lookup).unwrap();
            let parsed: toml::Table = output.parse().unwrap();
            let entries = parsed["time_series_policies"].as_table().unwrap();
            assert_eq!(entries["42"]["group_by_unit"].as_str(), Some("ip"));
            assert_eq!(entries["42"]["customer"].as_integer(), Some(1));
            let entry = &entries["43"];
            let unit = match t.group_by_unit {
                GroupByUnit::Ip => "ip",
                GroupByUnit::OwnedNetwork => "owned_network",
            };
            let role = match t.threat_role {
                ThreatRole::Actor => "actor",
                ThreatRole::Target => "target",
            };
            assert_eq!(entry["group_by_unit"].as_str(), Some(unit), "{}", t.id);
            assert_eq!(
                entry["customer"].as_integer(),
                Some(i64::from(u32::MAX)),
                "{}",
                t.id
            );
            assert_eq!(entry["threat_role"].as_str(), Some(role), "{}", t.id);
            if t.group_by_unit == GroupByUnit::OwnedNetwork {
                assert_eq!(
                    entry["models"],
                    toml::Value::Array(vec!["time_of_week_deviation".into()]),
                    "{}",
                    t.id
                );
            }
            assert_eq!(hog(&output, &lookup).unwrap(), output);
        }
    }

    #[test]
    fn missing_or_wrong_unit_and_customer_are_repaired_without_other_edits() {
        let outside = format!(
            "# keep root formatting\ndata_store_port=1234 # keep comment\n\
             time_series_sources = ['42']\n\n{}\n[unrelated]\nvalue = 'keep me' # tail\n",
            all_sections()
        );
        for (field, replacement) in [
            ("group_by_unit = \"ip\"\n", ""),
            ("customer = 1\n", ""),
            ("group_by_unit = \"ip\"\ncustomer = 1\n", ""),
            (
                "group_by_unit = \"ip\"",
                "group_by_unit = \"owned_network\"",
            ),
            ("group_by_unit = \"ip\"", "group_by_unit = \"unknown\""),
            ("group_by_unit = \"ip\"", "group_by_unit = 1"),
            ("customer = 1", "customer = 2"),
            ("customer = 1", "customer = \"1\""),
        ] {
            let stale = format!(
                "{outside}\n{}",
                entry("42", &ENTRY_42.replace(field, replacement))
            );
            let repaired = hog(&stale, &policies).unwrap();
            assert_ne!(repaired, stale, "{field} => {replacement}");
            assert!(repaired.starts_with(&outside), "{field} => {replacement}");
            assert!(
                repaired.ends_with(&entry("42", ENTRY_42)),
                "{field} => {replacement}"
            );
            assert_eq!(hog(&repaired, &policies).unwrap(), repaired);
        }
    }

    #[test]
    fn hog_completion_follows_the_document_line_ending() {
        let document = "data_store_port = 1\r\ntime_series_sources = [\"43\"]\r\n";
        let output = hog(document, &policies).unwrap();
        assert!(output.ends_with(&entry("43", ENTRY_43).replace('\n', "\r\n")));
    }
}
