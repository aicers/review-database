//! The catalog of clustering model types: fixed recipes for training a
//! clustering model on one raw event kind.
//!
//! A training definition either names a type, in which case the type's fixed
//! values cannot be changed and only the type's detection models may run on
//! the model, or is `custom`, in which case the operator sets every value and
//! no detection model runs. The catalog is code that ships with this crate's
//! releases, like the detection model property table; it is never stored in
//! the database, and operators do not edit it. It holds only the current
//! version of each type.

use jiff::SignedDuration;
use review_protocol::types::{DetectionModel, RawEventKind};
use serde::{Deserialize, Serialize};

use crate::{ModelMethod, time_series_types};

/// How a clustering model type groups raw events.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ClusteringApproach {
    /// Groups raw events by the leading tokens of their prefix columns.
    Prefix,
    /// Groups raw events around centroids of their feature vectors.
    Centroid,
    /// Groups raw events in one DBSCAN pass on a joint distance of the
    /// tokens of their prefix columns and their numeric columns.
    Joint,
}

/// The type of a value in a training definition.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum DefinitionValueType {
    /// A string.
    String,
    /// An RFC 3339 timestamp, written as a string.
    Timestamp,
    /// An integer.
    Integer,
    /// A float. A definition may write an integer for it, such as `5` for
    /// `5.0`; both are read as floats.
    Float,
    /// A list of strings.
    StringList,
    /// Either `"all"` or a table containing a nonempty, duplicate-free string list `groups`.
    EndpointScope,
    /// A list of integers.
    IntegerList,
    /// A table.
    Table,
    /// A list of tables.
    TableList,
}

/// A value of a training definition, with its type.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum DefinitionValue {
    /// A string.
    String(&'static str),
    /// An integer.
    Integer(i64),
    /// A float.
    Float(f64),
    /// A list of integers.
    IntegerList(&'static [i64]),
    /// A table, as its keys and values.
    Table(&'static [FixedValue]),
    /// A list of tables, each as its keys and values.
    TableList(&'static [&'static [FixedValue]]),
}

impl DefinitionValue {
    /// Returns the type of the value.
    #[must_use]
    pub fn value_type(&self) -> DefinitionValueType {
        match self {
            Self::String(_) => DefinitionValueType::String,
            Self::Integer(_) => DefinitionValueType::Integer,
            Self::Float(_) => DefinitionValueType::Float,
            Self::IntegerList(_) => DefinitionValueType::IntegerList,
            Self::Table(_) => DefinitionValueType::Table,
            Self::TableList(_) => DefinitionValueType::TableList,
        }
    }
}

/// A key of a training definition and the value a clustering model type
/// fixes it to.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FixedValue {
    /// The key in the training definition, or in the table holding it.
    pub key: &'static str,
    /// The value, with its type.
    pub value: DefinitionValue,
}

/// What an operator value of a clustering model type may be set to.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum DefinitionValueRange {
    /// An integer within `min..=max`.
    Integer { min: i64, max: i64 },
    /// A non-empty list. Its items are checked by the caller.
    NonEmpty,
    /// One end of the window from `window_start` (inclusive) to
    /// `window_end` (exclusive), which spans at least `min`. The upper bound,
    /// the data store's retention, is checked by the caller.
    Window { min: SignedDuration },
}

/// A value of a training definition that the operator sets for a clustering
/// model type.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TypeOperatorValue {
    /// The key in the training definition.
    pub name: &'static str,
    /// The type of the value.
    pub value_type: DefinitionValueType,
    /// The range the value must be within, where one applies. What it does
    /// not state is checked by the caller.
    pub range: Option<DefinitionValueRange>,
    /// The default, where one applies.
    pub default: Option<DefinitionValue>,
    /// Whether the value may be absent; absence is then its value.
    pub optional: bool,
}

/// The raw-event column identifying a source retained without being a feature.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum SourceColumn {
    /// A source IP address.
    Ip(&'static str),
    /// An endpoint identifier.
    Endpoint(&'static str),
}

/// A clustering model type: a fixed recipe for training a clustering model on
/// one raw event kind.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ClusteringModelType {
    /// The snake-case identifier, never changed.
    pub id: &'static str,
    /// The version, raised by 1 whenever the fixed values or the allowed
    /// detection models change.
    pub version: u32,
    /// The position in the catalog.
    pub order: u32,
    /// The kind of the raw events the model reads.
    pub raw_event_kind: RawEventKind,
    /// The clustering method.
    pub method: ModelMethod,
    /// How the model groups raw events.
    pub approach: ClusteringApproach,
    /// The training definition keys the type fixes, with their values.
    pub fixed: &'static [FixedValue],
    /// The training definition values the operator sets.
    pub operator_values: &'static [TypeOperatorValue],
    /// The detection models allowed to run on the model, in
    /// [`DetectionModel`] order.
    pub detection_models: &'static [DetectionModel],
    /// Whether the type has rule likeness: whether a detector running a model
    /// of the type compares raw events with the words of the public signature
    /// rules, and so has the section `[detectors.rule_likeness]` in its engine
    /// document.
    pub rule_likeness: bool,
    /// The default of `enabled` in `[detectors.rule_likeness]`, set for each
    /// type on its own. It has no meaning for a type without rule likeness.
    pub rule_likeness_default: bool,
    /// The names of the IP columns, kept in the raw event table but not used
    /// as features.
    pub ip_columns: &'static [&'static str],
    /// The source identifier retained without being a feature.
    pub source_column: SourceColumn,
    /// What the type groups and what its limits are, in English.
    pub description_en: &'static str,
    /// What the type groups and what its limits are, in Korean.
    pub description_ko: &'static str,
}

impl ClusteringModelType {
    /// Returns the value the type fixes for the top-level definition key
    /// `key`, or `None` if the type does not fix it.
    #[must_use]
    pub fn fixed_value(&self, key: &str) -> Option<&'static DefinitionValue> {
        self.fixed.iter().find(|f| f.key == key).map(|f| &f.value)
    }

    /// Returns the operator value `name`, or `None` if the type has none of
    /// that name.
    #[must_use]
    pub fn operator_value(&self, name: &str) -> Option<&'static TypeOperatorValue> {
        self.operator_values.iter().find(|v| v.name == name)
    }
}

/// The clustering model type a model was trained as.
///
/// Stored model bytes depend on the variant order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClusteringModelTypeRef {
    /// A catalog type, at the version the model was trained with.
    Catalog { id: String, version: u32 },
    /// A definition whose every value the operator set.
    Custom,
}

/// Returns every clustering model type, in catalog order.
#[must_use]
pub fn clustering_model_types() -> &'static [ClusteringModelType] {
    CATALOG
}

/// Returns the clustering model type `id`, or `None` if the catalog has no
/// type of that id.
#[must_use]
pub fn clustering_model_type(id: &str) -> Option<&'static ClusteringModelType> {
    CATALOG.iter().find(|t| t.id == id)
}

/// Returns the raw event kind of every catalog type that allows `model`,
/// each kind once: the clustering model types first, then the time-series
/// types, each in catalog order.
pub(crate) fn raw_event_kinds_of(model: DetectionModel) -> Vec<RawEventKind> {
    let clustering = CATALOG
        .iter()
        .map(|t| (t.detection_models, t.raw_event_kind));
    let series = time_series_types()
        .iter()
        .map(|t| (t.detection_models, t.raw_event_kind));
    let mut kinds = Vec::new();
    for (models, kind) in clustering.chain(series) {
        if models.contains(&model) && !kinds.contains(&kind) {
            kinds.push(kind);
        }
    }
    kinds
}

const CATALOG: &[ClusteringModelType] = &[
    HTTP_URL,
    TLS_SNI,
    CONN_SHAPE,
    HTTP_REQUEST,
    DNS_QUERY,
    HTTP_USER_AGENT,
    PROCESS_COMMAND_LINE_WINDOWS,
    PROCESS_COMMAND_LINE_LINUX,
    HTTP_URL_PROFILE,
];

/// The shortest training window of a type.
pub(crate) const MIN_WINDOW: SignedDuration = SignedDuration::from_hours(7 * 24);

/// Returns a `[csv]` `format` entry.
const fn column(name: &'static str, data_type: &'static str, weight: f64) -> [FixedValue; 3] {
    [
        FixedValue {
            key: "name",
            value: DefinitionValue::String(name),
        },
        FixedValue {
            key: "data_type",
            value: DefinitionValue::String(data_type),
        },
        FixedValue {
            key: "weight",
            value: DefinitionValue::Float(weight),
        },
    ]
}

/// Returns a `[csv]` `format` entry whose value the engine reads as
/// `ln(1 + x)`.
const fn log1p_column(name: &'static str, data_type: &'static str, weight: f64) -> [FixedValue; 4] {
    let [name, data_type, weight] = column(name, data_type, weight);
    [
        name,
        data_type,
        weight,
        FixedValue {
            key: "transform",
            value: DefinitionValue::String("log1p"),
        },
    ]
}

/// The weight of `uri` in `http_url`: `i32::MAX`, so that the URI dominates
/// every other column.
const HTTP_URL_URI_WEIGHT: f64 = 2_147_483_647.0;

const HTTP_URL_FORMAT: &[&[FixedValue]] = &[
    &column("time", "utf8", 0.0),
    &column("source", "utf8", 0.0),
    &column("orig_addr", "utf8", 0.0),
    &column("orig_port", "enum", 0.0),
    &column("resp_addr", "utf8", 0.0),
    &column("resp_port", "enum", 0.0),
    &column("proto", "enum", 0.0),
    &column("start_time", "utf8", 0.0),
    &column("duration", "int64", 0.0),
    &column("orig_pkts", "int64", 0.0),
    &column("resp_pkts", "int64", 0.0),
    &column("orig_l2_bytes", "int64", 0.0),
    &column("resp_l2_bytes", "int64", 0.0),
    &column("method", "enum", 0.0),
    &column("host", "utf8", 1.0),
    &column("uri", "utf8", HTTP_URL_URI_WEIGHT),
    &column("referer", "utf8", 0.0),
    &column("version", "utf8", 0.0),
    &column("user_agent", "utf8", 0.0),
    &column("request_len", "int64", 0.0),
    &column("response_len", "int64", 0.0),
    &column("status_code", "int64", 0.0),
    &column("status_msg", "utf8", 0.0),
    &column("username", "utf8", 0.0),
    &column("password", "utf8", 0.0),
    &column("cookie", "utf8", 0.0),
    &column("content_encoding", "utf8", 0.0),
    &column("content_type", "utf8", 0.0),
    &column("cache_control", "utf8", 0.0),
    &column("filenames", "utf8", 0.0),
    &column("mime_types", "utf8", 0.0),
    &column("body", "utf8", 0.0),
    &column("state", "utf8", 0.0),
    &column("request_header_names", "utf8", 0.0),
    &column("accept", "utf8", 0.0),
    &column("connection", "utf8", 0.0),
    &column("accept_encoding", "utf8", 0.0),
    &column("accept_language", "utf8", 0.0),
    &column("pragma", "utf8", 0.0),
    &column("file_sha256", "utf8", 0.0),
    &column("omitted_files", "int64", 0.0),
    &column("input_port", "utf8", 0.0),
    &column("channel_vlan", "utf8", 0.0),
    &column("vlan", "utf8", 0.0),
];

const HTTP_URL_CSV: &[FixedValue] = &[
    FixedValue {
        key: "reader",
        value: DefinitionValue::Table(&[
            FixedValue {
                key: "delimiter",
                value: DefinitionValue::Integer(9),
            },
            FixedValue {
                key: "quote",
                value: DefinitionValue::Integer(0),
            },
        ]),
    },
    FixedValue {
        key: "format",
        value: DefinitionValue::TableList(HTTP_URL_FORMAT),
    },
    FixedValue {
        key: "prefix_columns",
        value: DefinitionValue::IntegerList(&[14, 15]),
    },
    FixedValue {
        key: "slot_sizes",
        value: DefinitionValue::IntegerList(&[60]),
    },
    FixedValue {
        key: "time_column",
        value: DefinitionValue::Integer(0),
    },
    FixedValue {
        key: "count_columns",
        value: DefinitionValue::IntegerList(&[0]),
    },
];

const HTTP_URL_FIXED: &[FixedValue] = &[
    FixedValue {
        key: "raw_event_kind",
        value: DefinitionValue::String("http"),
    },
    FixedValue {
        key: "method",
        value: DefinitionValue::String("multidimension"),
    },
    FixedValue {
        key: "csv",
        value: DefinitionValue::Table(HTTP_URL_CSV),
    },
    FixedValue {
        key: "numbers_of_top_n",
        value: DefinitionValue::IntegerList(&[30; 44]),
    },
    FixedValue {
        key: "precision",
        value: DefinitionValue::Integer(2),
    },
    FixedValue {
        key: "min_token_length",
        value: DefinitionValue::Integer(2),
    },
    FixedValue {
        key: "max_data_len",
        value: DefinitionValue::Integer(30),
    },
    FixedValue {
        key: "long_pattern_len",
        value: DefinitionValue::Integer(16000),
    },
    FixedValue {
        key: "algorithm",
        value: DefinitionValue::String("dbscan"),
    },
    FixedValue {
        key: "eps",
        value: DefinitionValue::Float(5.0),
    },
];

const HTTP_URL_OPERATOR_VALUES: &[TypeOperatorValue] = &[
    TypeOperatorValue {
        name: "sources",
        value_type: DefinitionValueType::StringList,
        range: Some(DefinitionValueRange::NonEmpty),
        default: None,
        optional: false,
    },
    TypeOperatorValue {
        name: "window_start",
        value_type: DefinitionValueType::Timestamp,
        range: Some(DefinitionValueRange::Window { min: MIN_WINDOW }),
        default: None,
        optional: false,
    },
    TypeOperatorValue {
        name: "window_end",
        value_type: DefinitionValueType::Timestamp,
        range: Some(DefinitionValueRange::Window { min: MIN_WINDOW }),
        default: None,
        optional: false,
    },
    TypeOperatorValue {
        name: "batch_size",
        value_type: DefinitionValueType::Integer,
        range: Some(DefinitionValueRange::Integer {
            min: 10_000,
            max: 1_000_000,
        }),
        default: Some(DefinitionValue::Integer(1_000_000)),
        optional: false,
    },
    TypeOperatorValue {
        name: "max_event_id_num",
        value_type: DefinitionValueType::Integer,
        range: Some(DefinitionValueRange::Integer { min: 1, max: 100 }),
        default: Some(DefinitionValue::Integer(50)),
        optional: false,
    },
    TypeOperatorValue {
        name: "suspicious_tokens",
        value_type: DefinitionValueType::String,
        range: None,
        default: None,
        optional: true,
    },
    TypeOperatorValue {
        name: "data_store",
        value_type: DefinitionValueType::Table,
        range: None,
        default: None,
        optional: false,
    },
];

const HTTP_URL: ClusteringModelType = ClusteringModelType {
    id: "http_url",
    version: 4,
    order: 0,
    raw_event_kind: RawEventKind::Http,
    method: ModelMethod::Multidimension,
    approach: ClusteringApproach::Prefix,
    fixed: HTTP_URL_FIXED,
    operator_values: HTTP_URL_OPERATOR_VALUES,
    detection_models: &[
        DetectionModel::LabelDbMatch,
        DetectionModel::FarOutlier,
        DetectionModel::RepeatedOutlier,
        DetectionModel::SourceConcentratedOutlier,
        DetectionModel::ClusterNovelty,
        DetectionModel::ClusterInflowSurge,
    ],
    rule_likeness: true,
    rule_likeness_default: false,
    ip_columns: &["orig_addr", "resp_addr"],
    source_column: SourceColumn::Ip("orig_addr"),
    description_en: "Groups HTTP requests by the shape of their host and URI: requests whose \
        host+uri tokens share the same leading tokens form one cluster. It looks only at the \
        prefix of host and uri; every other column, the request body and the response are \
        not compared, and requests that differ only after the shared prefix, such as in a \
        query string, fall into the same cluster. The client and server IP addresses are kept \
        but are not features. It needs a training window of at least 7 days.",
    description_ko: "HTTP 요청의 host+uri 모양을 토큰 앞부분으로 묶는다. host와 uri를 이은 \
        토큰의 앞부분이 같은 요청이 한 클러스터가 된다. host와 uri의 앞부분만 보며, 다른 컬럼과 \
        요청 본문, 응답은 비교하지 않는다. 공통 앞부분 뒤에서만 다른 요청, 예를 들어 쿼리 \
        문자열만 다른 요청은 같은 클러스터에 들어간다. 클라이언트와 서버 IP 주소는 남기지만 \
        특징으로 쓰지 않는다. 학습 기간은 7일 이상이어야 한다.",
};

const PROCESS_COMMAND_LINE_FORMAT: &[&[FixedValue]] = &[
    &column("time", "utf8", 0.0),
    &column("source", "utf8", 0.0),
    &column("agent_name", "utf8", 0.0),
    &column("agent_id", "utf8", 0.0),
    &column("process_guid", "utf8", 0.0),
    &column("process_id", "int64", 0.0),
    &column("image", "utf8", 0.0),
    &column("file_version", "utf8", 0.0),
    &column("description", "utf8", 0.0),
    &column("product", "utf8", 0.0),
    &column("company", "utf8", 0.0),
    &column("original_file_name", "utf8", 0.0),
    &column("command_line", "utf8", 1.0),
    &column("current_directory", "utf8", 0.0),
    &column("user", "utf8", 0.0),
    &column("logon_guid", "utf8", 0.0),
    &column("logon_id", "int64", 0.0),
    &column("terminal_session_id", "int64", 0.0),
    &column("integrity_level", "utf8", 0.0),
    &column("hashes", "utf8", 0.0),
    &column("parent_process_guid", "utf8", 0.0),
    &column("parent_process_id", "int64", 0.0),
    &column("parent_image", "utf8", 0.0),
    &column("parent_command_line", "utf8", 0.0),
    &column("parent_user", "utf8", 0.0),
    &column("endpoint_id", "utf8", 0.0),
    &column("stream", "utf8", 0.0),
    &column("seq", "utf8", 0.0),
    &column("event_time", "utf8", 0.0),
    &column("collected_at", "utf8", 0.0),
    &column("clock_offset", "utf8", 0.0),
    &column("hostname", "utf8", 0.0),
    &column("ips", "utf8", 0.0),
    &column("default_route_ip", "utf8", 0.0),
    &column("net_state_source", "utf8", 0.0),
    &column("os_family", "utf8", 0.0),
    &column("os_version", "utf8", 0.0),
    &column("collection_mode", "utf8", 0.0),
    &column("process_key", "utf8", 0.0),
    &column("schema", "utf8", 0.0),
    &column("logon_id_full", "utf8", 0.0),
];

const PROCESS_COMMAND_LINE_CSV: &[FixedValue] = &[
    FixedValue {
        key: "reader",
        value: DefinitionValue::Table(&[
            FixedValue {
                key: "delimiter",
                value: DefinitionValue::Integer(9),
            },
            FixedValue {
                key: "quote",
                value: DefinitionValue::Integer(0),
            },
        ]),
    },
    FixedValue {
        key: "format",
        value: DefinitionValue::TableList(PROCESS_COMMAND_LINE_FORMAT),
    },
    FixedValue {
        key: "prefix_columns",
        value: DefinitionValue::IntegerList(&[12]),
    },
    FixedValue {
        key: "slot_sizes",
        value: DefinitionValue::IntegerList(&[60]),
    },
    FixedValue {
        key: "time_column",
        value: DefinitionValue::Integer(0),
    },
    FixedValue {
        key: "count_columns",
        value: DefinitionValue::IntegerList(&[0]),
    },
];

const fn process_command_line_fixed(os: &'static str) -> [FixedValue; 11] {
    [
        FixedValue {
            key: "raw_event_kind",
            value: DefinitionValue::String("process_create"),
        },
        FixedValue {
            key: "method",
            value: DefinitionValue::String("multidimension"),
        },
        FixedValue {
            key: "os_family",
            value: DefinitionValue::String(os),
        },
        FixedValue {
            key: "csv",
            value: DefinitionValue::Table(PROCESS_COMMAND_LINE_CSV),
        },
        FixedValue {
            key: "numbers_of_top_n",
            value: DefinitionValue::IntegerList(&[30; 41]),
        },
        FixedValue {
            key: "precision",
            value: DefinitionValue::Integer(2),
        },
        FixedValue {
            key: "min_token_length",
            value: DefinitionValue::Integer(2),
        },
        FixedValue {
            key: "max_data_len",
            value: DefinitionValue::Integer(256),
        },
        FixedValue {
            key: "long_pattern_len",
            value: DefinitionValue::Integer(16000),
        },
        FixedValue {
            key: "algorithm",
            value: DefinitionValue::String("dbscan"),
        },
        FixedValue {
            key: "eps",
            value: DefinitionValue::Float(5.0),
        },
    ]
}

const PROCESS_COMMAND_LINE_OPERATOR_VALUES: &[TypeOperatorValue] = &[
    TypeOperatorValue {
        name: "endpoint_scope",
        value_type: DefinitionValueType::EndpointScope,
        range: None,
        default: Some(DefinitionValue::String("all")),
        optional: false,
    },
    TypeOperatorValue {
        name: "window_start",
        value_type: DefinitionValueType::Timestamp,
        range: Some(DefinitionValueRange::Window { min: MIN_WINDOW }),
        default: None,
        optional: false,
    },
    TypeOperatorValue {
        name: "window_end",
        value_type: DefinitionValueType::Timestamp,
        range: Some(DefinitionValueRange::Window { min: MIN_WINDOW }),
        default: None,
        optional: false,
    },
    TypeOperatorValue {
        name: "batch_size",
        value_type: DefinitionValueType::Integer,
        range: Some(DefinitionValueRange::Integer {
            min: 10_000,
            max: 1_000_000,
        }),
        default: Some(DefinitionValue::Integer(1_000_000)),
        optional: false,
    },
    TypeOperatorValue {
        name: "max_event_id_num",
        value_type: DefinitionValueType::Integer,
        range: Some(DefinitionValueRange::Integer { min: 1, max: 100 }),
        default: Some(DefinitionValue::Integer(50)),
        optional: false,
    },
    TypeOperatorValue {
        name: "suspicious_tokens",
        value_type: DefinitionValueType::String,
        range: None,
        default: None,
        optional: true,
    },
    TypeOperatorValue {
        name: "data_store",
        value_type: DefinitionValueType::Table,
        range: None,
        default: None,
        optional: false,
    },
];

const PROCESS_COMMAND_LINE_WINDOWS: ClusteringModelType = ClusteringModelType {
    id: "process_command_line_windows",
    version: 2,
    order: 6,
    raw_event_kind: RawEventKind::ProcessCreate,
    method: ModelMethod::Multidimension,
    approach: ClusteringApproach::Prefix,
    fixed: &process_command_line_fixed("windows"),
    operator_values: PROCESS_COMMAND_LINE_OPERATOR_VALUES,
    detection_models: &[
        DetectionModel::FarOutlier,
        DetectionModel::RepeatedOutlier,
        DetectionModel::SourceConcentratedOutlier,
        DetectionModel::ClusterNovelty,
        DetectionModel::ClusterInflowSurge,
    ],
    rule_likeness: true,
    rule_likeness_default: false,
    ip_columns: &["ips", "default_route_ip"],
    source_column: SourceColumn::Endpoint("endpoint_id"),
    description_en: PROCESS_COMMAND_LINE_DESCRIPTION_EN,
    description_ko: PROCESS_COMMAND_LINE_DESCRIPTION_KO,
};

const PROCESS_COMMAND_LINE_LINUX: ClusteringModelType = ClusteringModelType {
    id: "process_command_line_linux",
    version: 2,
    order: 7,
    raw_event_kind: RawEventKind::ProcessCreate,
    method: ModelMethod::Multidimension,
    approach: ClusteringApproach::Prefix,
    fixed: &process_command_line_fixed("linux"),
    operator_values: PROCESS_COMMAND_LINE_OPERATOR_VALUES,
    detection_models: &[
        DetectionModel::FarOutlier,
        DetectionModel::RepeatedOutlier,
        DetectionModel::SourceConcentratedOutlier,
        DetectionModel::ClusterNovelty,
        DetectionModel::ClusterInflowSurge,
    ],
    rule_likeness: true,
    rule_likeness_default: false,
    ip_columns: &["ips", "default_route_ip"],
    source_column: SourceColumn::Endpoint("endpoint_id"),
    description_en: PROCESS_COMMAND_LINE_DESCRIPTION_EN,
    description_ko: PROCESS_COMMAND_LINE_DESCRIPTION_KO,
};

const PROCESS_COMMAND_LINE_DESCRIPTION_EN: &str = "Groups Sysmon process-creation CommandLine shapes by token prefix, using only the first 256 bytes. Executable paths, parents, users and hashes are not compared as separate features. Variable names near the beginning fragment clusters. Endpoint ids and IPs are retained without being features. Only extended-collection input is supported. It needs a training window of at least 7 days.";
const PROCESS_COMMAND_LINE_DESCRIPTION_KO: &str = "Sysmon 프로세스 생성 CommandLine 모양을 토큰 앞부분으로 묶으며 처음 256바이트만 사용한다. 실행 파일 경로, 부모 프로세스, 사용자, 해시는 별도 특징으로 비교하지 않는다. 앞부분에 변수 이름이 있으면 클러스터가 나뉜다. 엔드포인트 식별자와 IP는 남기지만 특징으로 쓰지 않는다. 확장 수집 입력만 지원하며 학습 기간은 7일 이상이어야 한다.";

// The starting points of the types added with the raw-event detection
// models, shared by those types. Measurement may change them later.

/// The `precision` of the raw-event clustering types.
const RAW_EVENT_PRECISION: i64 = 2;
/// The `min_token_length` of the raw-event clustering types.
const RAW_EVENT_MIN_TOKEN_LENGTH: i64 = 2;
/// The `max_data_len` of the raw-event clustering types.
const RAW_EVENT_MAX_DATA_LEN: i64 = 30;
/// The `long_pattern_len` of the raw-event clustering types.
const RAW_EVENT_LONG_PATTERN_LEN: i64 = 16000;
/// The `eps` of the raw-event prefix types.
const RAW_EVENT_PREFIX_EPS: f64 = 5.0;
/// The `eps` of the raw-event centroid types. It and
/// `RAW_EVENT_FEATURE_WEIGHT` are the starting points of the RFC; the
/// weights of the `enum` columns are not measured.
const RAW_EVENT_CENTROID_EPS: f64 = 1.0;
/// The `eps` of the raw-event joint-distance types, within (0, 1].
const RAW_EVENT_JOINT_EPS: f64 = 0.4;
/// The `prefix_distance_cap` of the raw-event joint-distance types.
const RAW_EVENT_PREFIX_DISTANCE_CAP: i64 = 8;
/// The weight of a feature column of the raw-event clustering types; every
/// other column weighs 0.
const RAW_EVENT_FEATURE_WEIGHT: f64 = 1.0;

/// The `[csv]` reader of the raw-event clustering types.
const RAW_EVENT_READER: FixedValue = FixedValue {
    key: "reader",
    value: DefinitionValue::Table(&[
        FixedValue {
            key: "delimiter",
            value: DefinitionValue::Integer(9),
        },
        FixedValue {
            key: "quote",
            value: DefinitionValue::Integer(0),
        },
    ]),
};

/// Returns the `[csv]` of a raw-event prefix type reading `format` and
/// grouping by `prefix_columns`.
const fn prefix_csv(
    format: &'static [&'static [FixedValue]],
    prefix_columns: &'static [i64],
) -> [FixedValue; 6] {
    [
        RAW_EVENT_READER,
        FixedValue {
            key: "format",
            value: DefinitionValue::TableList(format),
        },
        FixedValue {
            key: "prefix_columns",
            value: DefinitionValue::IntegerList(prefix_columns),
        },
        FixedValue {
            key: "slot_sizes",
            value: DefinitionValue::IntegerList(&[60]),
        },
        FixedValue {
            key: "time_column",
            value: DefinitionValue::Integer(0),
        },
        FixedValue {
            key: "count_columns",
            value: DefinitionValue::IntegerList(&[0]),
        },
    ]
}

/// Returns the `[csv]` of a raw-event centroid type reading `format`: the
/// `[csv]` of a prefix type without `prefix_columns`.
const fn centroid_csv(format: &'static [&'static [FixedValue]]) -> [FixedValue; 5] {
    let [
        reader,
        format,
        _prefix_columns,
        slot_sizes,
        time_column,
        count_columns,
    ] = prefix_csv(format, &[]);
    [reader, format, slot_sizes, time_column, count_columns]
}

/// Returns the `[csv]` of a raw-event joint-distance type: the `[csv]` of a
/// prefix type followed by `mixed_distance`.
const fn joint_csv(
    format: &'static [&'static [FixedValue]],
    prefix_columns: &'static [i64],
) -> [FixedValue; 7] {
    let [
        reader,
        format,
        prefix_columns,
        slot_sizes,
        time_column,
        count_columns,
    ] = prefix_csv(format, prefix_columns);
    [
        reader,
        format,
        prefix_columns,
        slot_sizes,
        time_column,
        count_columns,
        FixedValue {
            key: "mixed_distance",
            value: DefinitionValue::Table(&[FixedValue {
                key: "prefix_distance_cap",
                value: DefinitionValue::Integer(RAW_EVENT_PREFIX_DISTANCE_CAP),
            }]),
        },
    ]
}

/// Returns the fixed values of a raw-event clustering type of the raw event
/// kind `kind`, reading `csv` with `numbers_of_top_n` and clustering with
/// `eps`.
const fn raw_event_fixed(
    kind: &'static str,
    csv: &'static [FixedValue],
    numbers_of_top_n: &'static [i64],
    eps: f64,
) -> [FixedValue; 10] {
    [
        FixedValue {
            key: "raw_event_kind",
            value: DefinitionValue::String(kind),
        },
        FixedValue {
            key: "method",
            value: DefinitionValue::String("multidimension"),
        },
        FixedValue {
            key: "csv",
            value: DefinitionValue::Table(csv),
        },
        FixedValue {
            key: "numbers_of_top_n",
            value: DefinitionValue::IntegerList(numbers_of_top_n),
        },
        FixedValue {
            key: "precision",
            value: DefinitionValue::Integer(RAW_EVENT_PRECISION),
        },
        FixedValue {
            key: "min_token_length",
            value: DefinitionValue::Integer(RAW_EVENT_MIN_TOKEN_LENGTH),
        },
        FixedValue {
            key: "max_data_len",
            value: DefinitionValue::Integer(RAW_EVENT_MAX_DATA_LEN),
        },
        FixedValue {
            key: "long_pattern_len",
            value: DefinitionValue::Integer(RAW_EVENT_LONG_PATTERN_LEN),
        },
        FixedValue {
            key: "algorithm",
            value: DefinitionValue::String("dbscan"),
        },
        FixedValue {
            key: "eps",
            value: DefinitionValue::Float(eps),
        },
    ]
}

/// The detection models of a raw-event prefix type.
const RAW_EVENT_PREFIX_MODELS: &[DetectionModel] = &[
    DetectionModel::FarOutlier,
    DetectionModel::RepeatedOutlier,
    DetectionModel::SourceConcentratedOutlier,
    DetectionModel::ClusterNovelty,
    DetectionModel::ClusterInflowSurge,
];

/// The detection models of a raw-event joint-distance type: those of a
/// prefix type without the ones that follow a token pattern across rounds.
const RAW_EVENT_JOINT_MODELS: &[DetectionModel] = &[
    DetectionModel::FarOutlier,
    DetectionModel::SourceConcentratedOutlier,
    DetectionModel::ClusterInflowSurge,
];

/// The detection models of a raw-event centroid type: those of a prefix
/// type without `RepeatedOutlier`, which needs a token pattern, plus
/// `EmergingPattern`, which measures a place around a centroid.
const RAW_EVENT_CENTROID_MODELS: &[DetectionModel] = &[
    DetectionModel::FarOutlier,
    DetectionModel::SourceConcentratedOutlier,
    DetectionModel::ClusterNovelty,
    DetectionModel::ClusterInflowSurge,
    DetectionModel::EmergingPattern,
];

const TLS_SNI_FORMAT: &[&[FixedValue]] = &[
    &column("time", "utf8", 0.0),
    &column("source", "utf8", 0.0),
    &column("orig_addr", "utf8", 0.0),
    &column("orig_port", "enum", 0.0),
    &column("resp_addr", "utf8", 0.0),
    &column("resp_port", "enum", 0.0),
    &column("proto", "enum", 0.0),
    &column("start_time", "utf8", 0.0),
    &column("duration", "int64", 0.0),
    &column("orig_pkts", "int64", 0.0),
    &column("resp_pkts", "int64", 0.0),
    &column("orig_l2_bytes", "int64", 0.0),
    &column("resp_l2_bytes", "int64", 0.0),
    &column("server_name", "utf8", RAW_EVENT_FEATURE_WEIGHT),
    &column("alpn_protocol", "utf8", 0.0),
    &column("ja3", "utf8", 0.0),
    &column("version", "utf8", 0.0),
    &column("client_cipher_suites", "utf8", 0.0),
    &column("client_extensions", "utf8", 0.0),
    &column("cipher", "utf8", 0.0),
    &column("extensions", "utf8", 0.0),
    &column("ja3s", "utf8", 0.0),
    &column("serial", "utf8", 0.0),
    &column("subject_country", "utf8", 0.0),
    &column("subject_org_name", "utf8", 0.0),
    &column("subject_common_name", "utf8", 0.0),
    &column("validity_not_before", "utf8", 0.0),
    &column("validity_not_after", "utf8", 0.0),
    &column("subject_alt_name", "utf8", 0.0),
    &column("issuer_country", "utf8", 0.0),
    &column("issuer_org_name", "utf8", 0.0),
    &column("issuer_org_unit_name", "utf8", 0.0),
    &column("issuer_common_name", "utf8", 0.0),
    &column("last_alert", "utf8", 0.0),
    &column("ja4", "utf8", 0.0),
    &column("input_port", "utf8", 0.0),
    &column("channel_vlan", "utf8", 0.0),
    &column("vlan", "utf8", 0.0),
];

const TLS_SNI_CSV: &[FixedValue] = &prefix_csv(TLS_SNI_FORMAT, &[13]);

const TLS_SNI: ClusteringModelType = ClusteringModelType {
    id: "tls_sni",
    version: 2,
    order: 1,
    raw_event_kind: RawEventKind::Tls,
    method: ModelMethod::Multidimension,
    approach: ClusteringApproach::Prefix,
    fixed: &raw_event_fixed("tls", TLS_SNI_CSV, &[30; 38], RAW_EVENT_PREFIX_EPS),
    operator_values: HTTP_URL_OPERATOR_VALUES,
    detection_models: RAW_EVENT_PREFIX_MODELS,
    rule_likeness: false,
    rule_likeness_default: false,
    ip_columns: &["orig_addr", "resp_addr"],
    source_column: SourceColumn::Ip("orig_addr"),
    description_en: "Groups TLS sessions by the shape of their SNI server name: sessions whose \
        server_name tokens share the same leading tokens form one cluster. It looks only at the \
        prefix of server_name; the certificate, the JA3 fingerprints, the cipher suites and \
        every other column are not compared. Sessions without SNI form one cluster. The client \
        and server IP addresses are kept but are not features. It needs a training window of at \
        least 7 days.",
    description_ko: "TLS 세션의 SNI 서버 이름 모양을 토큰 앞부분으로 묶는다. server_name 토큰의 \
        앞부분이 같은 세션이 한 클러스터가 된다. server_name의 앞부분만 보며, 인증서와 JA3 지문, \
        암호 스위트, 다른 컬럼은 비교하지 않는다. SNI가 없는 세션은 한 클러스터가 된다. \
        클라이언트와 서버 IP 주소는 남기지만 특징으로 쓰지 않는다. 학습 기간은 7일 이상이어야 \
        한다.",
};

const CONN_SHAPE_FORMAT: &[&[FixedValue]] = &[
    &column("time", "utf8", 0.0),
    &column("source", "utf8", 0.0),
    &column("orig_addr", "utf8", 0.0),
    &column("orig_port", "enum", 0.0),
    &column("resp_addr", "utf8", 0.0),
    &column("resp_port", "enum", RAW_EVENT_FEATURE_WEIGHT),
    &column("proto", "enum", RAW_EVENT_FEATURE_WEIGHT),
    &column("conn_state", "enum", RAW_EVENT_FEATURE_WEIGHT),
    &column("start_time", "utf8", 0.0),
    &log1p_column("duration", "int64", RAW_EVENT_FEATURE_WEIGHT),
    &column("service", "enum", RAW_EVENT_FEATURE_WEIGHT),
    &log1p_column("orig_bytes", "int64", RAW_EVENT_FEATURE_WEIGHT),
    &log1p_column("resp_bytes", "int64", RAW_EVENT_FEATURE_WEIGHT),
    &log1p_column("orig_pkts", "int64", RAW_EVENT_FEATURE_WEIGHT),
    &log1p_column("resp_pkts", "int64", RAW_EVENT_FEATURE_WEIGHT),
    &column("orig_l2_bytes", "int64", 0.0),
    &column("resp_l2_bytes", "int64", 0.0),
    &column("continued", "utf8", 0.0),
    &column("orig_missed_bytes", "int64", 0.0),
    &column("resp_missed_bytes", "int64", 0.0),
    &column("input_port", "utf8", 0.0),
    &column("channel_vlan", "utf8", 0.0),
    &column("vlan", "utf8", 0.0),
];

const CONN_SHAPE_CSV: &[FixedValue] = &centroid_csv(CONN_SHAPE_FORMAT);

const CONN_SHAPE: ClusteringModelType = ClusteringModelType {
    id: "conn_shape",
    version: 2,
    order: 2,
    raw_event_kind: RawEventKind::Conn,
    method: ModelMethod::Multidimension,
    approach: ClusteringApproach::Centroid,
    fixed: &raw_event_fixed("conn", CONN_SHAPE_CSV, &[30; 23], RAW_EVENT_CENTROID_EPS),
    operator_values: HTTP_URL_OPERATOR_VALUES,
    detection_models: RAW_EVENT_CENTROID_MODELS,
    rule_likeness: false,
    rule_likeness_default: false,
    ip_columns: &["orig_addr", "resp_addr"],
    source_column: SourceColumn::Ip("orig_addr"),
    description_en: "Groups Conn sessions around centroids of their protocol, connection state, \
        service, responder port and size: duration, bytes and packets in each direction. The \
        numeric features are compared on a log scale. The IP addresses, the originator port, the \
        time, the layer-2 byte counts, the missed bytes, the continuation mark and the capture \
        point are not compared. The originator and responder IP addresses are kept but are not \
        features. It needs a training window of at least 7 days.",
    description_ko: "Conn 세션을 프로토콜, 연결 상태, 서비스, 응답 포트와 세션 크기(지속 시간, \
        방향별 바이트와 패킷 수)의 중심점으로 묶는다. 수치 특징은 로그 척도로 비교한다. IP 주소, \
        출발 포트, 시각, L2 바이트 수, 놓친 바이트 수, 이어짐 표시, 캡처 지점은 비교하지 않는다. \
        출발지와 응답지 IP 주소는 남기지만 특징으로 쓰지 않는다. 학습 기간은 7일 이상이어야 \
        한다.",
};

const HTTP_REQUEST_FORMAT: &[&[FixedValue]] = &[
    &column("time", "utf8", 0.0),
    &column("source", "utf8", 0.0),
    &column("orig_addr", "utf8", 0.0),
    &column("orig_port", "enum", 0.0),
    &column("resp_addr", "utf8", 0.0),
    &column("resp_port", "enum", 0.0),
    &column("proto", "enum", 0.0),
    &column("start_time", "utf8", 0.0),
    &log1p_column("duration", "int64", RAW_EVENT_FEATURE_WEIGHT),
    &log1p_column("orig_pkts", "int64", RAW_EVENT_FEATURE_WEIGHT),
    &log1p_column("resp_pkts", "int64", RAW_EVENT_FEATURE_WEIGHT),
    &log1p_column("orig_l2_bytes", "int64", RAW_EVENT_FEATURE_WEIGHT),
    &log1p_column("resp_l2_bytes", "int64", RAW_EVENT_FEATURE_WEIGHT),
    &column("method", "enum", RAW_EVENT_FEATURE_WEIGHT),
    &column("host", "utf8", 0.0),
    &column("uri", "utf8", 0.0),
    &column("referer", "utf8", 0.0),
    &column("version", "utf8", 0.0),
    &column("user_agent", "utf8", 0.0),
    &log1p_column("request_len", "int64", RAW_EVENT_FEATURE_WEIGHT),
    &log1p_column("response_len", "int64", RAW_EVENT_FEATURE_WEIGHT),
    &column("status_code", "enum", RAW_EVENT_FEATURE_WEIGHT),
    &column("status_msg", "utf8", 0.0),
    &column("username", "utf8", 0.0),
    &column("password", "utf8", 0.0),
    &column("cookie", "utf8", 0.0),
    &column("content_encoding", "utf8", 0.0),
    &column("content_type", "enum", RAW_EVENT_FEATURE_WEIGHT),
    &column("cache_control", "utf8", 0.0),
    &column("filenames", "utf8", 0.0),
    &column("mime_types", "utf8", 0.0),
    &column("body", "utf8", 0.0),
    &column("state", "utf8", 0.0),
    &column("request_header_names", "utf8", 0.0),
    &column("accept", "utf8", 0.0),
    &column("connection", "utf8", 0.0),
    &column("accept_encoding", "utf8", 0.0),
    &column("accept_language", "utf8", 0.0),
    &column("pragma", "utf8", 0.0),
    &column("file_sha256", "utf8", 0.0),
    &column("omitted_files", "int64", 0.0),
    &column("input_port", "utf8", 0.0),
    &column("channel_vlan", "utf8", 0.0),
    &column("vlan", "utf8", 0.0),
];

const HTTP_REQUEST_CSV: &[FixedValue] = &centroid_csv(HTTP_REQUEST_FORMAT);

const HTTP_REQUEST: ClusteringModelType = ClusteringModelType {
    id: "http_request",
    version: 3,
    order: 3,
    raw_event_kind: RawEventKind::Http,
    method: ModelMethod::Multidimension,
    approach: ClusteringApproach::Centroid,
    fixed: &raw_event_fixed("http", HTTP_REQUEST_CSV, &[30; 44], RAW_EVENT_CENTROID_EPS),
    operator_values: HTTP_URL_OPERATOR_VALUES,
    detection_models: RAW_EVENT_CENTROID_MODELS,
    rule_likeness: false,
    rule_likeness_default: false,
    ip_columns: &["orig_addr", "resp_addr"],
    source_column: SourceColumn::Ip("orig_addr"),
    description_en: "Groups HTTP requests around centroids of their method, status code, content \
        type and size: request and response lengths, duration, and packets and layer-2 bytes in \
        each direction. The numeric features are compared on a log scale. The host, the URI, the \
        user agent, the other strings, the IP addresses, the ports, the protocol, the time and \
        the number of omitted files are not compared. The client and server IP addresses are kept \
        but are not features. It needs a training window of at least 7 days.",
    description_ko: "HTTP 요청을 메서드, 상태 코드, 콘텐츠 유형과 크기(요청·응답 길이, 지속 시간, \
        방향별 패킷 수와 L2 바이트 수)의 중심점으로 묶는다. 수치 특징은 로그 척도로 비교한다. \
        host, URI, user agent, 다른 문자열, IP 주소, 포트, 프로토콜, 시각, 빠진 파일 수는 비교하지 \
        않는다. 클라이언트와 서버 IP 주소는 남기지만 특징으로 쓰지 않는다. 학습 기간은 7일 이상이어야 \
        한다.",
};

const DNS_QUERY_FORMAT: &[&[FixedValue]] = &[
    &column("time", "utf8", 0.0),
    &column("source", "utf8", 0.0),
    &column("orig_addr", "utf8", 0.0),
    &column("orig_port", "enum", 0.0),
    &column("resp_addr", "utf8", 0.0),
    &column("resp_port", "enum", 0.0),
    &column("proto", "enum", 0.0),
    &column("start_time", "utf8", 0.0),
    &column("duration", "int64", 0.0),
    &column("orig_pkts", "int64", 0.0),
    &column("resp_pkts", "int64", 0.0),
    &column("orig_l2_bytes", "int64", 0.0),
    &column("resp_l2_bytes", "int64", 0.0),
    &column("query", "utf8", RAW_EVENT_FEATURE_WEIGHT),
    &column("trans_id", "utf8", 0.0),
    &column("rtt", "int64", 0.0),
    &column("qclass", "utf8", 0.0),
    &column("qtype", "utf8", 0.0),
    &column("rcode", "utf8", 0.0),
    &column("aa_flag", "utf8", 0.0),
    &column("tc_flag", "utf8", 0.0),
    &column("rd_flag", "utf8", 0.0),
    &column("ra_flag", "utf8", 0.0),
    &column("ad_flag", "utf8", 0.0),
    &column("cd_flag", "utf8", 0.0),
    &column("answers", "utf8", 0.0),
    &column("authorities", "utf8", 0.0),
    &column("additionals", "utf8", 0.0),
    &column("edns", "utf8", 0.0),
    &column("input_port", "utf8", 0.0),
    &column("channel_vlan", "utf8", 0.0),
    &column("vlan", "utf8", 0.0),
];

const DNS_QUERY_CSV: &[FixedValue] = &prefix_csv(DNS_QUERY_FORMAT, &[13]);

const DNS_QUERY: ClusteringModelType = ClusteringModelType {
    id: "dns_query",
    version: 2,
    order: 4,
    raw_event_kind: RawEventKind::Dns,
    method: ModelMethod::Multidimension,
    approach: ClusteringApproach::Prefix,
    fixed: &raw_event_fixed("dns", DNS_QUERY_CSV, &[30; 32], RAW_EVENT_PREFIX_EPS),
    operator_values: HTTP_URL_OPERATOR_VALUES,
    detection_models: RAW_EVENT_PREFIX_MODELS,
    rule_likeness: false,
    rule_likeness_default: false,
    ip_columns: &["orig_addr", "resp_addr"],
    source_column: SourceColumn::Ip("orig_addr"),
    description_en: "Groups DNS sessions by the shape of the queried name: sessions whose query \
        tokens share the same leading tokens form one cluster. It looks only at the prefix of \
        query; the answers, the other response sections, the flags, the response code and every \
        other column are not compared. The client and server IP addresses are kept but are not \
        features. It needs a training window of at least 7 days.",
    description_ko: "DNS 세션의 질의 이름 모양을 토큰 앞부분으로 묶는다. query 토큰의 앞부분이 \
        같은 세션이 한 클러스터가 된다. query의 앞부분만 보며, 응답과 다른 응답 구역, 플래그, 응답 \
        코드, 다른 컬럼은 비교하지 않는다. 클라이언트와 서버 IP 주소는 남기지만 특징으로 쓰지 \
        않는다. 학습 기간은 7일 이상이어야 한다.",
};

const HTTP_USER_AGENT_FORMAT: &[&[FixedValue]] = &[
    &column("time", "utf8", 0.0),
    &column("source", "utf8", 0.0),
    &column("orig_addr", "utf8", 0.0),
    &column("orig_port", "enum", 0.0),
    &column("resp_addr", "utf8", 0.0),
    &column("resp_port", "enum", 0.0),
    &column("proto", "enum", 0.0),
    &column("start_time", "utf8", 0.0),
    &column("duration", "int64", 0.0),
    &column("orig_pkts", "int64", 0.0),
    &column("resp_pkts", "int64", 0.0),
    &column("orig_l2_bytes", "int64", 0.0),
    &column("resp_l2_bytes", "int64", 0.0),
    &column("method", "enum", 0.0),
    &column("host", "utf8", 0.0),
    &column("uri", "utf8", 0.0),
    &column("referer", "utf8", 0.0),
    &column("version", "utf8", 0.0),
    &column("user_agent", "utf8", RAW_EVENT_FEATURE_WEIGHT),
    &column("request_len", "int64", 0.0),
    &column("response_len", "int64", 0.0),
    &column("status_code", "int64", 0.0),
    &column("status_msg", "utf8", 0.0),
    &column("username", "utf8", 0.0),
    &column("password", "utf8", 0.0),
    &column("cookie", "utf8", 0.0),
    &column("content_encoding", "utf8", 0.0),
    &column("content_type", "utf8", 0.0),
    &column("cache_control", "utf8", 0.0),
    &column("filenames", "utf8", 0.0),
    &column("mime_types", "utf8", 0.0),
    &column("body", "utf8", 0.0),
    &column("state", "utf8", 0.0),
    &column("request_header_names", "utf8", 0.0),
    &column("accept", "utf8", 0.0),
    &column("connection", "utf8", 0.0),
    &column("accept_encoding", "utf8", 0.0),
    &column("accept_language", "utf8", 0.0),
    &column("pragma", "utf8", 0.0),
    &column("file_sha256", "utf8", 0.0),
    &column("omitted_files", "int64", 0.0),
    &column("input_port", "utf8", 0.0),
    &column("channel_vlan", "utf8", 0.0),
    &column("vlan", "utf8", 0.0),
];

const HTTP_USER_AGENT_CSV: &[FixedValue] = &prefix_csv(HTTP_USER_AGENT_FORMAT, &[18]);

const HTTP_USER_AGENT: ClusteringModelType = ClusteringModelType {
    id: "http_user_agent",
    version: 3,
    order: 5,
    raw_event_kind: RawEventKind::Http,
    method: ModelMethod::Multidimension,
    approach: ClusteringApproach::Prefix,
    fixed: &raw_event_fixed("http", HTTP_USER_AGENT_CSV, &[30; 44], RAW_EVENT_PREFIX_EPS),
    operator_values: HTTP_URL_OPERATOR_VALUES,
    detection_models: RAW_EVENT_PREFIX_MODELS,
    rule_likeness: true,
    rule_likeness_default: false,
    ip_columns: &["orig_addr", "resp_addr"],
    source_column: SourceColumn::Ip("orig_addr"),
    description_en: "Groups HTTP requests by the shape of their User-Agent: requests whose \
        user_agent tokens share the same leading tokens form one cluster. It looks only at the \
        prefix of user_agent; the host, the URI, the other headers, the request body and the \
        response are not compared. The client and server IP addresses are kept but are not \
        features. It needs a training window of at least 7 days.",
    description_ko: "HTTP 요청의 User-Agent 모양을 토큰 앞부분으로 묶는다. user_agent 토큰의 \
        앞부분이 같은 요청이 한 클러스터가 된다. user_agent의 앞부분만 보며, host와 URI, 다른 \
        헤더, 요청 본문, 응답은 비교하지 않는다. 클라이언트와 서버 IP 주소는 남기지만 특징으로 \
        쓰지 않는다. 학습 기간은 7일 이상이어야 한다.",
};

const HTTP_URL_PROFILE_FORMAT: &[&[FixedValue]] = &[
    &column("time", "utf8", 0.0),
    &column("source", "utf8", 0.0),
    &column("orig_addr", "utf8", 0.0),
    &column("orig_port", "enum", 0.0),
    &column("resp_addr", "utf8", 0.0),
    &column("resp_port", "enum", 0.0),
    &column("proto", "enum", 0.0),
    &column("start_time", "utf8", 0.0),
    &column("duration", "int64", RAW_EVENT_FEATURE_WEIGHT),
    &column("orig_pkts", "int64", 0.0),
    &column("resp_pkts", "int64", 0.0),
    &column("orig_l2_bytes", "int64", 0.0),
    &column("resp_l2_bytes", "int64", 0.0),
    &column("method", "enum", 0.0),
    &column("host", "utf8", RAW_EVENT_FEATURE_WEIGHT),
    &column("uri", "utf8", RAW_EVENT_FEATURE_WEIGHT),
    &column("referer", "utf8", 0.0),
    &column("version", "utf8", 0.0),
    &column("user_agent", "utf8", 0.0),
    &column("request_len", "int64", RAW_EVENT_FEATURE_WEIGHT),
    &column("response_len", "int64", RAW_EVENT_FEATURE_WEIGHT),
    &column("status_code", "int64", 0.0),
    &column("status_msg", "utf8", 0.0),
    &column("username", "utf8", 0.0),
    &column("password", "utf8", 0.0),
    &column("cookie", "utf8", 0.0),
    &column("content_encoding", "utf8", 0.0),
    &column("content_type", "utf8", 0.0),
    &column("cache_control", "utf8", 0.0),
    &column("filenames", "utf8", 0.0),
    &column("mime_types", "utf8", 0.0),
    &column("body", "utf8", 0.0),
    &column("state", "utf8", 0.0),
    &column("request_header_names", "utf8", 0.0),
    &column("accept", "utf8", 0.0),
    &column("connection", "utf8", 0.0),
    &column("accept_encoding", "utf8", 0.0),
    &column("accept_language", "utf8", 0.0),
    &column("pragma", "utf8", 0.0),
    &column("file_sha256", "utf8", 0.0),
    &column("omitted_files", "int64", 0.0),
    &column("input_port", "utf8", 0.0),
    &column("channel_vlan", "utf8", 0.0),
    &column("vlan", "utf8", 0.0),
];

const HTTP_URL_PROFILE_CSV: &[FixedValue] = &joint_csv(HTTP_URL_PROFILE_FORMAT, &[14, 15]);

const HTTP_URL_PROFILE: ClusteringModelType = ClusteringModelType {
    id: "http_url_profile",
    version: 3,
    order: 8,
    raw_event_kind: RawEventKind::Http,
    method: ModelMethod::Multidimension,
    approach: ClusteringApproach::Joint,
    fixed: &raw_event_fixed("http", HTTP_URL_PROFILE_CSV, &[30; 44], RAW_EVENT_JOINT_EPS),
    operator_values: HTTP_URL_OPERATOR_VALUES,
    detection_models: RAW_EVENT_JOINT_MODELS,
    rule_likeness: false,
    rule_likeness_default: false,
    ip_columns: &["orig_addr", "resp_addr"],
    source_column: SourceColumn::Ip("orig_addr"),
    description_en: "Groups HTTP requests by a joint distance of their host+uri tokens and their \
        request length, response length and duration: requests close in both the host+uri \
        prefix and those numbers form one cluster. Every other column, the headers, the request \
        body and the response content are not compared. The client and server IP addresses are \
        kept but are not features. It needs a training window of at least 7 days.",
    description_ko: "HTTP 요청을 host+uri 토큰과 요청 길이, 응답 길이, 지속 시간을 함께 본 \
        거리로 묶는다. host+uri 앞부분과 그 수치가 모두 가까운 요청이 한 클러스터가 된다. 다른 \
        컬럼과 헤더, 요청 본문, 응답 내용은 비교하지 않는다. 클라이언트와 서버 IP 주소는 \
        남기지만 특징으로 쓰지 않는다. 학습 기간은 7일 이상이어야 한다.",
};

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashSet};

    use bincode::Options;
    use review_protocol::types::raw_event;
    use serde::de::{self, Deserializer, Visitor};

    use super::*;

    const SNAPSHOT: &str = include_str!("../data/csv-column-snapshot.json");

    /// The `http` columns in Giganto 0.46.0 (giganto-client 0.44.0).
    const HTTP_COLUMNS: [&str; 44] = [
        "time",
        "source",
        "orig_addr",
        "orig_port",
        "resp_addr",
        "resp_port",
        "proto",
        "start_time",
        "duration",
        "orig_pkts",
        "resp_pkts",
        "orig_l2_bytes",
        "resp_l2_bytes",
        "method",
        "host",
        "uri",
        "referer",
        "version",
        "user_agent",
        "request_len",
        "response_len",
        "status_code",
        "status_msg",
        "username",
        "password",
        "cookie",
        "content_encoding",
        "content_type",
        "cache_control",
        "filenames",
        "mime_types",
        "body",
        "state",
        "request_header_names",
        "accept",
        "connection",
        "accept_encoding",
        "accept_language",
        "pragma",
        "file_sha256",
        "omitted_files",
        "input_port",
        "channel_vlan",
        "vlan",
    ];

    const HTTP_URL_DATA_TYPES: [&str; 44] = [
        "utf8", "utf8", "utf8", "enum", "utf8", "enum", "enum", "utf8", "int64", "int64", "int64",
        "int64", "int64", "enum", "utf8", "utf8", "utf8", "utf8", "utf8", "int64", "int64",
        "int64", "utf8", "utf8", "utf8", "utf8", "utf8", "utf8", "utf8", "utf8", "utf8", "utf8",
        "utf8", "utf8", "utf8", "utf8", "utf8", "utf8", "utf8", "utf8", "int64", "utf8", "utf8",
        "utf8",
    ];

    /// The `dns` columns in Giganto 0.46.0 (giganto-client 0.44.0).
    const DNS_COLUMNS: [&str; 32] = [
        "time",
        "source",
        "orig_addr",
        "orig_port",
        "resp_addr",
        "resp_port",
        "proto",
        "start_time",
        "duration",
        "orig_pkts",
        "resp_pkts",
        "orig_l2_bytes",
        "resp_l2_bytes",
        "query",
        "trans_id",
        "rtt",
        "qclass",
        "qtype",
        "rcode",
        "aa_flag",
        "tc_flag",
        "rd_flag",
        "ra_flag",
        "ad_flag",
        "cd_flag",
        "answers",
        "authorities",
        "additionals",
        "edns",
        "input_port",
        "channel_vlan",
        "vlan",
    ];

    /// The `conn` columns in Giganto 0.46.0 (giganto-client 0.44.0).
    const CONN_COLUMNS: [&str; 23] = [
        "time",
        "source",
        "orig_addr",
        "orig_port",
        "resp_addr",
        "resp_port",
        "proto",
        "conn_state",
        "start_time",
        "duration",
        "service",
        "orig_bytes",
        "resp_bytes",
        "orig_pkts",
        "resp_pkts",
        "orig_l2_bytes",
        "resp_l2_bytes",
        "continued",
        "orig_missed_bytes",
        "resp_missed_bytes",
        "input_port",
        "channel_vlan",
        "vlan",
    ];

    /// The `tls` columns in Giganto 0.46.0 (giganto-client 0.44.0).
    const TLS_COLUMNS: [&str; 38] = [
        "time",
        "source",
        "orig_addr",
        "orig_port",
        "resp_addr",
        "resp_port",
        "proto",
        "start_time",
        "duration",
        "orig_pkts",
        "resp_pkts",
        "orig_l2_bytes",
        "resp_l2_bytes",
        "server_name",
        "alpn_protocol",
        "ja3",
        "version",
        "client_cipher_suites",
        "client_extensions",
        "cipher",
        "extensions",
        "ja3s",
        "serial",
        "subject_country",
        "subject_org_name",
        "subject_common_name",
        "validity_not_before",
        "validity_not_after",
        "subject_alt_name",
        "issuer_country",
        "issuer_org_name",
        "issuer_org_unit_name",
        "issuer_common_name",
        "last_alert",
        "ja4",
        "input_port",
        "channel_vlan",
        "vlan",
    ];

    fn table_value<'a>(table: &'a [FixedValue], key: &str) -> &'a DefinitionValue {
        let found: Vec<_> = table.iter().filter(|f| f.key == key).collect();
        assert_eq!(found.len(), 1, "{key} is not in the table exactly once");
        &found[0].value
    }

    fn csv(t: &ClusteringModelType) -> &'static [FixedValue] {
        match t.fixed_value("csv") {
            Some(DefinitionValue::Table(csv)) => csv,
            other => panic!("[csv] of {} is {other:?}", t.id),
        }
    }

    fn format(t: &ClusteringModelType) -> &'static [&'static [FixedValue]] {
        match table_value(csv(t), "format") {
            DefinitionValue::TableList(format) => format,
            other => panic!("format of {} is {other:?}", t.id),
        }
    }

    fn integer_list(table: &[FixedValue], key: &str) -> &'static [i64] {
        match table_value(table, key) {
            DefinitionValue::IntegerList(list) => list,
            other => panic!("{key} is {other:?}"),
        }
    }

    fn string(table: &[FixedValue], key: &str) -> &'static str {
        match table_value(table, key) {
            DefinitionValue::String(s) => s,
            other => panic!("{key} is {other:?}"),
        }
    }

    fn float(table: &[FixedValue], key: &str) -> f64 {
        match table_value(table, key) {
            DefinitionValue::Float(f) => *f,
            other => panic!("{key} is {other:?}"),
        }
    }

    fn column_names(t: &ClusteringModelType) -> Vec<&'static str> {
        format(t).iter().map(|c| string(c, "name")).collect()
    }

    fn snapshot() -> serde_json::Value {
        serde_json::from_str(SNAPSHOT).unwrap()
    }

    #[test]
    fn catalog_holds_nine_recipes_in_order() {
        let types = clustering_model_types();
        assert_eq!(
            types.iter().map(|t| (t.id, t.order)).collect::<Vec<_>>(),
            [
                ("http_url", 0),
                ("tls_sni", 1),
                ("conn_shape", 2),
                ("http_request", 3),
                ("dns_query", 4),
                ("http_user_agent", 5),
                ("process_command_line_windows", 6),
                ("process_command_line_linux", 7),
                ("http_url_profile", 8),
            ]
        );
        let t = &types[0];
        assert_eq!(t.id, "http_url");
        assert_eq!(t.version, 4);
        assert_eq!(t.order, 0);
        assert_eq!(t.raw_event_kind, RawEventKind::Http);
        assert_eq!(t.method, ModelMethod::Multidimension);
        assert_eq!(t.approach, ClusteringApproach::Prefix);
        assert_eq!(
            t.detection_models,
            [
                DetectionModel::LabelDbMatch,
                DetectionModel::FarOutlier,
                DetectionModel::RepeatedOutlier,
                DetectionModel::SourceConcentratedOutlier,
                DetectionModel::ClusterNovelty,
                DetectionModel::ClusterInflowSurge,
            ]
        );
        assert_eq!(t.ip_columns, ["orig_addr", "resp_addr"]);
        assert_eq!(t.source_column, SourceColumn::Ip("orig_addr"));
        assert!(t.description_en.contains("host+uri"));
        assert!(
            t.description_ko
                .contains("HTTP 요청의 host+uri 모양을 토큰 앞부분으로 묶는다")
        );
        assert!(t.description_en.contains("7 days"));
        assert!(t.description_ko.contains("7일"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn http_url_fixed_values() {
        let t = clustering_model_type("http_url").unwrap();
        let keys: Vec<_> = t.fixed.iter().map(|f| f.key).collect();
        assert_eq!(
            keys,
            [
                "raw_event_kind",
                "method",
                "csv",
                "numbers_of_top_n",
                "precision",
                "min_token_length",
                "max_data_len",
                "long_pattern_len",
                "algorithm",
                "eps",
            ]
        );
        assert_eq!(
            t.fixed_value("raw_event_kind"),
            Some(&DefinitionValue::String("http"))
        );
        assert_eq!(
            t.fixed_value("method"),
            Some(&DefinitionValue::String("multidimension"))
        );
        assert_eq!(
            t.fixed_value("numbers_of_top_n"),
            Some(&DefinitionValue::IntegerList(&[30; 44]))
        );
        for (key, value) in [
            ("precision", 2),
            ("min_token_length", 2),
            ("max_data_len", 30),
            ("long_pattern_len", 16000),
        ] {
            assert_eq!(
                t.fixed_value(key),
                Some(&DefinitionValue::Integer(value)),
                "{key}"
            );
        }
        assert_eq!(
            t.fixed_value("algorithm"),
            Some(&DefinitionValue::String("dbscan"))
        );
        let eps = t.fixed_value("eps").unwrap();
        assert_eq!(eps, &DefinitionValue::Float(5.0));
        assert_eq!(eps.value_type(), DefinitionValueType::Float);
        assert_eq!(t.fixed_value("max_token_length"), None);

        let csv = csv(t);
        let keys: Vec<_> = csv.iter().map(|f| f.key).collect();
        assert_eq!(
            keys,
            [
                "reader",
                "format",
                "prefix_columns",
                "slot_sizes",
                "time_column",
                "count_columns",
            ]
        );
        assert_eq!(
            table_value(csv, "reader"),
            &DefinitionValue::Table(&[
                FixedValue {
                    key: "delimiter",
                    value: DefinitionValue::Integer(9),
                },
                FixedValue {
                    key: "quote",
                    value: DefinitionValue::Integer(0),
                },
            ])
        );
        assert_eq!(integer_list(csv, "prefix_columns"), [14, 15]);
        assert_eq!(integer_list(csv, "slot_sizes"), [60]);
        assert_eq!(
            table_value(csv, "time_column"),
            &DefinitionValue::Integer(0)
        );
        assert_eq!(integer_list(csv, "count_columns"), [0]);

        let format = format(t);
        assert_eq!(format.len(), 44);
        for (i, column) in format.iter().enumerate() {
            let keys: Vec<_> = column.iter().map(|f| f.key).collect();
            assert_eq!(keys, ["name", "data_type", "weight"]);
            assert_eq!(string(column, "name"), HTTP_COLUMNS[i]);
            assert_eq!(string(column, "data_type"), HTTP_URL_DATA_TYPES[i]);
            let expected_weight = match HTTP_COLUMNS[i] {
                "host" => 1.0,
                "uri" => 2_147_483_647.0,
                _ => 0.0,
            };
            assert_eq!(
                float(column, "weight").to_bits(),
                f64::to_bits(expected_weight),
                "{}",
                HTTP_COLUMNS[i]
            );
        }
    }

    #[test]
    fn http_url_operator_values() {
        let t = clustering_model_type("http_url").unwrap();
        let min = SignedDuration::from_hours(168);
        let expected = [
            TypeOperatorValue {
                name: "sources",
                value_type: DefinitionValueType::StringList,
                range: Some(DefinitionValueRange::NonEmpty),
                default: None,
                optional: false,
            },
            TypeOperatorValue {
                name: "window_start",
                value_type: DefinitionValueType::Timestamp,
                range: Some(DefinitionValueRange::Window { min }),
                default: None,
                optional: false,
            },
            TypeOperatorValue {
                name: "window_end",
                value_type: DefinitionValueType::Timestamp,
                range: Some(DefinitionValueRange::Window { min }),
                default: None,
                optional: false,
            },
            TypeOperatorValue {
                name: "batch_size",
                value_type: DefinitionValueType::Integer,
                range: Some(DefinitionValueRange::Integer {
                    min: 10_000,
                    max: 1_000_000,
                }),
                default: Some(DefinitionValue::Integer(1_000_000)),
                optional: false,
            },
            TypeOperatorValue {
                name: "max_event_id_num",
                value_type: DefinitionValueType::Integer,
                range: Some(DefinitionValueRange::Integer { min: 1, max: 100 }),
                default: Some(DefinitionValue::Integer(50)),
                optional: false,
            },
            TypeOperatorValue {
                name: "suspicious_tokens",
                value_type: DefinitionValueType::String,
                range: None,
                default: None,
                optional: true,
            },
            TypeOperatorValue {
                name: "data_store",
                value_type: DefinitionValueType::Table,
                range: None,
                default: None,
                optional: false,
            },
        ];
        assert_eq!(t.operator_values, expected);
        assert_eq!(
            t.operator_value("batch_size").map(|v| v.default),
            Some(Some(DefinitionValue::Integer(1_000_000)))
        );
        assert_eq!(t.operator_value("eps"), None);
        // No operator value is also a fixed value.
        for value in t.operator_values {
            assert_eq!(t.fixed_value(value.name), None, "{}", value.name);
        }
    }

    #[test]
    // Keep the complete contract scenario together.
    #[allow(clippy::too_many_lines)]
    fn process_command_line_recipes() {
        let snapshot = snapshot();
        let columns: Vec<String> =
            serde_json::from_value(snapshot["kinds"]["process_create"].clone()).unwrap();
        for (id, os, order) in [
            ("process_command_line_windows", "windows", 6),
            ("process_command_line_linux", "linux", 7),
        ] {
            let t = clustering_model_type(id).unwrap();
            assert_eq!((t.version, t.order), (2, order));
            assert_eq!(t.raw_event_kind, RawEventKind::ProcessCreate);
            assert_eq!(t.method, ModelMethod::Multidimension);
            assert_eq!(t.approach, ClusteringApproach::Prefix);
            assert_eq!(
                t.detection_models,
                [
                    DetectionModel::FarOutlier,
                    DetectionModel::RepeatedOutlier,
                    DetectionModel::SourceConcentratedOutlier,
                    DetectionModel::ClusterNovelty,
                    DetectionModel::ClusterInflowSurge,
                ]
            );
            assert_eq!(t.ip_columns, ["ips", "default_route_ip"]);
            assert_eq!(t.source_column, SourceColumn::Endpoint("endpoint_id"));
            assert_eq!(
                t.fixed.iter().map(|f| f.key).collect::<Vec<_>>(),
                [
                    "raw_event_kind",
                    "method",
                    "os_family",
                    "csv",
                    "numbers_of_top_n",
                    "precision",
                    "min_token_length",
                    "max_data_len",
                    "long_pattern_len",
                    "algorithm",
                    "eps",
                ]
            );
            assert_eq!(
                t.fixed_value("raw_event_kind"),
                Some(&DefinitionValue::String("process_create"))
            );
            assert_eq!(
                t.fixed_value("method"),
                Some(&DefinitionValue::String("multidimension"))
            );
            assert_eq!(
                t.fixed_value("os_family"),
                Some(&DefinitionValue::String(os))
            );
            assert_eq!(
                t.fixed_value("numbers_of_top_n"),
                Some(&DefinitionValue::IntegerList(&[30; 41]))
            );
            for (key, value) in [
                ("precision", 2),
                ("min_token_length", 2),
                ("max_data_len", 256),
                ("long_pattern_len", 16000),
            ] {
                assert_eq!(t.fixed_value(key), Some(&DefinitionValue::Integer(value)));
            }
            assert_eq!(
                t.fixed_value("algorithm"),
                Some(&DefinitionValue::String("dbscan"))
            );
            assert_eq!(t.fixed_value("eps"), Some(&DefinitionValue::Float(5.0)));
            let csv = csv(t);
            assert_eq!(
                csv.iter().map(|v| v.key).collect::<Vec<_>>(),
                [
                    "reader",
                    "format",
                    "prefix_columns",
                    "slot_sizes",
                    "time_column",
                    "count_columns"
                ]
            );
            assert_eq!(
                table_value(csv, "reader"),
                table_value(HTTP_URL_CSV, "reader")
            );
            assert_eq!(integer_list(csv, "prefix_columns"), [12]);
            assert_eq!(integer_list(csv, "slot_sizes"), [60]);
            assert_eq!(integer_list(csv, "count_columns"), [0]);
            assert_eq!(
                table_value(csv, "time_column"),
                &DefinitionValue::Integer(0)
            );
            assert_eq!(column_names(t), columns);
            for c in format(t) {
                let name = string(c, "name");
                let int = [
                    "process_id",
                    "logon_id",
                    "terminal_session_id",
                    "parent_process_id",
                ]
                .contains(&name);
                assert_eq!(string(c, "data_type"), if int { "int64" } else { "utf8" });
                assert_eq!(
                    float(c, "weight").to_bits(),
                    if name == "command_line" { 1.0_f64 } else { 0.0 }.to_bits()
                );
            }
            assert_eq!(
                t.operator_values.first(),
                Some(&TypeOperatorValue {
                    name: "endpoint_scope",
                    value_type: DefinitionValueType::EndpointScope,
                    range: None,
                    default: Some(DefinitionValue::String("all")),
                    optional: false,
                })
            );
            assert_eq!(
                t.operator_values.get(1..),
                HTTP_URL_OPERATOR_VALUES.get(1..)
            );
            for phrase in [
                "Sysmon",
                "CommandLine",
                "256",
                "7 days",
                "extended",
                "Executable",
                "parents",
                "users",
                "hashes",
                "fragment",
                "Endpoint ids and IPs",
            ] {
                assert!(t.description_en.contains(phrase), "{phrase}");
            }
            for phrase in [
                "Sysmon",
                "CommandLine",
                "256바이트",
                "7일",
                "확장 수집",
                "실행 파일 경로",
                "부모",
                "사용자",
                "해시",
                "변수 이름",
                "엔드포인트",
                "IP",
            ] {
                assert!(t.description_ko.contains(phrase), "{phrase}");
            }
        }
    }

    #[test]
    // Keep the complete contract of the six types together.
    #[allow(clippy::too_many_lines)]
    fn raw_event_types_match_the_contract() {
        // The id, the kind and its name, the order, the approach, the
        // weighted columns, the prefix columns and the detection models.
        type Row<'a> = (
            &'a str,
            RawEventKind,
            &'a str,
            u32,
            ClusteringApproach,
            &'a [&'a str],
            &'a [i64],
            &'a [DetectionModel],
        );
        let snapshot = snapshot();
        let prefix_models = [
            DetectionModel::FarOutlier,
            DetectionModel::RepeatedOutlier,
            DetectionModel::SourceConcentratedOutlier,
            DetectionModel::ClusterNovelty,
            DetectionModel::ClusterInflowSurge,
        ];
        let joint_models = [
            DetectionModel::FarOutlier,
            DetectionModel::SourceConcentratedOutlier,
            DetectionModel::ClusterInflowSurge,
        ];
        let centroid_models = [
            DetectionModel::FarOutlier,
            DetectionModel::SourceConcentratedOutlier,
            DetectionModel::ClusterNovelty,
            DetectionModel::ClusterInflowSurge,
            DetectionModel::EmergingPattern,
        ];
        let conn_shape_log1p = [
            "duration",
            "orig_bytes",
            "resp_bytes",
            "orig_pkts",
            "resp_pkts",
        ];
        let http_request_log1p = [
            "duration",
            "orig_pkts",
            "resp_pkts",
            "orig_l2_bytes",
            "resp_l2_bytes",
            "request_len",
            "response_len",
        ];
        let types: [Row; 6] = [
            (
                "tls_sni",
                RawEventKind::Tls,
                "tls",
                1,
                ClusteringApproach::Prefix,
                &["server_name"],
                &[13],
                &prefix_models,
            ),
            (
                "conn_shape",
                RawEventKind::Conn,
                "conn",
                2,
                ClusteringApproach::Centroid,
                &[
                    "resp_port",
                    "proto",
                    "conn_state",
                    "duration",
                    "service",
                    "orig_bytes",
                    "resp_bytes",
                    "orig_pkts",
                    "resp_pkts",
                ],
                &[],
                &centroid_models,
            ),
            (
                "http_request",
                RawEventKind::Http,
                "http",
                3,
                ClusteringApproach::Centroid,
                &[
                    "duration",
                    "orig_pkts",
                    "resp_pkts",
                    "orig_l2_bytes",
                    "resp_l2_bytes",
                    "method",
                    "request_len",
                    "response_len",
                    "status_code",
                    "content_type",
                ],
                &[],
                &centroid_models,
            ),
            (
                "dns_query",
                RawEventKind::Dns,
                "dns",
                4,
                ClusteringApproach::Prefix,
                &["query"],
                &[13],
                &prefix_models,
            ),
            (
                "http_user_agent",
                RawEventKind::Http,
                "http",
                5,
                ClusteringApproach::Prefix,
                &["user_agent"],
                &[18],
                &prefix_models,
            ),
            (
                "http_url_profile",
                RawEventKind::Http,
                "http",
                8,
                ClusteringApproach::Joint,
                &["duration", "host", "uri", "request_len", "response_len"],
                &[14, 15],
                &joint_models,
            ),
        ];
        for (id, kind, kind_name, order, approach, weighted, prefix_columns, models) in types {
            let t = clustering_model_type(id).unwrap();
            let joint = approach == ClusteringApproach::Joint;
            let centroid = approach == ClusteringApproach::Centroid;
            let log1p: &[&str] = match id {
                "conn_shape" => &conn_shape_log1p,
                "http_request" => &http_request_log1p,
                _ => &[],
            };
            let version = if kind == RawEventKind::Http { 3 } else { 2 };
            assert_eq!((t.version, t.order), (version, order), "{id}");
            assert_eq!(t.raw_event_kind, kind, "{id}");
            assert_eq!(t.method, ModelMethod::Multidimension, "{id}");
            assert_eq!(t.approach, approach, "{id}");
            assert_eq!(t.detection_models, models, "{id}");
            assert_eq!(t.ip_columns, ["orig_addr", "resp_addr"], "{id}");
            assert_eq!(t.source_column, SourceColumn::Ip("orig_addr"), "{id}");
            assert_eq!(t.operator_values, HTTP_URL_OPERATOR_VALUES, "{id}");

            assert_eq!(
                t.fixed.iter().map(|f| f.key).collect::<Vec<_>>(),
                [
                    "raw_event_kind",
                    "method",
                    "csv",
                    "numbers_of_top_n",
                    "precision",
                    "min_token_length",
                    "max_data_len",
                    "long_pattern_len",
                    "algorithm",
                    "eps",
                ],
                "{id}"
            );
            assert_eq!(string(t.fixed, "raw_event_kind"), kind_name, "{id}");
            assert_eq!(string(t.fixed, "method"), "multidimension", "{id}");
            for (key, value) in [
                ("precision", 2),
                ("min_token_length", 2),
                ("max_data_len", 30),
                ("long_pattern_len", 16000),
            ] {
                assert_eq!(
                    t.fixed_value(key),
                    Some(&DefinitionValue::Integer(value)),
                    "{id} {key}"
                );
            }
            assert_eq!(string(t.fixed, "algorithm"), "dbscan", "{id}");
            assert_eq!(
                t.fixed_value("eps"),
                Some(&DefinitionValue::Float(match approach {
                    ClusteringApproach::Prefix => 5.0,
                    ClusteringApproach::Centroid => 1.0,
                    ClusteringApproach::Joint => 0.4,
                })),
                "{id}"
            );

            let csv = csv(t);
            let mut parts = vec![
                "reader",
                "format",
                "prefix_columns",
                "slot_sizes",
                "time_column",
                "count_columns",
            ];
            if centroid {
                parts.retain(|p| *p != "prefix_columns");
            }
            if joint {
                parts.push("mixed_distance");
            }
            assert_eq!(csv.iter().map(|f| f.key).collect::<Vec<_>>(), parts, "{id}");
            assert_eq!(
                table_value(csv, "reader"),
                table_value(HTTP_URL_CSV, "reader"),
                "{id}"
            );
            if !centroid {
                assert_eq!(integer_list(csv, "prefix_columns"), prefix_columns, "{id}");
            }
            assert_eq!(integer_list(csv, "slot_sizes"), [60], "{id}");
            assert_eq!(
                table_value(csv, "time_column"),
                &DefinitionValue::Integer(0),
                "{id}"
            );
            assert_eq!(integer_list(csv, "count_columns"), [0], "{id}");
            if joint {
                assert_eq!(
                    table_value(csv, "mixed_distance"),
                    &DefinitionValue::Table(&[FixedValue {
                        key: "prefix_distance_cap",
                        value: DefinitionValue::Integer(8),
                    }]),
                    "{id}"
                );
            }

            let columns: Vec<String> =
                serde_json::from_value(snapshot["kinds"][kind_name].clone()).unwrap();
            let names = column_names(t);
            assert_eq!(names, columns, "{id}");
            assert_eq!(
                integer_list(t.fixed, "numbers_of_top_n"),
                vec![30; names.len()].as_slice(),
                "{id}"
            );
            for (i, c) in format(t).iter().enumerate() {
                let name = string(c, "name");
                let mut keys = vec!["name", "data_type", "weight"];
                if log1p.contains(&name) {
                    keys.push("transform");
                    assert_eq!(string(c, "transform"), "log1p", "{id} {name}");
                }
                assert_eq!(
                    c.iter().map(|f| f.key).collect::<Vec<_>>(),
                    keys,
                    "{id} {name}"
                );
                let data_type = match (kind, name) {
                    (RawEventKind::Http, "status_code" | "content_type")
                        if id == "http_request" =>
                    {
                        "enum"
                    }
                    (RawEventKind::Http, _) => HTTP_URL_DATA_TYPES[i],
                    (_, "orig_port" | "resp_port" | "proto" | "conn_state" | "service") => "enum",
                    (
                        _,
                        "duration" | "orig_bytes" | "resp_bytes" | "orig_pkts" | "resp_pkts"
                        | "orig_l2_bytes" | "resp_l2_bytes" | "orig_missed_bytes"
                        | "resp_missed_bytes" | "rtt",
                    ) => "int64",
                    _ => "utf8",
                };
                assert_eq!(string(c, "data_type"), data_type, "{id} {name}");
                let weight = if weighted.contains(&name) {
                    1.0_f64
                } else {
                    0.0
                };
                assert_eq!(
                    float(c, "weight").to_bits(),
                    weight.to_bits(),
                    "{id} {name}"
                );
            }
            let prefix_names: Vec<_> = prefix_columns
                .iter()
                .map(|i| names[usize::try_from(*i).unwrap()])
                .collect();
            let expected_prefix: &[&str] = match id {
                "tls_sni" => &["server_name"],
                "dns_query" => &["query"],
                "http_user_agent" => &["user_agent"],
                "conn_shape" | "http_request" => &[],
                _ => &["host", "uri"],
            };
            assert_eq!(prefix_names, expected_prefix, "{id}");

            for phrase in ["7 days", "IP addresses are kept but are not features"] {
                assert!(t.description_en.contains(phrase), "{id}: {phrase}");
            }
            for phrase in ["7일", "IP 주소는 남기지만 특징으로 쓰지 않는다"] {
                assert!(t.description_ko.contains(phrase), "{id}: {phrase}");
            }
            assert!(t.description_en.contains("not compared"), "{id}");
            assert!(t.description_ko.contains("비교하지 않는다"), "{id}");
            assert_eq!(
                t.description_en.contains("compared on a log scale"),
                centroid,
                "{id}"
            );
            assert_eq!(
                t.description_ko.contains("로그 척도로 비교한다"),
                centroid,
                "{id}"
            );
            assert_eq!(
                t.description_en.contains("without SNI"),
                id == "tls_sni",
                "{id}"
            );
            assert_eq!(
                t.description_ko
                    .contains("SNI가 없는 세션은 한 클러스터가 된다"),
                id == "tls_sni",
                "{id}"
            );
        }
    }

    #[test]
    fn dns_query_descriptions_are_the_contract() {
        let t = clustering_model_type("dns_query").unwrap();
        assert_eq!(
            t.description_en,
            "Groups DNS sessions by the shape of the queried name: sessions whose query tokens \
             share the same leading tokens form one cluster. It looks only at the prefix of \
             query; the answers, the other response sections, the flags, the response code and \
             every other column are not compared. The client and server IP addresses are kept but \
             are not features. It needs a training window of at least 7 days."
        );
        assert_eq!(
            t.description_ko,
            "DNS 세션의 질의 이름 모양을 토큰 앞부분으로 묶는다. query 토큰의 앞부분이 같은 \
             세션이 한 클러스터가 된다. query의 앞부분만 보며, 응답과 다른 응답 구역, 플래그, \
             응답 코드, 다른 컬럼은 비교하지 않는다. 클라이언트와 서버 IP 주소는 남기지만 \
             특징으로 쓰지 않는다. 학습 기간은 7일 이상이어야 한다."
        );
    }

    #[test]
    fn centroid_descriptions_are_the_contract() {
        let t = clustering_model_type("conn_shape").unwrap();
        assert_eq!(
            t.description_en,
            "Groups Conn sessions around centroids of their protocol, connection state, service, \
             responder port and size: duration, bytes and packets in each direction. The numeric \
             features are compared on a log scale. The IP addresses, the originator port, the \
             time, the layer-2 byte counts, the missed bytes, the continuation mark and the \
             capture point are not compared. The originator and responder IP addresses are kept \
             but are not features. It needs a training window of at least 7 days."
        );
        assert_eq!(
            t.description_ko,
            "Conn 세션을 프로토콜, 연결 상태, 서비스, 응답 포트와 세션 크기(지속 시간, 방향별 \
             바이트와 패킷 수)의 중심점으로 묶는다. 수치 특징은 로그 척도로 비교한다. IP 주소, \
             출발 포트, 시각, L2 바이트 수, 놓친 바이트 수, 이어짐 표시, 캡처 지점은 비교하지 \
             않는다. 출발지와 응답지 IP 주소는 남기지만 특징으로 쓰지 않는다. 학습 기간은 7일 \
             이상이어야 한다."
        );
        let t = clustering_model_type("http_request").unwrap();
        assert_eq!(
            t.description_en,
            "Groups HTTP requests around centroids of their method, status code, content type and \
             size: request and response lengths, duration, and packets and layer-2 bytes in each \
             direction. The numeric features are compared on a log scale. The host, the URI, the \
             user agent, the other strings, the IP addresses, the ports, the protocol, the time \
             and the number of omitted files are not compared. The client and server IP addresses \
             are kept but are not features. It needs a training window of at least 7 days."
        );
        assert_eq!(
            t.description_ko,
            "HTTP 요청을 메서드, 상태 코드, 콘텐츠 유형과 크기(요청·응답 길이, 지속 시간, 방향별 \
             패킷 수와 L2 바이트 수)의 중심점으로 묶는다. 수치 특징은 로그 척도로 비교한다. \
             host, URI, user agent, 다른 문자열, IP 주소, 포트, 프로토콜, 시각, 빠진 파일 수는 \
             비교하지 않는다. 클라이언트와 서버 IP 주소는 남기지만 특징으로 쓰지 않는다. 학습 기간은 7일 \
             이상이어야 한다."
        );
    }

    #[test]
    fn each_approach_agrees_with_its_csv() {
        for t in clustering_model_types() {
            let csv = csv(t);
            let prefix_columns = csv.iter().any(|f| f.key == "prefix_columns");
            let mixed_distance = csv.iter().any(|f| f.key == "mixed_distance");
            let expected = match t.approach {
                ClusteringApproach::Prefix => (true, false),
                ClusteringApproach::Joint => (true, true),
                ClusteringApproach::Centroid => (false, false),
            };
            assert_eq!((prefix_columns, mixed_distance), expected, "{}", t.id);
        }
    }

    #[test]
    fn only_http_url_profile_takes_the_joint_approach() {
        for t in clustering_model_types() {
            assert_eq!(
                t.approach == ClusteringApproach::Joint,
                t.id == "http_url_profile",
                "{}",
                t.id
            );
            let mixed_distance = csv(t).iter().any(|f| f.key == "mixed_distance");
            assert_eq!(
                mixed_distance,
                t.approach == ClusteringApproach::Joint,
                "{}",
                t.id
            );
            if mixed_distance {
                for model in [
                    DetectionModel::ClusterNovelty,
                    DetectionModel::RepeatedOutlier,
                ] {
                    assert!(!t.detection_models.contains(&model), "{}: {model:?}", t.id);
                }
            }
        }
    }

    /// Returns the name of every column of the `[csv]` `csv` whose
    /// `transform` or weight breaks the contract: a transform with a value
    /// other than `"log1p"`, on a column that is not `int64` or `float64`,
    /// on a column whose weight is not 1, or in a `[csv]` with
    /// `mixed_distance`; or an `enum` column whose weight is neither 0 nor 1.
    fn column_transform_faults(csv: &[FixedValue]) -> Vec<&'static str> {
        let mixed_distance = csv.iter().any(|f| f.key == "mixed_distance");
        let DefinitionValue::TableList(format) = table_value(csv, "format") else {
            panic!("format is not a list of tables");
        };
        let weight = |c: &[FixedValue]| match c.iter().find(|f| f.key == "weight") {
            Some(FixedValue {
                value: DefinitionValue::Float(w),
                ..
            }) => Some(w.to_bits()),
            _ => None,
        };
        format
            .iter()
            .filter(|c| {
                let transform_fault = c.iter().find(|f| f.key == "transform").is_some_and(|t| {
                    t.value != DefinitionValue::String("log1p")
                        || !["int64", "float64"].contains(&string(c, "data_type"))
                        || weight(c) != Some(1.0_f64.to_bits())
                        || mixed_distance
                });
                let enum_fault = string(c, "data_type") == "enum"
                    && ![Some(0.0_f64.to_bits()), Some(1.0_f64.to_bits())].contains(&weight(c));
                transform_fault || enum_fault
            })
            .map(|c| string(c, "name"))
            .collect()
    }

    #[test]
    fn column_transforms_are_numeric_and_absent_with_mixed_distance() {
        // Valid columns and one of every kind of fault, so the check over
        // the catalog below is shown not to be vacuous.
        const MIXED_DISTANCE: FixedValue = FixedValue {
            key: "mixed_distance",
            value: DefinitionValue::Table(&[FixedValue {
                key: "prefix_distance_cap",
                value: DefinitionValue::Integer(8),
            }]),
        };
        const FORMAT: &[&[FixedValue]] = &[
            &column("host", "utf8", 1.0),
            &log1p_column("request_len", "int64", 1.0),
            &log1p_column("ratio", "float64", 1.0),
            &log1p_column("uri", "utf8", 1.0),
            &log1p_column("response_len", "int64", 0.0),
            &column("method", "enum", 1.0),
            &column("status_code", "enum", 2.0),
            &[
                FixedValue {
                    key: "name",
                    value: DefinitionValue::String("duration"),
                },
                FixedValue {
                    key: "data_type",
                    value: DefinitionValue::String("int64"),
                },
                FixedValue {
                    key: "weight",
                    value: DefinitionValue::Float(1.0),
                },
                FixedValue {
                    key: "transform",
                    value: DefinitionValue::String("log"),
                },
            ],
        ];
        const PREFIX: &[FixedValue] = &[FixedValue {
            key: "format",
            value: DefinitionValue::TableList(FORMAT),
        }];
        const JOINT: &[FixedValue] = &[
            FixedValue {
                key: "format",
                value: DefinitionValue::TableList(FORMAT),
            },
            MIXED_DISTANCE,
        ];
        for t in clustering_model_types() {
            assert!(column_transform_faults(csv(t)).is_empty(), "{}", t.id);
        }
        assert!(
            clustering_model_types()
                .iter()
                .flat_map(|t| format(t).iter())
                .any(|c| c.iter().any(|f| f.key == "transform")),
            "no catalog column has a transform"
        );

        assert_eq!(
            column_transform_faults(PREFIX),
            ["uri", "response_len", "status_code", "duration"]
        );
        assert_eq!(
            column_transform_faults(JOINT),
            [
                "request_len",
                "ratio",
                "uri",
                "response_len",
                "status_code",
                "duration"
            ]
        );
    }

    #[test]
    fn raw_event_builders_lay_out_the_values_as_http_url() {
        // Called at run time: in a `const` item they would run only in the
        // compiler.
        let prefix = prefix_csv(HTTP_URL_FORMAT, &[14, 15]);
        assert_eq!(prefix.as_slice(), HTTP_URL_CSV);

        let joint = joint_csv(HTTP_URL_FORMAT, &[14, 15]);
        let (mixed_distance, rest) = joint.split_last().expect("joint_csv returns seven parts");
        assert_eq!(rest, HTTP_URL_CSV);
        assert_eq!(
            *mixed_distance,
            FixedValue {
                key: "mixed_distance",
                value: DefinitionValue::Table(&[FixedValue {
                    key: "prefix_distance_cap",
                    value: DefinitionValue::Integer(8),
                }]),
            }
        );

        let centroid = centroid_csv(HTTP_URL_FORMAT);
        let without_prefix_columns: Vec<_> = HTTP_URL_CSV
            .iter()
            .filter(|f| f.key != "prefix_columns")
            .copied()
            .collect();
        assert_eq!(centroid.as_slice(), without_prefix_columns);

        let fixed = raw_event_fixed("http", HTTP_URL_CSV, &[30; 44], RAW_EVENT_PREFIX_EPS);
        assert_eq!(fixed.as_slice(), HTTP_URL_FIXED);
    }

    #[test]
    fn log1p_column_builds_a_four_key_column() {
        let c = log1p_column("request_len", "int64", 1.0);
        assert_eq!(
            c,
            [
                FixedValue {
                    key: "name",
                    value: DefinitionValue::String("request_len"),
                },
                FixedValue {
                    key: "data_type",
                    value: DefinitionValue::String("int64"),
                },
                FixedValue {
                    key: "weight",
                    value: DefinitionValue::Float(1.0),
                },
                FixedValue {
                    key: "transform",
                    value: DefinitionValue::String("log1p"),
                },
            ]
        );
        assert_eq!(
            c.get(..3),
            Some(column("request_len", "int64", 1.0).as_slice())
        );
    }

    #[test]
    fn four_types_have_rule_likeness_and_none_has_it_on_by_default() {
        let fields: Vec<_> = clustering_model_types()
            .iter()
            .map(|t| (t.id, t.version, t.rule_likeness, t.rule_likeness_default))
            .collect();
        assert_eq!(
            fields,
            [
                ("http_url", 4, true, false),
                ("tls_sni", 2, false, false),
                ("conn_shape", 2, false, false),
                ("http_request", 3, false, false),
                ("dns_query", 2, false, false),
                ("http_user_agent", 3, true, false),
                ("process_command_line_windows", 2, true, false),
                ("process_command_line_linux", 2, true, false),
                ("http_url_profile", 3, false, false),
            ]
        );
    }

    #[test]
    fn lookup_hits_and_misses() {
        assert_eq!(
            clustering_model_type("http_url"),
            Some(&clustering_model_types()[0])
        );
        assert_eq!(clustering_model_type("custom"), None);
        assert_eq!(clustering_model_type("no_such_type"), None);
        assert_eq!(clustering_model_type("HTTP_URL"), None);
        assert_eq!(clustering_model_type(""), None);
    }

    #[test]
    fn ids_and_orders_are_unique_and_types_are_in_order() {
        let types = clustering_model_types();
        let ids: HashSet<_> = types.iter().map(|t| t.id).collect();
        assert_eq!(ids.len(), types.len());
        let orders: HashSet<_> = types.iter().map(|t| t.order).collect();
        assert_eq!(orders.len(), types.len());
        assert!(types.windows(2).all(|w| w[0].order < w[1].order));
        assert!(!ids.contains("custom"));
        for t in types {
            assert!(
                t.id.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "{} is not snake case",
                t.id
            );
        }
    }

    #[test]
    fn detection_models_are_in_model_order() {
        for t in clustering_model_types() {
            assert!(
                t.detection_models
                    .windows(2)
                    .all(|w| u32::from(w[0]) < u32::from(w[1])),
                "{}",
                t.id
            );
        }
    }

    #[test]
    fn ip_columns_have_weight_zero_and_are_not_prefix_columns() {
        for t in clustering_model_types() {
            let format = format(t);
            let prefix_columns = if csv(t).iter().any(|f| f.key == "prefix_columns") {
                integer_list(csv(t), "prefix_columns")
            } else {
                &[]
            };
            let source = match t.source_column {
                SourceColumn::Ip(name) | SourceColumn::Endpoint(name) => name,
            };
            let expected = if t.raw_event_kind.is_host_kind() {
                SourceColumn::Endpoint("endpoint_id")
            } else {
                assert!(column_names(t).contains(&"orig_addr"));
                SourceColumn::Ip("orig_addr")
            };
            assert_eq!(t.source_column, expected);
            for ip_column in t.ip_columns.iter().copied().chain([source]) {
                let positions: Vec<_> = format
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| string(c, "name") == ip_column)
                    .map(|(i, _)| i)
                    .collect();
                assert_eq!(positions.len(), 1, "{}: {ip_column}", t.id);
                let i = positions[0];
                assert_eq!(float(format[i], "weight").to_bits(), 0.0_f64.to_bits());
                assert!(
                    !prefix_columns.contains(&i64::try_from(i).unwrap()),
                    "{}: {ip_column} is a prefix column",
                    t.id
                );
            }
        }
    }

    #[test]
    fn format_matches_the_snapshot() {
        let snapshot = snapshot();
        let object = snapshot.as_object().unwrap();
        let keys: Vec<_> = object.keys().map(String::as_str).collect();
        let mut expected_keys = vec!["giganto", "gigantoClient", "kinds"];
        expected_keys.sort_unstable();
        let mut keys_sorted = keys.clone();
        keys_sorted.sort_unstable();
        assert_eq!(keys_sorted, expected_keys);
        assert_eq!(snapshot["giganto"], "0.46.0");
        assert_eq!(snapshot["gigantoClient"], "0.44.0");
        let kinds: BTreeMap<String, Vec<String>> =
            serde_json::from_value(snapshot["kinds"].clone()).unwrap();
        assert_eq!(
            kinds.keys().collect::<Vec<_>>(),
            ["conn", "dns", "http", "process_create", "tls"]
        );
        assert_eq!(kinds["conn"], CONN_COLUMNS);
        assert_eq!(kinds["dns"], DNS_COLUMNS);
        assert_eq!(kinds["http"], HTTP_COLUMNS);
        assert_eq!(kinds["tls"], TLS_COLUMNS);

        for t in clustering_model_types() {
            let Some(DefinitionValue::String(kind)) = t.fixed_value("raw_event_kind") else {
                panic!("{} fixes no raw_event_kind", t.id);
            };
            let columns = kinds
                .get(*kind)
                .unwrap_or_else(|| panic!("the snapshot has no {kind}"));
            assert_eq!(&column_names(t), columns, "{}", t.id);
        }
    }

    /// A deserializer that records the field names of the struct asked of it
    /// and deserializes nothing.
    struct FieldNames(Option<&'static [&'static str]>);

    impl<'de> Deserializer<'de> for &mut FieldNames {
        type Error = de::value::Error;

        fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
            Err(de::Error::custom("not a struct"))
        }

        fn deserialize_struct<V: Visitor<'de>>(
            self,
            _: &'static str,
            fields: &'static [&'static str],
            _: V,
        ) -> Result<V::Value, Self::Error> {
            self.0 = Some(fields);
            Err(de::Error::custom("field names recorded"))
        }

        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
            bytes byte_buf option unit unit_struct newtype_struct seq tuple
            tuple_struct map enum identifier ignored_any
        }
    }

    fn serde_field_names<T: for<'de> Deserialize<'de>>() -> &'static [&'static str] {
        let mut names = FieldNames(None);
        assert!(T::deserialize(&mut names).is_err());
        names.0.expect("the type deserializes as a struct")
    }

    /// Returns the columns of a row whose body is the network event body `T`:
    /// `time`, `source` and the fields of `T`, with `origin` flattened into
    /// its own fields.
    fn network_body_columns<T: for<'de> Deserialize<'de>>() -> Vec<&'static str> {
        let origin = serde_field_names::<raw_event::CaptureOrigin>();
        assert_eq!(origin, ["input_port", "channel_vlan", "vlan"]);
        let fields = serde_field_names::<T>();
        assert!(fields.contains(&"origin"));
        let mut columns = vec!["time", "source"];
        for field in fields {
            if *field == "origin" {
                columns.extend(origin);
            } else {
                columns.push(field);
            }
        }
        columns
    }

    #[test]
    fn format_matches_the_body_struct() {
        for t in clustering_model_types() {
            if t.raw_event_kind == RawEventKind::ProcessCreate {
                let fields = serde_field_names::<raw_event::ProcessCreate>();
                let header = serde_field_names::<raw_event::EndpointHeader>();
                let names = column_names(t);
                let endpoint = fields.iter().position(|f| *f == "endpoint").unwrap();
                assert_eq!(header.len(), 15);
                assert_eq!(names.get(..2), Some(["time", "source"].as_slice()));
                assert_eq!(names.get(2..2 + endpoint), fields.get(..endpoint));
                assert_eq!(
                    names.get(2 + endpoint..2 + endpoint + header.len()),
                    Some(header)
                );
                assert_eq!(
                    names.get(2 + endpoint + header.len()..),
                    fields.get(endpoint + 1..)
                );
                continue;
            }
            let columns = match t.raw_event_kind {
                RawEventKind::Conn => network_body_columns::<raw_event::Conn>(),
                RawEventKind::Dns => network_body_columns::<raw_event::Dns>(),
                RawEventKind::Http => network_body_columns::<raw_event::Http>(),
                RawEventKind::Tls => network_body_columns::<raw_event::Tls>(),
                other => panic!("{}: no body struct for {other:?}", t.id),
            };
            assert_eq!(column_names(t), columns, "{}", t.id);
        }
        assert_eq!(network_body_columns::<raw_event::Conn>(), CONN_COLUMNS);
        assert_eq!(network_body_columns::<raw_event::Dns>(), DNS_COLUMNS);
        assert_eq!(network_body_columns::<raw_event::Http>(), HTTP_COLUMNS);
        assert_eq!(network_body_columns::<raw_event::Tls>(), TLS_COLUMNS);
    }

    #[test]
    fn network_types_keep_the_capture_origin_and_new_columns_unweighted() {
        const HTTP: &[(&str, &str)] = &[
            ("request_header_names", "utf8"),
            ("accept", "utf8"),
            ("connection", "utf8"),
            ("accept_encoding", "utf8"),
            ("accept_language", "utf8"),
            ("pragma", "utf8"),
            ("file_sha256", "utf8"),
            ("omitted_files", "int64"),
        ];
        // Rows write `-` for untagged traffic, which a numeric column would
        // read as VLAN 0.
        const ORIGIN: &[(&str, &str)] = &[
            ("input_port", "utf8"),
            ("channel_vlan", "utf8"),
            ("vlan", "utf8"),
        ];
        for t in clustering_model_types() {
            let (total, added): (usize, &[(&str, &str)]) = match t.raw_event_kind {
                RawEventKind::Conn => (
                    23,
                    &[
                        ("continued", "utf8"),
                        ("orig_missed_bytes", "int64"),
                        ("resp_missed_bytes", "int64"),
                    ],
                ),
                RawEventKind::Dns => (32, &[]),
                RawEventKind::Http => (44, HTTP),
                RawEventKind::Tls => (38, &[("ja4", "utf8")]),
                _ => continue,
            };
            let expected: Vec<_> = added
                .iter()
                .chain(ORIGIN)
                .map(|(name, data_type)| column(name, data_type, 0.0))
                .collect();
            let format = format(t);
            assert_eq!(format.len(), total, "{}", t.id);
            assert_eq!(format[total - expected.len()..], expected, "{}", t.id);
            assert_eq!(
                integer_list(t.fixed, "numbers_of_top_n"),
                vec![30; total],
                "{}",
                t.id
            );
        }
    }

    #[test]
    fn model_type_ref_bytes_and_round_trip() {
        let options = bincode::DefaultOptions::new();
        let custom = ClusteringModelTypeRef::Custom;
        let bytes = options.serialize(&custom).unwrap();
        assert_eq!(bytes, [0x01]);
        assert_eq!(
            options
                .deserialize::<ClusteringModelTypeRef>(&bytes)
                .unwrap(),
            custom
        );

        let catalog = ClusteringModelTypeRef::Catalog {
            id: "http_url".to_owned(),
            version: 1,
        };
        let bytes = options.serialize(&catalog).unwrap();
        assert_eq!(bytes.first(), Some(&0x00));
        assert_eq!(
            options
                .deserialize::<ClusteringModelTypeRef>(&bytes)
                .unwrap(),
            catalog
        );
    }

    #[test]
    fn catalog_is_reachable_from_the_crate_root() {
        let types: &[crate::ClusteringModelType] = crate::clustering_model_types();
        let t: Option<&crate::ClusteringModelType> = crate::clustering_model_type("http_url");
        assert_eq!(t, types.first());
        assert_eq!(
            t.map(|t| t.approach),
            Some(crate::ClusteringApproach::Prefix)
        );
        let _ = (
            crate::SourceColumn::Endpoint("endpoint_id"),
            crate::ClusteringApproach::Centroid,
            crate::ClusteringModelTypeRef::Custom,
        );
    }

    #[test]
    fn raw_event_kinds_follow_the_catalog() {
        assert_eq!(
            raw_event_kinds_of(DetectionModel::LabelDbMatch),
            [RawEventKind::Http]
        );
        assert_eq!(
            raw_event_kinds_of(DetectionModel::RepeatedOutlier),
            [
                RawEventKind::Http,
                RawEventKind::Tls,
                RawEventKind::Dns,
                RawEventKind::ProcessCreate
            ]
        );
        for model in [
            DetectionModel::FarOutlier,
            DetectionModel::SourceConcentratedOutlier,
            DetectionModel::ClusterNovelty,
            DetectionModel::ClusterInflowSurge,
        ] {
            assert_eq!(
                raw_event_kinds_of(model),
                [
                    RawEventKind::Http,
                    RawEventKind::Tls,
                    RawEventKind::Conn,
                    RawEventKind::Dns,
                    RawEventKind::ProcessCreate
                ],
                "{model:?}"
            );
        }
        assert_eq!(raw_event_kinds_of(DetectionModel::PortScan), []);
    }
}
