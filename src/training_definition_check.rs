//! The check of a training definition's text against its catalog type, with
//! the per-method key table and the defaults of a custom definition.
//!
//! A training definition names its type in `type`: a catalog `id`, at the
//! version in `type_version`, or `custom`. A `timeseries` definition names a
//! time-series type that the Unsupervised Engine trains on, and a definition
//! of any other method a clustering model type. A catalog type fixes some
//! values and bounds the ones the operator sets; a custom definition sets
//! every value, within the key table of its method. The key table and the
//! defaults are code, like the catalogs; nothing about them is stored.

use std::collections::{HashMap, HashSet};

use jiff::{SignedDuration, Timestamp};
use num_traits::ToPrimitive;
use thiserror::Error;
use toml::{Table, Value};

use crate::{
    ClusteringModelType, ClusteringModelTypeRef, DefinitionValue, DefinitionValueRange,
    DefinitionValueType, FixedValue, ModelMethod, TimeSeriesType, TypeOperatorValue,
    clustering_model_type, clustering_model_types,
    tables::NETWORK_RAW_EVENT_KINDS,
    time_series_type::{network_raw_event_kind_name, time_series_type},
};

/// The `type` of a definition whose every value the operator sets.
const CUSTOM: &str = "custom";

/// The raw event kind of every `prefix` definition.
const PREFIX_RAW_EVENT_KIND: &str = "log";

/// The largest `batch_size` of a custom definition.
const MAX_CUSTOM_BATCH_SIZE: i64 = 5_000_000;

/// The table of a definition's `[csv]` parts.
const CSV: &str = "csv";

/// The `[csv]` part of a joint distance of prefix-column tokens and numeric
/// columns.
const MIXED_DISTANCE: &str = "mixed_distance";

/// The only key of `[csv] mixed_distance`.
const PREFIX_DISTANCE_CAP: &str = "prefix_distance_cap";

/// The key of a `[csv]` column naming the transform of its value.
const COLUMN_TRANSFORM: &str = "transform";

/// The only column transform.
const LOG1P: &str = "log1p";

/// The column data types a column transform applies to.
const NUMERIC_DATA_TYPES: [&str; 2] = ["int64", "float64"];

/// The only algorithm of a definition with `[csv] mixed_distance`.
const JOINT_ALGORITHM: &str = "dbscan";

/// The key of the clustering algorithm.
const ALGORITHM: &str = "algorithm";

/// The algorithm that needs at least two records in a cluster.
const HDBSCAN: &str = "hdbscan";

/// The `data_type`s of a `[csv]` column that can form clusters by its
/// prefixes.
const PREFIX_DATA_TYPES: [&str; 3] = ["enum", "utf8", "binary"];

/// The `sources` key, whose empty list is refused as an invalid document.
const SOURCES: &str = "sources";

const WINDOW_START: &str = "window_start";
const WINDOW_END: &str = "window_end";

/// Whether a training definition holds a key, for one method.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum DefinitionKeyStatus {
    /// The key must be present; an absent key is refused.
    Required,
    /// The key must be present in a definition of a catalog type, and must
    /// be absent from a custom definition.
    RequiredForCatalogType,
    /// Required for a host kind and rejected for every other kind.
    RequiredForHostKind,
    /// Required for a non-host kind and rejected for host kinds.
    RequiredForNonHostKind,
    /// The key may be absent, with the meaning the row states.
    AbsentMeans,
    /// The method does not use the key; a present key is refused.
    Rejected,
}

/// A row of the key table: one key of a training definition and whether a
/// definition of one method holds it.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct DefinitionKey {
    /// The key, dotted from the top level, such as `batch_size` or
    /// `csv.format`.
    pub key: &'static str,
    /// Whether the key is required, may be absent or is rejected.
    pub status: DefinitionKeyStatus,
    /// One English line: what an absent key means, how the engine fills a
    /// value shorter than it needs, what a value may hold, or what else the
    /// value determines, where any of them applies.
    pub note: Option<&'static str>,
}

/// The code of a [`TrainingDefinitionRefusal`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum TrainingDefinitionRefusalCode {
    /// Text that is not TOML, an absent or non-string `type`, a `type_version`
    /// that is not an integer, an absent, non-string or unknown `method`, a
    /// value of the wrong TOML type, or an empty `sources`.
    InvalidDocument,
    /// A key outside the key table of the method.
    UnknownField,
    /// A `type` that is neither a catalog type nor `custom`.
    UnknownModelType,
    /// A `type_version` that is absent or not the type's current version.
    ModelTypeVersionMismatch,
    /// A raw event kind the type or the method does not take.
    EventKindNotAllowed,
    /// A value different from the one the type fixes.
    FieldFixed,
    /// A key the definition must hold that is absent, or one it must not
    /// hold that is present.
    FieldNotAllowed,
    /// A value outside the range the type or the method allows.
    BoundViolated,
}

/// A refusal of a training definition's text by
/// [`check_training_definition`].
#[derive(Clone, Debug, Eq, Error, PartialEq)]
#[error("{message}")]
pub struct TrainingDefinitionRefusal {
    /// Why the definition is refused.
    pub code: TrainingDefinitionRefusalCode,
    /// The key the refusal is about, dotted from the top level and
    /// optionally followed by a list index, such as `csv.format[3]`; empty
    /// for text that is not TOML.
    pub key: String,
    /// The offending value as text, empty when the key is absent. A string
    /// is given without quotes, any other value as TOML.
    pub value: String,
    /// What is wrong, in English.
    pub message: String,
}

const fn row(
    key: &'static str,
    status: DefinitionKeyStatus,
    note: Option<&'static str>,
) -> DefinitionKey {
    DefinitionKey { key, status, note }
}

const fn required(key: &'static str) -> DefinitionKey {
    row(key, DefinitionKeyStatus::Required, None)
}

const fn absent_means(key: &'static str, meaning: &'static str) -> DefinitionKey {
    row(key, DefinitionKeyStatus::AbsentMeans, Some(meaning))
}

const fn rejected(key: &'static str) -> DefinitionKey {
    row(key, DefinitionKeyStatus::Rejected, None)
}

const TYPE: DefinitionKey = required("type");
const TYPE_VERSION: DefinitionKey = row(
    "type_version",
    DefinitionKeyStatus::RequiredForCatalogType,
    None,
);
const SUSPICIOUS_TOKENS: DefinitionKey = absent_means(
    "suspicious_tokens",
    "Absent means no model indicator is used.",
);
const MAX_DATA_LEN: DefinitionKey = absent_means("max_data_len", "Absent means no length limit.");

const MULTIDIMENSION_KEYS: &[DefinitionKey] = &[
    TYPE,
    TYPE_VERSION,
    required("raw_event_kind"),
    rejected("log_kind"),
    required("method"),
    row("sources", DefinitionKeyStatus::RequiredForNonHostKind, None),
    row(
        "endpoint_scope",
        DefinitionKeyStatus::RequiredForHostKind,
        None,
    ),
    row("os_family", DefinitionKeyStatus::RequiredForHostKind, None),
    required("window_start"),
    required("window_end"),
    required("data_store"),
    required("batch_size"),
    required("max_event_id_num"),
    SUSPICIOUS_TOKENS,
    required("algorithm"),
    row(
        "eps",
        DefinitionKeyStatus::Required,
        Some("In a centroid model no cluster has a smaller radius."),
    ),
    required("precision"),
    row(
        "numbers_of_top_n",
        DefinitionKeyStatus::Required,
        Some(
            "When shorter than the [csv] columns, an empty list included, each remaining \
             DateTime column uses 336 and every other remaining column 30.",
        ),
    ),
    required("min_token_length"),
    required("long_pattern_len"),
    MAX_DATA_LEN,
    rejected("max_token_length"),
    required("csv"),
    required("csv.reader"),
    row(
        "csv.format",
        DefinitionKeyStatus::Required,
        Some(
            "A column may hold transform = \"log1p\", on an int64 or float64 column only, and \
             not in a definition with csv.mixed_distance.",
        ),
    ),
    absent_means("csv.time_column", "Absent means none."),
    absent_means("csv.count_columns", "Absent means none."),
    absent_means(
        "csv.prefix_columns",
        "Absent means none, and the model uses the centroid approach.",
    ),
    absent_means(
        "csv.slot_sizes",
        "When absent or shorter than the DateTime columns, each remaining DateTime column \
         uses 3600 seconds.",
    ),
    absent_means(
        "csv.mixed_distance",
        "Absent means no joint distance, and the approach follows from prefix_columns.",
    ),
    rejected("slot_size"),
    rejected("group_by"),
    rejected("threat_role"),
    absent_means(
        "min_cluster_size",
        "Absent means 3. Not taken when prefix columns form the clusters, that is, with a \
         prefix column in use and no csv.mixed_distance.",
    ),
    rejected("transform"),
];

const PREFIX_KEYS: &[DefinitionKey] = &[
    TYPE,
    TYPE_VERSION,
    row(
        "raw_event_kind",
        DefinitionKeyStatus::Required,
        Some("Always \"log\"."),
    ),
    required("log_kind"),
    required("method"),
    required("sources"),
    rejected("endpoint_scope"),
    rejected("os_family"),
    required("window_start"),
    required("window_end"),
    required("data_store"),
    required("batch_size"),
    required("max_event_id_num"),
    SUSPICIOUS_TOKENS,
    rejected("algorithm"),
    rejected("eps"),
    rejected("precision"),
    rejected("numbers_of_top_n"),
    required("min_token_length"),
    required("long_pattern_len"),
    MAX_DATA_LEN,
    absent_means("max_token_length", "Absent means no limit."),
    rejected("csv"),
    rejected("slot_size"),
    rejected("group_by"),
    rejected("threat_role"),
    rejected("min_cluster_size"),
    rejected("transform"),
];

const TIMESERIES_KEYS: &[DefinitionKey] = &[
    TYPE,
    TYPE_VERSION,
    required("raw_event_kind"),
    rejected("log_kind"),
    required("method"),
    required("sources"),
    rejected("endpoint_scope"),
    rejected("os_family"),
    required("window_start"),
    required("window_end"),
    required("data_store"),
    required("batch_size"),
    required("max_event_id_num"),
    SUSPICIOUS_TOKENS,
    required("algorithm"),
    row(
        "eps",
        DefinitionKeyStatus::Required,
        Some("No cluster has a smaller radius."),
    ),
    required("precision"),
    row(
        "numbers_of_top_n",
        DefinitionKeyStatus::Required,
        Some(
            "When shorter than the slots of a window, an empty list included, each remaining \
             slot uses 30.",
        ),
    ),
    rejected("min_token_length"),
    rejected("long_pattern_len"),
    rejected("max_data_len"),
    rejected("max_token_length"),
    rejected("csv"),
    required("slot_size"),
    absent_means(
        "group_by",
        "Absent means the source policies are not grouped.",
    ),
    row(
        "threat_role",
        DefinitionKeyStatus::RequiredForCatalogType,
        None,
    ),
    required("min_cluster_size"),
    required("transform"),
];

const fn default(key: &'static str, value: DefinitionValue) -> FixedValue {
    FixedValue { key, value }
}

const DEFAULT_TYPE: FixedValue = default("type", DefinitionValue::String(CUSTOM));
const DEFAULT_BATCH_SIZE: FixedValue = default("batch_size", DefinitionValue::Integer(1_000_000));
const DEFAULT_MAX_EVENT_ID_NUM: FixedValue =
    default("max_event_id_num", DefinitionValue::Integer(25));
const DEFAULT_ALGORITHM: FixedValue = default("algorithm", DefinitionValue::String("dbscan"));
const DEFAULT_EPS: FixedValue = default("eps", DefinitionValue::Float(2.0));
const DEFAULT_PRECISION: FixedValue = default("precision", DefinitionValue::Integer(2));
const DEFAULT_NUMBERS_OF_TOP_N: FixedValue =
    default("numbers_of_top_n", DefinitionValue::IntegerList(&[]));
const DEFAULT_MIN_TOKEN_LENGTH: FixedValue =
    default("min_token_length", DefinitionValue::Integer(2));
const DEFAULT_LONG_PATTERN_LEN: FixedValue =
    default("long_pattern_len", DefinitionValue::Integer(16000));
const DEFAULT_MIN_CLUSTER_SIZE: FixedValue =
    default("min_cluster_size", DefinitionValue::Integer(3));
const DEFAULT_TRANSFORM: FixedValue = default("transform", DefinitionValue::String("none"));

const MULTIDIMENSION_DEFAULTS: &[FixedValue] = &[
    DEFAULT_TYPE,
    DEFAULT_BATCH_SIZE,
    DEFAULT_MAX_EVENT_ID_NUM,
    DEFAULT_ALGORITHM,
    DEFAULT_EPS,
    DEFAULT_PRECISION,
    DEFAULT_NUMBERS_OF_TOP_N,
    DEFAULT_MIN_TOKEN_LENGTH,
    DEFAULT_LONG_PATTERN_LEN,
    DEFAULT_MIN_CLUSTER_SIZE,
];

const PREFIX_DEFAULTS: &[FixedValue] = &[
    DEFAULT_TYPE,
    DEFAULT_BATCH_SIZE,
    DEFAULT_MAX_EVENT_ID_NUM,
    DEFAULT_MIN_TOKEN_LENGTH,
    DEFAULT_LONG_PATTERN_LEN,
];

const TIMESERIES_DEFAULTS: &[FixedValue] = &[
    DEFAULT_TYPE,
    DEFAULT_BATCH_SIZE,
    DEFAULT_MAX_EVENT_ID_NUM,
    DEFAULT_ALGORITHM,
    DEFAULT_EPS,
    DEFAULT_PRECISION,
    DEFAULT_NUMBERS_OF_TOP_N,
    DEFAULT_MIN_CLUSTER_SIZE,
    DEFAULT_TRANSFORM,
];

/// Returns the key table of `method`: one row per key, in the table's order,
/// with each `[csv]` part of a `multidimension` definition as a row of its
/// own right after `csv`.
///
/// The time-series keys (`slot_size`, `group_by`, `threat_role`,
/// `min_cluster_size` and `transform`) are listed at the end of every table:
/// the `timeseries` method uses them, and the other two methods reject
/// them, except that `multidimension` takes an optional `min_cluster_size`.
#[must_use]
pub fn definition_keys(method: ModelMethod) -> &'static [DefinitionKey] {
    match method {
        ModelMethod::Multidimension => MULTIDIMENSION_KEYS,
        ModelMethod::Prefix => PREFIX_KEYS,
        ModelMethod::Timeseries => TIMESERIES_KEYS,
    }
}

/// Returns the defaults of a custom definition of `method`, in key table
/// order, for the keys that have one.
///
/// The `[csv]` default of a `multidimension` definition depends on its raw
/// event kind; [`custom_csv_default`] returns it. The `[csv]` default of
/// some kinds, `http` among them, clusters by prefixes, and a definition
/// that does so must leave out the `min_cluster_size` default:
/// [`check_training_definition`] refuses the key there.
#[must_use]
pub fn custom_defaults(method: ModelMethod) -> &'static [FixedValue] {
    match method {
        ModelMethod::Multidimension => MULTIDIMENSION_DEFAULTS,
        ModelMethod::Prefix => PREFIX_DEFAULTS,
        ModelMethod::Timeseries => TIMESERIES_DEFAULTS,
    }
}

/// Returns the `[csv]` default of a custom `multidimension` definition of
/// the raw event kind `raw_event_kind`, a snake-case name such as `http`:
/// the `[csv]` fixed value of the first `multidimension` catalog type of the
/// kind, every part included.
/// Returns `None` if no `multidimension` catalog type reads the kind.
#[must_use]
pub fn custom_csv_default(raw_event_kind: &str) -> Option<&'static [FixedValue]> {
    multidimension_type_of(raw_event_kind).and_then(|t| match t.fixed_value(CSV) {
        Some(DefinitionValue::Table(csv)) => Some(*csv),
        _ => None,
    })
}

/// Returns the first `multidimension` catalog type that reads
/// `raw_event_kind`.
fn multidimension_type_of(raw_event_kind: &str) -> Option<&'static ClusteringModelType> {
    clustering_model_types().iter().find(|t| {
        t.method == ModelMethod::Multidimension
            && matches!(
                t.fixed_value("raw_event_kind"),
                Some(DefinitionValue::String(kind)) if *kind == raw_event_kind
            )
    })
}

/// Checks a training definition's text against its catalog type, and
/// returns the type it names.
///
/// A `timeseries` definition names a time-series type the Unsupervised
/// Engine trains on, and a definition of any other method a clustering model
/// type; either is returned as [`ClusteringModelTypeRef::Catalog`] with the
/// type's id and version. A time-series type id and a clustering model type
/// id never coincide.
///
/// It reads no store, so it leaves to the caller: the contents of
/// `sources`, `[data_store]` and `suspicious_tokens`, which must name things
/// of the customer; `window_start` before `window_end` in a custom
/// definition; the window's upper bound, the data store's retention; a
/// `prefix` definition's log kind name; which columns a joint distance can
/// use; and every bound on a custom definition other than the largest
/// `batch_size`, the column `transform`, `[csv] mixed_distance`, the
/// `algorithm` and `eps` of a definition with `[csv] mixed_distance`, and
/// the smallest `min_cluster_size` of a `multidimension` definition.
///
/// # Errors
///
/// Returns a [`TrainingDefinitionRefusal`] for the first rule the text
/// breaks, the rules taken in this order:
///
/// 1. The text and `method`: text that is not TOML, or an absent,
///    non-string or unknown `method`, is `InvalidDocument`.
/// 2. `type` and `type_version`: an absent or non-string `type` is
///    `InvalidDocument`. The type is looked up by `method`: with
///    `timeseries`, among the time-series types the Unsupervised Engine
///    trains on, and with any other method among the clustering model
///    types. A `type` that is neither one of those nor `custom` is
///    `UnknownModelType`, so a time-series type that only Hog uses, a
///    clustering model type under `timeseries` and a time-series type under
///    another method are `UnknownModelType` too. For a catalog type, a
///    `type_version` that is absent or another integer than the type's
///    version is `ModelTypeVersionMismatch`, and one that is not an integer
///    `InvalidDocument`.
/// 3. Unknown keys: a key outside the method's key table, at the top level
///    or directly inside `[csv]`, is `UnknownField`.
/// 4. A catalog type: another `method` is `FieldFixed`, another
///    `raw_event_kind` `EventKindNotAllowed`; a key the type does not allow,
///    or an absent fixed value or required operator value, is
///    `FieldNotAllowed`; a fixed value that differs is `FieldFixed`; an
///    operator value outside its range is `BoundViolated`, except an empty
///    `sources`, which is `InvalidDocument`.
/// 5. A custom definition: an absent required key or a present rejected one
///    (`type_version` included) is `FieldNotAllowed`; a `raw_event_kind` the
///    method does not take is `EventKindNotAllowed`, a `timeseries`
///    definition taking only the snake-case name of a network kind, such as
///    `conn` or `dce_rpc`; a `batch_size` above 5,000,000 is
///    `BoundViolated`. Then, for `multidimension` only, each `csv.format`
///    column that is a table holding `transform`, in index order, with the
///    key `csv.format[i]`: a `transform` that is not a string is
///    `InvalidDocument`, a string other than `"log1p"` `BoundViolated`, and
///    one on a column whose `data_type` is not `int64` or `float64`, or in a
///    definition with `[csv] mixed_distance`, `FieldNotAllowed`. Then
///    `[csv] mixed_distance`, with the key `csv.mixed_distance`: anything
///    but a table whose only key is an integer `prefix_distance_cap` is
///    `InvalidDocument`, and a `prefix_distance_cap` below 1
///    `BoundViolated`. With `mixed_distance` present, an `algorithm` other
///    than `"dbscan"`, then an `eps` outside (0, 1], is `BoundViolated`.
///    Then `min_cluster_size`, where present: one that is not an integer is
///    `InvalidDocument`; one in a definition that clusters by prefixes is
///    `FieldNotAllowed`; one below 1, or below 2 with the `algorithm`
///    `"hdbscan"`, is `BoundViolated`. A definition clusters by prefixes
///    when it has no `[csv] mixed_distance` and an index in
///    `csv.prefix_columns` names a `csv.format` column whose `data_type` is
///    `enum`, `utf8` or `binary` and whose `weight` is a number other than
///    0.
///    The time-series keys of a custom `timeseries` definition are not
///    checked further: matching them against the source policies is the
///    caller's.
///
/// A value of the wrong TOML type is `InvalidDocument` within the rule that
/// reads it.
///
/// Host multidimension definitions require `endpoint_scope` and `os_family`
/// and reject `sources`; other definitions require `sources` and reject both
/// host keys. A catalog definition takes its kind and OS from the recipe;
/// a custom multidimension definition takes its kind from the catalog entry
/// matching its `raw_event_kind` string and selects `windows` or `linux`.
/// An unrecognized custom kind is non-host for these key rules, then refused
/// by the existing event-kind rule. Malformed scopes and invalid custom OS
/// values are `InvalidDocument`; a catalog OS mismatch is `FieldFixed`.
pub fn check_training_definition(
    definition: &str,
) -> Result<ClusteringModelTypeRef, TrainingDefinitionRefusal> {
    use TrainingDefinitionRefusalCode::InvalidDocument;

    let document: Table = toml::from_str(definition).map_err(|e| {
        let message = e.message();
        refusal(
            InvalidDocument,
            "",
            message,
            format!("invalid training definition: {message}"),
        )
    })?;
    let method = read_method(&document)?;
    let model_type = read_type(&document, method)?;
    check_unknown_keys(&document, method)?;
    if let Some(t) = model_type {
        check_catalog_type(&document, method, &t)?;
        Ok(ClusteringModelTypeRef::Catalog {
            id: t.id.to_owned(),
            version: t.version,
        })
    } else {
        check_custom(&document, method)?;
        Ok(ClusteringModelTypeRef::Custom)
    }
}

fn refusal(
    code: TrainingDefinitionRefusalCode,
    key: impl Into<String>,
    value: impl Into<String>,
    message: impl Into<String>,
) -> TrainingDefinitionRefusal {
    TrainingDefinitionRefusal {
        code,
        key: key.into(),
        value: value.into(),
        message: message.into(),
    }
}

/// Returns `value` as the text of a refusal: a string without quotes, any
/// other value as TOML.
fn value_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Returns the name of `method` in a definition.
const fn method_name(method: ModelMethod) -> &'static str {
    match method {
        ModelMethod::Multidimension => "multidimension",
        ModelMethod::Prefix => "prefix",
        ModelMethod::Timeseries => "timeseries",
    }
}

/// A catalog type a training definition may name: a clustering model type,
/// or a time-series type the Unsupervised Engine trains on.
#[derive(Clone, Copy)]
struct CatalogType {
    id: &'static str,
    version: u32,
    method: ModelMethod,
    raw_event_kind: review_protocol::types::RawEventKind,
    fixed: &'static [FixedValue],
    operator_values: &'static [TypeOperatorValue],
}

impl CatalogType {
    /// Returns the value the type fixes for the top-level definition key
    /// `key`, or `None` if the type does not fix it.
    fn fixed_value(&self, key: &str) -> Option<&'static DefinitionValue> {
        self.fixed.iter().find(|f| f.key == key).map(|f| &f.value)
    }

    /// Returns the operator value `name`, or `None` if the type has none of
    /// that name.
    fn operator_value(&self, name: &str) -> Option<&'static TypeOperatorValue> {
        self.operator_values.iter().find(|v| v.name == name)
    }
}

impl From<&'static ClusteringModelType> for CatalogType {
    fn from(t: &'static ClusteringModelType) -> Self {
        Self {
            id: t.id,
            version: t.version,
            method: t.method,
            raw_event_kind: t.raw_event_kind,
            fixed: t.fixed,
            operator_values: t.operator_values,
        }
    }
}

impl From<&'static TimeSeriesType> for CatalogType {
    fn from(t: &'static TimeSeriesType) -> Self {
        Self {
            id: t.id,
            version: t.version,
            method: t.method,
            raw_event_kind: t.raw_event_kind,
            fixed: t.fixed,
            operator_values: t.operator_values,
        }
    }
}

/// Returns the catalog type of `id` a definition of `method` may name: a
/// time-series type the Unsupervised Engine trains on for `timeseries`, and a
/// clustering model type for any other method.
fn catalog_type(method: ModelMethod, id: &str) -> Option<CatalogType> {
    match method {
        ModelMethod::Timeseries => time_series_type(id)
            .filter(|t| t.trains())
            .map(CatalogType::from),
        ModelMethod::Multidimension | ModelMethod::Prefix => {
            clustering_model_type(id).map(CatalogType::from)
        }
    }
}

/// Returns the catalog type `type` names for a definition of `method`, or
/// `None` for `custom`, after checking `type_version` against it (rule 2).
fn read_type(
    document: &Table,
    method: ModelMethod,
) -> Result<Option<CatalogType>, TrainingDefinitionRefusal> {
    use TrainingDefinitionRefusalCode::{
        InvalidDocument, ModelTypeVersionMismatch, UnknownModelType,
    };

    let id = match document.get(TYPE.key) {
        Some(Value::String(id)) => id,
        Some(other) => {
            return Err(refusal(
                InvalidDocument,
                TYPE.key,
                value_text(other),
                "type is not a string",
            ));
        }
        None => return Err(refusal(InvalidDocument, TYPE.key, "", "type is missing")),
    };
    if id == CUSTOM {
        return Ok(None);
    }
    let Some(t) = catalog_type(method, id) else {
        let kind = match method {
            ModelMethod::Timeseries => "a time-series type the Unsupervised Engine trains on",
            ModelMethod::Multidimension | ModelMethod::Prefix => "a clustering model type",
        };
        return Err(refusal(
            UnknownModelType,
            TYPE.key,
            id.as_str(),
            format!(
                "{id:?} is neither {kind} of the {} method nor \"{CUSTOM}\"",
                method_name(method)
            ),
        ));
    };
    match document.get(TYPE_VERSION.key) {
        Some(Value::Integer(version)) if *version == i64::from(t.version) => Ok(Some(t)),
        Some(Value::Integer(version)) => Err(refusal(
            ModelTypeVersionMismatch,
            TYPE_VERSION.key,
            version.to_string(),
            format!("{} is at version {}, not {version}", t.id, t.version),
        )),
        Some(other) => Err(refusal(
            InvalidDocument,
            TYPE_VERSION.key,
            value_text(other),
            "type_version is not an integer",
        )),
        None => Err(refusal(
            ModelTypeVersionMismatch,
            TYPE_VERSION.key,
            "",
            format!(
                "type_version is missing; {} is at version {}",
                t.id, t.version
            ),
        )),
    }
}

/// Returns the method `method` names (rule 1).
fn read_method(document: &Table) -> Result<ModelMethod, TrainingDefinitionRefusal> {
    use TrainingDefinitionRefusalCode::InvalidDocument;

    const KEY: &str = "method";
    match document.get(KEY) {
        Some(Value::String(name)) => [
            ModelMethod::Multidimension,
            ModelMethod::Prefix,
            ModelMethod::Timeseries,
        ]
        .into_iter()
        .find(|m| method_name(*m) == name)
        .ok_or_else(|| {
            refusal(
                InvalidDocument,
                KEY,
                name.as_str(),
                format!("{name:?} is not a training method"),
            )
        }),
        Some(other) => Err(refusal(
            InvalidDocument,
            KEY,
            value_text(other),
            "method is not a string",
        )),
        None => Err(refusal(InvalidDocument, KEY, "", "method is missing")),
    }
}

/// Returns the row of the top-level key `key` in `rows`.
fn top_level_row(rows: &'static [DefinitionKey], key: &str) -> Option<&'static DefinitionKey> {
    if key.contains('.') {
        return None;
    }
    rows.iter().find(|r| r.key == key)
}

/// Returns the row of the `[csv]` part `part` in `rows`.
fn csv_part_row(rows: &'static [DefinitionKey], part: &str) -> Option<&'static DefinitionKey> {
    rows.iter()
        .find(|r| r.key.strip_prefix("csv.") == Some(part))
}

/// Refuses a key outside the key table of `method`, at the top level or,
/// for a method whose table lists the `[csv]` parts, directly inside
/// `[csv]` (rule 3).
fn check_unknown_keys(
    document: &Table,
    method: ModelMethod,
) -> Result<(), TrainingDefinitionRefusal> {
    use TrainingDefinitionRefusalCode::UnknownField;

    let rows = definition_keys(method);
    for (key, value) in document {
        if top_level_row(rows, key).is_none() {
            return Err(refusal(
                UnknownField,
                key.as_str(),
                value_text(value),
                format!("unknown key {key} for the {} method", method_name(method)),
            ));
        }
    }
    let lists_csv_parts = rows.iter().any(|r| r.key.starts_with("csv."));
    if lists_csv_parts && let Some(Value::Table(csv)) = document.get(CSV) {
        for (part, value) in csv {
            if csv_part_row(rows, part).is_none() {
                let key = format!("{CSV}.{part}");
                return Err(refusal(
                    UnknownField,
                    key.as_str(),
                    value_text(value),
                    format!("unknown key {key}"),
                ));
            }
        }
    }
    Ok(())
}

/// How a value differs from the one a type fixes.
#[derive(Debug, Eq, PartialEq)]
enum Mismatch {
    /// The value is not of the fixed value's type, at the list index if
    /// one is given.
    WrongType(Option<usize>),
    /// The value differs, at the list index if one is given.
    Differs(Option<usize>),
}

/// Compares `actual` with the fixed value `expected`.
///
/// A float accepts an integer or a float of the same value, and an integer
/// only an integer. Lists compare element by element in order, and tables
/// in full, so a key the fixed table lacks differs. For a list of tables,
/// the index of the first element that is not a table, or else of the first
/// that differs, is given; a list of another length differs at the first
/// index past the shorter one.
fn compare(expected: &DefinitionValue, actual: &Value) -> Result<(), Mismatch> {
    match expected {
        DefinitionValue::String(s) => match actual {
            Value::String(a) if a == s => Ok(()),
            Value::String(_) => Err(Mismatch::Differs(None)),
            _ => Err(Mismatch::WrongType(None)),
        },
        DefinitionValue::Integer(i) => match actual {
            Value::Integer(a) if a == i => Ok(()),
            Value::Integer(_) => Err(Mismatch::Differs(None)),
            _ => Err(Mismatch::WrongType(None)),
        },
        DefinitionValue::Float(f) => match float_equals(*f, actual) {
            Some(true) => Ok(()),
            Some(false) => Err(Mismatch::Differs(None)),
            None => Err(Mismatch::WrongType(None)),
        },
        DefinitionValue::IntegerList(list) => {
            let Value::Array(items) = actual else {
                return Err(Mismatch::WrongType(None));
            };
            let mut integers = Vec::with_capacity(items.len());
            for item in items {
                let Value::Integer(i) = item else {
                    return Err(Mismatch::WrongType(None));
                };
                integers.push(*i);
            }
            if integers == *list {
                Ok(())
            } else {
                Err(Mismatch::Differs(None))
            }
        }
        DefinitionValue::Table(fields) => {
            let Value::Table(table) = actual else {
                return Err(Mismatch::WrongType(None));
            };
            compare_table(fields, table)
        }
        DefinitionValue::TableList(tables) => {
            let Value::Array(items) = actual else {
                return Err(Mismatch::WrongType(None));
            };
            let mut actual_tables = Vec::with_capacity(items.len());
            for (i, item) in items.iter().enumerate() {
                let Value::Table(table) = item else {
                    return Err(Mismatch::WrongType(Some(i)));
                };
                actual_tables.push(table);
            }
            for (i, table) in actual_tables.iter().enumerate() {
                if let Some(fields) = tables.get(i)
                    && compare_table(fields, table) == Err(Mismatch::WrongType(None))
                {
                    return Err(Mismatch::WrongType(Some(i)));
                }
            }
            for i in 0..tables.len().max(actual_tables.len()) {
                match (tables.get(i), actual_tables.get(i)) {
                    (Some(fields), Some(table)) => {
                        if compare_table(fields, table).is_err() {
                            return Err(Mismatch::Differs(Some(i)));
                        }
                    }
                    _ => return Err(Mismatch::Differs(Some(i))),
                }
            }
            Ok(())
        }
    }
}

/// Compares `table` in full with the fixed table `fields`: a value of the
/// wrong type is reported before a difference.
fn compare_table(fields: &[FixedValue], table: &Table) -> Result<(), Mismatch> {
    let mut differs = table.keys().any(|key| !fields.iter().any(|f| f.key == key));
    for field in fields {
        match table
            .get(field.key)
            .map(|value| compare(&field.value, value))
        {
            None | Some(Err(Mismatch::Differs(_))) => differs = true,
            Some(Err(Mismatch::WrongType(_))) => return Err(Mismatch::WrongType(None)),
            Some(Ok(())) => {}
        }
    }
    if differs {
        Err(Mismatch::Differs(None))
    } else {
        Ok(())
    }
}

/// Returns whether `actual`, an integer or a float, equals `expected`, or
/// `None` if it is neither.
fn float_equals(expected: f64, actual: &Value) -> Option<bool> {
    match actual {
        // The definition must hold exactly the value the type fixes.
        #[allow(clippy::float_cmp)]
        Value::Float(a) => Some(*a == expected),
        Value::Integer(a) => Some(expected.fract() == 0.0 && expected.to_i64() == Some(*a)),
        _ => None,
    }
}

/// Returns `path`, followed by `[index]` if an index is given.
fn indexed(path: &str, index: Option<usize>) -> String {
    match index {
        Some(i) => format!("{path}[{i}]"),
        None => path.to_owned(),
    }
}

/// Returns the text of `actual` at `index`, or of `actual` itself if no
/// index is given; empty if `actual` has no element at `index`.
fn element_text(actual: &Value, index: Option<usize>) -> String {
    match index {
        None => value_text(actual),
        Some(i) => match actual {
            Value::Array(items) => items.get(i).map_or_default(value_text),
            _ => String::new(),
        },
    }
}

/// Refuses `actual`, the value at `path`, if it is not the fixed value
/// `expected` of `t`.
fn check_fixed_value(
    t: &CatalogType,
    path: &str,
    expected: &DefinitionValue,
    actual: &Value,
) -> Result<(), TrainingDefinitionRefusal> {
    use TrainingDefinitionRefusalCode::{FieldFixed, InvalidDocument};

    match compare(expected, actual) {
        Ok(()) => Ok(()),
        Err(Mismatch::WrongType(index)) => {
            let key = indexed(path, index);
            Err(refusal(
                InvalidDocument,
                key.as_str(),
                element_text(actual, index),
                format!(
                    "{key} is not a {:?} as {} fixes it",
                    expected.value_type(),
                    t.id
                ),
            ))
        }
        Err(Mismatch::Differs(index)) => {
            let key = indexed(path, index);
            Err(refusal(
                FieldFixed,
                key.as_str(),
                element_text(actual, index),
                format!(
                    "{key} differs from the value {} version {} fixes",
                    t.id, t.version
                ),
            ))
        }
    }
}

/// Checks a definition of the catalog type `t` (rule 4).
fn check_catalog_type(
    document: &Table,
    method: ModelMethod,
    t: &CatalogType,
) -> Result<(), TrainingDefinitionRefusal> {
    use TrainingDefinitionRefusalCode::{
        EventKindNotAllowed, FieldFixed, FieldNotAllowed, InvalidDocument,
    };

    const METHOD: &str = "method";
    const RAW_EVENT_KIND: &str = "raw_event_kind";

    if method != t.method {
        return Err(refusal(
            FieldFixed,
            METHOD,
            method_name(method),
            format!(
                "{} trains with the {} method, not {}",
                t.id,
                method_name(t.method),
                method_name(method)
            ),
        ));
    }
    if let Some(expected) = t.fixed_value(RAW_EVENT_KIND) {
        let Some(actual) = document.get(RAW_EVENT_KIND) else {
            return Err(refusal(
                FieldNotAllowed,
                RAW_EVENT_KIND,
                "",
                format!("{} requires raw_event_kind", t.id),
            ));
        };
        match compare(expected, actual) {
            Ok(()) => {}
            Err(Mismatch::WrongType(_)) => {
                return Err(refusal(
                    InvalidDocument,
                    RAW_EVENT_KIND,
                    value_text(actual),
                    "raw_event_kind is not a string",
                ));
            }
            Err(Mismatch::Differs(_)) => {
                return Err(refusal(
                    EventKindNotAllowed,
                    RAW_EVENT_KIND,
                    value_text(actual),
                    format!("{} does not read {} raw events", t.id, value_text(actual)),
                ));
            }
        }
    }

    let host = t.raw_event_kind.is_host_kind();
    for (key, value) in document {
        let allowed = key == TYPE.key
            || key == TYPE_VERSION.key
            || key == METHOD
            || key == RAW_EVENT_KIND
            || t.fixed_value(key).is_some()
            || t.operator_value(key).is_some();
        let allowed = allowed
            && if host {
                key != "sources"
            } else {
                !matches!(key.as_str(), "endpoint_scope" | "os_family")
            };
        if !allowed {
            return Err(refusal(
                FieldNotAllowed,
                key.as_str(),
                value_text(value),
                format!("{} does not take {key}", t.id),
            ));
        }
    }

    for fixed in t.fixed {
        if fixed.key == METHOD || fixed.key == RAW_EVENT_KIND {
            continue;
        }
        let Some(actual) = document.get(fixed.key) else {
            return Err(refusal(
                FieldNotAllowed,
                fixed.key,
                "",
                format!("{} requires {}", t.id, fixed.key),
            ));
        };
        match &fixed.value {
            DefinitionValue::Table(parts) => check_fixed_table(t, fixed.key, parts, actual)?,
            expected => check_fixed_value(t, fixed.key, expected, actual)?,
        }
    }

    check_operator_values(document, t)
}

/// Checks the top-level table `key` of a definition of `t` against the
/// table `parts` it fixes: an absent part is `FieldNotAllowed`, and a part
/// that differs, or one the fixed table lacks, `FieldFixed`.
fn check_fixed_table(
    t: &CatalogType,
    key: &str,
    parts: &[FixedValue],
    actual: &Value,
) -> Result<(), TrainingDefinitionRefusal> {
    use TrainingDefinitionRefusalCode::{FieldFixed, FieldNotAllowed, InvalidDocument};

    let Value::Table(table) = actual else {
        return Err(refusal(
            InvalidDocument,
            key,
            value_text(actual),
            format!("{key} is not a table"),
        ));
    };
    for part in parts {
        let path = format!("{key}.{}", part.key);
        let Some(value) = table.get(part.key) else {
            return Err(refusal(
                FieldNotAllowed,
                path.as_str(),
                "",
                format!("{} requires {path}", t.id),
            ));
        };
        check_fixed_value(t, &path, &part.value, value)?;
    }
    if let Some((part, value)) = table
        .iter()
        .find(|(part, _)| !parts.iter().any(|p| p.key == part.as_str()))
    {
        let path = format!("{key}.{part}");
        return Err(refusal(
            FieldFixed,
            path.as_str(),
            value_text(value),
            format!("{} fixes {key} without {part}", t.id),
        ));
    }
    Ok(())
}

/// Returns whether `value` is of `value_type`.
fn is_of_type(value_type: DefinitionValueType, value: &Value) -> bool {
    match value_type {
        DefinitionValueType::EndpointScope => match value {
            Value::String(scope) => scope == "all",
            Value::Table(table) if table.len() == 1 => table
                .get("groups")
                .and_then(Value::as_array)
                .is_some_and(|groups| {
                    let mut ids = HashSet::new();
                    !groups.is_empty()
                        && groups.iter().all(|group| {
                            group
                                .as_str()
                                .is_some_and(|id| !id.is_empty() && ids.insert(id))
                        })
                }),
            _ => false,
        },
        DefinitionValueType::String => value.is_str(),
        DefinitionValueType::Timestamp => timestamp(value).is_some(),
        DefinitionValueType::Integer => value.is_integer(),
        DefinitionValueType::Float => value.is_integer() || value.is_float(),
        DefinitionValueType::StringList => value
            .as_array()
            .is_some_and(|items| items.iter().all(Value::is_str)),
        DefinitionValueType::IntegerList => value
            .as_array()
            .is_some_and(|items| items.iter().all(Value::is_integer)),
        DefinitionValueType::Table => value.is_table(),
        DefinitionValueType::TableList => value
            .as_array()
            .is_some_and(|items| items.iter().all(Value::is_table)),
    }
}

/// Returns the timestamp `value` holds, a string in RFC 3339 with an
/// offset.
///
/// The syntax is checked before parsing because `jiff` parses the broader
/// Temporal syntax, which also takes a time without seconds and a time
/// zone annotation.
fn timestamp(value: &Value) -> Option<Timestamp> {
    value
        .as_str()
        .filter(|s| is_rfc3339_date_time(s))
        .and_then(|s| s.parse().ok())
}

/// Returns whether `s` has the syntax of an RFC 3339 `date-time`:
/// `YYYY-MM-DDTHH:MM:SS`, optional fractional seconds, then `Z` or
/// `±HH:MM`. `T` and `Z` may be lowercase, as RFC 3339 allows. The offset
/// is held to RFC 3339's range, hours 00–23 and minutes 00–59, because
/// `jiff` takes offset hours through 25; the values of the other fields
/// are left to the parser.
fn is_rfc3339_date_time(s: &str) -> bool {
    /// Returns the rest of `s` after `pattern`, where `d` matches an ASCII
    /// digit and `T` either case of `T`.
    fn strip<'a>(s: &'a [u8], pattern: &[u8]) -> Option<&'a [u8]> {
        let head = s.get(..pattern.len())?;
        let matches = head.iter().zip(pattern).all(|(c, p)| match p {
            b'd' => c.is_ascii_digit(),
            b'T' => c.eq_ignore_ascii_case(&b'T'),
            _ => c == p,
        });
        matches.then(|| s.get(pattern.len()..)).flatten()
    }

    let Some(mut rest) = strip(s.as_bytes(), b"dddd-dd-ddTdd:dd:dd") else {
        return false;
    };
    if let Some(fraction) = rest.strip_prefix(b".") {
        let digits = fraction.iter().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 {
            return false;
        }
        rest = fraction.get(digits..).unwrap_or_default();
    }
    match rest {
        [b'Z' | b'z'] => true,
        [b'+' | b'-', h1, h2, b':', m1, m2] => {
            [h1, h2, m1, m2].iter().all(|c| c.is_ascii_digit())
                && (*h1, *h2) <= (b'2', b'3')
                && *m1 <= b'5'
        }
        _ => false,
    }
}

/// Returns whether `value`, a list, string or table, is empty.
fn is_empty(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.is_empty(),
        Value::String(s) => s.is_empty(),
        Value::Table(table) => table.is_empty(),
        _ => false,
    }
}

/// Checks the operator values of a definition of `t`: each must be present
/// unless the catalog marks it optional, of its type and within its range.
fn check_operator_values(
    document: &Table,
    t: &CatalogType,
) -> Result<(), TrainingDefinitionRefusal> {
    use TrainingDefinitionRefusalCode::{BoundViolated, FieldNotAllowed, InvalidDocument};

    let mut window = HashMap::new();
    let mut min_window: Option<SignedDuration> = None;
    for operator_value in t.operator_values {
        let name = operator_value.name;
        let Some(value) = document.get(name) else {
            if operator_value.optional {
                continue;
            }
            return Err(refusal(
                FieldNotAllowed,
                name,
                "",
                format!("{} requires {name}", t.id),
            ));
        };
        if !is_of_type(operator_value.value_type, value) {
            return Err(refusal(
                InvalidDocument,
                name,
                value_text(value),
                format!("{name} is not a {:?}", operator_value.value_type),
            ));
        }
        match operator_value.range {
            Some(DefinitionValueRange::Integer { min, max }) => {
                if let Some(n) = value.as_integer()
                    && !(min..=max).contains(&n)
                {
                    return Err(refusal(
                        BoundViolated,
                        name,
                        n.to_string(),
                        format!("{name} must be within {min}..={max} for {}", t.id),
                    ));
                }
            }
            Some(DefinitionValueRange::NonEmpty) => {
                if is_empty(value) {
                    // An empty `sources` is refused as review-web refuses it.
                    return Err(if name == SOURCES {
                        refusal(InvalidDocument, name, "", "sources must not be empty")
                    } else {
                        refusal(
                            BoundViolated,
                            name,
                            value_text(value),
                            format!("{name} must not be empty"),
                        )
                    });
                }
            }
            Some(DefinitionValueRange::Window { min }) => {
                if let Some(at) = timestamp(value) {
                    window.insert(name, (at, value));
                }
                min_window = Some(min_window.map_or(min, |m| m.max(min)));
            }
            None => {}
        }
    }
    if let (Some(min), Some((start, _)), Some((end, end_value))) =
        (min_window, window.get(WINDOW_START), window.get(WINDOW_END))
        && end.duration_since(*start) < min
    {
        return Err(refusal(
            BoundViolated,
            WINDOW_END,
            value_text(end_value),
            format!("the training window of {} must span at least {min:#}", t.id),
        ));
    }
    Ok(())
}

/// Checks a custom definition of `method` (rule 5).
fn check_custom(document: &Table, method: ModelMethod) -> Result<(), TrainingDefinitionRefusal> {
    use TrainingDefinitionRefusalCode::{BoundViolated, EventKindNotAllowed};

    check_custom_keys(document, method)?;

    if let Some(Value::String(kind)) = document.get("raw_event_kind") {
        let allowed = match method {
            ModelMethod::Multidimension => multidimension_type_of(kind).is_some(),
            ModelMethod::Prefix => kind == PREFIX_RAW_EVENT_KIND,
            ModelMethod::Timeseries => NETWORK_RAW_EVENT_KINDS
                .iter()
                .any(|k| network_raw_event_kind_name(*k) == Some(kind.as_str())),
        };
        if !allowed {
            return Err(refusal(
                EventKindNotAllowed,
                "raw_event_kind",
                kind.as_str(),
                format!(
                    "the {} method does not take raw event kind {kind:?}",
                    method_name(method)
                ),
            ));
        }
    }

    if let Some(Value::Integer(batch_size)) = document.get("batch_size")
        && *batch_size > MAX_CUSTOM_BATCH_SIZE
    {
        return Err(refusal(
            BoundViolated,
            "batch_size",
            batch_size.to_string(),
            format!("batch_size is larger than {MAX_CUSTOM_BATCH_SIZE}"),
        ));
    }

    if method == ModelMethod::Multidimension {
        check_custom_column_transforms(document)?;
        check_custom_mixed_distance(document)?;
        check_custom_min_cluster_size(document)?;
    }
    Ok(())
}

/// Returns the `[csv]` part `part` of `document`, if `[csv]` is a table
/// holding it.
fn csv_part<'a>(document: &'a Table, part: &str) -> Option<&'a Value> {
    document
        .get(CSV)
        .and_then(Value::as_table)
        .and_then(|csv| csv.get(part))
}

/// Checks the `transform` of every `csv.format` column of a custom
/// `multidimension` definition that is a table holding one, in index order.
fn check_custom_column_transforms(document: &Table) -> Result<(), TrainingDefinitionRefusal> {
    use TrainingDefinitionRefusalCode::{BoundViolated, FieldNotAllowed, InvalidDocument};

    let Some(Value::Array(format)) = csv_part(document, "format") else {
        return Ok(());
    };
    let joint = csv_part(document, MIXED_DISTANCE).is_some();
    for (i, column) in format.iter().enumerate() {
        let Some(transform) = column.as_table().and_then(|c| c.get(COLUMN_TRANSFORM)) else {
            continue;
        };
        let key = format!("{CSV}.format[{i}]");
        let Value::String(name) = transform else {
            return Err(refusal(
                InvalidDocument,
                key.as_str(),
                value_text(transform),
                format!("the transform of {key} is not a string"),
            ));
        };
        if name != LOG1P {
            return Err(refusal(
                BoundViolated,
                key.as_str(),
                name.as_str(),
                format!("the transform of {key} must be \"{LOG1P}\""),
            ));
        }
        let numeric = column
            .get("data_type")
            .and_then(Value::as_str)
            .is_some_and(|data_type| NUMERIC_DATA_TYPES.contains(&data_type));
        if !numeric {
            return Err(refusal(
                FieldNotAllowed,
                key.as_str(),
                name.as_str(),
                format!("{key} takes a transform only with an int64 or float64 data_type"),
            ));
        }
        if joint {
            return Err(refusal(
                FieldNotAllowed,
                key.as_str(),
                name.as_str(),
                format!("{key} takes no transform in a definition with {CSV}.{MIXED_DISTANCE}"),
            ));
        }
    }
    Ok(())
}

/// Checks `[csv] mixed_distance` of a custom `multidimension` definition,
/// and, where it is present, the `algorithm` and `eps` it requires.
fn check_custom_mixed_distance(document: &Table) -> Result<(), TrainingDefinitionRefusal> {
    use TrainingDefinitionRefusalCode::{BoundViolated, InvalidDocument};

    const EPS: &str = "eps";

    let Some(mixed_distance) = csv_part(document, MIXED_DISTANCE) else {
        return Ok(());
    };
    let key = format!("{CSV}.{MIXED_DISTANCE}");
    let cap = match mixed_distance {
        Value::Table(table) if table.len() == 1 => {
            table.get(PREFIX_DISTANCE_CAP).and_then(Value::as_integer)
        }
        _ => None,
    };
    let Some(cap) = cap else {
        return Err(refusal(
            InvalidDocument,
            key.as_str(),
            value_text(mixed_distance),
            format!("{key} is not a table whose only key is an integer {PREFIX_DISTANCE_CAP}"),
        ));
    };
    if cap < 1 {
        return Err(refusal(
            BoundViolated,
            key.as_str(),
            value_text(mixed_distance),
            format!("{PREFIX_DISTANCE_CAP} of {key} must be at least 1"),
        ));
    }

    match document.get(ALGORITHM) {
        Some(Value::String(algorithm)) if algorithm != JOINT_ALGORITHM => {
            return Err(refusal(
                BoundViolated,
                ALGORITHM,
                algorithm.as_str(),
                format!("a definition with {key} takes only the algorithm \"{JOINT_ALGORITHM}\""),
            ));
        }
        Some(Value::String(_)) | None => {}
        Some(other) => {
            return Err(refusal(
                InvalidDocument,
                ALGORITHM,
                value_text(other),
                "algorithm is not a string",
            ));
        }
    }

    let Some(eps) = document.get(EPS) else {
        return Ok(());
    };
    let within = match eps {
        // An integer within (0, 1] is 1, so it needs no conversion to a
        // float.
        Value::Integer(eps) => *eps == 1,
        // `nan` and the infinities are outside (0, 1].
        Value::Float(eps) => *eps > 0.0 && *eps <= 1.0,
        other => {
            return Err(refusal(
                InvalidDocument,
                EPS,
                value_text(other),
                "eps is neither an integer nor a float",
            ));
        }
    };
    if within {
        Ok(())
    } else {
        Err(refusal(
            BoundViolated,
            EPS,
            value_text(eps),
            format!("eps of a definition with {key} must be within (0, 1]"),
        ))
    }
}

/// Checks the `min_cluster_size` of a custom `multidimension` definition,
/// if it holds one.
fn check_custom_min_cluster_size(document: &Table) -> Result<(), TrainingDefinitionRefusal> {
    use TrainingDefinitionRefusalCode::{BoundViolated, FieldNotAllowed, InvalidDocument};

    const MIN_CLUSTER_SIZE: &str = "min_cluster_size";

    let Some(value) = document.get(MIN_CLUSTER_SIZE) else {
        return Ok(());
    };
    let refuse =
        |code, message: String| Err(refusal(code, MIN_CLUSTER_SIZE, value_text(value), message));
    let Value::Integer(size) = value else {
        return refuse(
            InvalidDocument,
            format!("{MIN_CLUSTER_SIZE} is not an integer"),
        );
    };
    if clusters_by_prefixes(document) {
        return refuse(
            FieldNotAllowed,
            format!("{MIN_CLUSTER_SIZE} is not used when prefix columns form the clusters"),
        );
    }
    if *size < 1 {
        return refuse(
            BoundViolated,
            format!("{MIN_CLUSTER_SIZE} must be positive"),
        );
    }
    if *size < 2 && document.get(ALGORITHM).and_then(Value::as_str) == Some(HDBSCAN) {
        return refuse(
            BoundViolated,
            format!("{ALGORITHM} \"{HDBSCAN}\" requires a {MIN_CLUSTER_SIZE} of at least 2"),
        );
    }
    Ok(())
}

/// Returns whether the prefix columns of a `multidimension` definition form
/// its clusters: it has no `[csv] mixed_distance`, and at least one of its
/// prefix columns is in use.
///
/// This is `REconverge`'s own rule. An index out of range, a column of a type
/// without prefixes, a column of weight 0 and a column without a readable
/// type or weight are not in use.
fn clusters_by_prefixes(document: &Table) -> bool {
    if csv_part(document, MIXED_DISTANCE).is_some() {
        return false;
    }
    let (Some(Value::Array(format)), Some(Value::Array(prefix_columns))) = (
        csv_part(document, "format"),
        csv_part(document, "prefix_columns"),
    ) else {
        return false;
    };
    prefix_columns
        .iter()
        .filter_map(|index| usize::try_from(index.as_integer()?).ok())
        .filter_map(|index| format.get(index))
        .any(|column| {
            let has_prefixes = column
                .get("data_type")
                .and_then(Value::as_str)
                .is_some_and(|data_type| PREFIX_DATA_TYPES.contains(&data_type));
            let weighted = match column.get("weight") {
                Some(Value::Integer(weight)) => *weight != 0,
                Some(Value::Float(weight)) => *weight != 0.0,
                _ => false,
            };
            has_prefixes && weighted
        })
}

/// Checks that a custom definition of `method` holds every key the method
/// requires and none it rejects, and that the values it reads are of their
/// TOML types.
fn check_custom_keys(
    document: &Table,
    method: ModelMethod,
) -> Result<(), TrainingDefinitionRefusal> {
    use TrainingDefinitionRefusalCode::{FieldNotAllowed, InvalidDocument};

    let host = method == ModelMethod::Multidimension
        && document
            .get("raw_event_kind")
            .and_then(Value::as_str)
            .and_then(multidimension_type_of)
            .is_some_and(|t| t.raw_event_kind.is_host_kind());
    let rows = definition_keys(method);
    for (key, value) in document {
        if top_level_row(rows, key).is_some_and(|r| {
            matches!(
                r.status,
                DefinitionKeyStatus::Rejected | DefinitionKeyStatus::RequiredForCatalogType
            ) || (r.status == DefinitionKeyStatus::RequiredForHostKind && !host)
                || (r.status == DefinitionKeyStatus::RequiredForNonHostKind && host)
        }) {
            return Err(refusal(
                FieldNotAllowed,
                key.as_str(),
                value_text(value),
                format!(
                    "a custom {} definition does not take {key}",
                    method_name(method)
                ),
            ));
        }
    }
    for r in rows {
        if (r.status == DefinitionKeyStatus::Required
            || (r.status == DefinitionKeyStatus::RequiredForHostKind && host)
            || (r.status == DefinitionKeyStatus::RequiredForNonHostKind && !host))
            && !r.key.contains('.')
            && !document.contains_key(r.key)
        {
            return Err(refusal(
                FieldNotAllowed,
                r.key,
                "",
                format!(
                    "a custom {} definition requires {}",
                    method_name(method),
                    r.key
                ),
            ));
        }
    }

    for (key, value_type) in [
        ("raw_event_kind", DefinitionValueType::String),
        ("log_kind", DefinitionValueType::String),
        ("endpoint_scope", DefinitionValueType::EndpointScope),
        ("os_family", DefinitionValueType::String),
        ("batch_size", DefinitionValueType::Integer),
        (CSV, DefinitionValueType::Table),
    ] {
        if let Some(value) = document.get(key)
            && !is_of_type(value_type, value)
        {
            return Err(refusal(
                InvalidDocument,
                key,
                value_text(value),
                format!("{key} is not a {value_type:?}"),
            ));
        }
    }
    if let Some(Value::String(os)) = document.get("os_family")
        && !matches!(os.as_str(), "windows" | "linux")
    {
        return Err(refusal(
            InvalidDocument,
            "os_family",
            os.as_str(),
            "os_family must be windows or linux",
        ));
    }
    if let Some(Value::Table(csv)) = document.get(CSV) {
        for r in rows {
            if r.status == DefinitionKeyStatus::Required
                && let Some(part) = r.key.strip_prefix("csv.")
                && !csv.contains_key(part)
            {
                return Err(refusal(
                    FieldNotAllowed,
                    r.key,
                    "",
                    format!(
                        "a custom {} definition requires {}",
                        method_name(method),
                        r.key
                    ),
                ));
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TrainingDefinitionRefusalCode::{
        BoundViolated, EventKindNotAllowed, FieldFixed, FieldNotAllowed, InvalidDocument,
        ModelTypeVersionMismatch, UnknownField, UnknownModelType,
    };

    type Code = TrainingDefinitionRefusalCode;

    const METHODS: [ModelMethod; 3] = [
        ModelMethod::Multidimension,
        ModelMethod::Prefix,
        ModelMethod::Timeseries,
    ];

    /// Returns the value of the TOML text `text`.
    fn v(text: &str) -> Value {
        toml::from_str::<Table>(&format!("x = {text}"))
            .unwrap()
            .remove("x")
            .unwrap()
    }

    /// Returns `value` as TOML.
    fn toml_value(value: &DefinitionValue) -> Value {
        match value {
            DefinitionValue::String(s) => Value::String((*s).to_string()),
            DefinitionValue::Integer(i) => Value::Integer(*i),
            DefinitionValue::Float(f) => Value::Float(*f),
            DefinitionValue::IntegerList(list) => {
                Value::Array(list.iter().map(|i| Value::Integer(*i)).collect())
            }
            DefinitionValue::Table(fields) => Value::Table(toml_table(fields)),
            DefinitionValue::TableList(tables) => Value::Array(
                tables
                    .iter()
                    .map(|fields| Value::Table(toml_table(fields)))
                    .collect(),
            ),
        }
    }

    fn toml_table(fields: &[FixedValue]) -> Table {
        fields
            .iter()
            .map(|f| (f.key.to_string(), toml_value(&f.value)))
            .collect()
    }

    /// The values the operator sets in every complete definition: a window
    /// of exactly 7 days.
    fn operator_values() -> Table {
        toml::from_str(
            r#"
            sources = ["sensor-a"]
            window_start = "2026-01-01T00:00:00Z"
            window_end = "2026-01-08T00:00:00+00:00"
            batch_size = 1000000
            max_event_id_num = 50
            suspicious_tokens = "tokens"
            [data_store]
            server_name = "store-1"
            "#,
        )
        .unwrap()
    }

    /// A complete `http_url` v4 definition.
    fn http_url() -> Table {
        let t = clustering_model_type("http_url").unwrap();
        let mut table = operator_values();
        table.insert("type".to_string(), v(r#""http_url""#));
        table.insert("type_version".to_string(), v("4"));
        table.extend(toml_table(t.fixed));
        table
    }

    /// A valid custom definition of `method`.
    fn custom(method: ModelMethod) -> Table {
        let mut table = operator_values();
        let text = match method {
            ModelMethod::Multidimension => {
                r#"
                type = "custom"
                method = "multidimension"
                raw_event_kind = "http"
                algorithm = "dbscan"
                eps = 2.0
                precision = 2
                numbers_of_top_n = []
                min_token_length = 2
                long_pattern_len = 16000
                [csv]
                reader = { delimiter = 9 }
                format = [{ name = "a" }]
                "#
            }
            ModelMethod::Prefix => {
                r#"
                type = "custom"
                method = "prefix"
                raw_event_kind = "log"
                log_kind = "syslog"
                min_token_length = 2
                long_pattern_len = 16000
                "#
            }
            ModelMethod::Timeseries => {
                r#"
                type = "custom"
                method = "timeseries"
                raw_event_kind = "conn"
                algorithm = "dbscan"
                eps = 2
                precision = 2
                numbers_of_top_n = [1, 2]
                slot_size = 300
                min_cluster_size = 3
                transform = "none"
                "#
            }
        };
        table.extend(toml::from_str::<Table>(text).unwrap());
        table
    }

    /// A complete definition of the time-series type `id` at version 1, of
    /// which only the type and its version are taken from `id` when the type
    /// fixes nothing.
    fn series(id: &str) -> Table {
        let t = time_series_type(id).unwrap();
        let mut table = operator_values();
        table.remove("suspicious_tokens");
        table.insert("type".to_string(), Value::String(id.to_string()));
        table.insert("type_version".to_string(), v("1"));
        table.extend(toml_table(t.fixed));
        table
    }

    fn series_v1(id: &str) -> ClusteringModelTypeRef {
        ClusteringModelTypeRef::Catalog {
            id: id.to_string(),
            version: 1,
        }
    }

    fn with(mut table: Table, key: &str, value: Value) -> Table {
        table.insert(key.to_string(), value);
        table
    }

    fn without(mut table: Table, key: &str) -> Table {
        assert!(table.remove(key).is_some(), "{key} is not in the table");
        table
    }

    fn csv_mut(table: &mut Table) -> &mut Table {
        table.get_mut(CSV).unwrap().as_table_mut().unwrap()
    }

    fn check(table: &Table) -> Result<ClusteringModelTypeRef, TrainingDefinitionRefusal> {
        check_training_definition(&toml::to_string(table).unwrap())
    }

    /// Returns the code, key and value of the refusal of `table`.
    fn refused(table: &Table) -> (Code, String, String) {
        let refusal = check(table).unwrap_err();
        assert_ne!(refusal.message, "");
        assert_eq!(refusal.to_string(), refusal.message);
        (refusal.code, refusal.key, refusal.value)
    }

    fn r(code: Code, key: &str, value: &str) -> (Code, String, String) {
        (code, key.to_string(), value.to_string())
    }

    fn http_url_v4() -> ClusteringModelTypeRef {
        ClusteringModelTypeRef::Catalog {
            id: "http_url".to_string(),
            version: 4,
        }
    }

    #[test]
    fn refusal_codes_are_exactly_eight() {
        let all = [
            InvalidDocument,
            UnknownField,
            UnknownModelType,
            ModelTypeVersionMismatch,
            EventKindNotAllowed,
            FieldFixed,
            FieldNotAllowed,
            BoundViolated,
        ];
        for code in all {
            // Exhaustive: a ninth case fails to compile here.
            match code {
                InvalidDocument
                | UnknownField
                | UnknownModelType
                | ModelTypeVersionMismatch
                | EventKindNotAllowed
                | FieldFixed
                | FieldNotAllowed
                | BoundViolated => {}
            }
        }
    }

    #[test]
    fn items_are_reachable_from_the_crate_root() {
        let check: fn(&str) -> Result<ClusteringModelTypeRef, crate::TrainingDefinitionRefusal> =
            crate::check_training_definition;
        let refusal = check("").unwrap_err();
        let _: crate::TrainingDefinitionRefusalCode = refusal.code;
        let keys: &[crate::DefinitionKey] = crate::definition_keys(ModelMethod::Prefix);
        assert_eq!(
            keys.first().map(|k| k.status),
            Some(crate::DefinitionKeyStatus::Required)
        );
        let defaults: &[FixedValue] = crate::custom_defaults(ModelMethod::Prefix);
        assert_ne!(defaults, []);
        assert!(crate::custom_csv_default("http").is_some());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn key_table_matches_the_contract() {
        use DefinitionKeyStatus::{
            AbsentMeans, Rejected, Required, RequiredForCatalogType, RequiredForHostKind,
            RequiredForNonHostKind,
        };

        let rows = |method| -> Vec<(&str, DefinitionKeyStatus)> {
            definition_keys(method)
                .iter()
                .map(|k| (k.key, k.status))
                .collect()
        };
        let common_head = [
            ("type", Required),
            ("type_version", RequiredForCatalogType),
            ("raw_event_kind", Required),
        ];
        let common_middle = [
            ("method", Required),
            ("sources", Required),
            ("endpoint_scope", Rejected),
            ("os_family", Rejected),
            ("window_start", Required),
            ("window_end", Required),
            ("data_store", Required),
            ("batch_size", Required),
            ("max_event_id_num", Required),
            ("suspicious_tokens", AbsentMeans),
        ];
        let series_keys = [
            ("slot_size", Rejected),
            ("group_by", Rejected),
            ("threat_role", Rejected),
            ("min_cluster_size", Rejected),
            ("transform", Rejected),
        ];
        let timeseries_keys = [
            ("slot_size", Required),
            ("group_by", AbsentMeans),
            ("threat_role", RequiredForCatalogType),
            ("min_cluster_size", Required),
            ("transform", Required),
        ];

        let mut multidimension = common_head.to_vec();
        multidimension.push(("log_kind", Rejected));
        multidimension.extend(common_middle.map(|(key, status)| {
            (
                key,
                match key {
                    "sources" => RequiredForNonHostKind,
                    "endpoint_scope" | "os_family" => RequiredForHostKind,
                    _ => status,
                },
            )
        }));
        multidimension.extend([
            ("algorithm", Required),
            ("eps", Required),
            ("precision", Required),
            ("numbers_of_top_n", Required),
            ("min_token_length", Required),
            ("long_pattern_len", Required),
            ("max_data_len", AbsentMeans),
            ("max_token_length", Rejected),
            ("csv", Required),
            ("csv.reader", Required),
            ("csv.format", Required),
            ("csv.time_column", AbsentMeans),
            ("csv.count_columns", AbsentMeans),
            ("csv.prefix_columns", AbsentMeans),
            ("csv.slot_sizes", AbsentMeans),
            ("csv.mixed_distance", AbsentMeans),
        ]);
        multidimension.extend(series_keys.map(|(key, status)| match key {
            "min_cluster_size" => (key, AbsentMeans),
            _ => (key, status),
        }));
        assert_eq!(rows(ModelMethod::Multidimension), multidimension);

        let mut prefix = common_head.to_vec();
        prefix.push(("log_kind", Required));
        prefix.extend(common_middle);
        prefix.extend([
            ("algorithm", Rejected),
            ("eps", Rejected),
            ("precision", Rejected),
            ("numbers_of_top_n", Rejected),
            ("min_token_length", Required),
            ("long_pattern_len", Required),
            ("max_data_len", AbsentMeans),
            ("max_token_length", AbsentMeans),
            ("csv", Rejected),
        ]);
        prefix.extend(series_keys);
        assert_eq!(rows(ModelMethod::Prefix), prefix);

        let mut timeseries = common_head.to_vec();
        timeseries.push(("log_kind", Rejected));
        timeseries.extend(common_middle);
        timeseries.extend([
            ("algorithm", Required),
            ("eps", Required),
            ("precision", Required),
            ("numbers_of_top_n", Required),
            ("min_token_length", Rejected),
            ("long_pattern_len", Rejected),
            ("max_data_len", Rejected),
            ("max_token_length", Rejected),
            ("csv", Rejected),
        ]);
        timeseries.extend(timeseries_keys);
        assert_eq!(rows(ModelMethod::Timeseries), timeseries);

        // Every absent-means row states its meaning; the fill rules appear in
        // the multidimension entries only.
        let note = |method, key| {
            definition_keys(method)
                .iter()
                .find(|k| k.key == key)
                .unwrap()
                .note
        };
        for method in METHODS {
            for k in definition_keys(method) {
                if k.status == AbsentMeans {
                    assert!(k.note.is_some(), "{method:?} {}", k.key);
                }
            }
            assert_eq!(
                note(method, "suspicious_tokens"),
                Some("Absent means no model indicator is used.")
            );
        }
        assert_eq!(
            note(ModelMethod::Multidimension, "eps"),
            Some("In a centroid model no cluster has a smaller radius.")
        );
        assert_eq!(
            note(ModelMethod::Timeseries, "eps"),
            Some("No cluster has a smaller radius.")
        );
        assert_eq!(note(ModelMethod::Prefix, "eps"), None);
        for method in [ModelMethod::Multidimension, ModelMethod::Prefix] {
            assert_eq!(
                note(method, "max_data_len"),
                Some("Absent means no length limit.")
            );
        }
        assert_eq!(
            note(ModelMethod::Prefix, "max_token_length"),
            Some("Absent means no limit.")
        );
        assert_eq!(
            note(ModelMethod::Prefix, "raw_event_kind"),
            Some("Always \"log\".")
        );
        let top_n = note(ModelMethod::Multidimension, "numbers_of_top_n").unwrap();
        assert!(top_n.contains("336") && top_n.contains("30"), "{top_n}");
        let slot_sizes = note(ModelMethod::Multidimension, "csv.slot_sizes").unwrap();
        assert!(slot_sizes.contains("3600"), "{slot_sizes}");
        assert!(
            note(ModelMethod::Multidimension, "csv.prefix_columns")
                .unwrap()
                .contains("centroid")
        );
        assert_eq!(
            note(ModelMethod::Multidimension, "csv.mixed_distance"),
            Some("Absent means no joint distance, and the approach follows from prefix_columns.")
        );
        assert_eq!(
            note(ModelMethod::Multidimension, "min_cluster_size"),
            Some(
                "Absent means 3. Not taken when prefix columns form the clusters, that is, with \
                 a prefix column in use and no csv.mixed_distance."
            )
        );
        // The column `transform` is documented on the `csv.format` row; the
        // top-level `transform` stays the time-series key.
        assert_eq!(
            note(ModelMethod::Multidimension, "csv.format"),
            Some(
                "A column may hold transform = \"log1p\", on an int64 or float64 column only, \
                 and not in a definition with csv.mixed_distance."
            )
        );
        assert_eq!(
            definition_keys(ModelMethod::Multidimension)
                .iter()
                .find(|k| k.key == "transform")
                .map(|k| (k.status, k.note)),
            Some((Rejected, None))
        );
        assert_eq!(
            note(ModelMethod::Timeseries, "numbers_of_top_n"),
            Some(
                "When shorter than the slots of a window, an empty list included, each \
                 remaining slot uses 30."
            )
        );
        assert_eq!(
            note(ModelMethod::Timeseries, "group_by"),
            Some("Absent means the source policies are not grouped.")
        );
        for key in ["slot_size", "threat_role", "min_cluster_size", "transform"] {
            assert_eq!(note(ModelMethod::Timeseries, key), None, "{key}");
        }
        for method in METHODS {
            for k in definition_keys(method) {
                let fill = k
                    .note
                    .is_some_and(|n| n.contains("336") || n.contains("3600"));
                assert_eq!(
                    fill,
                    method == ModelMethod::Multidimension
                        && ["numbers_of_top_n", "csv.slot_sizes"].contains(&k.key),
                    "{method:?} {}",
                    k.key
                );
            }
        }
    }

    #[test]
    fn custom_defaults_match_the_contract() {
        let defaults = |method| -> Vec<(&str, DefinitionValue)> {
            custom_defaults(method)
                .iter()
                .map(|f| (f.key, f.value))
                .collect()
        };
        let type_ = ("type", DefinitionValue::String("custom"));
        let batch_size = ("batch_size", DefinitionValue::Integer(1_000_000));
        let max_event_id_num = ("max_event_id_num", DefinitionValue::Integer(25));
        let algorithm = ("algorithm", DefinitionValue::String("dbscan"));
        let eps = ("eps", DefinitionValue::Float(2.0));
        let precision = ("precision", DefinitionValue::Integer(2));
        let top_n = ("numbers_of_top_n", DefinitionValue::IntegerList(&[]));
        let min_token_length = ("min_token_length", DefinitionValue::Integer(2));
        let long_pattern_len = ("long_pattern_len", DefinitionValue::Integer(16000));
        let min_cluster_size = ("min_cluster_size", DefinitionValue::Integer(3));
        let transform = ("transform", DefinitionValue::String("none"));
        assert_eq!(
            defaults(ModelMethod::Multidimension),
            [
                type_,
                batch_size,
                max_event_id_num,
                algorithm,
                eps,
                precision,
                top_n,
                min_token_length,
                long_pattern_len,
                min_cluster_size,
            ]
        );
        assert_eq!(
            defaults(ModelMethod::Prefix),
            [
                type_,
                batch_size,
                max_event_id_num,
                min_token_length,
                long_pattern_len,
            ]
        );
        assert_eq!(
            defaults(ModelMethod::Timeseries),
            [
                type_,
                batch_size,
                max_event_id_num,
                algorithm,
                eps,
                precision,
                top_n,
                min_cluster_size,
                transform,
            ]
        );
        // No default is given for a key the method rejects.
        for method in METHODS {
            for f in custom_defaults(method) {
                let row = definition_keys(method)
                    .iter()
                    .find(|k| k.key == f.key)
                    .unwrap();
                assert_ne!(row.status, DefinitionKeyStatus::Rejected, "{}", f.key);
            }
        }

        let http_url = clustering_model_type("http_url").unwrap();
        assert_eq!(
            custom_csv_default("http").map(DefinitionValue::Table),
            http_url.fixed_value(CSV).copied()
        );
        let http = custom_csv_default("http").unwrap();
        assert_eq!(http.len(), 6);
        assert!(http.iter().any(|f| f.key == "slot_sizes"));
        let tls_sni = clustering_model_type("tls_sni").unwrap();
        assert_eq!(
            custom_csv_default("tls").map(DefinitionValue::Table),
            tls_sni.fixed_value(CSV).copied()
        );
        assert_eq!(custom_csv_default("tls").map(<[FixedValue]>::len), Some(6));
        let dns_query = clustering_model_type("dns_query").unwrap();
        assert_eq!(
            custom_csv_default("dns").map(DefinitionValue::Table),
            dns_query.fixed_value(CSV).copied()
        );
        assert_eq!(custom_csv_default("dns").map(<[FixedValue]>::len), Some(6));
        let conn_shape = clustering_model_type("conn_shape").unwrap();
        assert_eq!(
            custom_csv_default("conn").map(DefinitionValue::Table),
            conn_shape.fixed_value(CSV).copied()
        );
        assert_eq!(custom_csv_default("conn").map(<[FixedValue]>::len), Some(5));
        for kind in ["log", "", "HTTP"] {
            assert_eq!(custom_csv_default(kind), None, "{kind}");
        }
    }

    fn host_definition(os: &str, custom: bool) -> Table {
        let id = format!("process_command_line_{os}");
        let t = clustering_model_type(&id).unwrap();
        let mut table = operator_values();
        table.remove("sources");
        table.insert("endpoint_scope".into(), v(r#""all""#));
        table.extend(toml_table(t.fixed));
        table.insert(
            "type".into(),
            Value::String(if custom { "custom" } else { t.id }.into()),
        );
        if !custom {
            table.insert("type_version".into(), v("2"));
        }
        table
    }

    #[test]
    // Keep the complete contract scenario together.
    #[allow(clippy::too_many_lines)]
    fn host_definition_contract() {
        for os in ["windows", "linux"] {
            let t = clustering_model_type(&format!("process_command_line_{os}")).unwrap();
            assert_eq!(
                custom_csv_default("process_create").map(DefinitionValue::Table),
                t.fixed_value("csv").copied()
            );
            for custom in [false, true] {
                let table = host_definition(os, custom);
                for scope in [
                    r#""all""#,
                    r#"{ groups = ["a"] }"#,
                    r#"{ groups = ["b", "a"] }"#,
                ] {
                    assert!(check(&with(table.clone(), "endpoint_scope", v(scope))).is_ok());
                }
                for key in ["endpoint_scope", "os_family"] {
                    assert_eq!(
                        refused(&without(table.clone(), key)),
                        r(FieldNotAllowed, key, "")
                    );
                    let wrong = v("1");
                    assert_eq!(
                        refused(&with(table.clone(), key, wrong.clone())),
                        r(InvalidDocument, key, &value_text(&wrong))
                    );
                }
                assert_eq!(
                    refused(&with(table.clone(), "sources", v(r#"["sensor"]"#))),
                    r(FieldNotAllowed, "sources", r#"["sensor"]"#)
                );
                for scope in [
                    r#""none""#,
                    "[]",
                    "{}",
                    "1",
                    "true",
                    "{ groups = [] }",
                    r#"{ groups = ["a", "a"] }"#,
                    r#"{ groups = [""] }"#,
                    "{ groups = [1] }",
                    r#"{ groups = "a" }"#,
                    r#"{ groups = ["a"], extra = 1 }"#,
                    r#"{ other = ["a"] }"#,
                ] {
                    let value = v(scope);
                    assert_eq!(
                        refused(&with(table.clone(), "endpoint_scope", value.clone())),
                        r(InvalidDocument, "endpoint_scope", &value_text(&value))
                    );
                }
                for other in ["windows", "linux", "macos", ""] {
                    let changed = with(table.clone(), "os_family", Value::String(other.into()));
                    if other == os || (custom && matches!(other, "windows" | "linux")) {
                        assert!(check(&changed).is_ok());
                    } else {
                        assert_eq!(
                            refused(&changed),
                            r(
                                if custom { InvalidDocument } else { FieldFixed },
                                "os_family",
                                other
                            )
                        );
                    }
                }
            }
        }
        for method in METHODS {
            for key in ["endpoint_scope", "os_family"] {
                assert_eq!(
                    refused(&with(custom(method), key, v(r#""all""#))),
                    r(FieldNotAllowed, key, "all")
                );
                let row = definition_keys(method)
                    .iter()
                    .find(|r| r.key == key)
                    .unwrap();
                assert_eq!(row.note, None);
                assert!(!custom_defaults(method).iter().any(|v| v.key == key));
            }
        }
        for key in ["endpoint_scope", "os_family"] {
            assert_eq!(
                refused(&with(http_url(), key, v(r#""all""#))),
                r(FieldNotAllowed, key, "all")
            );
        }
        for kind in [None, Some(v("1")), Some(v(r#""unknown""#))] {
            let mut table = custom(ModelMethod::Multidimension);
            table.remove("raw_event_kind");
            if let Some(kind) = kind {
                table.insert("raw_event_kind".into(), kind);
            }
            table.insert("endpoint_scope".into(), v(r#""all""#));
            assert_eq!(refused(&table), r(FieldNotAllowed, "endpoint_scope", "all"));
        }
        let mut prefix = custom(ModelMethod::Prefix);
        prefix.insert("raw_event_kind".into(), v(r#""process_create""#));
        assert_eq!(
            refused(&prefix),
            r(EventKindNotAllowed, "raw_event_kind", "process_create")
        );
    }

    #[test]
    fn complete_definitions_pass() {
        assert_eq!(check(&http_url()), Ok(http_url_v4()));
        assert_eq!(
            check(&without(http_url(), "suspicious_tokens")),
            Ok(http_url_v4())
        );
        for method in METHODS {
            assert_eq!(
                check(&custom(method)),
                Ok(ClusteringModelTypeRef::Custom),
                "{method:?}"
            );
            let minimal = without(custom(method), "suspicious_tokens");
            assert_eq!(check(&minimal), Ok(ClusteringModelTypeRef::Custom));
        }
        let mut full = custom(ModelMethod::Multidimension);
        full.insert("max_data_len".to_string(), v("30"));
        let csv = csv_mut(&mut full);
        for (part, value) in [
            ("time_column", "0"),
            ("count_columns", "[0]"),
            ("prefix_columns", "[0]"),
            ("slot_sizes", "[60]"),
        ] {
            csv.insert(part.to_string(), v(value));
        }
        assert_eq!(check(&full), Ok(ClusteringModelTypeRef::Custom));
        // The setting's former name is not a [csv] part.
        let mut renamed = full.clone();
        let csv = csv_mut(&mut renamed);
        let slot_sizes = csv.remove("slot_sizes").unwrap();
        csv.insert("time_intervals".to_string(), slot_sizes);
        assert_eq!(
            refused(&renamed),
            r(UnknownField, "csv.time_intervals", "[60]")
        );
        let mut full = custom(ModelMethod::Prefix);
        full.insert("max_data_len".to_string(), v("30"));
        full.insert("max_token_length".to_string(), v("40"));
        assert_eq!(check(&full), Ok(ClusteringModelTypeRef::Custom));
    }

    #[test]
    fn rule_1_parse_and_method() {
        let refusal = check_training_definition("type = ").unwrap_err();
        assert_eq!(refusal.code, InvalidDocument);
        assert_eq!(refusal.key, "");
        assert_ne!(refusal.value, "");
        assert!(refusal.message.contains(&refusal.value));

        // The method precedes the type, whatever is wrong with either.
        for base in [
            http_url(),
            series("server_daily_tls"),
            custom(ModelMethod::Prefix),
        ] {
            for (method, value) in [
                (None, ""),
                (Some(v("[1]")), "[1]"),
                (Some(v(r#""distribution""#)), "distribution"),
            ] {
                let table = match method {
                    Some(method) => with(base.clone(), "method", method),
                    None => without(base.clone(), "method"),
                };
                for fault in [
                    with(table.clone(), "type", v(r#""nope""#)),
                    with(table.clone(), "type", v("1")),
                    without(table.clone(), "type"),
                    with(table.clone(), "type_version", v("7")),
                    with(table.clone(), "event_kind", v(r#""http""#)),
                    table,
                ] {
                    assert_eq!(
                        refused(&fault),
                        r(InvalidDocument, "method", value),
                        "{value:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn rule_2_type_and_version() {
        assert_eq!(
            refused(&without(http_url(), "type")),
            r(InvalidDocument, "type", "")
        );
        assert_eq!(
            refused(&with(http_url(), "type", v("1"))),
            r(InvalidDocument, "type", "1")
        );
        assert_eq!(
            refused(&with(http_url(), "type", v(r#""no_such_type""#))),
            r(UnknownModelType, "type", "no_such_type")
        );
        assert_eq!(
            refused(&with(custom(ModelMethod::Prefix), "type", v(r#""Custom""#))),
            r(UnknownModelType, "type", "Custom")
        );
        // The type precedes an unknown key.
        let unknown = with(http_url(), "event_kind", v(r#""http""#));
        assert_eq!(
            refused(&with(unknown, "type", v(r#""nope""#))),
            r(UnknownModelType, "type", "nope")
        );

        let version_refusals = [
            (Some("0"), r(ModelTypeVersionMismatch, "type_version", "0")),
            (Some("1"), r(ModelTypeVersionMismatch, "type_version", "1")),
            (Some("2"), r(ModelTypeVersionMismatch, "type_version", "2")),
            (Some("3"), r(ModelTypeVersionMismatch, "type_version", "3")),
            (Some("5"), r(ModelTypeVersionMismatch, "type_version", "5")),
            (None, r(ModelTypeVersionMismatch, "type_version", "")),
            (Some(r#""3""#), r(InvalidDocument, "type_version", "3")),
        ];
        let later_faults = [
            with(http_url(), "eps", v("3.0")),
            with(http_url(), "event_kind", v(r#""http""#)),
            with(http_url(), "batch_size", v(r#""large""#)),
            with(http_url(), "method", v(r#""prefix""#)),
            without(http_url(), "sources"),
            with(http_url(), "raw_event_kind", v(r#""log""#)),
        ];
        for (version, expected) in version_refusals {
            for fault in later_faults.iter().cloned().chain([http_url()]) {
                let table = match version {
                    Some(version) => with(fault, "type_version", v(version)),
                    None => without(fault, "type_version"),
                };
                assert_eq!(refused(&table), expected, "{version:?}");
            }
        }
    }

    #[test]
    fn process_command_line_types_are_accepted_at_version_2_only() {
        let definitions = [
            (
                "process_command_line_windows",
                host_definition("windows", false),
            ),
            (
                "process_command_line_linux",
                host_definition("linux", false),
            ),
        ];
        for (id, table) in definitions {
            assert_eq!(clustering_model_type(id).map(|t| t.version), Some(2));
            assert_eq!(
                check(&table),
                Ok(ClusteringModelTypeRef::Catalog {
                    id: id.to_string(),
                    version: 2,
                }),
                "{id}"
            );
            assert_eq!(
                refused(&with(table, "type_version", v("1"))),
                r(ModelTypeVersionMismatch, "type_version", "1"),
                "{id}"
            );
        }
    }

    #[test]
    fn rule_2_type_is_looked_up_by_method() {
        // A time-series type that only Hog uses, and a clustering model type,
        // are unknown to timeseries.
        for id in [
            "host_daily_rdp",
            "host_daily_external_inbound",
            "server_daily_external_rdp",
            "host_daily_external_sent_bytes",
            "network_daily_activity_source",
            "network_daily_activity_destination",
            "network_daily_sent_bytes",
            "network_daily_response_bytes",
            "network_daily_dns",
            "network_daily_rdp_destination",
            "network_daily_rdp_source",
            "network_daily_http",
            "network_daily_tls_source",
            "network_daily_tls_destination",
            "http_url",
        ] {
            let table = with(
                series("server_daily_tls"),
                "type",
                Value::String(id.to_string()),
            );
            assert_eq!(refused(&table), r(UnknownModelType, "type", id), "{id}");
        }
        // A time-series type is unknown to the other methods.
        for method in ["multidimension", "prefix"] {
            for base in [http_url(), series("server_daily_tls")] {
                let table = with(base, "method", Value::String(method.to_string()));
                let table = with(table, "type", v(r#""server_daily_tls""#));
                assert_eq!(
                    refused(&table),
                    r(UnknownModelType, "type", "server_daily_tls"),
                    "{method}"
                );
            }
        }
        // `type_version` is checked against the type found.
        for (version, expected) in [
            (Some("2"), r(ModelTypeVersionMismatch, "type_version", "2")),
            (None, r(ModelTypeVersionMismatch, "type_version", "")),
            (Some(r#""1""#), r(InvalidDocument, "type_version", "1")),
        ] {
            let base = with(series("server_daily_tls"), "eps", v("3.0"));
            let table = match version {
                Some(version) => with(base, "type_version", v(version)),
                None => without(base, "type_version"),
            };
            assert_eq!(refused(&table), expected, "{version:?}");
        }
    }

    #[test]
    fn rule_3_unknown_keys() {
        for base in [http_url(), custom(ModelMethod::Prefix)] {
            assert_eq!(
                refused(&without(base.clone(), "method")),
                r(InvalidDocument, "method", "")
            );
            assert_eq!(
                refused(&with(base.clone(), "method", v("[1]"))),
                r(InvalidDocument, "method", "[1]")
            );
            assert_eq!(
                refused(&with(base.clone(), "method", v(r#""distribution""#))),
                r(InvalidDocument, "method", "distribution")
            );
            // The method precedes an unknown key.
            let unknown = with(base.clone(), "event_kind", v(r#""http""#));
            assert_eq!(
                refused(&without(unknown, "method")),
                r(InvalidDocument, "method", "")
            );
        }

        // An unknown key precedes every later rule.
        for base in METHODS.map(custom).into_iter().chain([http_url()]) {
            let table = with(base, "event_kind", v(r#""http""#));
            assert_eq!(
                refused(&with(table.clone(), "batch_size", v(r#""large""#))),
                r(UnknownField, "event_kind", "http")
            );
            assert_eq!(
                refused(&without(table, "sources")),
                r(UnknownField, "event_kind", "http")
            );
        }
        assert_eq!(
            refused(&with(http_url(), "csv.reader", v("1"))),
            r(UnknownField, "csv.reader", "1")
        );

        // The time-series keys are rejected by multidimension and prefix, and
        // known to timeseries; a custom multidimension definition takes
        // `min_cluster_size` alone.
        for key in [
            "slot_size",
            "group_by",
            "threat_role",
            "min_cluster_size",
            "transform",
        ] {
            for method in [ModelMethod::Multidimension, ModelMethod::Prefix] {
                let table = with(custom(method), key, v("1"));
                if method == ModelMethod::Multidimension && key == "min_cluster_size" {
                    assert_eq!(check(&table), Ok(ClusteringModelTypeRef::Custom));
                } else {
                    assert_eq!(refused(&table), r(FieldNotAllowed, key, "1"));
                }
            }
            assert_eq!(
                refused(&with(http_url(), key, v("1"))),
                r(FieldNotAllowed, key, "1")
            );
            let table = with(custom(ModelMethod::Timeseries), key, v("1"));
            if key == "threat_role" {
                assert_eq!(refused(&table), r(FieldNotAllowed, key, "1"));
            } else {
                assert_eq!(check(&table), Ok(ClusteringModelTypeRef::Custom), "{key}");
            }
        }

        // A key directly inside [csv] outside the key table is unknown.
        for mut table in [http_url(), custom(ModelMethod::Multidimension)] {
            csv_mut(&mut table).insert("delimiter".to_string(), v("9"));
            assert_eq!(refused(&table), r(UnknownField, "csv.delimiter", "9"));
        }
    }

    #[test]
    fn http_url_fixed_values() {
        assert_eq!(check(&with(http_url(), "eps", v("5"))), Ok(http_url_v4()));
        assert_eq!(check(&with(http_url(), "eps", v("5.0"))), Ok(http_url_v4()));
        assert_eq!(
            refused(&with(http_url(), "eps", v("3.0"))),
            r(FieldFixed, "eps", "3.0")
        );
        assert_eq!(
            refused(&with(http_url(), "eps", v(r#""5.0""#))),
            r(InvalidDocument, "eps", "5.0")
        );
        assert_eq!(
            refused(&with(http_url(), "precision", v("2.0"))),
            r(InvalidDocument, "precision", "2.0")
        );
        assert_eq!(
            refused(&with(http_url(), "algorithm", v(r#""optics""#))),
            r(FieldFixed, "algorithm", "optics")
        );
        assert_eq!(
            refused(&with(http_url(), "numbers_of_top_n", v("[30]"))),
            r(FieldFixed, "numbers_of_top_n", "[30]")
        );
        assert_eq!(
            refused(&with(http_url(), "method", v(r#""prefix""#))),
            r(FieldFixed, "method", "prefix")
        );
        assert_eq!(
            refused(&with(http_url(), "raw_event_kind", v(r#""log""#))),
            r(EventKindNotAllowed, "raw_event_kind", "log")
        );
        assert_eq!(
            refused(&with(http_url(), "raw_event_kind", v("3"))),
            r(InvalidDocument, "raw_event_kind", "3")
        );
        assert_eq!(
            refused(&without(http_url(), "raw_event_kind")),
            r(FieldNotAllowed, "raw_event_kind", "")
        );

        let mut table = http_url();
        csv_mut(&mut table).insert("prefix_columns".to_string(), v("[14]"));
        assert_eq!(refused(&table), r(FieldFixed, "csv.prefix_columns", "[14]"));
        let mut table = http_url();
        csv_mut(&mut table).insert("reader".to_string(), v("{ delimiter = 9 }"));
        assert_eq!(
            refused(&table),
            r(FieldFixed, "csv.reader", "{ delimiter = 9 }")
        );
        let mut table = http_url();
        csv_mut(&mut table).insert(
            "reader".to_string(),
            v("{ delimiter = 9, quote = 0, x = 1 }"),
        );
        assert_eq!(refused(&table).1, "csv.reader");
        let mut table = http_url();
        csv_mut(&mut table).insert("reader".to_string(), v("1"));
        assert_eq!(refused(&table), r(InvalidDocument, "csv.reader", "1"));
        let table = with(http_url(), CSV, v(r#""bad""#));
        assert_eq!(refused(&table), r(InvalidDocument, "csv", "bad"));
    }

    fn format_mut(table: &mut Table) -> &mut Vec<Value> {
        csv_mut(table)
            .get_mut("format")
            .unwrap()
            .as_array_mut()
            .unwrap()
    }

    #[test]
    fn http_url_format_columns() {
        // One changed weight, given as an integer or a float.
        let mut table = http_url();
        let column = format_mut(&mut table)[15].as_table_mut().unwrap();
        column.insert("weight".to_string(), v("1"));
        let text = value_text(&format_mut(&mut table)[15]);
        assert!(text.contains("uri"), "{text}");
        assert_eq!(refused(&table), r(FieldFixed, "csv.format[15]", &text));

        // An integer weight equal to the fixed one passes.
        let mut table = http_url();
        let column = format_mut(&mut table)[15].as_table_mut().unwrap();
        column.insert("weight".to_string(), v("2147483647"));
        assert_eq!(check(&table), Ok(http_url_v4()));

        // A key the fixed column lacks differs.
        let mut table = http_url();
        let column = format_mut(&mut table)[3].as_table_mut().unwrap();
        column.insert("extra".to_string(), v("1"));
        let text = value_text(&format_mut(&mut table)[3]);
        assert_eq!(refused(&table), r(FieldFixed, "csv.format[3]", &text));

        // A missing key differs.
        let mut table = http_url();
        let column = format_mut(&mut table)[4].as_table_mut().unwrap();
        column.remove("data_type");
        let text = value_text(&format_mut(&mut table)[4]);
        assert_eq!(refused(&table), r(FieldFixed, "csv.format[4]", &text));

        // A shorter list differs at the first missing column, with an empty
        // value; a longer one at the first extra column.
        let mut table = http_url();
        format_mut(&mut table).truncate(30);
        assert_eq!(refused(&table), r(FieldFixed, "csv.format[30]", ""));
        let mut table = http_url();
        format_mut(&mut table).push(v(r#"{ name = "x", data_type = "utf8", weight = 0.0 }"#));
        let text = value_text(&format_mut(&mut table)[44]);
        assert_eq!(refused(&table), r(FieldFixed, "csv.format[44]", &text));

        // The first differing column is named.
        let mut table = http_url();
        let format = format_mut(&mut table);
        format.swap(1, 2);
        let text = value_text(&format[1]);
        assert_eq!(refused(&table), r(FieldFixed, "csv.format[1]", &text));

        // A column of the wrong type is an invalid document.
        let mut table = http_url();
        format_mut(&mut table)[7] = v("1");
        assert_eq!(refused(&table), r(InvalidDocument, "csv.format[7]", "1"));
        let mut table = http_url();
        let column = format_mut(&mut table)[8].as_table_mut().unwrap();
        column.insert("weight".to_string(), v(r#""heavy""#));
        let text = value_text(&format_mut(&mut table)[8]);
        assert_eq!(refused(&table), r(InvalidDocument, "csv.format[8]", &text));
    }

    #[test]
    fn http_url_requires_every_fixed_and_operator_value() {
        let t = clustering_model_type("http_url").unwrap();
        for fixed in t.fixed {
            let table = without(http_url(), fixed.key);
            if fixed.key == "method" {
                assert_eq!(refused(&table), r(InvalidDocument, "method", ""));
            } else {
                assert_eq!(
                    refused(&table),
                    r(FieldNotAllowed, fixed.key, ""),
                    "{}",
                    fixed.key
                );
            }
        }
        let Some(DefinitionValue::Table(parts)) = t.fixed_value(CSV) else {
            panic!("http_url fixes no [csv]");
        };
        for part in *parts {
            let mut table = http_url();
            csv_mut(&mut table).remove(part.key);
            let key = format!("csv.{}", part.key);
            assert_eq!(refused(&table), r(FieldNotAllowed, &key, ""));
        }
        for operator_value in t.operator_values {
            let table = without(http_url(), operator_value.name);
            if operator_value.optional {
                assert_eq!(check(&table), Ok(http_url_v4()));
            } else {
                assert_eq!(
                    refused(&table),
                    r(FieldNotAllowed, operator_value.name, ""),
                    "{}",
                    operator_value.name
                );
            }
        }
        assert_eq!(
            refused(&with(http_url(), "max_token_length", v("40"))),
            r(FieldNotAllowed, "max_token_length", "40")
        );
        assert_eq!(
            refused(&with(http_url(), "log_kind", v(r#""syslog""#))),
            r(FieldNotAllowed, "log_kind", "syslog")
        );
    }

    #[test]
    fn http_url_window_timestamps_are_rfc3339() {
        // The Temporal syntax `jiff` parses goes beyond RFC 3339; what it
        // adds is refused.
        for (key, value) in [
            (WINDOW_START, "2026-01-01T00:00Z"),
            (WINDOW_START, "2026-01-01T00:00:00Z[UTC]"),
            (WINDOW_START, "2026-01-01T09:00:00+09:00[Asia/Seoul]"),
            (WINDOW_START, "2026-01-01 00:00:00Z"),
            (WINDOW_START, "20260101T000000Z"),
            (WINDOW_START, "2026-01-01T00:00:00+0900"),
            (WINDOW_START, "2026-01-01T00:00:00+09"),
            (WINDOW_START, "2026-01-01T00:00:00.Z"),
            (WINDOW_START, "2026-01-01T00:00:00,5Z"),
            (WINDOW_START, "+002026-01-01T00:00:00Z"),
            (WINDOW_END, "2026-01-08T00:00Z"),
            (WINDOW_END, "2026-01-08T00:00:00Z[UTC]"),
            (WINDOW_END, "2026-01-08T09:00:00+09:00[Asia/Seoul]"),
            (WINDOW_END, "2026-01-08 00:00:00Z"),
            (WINDOW_END, "20260108T000000Z"),
            (WINDOW_END, "2026-01-08T00:00:00+0900"),
            // RFC 3339 offsets run to 23:59, where `jiff` takes hours
            // through 25.
            (WINDOW_START, "2026-01-01T00:00:00+24:00"),
            (WINDOW_START, "2026-01-01T00:00:00-24:00"),
            (WINDOW_START, "2026-01-01T00:00:00+25:59"),
            (WINDOW_START, "2026-01-01T00:00:00-25:59"),
            (WINDOW_START, "2026-01-01T00:00:00+30:00"),
            (WINDOW_START, "2026-01-01T00:00:00+09:60"),
            (WINDOW_END, "2026-01-08T00:00:00+24:00"),
            (WINDOW_END, "2026-01-08T00:00:00-24:00"),
            (WINDOW_END, "2026-01-08T00:00:00+25:59"),
            (WINDOW_END, "2026-01-08T00:00:00-25:59"),
            (WINDOW_END, "2026-01-08T00:00:00-09:60"),
        ] {
            assert_eq!(
                refused(&with(http_url(), key, Value::String(value.to_string()))),
                r(InvalidDocument, key, value),
                "{key} {value}"
            );
        }
        // RFC 3339 allows fractional seconds and a lowercase `T` and `Z`.
        for (start, end) in [
            ("2026-01-01T00:00:00.5Z", "2026-01-08T00:00:00.5Z"),
            ("2026-01-01t00:00:00z", "2026-01-08t00:00:00z"),
            (
                "2026-01-01T00:00:00.123456789-05:00",
                "2026-01-09T00:00:00Z",
            ),
            // The ends of the offset range.
            ("2026-01-01T00:00:00+23:59", "2026-01-08T00:00:00-23:59"),
            ("2026-01-01T00:00:00-00:00", "2026-01-08T00:00:00+00:00"),
        ] {
            let table = with(http_url(), "window_start", Value::String(start.to_string()));
            let table = with(table, "window_end", Value::String(end.to_string()));
            assert_eq!(check(&table), Ok(http_url_v4()), "{start} {end}");
        }
    }

    #[test]
    fn http_url_operator_values() {
        assert_eq!(
            refused(&with(http_url(), "sources", v("[]"))),
            r(InvalidDocument, "sources", "")
        );
        assert_eq!(
            refused(&with(http_url(), "sources", v(r#""sensor-a""#))),
            r(InvalidDocument, "sources", "sensor-a")
        );
        assert_eq!(
            refused(&with(http_url(), "sources", v("[1]"))),
            r(InvalidDocument, "sources", "[1]")
        );
        assert_eq!(
            refused(&with(http_url(), "suspicious_tokens", v("1"))),
            r(InvalidDocument, "suspicious_tokens", "1")
        );
        assert_eq!(
            refused(&with(http_url(), "data_store", v(r#""store-1""#))),
            r(InvalidDocument, "data_store", "store-1")
        );
        assert_eq!(
            refused(&with(http_url(), "batch_size", v(r#""large""#))),
            r(InvalidDocument, "batch_size", "large")
        );

        // Timestamps are strings in RFC 3339 with an offset.
        let datetime = with(http_url(), "window_start", v("2026-01-01T00:00:00Z"));
        assert_eq!(refused(&datetime).0, InvalidDocument);
        assert_eq!(refused(&datetime).1, "window_start");
        assert_eq!(
            refused(&with(
                http_url(),
                "window_start",
                v(r#""2026-01-01T00:00:00""#)
            )),
            r(InvalidDocument, "window_start", "2026-01-01T00:00:00")
        );
        assert_eq!(
            refused(&with(http_url(), "window_end", v(r#""next week""#))),
            r(InvalidDocument, "window_end", "next week")
        );
        // The window spans at least 7 days.
        for (start, end) in [
            ("2026-01-01T00:00:00Z", "2026-01-08T00:00:00Z"),
            ("2026-01-01T09:00:00+09:00", "2026-01-08T00:00:00Z"),
            ("2026-01-01T00:00:00Z", "2026-03-01T00:00:00Z"),
        ] {
            let table = with(http_url(), "window_start", Value::String(start.to_string()));
            let table = with(table, "window_end", Value::String(end.to_string()));
            assert_eq!(check(&table), Ok(http_url_v4()), "{start} {end}");
        }
        for (start, end) in [
            ("2026-01-01T00:00:01Z", "2026-01-08T00:00:00Z"),
            ("2026-01-01T00:00:00Z", "2026-01-07T23:59:59Z"),
            ("2026-01-08T00:00:00Z", "2026-01-01T00:00:00Z"),
            ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
        ] {
            let table = with(http_url(), "window_start", Value::String(start.to_string()));
            let table = with(table, "window_end", Value::String(end.to_string()));
            assert_eq!(
                refused(&table),
                r(BoundViolated, "window_end", end),
                "{start} {end}"
            );
        }

        for (key, value) in [
            ("batch_size", 10_000),
            ("batch_size", 1_000_000),
            ("max_event_id_num", 1),
            ("max_event_id_num", 100),
        ] {
            assert_eq!(
                check(&with(http_url(), key, Value::Integer(value))),
                Ok(http_url_v4()),
                "{key} {value}"
            );
        }
        for (key, value) in [
            ("batch_size", 9_999),
            ("batch_size", 1_000_001),
            ("max_event_id_num", 0),
            ("max_event_id_num", 101),
        ] {
            assert_eq!(
                refused(&with(http_url(), key, Value::Integer(value))),
                r(BoundViolated, key, &value.to_string())
            );
        }
    }

    #[test]
    fn custom_required_and_rejected_keys() {
        for method in METHODS {
            for k in definition_keys(method) {
                match k.status {
                    DefinitionKeyStatus::Required | DefinitionKeyStatus::RequiredForNonHostKind
                        if !["type", "method"].contains(&k.key) =>
                    {
                        let mut table = custom(method);
                        if let Some(part) = k.key.strip_prefix("csv.") {
                            csv_mut(&mut table).remove(part);
                        } else {
                            table = without(table, k.key);
                        }
                        assert_eq!(
                            refused(&table),
                            r(FieldNotAllowed, k.key, ""),
                            "{method:?} without {}",
                            k.key
                        );
                    }
                    DefinitionKeyStatus::Rejected
                    | DefinitionKeyStatus::RequiredForCatalogType
                    | DefinitionKeyStatus::RequiredForHostKind => {
                        let table = with(custom(method), k.key, v("1"));
                        assert_eq!(
                            refused(&table),
                            r(FieldNotAllowed, k.key, "1"),
                            "{method:?} with {}",
                            k.key
                        );
                    }
                    _ => {}
                }
            }
        }

        // A key that is not allowed is refused whatever its value.
        for method in METHODS {
            assert_eq!(
                refused(&with(custom(method), "type_version", v(r#""1""#))),
                r(FieldNotAllowed, "type_version", "1")
            );
        }
        for method in [ModelMethod::Prefix, ModelMethod::Timeseries] {
            assert_eq!(
                refused(&with(custom(method), CSV, v(r#""bad""#))),
                r(FieldNotAllowed, "csv", "bad")
            );
            assert_eq!(
                refused(&with(custom(method), CSV, v("{ reader = 1, x = 2 }"))).0,
                FieldNotAllowed
            );
        }
        assert_eq!(
            refused(&with(custom(ModelMethod::Timeseries), "log_kind", v("[]"))),
            r(FieldNotAllowed, "log_kind", "[]")
        );
    }

    #[test]
    fn custom_value_types() {
        for method in METHODS {
            assert_eq!(
                refused(&with(custom(method), "batch_size", v(r#""large""#))),
                r(InvalidDocument, "batch_size", "large")
            );
            assert_eq!(
                refused(&with(custom(method), "raw_event_kind", v("1"))),
                r(InvalidDocument, "raw_event_kind", "1")
            );
        }
        assert_eq!(
            refused(&with(custom(ModelMethod::Prefix), "log_kind", v("1"))),
            r(InvalidDocument, "log_kind", "1")
        );
        assert_eq!(
            refused(&with(
                custom(ModelMethod::Multidimension),
                CSV,
                v(r#""bad""#)
            )),
            r(InvalidDocument, "csv", "bad")
        );
        // Other values are not checked for their type, nor the [csv] parts.
        let table = with(custom(ModelMethod::Timeseries), "eps", v(r#""wide""#));
        assert_eq!(check(&table), Ok(ClusteringModelTypeRef::Custom));
        for format in [
            r#""anything""#,
            "[]",
            r#"[1, "x", { a = 1 }, [2.5]]"#,
            "{ nested = { deeper = true } }",
            "2026-01-01T00:00:00Z",
        ] {
            let mut table = custom(ModelMethod::Multidimension);
            csv_mut(&mut table).insert("format".to_string(), v(format));
            csv_mut(&mut table).insert("reader".to_string(), v(format));
            assert_eq!(
                check(&table),
                Ok(ClusteringModelTypeRef::Custom),
                "{format}"
            );
        }
        let mut table = custom(ModelMethod::Multidimension);
        csv_mut(&mut table).insert("slot_sizes".to_string(), v(r#""x""#));
        assert_eq!(check(&table), Ok(ClusteringModelTypeRef::Custom));
    }

    #[test]
    fn custom_raw_event_kind_and_batch_size() {
        let multidimension = custom(ModelMethod::Multidimension);
        for kind in ["log", "HTTP", ""] {
            assert_eq!(
                refused(&with(
                    multidimension.clone(),
                    "raw_event_kind",
                    Value::String(kind.to_string())
                )),
                r(EventKindNotAllowed, "raw_event_kind", kind)
            );
        }
        for kind in ["http", "dns", "syslog", ""] {
            assert_eq!(
                refused(&with(
                    custom(ModelMethod::Prefix),
                    "raw_event_kind",
                    Value::String(kind.to_string())
                )),
                r(EventKindNotAllowed, "raw_event_kind", kind)
            );
        }
        // A custom timeseries definition takes the network kinds only.
        for kind in [
            "bootp",
            "conn",
            "dce_rpc",
            "dhcp",
            "dns",
            "ftp",
            "http",
            "icmp",
            "kerberos",
            "ldap",
            "malformed_dns",
            "mqtt",
            "nfs",
            "ntlm",
            "radius",
            "rdp",
            "smb",
            "smtp",
            "ssh",
            "tls",
        ] {
            let table = with(
                custom(ModelMethod::Timeseries),
                "raw_event_kind",
                Value::String(kind.to_string()),
            );
            assert_eq!(check(&table), Ok(ClusteringModelTypeRef::Custom), "{kind}");
        }
        for kind in [
            "timeseries",
            "log",
            "process_create",
            "netflow5",
            "TLS",
            "DceRpc",
            "anything",
            "",
        ] {
            assert_eq!(
                refused(&with(
                    custom(ModelMethod::Timeseries),
                    "raw_event_kind",
                    Value::String(kind.to_string())
                )),
                r(EventKindNotAllowed, "raw_event_kind", kind)
            );
        }

        for method in METHODS {
            assert_eq!(
                check(&with(custom(method), "batch_size", v("5000000"))),
                Ok(ClusteringModelTypeRef::Custom)
            );
            assert_eq!(
                refused(&with(custom(method), "batch_size", v("5000001"))),
                r(BoundViolated, "batch_size", "5000001")
            );
            // Other bounds are the caller's.
            for (key, value) in [("batch_size", "1"), ("max_event_id_num", "1000")] {
                assert_eq!(
                    check(&with(custom(method), key, v(value))),
                    Ok(ClusteringModelTypeRef::Custom)
                );
            }
        }
        // Fixed values of a catalog type are not compared.
        let mut table = with(custom(ModelMethod::Multidimension), "eps", v("3.0"));
        csv_mut(&mut table).insert("prefix_columns".to_string(), v("[14]"));
        assert_eq!(check(&table), Ok(ClusteringModelTypeRef::Custom));
    }

    #[test]
    fn trained_time_series_types_pass() {
        let mut trained = 0;
        for t in crate::time_series_types() {
            if t.trains() {
                trained += 1;
                assert_eq!(check(&series(t.id)), Ok(series_v1(t.id)), "{}", t.id);
            }
        }
        assert_eq!(trained, 9);
    }

    #[test]
    fn server_daily_tls_definitions() {
        let tls = || series("server_daily_tls");
        assert_eq!(check(&tls()), Ok(series_v1("server_daily_tls")));
        // An integer for the fixed float passes.
        assert_eq!(
            check(&with(tls(), "eps", v("52"))),
            Ok(series_v1("server_daily_tls"))
        );
        assert_eq!(
            check(&with(tls(), "eps", v("52.0"))),
            Ok(series_v1("server_daily_tls"))
        );

        for key in [
            "group_by",
            "algorithm",
            "threat_role",
            "slot_size",
            "transform",
        ] {
            assert_eq!(
                refused(&without(tls(), key)),
                r(FieldNotAllowed, key, ""),
                "{key}"
            );
        }
        assert_eq!(
            refused(&with(tls(), "suspicious_tokens", v(r#""tokens""#))),
            r(FieldNotAllowed, "suspicious_tokens", "tokens")
        );
        for (key, value) in [
            ("eps", "3.0"),
            ("eps", "2.0"),
            ("group_by", r#""source""#),
            ("threat_role", r#""actor""#),
            ("slot_size", "600"),
            ("min_cluster_size", "4"),
            ("transform", r#""log1p""#),
            ("numbers_of_top_n", "[30]"),
        ] {
            let table = with(tls(), key, v(value));
            assert_eq!(refused(&table).0, FieldFixed, "{key}");
            assert_eq!(refused(&table).1, key, "{key}");
        }
        assert_eq!(
            refused(&with(tls(), "raw_event_kind", v(r#""conn""#))),
            r(EventKindNotAllowed, "raw_event_kind", "conn")
        );

        // The window spans at least 7 days.
        let table = with(tls(), "window_end", v(r#""2026-01-07T00:00:00Z""#));
        assert_eq!(
            refused(&table),
            r(BoundViolated, "window_end", "2026-01-07T00:00:00Z")
        );
        assert_eq!(
            refused(&with(tls(), "batch_size", v("9999"))),
            r(BoundViolated, "batch_size", "9999")
        );
        assert_eq!(
            refused(&with(tls(), "sources", v("[]"))),
            r(InvalidDocument, "sources", "")
        );
    }

    #[test]
    fn custom_timeseries_keys() {
        let tls = || {
            with(
                custom(ModelMethod::Timeseries),
                "raw_event_kind",
                v(r#""tls""#),
            )
        };
        assert_eq!(check(&tls()), Ok(ClusteringModelTypeRef::Custom));
        assert_eq!(
            check(&with(tls(), "group_by", v(r#""destination""#))),
            Ok(ClusteringModelTypeRef::Custom)
        );
        assert_eq!(
            refused(&with(tls(), "threat_role", v(r#""target""#))),
            r(FieldNotAllowed, "threat_role", "target")
        );
        for key in ["slot_size", "min_cluster_size", "transform"] {
            assert_eq!(
                refused(&without(tls(), key)),
                r(FieldNotAllowed, key, ""),
                "{key}"
            );
        }
        assert_eq!(
            refused(&with(tls(), "raw_event_kind", v(r#""timeseries""#))),
            r(EventKindNotAllowed, "raw_event_kind", "timeseries")
        );
    }

    /// A complete definition of the clustering model type `id`, at its
    /// current version, of a kind that is not a host kind.
    fn catalog(id: &str) -> Table {
        let t = clustering_model_type(id).unwrap();
        let mut table = operator_values();
        table.insert("type".to_string(), Value::String(id.to_string()));
        table.insert(
            "type_version".to_string(),
            Value::Integer(i64::from(t.version)),
        );
        table.extend(toml_table(t.fixed));
        table
    }

    fn catalog_ref(id: &str) -> ClusteringModelTypeRef {
        ClusteringModelTypeRef::Catalog {
            id: id.to_string(),
            version: clustering_model_type(id).unwrap().version,
        }
    }

    const RAW_EVENT_TYPES: [&str; 6] = [
        "tls_sni",
        "conn_shape",
        "http_request",
        "dns_query",
        "http_user_agent",
        "http_url_profile",
    ];

    #[test]
    fn network_type_definitions_pass_at_their_current_version_only() {
        for (id, version) in [
            ("tls_sni", 2),
            ("conn_shape", 2),
            ("http_request", 3),
            ("dns_query", 2),
            ("http_user_agent", 3),
            ("http_url_profile", 3),
            ("http_url", 4),
        ] {
            let current = ClusteringModelTypeRef::Catalog {
                id: id.to_string(),
                version,
            };
            let table = with(
                catalog(id),
                "type_version",
                Value::Integer(i64::from(version)),
            );
            assert_eq!(check(&table), Ok(current.clone()), "{id}");
            assert_eq!(
                check(&without(table.clone(), "suspicious_tokens")),
                Ok(current),
                "{id}"
            );
            for other in [version - 1, version + 1] {
                assert_eq!(
                    refused(&with(
                        table.clone(),
                        "type_version",
                        Value::Integer(i64::from(other))
                    )),
                    r(ModelTypeVersionMismatch, "type_version", &other.to_string()),
                    "{id}"
                );
            }
            assert_eq!(
                refused(&without(table, "type_version")),
                r(ModelTypeVersionMismatch, "type_version", ""),
                "{id}"
            );
        }
    }

    /// The number of columns the types of each network kind read before they
    /// read the capture origin; `http_url` read 33.
    const EARLIER_COLUMN_COUNTS: [(&str, usize); 4] =
        [("conn", 17), ("dns", 29), ("http", 39), ("tls", 34)];

    #[test]
    fn network_types_fix_the_added_columns() {
        for id in RAW_EVENT_TYPES.into_iter().chain(["http_url"]) {
            let kind = catalog(id)["raw_event_kind"].as_str().unwrap().to_string();
            let earlier = if id == "http_url" {
                33
            } else {
                EARLIER_COLUMN_COUNTS
                    .iter()
                    .find(|(k, _)| *k == kind)
                    .unwrap()
                    .1
            };
            let total = format_mut(&mut catalog(id)).len();
            assert!(earlier < total, "{id}");
            for i in earlier..total {
                for (key, value) in [("data_type", r#""float64""#), ("weight", "1.0")] {
                    let mut table = catalog(id);
                    let column = format_mut(&mut table)[i].as_table_mut().unwrap();
                    assert!(column.insert(key.to_string(), v(value)).is_some());
                    let text = value_text(&format_mut(&mut table)[i]);
                    assert_eq!(
                        refused(&table),
                        r(FieldFixed, &format!("csv.format[{i}]"), &text),
                        "{id} {key}"
                    );
                }
            }
            // HTTP's immediately preceding list retains the capture point.
            if kind == "http" {
                let mut table = catalog(id);
                let omitted = format_mut(&mut table).remove(40);
                assert_eq!(omitted["name"].as_str(), Some("omitted_files"));
                assert_eq!(format_mut(&mut table).len(), 43);
                let text = value_text(&format_mut(&mut table)[40]);
                assert_eq!(
                    refused(&table),
                    r(FieldFixed, "csv.format[40]", &text),
                    "{id}"
                );
            }
            // The pre-capture-origin column list, at the current version.
            let mut table = catalog(id);
            format_mut(&mut table).truncate(earlier);
            assert_eq!(
                refused(&table),
                r(FieldFixed, &format!("csv.format[{earlier}]"), ""),
                "{id}"
            );
        }
    }

    #[test]
    fn custom_network_definitions_take_the_default_and_the_earlier_columns() {
        let origin = ["input_port", "channel_vlan", "vlan"];
        let http = [
            "request_header_names",
            "accept",
            "connection",
            "accept_encoding",
            "accept_language",
            "pragma",
            "file_sha256",
            "omitted_files",
        ];
        for (kind, earlier) in EARLIER_COLUMN_COUNTS.into_iter().chain([("http", 33)]) {
            let mut table = with(
                custom(ModelMethod::Multidimension),
                "raw_event_kind",
                Value::String(kind.to_string()),
            );
            table.insert(
                CSV.to_string(),
                Value::Table(toml_table(custom_csv_default(kind).unwrap())),
            );
            let names: Vec<_> = format_mut(&mut table)
                .iter()
                .map(|c| c["name"].as_str().unwrap().to_string())
                .collect();
            let added: &[&str] = match kind {
                "conn" => &["continued", "orig_missed_bytes", "resp_missed_bytes"],
                "http" => &http,
                "tls" => &["ja4"],
                _ => &[],
            };
            let added = [added, &origin].concat();
            assert_eq!(names[names.len() - added.len()..], added, "{kind}");

            let top_n = |n: usize| v(&format!("{:?}", vec![30; n]));
            let mut table = with(table, "numbers_of_top_n", top_n(names.len()));
            assert_eq!(check(&table), Ok(ClusteringModelTypeRef::Custom), "{kind}");
            if kind == "http" {
                assert_eq!(names.len(), 44);
                let omitted = format_mut(&mut table).get(40).unwrap();
                assert_eq!(omitted["name"].as_str(), Some("omitted_files"));
                assert_eq!(omitted["data_type"].as_str(), Some("int64"));
                assert_eq!(omitted["weight"].as_float(), Some(0.0));
                assert!(omitted.get("transform").is_none());

                let mut previous = with(table.clone(), "numbers_of_top_n", top_n(43));
                format_mut(&mut previous).remove(40);
                assert_eq!(check(&previous), Ok(ClusteringModelTypeRef::Custom));

                let mut weighted = table.clone();
                format_mut(&mut weighted)[40]
                    .as_table_mut()
                    .unwrap()
                    .insert("weight".to_string(), v("1.0"));
                assert_eq!(check(&weighted), Ok(ClusteringModelTypeRef::Custom));
            }
            let mut table = with(table, "numbers_of_top_n", top_n(earlier));
            format_mut(&mut table).truncate(earlier);
            assert_eq!(check(&table), Ok(ClusteringModelTypeRef::Custom), "{kind}");
        }
    }

    #[test]
    // Keep the fixed-value refusals of the raw-event types together.
    #[allow(clippy::too_many_lines)]
    fn raw_event_type_fixed_values() {
        /// A change to one column of a centroid type.
        enum Change {
            DropTransform,
            AddTransform,
            DataTypeInt64,
            WeightZero,
        }

        // A different joint distance or eps of `http_url_profile`.
        for (cap, text) in [
            ("{ prefix_distance_cap = 9 }", "{ prefix_distance_cap = 9 }"),
            ("{ prefix_distance_cap = 8, x = 1 }", ""),
            ("{}", ""),
        ] {
            let mut table = catalog("http_url_profile");
            csv_mut(&mut table).insert("mixed_distance".to_string(), v(cap));
            let text = if text.is_empty() {
                value_text(&v(cap))
            } else {
                text.to_string()
            };
            assert_eq!(
                refused(&table),
                r(FieldFixed, "csv.mixed_distance", &text),
                "{cap}"
            );
        }
        let mut table = catalog("http_url_profile");
        csv_mut(&mut table).remove("mixed_distance");
        assert_eq!(
            refused(&table),
            r(FieldNotAllowed, "csv.mixed_distance", "")
        );
        for eps in ["0.5", "5.0", "1"] {
            assert_eq!(
                refused(&with(catalog("http_url_profile"), "eps", v(eps))),
                r(FieldFixed, "eps", eps)
            );
        }
        assert_eq!(
            refused(&with(catalog("tls_sni"), "eps", v("0.4"))),
            r(FieldFixed, "eps", "0.4")
        );
        assert_eq!(
            check(&with(catalog("tls_sni"), "eps", v("5"))),
            Ok(catalog_ref("tls_sni"))
        );

        // A type that does not fix `mixed_distance` does not take one.
        for table in [
            http_url(),
            catalog("tls_sni"),
            catalog("conn_shape"),
            catalog("http_request"),
            catalog("dns_query"),
            catalog("http_user_agent"),
        ] {
            let mut table = table;
            csv_mut(&mut table).insert(
                "mixed_distance".to_string(),
                v("{ prefix_distance_cap = 8 }"),
            );
            assert_eq!(
                refused(&table),
                r(
                    FieldFixed,
                    "csv.mixed_distance",
                    "{ prefix_distance_cap = 8 }"
                )
            );
        }

        // No catalog column takes an added `transform`, whatever its type.
        let definitions = [
            http_url(),
            catalog("tls_sni"),
            catalog("dns_query"),
            catalog("http_user_agent"),
            host_definition("windows", false),
            host_definition("linux", false),
            catalog("http_url_profile"),
        ];
        for mut table in definitions {
            let id = table["type"].as_str().unwrap().to_string();
            let format = format_mut(&mut table);
            let i = format
                .iter()
                .position(|c| c.get("data_type").and_then(Value::as_str) == Some("int64"))
                .unwrap();
            format[i]
                .as_table_mut()
                .unwrap()
                .insert("transform".to_string(), v(r#""log1p""#));
            let text = value_text(&format[i]);
            assert_eq!(
                refused(&table),
                r(FieldFixed, &format!("csv.format[{i}]"), &text),
                "{id}"
            );
        }

        // The weights of the new Http types are not those of `http_url`.
        let mut table = catalog("http_url_profile");
        let column = format_mut(&mut table)[15].as_table_mut().unwrap();
        column.insert("weight".to_string(), v("2147483647"));
        let text = value_text(&format_mut(&mut table)[15]);
        assert_eq!(refused(&table), r(FieldFixed, "csv.format[15]", &text));

        // `dns_query` groups by `query` alone, which is its only weighted
        // column.
        let mut table = catalog("dns_query");
        csv_mut(&mut table).insert("prefix_columns".to_string(), v("[14]"));
        assert_eq!(refused(&table), r(FieldFixed, "csv.prefix_columns", "[14]"));
        let mut table = catalog("dns_query");
        let column = format_mut(&mut table)[13].as_table_mut().unwrap();
        assert_eq!(column.get("name").and_then(Value::as_str), Some("query"));
        column.insert("weight".to_string(), v("0.0"));
        let text = value_text(&format_mut(&mut table)[13]);
        assert_eq!(refused(&table), r(FieldFixed, "csv.format[13]", &text));
        let mut table = catalog("dns_query");
        let column = format_mut(&mut table)[15].as_table_mut().unwrap();
        assert_eq!(column.get("name").and_then(Value::as_str), Some("rtt"));
        column.insert("data_type".to_string(), v(r#""utf8""#));
        let text = value_text(&format_mut(&mut table)[15]);
        assert_eq!(refused(&table), r(FieldFixed, "csv.format[15]", &text));

        // The centroid types fix their `eps`, their column transforms, data
        // types and weights, and take no `prefix_columns`.
        for id in ["conn_shape", "http_request"] {
            for eps in ["5.0", "0.4", "2"] {
                assert_eq!(
                    refused(&with(catalog(id), "eps", v(eps))),
                    r(FieldFixed, "eps", eps),
                    "{id}"
                );
            }
            assert_eq!(
                check(&with(catalog(id), "eps", v("1"))),
                Ok(catalog_ref(id)),
                "{id}"
            );
            let mut table = catalog(id);
            csv_mut(&mut table).insert("prefix_columns".to_string(), v("[13]"));
            assert_eq!(
                refused(&table),
                r(FieldFixed, "csv.prefix_columns", "[13]"),
                "{id}"
            );
        }
        // A dropped or an added `transform`, a changed data type and a
        // changed weight, each at the column named.
        for (id, i, name, change) in [
            ("conn_shape", 9, "duration", Change::DropTransform),
            ("http_request", 19, "request_len", Change::DropTransform),
            ("conn_shape", 15, "orig_l2_bytes", Change::AddTransform),
            ("http_request", 14, "host", Change::AddTransform),
            ("http_request", 21, "status_code", Change::DataTypeInt64),
            ("conn_shape", 5, "resp_port", Change::WeightZero),
        ] {
            let mut table = catalog(id);
            let column = format_mut(&mut table)[i].as_table_mut().unwrap();
            assert_eq!(
                column.get("name").and_then(Value::as_str),
                Some(name),
                "{id}"
            );
            match change {
                Change::DropTransform => {
                    assert!(column.remove("transform").is_some(), "{id} {name}");
                }
                Change::AddTransform => {
                    assert!(
                        column
                            .insert("transform".to_string(), v(r#""log1p""#))
                            .is_none(),
                        "{id} {name}"
                    );
                }
                Change::DataTypeInt64 => {
                    column.insert("data_type".to_string(), v(r#""int64""#));
                }
                Change::WeightZero => {
                    column.insert("weight".to_string(), v("0.0"));
                }
            }
            let text = value_text(&format_mut(&mut table)[i]);
            assert_eq!(
                refused(&table),
                r(FieldFixed, &format!("csv.format[{i}]"), &text),
                "{id} {name}"
            );
        }
    }

    /// A custom `multidimension` definition of the raw event kind `kind`
    /// reading the columns `format`.
    fn custom_columns(kind: &str, format: &str) -> Table {
        let mut table = with(
            custom(ModelMethod::Multidimension),
            "raw_event_kind",
            Value::String(kind.to_string()),
        );
        csv_mut(&mut table).insert("format".to_string(), v(format));
        table
    }

    /// Returns `table` with a valid joint distance: `mixed_distance` and an
    /// `eps` within (0, 1].
    fn joint(mut table: Table) -> Table {
        csv_mut(&mut table).insert(
            "mixed_distance".to_string(),
            v("{ prefix_distance_cap = 8 }"),
        );
        with(table, "eps", v("0.4"))
    }

    const INT64_LOG1P: &str = r#"[{ name = "a", data_type = "utf8" }, { name = "b", data_type = "int64", transform = "log1p" }]"#;

    #[test]
    fn custom_column_transform_and_joint_distance_pass() {
        for kind in ["http", "tls"] {
            let table = custom_columns(kind, INT64_LOG1P);
            assert_eq!(check(&table), Ok(ClusteringModelTypeRef::Custom), "{kind}");
            let table = custom_columns(
                kind,
                r#"[{ name = "b", data_type = "float64", transform = "log1p" }]"#,
            );
            assert_eq!(check(&table), Ok(ClusteringModelTypeRef::Custom), "{kind}");
            let table = joint(custom_columns(
                kind,
                r#"[{ name = "a", data_type = "utf8" }, { name = "b", data_type = "int64" }]"#,
            ));
            assert_eq!(check(&table), Ok(ClusteringModelTypeRef::Custom), "{kind}");
        }
        // A custom Tls definition, with the `[csv]` default of its kind.
        let mut table = with(
            custom(ModelMethod::Multidimension),
            "raw_event_kind",
            v(r#""tls""#),
        );
        table.insert(
            CSV.to_string(),
            Value::Table(toml_table(custom_csv_default("tls").unwrap())),
        );
        assert_eq!(check(&table), Ok(ClusteringModelTypeRef::Custom));
        // A custom Dns definition, with the `[csv]` default of its kind and
        // a `numbers_of_top_n` for each of its 32 columns.
        let mut table = with(
            custom(ModelMethod::Multidimension),
            "raw_event_kind",
            v(r#""dns""#),
        );
        table.insert(
            CSV.to_string(),
            Value::Table(toml_table(custom_csv_default("dns").unwrap())),
        );
        let table = with(table, "numbers_of_top_n", v(&format!("{:?}", [30; 32])));
        assert_eq!(check(&table), Ok(ClusteringModelTypeRef::Custom));
        // A custom Conn definition, with the `[csv]` default of its kind,
        // whose columns carry `transform`, and a `numbers_of_top_n` for each
        // of its 23 columns.
        let mut table = with(
            custom(ModelMethod::Multidimension),
            "raw_event_kind",
            v(r#""conn""#),
        );
        table.insert(
            CSV.to_string(),
            Value::Table(toml_table(custom_csv_default("conn").unwrap())),
        );
        let table = with(table, "numbers_of_top_n", v(&format!("{:?}", [30; 23])));
        assert_eq!(check(&table), Ok(ClusteringModelTypeRef::Custom));

        // An integer `eps` is read as a float; (0, 1] includes 1.
        for eps in ["1", "1.0", "0.0001"] {
            let table = with(joint(custom(ModelMethod::Multidimension)), "eps", v(eps));
            assert_eq!(check(&table), Ok(ClusteringModelTypeRef::Custom), "{eps}");
        }
        for cap in ["1", "9223372036854775807"] {
            let mut table = joint(custom(ModelMethod::Multidimension));
            csv_mut(&mut table).insert(
                "mixed_distance".to_string(),
                v(&format!("{{ prefix_distance_cap = {cap} }}")),
            );
            assert_eq!(check(&table), Ok(ClusteringModelTypeRef::Custom), "{cap}");
        }
        // A missing `algorithm` or `eps` is refused by the required-key
        // check, which runs first; the joint-distance check leaves it alone.
        let table = without(joint(custom(ModelMethod::Multidimension)), "eps");
        assert_eq!(check_custom_mixed_distance(&table), Ok(()));
        let table = without(table, "algorithm");
        assert_eq!(check_custom_mixed_distance(&table), Ok(()));

        // Without `mixed_distance`, `algorithm` and `eps` are the caller's.
        let table = with(custom(ModelMethod::Multidimension), "eps", v("3.0"));
        let table = with(table, "algorithm", v(r#""optics""#));
        assert_eq!(check(&table), Ok(ClusteringModelTypeRef::Custom));
        let table = with(custom(ModelMethod::Multidimension), "eps", v(r#""wide""#));
        assert_eq!(check(&table), Ok(ClusteringModelTypeRef::Custom));

        // A `format` that is not a list, and an element that is not a table,
        // are not examined.
        for format in [
            r#""anything""#,
            r"{ transform = 1 }",
            r#"[1, "transform", [{ transform = 1 }]]"#,
        ] {
            let table = joint(custom_columns("http", format));
            assert_eq!(
                check(&table),
                Ok(ClusteringModelTypeRef::Custom),
                "{format}"
            );
        }
    }

    #[test]
    fn custom_column_transform_refusals() {
        let column = |fields: &str| {
            custom_columns(
                "http",
                &format!(r#"[{{ name = "a" }}, {{ name = "b"{fields} }}]"#),
            )
        };
        for (fields, expected) in [
            (
                r#", data_type = "int64", transform = 1"#,
                r(InvalidDocument, "csv.format[1]", "1"),
            ),
            (
                r#", data_type = "int64", transform = ["log1p"]"#,
                r(InvalidDocument, "csv.format[1]", r#"["log1p"]"#),
            ),
            (
                r#", data_type = "int64", transform = "log""#,
                r(BoundViolated, "csv.format[1]", "log"),
            ),
            (
                r#", data_type = "int64", transform = "LOG1P""#,
                r(BoundViolated, "csv.format[1]", "LOG1P"),
            ),
            (
                r#", data_type = "int64", transform = "none""#,
                r(BoundViolated, "csv.format[1]", "none"),
            ),
            // The value is checked before the data type.
            (
                r#", data_type = "utf8", transform = "x""#,
                r(BoundViolated, "csv.format[1]", "x"),
            ),
            (
                r#", data_type = "utf8", transform = "log1p""#,
                r(FieldNotAllowed, "csv.format[1]", "log1p"),
            ),
            (
                r#", data_type = "enum", transform = "log1p""#,
                r(FieldNotAllowed, "csv.format[1]", "log1p"),
            ),
            (
                r#", data_type = "Int64", transform = "log1p""#,
                r(FieldNotAllowed, "csv.format[1]", "log1p"),
            ),
            (
                r#", transform = "log1p""#,
                r(FieldNotAllowed, "csv.format[1]", "log1p"),
            ),
            (
                r#", data_type = 64, transform = "log1p""#,
                r(FieldNotAllowed, "csv.format[1]", "log1p"),
            ),
        ] {
            assert_eq!(refused(&column(fields)), expected, "{fields}");
        }

        // Any column transform in a definition with `mixed_distance`,
        // whatever its value.
        for mixed_distance in ["{ prefix_distance_cap = 8 }", "1", "{}"] {
            let mut table = custom_columns("http", INT64_LOG1P);
            csv_mut(&mut table).insert("mixed_distance".to_string(), v(mixed_distance));
            assert_eq!(
                refused(&table),
                r(FieldNotAllowed, "csv.format[1]", "log1p"),
                "{mixed_distance}"
            );
        }
        let table = joint(custom_columns(
            "tls",
            r#"[{ name = "b", data_type = "float64", transform = "log1p" }]"#,
        ));
        assert_eq!(
            refused(&table),
            r(FieldNotAllowed, "csv.format[0]", "log1p")
        );

        // Columns are taken in index order, each through every column rule
        // before the next column.
        let table = custom_columns(
            "http",
            r#"[{ name = "a", data_type = "utf8", transform = "log1p" }, { name = "b", transform = 1 }]"#,
        );
        assert_eq!(
            refused(&table),
            r(FieldNotAllowed, "csv.format[0]", "log1p")
        );
        let table = custom_columns(
            "http",
            r#"[{ name = "a", data_type = "int64", transform = "log1p" }, { name = "b", transform = 1 }]"#,
        );
        assert_eq!(refused(&table), r(InvalidDocument, "csv.format[1]", "1"));
    }

    #[test]
    fn custom_joint_distance_refusals() {
        for (mixed_distance, code) in [
            ("8", InvalidDocument),
            (r#""cap""#, InvalidDocument),
            ("[8]", InvalidDocument),
            ("{}", InvalidDocument),
            ("{ cap = 8 }", InvalidDocument),
            ("{ prefix_distance_cap = 8, x = 1 }", InvalidDocument),
            ("{ prefix_distance_cap = 8.0 }", InvalidDocument),
            (r#"{ prefix_distance_cap = "8" }"#, InvalidDocument),
            ("{ prefix_distance_cap = 0 }", BoundViolated),
            ("{ prefix_distance_cap = -1 }", BoundViolated),
        ] {
            let mut table = joint(custom(ModelMethod::Multidimension));
            csv_mut(&mut table).insert("mixed_distance".to_string(), v(mixed_distance));
            let text = value_text(&v(mixed_distance));
            assert_eq!(
                refused(&table),
                r(code, "csv.mixed_distance", &text),
                "{mixed_distance}"
            );
        }

        for (algorithm, expected) in [
            (r#""optics""#, r(BoundViolated, "algorithm", "optics")),
            (r#""DBSCAN""#, r(BoundViolated, "algorithm", "DBSCAN")),
            ("1", r(InvalidDocument, "algorithm", "1")),
        ] {
            let table = with(
                joint(custom(ModelMethod::Multidimension)),
                "algorithm",
                v(algorithm),
            );
            assert_eq!(refused(&table), expected, "{algorithm}");
        }

        for eps in [
            "0", "0.0", "-0.0", "-0.1", "1.0001", "2", "5.0", "-1", "nan", "inf", "-inf",
        ] {
            let table = with(joint(custom(ModelMethod::Multidimension)), "eps", v(eps));
            let text = value_text(&v(eps));
            assert_eq!(refused(&table), r(BoundViolated, "eps", &text), "{eps}");
        }
        for eps in [r#""0.4""#, "[0.4]", "true"] {
            let table = with(joint(custom(ModelMethod::Multidimension)), "eps", v(eps));
            let text = value_text(&v(eps));
            assert_eq!(refused(&table), r(InvalidDocument, "eps", &text), "{eps}");
        }

        // `mixed_distance` before `algorithm`, `algorithm` before `eps`.
        let mut table = with(
            joint(custom(ModelMethod::Multidimension)),
            "algorithm",
            v(r#""optics""#),
        );
        let table_with_eps = with(table.clone(), "eps", v("3.0"));
        assert_eq!(
            refused(&table_with_eps),
            r(BoundViolated, "algorithm", "optics")
        );
        csv_mut(&mut table).insert(
            "mixed_distance".to_string(),
            v("{ prefix_distance_cap = 0 }"),
        );
        assert_eq!(
            refused(&table),
            r(
                BoundViolated,
                "csv.mixed_distance",
                "{ prefix_distance_cap = 0 }"
            )
        );
        // The column transforms before `mixed_distance`.
        let mut table = custom_columns("http", r#"[{ name = "a", transform = "x" }]"#);
        csv_mut(&mut table).insert("mixed_distance".to_string(), v("8"));
        assert_eq!(refused(&table), r(BoundViolated, "csv.format[0]", "x"));
    }

    #[test]
    fn custom_csv_checks_follow_every_existing_refusal() {
        let mut bad = joint(custom_columns(
            "http",
            r#"[{ name = "a", data_type = "utf8", transform = 1 }]"#,
        ));
        csv_mut(&mut bad).insert("mixed_distance".to_string(), v("0"));
        let bad = with(bad, "eps", v("9"));
        assert_eq!(
            refused(&with(bad.clone(), "batch_size", v("5000001"))),
            r(BoundViolated, "batch_size", "5000001")
        );
        assert_eq!(
            refused(&with(bad.clone(), "raw_event_kind", v(r#""log""#))),
            r(EventKindNotAllowed, "raw_event_kind", "log")
        );
        assert_eq!(
            refused(&with(bad.clone(), "type_version", v("1"))),
            r(FieldNotAllowed, "type_version", "1")
        );
        assert_eq!(
            refused(&without(bad.clone(), "precision")),
            r(FieldNotAllowed, "precision", "")
        );
        assert_eq!(
            refused(&with(bad, "transform", v(r#""log1p""#))),
            r(FieldNotAllowed, "transform", "log1p")
        );
        // A `[csv]` part outside the key table is still unknown.
        let mut table = custom(ModelMethod::Multidimension);
        csv_mut(&mut table).insert("mixed_distances".to_string(), v("{}"));
        assert_eq!(
            refused(&table),
            r(UnknownField, "csv.mixed_distances", "{}")
        );
    }

    const MIN_CLUSTER_SIZE: &str = "min_cluster_size";

    const NOT_AN_INTEGER: &str = "min_cluster_size is not an integer";
    const NOT_USED: &str = "min_cluster_size is not used when prefix columns form the clusters";
    const NOT_POSITIVE: &str = "min_cluster_size must be positive";
    const HDBSCAN_NEEDS_TWO: &str =
        r#"algorithm "hdbscan" requires a min_cluster_size of at least 2"#;

    /// Returns `table` with the `csv.prefix_columns` `prefix_columns`.
    fn prefix_columns(mut table: Table, prefix_columns: &str) -> Table {
        csv_mut(&mut table).insert("prefix_columns".to_string(), v(prefix_columns));
        table
    }

    /// A custom definition that clusters by the prefixes of its only column.
    fn by_prefixes() -> Table {
        prefix_columns(
            custom_columns(
                "http",
                r#"[{ name = "a", data_type = "utf8", weight = 1.0 }]"#,
            ),
            "[0]",
        )
    }

    /// Asserts that `table` with `min_cluster_size` set to `size` is refused
    /// for that key with `code` and `message`.
    fn assert_size_refused(table: &Table, size: &str, code: Code, message: &str) {
        let table = with(table.clone(), MIN_CLUSTER_SIZE, v(size));
        assert_eq!(
            check(&table),
            Err(refusal(
                code,
                MIN_CLUSTER_SIZE,
                value_text(&v(size)),
                message
            )),
            "{table}"
        );
    }

    fn assert_size_passes(table: &Table, size: &str) {
        let table = with(table.clone(), MIN_CLUSTER_SIZE, v(size));
        assert_eq!(check(&table), Ok(ClusteringModelTypeRef::Custom), "{table}");
    }

    #[test]
    fn custom_min_cluster_size_values() {
        let centroid = custom(ModelMethod::Multidimension);
        let joint = joint(custom(ModelMethod::Multidimension));
        for table in [&centroid, &joint] {
            assert_eq!(check(table), Ok(ClusteringModelTypeRef::Custom));
            for size in ["1", "2", "3", "9223372036854775807"] {
                assert_size_passes(table, size);
            }
        }
        let algorithm =
            |name: &str| with(centroid.clone(), ALGORITHM, Value::String(name.to_string()));
        assert_size_passes(&algorithm("optics"), "1");
        assert_size_passes(&algorithm("hdbscan"), "2");
        assert_size_refused(&algorithm("hdbscan"), "1", BoundViolated, HDBSCAN_NEEDS_TWO);

        for table in [
            centroid.clone(),
            algorithm("optics"),
            algorithm("hdbscan"),
            joint.clone(),
        ] {
            for size in ["0", "-1"] {
                assert_size_refused(&table, size, BoundViolated, NOT_POSITIVE);
            }
            for size in [r#""3""#, "3.0", "true"] {
                assert_size_refused(&table, size, InvalidDocument, NOT_AN_INTEGER);
            }
        }
    }

    #[test]
    fn custom_min_cluster_size_check_order() {
        // The type of the value, then the clustering by prefixes, then the
        // bounds.
        let table = with(by_prefixes(), ALGORITHM, v(r#""hdbscan""#));
        assert_size_refused(&table, "3.0", InvalidDocument, NOT_AN_INTEGER);
        for size in ["-1", "0", "1", "2"] {
            assert_size_refused(&table, size, FieldNotAllowed, NOT_USED);
        }

        // Every other `[csv]` check comes first.
        let table = with(by_prefixes(), MIN_CLUSTER_SIZE, v(r#""3""#));
        let mut transform = table.clone();
        csv_mut(&mut transform).insert(
            "format".to_string(),
            v(r#"[{ name = "a", transform = 1 }]"#),
        );
        assert_eq!(
            refused(&transform),
            r(InvalidDocument, "csv.format[0]", "1")
        );
        let mut mixed_distance = table.clone();
        csv_mut(&mut mixed_distance).insert("mixed_distance".to_string(), v("8"));
        assert_eq!(
            refused(&mixed_distance),
            r(InvalidDocument, "csv.mixed_distance", "8")
        );
        assert_eq!(
            refused(&with(joint(table.clone()), ALGORITHM, v(r#""hdbscan""#))),
            r(BoundViolated, ALGORITHM, "hdbscan")
        );
        assert_eq!(
            refused(&with(joint(table), "eps", v("2.0"))),
            r(BoundViolated, "eps", "2.0")
        );
    }

    #[test]
    fn custom_min_cluster_size_is_refused_when_clustering_by_prefixes() {
        for data_type in ["enum", "utf8", "binary"] {
            for weight in ["1", "0.5", "-1"] {
                let table = prefix_columns(
                    custom_columns(
                        "http",
                        &format!(
                            r#"[{{ name = "a", data_type = "int64", weight = 1.0 }}, {{ name = "b", data_type = "{data_type}", weight = {weight} }}]"#
                        ),
                    ),
                    "[1]",
                );
                assert_eq!(check(&table), Ok(ClusteringModelTypeRef::Custom));
                assert_size_refused(&table, "3", FieldNotAllowed, NOT_USED);
                assert_size_passes(&joint(table), "3");
            }
        }

        // One column in use is enough, wherever it is listed.
        let format = r#"[
            { name = "a", data_type = "utf8", weight = 1.0 },
            { name = "b", data_type = "utf8", weight = 0 },
            { name = "c", data_type = "enum", weight = 0.0 },
            { name = "d", data_type = "int64", weight = 1.0 },
            { name = "e", data_type = "float64", weight = 1 },
            { name = "f", weight = 1.0 },
            { name = "g", data_type = 1, weight = 1.0 },
            { name = "h", data_type = "utf8" },
            { name = "i", data_type = "utf8", weight = "1.0" },
            1,
        ]"#;
        let columns = custom_columns("http", format);
        for listed in ["[0]", "[1, 3, 10, 0]", r#"["x", -1, 0]"#] {
            assert_size_refused(
                &prefix_columns(columns.clone(), listed),
                "3",
                FieldNotAllowed,
                NOT_USED,
            );
        }
        for listed in [
            "[]",
            // Weight 0.
            "[1]",
            "[1, 2]",
            // Another type.
            "[3]",
            "[4]",
            // Out of range.
            "[10]",
            "[-1]",
            "[9223372036854775807]",
            // No readable type or weight, or no column table.
            "[5]",
            "[6]",
            "[7]",
            "[8]",
            "[9]",
            // No list of indices.
            r#"["0", 0.0]"#,
            "0",
        ] {
            assert_size_passes(&prefix_columns(columns.clone(), listed), "3");
        }
        assert_size_passes(&columns, "3");
        assert_size_passes(
            &prefix_columns(custom_columns("http", r#""anything""#), "[0]"),
            "3",
        );
    }

    #[test]
    fn custom_defaults_with_the_csv_default_of_each_kind() {
        for (kind, by_prefixes) in [
            ("conn", false),
            ("http", true),
            ("tls", true),
            ("dns", true),
        ] {
            let mut table = operator_values();
            table.extend(toml_table(custom_defaults(ModelMethod::Multidimension)));
            table.insert("method".to_string(), v(r#""multidimension""#));
            table.insert(
                "raw_event_kind".to_string(),
                Value::String(kind.to_string()),
            );
            table.insert(
                CSV.to_string(),
                Value::Table(toml_table(custom_csv_default(kind).unwrap())),
            );
            if by_prefixes {
                assert_size_refused(&table, "3", FieldNotAllowed, NOT_USED);
                table = without(table, MIN_CLUSTER_SIZE);
            }
            assert_eq!(check(&table), Ok(ClusteringModelTypeRef::Custom), "{kind}");
        }
    }

    #[test]
    fn min_cluster_size_is_refused_outside_custom_multidimension_definitions() {
        for t in clustering_model_types() {
            assert!(t.fixed_value(MIN_CLUSTER_SIZE).is_none(), "{}", t.id);
            let table = with(catalog(t.id), MIN_CLUSTER_SIZE, v("3"));
            // Only the key at hand is refused: `sources` of a host type would
            // be refused too, but later in key order.
            assert_eq!(
                refused(&table),
                r(FieldNotAllowed, MIN_CLUSTER_SIZE, "3"),
                "{}",
                t.id
            );
        }
        assert_eq!(
            refused(&with(custom(ModelMethod::Prefix), MIN_CLUSTER_SIZE, v("3"))),
            r(FieldNotAllowed, MIN_CLUSTER_SIZE, "3")
        );
    }
}
