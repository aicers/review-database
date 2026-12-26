//! The completion of the time series generation policies a Semi-supervised
//! Engine document selects: `time_series_sources`, the operator's list of
//! policy ids, and `time_series_policies`, the fields of each selected policy
//! the engine reads, filled from the policies and the time-series type
//! catalog.

use review_protocol::types::{
    ConnField, CounterpartScope, EndpointRole, GroupByUnit, Measure, ThreatRole,
};
use toml_edit::{Array, Document, Item, Table, Value};

use super::unsupervised::{Completion, Edits, key_repr};
use super::{
    ALL_MODELS, Child, CompletionMode, DetectionModelsSectionError, Node, newline_of, properties,
    section_name,
};
use crate::event::LearningMethod;
use crate::time_series_type::{network_raw_event_kind_name, time_series_type};
use crate::{SlotSize, TimeSeriesGenerationPolicy, WindowSize};

/// The root key of the operator's list of policy ids.
const TIME_SERIES_SOURCES: &str = "time_series_sources";

/// The root key of the table completion fills with one entry per used
/// `time_series_sources` entry.
const TIME_SERIES_POLICIES: &str = "time_series_policies";

/// A value of a `time_series_policies` entry.
#[derive(Debug, PartialEq)]
enum Field {
    String(String),
    Integer(i64),
    Strings(Vec<String>),
}

impl Field {
    /// Returns the value as TOML.
    fn render(&self) -> String {
        let value: Value = match self {
            Self::String(s) => s.as_str().into(),
            Self::Integer(i) => (*i).into(),
            Self::Strings(list) => list.iter().map(String::as_str).collect::<Array>().into(),
        };
        value.decorated("", "").to_string()
    }

    /// Returns whether `child` holds this value, whatever its formatting.
    fn matches(&self, child: &Child<'_>) -> bool {
        let Child::Value(value) = child else {
            return false;
        };
        match (self, value) {
            (Self::String(expected), Value::String(v)) => v.value() == expected,
            (Self::Integer(expected), Value::Integer(v)) => v.value() == expected,
            (Self::Strings(expected), Value::Array(items)) => {
                items.len() == expected.len()
                    && items
                        .iter()
                        .zip(expected)
                        .all(|(item, s)| item.as_str() == Some(s.as_str()))
            }
            _ => false,
        }
    }
}

/// The fields of a `time_series_policies` entry, in the order they are
/// written.
type Entry = [(&'static str, Field); 14];

/// Returns the `time_series_policies` entry of `policy`, or `None` if it has
/// no time-series type, the catalog has no type of its id, or it holds a
/// value the entry has no name for: a raw event kind that is not a network
/// kind, or no `group_by`, neither of which a policy made from a type can
/// be stored with.
fn policy_entry(policy: &TimeSeriesGenerationPolicy) -> Option<Entry> {
    let type_ref = policy.time_series_type.as_ref()?;
    let ts_type = time_series_type(&type_ref.id)?;
    let raw_event_kind = network_raw_event_kind_name(policy.raw_event_kind)?;
    let group_by = match policy.group_by? {
        EndpointRole::Source => "source",
        EndpointRole::Destination => "destination",
    };
    let models = ALL_MODELS
        .iter()
        .copied()
        .filter(|m| {
            ts_type.detection_models.contains(m)
                && properties(*m).learning_method == LearningMethod::SemiSupervised
        })
        .map(|m| section_name(m).to_owned())
        .collect();
    let string = |s: &str| Field::String(s.to_owned());
    Some([
        ("type", string(&type_ref.id)),
        ("version", Field::Integer(i64::from(type_ref.version))),
        ("raw_event_kind", string(raw_event_kind)),
        ("measure", string(measure_name(policy.measure))),
        ("group_by", string(group_by)),
        (
            "group_by_unit",
            string(match policy.group_by_unit {
                GroupByUnit::Ip => "ip",
                GroupByUnit::OwnedNetwork => "owned_network",
            }),
        ),
        ("customer", Field::Integer(i64::from(policy.customer_id))),
        (
            "slot_size",
            Field::Integer(i64::from(slot_seconds(policy.slot_size))),
        ),
        (
            "window_size",
            Field::Integer(i64::from(window_seconds(policy.window_size))),
        ),
        (
            "counterpart_scope",
            string(counterpart_scope_name(policy.counterpart_scope)),
        ),
        ("threat_role", string(threat_role_name(ts_type.threat_role))),
        ("utc_offset", Field::Integer(i64::from(policy.utc_offset))),
        ("sensors", Field::Strings(policy.sensors.clone())),
        ("models", Field::Strings(models)),
    ])
}

/// Returns the snake-case name of `measure`, as the `Measure` of
/// review-web's `GraphQL` API names it.
fn measure_name(measure: Measure) -> &'static str {
    match measure {
        Measure::Count => "count",
        Measure::Sum(ConnField::Duration) => "sum_duration",
        Measure::Sum(ConnField::OrigBytes) => "sum_orig_bytes",
        Measure::Sum(ConnField::RespBytes) => "sum_resp_bytes",
        Measure::Sum(ConnField::OrigPkts) => "sum_orig_pkts",
        Measure::Sum(ConnField::RespPkts) => "sum_resp_pkts",
    }
}

fn counterpart_scope_name(scope: CounterpartScope) -> &'static str {
    match scope {
        CounterpartScope::Any => "any",
        CounterpartScope::Internal => "internal",
        CounterpartScope::External => "external",
    }
}

fn threat_role_name(role: ThreatRole) -> &'static str {
    match role {
        ThreatRole::Actor => "actor",
        ThreatRole::Target => "target",
    }
}

/// Returns the length of a slot in seconds.
fn slot_seconds(size: SlotSize) -> u32 {
    match size {
        SlotSize::FiveMinutes => 300,
        SlotSize::TenMinutes => 600,
        SlotSize::FifteenMinutes => 900,
        SlotSize::ThirtyMinutes => 1_800,
        SlotSize::OneHour => 3_600,
    }
}

/// Returns the length of a window in seconds.
fn window_seconds(size: WindowSize) -> u32 {
    match size {
        WindowSize::SixHours => 21_600,
        WindowSize::TwelveHours => 43_200,
        WindowSize::OneDay => 86_400,
    }
}

/// Returns the id of every policy the `time_series_sources` of `document`
/// names, each once, in document order: every entry that is a string parsing
/// as a `u32`. Empty if the document is not valid TOML or has no
/// `time_series_sources` array.
pub(crate) fn time_series_source_ids(document: &str) -> Vec<u32> {
    let Ok(parsed) = Document::parse(document) else {
        return Vec::new();
    };
    let Some(Item::Value(Value::Array(sources))) = parsed.as_table().get(TIME_SERIES_SOURCES)
    else {
        return Vec::new();
    };
    let mut ids = Vec::new();
    for id in sources
        .iter()
        .filter_map(|entry| entry.as_str()?.parse::<u32>().ok())
    {
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    ids
}

/// Completes `time_series_sources` and `time_series_policies` in `document`,
/// as [`complete_engine_document`](super::complete_engine_document)
/// describes for [`AgentKind::SemiSupervised`](crate::AgentKind::SemiSupervised).
pub(super) fn complete(
    document: &str,
    policy: &dyn Fn(u32) -> Option<TimeSeriesGenerationPolicy>,
) -> Result<String, DetectionModelsSectionError> {
    let parsed = Document::parse(document)
        .map_err(|e| DetectionModelsSectionError::InvalidToml(e.to_string()))?;
    let root = parsed.as_table();
    let sources = match root.get(TIME_SERIES_SOURCES) {
        None => None,
        Some(Item::Value(Value::Array(sources))) => Some(sources),
        Some(_) => return Err(DetectionModelsSectionError::TimeSeriesSourcesNotAnArray),
    };
    let mut entries = Vec::new();
    for (index, entry) in sources.into_iter().flatten().enumerate() {
        let Value::String(entry) = entry else {
            return Err(DetectionModelsSectionError::TimeSeriesSourceNotAString { index });
        };
        entries.push(entry.value().as_str());
    }
    let present = match root.get(TIME_SERIES_POLICIES).map(Child::from_item) {
        None => None,
        Some(Child::Node(node)) => Some(node),
        Some(_) => return Err(DetectionModelsSectionError::TimeSeriesPoliciesNotATable),
    };

    let mut expected: Vec<(&str, Entry)> = Vec::new();
    for name in entries {
        if expected.iter().any(|(used, _)| *used == name) {
            continue;
        }
        let Ok(id) = name.parse::<u32>() else {
            continue;
        };
        let Some(entry) = policy(id).as_ref().and_then(policy_entry) else {
            continue;
        };
        expected.push((name, entry));
    }
    let keep = present.is_some_and(|node| same_policies(node, &expected));
    if sources.is_some() && keep {
        return Ok(document.to_owned());
    }

    let newline = newline_of(document);
    let completion = Completion {
        document,
        newline,
        mode: CompletionMode::Apply,
    };
    let mut edits = Edits::default();
    let mut root_lines = Vec::new();
    if sources.is_none() {
        root_lines.push(format!("{TIME_SERIES_SOURCES} = []"));
    }
    if !keep {
        if let Some(node) = present {
            completion.remove(node, false, &mut edits);
        }
        if expected.is_empty() {
            root_lines.push(format!("{TIME_SERIES_POLICIES} = {{}}"));
        }
    }
    if !root_lines.is_empty() {
        let (offset, text) = root_insert(&completion, root, &root_lines);
        edits.insert(offset, text);
    }
    let mut completed = edits.apply(document);
    if !keep {
        for (name, entry) in &expected {
            append_entry(&mut completed, name, entry, newline);
        }
    }
    Ok(completed)
}

/// Returns whether `present`, a `time_series_policies` table, holds exactly
/// the entries of `expected`, each a table with exactly the same fields and
/// values; the order of keys and the formatting are not compared.
fn same_policies(present: Node<'_>, expected: &[(&str, Entry)]) -> bool {
    let entries = present.entries();
    entries.len() == expected.len()
        && entries.iter().all(|(key, child)| {
            let Some((_, fields)) = expected.iter().find(|(name, _)| name == key) else {
                return false;
            };
            let Child::Node(node) = child else {
                return false;
            };
            let values = node.entries();
            values.len() == fields.len()
                && values.iter().all(|(key, value)| {
                    fields
                        .iter()
                        .find(|(name, _)| name == key)
                        .is_some_and(|(_, field)| field.matches(value))
                })
        })
}

/// Returns where and what to insert to add `lines` to the root table: after
/// its last value; with none, before the first table header and the comment
/// lines directly above it, followed by a blank line; with no header
/// either, at the end of the document.
fn root_insert(completion: &Completion<'_>, root: &Table, lines: &[String]) -> (usize, String) {
    let document = completion.document;
    let newline = completion.newline;
    if let Some(anchor) = Node::Table(root).last_value_end() {
        return completion.lines_after(anchor, lines.iter().cloned());
    }
    let mut text = String::new();
    let Some(header) = first_header(Node::Table(root)) else {
        if !document.is_empty() && !document.ends_with('\n') {
            text.push_str(newline);
        }
        for line in lines {
            text.push_str(line);
            text.push_str(newline);
        }
        return (document.len(), text);
    };
    let mut start = line_start(document, header);
    while start > 0 {
        let above = line_start(document, start - 1);
        if !document
            .get(above..start)
            .is_some_and(|line| line.trim_start().starts_with('#'))
        {
            break;
        }
        start = above;
    }
    for line in lines {
        text.push_str(line);
        text.push_str(newline);
    }
    text.push_str(newline);
    (start, text)
}

/// Returns the start of the line holding `offset`.
fn line_start(document: &str, offset: usize) -> usize {
    document
        .get(..offset)
        .and_then(|before| before.rfind('\n'))
        .map_or(0, |i| i + 1)
}

/// Returns the offset of the first table header written under `node`, or
/// `None` if there is none.
fn first_header(node: Node<'_>) -> Option<usize> {
    let header_start = |table: &Table| {
        let own = (!table.is_dotted() && !table.is_implicit())
            .then(|| table.span().map(|span| span.start))
            .flatten();
        own.into_iter()
            .chain(first_header(Node::Table(table)))
            .min()
    };
    node.entries()
        .into_iter()
        .filter_map(|(_, child)| match child {
            Child::Node(Node::Table(table)) => header_start(table),
            Child::Tables(tables) => tables.iter().filter_map(header_start).min(),
            Child::Node(Node::Inline(_)) | Child::Value(_) | Child::Other => None,
        })
        .min()
}

/// Appends the `time_series_policies` entry `name` with its `fields` as a
/// standard table at the end of `document`.
fn append_entry(document: &mut String, name: &str, fields: &Entry, newline: &str) {
    if !document.is_empty() {
        if !document.ends_with('\n') {
            document.push_str(newline);
        }
        document.push_str(newline);
    }
    document.push('[');
    document.push_str(TIME_SERIES_POLICIES);
    document.push('.');
    document.push_str(&key_repr(name));
    document.push(']');
    document.push_str(newline);
    for (key, field) in fields {
        document.push_str(key);
        document.push_str(" = ");
        document.push_str(&field.render());
        document.push_str(newline);
    }
}

/// Returns a custom policy `id` reading `sensors`, for tests.
#[cfg(test)]
pub(super) fn test_policy(id: u32, sensors: &[&str]) -> TimeSeriesGenerationPolicy {
    use review_protocol::types::{GroupByUnit, RawEventKind};

    TimeSeriesGenerationPolicy {
        id,
        name: format!("policy {id}"),
        raw_event_kind: RawEventKind::Conn,
        measure: Measure::Count,
        group_by: Some(EndpointRole::Source),
        group_by_unit: GroupByUnit::Ip,
        counterpart_scope: CounterpartScope::Any,
        slot_size: SlotSize::FiveMinutes,
        window_size: WindowSize::OneDay,
        utc_offset: 0,
        src_ip: None,
        dst_ip: None,
        sensors: sensors.iter().map(|s| (*s).to_owned()).collect(),
        time_series_type: None,
        customer_id: 1,
        state: crate::PolicyState::Fixed,
        assignee: None,
        data_store: None,
        creation_time: jiff::Timestamp::UNIX_EPOCH,
        site: "site0000".to_owned(),
        site_history: vec![crate::PolicySite {
            effective_time: i64::MIN,
            site: "site0000".to_owned(),
        }],
    }
}
