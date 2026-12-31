//! The completion of an Unsupervised Engine document: one
//! `[detectors.detection_models.<section>]` table per detection model under
//! each `[[detectors]]` entry, allowed by the catalog type of the model the
//! detector runs, the switch `[detectors.rule_likeness]` for a type that has
//! rule likeness, and, for a detector of a time-series type's model, the
//! sensors of its source policies in `source_sensors`.

use std::ops::Range;

use review_protocol::types::DetectionModel;
use toml_edit::{Array, Document, Item, Table, Value};

use super::{
    ALL_MODELS, CellErrorKind, CellKind, CellSpec, Child, CompletionMode, DETECTION_MODELS,
    DetectionModelsSectionError, DetectorError, ENABLED, IncompleteSection, Node,
    OperatorValueKind, OperatorValueSpec, RULE_LIKENESS, assignment, check_value, inline_insert,
    inline_pairs, newline_of, properties, section_insert, section_name,
};
use crate::clustering_model_type::clustering_model_type;
use crate::event::LearningMethod;
use crate::time_series_type::time_series_type;
use crate::{ClusteringModelTypeRef, TimeSeriesGenerationPolicy};

/// The key of the array of tables holding the detectors.
const DETECTORS: &str = "detectors";

/// The key of the model a detector runs.
const MODEL: &str = "model";

/// The key of a detector's source policy ids.
const SOURCES: &str = "sources";

/// The key of the sensors of a detector's source policies.
const SOURCE_SENSORS: &str = "source_sensors";

/// What the catalog type of a detector's model allows.
struct TypeOf {
    /// The detection models the detector may run.
    allowed: Vec<DetectionModel>,
    /// Whether the type is a time-series type, whose detector is given the
    /// sensors of its source policies.
    time_series: bool,
    /// The default of `enabled` in the detector's `rule_likeness`; `None` if
    /// the type has no rule likeness.
    rule_likeness: Option<bool>,
}

impl TypeOf {
    /// Returns what `model_type`, the type of a detector's model, allows: a
    /// catalog type, the detection models of the current clustering model
    /// type of its id or, if there is none, the Unsupervised Engine models of
    /// the time-series type of that id; anything else, nothing.
    fn of(model_type: Option<ClusteringModelTypeRef>) -> Self {
        let none = Self {
            allowed: Vec::new(),
            time_series: false,
            rule_likeness: None,
        };
        let Some(ClusteringModelTypeRef::Catalog { id, .. }) = model_type else {
            return none;
        };
        if let Some(t) = clustering_model_type(&id) {
            return Self {
                allowed: t.detection_models.to_vec(),
                time_series: false,
                rule_likeness: t.rule_likeness.then_some(t.rule_likeness_default),
            };
        }
        if let Some(t) = time_series_type(&id) {
            return Self {
                allowed: t
                    .detection_models
                    .iter()
                    .copied()
                    .filter(|m| properties(*m).learning_method == LearningMethod::Unsupervised)
                    .collect(),
                time_series: true,
                rule_likeness: None,
            };
        }
        none
    }
}

/// An entry of a detector's `sources` that may name a source policy: a
/// string that parses as a policy id.
struct SourceEntry<'a> {
    /// The entry as written.
    value: &'a toml_edit::Formatted<String>,
    /// The policy id it parses as.
    id: u32,
}

/// Returns the entries of `detector`'s `sources` that are strings parsing
/// as a `u32`, in their order; empty if it has no `sources` list.
fn source_entries(detector: &Table) -> Vec<SourceEntry<'_>> {
    let Some(Item::Value(Value::Array(sources))) = detector.get(SOURCES) else {
        return Vec::new();
    };
    sources
        .iter()
        .filter_map(|entry| match entry {
            Value::String(value) => value
                .value()
                .parse()
                .ok()
                .map(|id| SourceEntry { value, id }),
            _ => None,
        })
        .collect()
}

/// Returns the id of every source policy that a detector of a time-series
/// type's model names in `document`, as
/// [`complete_engine_document`](super::complete_engine_document) looks them
/// up for `source_sensors`, each once, in document order; empty if the
/// document is not valid TOML or has no such detector.
pub(crate) fn source_policy_ids(
    document: &str,
    model_type: &dyn Fn(&str) -> Option<ClusteringModelTypeRef>,
) -> Vec<u32> {
    let Ok(parsed) = Document::parse(document) else {
        return Vec::new();
    };
    let Some(Item::ArrayOfTables(detectors)) = parsed.as_table().get(DETECTORS) else {
        return Vec::new();
    };
    let mut ids = Vec::new();
    for detector in detectors {
        let Some(Item::Value(Value::String(name))) = detector.get(MODEL) else {
            continue;
        };
        if !TypeOf::of(model_type(name.value())).time_series {
            continue;
        }
        for entry in source_entries(detector) {
            if !ids.contains(&entry.id) {
                ids.push(entry.id);
            }
        }
    }
    ids
}

/// Completes the `detection_models` tables of every `[[detectors]]` entry of
/// `document`, as
/// [`complete_engine_document`](super::complete_engine_document) describes
/// for [`AgentKind::Unsupervised`](crate::AgentKind::Unsupervised).
pub(super) fn complete(
    document: &str,
    model_type: &dyn Fn(&str) -> Option<ClusteringModelTypeRef>,
    policy: &dyn Fn(u32) -> Option<TimeSeriesGenerationPolicy>,
    mode: CompletionMode,
) -> Result<String, DetectionModelsSectionError> {
    let parsed = Document::parse(document)
        .map_err(|e| DetectionModelsSectionError::InvalidToml(e.to_string()))?;
    let detectors = match parsed.as_table().get(DETECTORS) {
        None => return Ok(document.to_owned()),
        Some(Item::ArrayOfTables(detectors)) => detectors,
        Some(Item::Value(Value::Array(array))) if array.is_empty() => {
            return Ok(document.to_owned());
        }
        Some(_) => return Err(DetectionModelsSectionError::DetectorsNotAnArrayOfTables),
    };
    let completion = Completion {
        document,
        newline: newline_of(document),
        mode,
    };
    let mut edits = Edits::default();
    for (index, detector) in detectors.iter().enumerate() {
        completion.detector(index, detector, model_type, policy, &mut edits)?;
    }
    Ok(edits.apply(document))
}

/// Returns the name of the model every `[[detectors]]` entry of `document`
/// runs, in document order, each name once; empty if the document is not
/// valid TOML or has no such entries. An entry whose `model` is not a string
/// names none.
pub(crate) fn detector_models(document: &str) -> Vec<String> {
    let Ok(parsed) = Document::parse(document) else {
        return Vec::new();
    };
    let Some(Item::ArrayOfTables(detectors)) = parsed.as_table().get(DETECTORS) else {
        return Vec::new();
    };
    let mut names: Vec<String> = Vec::new();
    for detector in detectors {
        if let Some(Item::Value(Value::String(name))) = detector.get(MODEL)
            && !names.iter().any(|n| n == name.value())
        {
            names.push(name.value().clone());
        }
    }
    names
}

/// Returns the rejection of the detector at `index`, with `error` located
/// within it and the offending value as text where one applies.
fn reject(
    index: usize,
    error: DetectionModelsSectionError,
    value: Option<String>,
) -> DetectionModelsSectionError {
    DetectionModelsSectionError::Detector(Box::new(DetectorError {
        index,
        error,
        value,
    }))
}

/// A section under `detection_models` whose model the detector allows.
struct Kept<'a> {
    name: &'a str,
    node: Node<'a>,
    model: DetectionModel,
    /// The operator values the section lacks, in specification order.
    missing: Vec<&'static OperatorValueSpec>,
    /// The `columns` entries that lack a cell with a default.
    entries: Vec<IncompleteEntry<'a>>,
}

/// An entry of a table-list value that lacks a cell with a default.
struct IncompleteEntry<'a> {
    node: Node<'a>,
    missing: Vec<&'static CellSpec>,
}

/// The document being completed, and how.
pub(super) struct Completion<'d> {
    pub(super) document: &'d str,
    pub(super) newline: &'static str,
    pub(super) mode: CompletionMode,
}

impl Completion<'_> {
    /// Checks one `[[detectors]]` entry and adds the edits that complete it.
    fn detector(
        &self,
        index: usize,
        detector: &Table,
        model_type: &dyn Fn(&str) -> Option<ClusteringModelTypeRef>,
        policy: &dyn Fn(u32) -> Option<TimeSeriesGenerationPolicy>,
        edits: &mut Edits,
    ) -> Result<(), DetectionModelsSectionError> {
        let model = match detector.get(MODEL).map(Child::from_item) {
            Some(Child::Value(Value::String(name))) => name.value(),
            other => {
                let value = other.map(|child| self.render(&child));
                return Err(reject(
                    index,
                    DetectionModelsSectionError::ModelNotAString,
                    value,
                ));
            }
        };
        let type_of = TypeOf::of(model_type(model));
        // Before every header added for the detector, which would take a value
        // added at the same offset into its own table.
        self.present_rule_likeness(index, detector, type_of.rule_likeness, edits)?;
        if type_of.time_series {
            self.source_sensors(detector, policy, edits);
        }
        self.detection_models(index, detector, &type_of.allowed, edits)?;
        if let Some(default) = type_of.rule_likeness
            && !detector.contains_key(RULE_LIKENESS)
        {
            let table = (
                RULE_LIKENESS.to_owned(),
                vec![rule_likeness_assignment(default)],
            );
            let (offset, text) =
                self.header_tables(std::iter::once(table), detector_end(detector), edits);
            edits.insert(offset, text);
        }
        Ok(())
    }

    /// Checks the `rule_likeness` of `detector`, if it has one, and adds the
    /// edits that complete it with `default`, the default of its `enabled`, or
    /// that remove it if `default` is `None`, for a type without rule likeness.
    fn present_rule_likeness(
        &self,
        index: usize,
        detector: &Table,
        default: Option<bool>,
        edits: &mut Edits,
    ) -> Result<(), DetectionModelsSectionError> {
        let Some(present) = detector.get(RULE_LIKENESS).map(Child::from_item) else {
            return Ok(());
        };
        let Some(default) = default else {
            if self.mode == CompletionMode::Apply {
                return Err(reject(
                    index,
                    DetectionModelsSectionError::DisallowedRuleLikeness,
                    None,
                ));
            }
            self.remove_child(&present, edits);
            return Ok(());
        };
        let Child::Node(node) = present else {
            return Err(reject(
                index,
                DetectionModelsSectionError::RuleLikenessNotATable,
                Some(self.render(&present)),
            ));
        };
        for (key, child) in node.entries() {
            if key != ENABLED {
                return Err(reject(
                    index,
                    DetectionModelsSectionError::UnknownRuleLikenessKey {
                        key: key.to_owned(),
                    },
                    None,
                ));
            }
            if !matches!(child, Child::Value(Value::Boolean(_))) {
                return Err(reject(
                    index,
                    DetectionModelsSectionError::RuleLikenessEnabledNotABoolean,
                    Some(self.render(&child)),
                ));
            }
        }
        if node.contains_key(ENABLED) {
            return Ok(());
        }
        // An empty table is written with a header or inline: dotted keys and a
        // header under it would each have given it a key.
        let line = std::iter::once(rule_likeness_assignment(default));
        let (offset, text) = match node {
            Node::Inline(table) => inline_insert(self.document, table, line),
            Node::Table(table) => self.table_insert(table, node, "", line),
        };
        edits.insert(offset, text);
        Ok(())
    }

    /// Checks the `detection_models` of `detector` and adds the edits that
    /// complete it with the sections of the models in `allowed`.
    fn detection_models(
        &self,
        index: usize,
        detector: &Table,
        allowed: &[DetectionModel],
        edits: &mut Edits,
    ) -> Result<(), DetectionModelsSectionError> {
        let container = match detector.get(DETECTION_MODELS).map(Child::from_item) {
            None => None,
            Some(Child::Node(node)) => Some(node),
            Some(other) => {
                return Err(reject(
                    index,
                    DetectionModelsSectionError::NotATable,
                    Some(self.render(&other)),
                ));
            }
        };

        let (kept, removed) = self.sections(index, container, allowed)?;
        let missing_models: Vec<DetectionModel> = allowed
            .iter()
            .copied()
            .filter(|m| !kept.iter().any(|k| k.model == *m))
            .collect();

        let Some(container) = container else {
            if !missing_models.is_empty() {
                let (offset, text) =
                    self.headers(&[], &missing_models, detector_end(detector), edits);
                edits.insert(offset, text);
            }
            return Ok(());
        };
        let emptied = kept.is_empty() && missing_models.is_empty();
        match container {
            Node::Inline(table) => {
                let unchanged = removed.is_empty()
                    && missing_models.is_empty()
                    && kept
                        .iter()
                        .all(|k| k.missing.is_empty() && k.entries.is_empty());
                let span = table.span().expect("a parsed inline table has a span");
                if emptied {
                    edits.remove(self.line(&span));
                } else if !unchanged {
                    edits.replace(span, self.render_container(&kept, &missing_models));
                }
            }
            Node::Table(table) => {
                if emptied {
                    self.remove(container, false, edits);
                    return Ok(());
                }
                for node in removed {
                    self.remove(node, false, edits);
                }
                self.fill_table_container(detector, table, &kept, &missing_models, edits);
            }
        }
        Ok(())
    }

    /// Adds the edits that set the `source_sensors` of `detector`, a detector
    /// of a time-series type's model, to the sensors of the policies `policy`
    /// gives for its `sources`, unless it already holds an equal value.
    fn source_sensors(
        &self,
        detector: &Table,
        policy: &dyn Fn(u32) -> Option<TimeSeriesGenerationPolicy>,
        edits: &mut Edits,
    ) {
        let mut used: Vec<&str> = Vec::new();
        let mut expected: Vec<(String, Vec<String>)> = Vec::new();
        for entry in source_entries(detector) {
            let name = entry.value.value().as_str();
            if used.contains(&name) {
                continue;
            }
            let Some(TimeSeriesGenerationPolicy { sensors, .. }) = policy(entry.id) else {
                continue;
            };
            used.push(name);
            expected.push((self.source_key(entry.value), sensors));
        }

        let present = detector.get(SOURCE_SENSORS).map(Child::from_item);
        if present
            .as_ref()
            .is_some_and(|child| same_source_sensors(child, &used, &expected))
        {
            return;
        }
        let text = inline(expected.iter().map(|(key, sensors)| {
            let list: Array = sensors.iter().map(String::as_str).collect();
            format!("{key} = {}", Value::from(list).decorated("", ""))
        }));
        match present {
            Some(Child::Value(value)) => {
                let span = value.span().expect("a parsed value has a span");
                edits.replace(span, text);
                return;
            }
            Some(Child::Node(Node::Inline(table))) => {
                let span = table.span().expect("a parsed inline table has a span");
                edits.replace(span, text);
                return;
            }
            Some(other) => self.remove_child(&other, edits),
            None => {}
        }
        let anchor = Node::Table(detector)
            .last_value_end()
            .expect("a detector has at least its model, with a span");
        // At the end of a document with no final line ending, the line is
        // added without one too, so that a section header added at the same
        // offset is preceded by one blank line only.
        let line = format!("{SOURCE_SENSORS} = {text}");
        let (offset, text) = match self.after_line(anchor) {
            (offset, false) => (offset, format!("{line}{}", self.newline)),
            (offset, true) if self.ends_line(offset, edits) => (offset, line),
            (offset, true) => (offset, format!("{}{line}", self.newline)),
        };
        edits.insert(offset, text);
    }

    /// Returns the key of `source_sensors` for the `sources` entry `value`:
    /// the entry as written, or, for a multi-line string, which cannot be a
    /// key, the string as a basic string.
    fn source_key(&self, value: &toml_edit::Formatted<String>) -> String {
        value
            .span()
            .and_then(|span| self.document.get(span))
            .filter(|text| !text.starts_with("\"\"\"") && !text.starts_with("'''"))
            .map_or_else(
                || {
                    Value::from(value.value().as_str())
                        .decorated("", "")
                        .to_string()
                },
                str::to_owned,
            )
    }

    /// Checks the sections of `container`, the detector's `detection_models`
    /// table, and returns those of the models in `allowed`, then those to
    /// remove.
    fn sections<'a>(
        &self,
        index: usize,
        container: Option<Node<'a>>,
        allowed: &[DetectionModel],
    ) -> Result<(Vec<Kept<'a>>, Vec<Node<'a>>), DetectionModelsSectionError> {
        let mut kept = Vec::new();
        let mut removed = Vec::new();
        for (name, child) in container.map_or_default(Node::entries) {
            let Child::Node(node) = child else {
                return Err(reject(
                    index,
                    DetectionModelsSectionError::SectionNotATable {
                        section: name.to_owned(),
                    },
                    Some(self.render(&child)),
                ));
            };
            let section = name.to_owned();
            let refusal = match ALL_MODELS
                .iter()
                .copied()
                .find(|m| section_name(*m) == name)
            {
                None => DetectionModelsSectionError::UnknownModel { section },
                Some(model)
                    if properties(model).learning_method != LearningMethod::Unsupervised =>
                {
                    DetectionModelsSectionError::ModelOfAnotherEngine {
                        section,
                        model_engine: properties(model).learning_method,
                        document_engine: LearningMethod::Unsupervised,
                    }
                }
                Some(model) if !allowed.contains(&model) => {
                    DetectionModelsSectionError::DisallowedModel { section }
                }
                Some(model) => {
                    kept.push(self.check_section(index, name, node, model)?);
                    continue;
                }
            };
            match self.mode {
                CompletionMode::Apply => return Err(reject(index, refusal, None)),
                CompletionMode::Recomplete => removed.push(node),
            }
        }
        Ok((kept, removed))
    }

    /// Checks the section `name` of the allowed `model`, and returns what it
    /// lacks.
    fn check_section<'a>(
        &self,
        index: usize,
        name: &'a str,
        node: Node<'a>,
        model: DetectionModel,
    ) -> Result<Kept<'a>, DetectionModelsSectionError> {
        let specs = properties(model).operator_values;
        let mut entries = Vec::new();
        for (key, child) in node.entries() {
            let Some(spec) = specs.iter().find(|s| s.name == key) else {
                return Err(reject(
                    index,
                    DetectionModelsSectionError::UnknownKey {
                        section: name.to_owned(),
                        key: key.to_owned(),
                    },
                    None,
                ));
            };
            if let Err(error) = check_value(name, spec, &child) {
                let value = self.offending_value(&child, &error);
                return Err(reject(index, error, value));
            }
            if let OperatorValueKind::TableList { cells } = spec.kind {
                for entry in list_entries(&child).into_iter().flatten() {
                    let missing: Vec<_> = cells
                        .iter()
                        .filter(|c| c.kind.has_default() && !entry.contains_key(c.name))
                        .collect();
                    if !missing.is_empty() {
                        entries.push(IncompleteEntry {
                            node: entry,
                            missing,
                        });
                    }
                }
            }
        }
        Ok(Kept {
            name,
            node,
            model,
            missing: specs
                .iter()
                .filter(|spec| !node.contains_key(spec.name))
                .collect(),
            entries,
        })
    }

    /// Adds the edits that fill the kept sections of `container`, a table
    /// written with a header, implicitly or with dotted keys, and add the
    /// sections of `missing_models`.
    fn fill_table_container(
        &self,
        detector: &Table,
        container: &Table,
        kept: &[Kept<'_>],
        missing_models: &[DetectionModel],
        edits: &mut Edits,
    ) {
        let mut headerless = Vec::new();
        for section in kept {
            for entry in &section.entries {
                let lines = entry.missing.iter().map(|cell| cell_assignment(cell));
                let (offset, text) = match entry.node {
                    Node::Inline(table) => inline_insert(self.document, table, lines),
                    Node::Table(table) => self.table_insert(table, entry.node, "", lines),
                };
                edits.insert(offset, text);
            }
            if section.missing.is_empty() {
                continue;
            }
            if matches!(section.node, Node::Table(t) if t.is_implicit() && !t.is_dotted()) {
                headerless.push(section);
                continue;
            }
            let incomplete = IncompleteSection {
                name: section.name,
                node: section.node,
                missing: section.missing.clone(),
            };
            let (offset, text) = section_insert(
                self.document,
                &incomplete,
                container.is_dotted(),
                self.newline,
            );
            edits.insert(offset, text);
        }
        if container.is_dotted() {
            // Sections are added as dotted keys after the last value of
            // `detection_models`, in the detector's body.
            let mut lines = missing_models.iter().flat_map(|m| {
                properties(*m).operator_values.iter().map(|spec| {
                    format!(
                        "{DETECTION_MODELS}.{}.{}",
                        section_name(*m),
                        assignment(spec)
                    )
                })
            });
            let anchor = Node::Table(container)
                .last_value_end()
                .expect("a dotted table has at least one value, each with a span");
            if let Some(first) = lines.next() {
                let (offset, text) = self.lines_after(anchor, std::iter::once(first).chain(lines));
                edits.insert(offset, text);
            }
            if !headerless.is_empty() {
                let (offset, text) = self.headers(&headerless, &[], detector_end(detector), edits);
                edits.insert(offset, text);
            }
        } else if !headerless.is_empty() || !missing_models.is_empty() {
            let (offset, text) =
                self.headers(&headerless, missing_models, detector_end(detector), edits);
            edits.insert(offset, text);
        }
    }

    /// Returns where and what to insert to add, after the line holding
    /// offset `end`, a section header for each section of `headerless` with
    /// the values it lacks, then one for each model of `missing_models` with
    /// every value at its default.
    fn headers(
        &self,
        headerless: &[&Kept<'_>],
        missing_models: &[DetectionModel],
        end: usize,
        edits: &Edits,
    ) -> (usize, String) {
        let name = |section: &str| format!("{DETECTION_MODELS}.{section}");
        let sections = headerless
            .iter()
            .map(|k| {
                let lines = k.missing.iter().map(|spec| assignment(spec)).collect();
                (name(&key_repr(k.name)), lines)
            })
            .chain(missing_models.iter().map(|m| {
                let specs = properties(*m).operator_values;
                (
                    name(section_name(*m)),
                    specs.iter().map(assignment).collect(),
                )
            }));
        self.header_tables(sections, end, edits)
    }

    /// Returns where and what to insert to add, after the line holding offset
    /// `end`, each of `tables`: the dotted key of a table under a detector and
    /// the lines of its body. `edits` are those already made, which the text
    /// follows.
    fn header_tables(
        &self,
        tables: impl Iterator<Item = (String, Vec<String>)>,
        end: usize,
        edits: &Edits,
    ) -> (usize, String) {
        let (offset, at_eof) = self.after_line(end);
        let mut text = String::new();
        if at_eof && !self.document.is_empty() && !self.ends_line(offset, edits) {
            text.push_str(self.newline);
        }
        for (name, lines) in tables {
            if !self.document.is_empty() || !text.is_empty() {
                text.push_str(self.newline);
            }
            text.push('[');
            text.push_str(DETECTORS);
            text.push('.');
            text.push_str(&name);
            text.push(']');
            text.push_str(self.newline);
            for line in lines {
                text.push_str(&line);
                text.push_str(self.newline);
            }
        }
        (offset, text)
    }

    /// Returns whether what `edits` leave before `offset` ends with a line
    /// ending: the last text inserted there or, without one, the document up to
    /// the start of what is removed right before `offset`.
    fn ends_line(&self, offset: usize, edits: &Edits) -> bool {
        if let Some(text) = edits.inserted_at(offset) {
            return text.ends_with('\n');
        }
        let end = edits.removed_before(offset);
        self.document
            .get(..end)
            .is_some_and(|before| before.ends_with('\n'))
    }

    /// Returns where and what to insert to add `lines`, each prefixed with
    /// `prefix`, at the end of the body of `table`, written with a header.
    fn table_insert(
        &self,
        table: &Table,
        node: Node<'_>,
        prefix: &str,
        lines: impl Iterator<Item = String>,
    ) -> (usize, String) {
        let anchor = node
            .last_value_end()
            .unwrap_or_else(|| table.span().expect("a parsed table header has a span").end);
        self.lines_after(anchor, lines.map(|line| format!("{prefix}{line}")))
    }

    /// Returns where and what to insert to add `lines` after the line
    /// holding offset `anchor`.
    pub(super) fn lines_after(
        &self,
        anchor: usize,
        lines: impl Iterator<Item = String>,
    ) -> (usize, String) {
        let (offset, at_eof) = self.after_line(anchor);
        let mut text = String::new();
        if at_eof {
            text.push_str(self.newline);
        }
        for line in lines {
            text.push_str(&line);
            text.push_str(self.newline);
        }
        (offset, text)
    }

    /// Returns the offset just past the line ending that follows `offset`,
    /// and `false`; or the end of the document and `true` if no line ending
    /// follows.
    fn after_line(&self, offset: usize) -> (usize, bool) {
        match self.document.get(offset..).and_then(|rest| rest.find('\n')) {
            Some(i) => (offset + i + 1, false),
            None => (self.document.len(), true),
        }
    }

    /// Returns the range of the whole lines that hold `span`, with the line
    /// ending of the last.
    fn line(&self, span: &Range<usize>) -> Range<usize> {
        let start = self
            .document
            .get(..span.start)
            .and_then(|before| before.rfind('\n'))
            .map_or(0, |i| i + 1);
        start..self.after_line(span.end).0
    }

    /// Returns the start of the blank lines that directly precede the line
    /// starting at `start`, or `start` if there are none.
    fn blank_lines_before(&self, mut start: usize) -> usize {
        while start > 0 {
            let line_start = self
                .document
                .get(..start - 1)
                .and_then(|before| before.rfind('\n'))
                .map_or(0, |i| i + 1);
            if !self
                .document
                .get(line_start..start)
                .is_some_and(|line| line.trim().is_empty())
            {
                break;
            }
            start = line_start;
        }
        start
    }

    /// Adds the edits that remove every line and header block that writes
    /// `node`, a table under a detector. A header block is removed with the
    /// blank lines directly before its header. `covered` is whether the lines
    /// of `node`'s values are already removed with an enclosing header block.
    pub(super) fn remove(&self, node: Node<'_>, covered: bool, edits: &mut Edits) {
        let table = match node {
            Node::Inline(table) => {
                if !covered {
                    let span = table.span().expect("a parsed inline table has a span");
                    edits.remove(self.line(&span));
                }
                return;
            }
            Node::Table(table) => table,
        };
        let mut body_covered = covered;
        if !table.is_dotted() {
            body_covered = false;
            if !table.is_implicit() {
                let header = table.span().expect("a parsed table header has a span");
                let end = node.last_value_end().unwrap_or(header.end).max(header.end);
                let lines = self.line(&(header.start..end));
                edits.remove(self.blank_lines_before(lines.start)..lines.end);
                body_covered = true;
            }
        }
        for (_, child) in node.entries() {
            match child {
                Child::Value(value) => {
                    if !body_covered {
                        let span = value.span().expect("a parsed value has a span");
                        edits.remove(self.line(&span));
                    }
                }
                Child::Node(Node::Table(child)) if !child.is_dotted() => {
                    self.remove(Node::Table(child), false, edits);
                }
                Child::Node(child) => self.remove(child, body_covered, edits),
                Child::Tables(tables) => {
                    for table in tables {
                        self.remove(Node::Table(table), false, edits);
                    }
                }
                Child::Other => {}
            }
        }
    }

    /// Adds the edits that remove `child`, a value or a table of any form under
    /// a detector.
    fn remove_child(&self, child: &Child<'_>, edits: &mut Edits) {
        match child {
            Child::Value(value) => {
                let span = value.span().expect("a parsed value has a span");
                edits.remove(self.line(&span));
            }
            Child::Node(node) => self.remove(*node, false, edits),
            Child::Tables(tables) => {
                for table in *tables {
                    self.remove(Node::Table(table), false, edits);
                }
            }
            Child::Other => {}
        }
    }

    /// Returns an inline `detection_models` table holding the kept sections,
    /// completed, then the sections of `missing_models`.
    fn render_container(&self, kept: &[Kept<'_>], missing_models: &[DetectionModel]) -> String {
        let sections = kept
            .iter()
            .map(|section| {
                format!(
                    "{} = {}",
                    key_repr(section.name),
                    self.render_section(section)
                )
            })
            .chain(missing_models.iter().map(|m| {
                let specs: Vec<_> = properties(*m).operator_values.iter().collect();
                format!("{} = {{ {} }}", section_name(*m), inline_pairs(&specs))
            }));
        inline(sections)
    }

    /// Returns a kept section inside an inline `detection_models` table as an
    /// inline table, completed.
    fn render_section(&self, section: &Kept<'_>) -> String {
        let specs = properties(section.model).operator_values;
        let present = section.node.entries().into_iter().map(|(key, child)| {
            let cells = specs.iter().find_map(|spec| match spec.kind {
                OperatorValueKind::TableList { cells } if spec.name == key => Some(cells),
                _ => None,
            });
            let value = match (&child, cells) {
                (Child::Value(Value::Array(items)), Some(cells)) => {
                    let entries: Vec<_> = items
                        .iter()
                        .map(|item| self.render_entry(item, cells))
                        .collect();
                    format!("[{}]", entries.join(", "))
                }
                _ => self.render(&child),
            };
            format!("{} = {value}", key_repr(key))
        });
        inline(present.chain(section.missing.iter().map(|spec| assignment(spec))))
    }

    /// Returns an entry of a table-list value as an inline table, with every
    /// cell of `cells` it lacks that has a default.
    fn render_entry(&self, item: &Value, cells: &[CellSpec]) -> String {
        let Value::InlineTable(table) = item else {
            return self.render(&Child::from_value(item));
        };
        let missing: Vec<_> = cells
            .iter()
            .filter(|c| c.kind.has_default() && !table.contains_key(c.name))
            .collect();
        if missing.is_empty() {
            return self.render(&Child::from_value(item));
        }
        inline(
            Node::Inline(table)
                .entries()
                .into_iter()
                .map(|(k, c)| format!("{} = {}", key_repr(k), self.render(&c)))
                .chain(missing.into_iter().map(cell_assignment)),
        )
    }

    /// Returns the text of a value as the document writes it; a table written
    /// with a header or with dotted keys, and an array of tables, as the
    /// inline table or array of inline tables it equals.
    fn render(&self, child: &Child<'_>) -> String {
        let source = |span: Option<Range<usize>>| span.and_then(|s| self.document.get(s));
        match child {
            Child::Value(value) => source(value.span())
                .map_or_else(|| value.to_string().trim().to_owned(), str::to_owned),
            Child::Node(Node::Inline(table)) => source(table.span())
                .map_or_else(|| table.to_string().trim().to_owned(), str::to_owned),
            Child::Node(node @ Node::Table(_)) => inline(
                node.entries()
                    .into_iter()
                    .map(|(k, c)| format!("{} = {}", key_repr(k), self.render(&c))),
            ),
            Child::Tables(tables) => format!(
                "[{}]",
                tables
                    .iter()
                    .map(|t| self.render(&Child::Node(Node::Table(t))))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Child::Other => String::new(),
        }
    }

    /// Returns the offending value of `error`, a rejection of `child` by
    /// [`check_value`], as text: the value, list entry or cell of the wrong
    /// type, out of range or empty.
    fn offending_value(
        &self,
        child: &Child<'_>,
        error: &DetectionModelsSectionError,
    ) -> Option<String> {
        match error {
            DetectionModelsSectionError::TypeMismatch { .. }
            | DetectionModelsSectionError::OutOfRange { .. } => Some(self.render(child)),
            DetectionModelsSectionError::EntryNotATable { index, .. } => {
                list_item(child, *index).map(|item| self.render(&item))
            }
            DetectionModelsSectionError::Cell(cell) => {
                let entry = list_entries(child).into_iter().nth(cell.index).flatten()?;
                let value = entry
                    .entries()
                    .into_iter()
                    .find(|(name, _)| *name == cell.cell)
                    .map(|(_, value)| value);
                match &cell.kind {
                    CellErrorKind::TypeMismatch { .. } | CellErrorKind::Empty => {
                        value.map(|v| self.render(&v))
                    }
                    CellErrorKind::OutOfRange { value: number, .. } => match value {
                        Some(Child::Value(Value::Array(_))) | None => Some(number.clone()),
                        Some(v) => Some(self.render(&v)),
                    },
                    CellErrorKind::Unknown | CellErrorKind::Missing => None,
                }
            }
            _ => None,
        }
    }
}

/// Returns whether `present`, the `source_sensors` of a detector, holds
/// exactly the keys `keys`, each with the list of strings `expected` gives
/// for it at the same position; the order of the keys and the formatting
/// are not compared.
fn same_source_sensors(
    present: &Child<'_>,
    keys: &[&str],
    expected: &[(String, Vec<String>)],
) -> bool {
    let Child::Node(node) = present else {
        return false;
    };
    let entries = node.entries();
    entries.len() == keys.len()
        && entries.iter().all(|(key, child)| {
            let Some(i) = keys.iter().position(|k| k == key) else {
                return false;
            };
            let Child::Value(Value::Array(list)) = child else {
                return false;
            };
            let Some((_, sensors)) = expected.get(i) else {
                return false;
            };
            list.len() == sensors.len()
                && list
                    .iter()
                    .zip(sensors)
                    .all(|(item, sensor)| item.as_str() == Some(sensor.as_str()))
        })
}

/// Returns the entries of a table-list value, each `None` if it is not a
/// table; empty if the value is not a list.
fn list_entries<'a>(child: &Child<'a>) -> Vec<Option<Node<'a>>> {
    match child {
        Child::Value(Value::Array(items)) => items
            .iter()
            .map(|item| match item {
                Value::InlineTable(t) => Some(Node::Inline(t)),
                _ => None,
            })
            .collect(),
        Child::Tables(tables) => tables.iter().map(|t| Some(Node::Table(t))).collect(),
        _ => Vec::new(),
    }
}

/// Returns the entry at `index` of a list value.
fn list_item<'a>(child: &Child<'a>, index: usize) -> Option<Child<'a>> {
    match child {
        Child::Value(Value::Array(items)) => items.get(index).map(Child::from_value),
        Child::Tables(tables) => tables.get(index).map(|t| Child::Node(Node::Table(t))),
        _ => None,
    }
}

/// Returns the offset just past the last thing written for `detector`: its
/// header, the values of its body and every table under it.
fn detector_end(detector: &Table) -> usize {
    fn end(node: Node<'_>) -> usize {
        let own = match node {
            Node::Inline(table) => return table.span().map_or(0, |s| s.end),
            Node::Table(table) if !table.is_dotted() && !table.is_implicit() => {
                table.span().map_or(0, |s| s.end)
            }
            Node::Table(_) => 0,
        };
        node.entries()
            .into_iter()
            .map(|(_, child)| match child {
                Child::Value(value) => value.span().map_or(0, |s| s.end),
                Child::Node(node) => end(node),
                Child::Tables(tables) => tables
                    .iter()
                    .map(|t| end(Node::Table(t)))
                    .max()
                    .unwrap_or(0),
                Child::Other => 0,
            })
            .fold(own, usize::max)
    }
    end(Node::Table(detector))
}

/// Returns `enabled = <enabled>`, the only line of a `rule_likeness` table.
fn rule_likeness_assignment(enabled: bool) -> String {
    format!("{ENABLED} = {enabled}")
}

/// Returns `name` as a TOML key.
pub(super) fn key_repr(name: &str) -> String {
    toml_edit::Key::new(name).display_repr().into_owned()
}

/// Returns `pairs` as an inline table.
fn inline(pairs: impl Iterator<Item = String>) -> String {
    let pairs: Vec<_> = pairs.collect();
    if pairs.is_empty() {
        "{}".to_owned()
    } else {
        format!("{{ {} }}", pairs.join(", "))
    }
}

/// Returns `name = default` for a cell with a default.
fn cell_assignment(cell: &CellSpec) -> String {
    let value: Value = match cell.kind {
        CellKind::Bool { default } => default.unwrap_or_default().into(),
        CellKind::Integer { default, .. } => default.unwrap_or_default().into(),
        CellKind::Float { default, .. } => default.unwrap_or_default().into(),
        CellKind::StringList { default } => default
            .unwrap_or_default()
            .iter()
            .copied()
            .collect::<Array>()
            .into(),
        CellKind::IntegerList { default, .. } => default
            .unwrap_or_default()
            .iter()
            .copied()
            .collect::<Array>()
            .into(),
        CellKind::NonEmptyString { default } => default.unwrap_or_default().into(),
    };
    format!("{} = {}", cell.name, value.decorated("", ""))
}

/// Text edits of a document, applied together.
#[derive(Default)]
pub(super) struct Edits {
    /// Each range of the document to replace, with its replacement. An
    /// insertion has an empty range.
    edits: Vec<(Range<usize>, String)>,
}

impl Edits {
    pub(super) fn insert(&mut self, offset: usize, text: String) {
        self.edits.push((offset..offset, text));
    }

    /// Returns the last text inserted at `offset`, if any.
    fn inserted_at(&self, offset: usize) -> Option<&str> {
        self.edits
            .iter()
            .rev()
            .find(|(range, _)| range.is_empty() && range.start == offset)
            .map(|(_, text)| text.as_str())
    }

    /// Returns the start of what is removed right before `offset`, or `offset`
    /// if nothing is.
    fn removed_before(&self, offset: usize) -> usize {
        self.edits
            .iter()
            .filter(|(range, text)| !range.is_empty() && range.end == offset && text.is_empty())
            .map(|(range, _)| range.start)
            .min()
            .unwrap_or(offset)
    }

    fn remove(&mut self, range: Range<usize>) {
        self.edits.push((range, String::new()));
    }

    pub(super) fn replace(&mut self, range: Range<usize>, text: String) {
        self.edits.push((range, text));
    }

    /// Returns `document` with every edit applied. Edits are applied in
    /// offset order, insertions at one offset in the order they were added
    /// and before a range that starts there; a removed range overlapping one
    /// removed before is removed only past it.
    pub(super) fn apply(mut self, document: &str) -> String {
        if self.edits.is_empty() {
            return document.to_owned();
        }
        self.edits
            .sort_by_key(|(range, _)| (range.start, !range.is_empty()));
        let mut output = String::with_capacity(document.len());
        let mut copied = 0;
        for (range, text) in self.edits {
            let start = range.start.max(copied);
            output.push_str(document.get(copied..start).unwrap_or_default());
            output.push_str(&text);
            copied = copied.max(range.end);
        }
        output.push_str(document.get(copied..).unwrap_or_default());
        output
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AgentKind, CellError, CellErrorKind, OperatorValueType, complete_engine_document};

    /// A model of the `http_url` type at its current version.
    const WEB: &str = "web";
    /// A model of the `http_url` type at an earlier version.
    const OLD_WEB: &str = "old-web";
    /// A custom model.
    const CUSTOM: &str = "custom";
    /// A model of a catalog type the catalog does not have.
    const RETIRED: &str = "retired";
    /// A model of the `server_daily_tls` time-series type.
    const TLS: &str = "tls";
    /// A model of the `server_daily_tls` time-series type at an earlier
    /// version.
    const OLD_TLS: &str = "old-tls";
    /// A model of `host_daily_rdp`, a time-series type that allows no
    /// Unsupervised Engine model.
    const RDP: &str = "rdp";
    /// A model of the `process_command_line_windows` type at its current
    /// version.
    const PROCESS: &str = "process";
    /// A model of the `tls_sni` type at its current version.
    const TLS_SNI: &str = "tls-sni";
    /// A model of the `conn_shape` type at its current version.
    const CONN_SHAPE: &str = "conn-shape";
    /// A model of the `http_request` type at its current version.
    const HTTP_REQUEST: &str = "http-request";
    /// A model of the `dns_query` type at its current version.
    const DNS_QUERY: &str = "dns-query";
    /// A model of the `http_user_agent` type at its current version.
    const USER_AGENT: &str = "user-agent";
    /// A model of the `http_url_profile` type at its current version.
    const URL_PROFILE: &str = "url-profile";

    /// A model of the `process_command_line_linux` type at its current version.
    const LINUX_PROCESS: &str = "linux-process";

    /// The prefix of a model named after the time-series type it is of, at
    /// version 1: `series:<type id>`.
    const SERIES_PREFIX: &str = "series:";

    fn types(name: &str) -> Option<ClusteringModelTypeRef> {
        let catalog = |id: &str, version| ClusteringModelTypeRef::Catalog {
            id: id.to_owned(),
            version,
        };
        match name {
            WEB => Some(catalog("http_url", 4)),
            OLD_WEB => Some(catalog("http_url", 3)),
            CUSTOM => Some(ClusteringModelTypeRef::Custom),
            RETIRED => Some(catalog("no_such_type", 1)),
            TLS => Some(catalog("server_daily_tls", 1)),
            OLD_TLS => Some(catalog("server_daily_tls", 0)),
            RDP => Some(catalog("host_daily_rdp", 1)),
            PROCESS => Some(catalog("process_command_line_windows", 2)),
            LINUX_PROCESS => Some(catalog("process_command_line_linux", 2)),
            TLS_SNI => Some(catalog("tls_sni", 2)),
            CONN_SHAPE => Some(catalog("conn_shape", 2)),
            HTTP_REQUEST => Some(catalog("http_request", 3)),
            DNS_QUERY => Some(catalog("dns_query", 2)),
            USER_AGENT => Some(catalog("http_user_agent", 3)),
            URL_PROFILE => Some(catalog("http_url_profile", 3)),
            _ => name.strip_prefix(SERIES_PREFIX).map(|id| catalog(id, 1)),
        }
    }

    /// The policies 42, 43 and 44, with their sensors; no other policy
    /// exists.
    fn policies(id: u32) -> Option<TimeSeriesGenerationPolicy> {
        let sensors: &[&str] = match id {
            42 => &["s1", "s2"],
            43 => &["s3"],
            44 => &[],
            _ => return None,
        };
        Some(super::super::time_series::test_policy(id, sensors))
    }

    fn run(document: &str, mode: CompletionMode) -> Result<String, DetectionModelsSectionError> {
        let output =
            complete_engine_document(AgentKind::Unsupervised, document, &types, &policies, mode);
        if let Ok(output) = &output {
            assert!(Document::parse(output).is_ok(), "invalid output:\n{output}");
            for mode in [CompletionMode::Apply, CompletionMode::Recomplete] {
                assert_eq!(
                    complete_engine_document(
                        AgentKind::Unsupervised,
                        output,
                        &types,
                        &policies,
                        mode
                    )
                    .as_deref(),
                    Ok(output.as_str()),
                    "not a fixed point in {mode:?}:\n{output}"
                );
            }
        }
        output
    }

    fn apply(document: &str) -> Result<String, DetectionModelsSectionError> {
        run(document, CompletionMode::Apply)
    }

    fn recomplete(document: &str) -> Result<String, DetectionModelsSectionError> {
        run(document, CompletionMode::Recomplete)
    }

    /// Asserts that both modes complete `document` to `expected`.
    fn both(document: &str, expected: &str) {
        assert_eq!(
            apply(document).as_deref(),
            Ok(expected),
            "apply:\n{document}"
        );
        assert_eq!(
            recomplete(document).as_deref(),
            Ok(expected),
            "recomplete:\n{document}"
        );
    }

    fn detector(model: &str) -> String {
        format!("[[detectors]]\nmodel = \"{model}\"\n")
    }

    const LABEL_DB_MATCH: &str = "[detectors.detection_models.label_db_match]\nenabled = \
                                  true\nevent_range = 100\nmin_events_ratio = 10\ncolumns = []\n";
    const FAR_OUTLIER: &str = "[detectors.detection_models.far_outlier]\nenabled = true\n";
    const REPEATED_OUTLIER: &str =
        "[detectors.detection_models.repeated_outlier]\nenabled = true\n";
    const SOURCE_CONCENTRATED_OUTLIER: &str =
        "[detectors.detection_models.source_concentrated_outlier]\nenabled = true\n";
    const CLUSTER_NOVELTY: &str = "[detectors.detection_models.cluster_novelty]\nenabled = true\n";
    const CLUSTER_INFLOW_SURGE: &str =
        "[detectors.detection_models.cluster_inflow_surge]\nenabled = false\n";

    const EMERGING_PATTERN: &str =
        "[detectors.detection_models.emerging_pattern]\nenabled = true\n";

    const RULE_LIKENESS_OFF: &str = "[detectors.rule_likeness]\nenabled = false\n";

    /// Returns the sections completion adds to an `http_url` detector.
    fn sections() -> String {
        format!(
            "\n{LABEL_DB_MATCH}\n{FAR_OUTLIER}{}",
            raw_event_and_likeness_sections()
        )
    }

    /// Returns [`raw_event_sections`] and the rule likeness that a type which
    /// has it gets after them.
    fn raw_event_and_likeness_sections() -> String {
        format!("{}\n{RULE_LIKENESS_OFF}", raw_event_sections())
    }

    /// Returns the sections of the raw-event clustering models, which every
    /// prefix catalog type allows after the models it allowed at version 1,
    /// as completion appends them.
    fn raw_event_sections() -> String {
        format!(
            "\n{REPEATED_OUTLIER}\n{SOURCE_CONCENTRATED_OUTLIER}\n{CLUSTER_NOVELTY}\n\
             {CLUSTER_INFLOW_SURGE}"
        )
    }

    /// Returns the sections completion adds to a `http_url_profile`
    /// detector, which allows no model that follows a token pattern across
    /// rounds.
    fn joint_sections() -> String {
        format!("\n{FAR_OUTLIER}\n{SOURCE_CONCENTRATED_OUTLIER}\n{CLUSTER_INFLOW_SURGE}")
    }

    /// Returns the sections completion adds to a `conn_shape` or
    /// `http_request` detector, which allows no model that needs a token
    /// pattern.
    fn centroid_sections() -> String {
        format!(
            "\n{FAR_OUTLIER}\n{SOURCE_CONCENTRATED_OUTLIER}\n{CLUSTER_NOVELTY}\n{CLUSTER_INFLOW_SURGE}\n{EMERGING_PATTERN}"
        )
    }

    /// The rejection of the detector at `index`.
    fn at(
        index: usize,
        error: DetectionModelsSectionError,
        value: Option<&str>,
    ) -> DetectionModelsSectionError {
        reject(index, error, value.map(str::to_owned))
    }

    fn path(error: &DetectionModelsSectionError) -> String {
        match error {
            DetectionModelsSectionError::Detector(detector) => detector.path(),
            other => panic!("not a detector error: {other:?}"),
        }
    }

    fn cell(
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

    #[test]
    fn emerging_pattern_is_only_completed_and_allowed_on_centroid_types() {
        for t in crate::clustering_model_types() {
            let document = detector("test");
            let resolver = |_: &str| {
                Some(ClusteringModelTypeRef::Catalog {
                    id: t.id.to_owned(),
                    version: t.version,
                })
            };
            let complete = |input: &str| {
                complete_engine_document(
                    AgentKind::Unsupervised,
                    input,
                    &resolver,
                    &policies,
                    CompletionMode::Apply,
                )
            };
            let centroid = t.approach == crate::ClusteringApproach::Centroid;
            assert_eq!(
                t.detection_models
                    .contains(&DetectionModel::EmergingPattern),
                centroid
            );
            let output = complete(&document).unwrap();
            assert_eq!(
                output.contains("[detectors.detection_models.emerging_pattern]\nenabled = true"),
                centroid,
                "{}",
                t.id
            );
            let explicit = format!(
                "{document}[detectors.detection_models.emerging_pattern]\nenabled = true\n"
            );
            assert_eq!(complete(&explicit).is_ok(), centroid, "{}", t.id);
        }
        for t in crate::time_series_types() {
            assert!(
                !t.detection_models
                    .contains(&DetectionModel::EmergingPattern)
            );
            let document = detector(&format!("{SERIES_PREFIX}{}", t.id));
            assert!(!apply(&document).unwrap().contains("emerging_pattern"));
            let explicit = format!(
                "{document}[detectors.detection_models.emerging_pattern]\nenabled = true\n"
            );
            assert!(apply(&explicit).is_err(), "{}", t.id);
        }
        let document = detector(CUSTOM);
        assert!(!apply(&document).unwrap().contains("emerging_pattern"));
        assert!(
            apply(&format!(
                "{document}[detectors.detection_models.emerging_pattern]\nenabled = true\n"
            ))
            .is_err()
        );
    }

    #[test]
    fn catalog_detector_gets_every_allowed_section_at_its_defaults() {
        for model in [WEB, OLD_WEB] {
            let document = detector(model);
            both(&document, &format!("{document}{}", sections()));
        }
    }

    #[test]
    fn empty_detection_models_get_the_allowed_sections_in_model_order() {
        for (model, allowed) in [
            (WEB, sections()),
            (
                PROCESS,
                format!("\n{FAR_OUTLIER}{}", raw_event_and_likeness_sections()),
            ),
            (TLS_SNI, format!("\n{FAR_OUTLIER}{}", raw_event_sections())),
            (CONN_SHAPE, centroid_sections()),
            (HTTP_REQUEST, centroid_sections()),
            (
                DNS_QUERY,
                format!("\n{FAR_OUTLIER}{}", raw_event_sections()),
            ),
            (
                USER_AGENT,
                format!("\n{FAR_OUTLIER}{}", raw_event_and_likeness_sections()),
            ),
            (URL_PROFILE, joint_sections()),
        ] {
            let document = detector(model);
            both(&document, &format!("{document}{allowed}"));
            both(
                &format!("{document}[detectors.detection_models]\n"),
                &format!("{document}[detectors.detection_models]\n{allowed}"),
            );
        }
    }

    #[test]
    fn cluster_inflow_surge_keeps_explicit_enabled_values_in_both_modes() {
        for model in [WEB, URL_PROFILE, CONN_SHAPE, HTTP_REQUEST] {
            for enabled in [true, false] {
                for section in [
                    format!(
                        "[detectors.detection_models.cluster_inflow_surge]\nenabled = {enabled}\n"
                    ),
                    format!("detection_models.cluster_inflow_surge.enabled = {enabled}\n"),
                    format!(
                        "detection_models = {{ cluster_inflow_surge = {{ enabled = {enabled} }} }}\n"
                    ),
                ] {
                    let document = format!("{}{section}", detector(model));
                    for mode in [CompletionMode::Apply, CompletionMode::Recomplete] {
                        let output = run(&document, mode).unwrap();
                        let parsed = Document::parse(&output).unwrap();
                        let found = parsed["detectors"]
                            .as_array_of_tables()
                            .unwrap()
                            .get(0)
                            .and_then(|detector| detector.get(DETECTION_MODELS))
                            .and_then(|models| models.get("cluster_inflow_surge"))
                            .and_then(|model| model.get(ENABLED))
                            .and_then(Item::as_bool);
                        assert_eq!(found, Some(enabled), "{mode:?}:\n{document}");
                    }
                }
            }
        }
    }

    #[test]
    fn missing_values_and_cells_are_filled_and_present_values_kept() {
        let document = format!(
            "{}[detectors.detection_models.label_db_match]\nenabled = false\nevent_range = 5\n\
             columns = [{{ column_ids = [1], db = \"a\" }}, {{ column_ids = [2], db = \"b\", \
             min_score = 0.5 }}]\n\n[detectors.detection_models.far_outlier]\nenabled = false\n",
            detector(WEB)
        );
        let expected = format!(
            "{}[detectors.detection_models.label_db_match]\nenabled = false\nevent_range = 5\n\
             columns = [{{ column_ids = [1], db = \"a\", min_score = 0.7 }}, {{ column_ids = \
             [2], db = \"b\", min_score = 0.5 }}]\nmin_events_ratio = 10\n\n\
             [detectors.detection_models.far_outlier]\nenabled = false\n{}",
            detector(WEB),
            raw_event_and_likeness_sections()
        );
        both(&document, &expected);

        // Entries as an array of tables, with the section only implicit.
        let document = format!(
            "{}[[detectors.detection_models.label_db_match.columns]]\ncolumn_ids = [1]\ndb = \
             \"a\"\n\n[detectors.detection_models.far_outlier]\nenabled = true\n",
            detector(WEB)
        );
        let expected = format!(
            "{}[[detectors.detection_models.label_db_match.columns]]\ncolumn_ids = [1]\ndb = \
             \"a\"\nmin_score = 0.7\n\n[detectors.detection_models.far_outlier]\nenabled = \
             true\n\n[detectors.detection_models.label_db_match]\nenabled = true\nevent_range = \
             100\nmin_events_ratio = 10\n{}",
            detector(WEB),
            raw_event_and_likeness_sections()
        );
        both(&document, &expected);
    }

    #[test]
    fn sections_follow_the_form_of_detection_models() {
        // Dotted keys in the detector's body.
        let document = format!(
            "{}detection_models.far_outlier.enabled = false\n[detectors.labeldb]\nx = 1\n",
            detector(WEB)
        );
        let expected = format!(
            "{}detection_models.far_outlier.enabled = false\n\
             detection_models.label_db_match.enabled = true\n\
             detection_models.label_db_match.event_range = 100\n\
             detection_models.label_db_match.min_events_ratio = 10\n\
             detection_models.label_db_match.columns = []\n\
             detection_models.repeated_outlier.enabled = true\n\
             detection_models.source_concentrated_outlier.enabled = true\n\
             detection_models.cluster_novelty.enabled = true\n\
             detection_models.cluster_inflow_surge.enabled = false\n[detectors.labeldb]\nx = 1\n\n{RULE_LIKENESS_OFF}",
            detector(WEB)
        );
        both(&document, &expected);

        // An inline table, written again as a whole.
        let document = format!(
            "{}detection_models = {{ far_outlier = {{}} }} # kept\n",
            detector(WEB)
        );
        let expected = format!(
            "{}detection_models = {{ far_outlier = {{ enabled = true }}, label_db_match = {{ \
             enabled = true, event_range = 100, min_events_ratio = 10, columns = [] }}, \
             repeated_outlier = {{ enabled = true }}, source_concentrated_outlier = {{ enabled \
             = true }}, cluster_novelty = {{ enabled = true }}, cluster_inflow_surge = {{ \
             enabled = false }} }} # kept\n\n{RULE_LIKENESS_OFF}",
            detector(WEB)
        );
        both(&document, &expected);

        // A header of its own, with a section in its body.
        let document = format!(
            "{}[detectors.detection_models]\nfar_outlier = {{ enabled = false }}\n",
            detector(WEB)
        );
        both(
            &document,
            &format!(
                "{document}\n{LABEL_DB_MATCH}{}",
                raw_event_and_likeness_sections()
            ),
        );
    }

    #[test]
    fn detector_allowing_no_model_has_no_detection_models() {
        for model in [CUSTOM, "missing", RETIRED] {
            let document = format!("{}threshold = 1\n", detector(model));
            both(&document, &document);
            for empty in ["[detectors.detection_models]\n", "detection_models = {}\n"] {
                both(&format!("{document}{empty}"), &document);
            }
        }
    }

    #[test]
    fn only_detectors_allowing_models_get_sections() {
        let custom = format!("{}# a custom model\nthreshold = 1\n", detector(CUSTOM));
        let web = format!("{}threshold = 2\n", detector(WEB));
        let missing = detector("missing");
        let document = format!("{custom}\n{web}\n{missing}");
        let expected = format!("{custom}\n{web}{}\n{missing}", sections());
        both(&document, &expected);
    }

    #[test]
    fn apply_refuses_what_the_type_does_not_allow() {
        use DetectionModelsSectionError::{DisallowedModel, ModelOfAnotherEngine, UnknownModel};

        for model in [CUSTOM, "missing", RETIRED] {
            for section in [
                "far_outlier",
                "label_db_match",
                "repeated_outlier",
                "source_concentrated_outlier",
                "cluster_novelty",
                "cluster_inflow_surge",
            ] {
                let document = format!(
                    "{}[detectors.detection_models.{section}]\nenabled = true\n",
                    detector(model)
                );
                let error = apply(&document).unwrap_err();
                assert_eq!(
                    error,
                    at(
                        0,
                        DisallowedModel {
                            section: section.to_owned()
                        },
                        None
                    )
                );
                assert_eq!(
                    path(&error),
                    format!("detectors[0].detection_models.{section}")
                );
            }
        }
        let document = |section: &str| {
            format!(
                "{}{}[detectors.detection_models.{section}]\nenabled = true\n",
                detector(WEB),
                detector(WEB)
            )
        };
        assert_eq!(
            apply(&document("no_such_model")),
            Err(at(
                1,
                UnknownModel {
                    section: "no_such_model".to_owned()
                },
                None
            ))
        );
        assert_eq!(
            apply(&document("port_scan")),
            Err(at(
                1,
                ModelOfAnotherEngine {
                    section: "port_scan".to_owned(),
                    model_engine: LearningMethod::SemiSupervised,
                    document_engine: LearningMethod::Unsupervised,
                },
                None
            ))
        );
    }

    /// Semi-supervised Engine models, including the scenario models that
    /// have no settings section, are refused here and removed in recompletion.
    #[test]
    fn semi_supervised_models_are_models_of_another_engine() {
        for section in [
            "port_scan",
            "scenario_match",
            "policy_scenario_match",
            "periodic_connections",
            "large_outbound_transfer",
            "new_destination_upload",
            "remote_execution_first_seen",
            "remote_admin_first_seen",
            "remote_admin_fan_out",
            "listed_address_logon",
            "roasted_account_logon",
            "snort_signature",
            "yara_signature",
            "network_password_spray",
            "network_password_guessing",
            "account_enumeration",
            "network_kerberoasting",
            "as_rep_roasting",
            "rogue_ipv6_router",
            "ipv6_address_conflict",
            "remote_file_encryption",
            "credential_store_read",
            "reverse_connection",
        ] {
            for body in ["", "enabled = true\n"] {
                let document = format!(
                    "{}{}\n[detectors.detection_models.{section}]\n{body}",
                    detector(WEB),
                    sections()
                );
                assert_eq!(
                    apply(&document),
                    Err(at(
                        0,
                        DetectionModelsSectionError::ModelOfAnotherEngine {
                            section: section.to_owned(),
                            model_engine: LearningMethod::SemiSupervised,
                            document_engine: LearningMethod::Unsupervised,
                        },
                        None
                    ))
                );
                let completed = recomplete(&document).unwrap();
                assert!(!completed.contains(section), "{completed}");
                assert!(completed.contains("far_outlier"), "{completed}");
            }
        }
    }

    #[test]
    fn recomplete_removes_what_the_type_does_not_allow_and_fills_the_rest() {
        // Every form of a section to remove, with an emptied table removed.
        let kept = "# kept\n[detectors.labeldb]\nx = 1\n";
        for removed in [
            "[detectors.detection_models.far_outlier]\nenabled = true\n\
             [detectors.detection_models.label_db_match]\nevent_range = 5\n\
             [[detectors.detection_models.label_db_match.columns]]\ncolumn_ids = [1]\ndb = \
             \"a\"\n",
            "[detectors.detection_models]\nfar_outlier.enabled = true\nport_scan = {}\n",
            "detection_models.far_outlier.enabled = true\ndetection_models.no_such_model = {}\n",
            "detection_models = { far_outlier = { enabled = 1 } }\n",
        ] {
            let document = format!("{}{removed}{kept}", detector(CUSTOM));
            assert!(apply(&document).is_err());
            assert_eq!(
                recomplete(&document),
                Ok(format!("{}{kept}", detector(CUSTOM))),
                "{document}"
            );
        }

        // Disallowed sections removed and allowed ones filled in one call.
        let document = format!(
            "{}[detectors.detection_models.port_scan]\nenabled = true\n\
             [detectors.detection_models.far_outlier]\nenabled = false\n",
            detector(WEB)
        );
        assert_eq!(
            recomplete(&document),
            Ok(format!(
                "{}[detectors.detection_models.far_outlier]\nenabled = false\n\n{LABEL_DB_MATCH}{}",
                detector(WEB),
                raw_event_and_likeness_sections()
            ))
        );
        let document = format!(
            "{}detection_models = {{ port_scan = {{ enabled = true }}, far_outlier.enabled = \
             false, label_db_match = {{ columns = [{{ column_ids = [1], db = \"a\" }}] }} }}\n",
            detector(WEB)
        );
        assert_eq!(
            recomplete(&document),
            Ok(format!(
                "{}detection_models = {{ far_outlier = {{ enabled = false }}, label_db_match = \
                 {{ columns = [{{ column_ids = [1], db = \"a\", min_score = 0.7 }}], enabled = \
                 true, event_range = 100, min_events_ratio = 10 }}, repeated_outlier = {{ enabled \
                 = true }}, source_concentrated_outlier = {{ enabled = true }}, cluster_novelty = \
                 {{ enabled = true }}, cluster_inflow_surge = {{ enabled = false }} }}\n\n{RULE_LIKENESS_OFF}",
                detector(WEB)
            ))
        );
    }

    #[test]
    fn recomplete_returns_any_other_error() {
        let disallowed = format!(
            "{}[detectors.detection_models.far_outlier]\nenabled = true\n",
            detector(CUSTOM)
        );
        let invalid = format!(
            "{}[detectors.detection_models.far_outlier]\nenabled = 1\n",
            detector(WEB)
        );
        let mismatch = at(
            1,
            DetectionModelsSectionError::TypeMismatch {
                section: "far_outlier".to_owned(),
                key: "enabled".to_owned(),
                expected: OperatorValueType::Bool,
            },
            Some("1"),
        );
        assert_eq!(
            recomplete(&format!("{disallowed}{invalid}")),
            Err(mismatch.clone())
        );
        // In the same detector as the section to remove.
        let document = format!(
            "{}[detectors.detection_models.port_scan]\nenabled = true\n\
             [detectors.detection_models.far_outlier]\nenabled = 1\n",
            detector(WEB)
        );
        assert_eq!(
            recomplete(&document),
            Err(at(
                0,
                DetectionModelsSectionError::TypeMismatch {
                    section: "far_outlier".to_owned(),
                    key: "enabled".to_owned(),
                    expected: OperatorValueType::Bool,
                },
                Some("1"),
            ))
        );
    }

    /// Completes a `label_db_match` section with `body` on an `http_url`
    /// detector.
    fn label_db_match(body: &str) -> Result<String, DetectionModelsSectionError> {
        apply(&format!(
            "{}[detectors.detection_models.label_db_match]\n{body}\n",
            detector(WEB)
        ))
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ranges_are_accepted_at_their_limits_and_refused_past_them() {
        let columns = |cells: &str| format!("columns = [{{ {cells} }}]");
        for body in [
            "event_range = 1".to_owned(),
            "event_range = 100".to_owned(),
            "min_events_ratio = 0".to_owned(),
            "min_events_ratio = 100".to_owned(),
            columns("column_ids = [0], db = \"a\""),
            columns(&format!("column_ids = [{}], db = \"a\"", i64::MAX)),
            columns("column_ids = [1], db = \"a\", min_score = 1.0"),
            columns("column_ids = [1], db = \"a\", min_score = 5e-324"),
        ] {
            assert!(label_db_match(&body).is_ok(), "{body}");
        }
        let out_of_range = |key: &str, value: &str, min: &str, max: &str| {
            at(
                0,
                DetectionModelsSectionError::OutOfRange {
                    section: "label_db_match".to_owned(),
                    key: key.to_owned(),
                    value: value.to_owned(),
                    min: min.to_owned(),
                    max: max.to_owned(),
                },
                Some(value),
            )
        };
        for (body, error) in [
            (
                "event_range = 0",
                out_of_range("event_range", "0", "1", "100"),
            ),
            (
                "event_range = 101",
                out_of_range("event_range", "101", "1", "100"),
            ),
            (
                "min_events_ratio = -1",
                out_of_range("min_events_ratio", "-1", "0", "100"),
            ),
            (
                "min_events_ratio = 101",
                out_of_range("min_events_ratio", "101", "0", "100"),
            ),
        ] {
            assert_eq!(label_db_match(body), Err(error), "{body}");
        }
        let cell_range = |name: &str, value: &str, min: &str, max: &str| {
            at(
                0,
                cell(
                    "label_db_match",
                    "columns",
                    0,
                    name,
                    CellErrorKind::OutOfRange {
                        value: value.to_owned(),
                        min: min.to_owned(),
                        max: max.to_owned(),
                    },
                ),
                Some(value),
            )
        };
        let max = i64::MAX.to_string();
        for (cells, error) in [
            (
                "column_ids = [1, -1], db = \"a\"",
                cell_range("column_ids", "-1", "0", &max),
            ),
            (
                "column_ids = [1], db = \"a\", min_score = 0.0",
                at(
                    0,
                    cell(
                        "label_db_match",
                        "columns",
                        0,
                        "min_score",
                        CellErrorKind::OutOfRange {
                            value: "0".to_owned(),
                            min: "0 (exclusive)".to_owned(),
                            max: "1".to_owned(),
                        },
                    ),
                    Some("0.0"),
                ),
            ),
            (
                "column_ids = [1], db = \"a\", min_score = 1.0000001",
                at(
                    0,
                    cell(
                        "label_db_match",
                        "columns",
                        0,
                        "min_score",
                        CellErrorKind::OutOfRange {
                            value: "1.0000001".to_owned(),
                            min: "0 (exclusive)".to_owned(),
                            max: "1".to_owned(),
                        },
                    ),
                    Some("1.0000001"),
                ),
            ),
        ] {
            assert_eq!(label_db_match(&columns(cells)), Err(error), "{cells}");
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn every_case_of_the_error_contract() {
        use DetectionModelsSectionError as E;

        let section = |s: &str| s.to_owned();
        let web = detector(WEB);
        let lmd = "[detectors.detection_models.label_db_match]";
        // (document, error, path)
        let cases: Vec<(String, E, &str)> = vec![
            (
                format!("{web}model2 = 1\nmodel = 1\n").replacen("model = \"web\"\n", "", 1),
                at(0, E::ModelNotAString, Some("1")),
                "detectors[0].model",
            ),
            (
                "[[detectors]]\nthreshold = 1\n".to_owned(),
                at(0, E::ModelNotAString, None),
                "detectors[0].model",
            ),
            (
                format!("{web}detection_models = 1\n"),
                at(0, E::NotATable, Some("1")),
                "detectors[0].detection_models",
            ),
            (
                format!("{web}detection_models.far_outlier = \"on\"\n"),
                at(
                    0,
                    E::SectionNotATable {
                        section: section("far_outlier"),
                    },
                    Some("\"on\""),
                ),
                "detectors[0].detection_models.far_outlier",
            ),
            (
                format!("{web}{lmd}\ncolumns = 1\n"),
                at(
                    0,
                    E::TypeMismatch {
                        section: section("label_db_match"),
                        key: "columns".to_owned(),
                        expected: OperatorValueType::TableList,
                    },
                    Some("1"),
                ),
                "detectors[0].detection_models.label_db_match.columns",
            ),
            (
                format!("{web}{lmd}\ncolumns = [{{ column_ids = [1], db = \"a\" }}, 2]\n"),
                at(
                    0,
                    E::EntryNotATable {
                        section: section("label_db_match"),
                        key: "columns".to_owned(),
                        index: 1,
                    },
                    Some("2"),
                ),
                "detectors[0].detection_models.label_db_match.columns[1]",
            ),
            (
                format!(
                    "{web}{lmd}\ncolumns = [{{ column_ids = [1], db = \"a\" }}, {{ column_ids = [1], db = 3 }}]\n"
                ),
                at(
                    0,
                    cell(
                        "label_db_match",
                        "columns",
                        1,
                        "db",
                        CellErrorKind::TypeMismatch {
                            expected: OperatorValueType::NonEmptyString,
                        },
                    ),
                    Some("3"),
                ),
                "detectors[0].detection_models.label_db_match.columns[1].db",
            ),
            (
                format!("{web}{lmd}\nthreshold = 1\n"),
                at(
                    0,
                    E::UnknownKey {
                        section: section("label_db_match"),
                        key: "threshold".to_owned(),
                    },
                    None,
                ),
                "detectors[0].detection_models.label_db_match.threshold",
            ),
            (
                format!("{web}{lmd}\ncolumns = [{{ column_ids = [1], db = \"a\", weight = 1 }}]\n"),
                at(
                    0,
                    cell(
                        "label_db_match",
                        "columns",
                        0,
                        "weight",
                        CellErrorKind::Unknown,
                    ),
                    None,
                ),
                "detectors[0].detection_models.label_db_match.columns[0].weight",
            ),
            (
                format!("{web}{lmd}\ncolumns = [{{ db = \"a\" }}]\n"),
                at(
                    0,
                    cell(
                        "label_db_match",
                        "columns",
                        0,
                        "column_ids",
                        CellErrorKind::Missing,
                    ),
                    None,
                ),
                "detectors[0].detection_models.label_db_match.columns[0].column_ids",
            ),
            (
                format!(
                    "{web}[[detectors.detection_models.label_db_match.columns]]\ncolumn_ids = [1]\n"
                ),
                at(
                    0,
                    cell("label_db_match", "columns", 0, "db", CellErrorKind::Missing),
                    None,
                ),
                "detectors[0].detection_models.label_db_match.columns[0].db",
            ),
            (
                format!("{web}{lmd}\ncolumns = [{{ column_ids = [], db = \"a\" }}]\n"),
                at(
                    0,
                    cell(
                        "label_db_match",
                        "columns",
                        0,
                        "column_ids",
                        CellErrorKind::Empty,
                    ),
                    Some("[]"),
                ),
                "detectors[0].detection_models.label_db_match.columns[0].column_ids",
            ),
            (
                format!("{web}{lmd}\ncolumns = [{{ column_ids = [1], db = \"\" }}]\n"),
                at(
                    0,
                    cell("label_db_match", "columns", 0, "db", CellErrorKind::Empty),
                    Some("\"\""),
                ),
                "detectors[0].detection_models.label_db_match.columns[0].db",
            ),
            (
                format!("{web}[detectors.detection_models.far_outlier.enabled]\nx = 1\n"),
                at(
                    0,
                    E::TypeMismatch {
                        section: section("far_outlier"),
                        key: "enabled".to_owned(),
                        expected: OperatorValueType::Bool,
                    },
                    Some("{ x = 1 }"),
                ),
                "detectors[0].detection_models.far_outlier.enabled",
            ),
        ];
        for (document, error, expected_path) in cases {
            for mode in [CompletionMode::Apply, CompletionMode::Recomplete] {
                assert_eq!(run(&document, mode), Err(error.clone()), "{document}");
            }
            assert_eq!(path(&error), expected_path);
        }

        assert!(matches!(apply("not [valid toml"), Err(E::InvalidToml(_))));
        for document in [
            "detectors = 1\n",
            "detectors = [{ model = \"web\" }]\n",
            "[detectors]\nmodel = \"web\"\n",
        ] {
            for mode in [CompletionMode::Apply, CompletionMode::Recomplete] {
                assert_eq!(run(document, mode), Err(E::DetectorsNotAnArrayOfTables));
            }
        }
    }

    #[test]
    fn error_messages_name_the_detector_and_the_value() {
        let error = apply(&format!(
            "{}{}[detectors.detection_models.far_outlier]\nenabled = \"yes\"\n",
            detector(WEB),
            detector(WEB)
        ))
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "`detectors[1]`: `detection_models.far_outlier.enabled` must be a boolean (found \
             `\"yes\"`)"
        );
        let error = apply(&format!(
            "{}[detectors.detection_models.far_outlier]\n",
            detector(CUSTOM)
        ))
        .unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("`detectors[0]`: `detection_models.far_outlier`")
        );
    }

    #[test]
    fn everything_outside_detection_models_is_kept_byte_for_byte() {
        let document = "# head comment\r\ntitle = 'x'  # trailing\r\n\r\n[[detectors]]\r\nid = \
                        1\r\nmodel = \"custom\"\r\n[detectors.detection_models.far_outlier]\r\n\
                        enabled = true\r\n\r\n[detectors.labeldb]\r\nrules = [ 1,2 ]\r\n\r\n\
                        [[detectors]]\r\nmodel   =   \"web\"\r\n[detectors.labeldb]\r\nrules = \
                        []\r\n[other]\r\nkey = \"\"\"\r\nmulti\r\n\"\"\"";
        let expected = "# head comment\r\ntitle = 'x'  # trailing\r\n\r\n[[detectors]]\r\nid = \
                        1\r\nmodel = \"custom\"\r\n\r\n[detectors.labeldb]\r\nrules = [ 1,2 \
                        ]\r\n\r\n[[detectors]]\r\nmodel   =   \"web\"\r\n[detectors.labeldb]\r\n\
                        rules = []\r\n\r\n[detectors.detection_models.label_db_match]\r\n\
                        enabled = true\r\nevent_range = 100\r\nmin_events_ratio = 10\r\ncolumns \
                        = []\r\n\r\n[detectors.detection_models.far_outlier]\r\nenabled = \
                        true\r\n\r\n[detectors.detection_models.repeated_outlier]\r\nenabled = \
                        true\r\n\r\n[detectors.detection_models.source_concentrated_outlier]\r\n\
                        enabled = true\r\n\r\n[detectors.detection_models.cluster_novelty]\r\n\
                        enabled = true\r\n\r\n[detectors.detection_models.cluster_inflow_surge]\
                        \r\nenabled = false\r\n\r\n[detectors.rule_likeness]\r\nenabled = false\r\n[other]\r\nkey = \"\"\"\r\nmulti\r\n\"\"\"";
        assert_eq!(recomplete(document).as_deref(), Ok(expected));

        // No trailing line ending.
        let document = "[[detectors]]\nmodel = \"web\"";
        both(document, &format!("{document}\n{}", sections()));
    }

    #[test]
    fn documents_without_detectors_are_returned_unchanged() {
        for document in ["", "threshold = 1\n", "detectors = []\n", "# only\n"] {
            both(document, document);
        }
    }

    #[test]
    fn detector_models_lists_each_named_model_once() {
        let document = format!(
            "{}{}{}[[detectors]]\nmodel = 1\n",
            detector("b"),
            detector("a"),
            detector("b")
        );
        assert_eq!(detector_models(&document), ["b", "a"]);
        assert_eq!(detector_models("not [toml"), Vec::<String>::new());
        assert_eq!(detector_models("detectors = 1"), Vec::<String>::new());
    }

    const WINDOW_OUTLIER: &str = "[detectors.detection_models.window_outlier]\nenabled = \
                                 true\npcap_sessions = 100\n";

    /// The sections completion adds to a detector of a time-series type the
    /// Unsupervised Engine trains on: `window_outlier`,
    /// `window_cluster_novelty` and `window_cluster_shift`, in model number
    /// order.
    const TIME_SERIES_SECTIONS: &str = "[detectors.detection_models.window_outlier]\n\
                                        enabled = true\npcap_sessions = 100\n\n\
                                        [detectors.detection_models.window_cluster_novelty]\n\
                                        enabled = true\npcap_sessions = 100\n\n\
                                        [detectors.detection_models.window_cluster_shift]\n\
                                        enabled = true\npcap_sessions = 100\n";

    #[test]
    fn window_outlier_fills_pcap_sessions_in_each_section_form() {
        let head = format!("{}source_sensors = {{}}\n", detector(TLS));
        for (section, completed) in [
            (
                "\n[detectors.detection_models.window_outlier]\nenabled = true\n",
                format!("\n{TIME_SERIES_SECTIONS}"),
            ),
            (
                "detection_models.window_outlier.enabled = true\n",
                "detection_models.window_outlier.enabled = true\n\
                 detection_models.window_outlier.pcap_sessions = 100\n\
                 detection_models.window_cluster_novelty.enabled = true\n\
                 detection_models.window_cluster_novelty.pcap_sessions = 100\n\
                 detection_models.window_cluster_shift.enabled = true\n\
                 detection_models.window_cluster_shift.pcap_sessions = 100\n"
                    .to_owned(),
            ),
            (
                "detection_models = { window_outlier = { enabled = true } }\n",
                "detection_models = { window_outlier = { enabled = true, pcap_sessions = \
                 100 }, window_cluster_novelty = { enabled = true, pcap_sessions = 100 }, \
                 window_cluster_shift = { enabled = true, pcap_sessions = 100 } }\n"
                    .to_owned(),
            ),
        ] {
            both(&format!("{head}{section}"), &format!("{head}{completed}"));
        }
        both(&head, &format!("{head}\n{TIME_SERIES_SECTIONS}"));
    }

    #[test]
    fn window_outlier_keeps_valid_pcap_sessions() {
        for value in ["1", "1000", "250"] {
            let document = format!(
                "{}source_sensors = {{}}\n\n{}",
                detector(TLS),
                TIME_SERIES_SECTIONS.replacen(
                    "pcap_sessions = 100",
                    &format!("pcap_sessions = {value}"),
                    1
                )
            );
            both(&document, &document);
        }
    }

    #[test]
    fn window_outlier_refuses_pcap_sessions_outside_the_range_or_of_another_type() {
        for value in ["0", "1001", "-1", "\"100\"", "100.0"] {
            let document = format!(
                "{}[detectors.detection_models.window_outlier]\n\
                 enabled = true\npcap_sessions = {value}\n",
                detector(TLS)
            );
            let error = if ["0", "1001", "-1"].contains(&value) {
                DetectionModelsSectionError::OutOfRange {
                    section: "window_outlier".to_owned(),
                    key: "pcap_sessions".to_owned(),
                    value: value.to_owned(),
                    min: "1".to_owned(),
                    max: "1000".to_owned(),
                }
            } else {
                DetectionModelsSectionError::TypeMismatch {
                    section: "window_outlier".to_owned(),
                    key: "pcap_sessions".to_owned(),
                    expected: OperatorValueType::Integer,
                }
            };
            for mode in [CompletionMode::Apply, CompletionMode::Recomplete] {
                let actual = run(&document, mode).unwrap_err();
                assert_eq!(
                    path(&actual),
                    "detectors[0].detection_models.window_outlier.pcap_sessions"
                );
                assert_eq!(actual, at(0, error.clone(), Some(value)), "{value}");
            }
        }
    }

    #[test]
    fn pcap_sessions_is_unknown_for_far_outlier() {
        let document = format!(
            "{}[detectors.detection_models.far_outlier]\n\
             enabled = true\npcap_sessions = 100\n",
            detector(WEB)
        );
        for mode in [CompletionMode::Apply, CompletionMode::Recomplete] {
            assert_eq!(
                run(&document, mode),
                Err(at(
                    0,
                    DetectionModelsSectionError::UnknownKey {
                        section: "far_outlier".to_owned(),
                        key: "pcap_sessions".to_owned(),
                    },
                    None,
                ))
            );
        }
    }

    #[test]
    fn custom_time_series_detector_refuses_window_outlier() {
        let document = format!("{}\n{WINDOW_OUTLIER}", detector(CUSTOM));
        assert_eq!(
            apply(&document),
            Err(at(
                0,
                DetectionModelsSectionError::DisallowedModel {
                    section: "window_outlier".to_owned(),
                },
                None,
            ))
        );
    }

    /// Returns a detector of `model` with `sources`, given as TOML.
    fn sourced(model: &str, sources: &str) -> String {
        format!("{}sources = {sources}\n", detector(model))
    }

    #[test]
    fn time_series_detector_gets_its_models_and_source_sensors() {
        let expected = format!(
            "{}source_sensors = {{ \"42\" = [\"s1\", \"s2\"], \"43\" = [\"s3\"] }}\n\n{TIME_SERIES_SECTIONS}",
            sourced(TLS, r#"["42", "43"]"#)
        );
        both(&sourced(TLS, r#"["42", "43"]"#), &expected);
        // The current entry decides, whatever version the model was
        // trained with.
        both(
            &sourced(OLD_TLS, r#"["42", "43"]"#),
            &expected.replacen(TLS, OLD_TLS, 1),
        );
        // A complete section is kept in both modes.
        both(&expected, &expected);

        // A type that allows no model gets `source_sensors` only.
        both(
            &sourced(RDP, r#"["43"]"#),
            &format!(
                "{}source_sensors = {{ \"43\" = [\"s3\"] }}\n",
                sourced(RDP, r#"["43"]"#)
            ),
        );
    }

    /// A detector of each catalog time-series type gets the sections of the
    /// type's Unsupervised Engine models: the three window models for a type
    /// the engine trains on, none for a type only the Semi-supervised Engine
    /// uses. The Semi-supervised Engine's time-series models are refused, and
    /// removed in recompletion, whatever the type allows.
    #[test]
    fn each_time_series_type_gets_its_unsupervised_engine_models() {
        let trained = [
            "host_daily_activity_source",
            "host_daily_activity_destination",
            "host_daily_sent_bytes",
            "server_daily_response_bytes",
            "host_daily_dns",
            "server_daily_rdp",
            "server_daily_http",
            "host_daily_tls",
            "server_daily_tls",
        ];
        let hog_only = [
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
        ];
        assert_eq!(
            crate::time_series_types().len(),
            trained.len() + hog_only.len()
        );
        for id in trained.into_iter().chain(hog_only) {
            let model = format!("{SERIES_PREFIX}{id}");
            let document = sourced(&model, r#"["43"]"#);
            let head = format!("{document}source_sensors = {{ \"43\" = [\"s3\"] }}\n");
            let expected = if trained.contains(&id) {
                format!("{head}\n{TIME_SERIES_SECTIONS}")
            } else {
                head.clone()
            };
            both(&document, &expected);
            assert_eq!(
                trained.contains(&id),
                crate::time_series_type::time_series_type(id)
                    .is_some_and(crate::TimeSeriesType::trains),
                "{id}"
            );

            for section in ["time_of_week_deviation", "time_series_first_seen"] {
                let document = format!(
                    "{head}\n[detectors.detection_models.{section}]\nenabled = true\n\
                     pcap_sessions = 100\n"
                );
                assert_eq!(
                    apply(&document),
                    Err(at(
                        0,
                        DetectionModelsSectionError::ModelOfAnotherEngine {
                            section: section.to_owned(),
                            model_engine: LearningMethod::SemiSupervised,
                            document_engine: LearningMethod::Unsupervised,
                        },
                        None
                    )),
                    "{id} {section}"
                );
                assert_eq!(
                    recomplete(&document).as_deref(),
                    Ok(expected.as_str()),
                    "{id} {section}"
                );
            }
        }
    }

    #[test]
    fn joint_detector_refuses_or_removes_the_pattern_models() {
        for (section, body) in [
            ("cluster_novelty", CLUSTER_NOVELTY),
            ("repeated_outlier", REPEATED_OUTLIER),
            ("emerging_pattern", EMERGING_PATTERN),
        ] {
            let document = format!("{}{body}", detector(URL_PROFILE));
            let error = apply(&document).unwrap_err();
            assert_eq!(
                error,
                at(
                    0,
                    DetectionModelsSectionError::DisallowedModel {
                        section: section.to_owned()
                    },
                    None
                )
            );
            assert_eq!(
                path(&error),
                format!("detectors[0].detection_models.{section}")
            );
            assert_eq!(
                recomplete(&document).as_deref(),
                Ok(format!("{}{}", detector(URL_PROFILE), joint_sections()).as_str()),
                "{section}"
            );
        }
        // All three, among allowed sections that are kept.
        let document = format!(
            "{}{FAR_OUTLIER}{REPEATED_OUTLIER}{CLUSTER_NOVELTY}{CLUSTER_INFLOW_SURGE}{EMERGING_PATTERN}",
            detector(URL_PROFILE)
        );
        assert!(apply(&document).is_err());
        assert_eq!(
            recomplete(&document).as_deref(),
            Ok(format!(
                "{}{FAR_OUTLIER}{CLUSTER_INFLOW_SURGE}\n{SOURCE_CONCENTRATED_OUTLIER}",
                detector(URL_PROFILE)
            )
            .as_str())
        );
    }

    #[test]
    fn centroid_detector_refuses_or_removes_repeated_outlier() {
        for model in [CONN_SHAPE, HTTP_REQUEST] {
            let document = format!("{}{REPEATED_OUTLIER}", detector(model));
            let error = apply(&document).unwrap_err();
            assert_eq!(
                error,
                at(
                    0,
                    DetectionModelsSectionError::DisallowedModel {
                        section: "repeated_outlier".to_owned()
                    },
                    None
                ),
                "{model}"
            );
            assert_eq!(
                path(&error),
                "detectors[0].detection_models.repeated_outlier",
                "{model}"
            );
            assert_eq!(
                recomplete(&document).as_deref(),
                Ok(format!("{}{}", detector(model), centroid_sections()).as_str()),
                "{model}"
            );
            // Among allowed sections that are kept.
            let document = format!(
                "{}{FAR_OUTLIER}{REPEATED_OUTLIER}{CLUSTER_NOVELTY}{CLUSTER_INFLOW_SURGE}",
                detector(model)
            );
            assert!(apply(&document).is_err(), "{model}");
            assert_eq!(
                recomplete(&document).as_deref(),
                Ok(format!(
                    "{}{FAR_OUTLIER}{CLUSTER_NOVELTY}{CLUSTER_INFLOW_SURGE}\n{SOURCE_CONCENTRATED_OUTLIER}\n{EMERGING_PATTERN}",
                    detector(model)
                )
                .as_str()),
                "{model}"
            );
        }
    }

    #[test]
    fn time_series_detector_refuses_or_removes_other_models() {
        for (section, body) in [
            ("far_outlier", FAR_OUTLIER),
            ("repeated_outlier", REPEATED_OUTLIER),
        ] {
            let document = format!("{}\n{body}", sourced(TLS, r#"["43"]"#));
            assert_eq!(
                apply(&document),
                Err(at(
                    0,
                    DetectionModelsSectionError::DisallowedModel {
                        section: section.to_owned()
                    },
                    None
                ))
            );
            assert_eq!(
                recomplete(&document).as_deref(),
                Ok(format!(
                    "{}source_sensors = {{ \"43\" = [\"s3\"] }}\n\n{TIME_SERIES_SECTIONS}",
                    sourced(TLS, r#"["43"]"#)
                )
                .as_str())
            );
        }
    }

    #[test]
    fn source_sensors_use_each_known_policy_once() {
        // An unknown id, a non-numeric or non-string entry and a repeated
        // string are left out; "042" names 42 again but is another string.
        let sources = r#"["99", "42", "x", 43, "-1", "042", '42', "44"]"#;
        both(
            &sourced(TLS, sources),
            &format!(
                "{}source_sensors = {{ \"42\" = [\"s1\", \"s2\"], \"042\" = [\"s1\", \"s2\"], \
                 \"44\" = [] }}\n\n{TIME_SERIES_SECTIONS}",
                sourced(TLS, sources)
            ),
        );
        // Each key is written as its entry is.
        both(
            &sourced(TLS, r#"['42', "\u0034\u0033"]"#),
            &format!(
                "{}source_sensors = {{ '42' = [\"s1\", \"s2\"], \"\\u0034\\u0033\" = [\"s3\"] \
                 }}\n\n{TIME_SERIES_SECTIONS}",
                sourced(TLS, r#"['42', "\u0034\u0033"]"#)
            ),
        );
        // A multi-line string, which cannot be a key, is written as a basic
        // string.
        both(
            &sourced(TLS, r#"["""42""", '''43''']"#),
            &format!(
                "{}source_sensors = {{ \"42\" = [\"s1\", \"s2\"], \"43\" = [\"s3\"] \
                 }}\n\n{TIME_SERIES_SECTIONS}",
                sourced(TLS, r#"["""42""", '''43''']"#)
            ),
        );
        // No sources, no list and no entry used each give an empty table.
        for sources in [None, Some(r#""42""#), Some("[]"), Some(r#"["99", "x"]"#)] {
            let document = match sources {
                Some(sources) => sourced(TLS, sources),
                None => detector(TLS),
            };
            both(
                &document,
                &format!("{document}source_sensors = {{}}\n\n{TIME_SERIES_SECTIONS}"),
            );
        }
    }

    #[test]
    fn a_present_source_sensors_is_kept_if_equal_and_replaced_otherwise() {
        let head = sourced(TLS, r#"["42", "43"]"#);
        let completed = format!(
            "{head}source_sensors = {{ \"42\" = [\"s1\", \"s2\"], \"43\" = [\"s3\"] }}\n\n\
             {TIME_SERIES_SECTIONS}"
        );
        // Equal, whatever the key order and the formatting.
        for equal in [
            "source_sensors = {\"43\"=[\"s3\"],42=['s1',\"s2\",]}\n".to_owned(),
            "source_sensors.\"43\" = [\"s3\"]\nsource_sensors.42 = [\"s1\", \"s2\"]\n".to_owned(),
        ] {
            let document = format!("{head}{equal}\n{TIME_SERIES_SECTIONS}");
            both(&document, &document);
        }
        let document = format!(
            "{head}\n{TIME_SERIES_SECTIONS}\n[detectors.source_sensors]\n43 = [\"s3\"]\n42 = [\"s1\", \
             \"s2\"]\n"
        );
        both(&document, &document);

        // A value that differs is replaced where it is.
        for differing in [
            r#"{ "42" = ["s2", "s1"], "43" = ["s3"] }"#,
            r#"{ "42" = ["s1", "s2"] }"#,
            r#"{ "42" = ["s1", "s2"], "43" = ["s3"], "44" = [] }"#,
            r#"{ "42" = ["s1", "s2"], "43" = "s3" }"#,
            r#"{ "42" = ["s1", "s2"], "43" = { a = 1 } }"#,
            r#""none""#,
            "[]",
        ] {
            let document = format!("{head}source_sensors = {differing}\n\n{TIME_SERIES_SECTIONS}");
            both(&document, &completed);
        }
        // A header or dotted table that differs is removed, and the value is
        // written after the detector's last value.
        let document = format!("{head}\n[detectors.source_sensors]\n\"42\" = [\"s1\"]\n");
        both(&document, &completed);
        let document = format!("{head}source_sensors.\"42\" = [\"s1\"]\n");
        both(&document, &completed);
    }

    #[test]
    fn other_detectors_get_no_source_sensors() {
        for model in [WEB, CUSTOM, RETIRED, "unknown"] {
            let document = sourced(model, r#"["42"]"#);
            let output = apply(&document).unwrap();
            assert!(!output.contains("source_sensors"), "{model}:\n{output}");
            // A present one is left as it is, whatever it holds.
            let document = format!(
                "{}source_sensors = \"anything\"\n",
                sourced(model, "[\"42\"]")
            );
            let output = apply(&document).unwrap();
            assert!(output.starts_with(&document), "{model}:\n{output}");
            assert_eq!(output.matches("source_sensors").count(), 1, "{model}");
        }
    }

    #[test]
    fn source_sensors_follow_the_last_value_of_the_detector() {
        // Before a table under the detector, and after a dotted section.
        let document = format!(
            "{}detection_models.window_outlier.enabled = false\n\n[detectors.extra]\nx = 1\n",
            sourced(TLS, r#"["43"]"#)
        );
        both(
            &document,
            &format!(
                "{}detection_models.window_outlier.enabled = false\n\
                 source_sensors = {{ \"43\" = [\"s3\"] }}\n\
                 detection_models.window_outlier.pcap_sessions = 100\n\
                 detection_models.window_cluster_novelty.enabled = true\n\
                 detection_models.window_cluster_novelty.pcap_sessions = 100\n\
                 detection_models.window_cluster_shift.enabled = true\n\
                 detection_models.window_cluster_shift.pcap_sessions = 100\n\n\
                 [detectors.extra]\nx = 1\n",
                sourced(TLS, r#"["43"]"#)
            ),
        );
        // At the end of a document with no final line ending, and for each
        // detector of several.
        let document = format!(
            "{}{}model = \"{TLS}\"\nsources = [\"42\"]",
            sourced(TLS, r#"["43"]"#),
            "[[detectors]]\n"
        );
        both(
            &document,
            &format!(
                "{}source_sensors = {{ \"43\" = [\"s3\"] }}\n\n{TIME_SERIES_SECTIONS}[[detectors]]\nmodel = \
                 \"{TLS}\"\nsources = [\"42\"]\nsource_sensors = {{ \"42\" = [\"s1\", \"s2\"] \
                 }}\n\n{TIME_SERIES_SECTIONS}",
                sourced(TLS, r#"["43"]"#)
            ),
        );
    }

    #[test]
    fn source_policy_ids_lists_the_policies_of_time_series_detectors() {
        let document = format!(
            "{}{}{}{}",
            sourced(TLS, r#"["43", "x", "42", 7]"#),
            sourced(WEB, r#"["50"]"#),
            sourced(RDP, r#"["042", "99"]"#),
            sourced(CUSTOM, r#"["51"]"#),
        );
        assert_eq!(source_policy_ids(&document, &types), [43, 42, 99]);
        assert_eq!(source_policy_ids("not [toml", &types), Vec::<u32>::new());
        assert_eq!(
            source_policy_ids("detectors = 1", &types),
            Vec::<u32>::new()
        );
    }

    /// A model of each clustering model type with rule likeness, one of them
    /// also at an earlier version.
    const LIKENESS_MODELS: [&str; 5] = [WEB, OLD_WEB, USER_AGENT, PROCESS, LINUX_PROCESS];

    /// A model of each other kind: the other clustering model types, two
    /// time-series types, a custom and a retired one, and none.
    const OTHER_MODELS: [&str; 11] = [
        TLS_SNI,
        CONN_SHAPE,
        HTTP_REQUEST,
        DNS_QUERY,
        URL_PROFILE,
        TLS,
        OLD_TLS,
        RDP,
        CUSTOM,
        RETIRED,
        "missing",
    ];

    /// Returns a detector of `model`, complete but for its `rule_likeness`.
    fn without_likeness(model: &str) -> String {
        let complete = apply(&detector(model)).unwrap();
        complete.replace(&format!("\n{RULE_LIKENESS_OFF}"), "")
    }

    #[test]
    fn a_missing_rule_likeness_is_added_at_the_default() {
        for model in LIKENESS_MODELS {
            let document = without_likeness(model);
            assert!(!document.contains("rule_likeness"));
            both(&document, &format!("{document}\n{RULE_LIKENESS_OFF}"));
            // Together with the sections of the detection models.
            both(
                &detector(model),
                &format!("{document}\n{RULE_LIKENESS_OFF}"),
            );
        }
        for model in OTHER_MODELS {
            assert!(!apply(&detector(model)).unwrap().contains("rule_likeness"));
        }
    }

    #[test]
    fn a_present_rule_likeness_is_kept_or_filled_in_its_form() {
        for model in LIKENESS_MODELS {
            let body = detector(model);
            let sections = without_likeness(model);
            let sections = sections.strip_prefix(&body).unwrap();
            for enabled in [true, false] {
                for likeness in [
                    format!("[detectors.rule_likeness]\nenabled = {enabled} # kept\n"),
                    format!("rule_likeness.enabled = {enabled} # kept\n"),
                    format!("rule_likeness = {{ enabled = {enabled} }} # kept\n"),
                    format!("rule_likeness = {{enabled={enabled}}}\n"),
                    format!("\"rule_likeness\" . 'enabled'={enabled}\n"),
                ] {
                    // Without and with `detection_models`.
                    let document = format!("{body}{likeness}");
                    both(&document, &format!("{document}{sections}"));
                    let document = format!("{document}{sections}");
                    both(&document, &document);
                }
            }
            for (empty, filled) in [
                (
                    "[detectors.rule_likeness] # kept\n",
                    "[detectors.rule_likeness] # kept\nenabled = false\n",
                ),
                (
                    "rule_likeness = {} # kept\n",
                    "rule_likeness = { enabled = false } # kept\n",
                ),
                (
                    "rule_likeness = { }\n",
                    "rule_likeness = { enabled = false }\n",
                ),
            ] {
                both(
                    &format!("{body}{empty}"),
                    &format!("{body}{filled}{sections}"),
                );
                both(
                    &format!("{body}{empty}{sections}"),
                    &format!("{body}{filled}{sections}"),
                );
            }
            // After the other sections.
            both(
                &format!("{body}{sections}\n[detectors.rule_likeness]\n"),
                &format!("{body}{sections}\n{RULE_LIKENESS_OFF}"),
            );
        }
    }

    #[test]
    fn rule_likeness_is_added_beside_each_form_of_detection_models() {
        for models in [
            "detection_models.far_outlier.enabled = false\n",
            "detection_models = { far_outlier = { enabled = false } }\n",
            "[detectors.detection_models]\nfar_outlier.enabled = false\n",
            "[detectors.detection_models.far_outlier]\nenabled = false\n",
        ] {
            let document = format!("{}{models}[detectors.labeldb]\nx = 1\n", detector(PROCESS));
            let output = apply(&document).unwrap();
            assert_eq!(recomplete(&document).as_deref(), Ok(output.as_str()));
            assert!(
                output.ends_with(&format!("\n{RULE_LIKENESS_OFF}")),
                "{output}"
            );
            assert!(output.contains("[detectors.labeldb]\nx = 1\n"));
        }
    }

    #[test]
    fn rule_likeness_keeps_the_line_endings_of_the_document() {
        for model in LIKENESS_MODELS {
            let sections = without_likeness(model);
            let sections = sections.strip_prefix(&detector(model)).unwrap();
            let body = detector(model);
            for (present, completed) in [
                (String::new(), format!("{sections}\n{RULE_LIKENESS_OFF}")),
                (
                    "[detectors.rule_likeness]\n".to_owned(),
                    format!("{RULE_LIKENESS_OFF}{sections}"),
                ),
                (
                    "rule_likeness = {}\n".to_owned(),
                    format!("rule_likeness = {{ enabled = false }}\n{sections}"),
                ),
                (
                    "rule_likeness.enabled = true\n".to_owned(),
                    format!("rule_likeness.enabled = true\n{sections}"),
                ),
                (
                    format!("{sections}\n[detectors.rule_likeness]\n"),
                    format!("{sections}\n{RULE_LIKENESS_OFF}"),
                ),
                (
                    sections.to_owned(),
                    format!("{sections}\n{RULE_LIKENESS_OFF}"),
                ),
            ] {
                let document = format!("{body}{present}");
                let expected = format!("{body}{completed}");
                both(&document, &expected);
                both(document.trim_end(), &expected);
                let crlf = |text: &str| text.replace('\n', "\r\n");
                both(&crlf(&document), &crlf(&expected));
                both(&crlf(document.trim_end()), &crlf(&expected));
            }
        }
    }

    #[test]
    fn rule_likeness_belongs_to_its_own_detector() {
        let likeness = "[detectors.rule_likeness]\nenabled = true\n";
        let document = format!(
            "# first\n{}{}\n# second\n{}{likeness}\n{}\n{}[other]\nx = 1\n",
            detector(WEB),
            "threshold = 1 # kept",
            detector(PROCESS),
            detector(CUSTOM),
            detector(USER_AGENT),
        );
        let output = apply(&document).unwrap();
        assert_eq!(recomplete(&document).as_deref(), Ok(output.as_str()));
        let parsed = Document::parse(output.as_str()).unwrap();
        let enabled: Vec<_> = parsed["detectors"]
            .as_array_of_tables()
            .unwrap()
            .iter()
            .map(|detector| {
                let likeness = detector.get("rule_likeness")?.as_table()?;
                assert_eq!(likeness.len(), 1);
                likeness.get("enabled")?.as_bool()
            })
            .collect();
        assert_eq!(enabled, [Some(false), Some(true), None, Some(false)]);
        // Without what was added, the document is as it was.
        for line in document.lines() {
            assert!(output.lines().any(|l| l == line), "{line}");
        }
        assert!(output.ends_with(&format!("\n{RULE_LIKENESS_OFF}[other]\nx = 1\n")));
    }

    #[test]
    fn a_wrong_rule_likeness_is_refused_in_both_modes() {
        use DetectionModelsSectionError::{
            RuleLikenessEnabledNotABoolean, RuleLikenessNotATable, UnknownRuleLikenessKey,
        };

        let unknown = |key: &str| UnknownRuleLikenessKey {
            key: key.to_owned(),
        };
        for model in LIKENESS_MODELS {
            for (body, error, value, located) in [
                (
                    "rule_likeness = true",
                    RuleLikenessNotATable,
                    Some("true"),
                    "",
                ),
                ("rule_likeness = []", RuleLikenessNotATable, Some("[]"), ""),
                (
                    "[[detectors.rule_likeness]]\nenabled = true",
                    RuleLikenessNotATable,
                    Some("[{ enabled = true }]"),
                    "",
                ),
                (
                    "[detectors.rule_likeness]\nenabled = true\nlimit = 1",
                    unknown("limit"),
                    None,
                    ".limit",
                ),
                (
                    "rule_likeness = { \"a b\" = 1 }",
                    unknown("a b"),
                    None,
                    ".\"a b\"",
                ),
                ("rule_likeness.limit = 1", unknown("limit"), None, ".limit"),
                (
                    "[detectors.rule_likeness.rules]",
                    unknown("rules"),
                    None,
                    ".rules",
                ),
                (
                    "[detectors.rule_likeness]\nenabled = 'true'",
                    RuleLikenessEnabledNotABoolean,
                    Some("'true'"),
                    ".enabled",
                ),
                (
                    "rule_likeness.enabled = 1",
                    RuleLikenessEnabledNotABoolean,
                    Some("1"),
                    ".enabled",
                ),
                (
                    "rule_likeness = { enabled = [true] }",
                    RuleLikenessEnabledNotABoolean,
                    Some("[true]"),
                    ".enabled",
                ),
                (
                    "[detectors.rule_likeness.enabled]\nx = 1",
                    RuleLikenessEnabledNotABoolean,
                    Some("{ x = 1 }"),
                    ".enabled",
                ),
            ] {
                let document = format!("{}{}{body}\n", detector(CUSTOM), detector(model));
                let expected = at(1, error, value);
                assert_eq!(apply(&document), Err(expected.clone()), "{document}");
                assert_eq!(recomplete(&document), Err(expected.clone()), "{document}");
                assert_eq!(
                    path(&expected),
                    format!("detectors[1].rule_likeness{located}")
                );
            }
        }
        let error = apply(&format!("{}rule_likeness.enabled = 1\n", detector(WEB))).unwrap_err();
        assert_eq!(
            error.to_string(),
            "`detectors[0]`: `rule_likeness.enabled` must be a boolean (found `1`)"
        );
    }

    #[test]
    fn rule_likeness_of_any_other_detector_is_refused_or_removed() {
        let kept = "# kept\n[detectors.labeldb]\nx = 1\n";
        for model in OTHER_MODELS {
            let without = recomplete(&format!("{}{kept}", detector(model))).unwrap();
            for likeness in [
                "\n[detectors.rule_likeness]\nenabled = true\n",
                "[detectors.rule_likeness]\n",
                "rule_likeness.enabled = false\n",
                "rule_likeness = { enabled = true }\n",
                // What the four types refuse is removed too.
                "rule_likeness = [\n  1,\n]\n",
                "rule_likeness = 1\n",
                "[detectors.rule_likeness]\nlimit = 1\n[detectors.rule_likeness.rules]\ny = 1\n",
                "[detectors.rule_likeness.rules]\ny = 1\n",
                "[[detectors.rule_likeness]]\nenabled = 1\n\n[[detectors.rule_likeness]]\n",
            ] {
                let document = format!("{}{likeness}{kept}", detector(model));
                let error = apply(&document).unwrap_err();
                assert_eq!(
                    error,
                    at(0, DetectionModelsSectionError::DisallowedRuleLikeness, None)
                );
                assert_eq!(path(&error), "detectors[0].rule_likeness");
                assert_eq!(
                    recomplete(&document).as_deref(),
                    Ok(without.as_str()),
                    "{document}"
                );
                // As the last thing written, with and without a line ending.
                let document = format!("{}{likeness}", detector(model));
                let expected = recomplete(&detector(model));
                assert_eq!(recomplete(&document), expected, "{document}");
                let trimmed = recomplete(document.trim_end()).unwrap();
                assert_eq!(
                    trimmed.trim_end(),
                    expected.unwrap().trim_end(),
                    "{document}"
                );
            }
        }
    }

    /// The ways to write the two tables of a detector, in either order, among
    /// other content and before anything that can follow, so that edits which
    /// meet at one offset are applied in an order that keeps the document valid.
    #[test]
    fn combined_forms_complete_to_a_valid_document() {
        let likenesses = [
            ("", false),
            ("rule_likeness.enabled = true\n", true),
            ("rule_likeness = { enabled = true }\n", true),
            ("rule_likeness = {}\n", false),
            ("[detectors.rule_likeness]\nenabled = true\n", true),
            ("\n[detectors.rule_likeness]\n", false),
        ];
        let models = [
            "",
            "detection_models.far_outlier.enabled = false\n",
            "detection_models = { far_outlier = { enabled = false } }\n",
            "[detectors.detection_models]\n",
            "\n[detectors.detection_models.far_outlier]\nenabled = false\n",
        ];
        let others = ["", "y = 1\n", "[detectors.labeldb]\nx = 1\n"];
        let next = format!("\n{}", detector(PROCESS));
        let followers = ["", "[other]\nz = 1\n", next.as_str()];
        for model in [WEB, TLS] {
            for (likeness, on) in likenesses {
                for (models, other) in models.iter().flat_map(|m| others.map(|o| (*m, o))) {
                    for mut parts in [[likeness, models, other], [other, models, likeness]] {
                        // Values of the detector precede its header tables.
                        parts.sort_by_key(|part| part.trim_start().starts_with('['));
                        for follower in followers {
                            let lf = format!("{}{}{follower}", detector(model), parts.concat());
                            let crlf = lf.replace('\n', "\r\n");
                            for document in [lf.trim_end(), &crlf] {
                                let expected = (model == WEB).then_some(on);
                                assert_completes(document, expected, follower == next);
                            }
                        }
                    }
                }
            }
        }
    }

    /// Asserts that `document` completes to a valid one that is complete, whose
    /// first detector has `enabled` as its rule likeness and which has a second
    /// detector, of a type with rule likeness, if `followed`.
    fn assert_completes(document: &str, enabled: Option<bool>, followed: bool) {
        let output = recomplete(document).unwrap();
        assert_eq!(apply(&output).as_ref(), Ok(&output), "{document:?}");
        assert_eq!(recomplete(&output).as_ref(), Ok(&output), "{document:?}");
        if enabled.is_some() {
            assert_eq!(apply(document).as_ref(), Ok(&output), "{document:?}");
        }
        let parsed = Document::parse(output.as_str()).unwrap();
        let found: Vec<_> = parsed["detectors"]
            .as_array_of_tables()
            .unwrap()
            .iter()
            .map(|detector| detector.get(RULE_LIKENESS)?.get(ENABLED)?.as_bool())
            .collect();
        let mut expected = vec![enabled];
        expected.extend(followed.then_some(Some(false)));
        assert_eq!(found, expected, "{document:?}\n{output}");
        for line in ["y = 1", "[detectors.labeldb]", "x = 1", "[other]", "z = 1"] {
            let count = |text: &str| text.lines().filter(|l| *l == line).count();
            assert_eq!(count(&output), count(document), "{document:?}\n{output}");
        }
    }
}
