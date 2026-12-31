//! Source removal as edits to the original bytes, preserving unrelated text.
use std::ops::Range;

use toml_edit::{Array, Document, Value};

use super::{
    Child, CompletionMode, Node, newline_of,
    unsupervised::{Completion, Edits},
};

/// Removes selected sources while preserving all unrelated document bytes.
pub(crate) fn remove_sources(document: &str, removed: &impl Fn(&str) -> bool) -> String {
    let Ok(parsed) = Document::parse(document) else {
        return document.to_owned();
    };
    let mut edits = Edits::default();
    let completion = Completion {
        document,
        newline: newline_of(document),
        mode: CompletionMode::Recomplete,
    };
    clean_node(
        Node::Table(parsed.as_table()),
        &completion,
        removed,
        &mut edits,
    );
    edits.apply(document)
}

fn clean_node(
    node: Node<'_>,
    cx: &Completion<'_>,
    removed: &impl Fn(&str) -> bool,
    edits: &mut Edits,
) {
    if let Node::Inline(table) = node {
        clean_dotted_inline(table, cx, removed, edits);
    }
    for (key, child) in node.entries() {
        match (key, child) {
            ("sources" | "time_series_sources", Child::Value(Value::Array(array))) => {
                clean_array(array, cx.document, removed, edits);
            }
            ("source_sensors" | "time_series_policies", Child::Node(map)) => {
                if matches!(node, Node::Inline(_)) && map.is_dotted() {
                    continue;
                }
                clean_map(map, key == "time_series_policies", cx, removed, edits);
            }
            ("detectors", Child::Tables(detectors)) => {
                for detector in detectors {
                    let node = Node::Table(detector);
                    if emptied(node, removed) {
                        cx.remove(node, false, edits);
                    } else {
                        clean_node(node, cx, removed, edits);
                    }
                }
            }
            ("detectors", Child::Value(Value::Array(array))) => {
                remove_array_entries(
                    array,
                    cx.document,
                    |value| {
                        value
                            .as_inline_table()
                            .is_some_and(|d| emptied(Node::Inline(d), removed))
                    },
                    edits,
                );
                for value in array {
                    if let Some(d) = value.as_inline_table() {
                        let node = Node::Inline(d);
                        if !emptied(node, removed) {
                            clean_node(node, cx, removed, edits);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn emptied(node: Node<'_>, removed: &impl Fn(&str) -> bool) -> bool {
    node.entries().iter().any(|(key, child)| *key == "sources" && matches!(child, Child::Value(Value::Array(a)) if !a.is_empty() && a.iter().all(|v| v.as_str().is_some_and(removed))))
}

fn clean_array(array: &Array, document: &str, removed: &impl Fn(&str) -> bool, edits: &mut Edits) {
    remove_array_entries(array, document, |v| v.as_str().is_some_and(removed), edits);
}

fn remove_array_entries(
    array: &Array,
    document: &str,
    removed: impl Fn(&Value) -> bool,
    edits: &mut Edits,
) {
    let entries: Vec<_> = array
        .iter()
        .filter_map(|value| Some((value.span()?, removed(value))))
        .collect();
    if !entries.is_empty() && entries.iter().all(|(_, removed)| *removed) {
        if let Some(span) = array.span() {
            edits.replace(span, "[]".to_owned());
        }
        return;
    }
    remove_entries(&entries, document, edits);
}

fn remove_entries(entries: &[(Range<usize>, bool)], document: &str, edits: &mut Edits) {
    let mut start = 0;
    while start < entries.len() {
        if !entries[start].1 {
            start += 1;
            continue;
        }
        let mut end = start + 1;
        while end < entries.len() && entries[end].1 {
            end += 1;
        }
        let first = &entries[start].0;
        let last = &entries[end - 1].0;
        let range = if end < entries.len() {
            first.start..entries[end].0.start
        } else if start > 0 {
            let previous = &entries[start - 1].0;
            let comma = document
                .get(previous.end..first.start)
                .and_then(|s| s.find(','))
                .map_or(first.start, |n| previous.end + n);
            comma..last.end
        } else {
            first.start..last.end
        };
        edits.replace(range, String::new());
        start = end;
    }
}

fn clean_map(
    map: Node<'_>,
    policies: bool,
    cx: &Completion<'_>,
    removed: &impl Fn(&str) -> bool,
    edits: &mut Edits,
) {
    if let Node::Inline(table) = map {
        let Some(span) = table.span() else {
            return;
        };
        // Flatten dotted keys, then restore physical order: repeated dotted
        // prefixes can be interleaved with entries of another policy.
        let mut values = table.get_values();
        values.sort_unstable_by_key(|(_, value)| value.span().map(|span| span.start));
        let mut next = span.start + 1;
        let mut entries = Vec::new();
        for (path, value) in &values {
            let (Some(key), Some(value_span)) = (path.first(), value.span()) else {
                continue;
            };
            let start = skip_trivia(cx.document, next);
            entries.push((start..value_span.end, removed(key.get())));
            next = skip_trivia(cx.document, value_span.end);
            if cx.document.get(next..).is_some_and(|s| s.starts_with(',')) {
                next += 1;
            }
        }
        if !entries.is_empty() && entries.iter().all(|(_, removed)| *removed) {
            edits.replace(span, "{}".to_owned());
            return;
        }
        remove_entries(&entries, cx.document, edits);
        for (path, value) in values {
            let Some(key) = path.first() else {
                continue;
            };
            if removed(key.get()) {
                continue;
            }
            let array = if policies && path.len() == 1 {
                value
                    .as_inline_table()
                    .and_then(|t| t.get("sensors"))
                    .and_then(Value::as_array)
            } else if !policies || path.last().is_some_and(|k| k.get() == "sensors") {
                value.as_array()
            } else {
                None
            };
            if let Some(array) = array {
                clean_array(array, cx.document, removed, edits);
            }
        }
        return;
    }
    for (key, child) in map.entries() {
        if removed(key) {
            match child {
                Child::Node(node) => cx.remove(node, false, edits),
                Child::Value(value) => {
                    if let Some(span) = value.span() {
                        edits.replace(line(cx.document, span), String::new());
                    }
                }
                _ => {}
            }
        } else if policies {
            if let Child::Node(node) = child {
                for (key, value) in node.entries() {
                    if let ("sensors", Child::Value(Value::Array(array))) = (key, value) {
                        clean_array(array, cx.document, removed, edits);
                    }
                }
            }
        } else if let Child::Value(Value::Array(array)) = child {
            clean_array(array, cx.document, removed, edits);
        }
    }
}

fn line(document: &str, span: Range<usize>) -> Range<usize> {
    let start = document
        .get(..span.start)
        .and_then(|s| s.rfind('\n'))
        .map_or(0, |n| n + 1);
    let end = document
        .get(span.end..)
        .and_then(|s| s.find('\n'))
        .map_or(document.len(), |n| span.end + n + 1);
    start..end
}

// Called only between parsed inline entries, never inside a string or value.
fn skip_trivia(document: &str, mut offset: usize) -> usize {
    while let Some(rest) = document.get(offset..) {
        match rest.as_bytes().first() {
            Some(b' ' | b'\t' | b'\r' | b'\n') => offset += 1,
            Some(b'#') => offset += rest.find('\n').unwrap_or(rest.len()),
            _ => break,
        }
    }
    offset
}

fn clean_dotted_inline(
    table: &toml_edit::InlineTable,
    cx: &Completion<'_>,
    removed: &impl Fn(&str) -> bool,
    edits: &mut Edits,
) {
    let Some(span) = table.span() else {
        return;
    };
    let mut values = table.get_values();
    values.sort_unstable_by_key(|(_, value)| value.span().map(|span| span.start));
    let mut next = span.start + 1;
    let mut entries = Vec::new();
    for (path, value) in values {
        let Some(value_span) = value.span() else {
            continue;
        };
        let source_map = path
            .first()
            .is_some_and(|key| matches!(key.get(), "source_sensors" | "time_series_policies"));
        let discard = source_map && path.get(1).is_some_and(|key| removed(key.get()));
        entries.push((skip_trivia(cx.document, next)..value_span.end, discard));
        next = skip_trivia(cx.document, value_span.end);
        if cx.document.get(next..).is_some_and(|s| s.starts_with(',')) {
            next += 1;
        }
        if source_map && path.len() > 1 && !discard {
            let is_sensors = path.first().is_some_and(|k| k.get() == "source_sensors")
                || path.last().is_some_and(|k| k.get() == "sensors");
            if is_sensors && let Some(array) = value.as_array() {
                clean_array(array, cx.document, removed, edits);
            }
        }
    }
    remove_entries(&entries, cx.document, edits);
}
