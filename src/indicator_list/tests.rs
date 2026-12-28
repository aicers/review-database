//! Tests of the indicator list storage.

mod manual;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::{Arc, Barrier, RwLock};

use jiff::civil::date;
use review_protocol::types::{
    IndicatorKind, LoadedIndicatorList, SignatureStatusReport, TruncatedCount, TruncationKey,
    TruncationOrigin,
};

use super::*;
use crate::{
    Agent, AgentKind, AgentStatus, CustomerDataDeletionJob, ModelInstance, Node, NodeProfile,
    test::{DbGuard, acquire_db_permit},
};

thread_local! {
    /// The step of [`Store::set_signature_source_enabled_with_indicator_list`]
    /// after which it fails on this thread, if any.
    static FAIL_AFTER: std::cell::Cell<Option<CoupledStep>> =
        const { std::cell::Cell::new(None) };
}

/// A step of [`Store::set_signature_source_enabled_with_indicator_list`]
/// after which a test can make it fail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CoupledStep {
    /// The source's flag is written.
    Flag,
    /// The signature push revision is raised.
    SignatureRevision,
    /// The list is written and the indicator push revision raised: the
    /// last step before the commit.
    IndicatorRevision,
}

/// Fails if this thread's test asked to fail after `step`.
pub(super) fn fail_at(step: CoupledStep) -> Result<()> {
    if FAIL_AFTER.get() == Some(step) {
        anyhow::bail!("injected failure after {step:?}");
    }
    Ok(())
}

const FEED: DetectionModel = DetectionModel::ThreatFeedMatch;
const AGENTIC: DetectionModel = DetectionModel::AgenticAttackIndicator;

/// Every family this crate keeps indicator list records in.
const FAMILIES: [&str; 6] = [
    tables::INDICATOR_LISTS,
    tables::INDICATOR_LIST_DEFINITIONS,
    tables::INDICATOR_LIST_VERSIONS,
    tables::INDICATOR_LIST_ARCHIVES,
    tables::INDICATOR_LIST_SETS,
    tables::INDICATOR_PUSH_REVISION,
];

/// A definition as a caller might write one: opaque here.
const LINE_DEFINITION: &[u8] = br#"{"format":"line","kind":"Domain","filter":null}"#;
const CSV_DEFINITION: &[u8] = br#"{"format":"csv","delimiter":";","header":true,"value_column":2,"kind_column":{"index":3,"map":{"ip":"IpNetwork","url":"Url"}},"filter":{"column":4,"equals":"active"}}"#;
const JSON_DEFINITION: &[u8] = br#"{"format":"json_lines","value_field":"ioc","kind_field":{"name":"type","map":{"ja3":"Ja3","ua":"UserAgent"}},"filter":null}"#;

struct TestStore {
    _permit: DbGuard<'static>,
    store: Option<Store>,
    db_dir: tempfile::TempDir,
    backup_dir: tempfile::TempDir,
}

impl TestStore {
    fn store(&self) -> &Store {
        self.store.as_ref().expect("the store is open")
    }

    /// Closes the store and opens it again from its directories.
    fn reopen(&mut self) {
        drop(self.store.take());
        self.store = Some(Store::new(self.db_dir.path(), self.backup_dir.path(), None).unwrap());
    }
}

fn setup_store() -> TestStore {
    let permit = acquire_db_permit();
    let db_dir = tempfile::tempdir().unwrap();
    let backup_dir = tempfile::tempdir().unwrap();
    let store = Store::new(db_dir.path(), backup_dir.path(), None).unwrap();
    TestStore {
        _permit: permit,
        store: Some(store),
        db_dir,
        backup_dir,
    }
}

fn at(secs: i64) -> Timestamp {
    crate::test::from_second(secs, 0)
}

fn new_list<'a>(id: &'a str, definition: &'a [u8]) -> NewIndicatorList<'a> {
    NewIndicatorList {
        id,
        name: id,
        model: FEED,
        score: 0.5,
        prefilled: false,
        state: IndicatorListState::On,
        auto_apply_paused: false,
        definition,
        definition_approved: true,
    }
}

fn original_of(sha: u8) -> Vec<u8> {
    format!("original {sha}").into_bytes()
}

fn bundle_of(id: u64) -> Vec<u8> {
    format!("bundle of {id}").into_bytes()
}

fn summary_of(id: u64) -> Vec<u8> {
    format!(
        r#"{{"received_at":"2026-03-14T00:00:00Z","last_modified":null,"accepted":{{"Domain":{id}}},"discarded":{{"invalid":1}},"added":{id},"removed":0,"safety":"passed","samples":["evil.example"]}}"#
    )
    .into_bytes()
}

fn edit<T>(
    store: &Store,
    list_id: &str,
    edit: impl FnMut(&mut IndicatorListEditor<'_, '_>) -> Result<T>,
) -> T {
    store.update_indicator_list(list_id, edit).unwrap().0
}

fn new_version(sha: u8, revision: u64, original: &[u8]) -> NewIndicatorListVersion<'_> {
    NewIndicatorListVersion {
        version_time: at(i64::from(sha)),
        origin: IndicatorOrigin::Fetch,
        received_address: Some("https://feeds.example/list.txt"),
        original_sha256: [sha; 32],
        definition_revision: revision,
        original,
    }
}

/// Stores a `Parsing` version of `sha` under definition `revision`.
fn receive(store: &Store, list_id: &str, sha: u8, revision: u64) -> u64 {
    let original = original_of(sha);
    edit(store, list_id, |e| {
        e.insert_version(&new_version(sha, revision, &original))
    })
}

fn complete(e: &mut IndicatorListEditor<'_, '_>, id: u64) -> Result<()> {
    let bundle = bundle_of(id);
    let summary = summary_of(id);
    e.complete_parse(
        id,
        &IndicatorParseResult {
            rulec_version: "rulec-1",
            summary: &summary,
            bundle: &bundle,
        },
    )
}

/// Receives and parses a version, making it the list's pending one.
fn pend(store: &Store, list_id: &str, sha: u8, revision: u64) -> u64 {
    let id = receive(store, list_id, sha, revision);
    edit(store, list_id, |e| {
        complete(e, id)?;
        e.list_mut().pending_version = Some(id);
        Ok(())
    });
    id
}

/// Applies a version: the applied one becomes previous, and the version
/// leaves the pending role. Returns the new push revision.
fn apply(store: &Store, list_id: &str, id: u64) -> u64 {
    let ((), revision) = store
        .update_indicator_list(list_id, |e| {
            let list = e.list_mut();
            if list.pending_version == Some(id) {
                list.pending_version = None;
            }
            list.previous_version = list.applied_version.replace(id);
            e.raise_push_revision();
            Ok(())
        })
        .unwrap();
    revision.unwrap()
}

fn list_of(store: &Store, list_id: &str) -> IndicatorList {
    store.indicator_list(list_id).unwrap().unwrap()
}

fn state_of(store: &Store, id: u64) -> Option<IndicatorVersionState> {
    store.indicator_list_version(id).unwrap().map(|v| v.state)
}

fn revisions_of(store: &Store, list_id: &str) -> Vec<u64> {
    store
        .indicator_list_definitions(list_id)
        .unwrap()
        .into_iter()
        .map(|(revision, _)| revision)
        .collect()
}

fn refusal(error: &anyhow::Error) -> &IndicatorListError {
    error
        .downcast_ref::<IndicatorListError>()
        .unwrap_or_else(|| panic!("not an indicator list error: {error:#}"))
}

/// The rows of each indicator family, by family name.
type Snapshot = BTreeMap<&'static str, Vec<(Vec<u8>, Vec<u8>)>>;

/// Returns every row of the indicator families and the version id counter.
fn snapshot(store: &Store) -> Snapshot {
    let db = store.states.db();
    let mut rows: BTreeMap<_, _> = FAMILIES
        .into_iter()
        .map(|name| {
            let cf = db.cf_handle(name).unwrap();
            let rows = db
                .iterator_cf(cf, IteratorMode::Start)
                .map(|entry| {
                    let (k, v) = entry.unwrap();
                    (k.to_vec(), v.to_vec())
                })
                .collect::<Vec<_>>();
            (name, rows)
        })
        .collect();
    let meta = db.cf_handle(tables::META).unwrap();
    let counter = db
        .get_cf(meta, tables::INDICATOR_VERSION_ID_COUNTER)
        .unwrap()
        .map(|v| (tables::INDICATOR_VERSION_ID_COUNTER.to_vec(), v))
        .into_iter()
        .collect();
    rows.insert("version id counter", counter);
    rows
}

/// Asserts that a list keeps exactly its role, parsing and failed versions,
/// in the states and with the bytes those call for, that every version
/// record of the store belongs to a list that keeps it, and that the list
/// keeps exactly its current and approved definitions and those of its
/// versions.
fn assert_consistent(store: &Store, list_id: &str) {
    use IndicatorVersionState::{Applied, Failed, Parsing, PendingApproval, Previous, Rejected};

    let list = list_of(store, list_id);
    let versions = store.indicator_list_versions(list_id).unwrap();
    let mut expected: BTreeSet<u64> = list.fields.role_versions().into_iter().collect();
    expected.extend(list.parsing_versions());
    expected.extend(list.failed_version());
    assert_eq!(
        versions.iter().map(|v| v.id).collect::<BTreeSet<_>>(),
        expected
    );
    let mut definitions: BTreeSet<u64> = [
        Some(list.fields.current_definition_revision),
        list.fields.approved_definition_revision,
    ]
    .into_iter()
    .flatten()
    .collect();
    for version in &versions {
        assert_eq!(version.list_id, list_id);
        definitions.insert(version.definition_revision);
        let archive = store.indicator_list_archive(version.id).unwrap();
        let bundle = store.indicator_list_bundle(version.id).unwrap();
        let expected_state = list.fields.role_state(version.id).unwrap_or(
            if list.failed_version() == Some(version.id) {
                Failed
            } else {
                Parsing
            },
        );
        assert_eq!(version.state, expected_state, "{version:?}");
        match version.state {
            Parsing => {
                assert!(archive.is_some() && bundle.is_none(), "{version:?}");
                assert!(list.parsing_versions().contains(&version.id));
            }
            PendingApproval | Applied | Previous | Rejected => {
                assert!(archive.is_some() && bundle.is_some(), "{version:?}");
                assert!(version.rulec_version.is_some() && version.summary.is_some());
            }
            Failed => {
                assert!(archive.is_none() && bundle.is_none(), "{version:?}");
                assert!(version.failure_reason.is_some());
            }
        }
    }
    assert_eq!(
        revisions_of(store, list_id)
            .into_iter()
            .collect::<BTreeSet<_>>(),
        definitions
    );

    // No version record is left without a list that keeps it.
    let db = store.states.db();
    let cf = db.cf_handle(tables::INDICATOR_LIST_VERSIONS).unwrap();
    for entry in db.iterator_cf(cf, IteratorMode::Start) {
        let (_, value) = entry.unwrap();
        let version: IndicatorListVersion = deserialize(&value).unwrap();
        let owner = list_of(store, &version.list_id);
        let kept = owner.fields.role_versions().contains(&version.id)
            || owner.parsing_versions().contains(&version.id)
            || owner.failed_version() == Some(version.id);
        assert!(kept, "dangling {version:?}");
    }
    for name in [tables::INDICATOR_LIST_ARCHIVES, tables::INDICATOR_LIST_SETS] {
        let cf = db.cf_handle(name).unwrap();
        for entry in db.iterator_cf(cf, IteratorMode::Start) {
            let (key, _) = entry.unwrap();
            let id = u64::from_be_bytes((*key).try_into().unwrap());
            assert!(
                store.indicator_list_version(id).unwrap().is_some(),
                "{name} of {id} is dangling"
            );
        }
    }
}

#[test]
fn a_new_list_has_its_first_definition_and_no_versions() {
    let t = setup_store();
    let store = t.store();
    assert_eq!(store.indicator_push_revision().unwrap(), 0);
    assert!(store.indicator_list("feed").unwrap().is_none());
    assert_eq!(store.indicator_lists().unwrap(), Vec::new());

    store
        .insert_indicator_list(&NewIndicatorList {
            prefilled: true,
            state: IndicatorListState::Off,
            definition_approved: false,
            model: AGENTIC,
            ..new_list("feed", LINE_DEFINITION)
        })
        .unwrap();
    let list = list_of(store, "feed");
    assert_eq!(list.id(), "feed");
    assert_eq!(list.fields.model, AGENTIC);
    assert_eq!(list.fields.current_definition_revision, 1);
    assert_eq!(list.fields.approved_definition_revision, None);
    assert!(list.fields.prefilled);
    assert_eq!(list.fields.state, IndicatorListState::Off);
    assert_eq!(list.parsing_versions(), [0_u64; 0]);
    assert_eq!(list.failed_version(), None);
    assert_eq!(
        store.indicator_list_definitions("feed").unwrap(),
        [(1, LINE_DEFINITION.to_vec())]
    );
    assert_eq!(store.indicator_list_versions("feed").unwrap(), Vec::new());
    // Storing a list raises nothing.
    assert_eq!(store.indicator_push_revision().unwrap(), 0);
}

#[test]
#[allow(clippy::too_many_lines)]
fn records_and_bytes_round_trip_through_reopening() {
    let mut t = setup_store();
    let store = t.store();
    store
        .insert_indicator_list(&new_list("feed", CSV_DEFINITION))
        .unwrap();
    store
        .insert_indicator_list(&new_list("other", JSON_DEFINITION))
        .unwrap();
    let previous = pend(store, "feed", 1, 1);
    apply(store, "feed", previous);
    let applied = pend(store, "feed", 2, 1);
    apply(store, "feed", applied);
    let rejected = pend(store, "feed", 3, 1);
    edit(store, "feed", |e| {
        let list = e.list_mut();
        list.pending_version = None;
        list.rejected_version = Some(rejected);
        Ok(())
    });
    let d2 = edit(store, "feed", |e| e.add_definition(JSON_DEFINITION));
    let pending = pend(store, "feed", 4, d2);
    let parsing = {
        let original = original_of(5);
        edit(store, "feed", |e| {
            e.insert_version(&NewIndicatorListVersion {
                origin: IndicatorOrigin::Upload,
                received_address: None,
                ..new_version(5, d2, &original)
            })
        })
    };
    let failed = receive(store, "feed", 6, 1);
    let revision = store
        .update_indicator_list("feed", |e| {
            e.fail_parse(failed, "line 3: not a domain")?;
            let list = e.list_mut();
            list.name = "Feed".to_owned();
            list.score = 0.75;
            list.state = IndicatorListState::PendingApproval;
            list.auto_apply_paused = true;
            list.rejected_version = Some(rejected);
            list.first_rejection_at = Some(at(1_000));
            e.raise_push_revision();
            Ok(())
        })
        .unwrap()
        .1
        .unwrap();
    assert_consistent(store, "feed");
    assert_eq!(
        state_of(store, rejected),
        Some(IndicatorVersionState::Rejected)
    );

    let lists = store.indicator_lists().unwrap();
    let versions = store.indicator_list_versions("feed").unwrap();
    assert_eq!(versions.len(), 6);
    let bytes: Vec<_> = versions
        .iter()
        .map(|v| {
            (
                store.indicator_list_archive(v.id).unwrap(),
                store.indicator_list_bundle(v.id).unwrap(),
            )
        })
        .collect();
    let definitions = store.indicator_list_definitions("feed").unwrap();
    assert_eq!(
        definitions,
        [(1, CSV_DEFINITION.to_vec()), (d2, JSON_DEFINITION.to_vec())]
    );

    t.reopen();
    let store = t.store();
    assert_eq!(store.indicator_lists().unwrap(), lists);
    let list = list_of(store, "feed");
    assert_eq!(list.fields.name, "Feed");
    assert!((list.fields.score - 0.75).abs() < f32::EPSILON);
    assert_eq!(list.fields.current_definition_revision, d2);
    assert_eq!(list.fields.approved_definition_revision, Some(1));
    assert!(!list.fields.prefilled);
    assert_eq!(list.fields.state, IndicatorListState::PendingApproval);
    assert!(list.fields.auto_apply_paused);
    assert_eq!(list.fields.applied_version, Some(applied));
    assert_eq!(list.fields.previous_version, Some(previous));
    assert_eq!(list.fields.pending_version, Some(pending));
    assert_eq!(list.fields.rejected_version, Some(rejected));
    assert_eq!(list.fields.first_rejection_at, Some(at(1_000)));
    assert_eq!(list.parsing_versions(), [parsing]);
    assert_eq!(list.failed_version(), Some(failed));
    assert_eq!(store.indicator_list_versions("feed").unwrap(), versions);
    for (version, bytes) in versions.iter().zip(&bytes) {
        assert_eq!(
            (
                store.indicator_list_archive(version.id).unwrap(),
                store.indicator_list_bundle(version.id).unwrap(),
            ),
            *bytes
        );
    }
    assert_eq!(
        store.indicator_list_definitions("feed").unwrap(),
        definitions
    );
    assert_eq!(store.indicator_push_revision().unwrap(), revision);

    let version = store.indicator_list_version(pending).unwrap().unwrap();
    assert_eq!(
        version,
        IndicatorListVersion {
            id: pending,
            list_id: "feed".to_owned(),
            version_time: at(4),
            origin: IndicatorOrigin::Fetch,
            received_address: Some("https://feeds.example/list.txt".to_owned()),
            original_sha256: [4; 32],
            definition_revision: d2,
            rulec_version: Some("rulec-1".to_owned()),
            summary: Some(summary_of(pending)),
            state: IndicatorVersionState::PendingApproval,
            failure_reason: None,
        }
    );
    assert_eq!(
        store.indicator_list_archive(pending).unwrap(),
        Some(original_of(4))
    );
    assert_eq!(
        store.indicator_list_bundle(pending).unwrap(),
        Some(bundle_of(pending))
    );
    let parsing = store.indicator_list_version(parsing).unwrap().unwrap();
    assert_eq!(parsing.state, IndicatorVersionState::Parsing);
    assert_eq!(parsing.origin, IndicatorOrigin::Upload);
    assert_eq!(parsing.received_address, None);
    assert_eq!(parsing.rulec_version, None);
    let failed = store.indicator_list_version(failed).unwrap().unwrap();
    assert_eq!(failed.state, IndicatorVersionState::Failed);
    assert_eq!(
        failed.failure_reason.as_deref(),
        Some("line 3: not a domain")
    );
    assert_consistent(store, "feed");
    assert_consistent(store, "other");
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_pending_definition_keeps_the_applied_one_through_replacement_and_rollback() {
    let t = setup_store();
    let store = t.store();
    store
        .insert_indicator_list(&new_list("feed", LINE_DEFINITION))
        .unwrap();
    let v1 = pend(store, "feed", 1, 1);
    apply(store, "feed", v1);

    // D2 becomes current while D1 stays approved and applied.
    let d2 = edit(store, "feed", |e| {
        let revision = e.add_definition(CSV_DEFINITION)?;
        e.list_mut().state = IndicatorListState::PendingApproval;
        Ok(revision)
    });
    assert_eq!(d2, 2);
    let list = list_of(store, "feed");
    assert_eq!(list.fields.current_definition_revision, 2);
    assert_eq!(list.fields.approved_definition_revision, Some(1));
    assert_eq!(revisions_of(store, "feed"), [1, 2]);

    // The same bytes parsed under D2 are another version, found apart.
    let v2 = pend(store, "feed", 1, d2);
    assert_eq!(
        store
            .find_indicator_list_version("feed", &[1; 32], 1)
            .unwrap()
            .map(|v| v.id),
        Some(v1)
    );
    assert_eq!(
        store
            .find_indicator_list_version("feed", &[1; 32], d2)
            .unwrap()
            .map(|v| v.id),
        Some(v2)
    );
    assert_eq!(
        store
            .find_indicator_list_version("feed", &[2; 32], 1)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .find_indicator_list_version("other", &[1; 32], 1)
            .unwrap(),
        None
    );
    assert_consistent(store, "feed");

    // A later pending version replaces it, deleting it and its bytes.
    let v3 = pend(store, "feed", 3, d2);
    assert_eq!(list_of(store, "feed").fields.pending_version, Some(v3));
    assert_eq!(store.indicator_list_version(v2).unwrap(), None);
    assert_eq!(store.indicator_list_archive(v2).unwrap(), None);
    assert_eq!(store.indicator_list_bundle(v2).unwrap(), None);
    assert_eq!(
        store
            .find_indicator_list_version("feed", &[1; 32], d2)
            .unwrap(),
        None
    );
    assert_eq!(revisions_of(store, "feed"), [1, 2]);
    assert_consistent(store, "feed");

    // Approving D2 and applying v3 keeps v1 as previous with D1.
    edit(store, "feed", |e| {
        let list = e.list_mut();
        list.approved_definition_revision = Some(d2);
        list.state = IndicatorListState::On;
        Ok(())
    });
    apply(store, "feed", v3);
    let list = list_of(store, "feed");
    assert_eq!(list.fields.applied_version, Some(v3));
    assert_eq!(list.fields.previous_version, Some(v1));
    assert_eq!(list.fields.pending_version, None);
    assert_eq!(revisions_of(store, "feed"), [1, 2]);
    assert_eq!(
        store
            .indicator_list_definition("feed", 1)
            .unwrap()
            .as_deref(),
        Some(LINE_DEFINITION)
    );
    assert_consistent(store, "feed");

    // Rolling back to v1 and to D1 keeps D2 for v3, now previous.
    let before = store.indicator_push_revision().unwrap();
    let revision = store
        .update_indicator_list("feed", |e| {
            let list = e.list_mut();
            std::mem::swap(&mut list.applied_version, &mut list.previous_version);
            list.current_definition_revision = 1;
            list.approved_definition_revision = Some(1);
            e.raise_push_revision();
            Ok(())
        })
        .unwrap()
        .1;
    assert_eq!(revision, Some(before + 1));
    let list = list_of(store, "feed");
    assert_eq!(list.fields.applied_version, Some(v1));
    assert_eq!(list.fields.previous_version, Some(v3));
    assert_eq!(state_of(store, v1), Some(IndicatorVersionState::Applied));
    assert_eq!(state_of(store, v3), Some(IndicatorVersionState::Previous));
    assert_eq!(revisions_of(store, "feed"), [1, 2]);
    assert_eq!(
        store.indicator_list_bundle(v1).unwrap(),
        Some(bundle_of(v1))
    );
    assert_consistent(store, "feed");

    // Once v3 is dropped, nothing refers to D2 and it goes too.
    let v4 = pend(store, "feed", 4, 1);
    apply(store, "feed", v4);
    assert_eq!(store.indicator_list_version(v3).unwrap(), None);
    assert_eq!(revisions_of(store, "feed"), [1]);
    assert_consistent(store, "feed");

    // Revisions are never reused.
    assert_eq!(edit(store, "feed", |e| e.add_definition(b"d3")), 3);
}

#[test]
fn a_version_may_take_several_roles() {
    let t = setup_store();
    let store = t.store();
    store
        .insert_indicator_list(&new_list("feed", LINE_DEFINITION))
        .unwrap();
    let v = pend(store, "feed", 1, 1);
    edit(store, "feed", |e| {
        let list = e.list_mut();
        list.applied_version = Some(v);
        list.previous_version = Some(v);
        list.rejected_version = Some(v);
        list.first_rejection_at = Some(at(5));
        Ok(())
    });
    let list = list_of(store, "feed");
    assert_eq!(list.fields.pending_version, Some(v));
    assert_eq!(state_of(store, v), Some(IndicatorVersionState::Applied));
    assert_eq!(
        store
            .find_indicator_list_version("feed", &[1; 32], 1)
            .unwrap()
            .map(|v| v.id),
        Some(v)
    );
    assert_consistent(store, "feed");

    // Leaving one role keeps it while another remains.
    for (clear, state) in [
        (0, Some(IndicatorVersionState::PendingApproval)),
        (1, Some(IndicatorVersionState::Previous)),
        (2, Some(IndicatorVersionState::Rejected)),
    ] {
        edit(store, "feed", |e| {
            let list = e.list_mut();
            match clear {
                0 => list.applied_version = None,
                1 => list.pending_version = None,
                _ => list.previous_version = None,
            }
            Ok(())
        });
        assert_eq!(state_of(store, v), state);
        assert!(store.indicator_list_archive(v).unwrap().is_some());
        assert!(store.indicator_list_bundle(v).unwrap().is_some());
        assert_consistent(store, "feed");
    }

    // Clearing the rejection streak drops its last role and the version.
    edit(store, "feed", |e| {
        let list = e.list_mut();
        list.rejected_version = None;
        list.first_rejection_at = None;
        Ok(())
    });
    let list = list_of(store, "feed");
    assert_eq!(list.fields.first_rejection_at, None);
    assert_eq!(state_of(store, v), None);
    assert_eq!(store.indicator_list_archive(v).unwrap(), None);
    assert_eq!(store.indicator_list_bundle(v).unwrap(), None);
    assert_consistent(store, "feed");
}

#[test]
fn a_rejection_replaces_the_rejected_version() {
    let t = setup_store();
    let store = t.store();
    store
        .insert_indicator_list(&new_list("feed", LINE_DEFINITION))
        .unwrap();
    let reject = |id: u64, time: i64| {
        edit(store, "feed", |e| {
            let list = e.list_mut();
            list.pending_version = None;
            list.rejected_version = Some(id);
            list.first_rejection_at.get_or_insert(at(time));
            Ok(())
        });
    };
    let first = pend(store, "feed", 1, 1);
    reject(first, 10);
    let second = pend(store, "feed", 2, 1);
    reject(second, 20);
    let list = list_of(store, "feed");
    assert_eq!(list.fields.rejected_version, Some(second));
    assert_eq!(list.fields.first_rejection_at, Some(at(10)));
    assert_eq!(state_of(store, first), None);
    assert_eq!(store.indicator_list_archive(first).unwrap(), None);
    assert_eq!(
        state_of(store, second),
        Some(IndicatorVersionState::Rejected)
    );
    assert_eq!(
        store
            .find_indicator_list_version("feed", &[2; 32], 1)
            .unwrap()
            .map(|v| v.id),
        Some(second)
    );
    assert_consistent(store, "feed");
}

#[test]
fn cleanup_leaves_an_in_flight_parse_and_the_latest_failure() {
    let mut t = setup_store();
    let store = t.store();
    store
        .insert_indicator_list(&new_list("feed", LINE_DEFINITION))
        .unwrap();
    let applied = pend(store, "feed", 1, 1);
    apply(store, "feed", applied);
    let d2 = edit(store, "feed", |e| e.add_definition(CSV_DEFINITION));
    let parsing = receive(store, "feed", 2, d2);

    // Changes that clean up — a new current definition, a pending version
    // replaced, a no-op — leave the parse and its definition alone.
    let d3 = edit(store, "feed", |e| e.add_definition(JSON_DEFINITION));
    let replaced = pend(store, "feed", 3, d3);
    pend(store, "feed", 4, d3);
    edit(store, "feed", |_| Ok(()));
    assert_eq!(state_of(store, replaced), None);
    assert_eq!(list_of(store, "feed").parsing_versions(), [parsing]);
    assert_eq!(
        state_of(store, parsing),
        Some(IndicatorVersionState::Parsing)
    );
    assert_eq!(
        store.indicator_list_archive(parsing).unwrap(),
        Some(original_of(2))
    );
    assert_eq!(
        store
            .indicator_list_definition("feed", d2)
            .unwrap()
            .as_deref(),
        Some(CSV_DEFINITION)
    );
    assert_eq!(revisions_of(store, "feed"), [1, d2, d3]);
    // An in-flight parse is never found as a duplicate.
    assert_eq!(
        store
            .find_indicator_list_version("feed", &[2; 32], d2)
            .unwrap(),
        None
    );
    assert_consistent(store, "feed");

    // Completed and made pending, it replaces the pending version.
    edit(store, "feed", |e| {
        complete(e, parsing)?;
        e.list_mut().pending_version = Some(parsing);
        Ok(())
    });
    assert_eq!(
        state_of(store, parsing),
        Some(IndicatorVersionState::PendingApproval)
    );
    assert_eq!(list_of(store, "feed").parsing_versions(), [0_u64; 0]);
    assert_eq!(revisions_of(store, "feed"), [1, d2, d3]);
    assert_consistent(store, "feed");

    // A failure keeps its record, reason and definition, not its bytes.
    let failed = receive(store, "feed", 5, d2);
    edit(store, "feed", |e| e.fail_parse(failed, "not CSV"));
    // Taking the pending version away leaves D2 only to the failure.
    edit(store, "feed", |e| {
        e.list_mut().pending_version = None;
        Ok(())
    });
    assert_eq!(revisions_of(store, "feed"), [1, d2, d3]);
    t.reopen();
    let store = t.store();
    let list = list_of(store, "feed");
    assert_eq!(list.failed_version(), Some(failed));
    let record = store.indicator_list_version(failed).unwrap().unwrap();
    assert_eq!(record.state, IndicatorVersionState::Failed);
    assert_eq!(record.failure_reason.as_deref(), Some("not CSV"));
    assert_eq!(store.indicator_list_archive(failed).unwrap(), None);
    assert_eq!(store.indicator_list_bundle(failed).unwrap(), None);
    assert_eq!(
        store
            .find_indicator_list_version("feed", &[5; 32], d2)
            .unwrap(),
        None
    );
    assert_consistent(store, "feed");

    // A later failure replaces the earlier one, and D2 goes with it.
    let later = receive(store, "feed", 6, 1);
    edit(store, "feed", |e| e.fail_parse(later, "empty"));
    assert_eq!(list_of(store, "feed").failed_version(), Some(later));
    assert_eq!(store.indicator_list_version(failed).unwrap(), None);
    assert_eq!(revisions_of(store, "feed"), [1, d3]);
    assert_consistent(store, "feed");

    // A parse completed without a role is not kept.
    let unwanted = receive(store, "feed", 7, 1);
    edit(store, "feed", |e| complete(e, unwanted));
    assert_eq!(store.indicator_list_version(unwanted).unwrap(), None);
    assert_eq!(store.indicator_list_archive(unwanted).unwrap(), None);
    assert_eq!(store.indicator_list_bundle(unwanted).unwrap(), None);
    assert_consistent(store, "feed");
}

#[test]
fn replacing_the_fields_keeps_the_store_bookkeeping() {
    let t = setup_store();
    let store = t.store();
    store
        .insert_indicator_list(&new_list("feed", LINE_DEFINITION))
        .unwrap();
    store
        .insert_indicator_list(&NewIndicatorList {
            name: "Other",
            ..new_list("other", CSV_DEFINITION)
        })
        .unwrap();
    let failed = receive(store, "feed", 1, 1);
    edit(store, "feed", |e| e.fail_parse(failed, "not a list"));

    // A snapshot read before the parse began knows nothing of it.
    let stale = list_of(store, "feed");
    let parsing = receive(store, "feed", 2, 1);
    edit(store, "feed", |e| {
        *e.list_mut() = stale.fields.clone();
        Ok(())
    });
    let list = list_of(store, "feed");
    assert_eq!(list.parsing_versions(), [parsing]);
    assert_eq!(list.failed_version(), Some(failed));
    assert_eq!(
        state_of(store, parsing),
        Some(IndicatorVersionState::Parsing)
    );
    assert_eq!(
        store.indicator_list_archive(parsing).unwrap(),
        Some(original_of(2))
    );
    assert_consistent(store, "feed");

    // The fields of another list change this list only, under its own id.
    let other = list_of(store, "other");
    edit(store, "feed", |e| {
        *e.list_mut() = other.fields.clone();
        Ok(())
    });
    let list = list_of(store, "feed");
    assert_eq!(list.id(), "feed");
    assert_eq!(list.fields.name, "Other");
    assert_eq!(list.parsing_versions(), [parsing]);
    assert_eq!(list.failed_version(), Some(failed));
    assert_eq!(list_of(store, "other"), other);
    assert_eq!(
        store
            .indicator_list_definition("feed", 1)
            .unwrap()
            .as_deref(),
        Some(LINE_DEFINITION)
    );
    assert_consistent(store, "feed");
    assert_consistent(store, "other");

    // The parse can still be completed.
    edit(store, "feed", |e| {
        complete(e, parsing)?;
        e.list_mut().applied_version = Some(parsing);
        Ok(())
    });
    assert_eq!(
        state_of(store, parsing),
        Some(IndicatorVersionState::Applied)
    );
    assert_consistent(store, "feed");
}

#[test]
fn a_reparse_replaces_the_bundle_and_keeps_the_version() {
    let t = setup_store();
    let store = t.store();
    store
        .insert_indicator_list(&new_list("feed", LINE_DEFINITION))
        .unwrap();
    let v = pend(store, "feed", 1, 1);
    apply(store, "feed", v);
    let revision = store
        .update_indicator_list("feed", |e| {
            e.complete_reparse(
                v,
                &IndicatorParseResult {
                    rulec_version: "rulec-2",
                    summary: b"again",
                    bundle: b"new bundle",
                },
            )?;
            e.raise_push_revision();
            Ok(())
        })
        .unwrap()
        .1;
    assert_eq!(revision, Some(2));
    let version = store.indicator_list_version(v).unwrap().unwrap();
    assert_eq!(version.rulec_version.as_deref(), Some("rulec-2"));
    assert_eq!(version.summary.as_deref(), Some(&b"again"[..]));
    assert_eq!(version.state, IndicatorVersionState::Applied);
    assert_eq!(version.definition_revision, 1);
    assert_eq!(
        store.indicator_list_bundle(v).unwrap().as_deref(),
        Some(&b"new bundle"[..])
    );
    assert_eq!(
        store.indicator_list_archive(v).unwrap(),
        Some(original_of(1))
    );
    assert_consistent(store, "feed");
}

#[test]
fn removing_a_list_removes_all_of_it_and_no_other_list() {
    let t = setup_store();
    let store = t.store();
    // "a" is a prefix of "ab": neither may reach the other's records.
    for id in ["a", "ab", "b"] {
        store
            .insert_indicator_list(&new_list(id, id.as_bytes()))
            .unwrap();
        let v = pend(store, id, 1, 1);
        apply(store, id, v);
        let d2 = edit(store, id, |e| e.add_definition(b"second"));
        pend(store, id, 2, d2);
        let failed = receive(store, id, 3, d2);
        edit(store, id, |e| e.fail_parse(failed, "bad"));
        receive(store, id, 4, 1);
    }
    let ab = (
        list_of(store, "ab"),
        store.indicator_list_versions("ab").unwrap(),
        store.indicator_list_definitions("ab").unwrap(),
    );
    assert_eq!(ab.2, [(1, b"ab".to_vec()), (2, b"second".to_vec())]);
    let a_versions = store.indicator_list_versions("a").unwrap();
    assert_eq!(a_versions.len(), 4);
    let last_id = ab.1.iter().chain(&a_versions).map(|v| v.id).max().unwrap();

    let before = store.indicator_push_revision().unwrap();
    assert_eq!(
        store.remove_indicator_list("a", true).unwrap(),
        Some(before + 1)
    );
    assert_eq!(store.indicator_list("a").unwrap(), None);
    assert_eq!(store.indicator_list_versions("a").unwrap(), Vec::new());
    assert_eq!(store.indicator_list_definitions("a").unwrap(), Vec::new());
    for version in &a_versions {
        assert_eq!(store.indicator_list_version(version.id).unwrap(), None);
        assert_eq!(store.indicator_list_archive(version.id).unwrap(), None);
        assert_eq!(store.indicator_list_bundle(version.id).unwrap(), None);
    }
    assert_eq!(
        (
            list_of(store, "ab"),
            store.indicator_list_versions("ab").unwrap(),
            store.indicator_list_definitions("ab").unwrap(),
        ),
        ab
    );
    assert_consistent(store, "ab");
    assert_consistent(store, "b");
    assert_eq!(store.remove_indicator_list("b", false).unwrap(), None);
    assert_eq!(store.indicator_push_revision().unwrap(), before + 1);

    // A list of a removed id starts afresh, and version ids go on.
    store
        .insert_indicator_list(&new_list("a", b"again"))
        .unwrap();
    assert_eq!(
        store.indicator_list_definitions("a").unwrap(),
        [(1, b"again".to_vec())]
    );
    let next = receive(store, "a", 1, 1);
    assert!(next > last_id, "{next} <= {last_id}");
    assert_consistent(store, "a");
}

#[test]
fn version_ids_are_never_reused() {
    let mut t = setup_store();
    let store = t.store();
    store
        .insert_indicator_list(&new_list("feed", LINE_DEFINITION))
        .unwrap();
    let mut seen = BTreeSet::new();
    for sha in 0..4 {
        // Each replaces the last, which cleanup deletes.
        assert!(seen.insert(pend(store, "feed", sha, 1)));
    }
    t.reopen();
    let store = t.store();
    store.remove_indicator_list("feed", false).unwrap();
    store
        .insert_indicator_list(&new_list("feed", LINE_DEFINITION))
        .unwrap();
    let id = receive(store, "feed", 9, 1);
    assert!(id > *seen.last().unwrap());
}

#[test]
#[allow(clippy::too_many_lines)]
fn refused_changes_change_nothing() {
    use IndicatorListError::{
        AlreadyExists, CredentialsInAddress, InvalidState, NotAnIndicatorModel, UnknownDefinition,
        UnknownList, UnknownVersion, VersionOfAnotherList,
    };

    let t = setup_store();
    let store = t.store();
    store
        .insert_indicator_list(&new_list("feed", LINE_DEFINITION))
        .unwrap();
    store
        .insert_indicator_list(&new_list("other", LINE_DEFINITION))
        .unwrap();
    let applied = pend(store, "feed", 1, 1);
    apply(store, "feed", applied);
    let parsing = receive(store, "feed", 2, 1);
    let failed = receive(store, "feed", 3, 1);
    edit(store, "feed", |e| e.fail_parse(failed, "bad"));
    let foreign = pend(store, "other", 4, 1);
    let before = snapshot(store);

    let refuse = |result: Result<()>, expected: IndicatorListError| {
        let error = result.unwrap_err();
        assert_eq!(refusal(&error), &expected);
        assert_eq!(snapshot(store), before, "{expected:?}");
    };
    let change = |f: &mut dyn FnMut(&mut IndicatorListEditor<'_, '_>) -> Result<()>| {
        store.update_indicator_list("feed", f).map(|_| ())
    };

    refuse(
        store.insert_indicator_list(&new_list("feed", b"x")),
        AlreadyExists {
            list_id: "feed".to_owned(),
        },
    );
    refuse(
        store.insert_indicator_list(&NewIndicatorList {
            model: DetectionModel::EtSignature,
            ..new_list("new", b"x")
        }),
        NotAnIndicatorModel {
            model: DetectionModel::EtSignature,
        },
    );
    refuse(
        store
            .update_indicator_list("missing", |_| Ok(()))
            .map(|_| ()),
        UnknownList {
            list_id: "missing".to_owned(),
        },
    );
    refuse(
        store.remove_indicator_list("missing", true).map(|_| ()),
        UnknownList {
            list_id: "missing".to_owned(),
        },
    );
    for (version_id, expected) in [
        (999, UnknownVersion { version_id: 999 }),
        (
            foreign,
            VersionOfAnotherList {
                version_id: foreign,
            },
        ),
        (
            parsing,
            InvalidState {
                version_id: parsing,
                state: IndicatorVersionState::Parsing,
            },
        ),
        (
            failed,
            InvalidState {
                version_id: failed,
                state: IndicatorVersionState::Failed,
            },
        ),
    ] {
        for role in 0..4 {
            refuse(
                change(&mut move |e| {
                    let list = e.list_mut();
                    let slot = match role {
                        0 => &mut list.applied_version,
                        1 => &mut list.previous_version,
                        2 => &mut list.pending_version,
                        _ => &mut list.rejected_version,
                    };
                    *slot = Some(version_id);
                    e.raise_push_revision();
                    Ok(())
                }),
                expected.clone(),
            );
        }
    }
    refuse(
        change(&mut |e| {
            e.list_mut().current_definition_revision = 7;
            Ok(())
        }),
        UnknownDefinition {
            list_id: "feed".to_owned(),
            revision: 7,
        },
    );
    refuse(
        change(&mut |e| {
            e.list_mut().approved_definition_revision = Some(0);
            Ok(())
        }),
        UnknownDefinition {
            list_id: "feed".to_owned(),
            revision: 0,
        },
    );
    refuse(
        change(&mut |e| {
            e.list_mut().model = DetectionModel::SigmaSignature;
            Ok(())
        }),
        NotAnIndicatorModel {
            model: DetectionModel::SigmaSignature,
        },
    );
    let original = original_of(9);
    refuse(
        change(&mut |e| e.insert_version(&new_version(9, 2, &original)).map(|_| ())),
        UnknownDefinition {
            list_id: "feed".to_owned(),
            revision: 2,
        },
    );
    for address in [
        "https://user:secret@feeds.example/list.txt",
        "token@feeds.example",
        "ftp://anonymous@feeds.example/list",
    ] {
        refuse(
            change(&mut |e| {
                e.insert_version(&NewIndicatorListVersion {
                    received_address: Some(address),
                    ..new_version(9, 1, &original)
                })
                .map(|_| ())
            }),
            CredentialsInAddress,
        );
    }
    for (operation, version_id, expected) in [
        (
            0,
            applied,
            InvalidState {
                version_id: applied,
                state: IndicatorVersionState::Applied,
            },
        ),
        (
            1,
            foreign,
            VersionOfAnotherList {
                version_id: foreign,
            },
        ),
        (
            2,
            parsing,
            InvalidState {
                version_id: parsing,
                state: IndicatorVersionState::Parsing,
            },
        ),
        (
            2,
            failed,
            InvalidState {
                version_id: failed,
                state: IndicatorVersionState::Failed,
            },
        ),
        (0, 999, UnknownVersion { version_id: 999 }),
    ] {
        refuse(
            change(&mut move |e| match operation {
                0 => complete(e, version_id),
                1 => e.fail_parse(version_id, "x"),
                _ => e.complete_reparse(
                    version_id,
                    &IndicatorParseResult {
                        rulec_version: "r",
                        summary: b"s",
                        bundle: b"b",
                    },
                ),
            }),
            expected,
        );
    }

    // An edit that wrote and then failed leaves nothing behind.
    let error = store
        .update_indicator_list("feed", |e| {
            let revision = e.add_definition(b"new")?;
            let id = e.insert_version(&new_version(9, revision, &original))?;
            complete(e, id)?;
            e.list_mut().applied_version = Some(id);
            e.fail_parse(parsing, "x")?;
            e.raise_push_revision();
            Err::<(), _>(anyhow::anyhow!("the caller changed its mind"))
        })
        .unwrap_err();
    assert_eq!(error.to_string(), "the caller changed its mind");
    assert_eq!(snapshot(store), before);
    assert_consistent(store, "feed");
    assert_consistent(store, "other");
}

#[test]
fn concurrent_changes_keep_lists_and_the_revision_consistent() {
    const THREADS: u64 = 8;
    let t = setup_store();
    let store = t.store();
    for i in 0..THREADS {
        store
            .insert_indicator_list(&new_list(&format!("list-{i}"), LINE_DEFINITION))
            .unwrap();
    }
    store
        .insert_indicator_list(&new_list("shared", LINE_DEFINITION))
        .unwrap();
    let barrier = Barrier::new(usize::try_from(THREADS).unwrap());
    let results: Vec<(u64, u64)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..THREADS)
            .map(|i| {
                let barrier = &barrier;
                scope.spawn(move || {
                    let list_id = format!("list-{i}");
                    let sha = u8::try_from(i).unwrap();
                    let id = receive(store, &list_id, sha, 1);
                    barrier.wait();
                    let ((), revision) = store
                        .update_indicator_list(&list_id, |e| {
                            complete(e, id)?;
                            e.list_mut().applied_version = Some(id);
                            e.raise_push_revision();
                            Ok(())
                        })
                        .unwrap();
                    let shared = receive(store, "shared", sha, 1);
                    let raised = store.raise_indicator_push_revision().unwrap();
                    assert!(raised > revision.unwrap());
                    (revision.unwrap(), shared)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let revisions: BTreeSet<u64> = results.iter().map(|(r, _)| *r).collect();
    assert_eq!(revisions.len(), usize::try_from(THREADS).unwrap());
    assert_eq!(store.indicator_push_revision().unwrap(), THREADS * 2);
    let shared: BTreeSet<u64> = results.iter().map(|(_, s)| *s).collect();
    let mut parsing = list_of(store, "shared").parsing_versions().to_vec();
    parsing.sort_unstable();
    assert_eq!(parsing, shared.into_iter().collect::<Vec<_>>());
    for i in 0..THREADS {
        let list_id = format!("list-{i}");
        assert!(list_of(store, &list_id).fields.applied_version.is_some());
        assert_consistent(store, &list_id);
    }
    assert_consistent(store, "shared");
}

fn agent(key: &str, kind: AgentKind) -> Agent {
    Agent::new(0, key.to_string(), kind, AgentStatus::Enabled, None, None).unwrap()
}

/// Stores a node of customer 1 with a Semi-supervised Engine `hog` and a
/// sensor `piglet`, and returns the engine instance.
fn insert_hog(store: &Store) -> ModelInstance {
    let node = Node {
        id: 0,
        host_address: None,
        name: "node".to_string(),
        name_draft: None,
        profile: Some(NodeProfile {
            customer_id: 1,
            description: String::new(),
            hostname: "node.example".to_string(),
        }),
        profile_draft: None,
        agents: vec![
            agent("hog", AgentKind::SemiSupervised),
            agent("piglet", AgentKind::Sensor),
        ],
        external_services: Vec::new(),
        creation_time: at(0),
    };
    let node_id = store.node_map().put(&node).unwrap();
    ModelInstance {
        node_id,
        agent_key: "hog".to_string(),
    }
}

fn indicator_report() -> SignatureStatusReport {
    SignatureStatusReport {
        dropped_records: Vec::new(),
        script_content: None,
        yara: None,
        kerberoasting: None,
        listed_address_logon: None,
        roasted_account_logon: None,
        applied_revision: None,
        first_seen_binary: None,
        loaded: Vec::new(),
        truncated: vec![TruncatedCount {
            detection_model: FEED,
            key: TruncationKey::Indicator {
                list_id: "feed".to_owned(),
                indicator_kind: IndicatorKind::Domain,
                indicator: "evil.example".to_owned(),
            },
            origin: TruncationOrigin::Addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            window_start: i64::try_from(
                crate::test::utc_nano(2026, 3, 14, 0, 0, 0, 0).as_nanosecond(),
            )
            .unwrap(),
            count: 3,
        }],
        truncated_overflow: 9,
        os_gated_skipped: Vec::new(),
        home_net_fallback: false,
        indicator_lists: vec![LoadedIndicatorList {
            list_id: "feed".to_owned(),
            version_id: 1,
            indicators: 2,
            load_error: Some("partly unreadable".to_owned()),
        }],
    }
}

/// Fills a store with a list in every state there is, a status report and
/// a daily sum.
fn fill(store: &Store) -> ModelInstance {
    store
        .insert_indicator_list(&new_list("feed", CSV_DEFINITION))
        .unwrap();
    let v1 = pend(store, "feed", 1, 1);
    apply(store, "feed", v1);
    let v2 = pend(store, "feed", 2, 1);
    apply(store, "feed", v2);
    let d2 = edit(store, "feed", |e| e.add_definition(JSON_DEFINITION));
    pend(store, "feed", 3, d2);
    receive(store, "feed", 4, d2);
    let failed = receive(store, "feed", 5, 1);
    edit(store, "feed", |e| e.fail_parse(failed, "bad"));
    let hog = insert_hog(store);
    store
        .set_signature_status_report(&hog, &indicator_report(), at(1))
        .unwrap();
    hog
}

#[test]
fn customer_data_deletion_leaves_the_indicator_records() {
    let t = setup_store();
    let store = t.store();
    fill(store);
    let before = snapshot(store);
    assert!(before.values().all(|rows| !rows.is_empty()), "{before:?}");
    let daily = store
        .signature_truncation_daily(date(2026, 3, 14), None)
        .unwrap();
    assert_eq!(daily.len(), 1);

    let customer_id = 1;
    store
        .create_customer_data_deletion_job(&CustomerDataDeletionJob::new(customer_id, Vec::new()))
        .unwrap();
    store
        .delete_dai_customer(customer_id, &["piglet.node.example".to_owned()])
        .unwrap();
    store
        .remove_customer_unsupervised_records(customer_id)
        .unwrap();
    store
        .time_series_generation_policy_map()
        .remove_customer_policies(customer_id)
        .unwrap();
    store.network_lists_map().remove(customer_id).unwrap();
    store.customer_networks_map().remove(customer_id).unwrap();
    store.events().remove_by_customer(customer_id).unwrap();

    assert_eq!(snapshot(store), before);
    assert_eq!(
        store
            .signature_truncation_daily(date(2026, 3, 14), None)
            .unwrap(),
        daily
    );
}

/// Everything a reader sees of the indicator lists, the status report of
/// one engine and the daily sums of one date.
type Readable = (
    Vec<IndicatorList>,
    Vec<(IndicatorListVersion, Option<Vec<u8>>, Option<Vec<u8>>)>,
    Vec<(u64, Vec<u8>)>,
    u64,
    Option<SignatureStatusReport>,
    Vec<crate::SignatureTruncationDaily>,
);

/// Returns everything a reader sees of the indicator lists of "feed", the
/// status report of `hog` and the daily sums of 2026-03-14.
fn readable(store: &Store, hog: &ModelInstance) -> Readable {
    let versions = store
        .indicator_list_versions("feed")
        .unwrap()
        .into_iter()
        .map(|v| {
            let archive = store.indicator_list_archive(v.id).unwrap();
            let bundle = store.indicator_list_bundle(v.id).unwrap();
            (v, archive, bundle)
        })
        .collect();
    (
        store.indicator_lists().unwrap(),
        versions,
        store.indicator_list_definitions("feed").unwrap(),
        store.indicator_push_revision().unwrap(),
        store.signature_status(hog).unwrap().map(|s| s.report),
        store
            .signature_truncation_daily(date(2026, 3, 14), None)
            .unwrap(),
    )
}

fn backup_store(db_dir: &Path, backup_dir: &Path) -> Arc<RwLock<Store>> {
    Arc::new(RwLock::new(Store::new(db_dir, backup_dir, None).unwrap()))
}

#[test]
fn a_backup_restores_the_indicator_records_and_shared_status() {
    let _permit = acquire_db_permit();
    let db_dir = tempfile::tempdir().unwrap();
    let backup_dir = tempfile::tempdir().unwrap();
    let store = backup_store(db_dir.path(), backup_dir.path());
    let (hog, expected) = {
        let s = store.read().unwrap();
        let hog = fill(&s);
        let expected = readable(&s, &hog);
        (hog, expected)
    };
    assert_eq!(expected.1.len(), 5);
    assert_eq!(expected.2.len(), 2);
    assert!(expected.4.is_some());
    crate::backup::create(&store, true, 3).unwrap();

    {
        let s = store.read().unwrap();
        s.remove_indicator_list("feed", true).unwrap();
        s.prune_signature_truncation_daily(date(2026, 3, 15))
            .unwrap();
        let mut report = indicator_report();
        report.indicator_lists.clear();
        s.set_signature_status_report(&hog, &report, at(2)).unwrap();
        assert_ne!(readable(&s, &hog), expected);
    }

    store.write().unwrap().restore_from_backup(1).unwrap();
    assert_eq!(readable(&store.read().unwrap(), &hog), expected);
    drop(store);
    let store = backup_store(db_dir.path(), backup_dir.path());
    assert_eq!(readable(&store.read().unwrap(), &hog), expected);
    assert_consistent(&store.read().unwrap(), "feed");
}

const AGENTIC_SOURCE: SignatureSource = SignatureSource::AgenticAttackDetections;

/// The rows of the indicator families and of the signature source and push
/// revision families, by family name.
fn coupled_snapshot(store: &Store) -> Snapshot {
    let mut rows = snapshot(store);
    let db = store.states.db();
    for name in [tables::SIGNATURE_SOURCES, tables::SIGNATURE_PUSH_REVISION] {
        let cf = db.cf_handle(name).unwrap();
        let family = db
            .iterator_cf(cf, IteratorMode::Start)
            .map(|entry| {
                let (k, v) = entry.unwrap();
                (k.to_vec(), v.to_vec())
            })
            .collect();
        rows.insert(name, family);
    }
    rows
}

/// Stores an `Off` list of the agentic model with an applied version.
fn insert_agentic_list(store: &Store) -> u64 {
    store
        .insert_indicator_list(&NewIndicatorList {
            model: AGENTIC,
            state: IndicatorListState::Off,
            prefilled: true,
            ..new_list("agentic", LINE_DEFINITION)
        })
        .unwrap();
    let applied = pend(store, "agentic", 1, 1);
    apply(store, "agentic", applied);
    applied
}

/// Writes `value` as the push revision of the family `name`.
fn put_revision(store: &Store, name: &str, value: u64) {
    let db = store.states.db();
    db.put_cf(
        db.cf_handle(name).unwrap(),
        b"revision",
        value.to_be_bytes(),
    )
    .unwrap();
}

#[test]
fn a_coupled_change_sets_the_flag_the_list_and_both_revisions() {
    let mut t = setup_store();
    let proposals = Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured = Arc::clone(&proposals);
    t.store
        .as_mut()
        .unwrap()
        .set_signature_snapshot_validator(Some(Box::new(move |_, after| {
            captured.lock().unwrap().push(after.revision);
            Ok(())
        })));
    let store = t.store();
    let applied = insert_agentic_list(store);
    let indicator_revision = store.indicator_push_revision().unwrap();
    let signature_revision = store.signature_push_revision().unwrap();

    // The editor does not ask for a raise; the indicator revision rises
    // once all the same.
    let change = store
        .set_signature_source_enabled_with_indicator_list(AGENTIC_SOURCE, true, "agentic", |e| {
            e.list_mut().state = IndicatorListState::On;
            Ok(e.list().fields.applied_version)
        })
        .unwrap()
        .unwrap();
    assert_eq!(
        change,
        SignatureSourceListChange {
            value: Some(applied),
            signature_push_revision: signature_revision + 1,
            indicator_push_revision: indicator_revision + 1,
        }
    );
    assert!(store.signature_source(AGENTIC_SOURCE).unwrap().enabled);
    assert_eq!(
        list_of(store, "agentic").fields.state,
        IndicatorListState::On
    );
    assert_eq!(
        store.signature_push_revision().unwrap(),
        signature_revision + 1
    );
    assert_eq!(
        store.indicator_push_revision().unwrap(),
        indicator_revision + 1
    );
    assert_eq!(*proposals.lock().unwrap(), vec![signature_revision + 1]);

    // The editor asks for a raise; the indicator revision still rises once.
    let change = store
        .set_signature_source_enabled_with_indicator_list(AGENTIC_SOURCE, false, "agentic", |e| {
            e.list_mut().state = IndicatorListState::Off;
            e.raise_push_revision();
            Ok(())
        })
        .unwrap()
        .unwrap();
    assert_eq!(
        change,
        SignatureSourceListChange {
            value: (),
            signature_push_revision: signature_revision + 2,
            indicator_push_revision: indicator_revision + 2,
        }
    );
    assert!(!store.signature_source(AGENTIC_SOURCE).unwrap().enabled);
    assert_eq!(
        list_of(store, "agentic").fields.state,
        IndicatorListState::Off
    );
    assert_eq!(
        store.indicator_push_revision().unwrap(),
        indicator_revision + 2
    );
    assert_eq!(
        *proposals.lock().unwrap(),
        vec![signature_revision + 1, signature_revision + 2]
    );
    assert_eq!(
        state_of(store, applied),
        Some(IndicatorVersionState::Applied)
    );
    assert_consistent(store, "agentic");
}

#[test]
fn a_coupled_change_to_the_flag_already_held_changes_nothing() {
    let t = setup_store();
    let store = t.store();
    insert_agentic_list(store);
    let mut runs = 0;

    for enabled in [false, true] {
        if enabled {
            store
                .set_signature_source_enabled_with_indicator_list(
                    AGENTIC_SOURCE,
                    true,
                    "agentic",
                    |_| Ok(()),
                )
                .unwrap()
                .unwrap();
        }
        let before = coupled_snapshot(store);
        // The flag alone decides: the closure would change the list, and
        // an unknown list would be refused, yet neither happens.
        for list_id in ["agentic", "missing"] {
            let change = store
                .set_signature_source_enabled_with_indicator_list(
                    AGENTIC_SOURCE,
                    enabled,
                    list_id,
                    |e| {
                        runs += 1;
                        e.list_mut().state = IndicatorListState::PendingApproval;
                        e.raise_push_revision();
                        Ok(())
                    },
                )
                .unwrap();
            assert_eq!(change, None, "{enabled} {list_id}");
            assert_eq!(coupled_snapshot(store), before, "{enabled} {list_id}");
        }
    }
    assert_eq!(runs, 0);
}

// Each failure is checked against one shared starting state, which reads
// best as one sequence.
#[allow(clippy::too_many_lines)]
#[test]
fn a_failure_at_any_coupled_step_changes_nothing() {
    let mut t = setup_store();
    let reject = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let rejecting = Arc::clone(&reject);
    t.store
        .as_mut()
        .unwrap()
        .set_signature_snapshot_validator(Some(Box::new(move |_, _| {
            if rejecting.load(std::sync::atomic::Ordering::SeqCst) {
                anyhow::bail!("over budget");
            }
            Ok(())
        })));
    let store = t.store();
    insert_agentic_list(store);
    // Another source's change gives each family a row to compare.
    store
        .set_signature_source_enabled(SignatureSource::EtOpen, true)
        .unwrap();
    let before = coupled_snapshot(store);
    let source = store.signature_source(AGENTIC_SOURCE).unwrap();
    let list = list_of(store, "agentic");
    let signature_revision = store.signature_push_revision().unwrap();
    let indicator_revision = store.indicator_push_revision().unwrap();
    let assert_unchanged = |error: &anyhow::Error, what: &str| {
        assert_eq!(coupled_snapshot(store), before, "{what}: {error:#}");
        assert_eq!(store.signature_source(AGENTIC_SOURCE).unwrap(), source);
        assert_eq!(list_of(store, "agentic"), list);
        assert_eq!(store.signature_push_revision().unwrap(), signature_revision);
        assert_eq!(store.indicator_push_revision().unwrap(), indicator_revision);
    };
    let turn_on = |list_id: &str, unknown_role: bool| {
        store.set_signature_source_enabled_with_indicator_list(AGENTIC_SOURCE, true, list_id, |e| {
            e.list_mut().state = IndicatorListState::On;
            if unknown_role {
                e.list_mut().applied_version = Some(999);
            }
            Ok(())
        })
    };

    // A failure injected after each step, the last one standing in for a
    // failed commit.
    for step in [
        CoupledStep::Flag,
        CoupledStep::SignatureRevision,
        CoupledStep::IndicatorRevision,
    ] {
        FAIL_AFTER.set(Some(step));
        let error = turn_on("agentic", false).unwrap_err();
        FAIL_AFTER.set(None);
        assert!(error.to_string().contains("injected"), "{error:#}");
        assert_unchanged(&error, &format!("{step:?}"));
    }

    // The validator rejects the signature revision.
    reject.store(true, std::sync::atomic::Ordering::SeqCst);
    let error = turn_on("agentic", false).unwrap_err();
    reject.store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(
        error
            .downcast_ref::<crate::SignatureSnapshotRejection>()
            .is_some(),
        "{error:#}"
    );
    assert_unchanged(&error, "validator");

    // The list is unknown.
    let error = turn_on("missing", false).unwrap_err();
    assert_eq!(
        refusal(&error),
        &IndicatorListError::UnknownList {
            list_id: "missing".to_owned()
        }
    );
    assert_unchanged(&error, "unknown list");

    // The closure fails.
    let error = store
        .set_signature_source_enabled_with_indicator_list(AGENTIC_SOURCE, true, "agentic", |e| {
            e.list_mut().state = IndicatorListState::On;
            anyhow::bail!("the caller refuses")
        })
        .map(|_: Option<SignatureSourceListChange<()>>| ())
        .unwrap_err();
    assert_unchanged(&error, "closure");

    // The changed list is refused when it is written.
    let error = turn_on("agentic", true).unwrap_err();
    assert_eq!(
        refusal(&error),
        &IndicatorListError::UnknownVersion { version_id: 999 }
    );
    assert_unchanged(&error, "list refusal");

    // Either revision would overflow.
    for name in [
        tables::SIGNATURE_PUSH_REVISION,
        tables::INDICATOR_PUSH_REVISION,
    ] {
        put_revision(store, name, u64::MAX);
        let overflowing = coupled_snapshot(store);
        let error = turn_on("agentic", false).unwrap_err();
        assert!(error.to_string().contains("overflows"), "{error:#}");
        assert_eq!(coupled_snapshot(store), overflowing, "{name}");
        let revision = if name == tables::SIGNATURE_PUSH_REVISION {
            signature_revision
        } else {
            indicator_revision
        };
        put_revision(store, name, revision);
    }
    assert_eq!(coupled_snapshot(store), before);

    // The source's row cannot be read.
    let db = store.states.db();
    let sources = db.cf_handle(tables::SIGNATURE_SOURCES).unwrap();
    let corrupt_key = u32::from(AGENTIC_SOURCE).to_be_bytes();
    db.put_cf(sources, corrupt_key, b"\xff\xff\xff").unwrap();
    let corrupted = coupled_snapshot(store);
    let error = turn_on("agentic", false).unwrap_err();
    assert_eq!(coupled_snapshot(store), corrupted, "{error:#}");
    db.delete_cf(sources, corrupt_key).unwrap();
    assert_eq!(coupled_snapshot(store), before);

    // With nothing failing the same change goes through.
    turn_on("agentic", false).unwrap().unwrap();
    assert!(store.signature_source(AGENTIC_SOURCE).unwrap().enabled);
    assert_eq!(
        list_of(store, "agentic").fields.state,
        IndicatorListState::On
    );
}

#[test]
fn a_conflicting_commit_reruns_the_coupled_change() {
    let t = setup_store();
    let store = t.store();
    insert_agentic_list(store);
    let indicator_revision = store.indicator_push_revision().unwrap();
    let signature_revision = store.signature_push_revision().unwrap();
    let mut runs = 0;

    let change = store
        .set_signature_source_enabled_with_indicator_list(AGENTIC_SOURCE, true, "agentic", |e| {
            runs += 1;
            if runs == 1 {
                // A concurrent change commits after this attempt read the
                // list, so its commit conflicts and it runs again.
                store
                    .update_indicator_list("agentic", |e| {
                        "renamed".clone_into(&mut e.list_mut().name);
                        e.raise_push_revision();
                        Ok(())
                    })
                    .unwrap();
            }
            e.list_mut().state = IndicatorListState::On;
            Ok(e.list().fields.name.clone())
        })
        .unwrap()
        .unwrap();

    assert_eq!(runs, 2);
    assert_eq!(
        change,
        SignatureSourceListChange {
            value: "renamed".to_owned(),
            signature_push_revision: signature_revision + 1,
            indicator_push_revision: indicator_revision + 2,
        }
    );
    let list = list_of(store, "agentic");
    assert_eq!(list.fields.state, IndicatorListState::On);
    assert_eq!(list.fields.name, "renamed");
    assert!(store.signature_source(AGENTIC_SOURCE).unwrap().enabled);
    assert_eq!(
        store.signature_push_revision().unwrap(),
        signature_revision + 1
    );
    assert_eq!(
        store.indicator_push_revision().unwrap(),
        indicator_revision + 2
    );
}
