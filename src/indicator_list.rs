//! The indicator lists a Central Manager keeps for the Semi-supervised
//! Engine's [`DetectionModel::ThreatFeedMatch`] and
//! [`DetectionModel::AgenticAttackIndicator`] models.
//!
//! Per list the store keeps its record, its parsing definitions by
//! revision, and its versions: each with its record, the original bytes it
//! was parsed from and, once parsed, the serialized indicator bundle. It
//! also keeps one installation-wide push revision of the published lists.
//!
//! Parsing definitions, version summaries and bundles are opaque here: they
//! are stored and returned unchanged. Every decision — what to fetch, how to
//! parse, whether a version is safe, which version a list applies, and
//! whether a change is published — is the caller's; no operation reads the
//! clock.
//!
//! A list names the versions it retains in four roles: applied, previous,
//! pending approval and rejected. Besides those it keeps every version still
//! being parsed and its most recent failed version, the latter without its
//! original or bundle. Every operation that changes a list ends by deleting
//! every other version of the list with its bytes, and every definition that
//! is neither the list's current or approved definition nor the definition
//! of a version it keeps.
//!
//! Every change runs in one transaction that reads the list's record for
//! update, so concurrent changes of one list conflict and are retried one
//! after another. An operation that returns an error changes nothing.
//!
//! A manually entered version has origin [`IndicatorOrigin::Manual`]. The
//! caller may receive, parse and apply it in one change, including an empty
//! original and an empty bundle. An `Off` list accepts new versions and keeps
//! them in its roles; turning it on and raising the push revision remain the
//! caller's decisions.
//!
//! Each list also keeps an optional writer's manual revision in the separate
//! `indicator list manual revisions` table, keyed by list id. Recording a
//! first revision (including 0) or a higher one changes it in the list's
//! transaction; an equal one is a no-op and a lower one is refused with the
//! recorded revision. Returning that refusal drops the whole change. A
//! revision can be recorded without a version and never raises the push
//! revision. Replacing fields or deleting versions leaves it intact; removing
//! the list removes it. The store restricts neither origins nor revisions to
//! a particular list.
//!
//! The records are installation-wide: no customer data deletion touches
//! them.

#[cfg(test)]
mod tests;

use std::collections::BTreeSet;

use anyhow::{Context, Result};
use jiff::Timestamp;
use review_protocol::types::{DetectionModel, SignatureSource};
use rocksdb::{ColumnFamily, Direction, IteratorMode, OptimisticTransactionDB};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::signature::{
    Txn, deserialize, push_length_prefixed, serialize, split_length_prefixed, u64_of,
};
use crate::{EXCLUSIVE, Store, tables};

/// The key of the single row of the `indicator push revision` family.
const PUSH_REVISION_KEY: &[u8] = b"revision";

/// The models that use indicator lists.
const INDICATOR_MODELS: [DetectionModel; 2] = [
    DetectionModel::ThreatFeedMatch,
    DetectionModel::AgenticAttackIndicator,
];

/// Whether an indicator list's indicators are matched.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum IndicatorListState {
    /// Turned off.
    Off,
    /// Waiting for an operator's approval.
    PendingApproval,
    /// Turned on.
    On,
}

/// How an indicator list version was received.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum IndicatorOrigin {
    /// Fetched from the list's feed.
    Fetch,
    /// Uploaded by an operator.
    Upload,
    /// Entered manually by an administrator.
    Manual,
}

/// The state of an indicator list version.
///
/// A version in more than one of its list's roles takes the first of
/// `Applied`, `PendingApproval`, `Previous` and `Rejected` among them.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum IndicatorVersionState {
    /// Received, its parse not finished. Kept with its original until the
    /// parse is completed or failed.
    Parsing,
    /// Parsed and waiting for approval: the list's pending version.
    PendingApproval,
    /// The list's applied version.
    Applied,
    /// The list's previous version, kept for rollback.
    Previous,
    /// The list's rejected version.
    Rejected,
    /// Its parse failed; only the list's most recent one is kept, without
    /// its original and bundle.
    Failed,
}

/// The record of an indicator list.
///
/// The fields a change may set are in [`IndicatorList::fields`]; the list
/// id, the manual revision, the versions still being parsed and the most
/// recent failed version are kept by the store and read through methods,
/// so no change can replace them.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct IndicatorList {
    id: String,
    pub fields: IndicatorListFields,
    parsing_versions: Vec<u64>,
    failed_version: Option<u64>,
    // Loaded from its own table; the stored list row keeps its existing form.
    #[serde(skip)]
    manual_revision: Option<u64>,
}

impl IndicatorList {
    /// Returns the writer's highest recorded manual revision, or `None` if
    /// none has been recorded, including for a newly inserted list.
    #[must_use]
    pub fn manual_revision(&self) -> Option<u64> {
        self.manual_revision
    }

    /// Returns the list's id.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the list's versions still being parsed, in the order they
    /// were stored.
    #[must_use]
    pub fn parsing_versions(&self) -> &[u64] {
        &self.parsing_versions
    }

    /// Returns the list's most recent failed version.
    #[must_use]
    pub fn failed_version(&self) -> Option<u64> {
        self.failed_version
    }
}

/// The fields of an indicator list a change may set, through
/// [`IndicatorListEditor::list_mut`].
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct IndicatorListFields {
    pub name: String,
    /// The model that uses the list: [`DetectionModel::ThreatFeedMatch`] or
    /// [`DetectionModel::AgenticAttackIndicator`].
    pub model: DetectionModel,
    /// The list's score, given to an indicator without its own.
    pub score: f32,
    /// The revision of the definition new versions are parsed with.
    pub current_definition_revision: u64,
    /// The revision of the definition an operator approved last, if any.
    pub approved_definition_revision: Option<u64>,
    /// Whether the list was prefilled rather than registered by an
    /// operator.
    pub prefilled: bool,
    pub state: IndicatorListState,
    /// Whether applying new versions without approval is paused.
    pub auto_apply_paused: bool,
    /// The version engines match against.
    pub applied_version: Option<u64>,
    /// The version applied before, kept for rollback.
    pub previous_version: Option<u64>,
    /// The version waiting for approval.
    pub pending_version: Option<u64>,
    /// The version rejected last.
    pub rejected_version: Option<u64>,
    /// When the current streak of rejections began; `None` when there is no
    /// streak.
    #[serde(with = "crate::timestamp::ts_nanoseconds_saturating_option")]
    pub first_rejection_at: Option<Timestamp>,
}

impl IndicatorListFields {
    /// Returns each version in one of the four roles, once, in the order
    /// applied, pending, previous and rejected.
    fn role_versions(&self) -> Vec<u64> {
        let mut ids = Vec::new();
        for id in [
            self.applied_version,
            self.pending_version,
            self.previous_version,
            self.rejected_version,
        ]
        .into_iter()
        .flatten()
        {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        ids
    }

    /// Returns the state a version in one of the four roles takes.
    fn role_state(&self, id: u64) -> Option<IndicatorVersionState> {
        if self.applied_version == Some(id) {
            Some(IndicatorVersionState::Applied)
        } else if self.pending_version == Some(id) {
            Some(IndicatorVersionState::PendingApproval)
        } else if self.previous_version == Some(id) {
            Some(IndicatorVersionState::Previous)
        } else if self.rejected_version == Some(id) {
            Some(IndicatorVersionState::Rejected)
        } else {
            None
        }
    }
}

/// An indicator list to store with [`Store::insert_indicator_list`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NewIndicatorList<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub model: DetectionModel,
    pub score: f32,
    pub prefilled: bool,
    pub state: IndicatorListState,
    pub auto_apply_paused: bool,
    /// The list's first parsing definition, stored as revision 1.
    pub definition: &'a [u8],
    /// Whether the first definition is approved.
    pub definition_approved: bool,
}

/// The record of an indicator list version, without its original and
/// bundle.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct IndicatorListVersion {
    /// The id this crate assigned: unique across lists and never reused.
    pub id: u64,
    pub list_id: String,
    /// The version's time, as the caller gave it.
    #[serde(with = "crate::timestamp::ts_nanoseconds_saturating")]
    pub version_time: Timestamp,
    pub origin: IndicatorOrigin,
    /// The sanitized address the original was received from.
    pub received_address: Option<String>,
    /// The SHA-256 digest of the original.
    pub original_sha256: [u8; 32],
    /// The revision of the definition the version is parsed with; it never
    /// changes.
    pub definition_revision: u64,
    /// The version of the rulec that produced the bundle; `None` until a
    /// parse succeeds.
    pub rulec_version: Option<String>,
    /// The parse's result summary, opaque to this crate; `None` until a
    /// parse succeeds.
    #[serde(with = "serde_bytes")]
    pub summary: Option<Vec<u8>>,
    pub state: IndicatorVersionState,
    /// Why the parse failed; set in the `Failed` state.
    pub failure_reason: Option<String>,
}

/// A version of an indicator list to store with
/// [`IndicatorListEditor::insert_version`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NewIndicatorListVersion<'a> {
    pub version_time: Timestamp,
    pub origin: IndicatorOrigin,
    /// The address the original was received from, stripped of every
    /// credential by the caller.
    pub received_address: Option<&'a str>,
    pub original_sha256: [u8; 32],
    /// The revision of the list's definition to parse the version with.
    pub definition_revision: u64,
    /// The original bytes.
    pub original: &'a [u8],
}

/// The result of a successful parse.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IndicatorParseResult<'a> {
    /// The version of the rulec that produced `bundle`.
    pub rulec_version: &'a str,
    /// The result summary.
    pub summary: &'a [u8],
    /// The serialized indicator bundle.
    pub bundle: &'a [u8],
}

/// A refusal of an indicator list operation.
///
/// It is returned inside the `anyhow::Error` of the refusing method, so a
/// caller can `downcast_ref` it.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum IndicatorListError {
    /// A list with the id exists.
    #[error("indicator list {list_id:?} already exists")]
    AlreadyExists { list_id: String },
    /// No list has the id.
    #[error("indicator list {list_id:?} does not exist")]
    UnknownList { list_id: String },
    /// The model does not use indicator lists.
    #[error("{model:?} does not use indicator lists")]
    NotAnIndicatorModel { model: DetectionModel },
    /// The list has no definition of the revision.
    #[error("indicator list {list_id:?} has no definition revision {revision}")]
    UnknownDefinition { list_id: String, revision: u64 },
    /// No version has the id.
    #[error("indicator list version {version_id} does not exist")]
    UnknownVersion { version_id: u64 },
    /// The version belongs to another list.
    #[error("indicator list version {version_id} belongs to another list")]
    VersionOfAnotherList { version_id: u64 },
    /// The version is in a state the operation does not take.
    #[error("indicator list version {version_id} is {state:?}, which the operation does not take")]
    InvalidState {
        version_id: u64,
        state: IndicatorVersionState,
    },
    /// The received address carries credentials.
    #[error("the received address of an indicator list version carries credentials")]
    CredentialsInAddress,
    /// The proposed manual revision is lower than the recorded revision.
    #[error("the indicator list already has manual revision {recorded_revision}")]
    StaleManualRevision { recorded_revision: u64 },
}

/// The result of a change made by
/// [`Store::set_signature_source_enabled_with_indicator_list`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignatureSourceListChange<T> {
    /// What the change's editor closure returned.
    pub value: T,
    /// The new signature push revision.
    pub signature_push_revision: u64,
    /// The new indicator push revision.
    pub indicator_push_revision: u64,
}

/// The stored row of a list.
#[derive(Clone, Debug, Deserialize, Serialize)]
struct ListRow {
    list: IndicatorList,
    /// Every stored version of the list.
    versions: BTreeSet<u64>,
    /// The last definition revision allocated; revisions are never reused.
    last_definition_revision: u64,
}

/// Returns whether the authority of `address` carries user information.
fn has_credentials(address: &str) -> bool {
    let rest = address.split_once("://").map_or(address, |(_, rest)| rest);
    rest.split(['/', '?', '#'])
        .next()
        .is_some_and(|authority| authority.contains('@'))
}

/// Returns the prefix of every definition key of a list: its
/// length-prefixed id.
fn definition_prefix(list_id: &str) -> Result<Vec<u8>> {
    let mut key = Vec::with_capacity(4 + list_id.len() + 8);
    push_length_prefixed(&mut key, list_id)?;
    Ok(key)
}

fn definition_key(list_id: &str, revision: u64) -> Result<Vec<u8>> {
    let mut key = definition_prefix(list_id)?;
    key.extend(revision.to_be_bytes());
    Ok(key)
}

/// Returns the list id and revision of a definition key.
fn definition_of(key: &[u8]) -> Result<(&str, u64)> {
    let (list_id, revision) = split_length_prefixed(key)?;
    let revision = u64::from_be_bytes(
        revision
            .try_into()
            .context("indicator list definition revision is not eight bytes")?,
    );
    Ok((list_id, revision))
}

/// The column families of the indicator list records.
struct Families<'d> {
    db: &'d OptimisticTransactionDB,
    lists: &'d ColumnFamily,
    definitions: &'d ColumnFamily,
    versions: &'d ColumnFamily,
    archives: &'d ColumnFamily,
    sets: &'d ColumnFamily,
    revision: &'d ColumnFamily,
    manual_revisions: &'d ColumnFamily,
    meta: &'d ColumnFamily,
}

impl<'d> Families<'d> {
    fn open(db: &'d OptimisticTransactionDB) -> Self {
        let cf = |name| {
            db.cf_handle(name)
                .expect("StateDb::open creates every family of MAP_NAMES")
        };
        Self {
            db,
            lists: cf(tables::INDICATOR_LISTS),
            definitions: cf(tables::INDICATOR_LIST_DEFINITIONS),
            versions: cf(tables::INDICATOR_LIST_VERSIONS),
            archives: cf(tables::INDICATOR_LIST_ARCHIVES),
            sets: cf(tables::INDICATOR_LIST_SETS),
            revision: cf(tables::INDICATOR_PUSH_REVISION),
            manual_revisions: cf(tables::INDICATOR_LIST_MANUAL_REVISIONS),
            meta: cf(tables::META),
        }
    }

    /// Runs `body` in a transaction and commits it, running both again
    /// while the commit conflicts with a concurrent write. An error `body`
    /// returns ends the operation with nothing written.
    fn run<T>(&self, what: &str, mut body: impl FnMut(&Txn<'d>) -> Result<T>) -> Result<T> {
        crate::util::retry_on_contention(|| {
            let txn = Txn::begin(self.db);
            let value = body(&txn)?;
            txn.commit().with_context(|| format!("failed to {what}"))?;
            Ok(value)
        })
    }

    fn list_for_update(&self, txn: &Txn<'d>, list_id: &str) -> Result<Option<ListRow>> {
        let Some(value) = txn
            .get_for_update_cf(self.lists, list_id.as_bytes(), EXCLUSIVE)
            .context("cannot read indicator list")?
        else {
            return Ok(None);
        };
        let mut row: ListRow = deserialize(&value)?;
        row.list.manual_revision = txn
            .get_for_update_cf(self.manual_revisions, list_id.as_bytes(), EXCLUSIVE)
            .with_context(|| format!("reading manual revision of indicator list {list_id:?}"))?
            .map(|value| u64_of(&value))
            .transpose()?;
        Ok(Some(row))
    }

    fn version_in_txn(&self, txn: &Txn<'d>, id: u64) -> Result<Option<IndicatorListVersion>> {
        txn.get_for_update_cf(self.versions, id.to_be_bytes(), EXCLUSIVE)
            .context("cannot read indicator list version")?
            .map(|value| deserialize(&value))
            .transpose()
    }

    fn put_version(&self, txn: &Txn<'d>, version: &IndicatorListVersion) -> Result<()> {
        txn.put_cf(self.versions, version.id.to_be_bytes(), serialize(version)?)
            .context("cannot write indicator list version")
    }

    /// Deletes the original and the bundle of version `id`.
    fn delete_bytes(&self, txn: &Txn<'d>, id: u64) -> Result<()> {
        let key = id.to_be_bytes();
        txn.delete_cf(self.archives, key)
            .context("cannot delete indicator list archive")?;
        txn.delete_cf(self.sets, key)
            .context("cannot delete indicator list set")
    }

    /// Deletes version `id`: its record, original and bundle.
    fn delete_version(&self, txn: &Txn<'d>, id: u64) -> Result<()> {
        txn.delete_cf(self.versions, id.to_be_bytes())
            .context("cannot delete indicator list version")?;
        self.delete_bytes(txn, id)
    }

    fn has_definition(&self, txn: &Txn<'d>, list_id: &str, revision: u64) -> Result<bool> {
        Ok(txn
            .get_for_update_cf(
                self.definitions,
                definition_key(list_id, revision)?,
                EXCLUSIVE,
            )
            .context("cannot read indicator list definition")?
            .is_some())
    }

    /// Returns the keys of every definition of a list within `txn`.
    fn definition_keys(&self, txn: &Txn<'d>, list_id: &str) -> Result<Vec<Box<[u8]>>> {
        let prefix = definition_prefix(list_id)?;
        let mut keys = Vec::new();
        for entry in txn.iterator_cf(
            self.definitions,
            IteratorMode::From(&prefix, Direction::Forward),
        ) {
            let (key, _) = entry.context("cannot read indicator list definitions")?;
            if !key.starts_with(&prefix) {
                break;
            }
            keys.push(key);
        }
        Ok(keys)
    }

    /// Raises the push revision by one within `txn`, returning the new
    /// value.
    fn raise_revision(&self, txn: &Txn<'d>) -> Result<u64> {
        let current = txn
            .get_for_update_cf(self.revision, PUSH_REVISION_KEY, EXCLUSIVE)
            .context("cannot read indicator push revision")?
            .map_or(Ok(0), |value| u64_of(&value))?;
        let next = current
            .checked_add(1)
            .context("indicator push revision overflows")?;
        txn.put_cf(self.revision, PUSH_REVISION_KEY, next.to_be_bytes())
            .context("cannot write indicator push revision")?;
        Ok(next)
    }

    /// Allocates a version id within `txn`.
    fn next_version_id(&self, txn: &Txn<'d>) -> Result<u64> {
        let last = txn
            .get_for_update_cf(self.meta, tables::INDICATOR_VERSION_ID_COUNTER, EXCLUSIVE)
            .context("cannot read indicator list version id counter")?
            .map_or(Ok(0), |value| u64_of(&value))?;
        let id = last
            .checked_add(1)
            .context("indicator list version ids are exhausted")?;
        txn.put_cf(
            self.meta,
            tables::INDICATOR_VERSION_ID_COUNTER,
            id.to_be_bytes(),
        )
        .context("cannot write indicator list version id counter")?;
        Ok(id)
    }

    fn get_list(&self, list_id: &str) -> Result<Option<ListRow>> {
        self.db
            .get_cf(self.lists, list_id.as_bytes())
            .context("cannot read indicator list")?
            .map(|value| deserialize(&value))
            .transpose()
    }

    fn get_version(&self, id: u64) -> Result<Option<IndicatorListVersion>> {
        self.db
            .get_cf(self.versions, id.to_be_bytes())
            .context("cannot read indicator list version")?
            .map(|value| deserialize(&value))
            .transpose()
    }

    fn get_bytes(&self, cf: &ColumnFamily, id: u64, what: &str) -> Result<Option<Vec<u8>>> {
        self.db
            .get_cf(cf, id.to_be_bytes())
            .with_context(|| format!("cannot read indicator list {what}"))
    }
}

/// Returns the first of a list's versions in the four roles whose original
/// digest and definition revision are those given, reading each version
/// with `read`.
fn find_retained(
    list: &IndicatorList,
    original_sha256: &[u8; 32],
    definition_revision: u64,
    mut read: impl FnMut(u64) -> Result<Option<IndicatorListVersion>>,
) -> Result<Option<IndicatorListVersion>> {
    for id in list.fields.role_versions() {
        let Some(version) = read(id)? else {
            continue;
        };
        if version.original_sha256 == *original_sha256
            && version.definition_revision == definition_revision
        {
            return Ok(Some(version));
        }
    }
    Ok(None)
}

/// A change of one indicator list, made within one transaction by
/// [`Store::update_indicator_list`].
///
/// Its operations take effect when the change is committed. Reads through
/// it see the change's own writes.
pub struct IndicatorListEditor<'e, 'd> {
    f: &'e Families<'d>,
    txn: &'e Txn<'d>,
    row: ListRow,
    raise: bool,
}

impl IndicatorListEditor<'_, '_> {
    /// Returns the list as changed so far.
    #[must_use]
    pub fn list(&self) -> &IndicatorList {
        &self.row.list
    }

    /// Returns the list's changeable fields.
    ///
    /// Only these can be changed this way: the list id and the versions
    /// still being parsed or failed last, and its manual revision, stay the
    /// store's to keep. Replacing the fields with those of an earlier read
    /// or of another list leaves them intact.
    ///
    /// When the change ends, each of the four role fields must name a
    /// version of this list that is neither `Parsing` nor `Failed`, and each
    /// definition revision field a definition of this list.
    pub fn list_mut(&mut self) -> &mut IndicatorListFields {
        &mut self.row.list.fields
    }

    /// Records the writer's manual revision in this change's transaction.
    ///
    /// Accepts the first revision, including 0, and any higher revision. An
    /// equal revision changes nothing. No version is required, and the push
    /// revision is not raised. Reads through [`Self::list`] see the revision
    /// immediately; it is committed with the rest of the change or not at all.
    ///
    /// # Errors
    ///
    /// Returns [`IndicatorListError::StaleManualRevision`] inside the error
    /// with the recorded revision if `revision` is lower. Returning this
    /// error from the change drops all its edits. Also returns an error if
    /// writing the revision for this list fails.
    pub fn record_manual_revision(&mut self, revision: u64) -> Result<()> {
        if let Some(recorded_revision) = self.row.list.manual_revision {
            if revision < recorded_revision {
                return Err(IndicatorListError::StaleManualRevision { recorded_revision }.into());
            }
            if revision == recorded_revision {
                return Ok(());
            }
        }
        self.txn
            .put_cf(
                self.f.manual_revisions,
                self.row.list.id.as_bytes(),
                revision.to_be_bytes(),
            )
            .with_context(|| {
                format!(
                    "writing manual revision of indicator list {:?}",
                    self.row.list.id
                )
            })?;
        self.row.list.manual_revision = Some(revision);
        Ok(())
    }

    /// Raises the push revision by one when the change is committed.
    pub fn raise_push_revision(&mut self) {
        self.raise = true;
    }

    /// Returns a definition of the list, or `None` if it has none of the
    /// revision.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn definition(&self, revision: u64) -> Result<Option<Vec<u8>>> {
        self.txn
            .get_for_update_cf(
                self.f.definitions,
                definition_key(&self.row.list.id, revision)?,
                EXCLUSIVE,
            )
            .context("cannot read indicator list definition")
    }

    /// Stores a new definition as the list's current one and returns its
    /// revision, one above the last revision the list ever had.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails or revisions are
    /// exhausted.
    pub fn add_definition(&mut self, definition: &[u8]) -> Result<u64> {
        let revision = self
            .row
            .last_definition_revision
            .checked_add(1)
            .context("indicator list definition revisions are exhausted")?;
        self.txn
            .put_cf(
                self.f.definitions,
                definition_key(&self.row.list.id, revision)?,
                definition,
            )
            .context("cannot write indicator list definition")?;
        self.row.last_definition_revision = revision;
        self.row.list.fields.current_definition_revision = revision;
        Ok(revision)
    }

    /// Returns the record of a version of this list, or `None` if the list
    /// has no version of the id.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails or the stored
    /// record cannot be decoded.
    pub fn version(&self, version_id: u64) -> Result<Option<IndicatorListVersion>> {
        if !self.row.versions.contains(&version_id) {
            return Ok(None);
        }
        self.f.version_in_txn(self.txn, version_id)
    }

    /// Returns the first of the list's versions in the four roles, in the
    /// order applied, pending, previous and rejected, whose original digest
    /// and definition revision are those given. `Parsing` and `Failed`
    /// versions are never returned.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails or a stored record
    /// cannot be decoded.
    pub fn find_version(
        &self,
        original_sha256: &[u8; 32],
        definition_revision: u64,
    ) -> Result<Option<IndicatorListVersion>> {
        find_retained(&self.row.list, original_sha256, definition_revision, |id| {
            self.version(id)
        })
    }

    /// Stores a received version as `Parsing`, with its original, and
    /// returns its new id.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails. Returns an
    /// [`IndicatorListError`] inside the error if the list has no
    /// definition of the revision or the received address carries
    /// credentials.
    pub fn insert_version(&mut self, new: &NewIndicatorListVersion<'_>) -> Result<u64> {
        if new.received_address.is_some_and(has_credentials) {
            return Err(IndicatorListError::CredentialsInAddress.into());
        }
        if !self
            .f
            .has_definition(self.txn, &self.row.list.id, new.definition_revision)?
        {
            return Err(IndicatorListError::UnknownDefinition {
                list_id: self.row.list.id.clone(),
                revision: new.definition_revision,
            }
            .into());
        }
        let id = self.f.next_version_id(self.txn)?;
        let version = IndicatorListVersion {
            id,
            list_id: self.row.list.id.clone(),
            version_time: new.version_time,
            origin: new.origin,
            received_address: new.received_address.map(ToOwned::to_owned),
            original_sha256: new.original_sha256,
            definition_revision: new.definition_revision,
            rulec_version: None,
            summary: None,
            state: IndicatorVersionState::Parsing,
            failure_reason: None,
        };
        self.f.put_version(self.txn, &version)?;
        self.txn
            .put_cf(self.f.archives, id.to_be_bytes(), new.original)
            .context("cannot write indicator list archive")?;
        self.row.versions.insert(id);
        self.row.list.parsing_versions.push(id);
        Ok(id)
    }

    /// Reads a version of this list, refusing one of another list, an
    /// unknown id, or a state not in `allowed`.
    fn version_in(
        &self,
        version_id: u64,
        allowed: &[IndicatorVersionState],
    ) -> Result<IndicatorListVersion> {
        let version = self
            .f
            .version_in_txn(self.txn, version_id)?
            .ok_or(IndicatorListError::UnknownVersion { version_id })?;
        if !self.row.versions.contains(&version_id) {
            return Err(IndicatorListError::VersionOfAnotherList { version_id }.into());
        }
        if !allowed.contains(&version.state) {
            return Err(IndicatorListError::InvalidState {
                version_id,
                state: version.state,
            }
            .into());
        }
        Ok(version)
    }

    fn store_parse(
        &self,
        mut version: IndicatorListVersion,
        result: &IndicatorParseResult<'_>,
    ) -> Result<IndicatorListVersion> {
        version.rulec_version = Some(result.rulec_version.to_owned());
        version.summary = Some(result.summary.to_vec());
        self.txn
            .put_cf(self.f.sets, version.id.to_be_bytes(), result.bundle)
            .context("cannot write indicator list set")?;
        Ok(version)
    }

    /// Records the successful parse of a `Parsing` version: it keeps its
    /// original and gains the rulec version, summary and bundle.
    ///
    /// The version must take one of the four roles before the change ends;
    /// otherwise it is deleted with its bytes when the change is committed.
    /// Until then it reads as `PendingApproval`.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails, or with an
    /// [`IndicatorListError`] inside if the version does not exist, belongs
    /// to another list or is not `Parsing`.
    pub fn complete_parse(
        &mut self,
        version_id: u64,
        result: &IndicatorParseResult<'_>,
    ) -> Result<()> {
        let version = self.version_in(version_id, &[IndicatorVersionState::Parsing])?;
        let mut version = self.store_parse(version, result)?;
        version.state = IndicatorVersionState::PendingApproval;
        self.f.put_version(self.txn, &version)?;
        self.row
            .list
            .parsing_versions
            .retain(|id| *id != version_id);
        Ok(())
    }

    /// Replaces the rulec version, summary and bundle of a version in one of
    /// the four roles with those of a new parse of its original under its
    /// own definition revision; its id, role and state are kept.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails, or with an
    /// [`IndicatorListError`] inside if the version does not exist, belongs
    /// to another list or is `Parsing` or `Failed`.
    pub fn complete_reparse(
        &mut self,
        version_id: u64,
        result: &IndicatorParseResult<'_>,
    ) -> Result<()> {
        let version = self.version_in(
            version_id,
            &[
                IndicatorVersionState::PendingApproval,
                IndicatorVersionState::Applied,
                IndicatorVersionState::Previous,
                IndicatorVersionState::Rejected,
            ],
        )?;
        let version = self.store_parse(version, result)?;
        self.f.put_version(self.txn, &version)
    }

    /// Records the failed parse of a `Parsing` version: it becomes `Failed`
    /// with `reason` and loses its original, and the list's earlier
    /// `Failed` version, if any, is deleted.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails, or with an
    /// [`IndicatorListError`] inside if the version does not exist, belongs
    /// to another list or is not `Parsing`.
    pub fn fail_parse(&mut self, version_id: u64, reason: &str) -> Result<()> {
        let mut version = self.version_in(version_id, &[IndicatorVersionState::Parsing])?;
        if let Some(earlier) = self.row.list.failed_version.replace(version_id)
            && earlier != version_id
        {
            self.f.delete_version(self.txn, earlier)?;
            self.row.versions.remove(&earlier);
        }
        self.row
            .list
            .parsing_versions
            .retain(|id| *id != version_id);
        version.state = IndicatorVersionState::Failed;
        version.failure_reason = Some(reason.to_owned());
        self.f.delete_bytes(self.txn, version_id)?;
        self.f.put_version(self.txn, &version)
    }

    /// Checks the list, brings the states of its role versions in line
    /// with their roles, deletes every version and definition it no longer
    /// keeps, writes it, and raises the push revision if asked to.
    fn finish(mut self) -> Result<Option<u64>> {
        let f = self.f;
        let txn = self.txn;
        let list = &self.row.list;
        let fields = &list.fields;
        if !INDICATOR_MODELS.contains(&fields.model) {
            return Err(IndicatorListError::NotAnIndicatorModel {
                model: fields.model,
            }
            .into());
        }
        for revision in [
            Some(fields.current_definition_revision),
            fields.approved_definition_revision,
        ]
        .into_iter()
        .flatten()
        {
            if !f.has_definition(txn, &list.id, revision)? {
                return Err(IndicatorListError::UnknownDefinition {
                    list_id: list.id.clone(),
                    revision,
                }
                .into());
            }
        }

        let mut kept_definitions: BTreeSet<u64> = [
            Some(fields.current_definition_revision),
            fields.approved_definition_revision,
        ]
        .into_iter()
        .flatten()
        .collect();
        let roles = fields.role_versions();
        for &id in &roles {
            let mut version = self.version_in(
                id,
                &[
                    IndicatorVersionState::PendingApproval,
                    IndicatorVersionState::Applied,
                    IndicatorVersionState::Previous,
                    IndicatorVersionState::Rejected,
                ],
            )?;
            kept_definitions.insert(version.definition_revision);
            let state = fields
                .role_state(id)
                .expect("a version of `role_versions` has a role");
            if version.state != state {
                version.state = state;
                f.put_version(txn, &version)?;
            }
        }

        let kept: BTreeSet<u64> = roles
            .iter()
            .chain(&list.parsing_versions)
            .chain(&list.failed_version)
            .copied()
            .collect();
        for &id in self.row.versions.difference(&kept) {
            f.delete_version(txn, id)?;
        }
        for &id in list.parsing_versions.iter().chain(&list.failed_version) {
            let version = f
                .version_in_txn(txn, id)?
                .with_context(|| format!("indicator list version {id} is missing"))?;
            kept_definitions.insert(version.definition_revision);
        }
        self.row.versions = kept;

        for key in f.definition_keys(txn, &self.row.list.id)? {
            let (_, revision) = definition_of(&key)?;
            if !kept_definitions.contains(&revision) {
                txn.delete_cf(f.definitions, &key)
                    .context("cannot delete indicator list definition")?;
            }
        }

        txn.put_cf(f.lists, self.row.list.id.as_bytes(), serialize(&self.row)?)
            .context("cannot write indicator list")?;
        if self.raise {
            f.raise_revision(txn).map(Some)
        } else {
            Ok(None)
        }
    }
}

impl Store {
    fn indicator_families(&self) -> Families<'_> {
        Families::open(self.states.db())
    }

    /// Stores a new indicator list with its first definition as revision 1
    /// and no versions or manual revision.
    ///
    /// # Errors
    ///
    /// Returns an error, and stores nothing, if the database operation
    /// fails. Returns an [`IndicatorListError`] inside the error, and stores
    /// nothing, if a list with the id exists or the model does not use
    /// indicator lists.
    pub fn insert_indicator_list(&self, new: &NewIndicatorList<'_>) -> Result<()> {
        if !INDICATOR_MODELS.contains(&new.model) {
            return Err(IndicatorListError::NotAnIndicatorModel { model: new.model }.into());
        }
        let f = self.indicator_families();
        f.run("store an indicator list", |txn| {
            if f.list_for_update(txn, new.id)?.is_some() {
                return Err(IndicatorListError::AlreadyExists {
                    list_id: new.id.to_owned(),
                }
                .into());
            }
            let row = ListRow {
                list: IndicatorList {
                    id: new.id.to_owned(),
                    fields: IndicatorListFields {
                        name: new.name.to_owned(),
                        model: new.model,
                        score: new.score,
                        current_definition_revision: 1,
                        approved_definition_revision: new.definition_approved.then_some(1),
                        prefilled: new.prefilled,
                        state: new.state,
                        auto_apply_paused: new.auto_apply_paused,
                        applied_version: None,
                        previous_version: None,
                        pending_version: None,
                        rejected_version: None,
                        first_rejection_at: None,
                    },
                    parsing_versions: Vec::new(),
                    failed_version: None,
                    manual_revision: None,
                },
                versions: BTreeSet::new(),
                last_definition_revision: 1,
            };
            // A list removed earlier leaves no definition behind, so this
            // never meets one of another list of the id.
            txn.put_cf(f.definitions, definition_key(new.id, 1)?, new.definition)
                .context("cannot write indicator list definition")?;
            txn.put_cf(f.lists, new.id.as_bytes(), serialize(&row)?)
                .context("cannot write indicator list")
        })
    }

    /// Changes an indicator list in one transaction: `edit` reads and
    /// changes the list through an [`IndicatorListEditor`], and the change
    /// is committed when it returns `Ok`.
    ///
    /// On commit the role versions take the states of their roles, every
    /// version the list no longer keeps is deleted with its bytes — every
    /// version that is in none of the four roles, not `Parsing` and not the
    /// most recent `Failed` one — and so is every definition that is not
    /// the current or approved one or the definition of a version kept.
    /// The push revision is raised if `edit` asked for it.
    ///
    /// Returns what `edit` returned and the new push revision, if raised.
    /// `edit` runs again when the commit conflicts with a concurrent change,
    /// so it must have no side effects beyond the editor.
    ///
    /// # Errors
    ///
    /// Returns an error, and changes nothing, if `edit` returns one or the
    /// database operation fails. Returns an [`IndicatorListError`] inside
    /// the error, and changes nothing, if no list has the id, or when the
    /// change ends a role names a version that is not this list's, is
    /// unknown, or is `Parsing` or `Failed`, a definition revision field
    /// names no definition of the list, or the model does not use
    /// indicator lists.
    pub fn update_indicator_list<T>(
        &self,
        list_id: &str,
        mut edit: impl FnMut(&mut IndicatorListEditor<'_, '_>) -> Result<T>,
    ) -> Result<(T, Option<u64>)> {
        let f = self.indicator_families();
        f.run("change an indicator list", |txn| {
            let row = f.list_for_update(txn, list_id)?.ok_or_else(|| {
                IndicatorListError::UnknownList {
                    list_id: list_id.to_owned(),
                }
            })?;
            let mut editor = IndicatorListEditor {
                f: &f,
                txn,
                row,
                raise: false,
            };
            let value = edit(&mut editor)?;
            let revision = editor.finish()?;
            Ok((value, revision))
        })
    }

    /// Turns a signature source on or off and changes an indicator list
    /// coupled to it, raising both the signature and the indicator push
    /// revisions, all in one transaction.
    ///
    /// The source's flag alone decides whether anything changes: if it
    /// already is `enabled`, `edit` is not run, nothing changes, no
    /// revision is raised, and `None` is returned. Otherwise the flag is
    /// set, the signature push revision is raised, which runs the
    /// configured [`SignatureSnapshotValidator`], `edit` changes the list
    /// as it would through [`Store::update_indicator_list`], and the
    /// indicator push revision is raised exactly once, whether or not
    /// `edit` asked for it. The source's versions are left as they are, but
    /// enabling removes the conversion attempts and the given-up mark of the
    /// applied one.
    /// Changing a Sigma source with an applied version also raises the
    /// endpoint target revision in the same transaction.
    ///
    /// Returns what `edit` returned with both new push revisions. `edit`
    /// runs again when the commit conflicts with a concurrent change, so
    /// it must have no side effects beyond the editor.
    ///
    /// [`SignatureSnapshotValidator`]: crate::SignatureSnapshotValidator
    ///
    /// # Errors
    ///
    /// Returns an error, and changes neither the flag, the list nor any
    /// revision, if `edit` returns one, the database operation fails, a
    /// revision would overflow, or the validator rejects the proposal, in
    /// which case the error contains a
    /// [`SignatureSnapshotRejection`](crate::SignatureSnapshotRejection).
    /// Returns an [`IndicatorListError`] inside the error, and changes
    /// nothing, for every refusal [`Store::update_indicator_list`] makes,
    /// including when no list has the id.
    pub fn set_signature_source_enabled_with_indicator_list<T>(
        &self,
        source: SignatureSource,
        enabled: bool,
        list_id: &str,
        mut edit: impl FnMut(&mut IndicatorListEditor<'_, '_>) -> Result<T>,
    ) -> Result<Option<SignatureSourceListChange<T>>> {
        let f = self.indicator_families();
        f.run(
            "change a signature source's enabled flag and its indicator list",
            |txn| {
                if !self.set_signature_source_enabled_in(txn, source, enabled)? {
                    return Ok(None);
                }
                #[cfg(test)]
                tests::fail_at(tests::CoupledStep::Flag)?;
                let signature_push_revision = self.raise_signature_push_revision_in(txn)?;
                #[cfg(test)]
                tests::fail_at(tests::CoupledStep::SignatureRevision)?;
                let row = f.list_for_update(txn, list_id)?.ok_or_else(|| {
                    IndicatorListError::UnknownList {
                        list_id: list_id.to_owned(),
                    }
                })?;
                let mut editor = IndicatorListEditor {
                    f: &f,
                    txn,
                    row,
                    raise: false,
                };
                let value = edit(&mut editor)?;
                // Raised here rather than by `finish`, so it rises exactly
                // once whether or not `edit` asked for it.
                editor.raise = false;
                editor.finish()?;
                let indicator_push_revision = f.raise_revision(txn)?;
                #[cfg(test)]
                tests::fail_at(tests::CoupledStep::IndicatorRevision)?;
                Ok(Some(SignatureSourceListChange {
                    value,
                    signature_push_revision,
                    indicator_push_revision,
                }))
            },
        )
    }

    /// Removes an indicator list with its manual revision and every version,
    /// original, bundle and definition, raising the push revision if
    /// `raise_push_revision` is set, and returns the new push revision, if raised.
    ///
    /// Version ids of the removed versions are never reused.
    ///
    /// # Errors
    ///
    /// Returns an error, and changes nothing, if the database operation
    /// fails, or with an [`IndicatorListError`] inside if no list has the
    /// id.
    pub fn remove_indicator_list(
        &self,
        list_id: &str,
        raise_push_revision: bool,
    ) -> Result<Option<u64>> {
        let f = self.indicator_families();
        f.run("remove an indicator list", |txn| {
            let row = f.list_for_update(txn, list_id)?.ok_or_else(|| {
                IndicatorListError::UnknownList {
                    list_id: list_id.to_owned(),
                }
            })?;
            for &id in &row.versions {
                f.delete_version(txn, id)?;
            }
            for key in f.definition_keys(txn, list_id)? {
                txn.delete_cf(f.definitions, &key)
                    .context("cannot delete indicator list definition")?;
            }
            txn.delete_cf(f.manual_revisions, list_id.as_bytes())
                .with_context(|| {
                    format!("removing manual revision of indicator list {list_id:?}")
                })?;
            txn.delete_cf(f.lists, list_id.as_bytes())
                .context("cannot delete indicator list")?;
            if raise_push_revision {
                f.raise_revision(txn).map(Some)
            } else {
                Ok(None)
            }
        })
    }

    /// Raises the indicator push revision by one and returns the new value.
    ///
    /// # Errors
    ///
    /// Returns an error, and changes nothing, if the database operation
    /// fails or the revision would overflow.
    pub fn raise_indicator_push_revision(&self) -> Result<u64> {
        let f = self.indicator_families();
        f.run("raise the indicator push revision", |txn| {
            f.raise_revision(txn)
        })
    }

    /// Returns the push revision of the indicator lists; 0 before any
    /// operation raised it.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails or the stored value
    /// cannot be decoded.
    pub fn indicator_push_revision(&self) -> Result<u64> {
        let f = self.indicator_families();
        f.db.get_cf(f.revision, PUSH_REVISION_KEY)
            .context("cannot read indicator push revision")?
            .map_or(Ok(0), |value| u64_of(&value))
    }

    /// Returns an indicator list, or `None` if no list has the id.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails or the stored
    /// record cannot be decoded.
    pub fn indicator_list(&self, list_id: &str) -> Result<Option<IndicatorList>> {
        let f = self.indicator_families();
        let snapshot = f.db.snapshot();
        let Some(value) = snapshot
            .get_cf(f.lists, list_id.as_bytes())
            .with_context(|| format!("reading indicator list {list_id:?}"))?
        else {
            return Ok(None);
        };
        let mut row: ListRow = deserialize(&value)?;
        row.list.manual_revision = snapshot
            .get_cf(f.manual_revisions, list_id.as_bytes())
            .with_context(|| format!("reading manual revision of indicator list {list_id:?}"))?
            .map(|value| u64_of(&value))
            .transpose()?;
        Ok(Some(row.list))
    }

    /// Returns every indicator list, ordered by the bytes of its id.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails or a stored record
    /// cannot be decoded.
    pub fn indicator_lists(&self) -> Result<Vec<IndicatorList>> {
        let f = self.indicator_families();
        let snapshot = f.db.snapshot();
        snapshot
            .iterator_cf(f.lists, IteratorMode::Start)
            .map(|entry| {
                let (key, value) = entry.context("cannot read indicator lists")?;
                let mut row: ListRow = deserialize(&value)?;
                row.list.manual_revision = snapshot
                    .get_cf(f.manual_revisions, &key)
                    .with_context(|| {
                        format!(
                            "reading manual revision of indicator list {:?}",
                            row.list.id
                        )
                    })?
                    .map(|value| u64_of(&value))
                    .transpose()?;
                Ok(row.list)
            })
            .collect()
    }

    /// Returns a definition of an indicator list, or `None` if the list has
    /// none of the revision.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn indicator_list_definition(
        &self,
        list_id: &str,
        revision: u64,
    ) -> Result<Option<Vec<u8>>> {
        let f = self.indicator_families();
        f.db.get_cf(f.definitions, definition_key(list_id, revision)?)
            .context("cannot read indicator list definition")
    }

    /// Returns every stored definition of an indicator list with its
    /// revision, ordered by revision.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails or a stored key
    /// cannot be decoded.
    pub fn indicator_list_definitions(&self, list_id: &str) -> Result<Vec<(u64, Vec<u8>)>> {
        let f = self.indicator_families();
        let prefix = definition_prefix(list_id)?;
        let mut definitions = Vec::new();
        for entry in f.db.iterator_cf(
            f.definitions,
            IteratorMode::From(&prefix, Direction::Forward),
        ) {
            let (key, value) = entry.context("cannot read indicator list definitions")?;
            if !key.starts_with(&prefix) {
                break;
            }
            let (_, revision) = definition_of(&key)?;
            definitions.push((revision, value.into_vec()));
        }
        Ok(definitions)
    }

    /// Returns the record of an indicator list version, without its
    /// original and bundle, or `None` if no version has the id.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails or the stored
    /// record cannot be decoded.
    pub fn indicator_list_version(&self, version_id: u64) -> Result<Option<IndicatorListVersion>> {
        self.indicator_families().get_version(version_id)
    }

    /// Returns the record of every stored version of an indicator list,
    /// ordered by id; none if no list has the id.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails, a stored record
    /// cannot be decoded, or a version the list names is missing.
    pub fn indicator_list_versions(&self, list_id: &str) -> Result<Vec<IndicatorListVersion>> {
        let f = self.indicator_families();
        let Some(row) = f.get_list(list_id)? else {
            return Ok(Vec::new());
        };
        row.versions
            .iter()
            .map(|&id| {
                f.get_version(id)?
                    .with_context(|| format!("indicator list version {id} is missing"))
            })
            .collect()
    }

    /// Returns the original bytes of an indicator list version, or `None`
    /// if it has none: it does not exist or is `Failed`.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn indicator_list_archive(&self, version_id: u64) -> Result<Option<Vec<u8>>> {
        let f = self.indicator_families();
        f.get_bytes(f.archives, version_id, "archive")
    }

    /// Returns the serialized indicator bundle of an indicator list version,
    /// or `None` if it has none: it does not exist, is `Parsing` or is
    /// `Failed`.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn indicator_list_bundle(&self, version_id: u64) -> Result<Option<Vec<u8>>> {
        let f = self.indicator_families();
        f.get_bytes(f.sets, version_id, "set")
    }

    /// Returns the first of an indicator list's versions in the four roles,
    /// in the order applied, pending, previous and rejected, whose original
    /// digest and definition revision are those given, or `None` if there
    /// is none or no list has the id. `Parsing` and `Failed` versions are
    /// never returned.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails or a stored record
    /// cannot be decoded.
    pub fn find_indicator_list_version(
        &self,
        list_id: &str,
        original_sha256: &[u8; 32],
        definition_revision: u64,
    ) -> Result<Option<IndicatorListVersion>> {
        let f = self.indicator_families();
        let Some(row) = f.get_list(list_id)? else {
            return Ok(None);
        };
        find_retained(&row.list, original_sha256, definition_revision, |id| {
            f.get_version(id)
        })
    }
}
