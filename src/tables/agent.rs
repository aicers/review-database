//! The agent table.

use std::mem::size_of;

use anyhow::{Context, Result, bail};
use num_derive::{FromPrimitive, ToPrimitive};
use rocksdb::OptimisticTransactionDB;
use serde::{Deserialize, Serialize};
use strum_macros::EnumString;

use super::{AgentConfig, AgentStatus, ConfigRevisions, CustomerOf, Lifecycle, WrittenAgent};
use crate::{
    EXCLUSIVE, EntryError, Map, Table, UniqueKey, collections::OLD_VALUE_MISMATCH,
    tables::Value as ValueTrait, types::FromKeyValue,
};

#[derive(
    Serialize,
    Deserialize,
    Debug,
    Clone,
    Copy,
    Eq,
    PartialEq,
    Ord,
    PartialOrd,
    EnumString,
    FromPrimitive,
    ToPrimitive,
)]
#[repr(u32)]
#[strum(serialize_all = "snake_case")]
pub enum AgentKind {
    Unsupervised = 1,
    Sensor = 2,
    SemiSupervised = 3,
    TimeSeriesGenerator = 4,
    LogCollector = 5,
}

impl AgentKind {
    /// Returns the package-id this kind is deployed from, or `None` if no
    /// package deploys it.
    ///
    /// The strings are the canonical package-id registry's literals, which
    /// `aicers/bootler` `core/src/product.rs` is the authority for; each is
    /// paired here with the variant naming the module that package is. A
    /// value changed here without changing it there is a contradiction of
    /// that table, not a local decision.
    ///
    /// The match is exhaustive with no wildcard arm on purpose: a variant
    /// added later fails to compile until someone decides what deploys it.
    #[must_use]
    pub fn package_id(&self) -> Option<&'static str> {
        match self {
            Self::Unsupervised => Some("reconverge"),
            Self::Sensor => Some("piglet"),
            Self::SemiSupervised => Some("hog"),
            Self::TimeSeriesGenerator => Some("crusher"),
            Self::LogCollector => Some("reproduce"),
        }
    }
}

/// Returns the hostname a sensor name names, or `None` if `name` is not a
/// sensor name: the [`AgentKind::Sensor`] package-id, a dot, then a
/// non-empty hostname.
pub(crate) fn sensor_hostname(name: &str) -> Option<&str> {
    let package_id = AgentKind::Sensor.package_id()?;
    name.strip_prefix(package_id)?
        .strip_prefix('.')
        .filter(|hostname| !hostname.is_empty())
}

/// What a sensor does with the packets it receives.
#[derive(Clone, Copy, Debug, Default, EnumString, Eq, Hash, PartialEq)]
#[strum(serialize_all = "snake_case")]
pub enum SensorRole {
    /// It makes traffic records and stores no packets.
    Collector,
    /// It makes traffic records and stores packets.
    #[default]
    Integrated,
    /// It stores packets and makes no traffic records.
    Storage,
}

/// Returns the role of `agent`, a sensor agent.
///
/// The role is the value of the top-level key `role` of the agent's applied
/// configuration, [`Agent::config`]: `collector`, `integrated` or `storage`,
/// compared exactly. The draft is never read. Without an applied
/// configuration, without the key, or with any other value, the role is
/// [`SensorRole::Integrated`].
///
/// The kind of the agent is not checked. Only an [`AgentKind::Sensor`] agent
/// has a role, so the answer means nothing for another one.
#[must_use]
pub fn sensor_role(agent: &Agent) -> SensorRole {
    /// The top-level key of a sensor's configuration that holds its role.
    const ROLE_KEY: &str = "role";

    agent
        .config
        .as_ref()
        .and_then(|config| config.as_ref().parse::<toml::Table>().ok())
        .and_then(|table| table.get(ROLE_KEY)?.as_str()?.parse().ok())
        .unwrap_or_default()
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Agent {
    pub node_id: u32,
    pub key: String,
    pub kind: AgentKind,
    pub status: AgentStatus,
    pub config: Option<AgentConfig>,
    pub draft: Option<AgentConfig>,
    /// The version of the build installed on the host, as the host reports it.
    ///
    /// An opaque display label, not required to be semver. Build identity is
    /// `(installed_version, installed_commit)`; the version alone does not
    /// identify a build.
    pub installed_version: Option<String>,
    /// The commit of the build installed on the host, as the host reports it.
    pub installed_commit: Option<String>,
    /// The install and run state of the build on the host.
    pub lifecycle: Lifecycle,
    /// The addresses this instance actually bound, as `(config key, host:port)`
    /// pairs reported by the host.
    ///
    /// Agents dial out on an ephemeral port and bind no service address, so this
    /// stays empty for them; it is `ExternalService` that carries entries. It is
    /// observed state and is never derived from `config` or `draft`.
    pub bound_addrs: Vec<(String, String)>,
    /// The instance number this row is, or `None` for a record with no
    /// instance dimension.
    ///
    /// It is the number [`InstanceAllocation`](crate::InstanceAllocation) holds
    /// for the instance this row was created for, never a value parsed out of
    /// `key`, which has no documented format. A core component's class has no
    /// instance dimension, so a row for one carries `None`, on the same terms
    /// as [`OperationAttempt::instance`](crate::OperationAttempt::instance);
    /// so does a row written before any number was recorded.
    ///
    /// Like the install-state fields beside it, this is observed state: it is
    /// written when the row is created for an allocated instance, and a
    /// configuration edit never changes it.
    pub instance: Option<u32>,
    /// Whether the operator has this Sensor run as root.
    ///
    /// This is the applied switch, and it is `false` by default.
    pub run_as_root: bool,
    /// An unapplied change to [`run_as_root`](Self::run_as_root), on the same
    /// terms as `draft` is to `config`.
    ///
    /// `None` means no change is pending. Applying the node copies `Some(v)`
    /// into `run_as_root` and clears this to `None`; that copy is the caller's,
    /// and this crate only stores the field. `Some(false)` while `run_as_root`
    /// is `false` is a legal no-op draft, which nothing here normalizes.
    pub run_as_root_draft: Option<bool>,
    /// The privilege profile the host last confirmed applied, as its serialized
    /// name.
    ///
    /// It is `None` for an agent whose package declares no profiles and for one
    /// never confirmed. Like `installed_version`, this is observed state, and a
    /// configuration edit never changes it.
    pub privilege_profile: Option<String>,
}

impl Agent {
    /// Creates a newly registered agent, with no build installed yet.
    ///
    /// `installed_version`, `installed_commit`, `lifecycle` and `bound_addrs`
    /// describe what a host reports, and registration precedes any report, so
    /// they start empty and [`Lifecycle::NotInstalled`] respectively. Install
    /// state is written afterwards by assigning to the fields of a record read
    /// back from the database, and `instance` on the same terms: it starts
    /// `None` and is set by whoever creates the row for an allocated instance.
    /// The Sensor runs as its product account until the operator says otherwise
    /// and no privilege profile has been confirmed, so `run_as_root` starts
    /// `false` and `run_as_root_draft` and `privilege_profile` start `None`.
    ///
    /// # Errors
    ///
    /// Returns an error if `config` fails to be `validate`-ed.
    pub fn new(
        node_id: u32,
        key: String,
        kind: AgentKind,
        status: AgentStatus,
        config: Option<String>,
        draft: Option<String>,
    ) -> Result<Self> {
        let config = config.map(TryInto::try_into).transpose()?;
        let draft = draft.map(TryInto::try_into).transpose()?;
        Ok(Self {
            node_id,
            key,
            kind,
            status,
            config,
            draft,
            installed_version: None,
            installed_commit: None,
            lifecycle: Lifecycle::NotInstalled,
            bound_addrs: Vec::new(),
            instance: None,
            run_as_root: false,
            run_as_root_draft: None,
            privilege_profile: None,
        })
    }
}

impl FromKeyValue for Agent {
    fn from_key_value(key: &[u8], value: &[u8]) -> Result<Self> {
        anyhow::ensure!(key.len() >= 4, "invalid Agent key length: {}", key.len());
        let value: Value = super::deserialize(value)?;

        let (node_id, key) = key.split_at(size_of::<u32>());
        let mut buf = [0; size_of::<u32>()];
        buf.copy_from_slice(node_id);
        let node_id = u32::from_be_bytes(buf);
        let key = std::str::from_utf8(key)?.to_string();

        Ok(Self {
            node_id,
            key,
            kind: value.kind,
            status: value.status,
            config: value.config,
            draft: value.draft,
            installed_version: value.installed_version,
            installed_commit: value.installed_commit,
            lifecycle: Lifecycle::from_stored_index(value.lifecycle),
            bound_addrs: value.bound_addrs,
            instance: value.instance,
            run_as_root: value.run_as_root,
            run_as_root_draft: value.run_as_root_draft,
            privilege_profile: value.privilege_profile,
        })
    }
}

impl UniqueKey for Agent {
    type AsBytes<'a> = Vec<u8>;

    fn unique_key(&self) -> Vec<u8> {
        let mut buf = self.node_id.to_be_bytes().to_vec();
        buf.extend(self.key.as_bytes());
        buf
    }
}

impl ValueTrait for Agent {
    type AsBytes<'a> = Vec<u8>;

    fn value(&self) -> Vec<u8> {
        let value = Value {
            kind: self.kind,
            status: self.status,
            config: self.config.clone(),
            draft: self.draft.clone(),
            installed_version: self.installed_version.clone(),
            installed_commit: self.installed_commit.clone(),
            lifecycle: self.lifecycle.to_stored_index(),
            bound_addrs: self.bound_addrs.clone(),
            instance: self.instance,
            run_as_root: self.run_as_root,
            run_as_root_draft: self.run_as_root_draft,
            privilege_profile: self.privilege_profile.clone(),
        };
        super::serialize(&value).expect("serializable")
    }
}

/// The persisted form of an [`Agent`].
///
/// `lifecycle` is the [`Lifecycle`] variant index rather than the enum itself:
/// a derived enum field fails the whole row when it meets a variant index this
/// build does not know, whereas a `u8` reads back and resolves to
/// [`Lifecycle::Unknown`]. The bytes are the same either way.
#[derive(Serialize, Deserialize)]
struct Value {
    kind: AgentKind,
    status: AgentStatus,
    config: Option<AgentConfig>,
    draft: Option<AgentConfig>,
    installed_version: Option<String>,
    installed_commit: Option<String>,
    lifecycle: u8,
    bound_addrs: Vec<(String, String)>,
    instance: Option<u32>,
    run_as_root: bool,
    run_as_root_draft: Option<bool>,
    privilege_profile: Option<String>,
}

/// Returns the stored value of `agent` with a lifecycle index this build does
/// not know, which reads as [`Lifecycle::Unknown`].
#[cfg(test)]
pub(crate) fn with_newer_lifecycle(agent: &Agent) -> Vec<u8> {
    use crate::tables::Value as _;

    let value = |lifecycle| {
        let mut agent = agent.clone();
        agent.lifecycle = lifecycle;
        agent.value()
    };
    let (mut newer, other) = (value(Lifecycle::Unknown), value(Lifecycle::NotInstalled));
    // The two differ in the byte of the lifecycle alone.
    let at = newer.iter().zip(&other).position(|(a, b)| a != b);
    *newer.get_mut(at.expect("the lifecycle is stored")).unwrap() = 7;
    newer
}

/// Functions for the agents table.
///
/// Every writer here stores an agent row as the configuration revisions
/// require. A write that gives an engine instance, an agent of kind
/// [`AgentKind::SemiSupervised`] or [`AgentKind::Unsupervised`], a `config`
/// different from the one stored at its key under the same kind stores the
/// output of [`complete_engine_document`](crate::complete_engine_document)
/// for it in [`CompletionMode::Apply`](crate::CompletionMode::Apply), with the
/// clustering model type of each model an Unsupervised Engine document names
/// read, and written back unchanged, within the transaction, and records a
/// new revision, with its history row, in the same transaction when the
/// completed document differs from the stored one. A
/// write that keeps the stored `config` bytes under the same kind runs no
/// completion and records nothing, so it succeeds even over a stored
/// document that would fail completion. A write that leaves the key with no
/// engine document leaves it with no current revision. Agents of other kinds
/// are stored as written.
///
/// A write that gives a Semi-supervised Engine agent a `config` or a `draft`
/// different from the one stored at its key under the same kind reads every
/// time series generation policy the document's `time_series_sources` names
/// for update within the transaction, and writes it back unchanged, so that
/// it and a concurrent delete of the policy conflict whichever commits first.
/// The `draft` itself is stored as written.
///
/// A refused write stages nothing in its transaction, so it changes nothing
/// at either key even when the caller of a `_with_transaction` form commits
/// the transaction with other work.
impl<'d> Table<'d, Agent> {
    /// Opens the agents table in the database.
    ///
    /// Returns `None` if the table does not exist.
    pub(crate) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        Map::open(db, super::AGENTS).map(Table::new)
    }

    #[allow(unused)]
    pub(crate) fn raw(&self) -> &Map<'_> {
        &self.map
    }

    /// Returns an agent with the given `node_id` and `id`.
    ///
    /// # Errors
    ///
    /// Returns an error if the agent does not exist or the database operation fails.
    pub fn get(&self, node_id: u32, id: &str) -> Result<Option<Agent>> {
        let mut key = node_id.to_be_bytes().to_vec();
        key.extend(id.as_bytes());
        let Some(value) = self.map.get(&key)? else {
            return Ok(None);
        };
        Ok(Some(Agent::from_key_value(&key, value.as_ref())?))
    }

    /// Stores an agent, replacing any agent stored under its key.
    ///
    /// An engine document is completed and recorded as the table describes.
    ///
    /// # Errors
    ///
    /// Returns an error, and changes nothing, if the agent gives an engine
    /// document that fails completion; the error carries the
    /// [`DetectionModelsSectionError`](crate::DetectionModelsSectionError).
    /// Returns an error if the database operation fails.
    pub fn put(&self, record: &Agent) -> Result<()> {
        self.commit_retrying("failed to store agent", |txn| {
            self.put_in_transaction(txn, record, CustomerOf::Node)
                .map(drop)
        })
    }

    /// Stores an agent within a transaction, as [`put`](Self::put) does.
    ///
    /// # Errors
    ///
    /// Returns an error, and stages nothing, if the agent gives an engine
    /// document that fails completion; the error carries the
    /// [`DetectionModelsSectionError`](crate::DetectionModelsSectionError).
    /// Returns an error if the database operation fails.
    pub fn put_with_transaction(
        &self,
        record: &Agent,
        txn: &rocksdb::Transaction<OptimisticTransactionDB>,
    ) -> Result<()> {
        self.put_in_transaction(txn, record, CustomerOf::Node)
            .map(drop)
    }

    /// Adds an agent under a key that holds none.
    ///
    /// An engine document is completed and recorded as the table describes.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::Taken`] inside the error, and changes nothing, if
    /// an agent is stored under the key. Returns an error, and changes
    /// nothing, if the agent gives an engine document that fails completion;
    /// the error then carries the
    /// [`DetectionModelsSectionError`](crate::DetectionModelsSectionError).
    /// Returns an error if the database operation fails.
    pub fn insert(&self, record: &Agent) -> Result<()> {
        self.commit_retrying("failed to insert agent", |txn| {
            self.insert_in_transaction(txn, record).map(drop)
        })
    }

    /// Adds an agent within a transaction, as [`insert`](Self::insert) does.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::Taken`] inside the error, and stages nothing, if
    /// an agent is stored under the key. Returns an error, and stages
    /// nothing, if the agent gives an engine document that fails completion;
    /// the error then carries the
    /// [`DetectionModelsSectionError`](crate::DetectionModelsSectionError).
    /// Returns an error if the database operation fails.
    pub fn insert_with_transaction(
        &self,
        record: &Agent,
        txn: &rocksdb::Transaction<OptimisticTransactionDB>,
    ) -> Result<()> {
        self.insert_in_transaction(txn, record).map(drop)
    }

    /// Deletes the agent with given `node_id` and `id`.
    ///
    /// This deletes the row alone. The engine records of an Unsupervised
    /// Engine agent — its document references, detector statuses and stopped
    /// state — stay, and so do its instance's runs, models and training
    /// definitions, still attached to it; the
    /// [`NodeTable`](crate::NodeTable) writers that remove an agent detach
    /// them, and so does
    /// [`Store::detach_engine_instance`](crate::Store::detach_engine_instance)
    /// once the row is gone. The key is left with no current configuration
    /// revision; its revision history stays.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn delete(&self, node_id: u32, id: &str) -> Result<()> {
        let mut key = node_id.to_be_bytes().to_vec();
        key.extend(id.as_bytes());
        self.commit_retrying("failed to delete agent", |txn| {
            self.delete_with_transaction(&key, txn)
        })
    }

    /// Deletes the agent stored under `key` within a transaction, as
    /// [`delete`](Self::delete) does.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn delete_with_transaction(
        &self,
        key: &[u8],
        txn: &rocksdb::Transaction<OptimisticTransactionDB>,
    ) -> Result<()> {
        self.map.delete_with_transaction(key, txn)?;
        self.revisions()?.clear_current_at(txn, key)
    }

    /// Updates the `Agent` in the database.
    ///
    /// An Unsupervised Engine agent's `config` and `draft` are written only
    /// through
    /// [`NodeTable::update_with_engine_documents`](crate::NodeTable::update_with_engine_documents),
    /// which writes the references of those documents in the same
    /// transaction.
    ///
    /// When `old` and `new` have different keys, the update removes the
    /// agent at the old key, which keeps its revision history and has no
    /// current revision afterwards, and writes `new` at the new key as onto
    /// an empty one: an engine document there is completed and gets the new
    /// key's next revision, even when its bytes equal those at the old key.
    ///
    /// # Errors
    ///
    /// Returns an [`EntryError`] inside the error, and changes nothing,
    /// checked in this order: `NotFound` if the old key holds no agent;
    /// `Changed` if it holds one other than `old`; `Taken` if the keys differ
    /// and the new key holds an agent. Returns an error, and changes nothing,
    /// if `new` gives an engine document that fails completion;
    /// the error then carries the
    /// [`DetectionModelsSectionError`](crate::DetectionModelsSectionError).
    /// Returns an error if the serialization fails or the database operation
    /// fails.
    pub fn update(&self, old: &Agent, new: &Agent) -> Result<()> {
        self.commit_retrying("failed to update agent", |txn| {
            self.update_in_transaction(txn, old, new, CustomerOf::Node)
                .map(drop)
        })
    }

    /// Updates the `Agent` within a transaction, as [`update`](Self::update)
    /// does.
    ///
    /// # Errors
    ///
    /// Returns an error, and stages nothing, in the cases
    /// [`update`](Self::update) changes nothing, with the same
    /// [`EntryError`]. Returns an error if somebody else changed the old
    /// agent while the new key was read, which calls for a new transaction as
    /// a conflict at the commit does, or if the database operation fails.
    pub fn update_with_transaction(
        &self,
        old: &Agent,
        new: &Agent,
        txn: &rocksdb::Transaction<OptimisticTransactionDB>,
    ) -> Result<()> {
        self.update_in_transaction(txn, old, new, CustomerOf::Node)
            .map(drop)
    }

    /// Sets the status of the agent stored under `key` and leaves the rest of
    /// it as it is. Returns `false`, and changes nothing, if there is none.
    ///
    /// The caller gives no old agent, so nothing here is an [`EntryError`]:
    /// a concurrent write of the agent is read again.
    ///
    /// # Errors
    ///
    /// Returns an error, and changes nothing, if the stored agent holds
    /// something this build cannot store back as it is, or if the database
    /// operation fails.
    pub(crate) fn set_status(&self, key: &[u8], status: AgentStatus) -> Result<bool> {
        crate::util::retry_on_contention(|| {
            let txn = self.map.db.transaction();
            let Some(stored) = txn
                .get_for_update_cf(self.map.cf, key, EXCLUSIVE)
                .context("cannot read old entry")?
            else {
                return Ok(false);
            };
            let prior = Agent::from_key_value(key, &stored)?;
            if stored != prior.value() {
                bail!(OLD_VALUE_MISMATCH);
            }
            let mut new = prior.clone();
            new.status = status;
            self.stage(&txn, None, Some(&prior), &new, CustomerOf::Node)?;
            #[cfg(test)]
            super::run_hook(super::HookPoint::EntryCommit, self.map.db);
            txn.commit().context("failed to update agent")?;
            Ok(true)
        })
    }

    /// Stores `record` within `txn` as [`put`](Self::put) does, and returns
    /// the row as stored with the revision it issued.
    pub(crate) fn put_in_transaction(
        &self,
        txn: &rocksdb::Transaction<OptimisticTransactionDB>,
        record: &Agent,
        customer: CustomerOf,
    ) -> Result<WrittenAgent> {
        let key = record.unique_key();
        let prior = self.get_for_update(txn, &key)?;
        self.stage(txn, None, prior.as_ref(), record, customer)
    }

    /// Adds `record` within `txn` as [`insert`](Self::insert) does, and
    /// returns the row as stored with the revision it issued.
    fn insert_in_transaction(
        &self,
        txn: &rocksdb::Transaction<OptimisticTransactionDB>,
        record: &Agent,
    ) -> Result<WrittenAgent> {
        if self.get_for_update(txn, &record.unique_key())?.is_some() {
            bail!(EntryError::Taken);
        }
        self.stage(txn, None, None, record, CustomerOf::Node)
    }

    /// Updates `old` to `new` within `txn` as [`update`](Self::update) does,
    /// and returns the row as stored with the revision it issued.
    pub(crate) fn update_in_transaction(
        &self,
        txn: &rocksdb::Transaction<OptimisticTransactionDB>,
        old: &Agent,
        new: &Agent,
        customer: CustomerOf,
    ) -> Result<WrittenAgent> {
        let old_key = old.unique_key();
        let Some(stored) = txn
            .get_for_update_cf(self.map.cf, &old_key, EXCLUSIVE)
            .context("cannot read old entry")?
        else {
            bail!(EntryError::NotFound);
        };
        if stored != old.value() {
            Self::check_row(&old_key, &stored)?;
            return Err(EntryError::Changed.reading(OLD_VALUE_MISMATCH));
        }
        let new_key = new.unique_key();
        if old_key == new_key {
            let prior = Agent::from_key_value(&old_key, &stored)?;
            return self.stage(txn, None, Some(&prior), new, customer);
        }
        #[cfg(test)]
        super::run_hook(super::HookPoint::KeyChange, self.map.db);
        if self.get_for_update(txn, &new_key)?.is_some() {
            return Err(self.map.key_change_refusal(txn, &old_key, &stored));
        }
        self.stage(txn, Some(old), None, new, customer)
    }

    /// Updates `read`, an agent this crate read for update within `txn`, to
    /// `new`, which has the same key, and returns the row as stored with the
    /// revision it issued.
    ///
    /// The caller of such a write gives no old agent, so nothing here is an
    /// [`EntryError`].
    ///
    /// # Errors
    ///
    /// Returns an error, and stages nothing, if the stored agent holds
    /// something this build cannot store back as it is. Returns a conflict,
    /// which calls for a new transaction as one at the commit does, if somebody
    /// else changed or removed the agent since it was read. Returns an error
    /// if the database operation fails.
    pub(crate) fn update_read_in_transaction(
        &self,
        txn: &rocksdb::Transaction<OptimisticTransactionDB>,
        read: &Agent,
        new: &Agent,
        customer: CustomerOf,
    ) -> Result<WrittenAgent> {
        #[cfg(test)]
        super::run_hook(super::HookPoint::EntryRead, self.map.db);
        let key = read.unique_key();
        let stored = txn
            .get_for_update_cf(self.map.cf, &key, EXCLUSIVE)
            .context("cannot read old entry")?;
        match stored {
            Some(stored) if stored == read.value() => {
                self.stage(txn, None, Some(read), new, customer)
            }
            Some(stored) if Agent::from_key_value(&key, &stored)? == *read => {
                bail!(OLD_VALUE_MISMATCH)
            }
            _ => Err(crate::util::conflict("the agent changed after it was read")),
        }
    }

    /// Stages, within `txn`, the removal of `moved_from` if the write moves a
    /// row from another key, then `new` at its key, whose stored row before
    /// the write is `prior`, with its revision. Nothing is staged unless every
    /// check passes.
    fn stage(
        &self,
        txn: &rocksdb::Transaction<OptimisticTransactionDB>,
        moved_from: Option<&Agent>,
        prior: Option<&Agent>,
        new: &Agent,
        customer: CustomerOf,
    ) -> Result<WrittenAgent> {
        let revisions = self.revisions()?;
        let prepared = revisions.prepare(txn, prior, new, customer)?;
        if matches!(
            new.kind,
            AgentKind::Unsupervised | AgentKind::SemiSupervised
        ) && prior.is_none_or(|old| {
            old.kind != new.kind || old.config != new.config || old.draft != new.draft
        }) {
            super::confirmation_release::track_document_change(self.map.db, txn)?;
        }
        if let Some(old) = moved_from {
            self.delete_with_transaction(&old.unique_key(), txn)?;
        }
        self.map
            .put_with_transaction(&new.unique_key(), &prepared.row().value(), txn)?;
        revisions.apply(txn, prepared)
    }

    /// Returns the agent stored under `key`, read for update within `txn`.
    pub(crate) fn get_for_update(
        &self,
        txn: &rocksdb::Transaction<OptimisticTransactionDB>,
        key: &[u8],
    ) -> Result<Option<Agent>> {
        txn.get_for_update_cf(self.map.cf, key, EXCLUSIVE)
            .context("cannot read agent")?
            .map(|value| Agent::from_key_value(key, &value))
            .transpose()
    }

    /// Writes only cleaned source documents, preserving every other stored
    /// field, including a lifecycle index this build does not know. The caller
    /// maintains the configuration revision and the references in this transaction.
    pub(super) fn write_cleaned_documents(
        &self,
        txn: &rocksdb::Transaction<OptimisticTransactionDB>,
        agent: &Agent,
    ) -> Result<()> {
        let key = agent.unique_key();
        let stored = txn
            .get_for_update_cf(self.map.cf, &key, EXCLUSIVE)
            .context("reading the engine documents to clean")?
            .context("the engine agent disappeared during cleanup")?;
        let mut value: Value = super::deserialize(&stored)?;
        value.config.clone_from(&agent.config);
        value.draft.clone_from(&agent.draft);
        self.map
            .put_with_transaction(&key, &super::serialize(&value)?, txn)
    }

    /// Returns the configuration revision column families.
    fn revisions(&self) -> Result<ConfigRevisions<'d>> {
        ConfigRevisions::open(self.map.db).context("config revision families must be present")
    }

    /// Runs `write` in a new transaction and commits it, starting over when
    /// the commit conflicts with another write.
    fn commit_retrying(
        &self,
        failure: &'static str,
        mut write: impl FnMut(&rocksdb::Transaction<OptimisticTransactionDB>) -> Result<()>,
    ) -> Result<()> {
        crate::util::retry_on_contention(|| {
            let txn = self.map.db.transaction();
            write(&txn)?;
            txn.commit().context(failure)?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod test {
    #[test]
    fn rejects_short_keys() {
        use crate::types::FromKeyValue;
        for len in [0, 3] {
            let error = super::Agent::from_key_value(&vec![0; len], &[]).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains(&format!("Agent key length: {len}"))
            );
        }
    }

    use std::sync::Arc;

    use super::*;
    use crate::test::{DbGuard, acquire_db_permit};
    use crate::{Iterable, Store};

    const VALID_TOML: &str = r#"test = "true""#;

    #[test]
    fn the_role_of_a_sensor_is_read_from_its_applied_configuration() {
        let role = |config: Option<&str>, draft: Option<&str>| {
            sensor_role(&create_agent(1, "piglet", AgentKind::Sensor, config, draft))
        };

        let storage = r#"role = "storage""#;
        for (config, expected) in [
            (r#"role = "collector""#, SensorRole::Collector),
            (r#"role = "integrated""#, SensorRole::Integrated),
            (storage, SensorRole::Storage),
            // No key, or only one that is not at the top level.
            ("", SensorRole::Integrated),
            (VALID_TOML, SensorRole::Integrated),
            ("[store]\nrole = \"storage\"", SensorRole::Integrated),
            // Unknown values.
            (r#"role = "recorder""#, SensorRole::Integrated),
            (r#"role = "Storage""#, SensorRole::Integrated),
            (r#"role = " storage""#, SensorRole::Integrated),
            (r#"role = """#, SensorRole::Integrated),
            // Values that are not strings.
            ("role = 2", SensorRole::Integrated),
            ("role = true", SensorRole::Integrated),
            (r#"role = ["storage"]"#, SensorRole::Integrated),
            ("[role]\nstorage = true", SensorRole::Integrated),
        ] {
            assert_eq!(role(Some(config), None), expected, "{config}");
            // The draft changes nothing.
            for draft in [storage, r#"role = "collector""#] {
                assert_eq!(role(Some(config), Some(draft)), expected, "{config}");
            }
        }
        assert_eq!(role(None, None), SensorRole::Integrated);
        assert_eq!(role(None, Some(storage)), SensorRole::Integrated);
    }

    #[test]
    fn a_stored_configuration_that_is_no_toml_gives_the_role_integrated() {
        let mut agent = create_agent(1, "piglet", AgentKind::Sensor, None, None);
        // `AgentConfig` refuses it, but reads any stored text back.
        let stored = super::super::serialize(&"role = storage").unwrap();
        agent.config = Some(super::super::deserialize(&stored).unwrap());
        assert_eq!(sensor_role(&agent), SensorRole::Integrated);
    }

    fn setup_store() -> (DbGuard<'static>, Arc<Store>) {
        let permit = acquire_db_permit();
        let db_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::new(db_dir.path(), backup_dir.path(), None).unwrap());
        (permit, store)
    }

    fn create_agent(
        node_id: u32,
        key: &str,
        kind: AgentKind,
        config: Option<&str>,
        draft: Option<&str>,
    ) -> Agent {
        Agent::new(
            node_id,
            key.to_string(),
            kind,
            AgentStatus::Enabled,
            config.map(ToString::to_string),
            draft.map(ToString::to_string),
        )
        .unwrap()
    }

    #[test]
    fn agent_kind_package_id() {
        assert_eq!(AgentKind::Sensor.package_id(), Some("piglet"));
        assert_eq!(AgentKind::Unsupervised.package_id(), Some("reconverge"));
        assert_eq!(AgentKind::SemiSupervised.package_id(), Some("hog"));
        assert_eq!(AgentKind::TimeSeriesGenerator.package_id(), Some("crusher"));
        assert_eq!(AgentKind::LogCollector.package_id(), Some("reproduce"));

        // A variant added later must fail this match too, so the assertions
        // above cannot fall behind the enum once its arm is written.
        match AgentKind::Sensor {
            AgentKind::Sensor
            | AgentKind::Unsupervised
            | AgentKind::SemiSupervised
            | AgentKind::TimeSeriesGenerator
            | AgentKind::LogCollector => {}
        }
    }

    #[test]
    fn log_collector_kind_parses_and_has_discriminant_5() {
        use num_traits::{FromPrimitive, ToPrimitive};

        assert_eq!(
            "log_collector".parse::<AgentKind>().unwrap(),
            AgentKind::LogCollector
        );
        assert_eq!(AgentKind::LogCollector.to_u32(), Some(5));
        assert_eq!(AgentKind::from_u32(5), Some(AgentKind::LogCollector));
    }

    /// Stored rows encode the kind by declaration position, not by
    /// discriminant, so the existing kinds must keep positions 0–3 and the
    /// new one must take position 4.
    #[test]
    fn agent_kind_stored_encoding_is_declaration_position() {
        for (bytes, kind) in [
            ([0_u8], AgentKind::Unsupervised),
            ([1], AgentKind::Sensor),
            ([2], AgentKind::SemiSupervised),
            ([3], AgentKind::TimeSeriesGenerator),
            ([4], AgentKind::LogCollector),
        ] {
            assert_eq!(
                super::super::deserialize::<AgentKind>(&bytes).unwrap(),
                kind
            );
            assert_eq!(super::super::serialize(&kind).unwrap(), bytes);
        }
    }

    #[test]
    fn log_collector_agent_round_trips_through_store() {
        let (_permit, store) = setup_store();
        let table = store.agents_map();

        let agent = create_agent(
            1,
            "001.reproduce",
            AgentKind::LogCollector,
            Some(VALID_TOML),
            None,
        );
        table.insert(&agent).unwrap();
        let stored = table.get(1, "001.reproduce").unwrap().unwrap();
        assert_eq!(stored, agent);
        assert_eq!(stored.kind, AgentKind::LogCollector);
    }

    #[test]
    fn agent_creation() {
        let agent = create_agent(
            1,
            "test_key",
            AgentKind::Unsupervised,
            Some(VALID_TOML),
            Some(VALID_TOML),
        );
        assert_eq!(agent.node_id, 1);
        assert_eq!(agent.key, "test_key");
        assert_eq!(agent.kind, AgentKind::Unsupervised);
        assert_eq!(agent.config.as_ref().unwrap().as_ref(), VALID_TOML);
        assert_eq!(agent.draft.as_ref().unwrap().as_ref(), VALID_TOML);

        let invalid = "invalid";
        assert!(
            Agent::new(
                1,
                "test_key".to_string(),
                AgentKind::Unsupervised,
                AgentStatus::Enabled,
                Some(invalid.to_string()),
                Some(invalid.to_string()),
            )
            .is_err()
        );
    }

    #[test]
    fn config_try_from() {
        let config = AgentConfig::try_from(VALID_TOML.to_string()).unwrap();
        assert_eq!(config.as_ref(), VALID_TOML);
    }

    #[test]
    fn serialization() {
        let agent = create_agent(
            1,
            "test_key",
            AgentKind::Unsupervised,
            Some(VALID_TOML),
            Some(VALID_TOML),
        );
        let serialized = agent.value();
        let deserialized = Agent::from_key_value(&agent.unique_key(), &serialized).unwrap();
        assert_eq!(agent, deserialized);
    }

    #[test]
    fn operations() {
        let (_permit, store) = setup_store();
        let table = store.agents_map();

        let agent = create_agent(
            1,
            "test_key",
            AgentKind::Unsupervised,
            Some(VALID_TOML),
            None,
        );

        // Insert and retrieve agent
        assert!(table.insert(&agent).is_ok());
        let retrieved_agent = table.get(1, "test_key").unwrap().unwrap();
        assert_eq!(agent, retrieved_agent);

        let new_toml = r#"another_test = "abc""#;
        // Update agent
        let updated_agent = create_agent(
            1,
            "test_key",
            AgentKind::Sensor,
            Some(new_toml),
            Some(new_toml),
        );
        table.update(&agent, &updated_agent).unwrap();
        let retrieved_updated_agent = table.get(1, "test_key").unwrap().unwrap();
        assert_eq!(updated_agent, retrieved_updated_agent);

        // Delete agent
        table.delete(1, "test_key").unwrap();
        let result = table.get(1, "test_key").unwrap();
        assert!(result.is_none());
    }

    /// This column family holds records and nothing else, so the generic
    /// `Iterable` API stays available for it: both of its scans cover a key
    /// range the caller does not choose, and here every key in that range is a
    /// record.
    #[test]
    fn generic_iteration_yields_every_stored_agent() {
        let (_permit, store) = setup_store();
        let table = store.agents_map();

        let first = create_agent(1, "001.piglet", AgentKind::Sensor, Some(VALID_TOML), None);
        let second = create_agent(1, "002.piglet", AgentKind::Sensor, Some(VALID_TOML), None);
        table.insert(&first).unwrap();
        table.insert(&second).unwrap();

        let in_key_order = vec![first, second];
        assert_eq!(
            table
                .iter(rocksdb::Direction::Forward, None)
                .collect::<Result<Vec<_>>>()
                .unwrap(),
            in_key_order
        );
        assert_eq!(
            table
                .prefix_iter(rocksdb::Direction::Forward, None, b"")
                .collect::<Result<Vec<_>>>()
                .unwrap(),
            in_key_order
        );
    }

    #[test]
    fn new_agent_has_no_install_state() {
        let agent = create_agent(1, "test_key", AgentKind::Sensor, Some(VALID_TOML), None);
        assert_eq!(agent.installed_version, None);
        assert_eq!(agent.installed_commit, None);
        assert_eq!(agent.lifecycle, Lifecycle::NotInstalled);
        assert_eq!(agent.bound_addrs, Vec::<(String, String)>::new());
    }

    #[test]
    fn new_agent_records_no_instance_number() {
        let agent = create_agent(1, "001.piglet", AgentKind::Sensor, Some(VALID_TOML), None);
        assert_eq!(agent.instance, None);
    }

    /// The instance a row is survives a round trip, `None` included, and a
    /// number is stored as itself rather than being read back out of `key`.
    #[test]
    fn instance_number_round_trips() {
        let (_permit, store) = setup_store();
        let table = store.agents_map();

        let mut agent = create_agent(1, "002.piglet", AgentKind::Sensor, Some(VALID_TOML), None);
        agent.instance = Some(2);
        table.insert(&agent).unwrap();
        let stored = table.get(1, "002.piglet").unwrap().unwrap();
        assert_eq!(stored, agent);
        assert_eq!(stored.instance, Some(2));

        // A configuration edit carries the recorded number forward untouched.
        let mut edited = stored.clone();
        edited.config = Some(r#"edited = "true""#.to_string().try_into().unwrap());
        table.update(&stored, &edited).unwrap();
        assert_eq!(
            table.get(1, "002.piglet").unwrap().unwrap().instance,
            Some(2)
        );

        // A row with no instance dimension keeps `None`, which is a different
        // stored value from any number.
        let core = create_agent(1, "core", AgentKind::Sensor, Some(VALID_TOML), None);
        table.insert(&core).unwrap();
        let stored_core = table.get(1, "core").unwrap().unwrap();
        assert_eq!(stored_core.instance, None);
        assert_ne!(core.value(), agent.value());

        for instance in [Some(1), Some(999), Some(u32::MAX), None] {
            let mut agent = core.clone();
            agent.instance = instance;
            let restored = Agent::from_key_value(&agent.unique_key(), &agent.value()).unwrap();
            assert_eq!(restored.instance, instance);
        }
    }

    #[test]
    fn new_agent_runs_as_its_product_account_with_no_profile() {
        let agent = create_agent(1, "001.piglet", AgentKind::Sensor, Some(VALID_TOML), None);
        assert!(!agent.run_as_root);
        assert_eq!(agent.run_as_root_draft, None);
        assert_eq!(agent.privilege_profile, None);
    }

    /// The switch, its draft and the confirmed profile survive the store with
    /// values set and unset, a no-op draft included, and a configuration edit
    /// carries them forward.
    #[test]
    fn run_as_root_and_privilege_profile_round_trip_through_the_store() {
        let (_permit, store) = setup_store();
        let table = store.agents_map();

        let cases = [
            (false, None, None),
            (false, Some(false), None),
            (false, Some(true), Some("replay")),
            (true, None, Some("root")),
            (true, Some(false), Some("")),
        ];
        for (index, (run_as_root, run_as_root_draft, privilege_profile)) in
            cases.into_iter().enumerate()
        {
            let key = format!("{index:03}.piglet");
            let mut agent = create_agent(1, &key, AgentKind::Sensor, Some(VALID_TOML), None);
            agent.run_as_root = run_as_root;
            agent.run_as_root_draft = run_as_root_draft;
            agent.privilege_profile = privilege_profile.map(ToString::to_string);
            table.insert(&agent).unwrap();
            let stored = table.get(1, &key).unwrap().unwrap();
            assert_eq!(stored, agent);

            let mut edited = stored.clone();
            edited.config = Some(r#"edited = "true""#.to_string().try_into().unwrap());
            table.update(&stored, &edited).unwrap();
            let stored = table.get(1, &key).unwrap().unwrap();
            assert_eq!(stored.run_as_root, run_as_root);
            assert_eq!(stored.run_as_root_draft, run_as_root_draft);
            assert_eq!(stored.privilege_profile.as_deref(), privilege_profile);
        }
    }

    #[test]
    fn install_state_round_trips() {
        let empty = create_agent(1, "test_key", AgentKind::Sensor, Some(VALID_TOML), None);
        let restored = Agent::from_key_value(&empty.unique_key(), &empty.value()).unwrap();
        assert_eq!(empty, restored);

        let mut populated = empty;
        populated.installed_version = Some("1.2.3".to_string());
        populated.installed_commit = Some("0123456789abcdef".to_string());
        populated.lifecycle = Lifecycle::Stopped;
        populated.bound_addrs = vec![
            ("first_addr".to_string(), "127.0.0.1:1111".to_string()),
            ("second_addr".to_string(), "[::1]:2222".to_string()),
        ];
        let restored = Agent::from_key_value(&populated.unique_key(), &populated.value()).unwrap();
        assert_eq!(populated, restored);
        assert_eq!(restored.bound_addrs, populated.bound_addrs);
    }

    #[test]
    fn every_lifecycle_round_trips_on_a_record() {
        let agent = create_agent(1, "test_key", AgentKind::Sensor, Some(VALID_TOML), None);
        for lifecycle in [
            Lifecycle::NotInstalled,
            Lifecycle::Installing,
            Lifecycle::Running,
            Lifecycle::Stopped,
            Lifecycle::Failed,
            Lifecycle::Removing,
            Lifecycle::Unknown,
        ] {
            let mut agent = agent.clone();
            agent.lifecycle = lifecycle;
            let restored = Agent::from_key_value(&agent.unique_key(), &agent.value()).unwrap();
            assert_eq!(restored.lifecycle, lifecycle);
        }
    }

    /// `status` and `lifecycle` are orthogonal: a config reload may have failed
    /// on a package that is up, and every pair must be storable.
    #[test]
    fn status_and_lifecycle_are_independent() {
        let mut agent = create_agent(1, "test_key", AgentKind::Sensor, Some(VALID_TOML), None);
        agent.status = AgentStatus::ReloadFailed;
        agent.lifecycle = Lifecycle::Running;
        let restored = Agent::from_key_value(&agent.unique_key(), &agent.value()).unwrap();
        assert_eq!(restored.status, AgentStatus::ReloadFailed);
        assert_eq!(restored.lifecycle, Lifecycle::Running);

        for status in [
            AgentStatus::Disabled,
            AgentStatus::Enabled,
            AgentStatus::ReloadFailed,
            AgentStatus::Unknown,
        ] {
            for lifecycle in [
                Lifecycle::NotInstalled,
                Lifecycle::Installing,
                Lifecycle::Running,
                Lifecycle::Stopped,
                Lifecycle::Failed,
                Lifecycle::Removing,
                Lifecycle::Unknown,
            ] {
                let mut agent = agent.clone();
                agent.status = status;
                agent.lifecycle = lifecycle;
                let restored = Agent::from_key_value(&agent.unique_key(), &agent.value()).unwrap();
                assert_eq!(restored.status, status);
                assert_eq!(restored.lifecycle, lifecycle);
            }
        }
    }

    /// A row carrying a lifecycle number this build does not know stays
    /// readable: it reads back as `Unknown`, with every other field intact.
    ///
    /// This is what fails if the persisted field is ever changed back to the
    /// `Lifecycle` type — the row would then error with `invalid value: integer
    /// 9, expected variant index 0 <= i < 7`.
    #[test]
    fn forged_lifecycle_number_still_deserializes() {
        let forged = Value {
            kind: AgentKind::SemiSupervised,
            status: AgentStatus::ReloadFailed,
            config: Some(VALID_TOML.to_string().try_into().unwrap()),
            draft: Some(VALID_TOML.to_string().try_into().unwrap()),
            installed_version: Some("1.2.3".to_string()),
            installed_commit: Some("cafebabe".to_string()),
            lifecycle: 9,
            bound_addrs: vec![("addr".to_string(), "127.0.0.1:1111".to_string())],
            instance: Some(2),
            run_as_root: true,
            run_as_root_draft: Some(false),
            privilege_profile: Some("af-packet".to_string()),
        };
        let serialized = super::super::serialize(&forged).unwrap();

        let mut key = 1_u32.to_be_bytes().to_vec();
        key.extend(b"test_key");
        let agent = Agent::from_key_value(&key, &serialized).unwrap();

        assert_eq!(agent.lifecycle, Lifecycle::Unknown);
        assert_ne!(agent.lifecycle, Lifecycle::NotInstalled);
        assert_eq!(agent.kind, AgentKind::SemiSupervised);
        assert_eq!(agent.status, AgentStatus::ReloadFailed);
        assert_eq!(agent.config.as_ref().unwrap().as_ref(), VALID_TOML);
        assert_eq!(agent.draft.as_ref().unwrap().as_ref(), VALID_TOML);
        assert_eq!(agent.installed_version.as_deref(), Some("1.2.3"));
        assert_eq!(agent.installed_commit.as_deref(), Some("cafebabe"));
        assert_eq!(
            agent.bound_addrs,
            vec![("addr".to_string(), "127.0.0.1:1111".to_string())]
        );
        assert_eq!(agent.instance, Some(2));
        assert!(agent.run_as_root);
        assert_eq!(agent.run_as_root_draft, Some(false));
        assert_eq!(agent.privilege_profile.as_deref(), Some("af-packet"));
    }

    /// Storing the variant index in a `u8` is a representation choice, not a
    /// format change: the bytes are what a derived enum field would write.
    #[test]
    fn raw_index_is_byte_identical_to_a_derived_enum_field() {
        #[derive(Serialize)]
        struct ValueWithEnum {
            kind: AgentKind,
            status: AgentStatus,
            config: Option<AgentConfig>,
            draft: Option<AgentConfig>,
            installed_version: Option<String>,
            installed_commit: Option<String>,
            lifecycle: Lifecycle,
            bound_addrs: Vec<(String, String)>,
            instance: Option<u32>,
            run_as_root: bool,
            run_as_root_draft: Option<bool>,
            privilege_profile: Option<String>,
        }

        for lifecycle in [
            Lifecycle::NotInstalled,
            Lifecycle::Installing,
            Lifecycle::Running,
            Lifecycle::Stopped,
            Lifecycle::Failed,
            Lifecycle::Removing,
            Lifecycle::Unknown,
        ] {
            let raw = Value {
                kind: AgentKind::Sensor,
                status: AgentStatus::Enabled,
                config: Some(VALID_TOML.to_string().try_into().unwrap()),
                draft: None,
                installed_version: Some("1.2.3".to_string()),
                installed_commit: None,
                lifecycle: lifecycle.to_stored_index(),
                bound_addrs: vec![("addr".to_string(), "127.0.0.1:1111".to_string())],
                instance: Some(3),
                run_as_root: true,
                run_as_root_draft: Some(true),
                privilege_profile: Some("dpdk".to_string()),
            };
            let with_enum = ValueWithEnum {
                kind: raw.kind,
                status: raw.status,
                config: raw.config.clone(),
                draft: raw.draft.clone(),
                installed_version: raw.installed_version.clone(),
                installed_commit: raw.installed_commit.clone(),
                lifecycle,
                bound_addrs: raw.bound_addrs.clone(),
                instance: raw.instance,
                run_as_root: raw.run_as_root,
                run_as_root_draft: raw.run_as_root_draft,
                privilege_profile: raw.privilege_profile.clone(),
            };
            assert_eq!(
                super::super::serialize(&raw).unwrap(),
                super::super::serialize(&with_enum).unwrap()
            );
        }
    }

    #[test]
    fn table_operations_preserve_install_state() {
        let (_permit, store) = setup_store();
        let table = store.agents_map();

        let mut agent = create_agent(
            1,
            "001.piglet",
            AgentKind::Sensor,
            Some(VALID_TOML),
            Some(VALID_TOML),
        );
        agent.installed_version = Some("1.2.3".to_string());
        agent.installed_commit = Some("deadbeef".to_string());
        agent.lifecycle = Lifecycle::Installing;
        table.insert(&agent).unwrap();
        assert_eq!(table.get(1, "001.piglet").unwrap().unwrap(), agent);

        // Update only `lifecycle`.
        let mut running = agent.clone();
        running.lifecycle = Lifecycle::Running;
        table.update(&agent, &running).unwrap();
        let stored = table.get(1, "001.piglet").unwrap().unwrap();
        assert_eq!(stored, running);
        assert_eq!(stored.lifecycle, Lifecycle::Running);
        assert_eq!(stored.installed_commit.as_deref(), Some("deadbeef"));

        // Update only `installed_commit`.
        let mut rebuilt = running.clone();
        rebuilt.installed_commit = Some("feedface".to_string());
        table.update(&running, &rebuilt).unwrap();
        let stored = table.get(1, "001.piglet").unwrap().unwrap();
        assert_eq!(stored, rebuilt);
        assert_eq!(stored.installed_commit.as_deref(), Some("feedface"));
        assert_eq!(stored.lifecycle, Lifecycle::Running);
        assert_eq!(stored.installed_version.as_deref(), Some("1.2.3"));

        table.delete(1, "001.piglet").unwrap();
        assert!(table.get(1, "001.piglet").unwrap().is_none());
    }

    /// Two instances of the same component on one node are independent rows.
    #[test]
    fn instances_of_one_kind_coexist_on_a_node() {
        let (_permit, store) = setup_store();
        let table = store.agents_map();

        let mut first = create_agent(
            1,
            "001.piglet",
            AgentKind::Sensor,
            Some(VALID_TOML),
            Some(VALID_TOML),
        );
        first.installed_version = Some("1.0.0".to_string());
        first.installed_commit = Some("1111111".to_string());
        first.lifecycle = Lifecycle::Running;

        let second_toml = r#"second = "instance""#;
        let mut second = create_agent(1, "002.piglet", AgentKind::Sensor, Some(second_toml), None);
        second.installed_version = Some("2.0.0".to_string());
        second.installed_commit = Some("2222222".to_string());
        second.lifecycle = Lifecycle::Failed;

        table.insert(&first).unwrap();
        table.insert(&second).unwrap();

        let stored_first = table.get(1, "001.piglet").unwrap().unwrap();
        let stored_second = table.get(1, "002.piglet").unwrap().unwrap();
        assert_eq!(stored_first, first);
        assert_eq!(stored_second, second);
        assert_eq!(
            table
                .iter(rocksdb::Direction::Forward, None)
                .filter_map(Result::ok)
                .count(),
            2
        );

        table.delete(1, "001.piglet").unwrap();
        assert!(table.get(1, "001.piglet").unwrap().is_none());
        assert_eq!(table.get(1, "002.piglet").unwrap().unwrap(), second);
    }

    fn assert_refusal(error: &anyhow::Error, variant: EntryError, text: &str) {
        assert_eq!(error.downcast_ref(), Some(&variant), "{error:?}");
        assert_eq!(error.to_string(), text);
        // The keys and documents of these tests all have a digit.
        assert!(!format!("{error:#}").contains(|c: char| c.is_ascii_digit()));
    }

    #[test]
    fn the_refusals_have_a_type() {
        let (_permit, store) = setup_store();
        let table = store.agents_map();
        let agent = |key, config| create_agent(1, key, AgentKind::Sensor, Some(config), None);
        let (first, second) = (agent("key1", "a = 1"), agent("key2", "a = 2"));
        table.insert(&first).unwrap();
        table.insert(&second).unwrap();
        let stored = || {
            table
                .iter(rocksdb::Direction::Forward, None)
                .collect::<Result<Vec<_>>>()
                .unwrap()
        };
        let before = stored();

        let taken = agent("key1", "a = 3");
        assert_refusal(
            &table.insert(&taken).unwrap_err(),
            EntryError::Taken,
            "key already exists",
        );
        let txn = table.transaction();
        let error = table.insert_with_transaction(&taken, &txn).unwrap_err();
        assert_refusal(&error, EntryError::Taken, "key already exists");
        txn.commit().unwrap();

        for (old, new, variant, text) in [
            // The old agent is looked at before the new key.
            (
                agent("key3", "a = 1"),
                second.clone(),
                EntryError::NotFound,
                "no such entry",
            ),
            (
                agent("key1", "a = 3"),
                second.clone(),
                EntryError::Changed,
                OLD_VALUE_MISMATCH,
            ),
            (
                first.clone(),
                agent("key2", "a = 3"),
                EntryError::Taken,
                "new key already exists",
            ),
        ] {
            assert_refusal(&table.update(&old, &new).unwrap_err(), variant, text);
            let txn = table.transaction();
            let error = table.update_with_transaction(&old, &new, &txn).unwrap_err();
            assert_refusal(&error, variant, text);
            txn.commit().unwrap();
        }
        assert_eq!(stored(), before);

        // A stored agent that does not decode is damage.
        let mut key = 1_u32.to_be_bytes().to_vec();
        key.extend(b"key2");
        table.raw().put(&key, &[0xff]).unwrap();
        let error = table.insert(&second).unwrap_err();
        assert!(!error.is::<EntryError>());
        let error = table.update(&second, &first).unwrap_err();
        assert!(!error.is::<EntryError>());
        table.update(&first, &agent("key3", "a = 1")).unwrap();
    }

    #[test]
    fn the_loser_of_two_key_changes_is_refused_as_the_second() {
        type Write = fn(&Table<'_, Agent>, &Agent, &Agent) -> Result<()>;

        let agent = |key, config| create_agent(1, key, AgentKind::Sensor, Some(config), None);
        let cases: [(Write, EntryError); 3] = [
            (
                |table, old, new| table.update(old, new),
                EntryError::NotFound,
            ),
            (|table, _, new| table.insert(new), EntryError::Taken),
            (
                |table, old, _| table.delete(old.node_id, &old.key),
                EntryError::NotFound,
            ),
        ];
        for (winner, variant) in cases {
            let (_permit, store) = setup_store();
            let table = store.agents_map();
            let (old, new) = (agent("key1", "a = 1"), agent("key2", "a = 2"));
            table.insert(&old).unwrap();
            let (hook_old, hook_new) = (old.clone(), new.clone());
            crate::tables::set_hook(crate::tables::HookPoint::KeyChange, move |db| {
                winner(&Table::<Agent>::open(db).unwrap(), &hook_old, &hook_new).unwrap();
            });
            let error = table.update(&old, &new).unwrap_err();
            assert_eq!(error.downcast_ref(), Some(&variant), "{error:?}");
        }
    }
}
