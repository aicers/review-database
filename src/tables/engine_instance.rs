//! The `engine instances` table: what each Unsupervised Engine instance's
//! documents reference, its detectors' statuses and round filter reports,
//! and whether it is stopped.
//!
//! One row per instance, keyed as the agents table keys the instance's agent
//! row: the node id in big-endian, then the agent key. Every writer of an
//! instance's records writes that one key, so RocksDB's optimistic conflict
//! check orders them. An instance without a row is not stopped, references
//! nothing and has no statuses.
//!
//! Also the `detector id marks` table: the highest detector id any document
//! of an engine instance has named, keyed by the instance's agent lookup key,
//! `<agent_key>.<hostname>`. That key names the instance's data directory on
//! its host, where the engine keeps each detector's state under its id, so a
//! mark outlives the instance's row, its agent and node rows and a reinstall
//! under the same key, as that directory does. Nothing deletes a mark.
//!
//! Also the `engine exclusion reports` table: the last
//! [`EngineExclusionReport`] each Semi-supervised Engine instance sent, keyed
//! as the instance's agent row. A row holds the customer the instance's node
//! belonged to when the report was stored, if any, and the report. The
//! `NodeTable` writer that removes the agent deletes the row with it.

use std::{collections::BTreeMap, mem::size_of};

use anyhow::{Context, Result, anyhow};
use jiff::Timestamp;
use review_protocol::types::{
    DetectionModelStatus, EndpointScope, EngineExclusionReport, ExcludedCount, RoundFilterReport,
};
use rocksdb::{IteratorMode, OptimisticTransactionDB, Transaction};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::ModelInstance;
use crate::{AgentKind, EXCLUSIVE, Map, signature::Txn};

/// What one `[[detectors]]` entry of an engine document references.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EngineDetectorRef {
    /// The detector id.
    pub id: i32,
    /// The name of the model the detector serves.
    pub model: String,
    /// The sensor names the detector reads.
    pub sources: Vec<String>,
    /// The endpoint scope, independently retained for each document slot.
    pub endpoint_scope: Option<EndpointScope>,
    /// The name of the model indicator in `suspicious_tokens`, if any.
    pub indicator: Option<String>,
}

/// The references of one engine document; an empty document has none.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct EngineDocumentRefs {
    pub detectors: Vec<EngineDetectorRef>,
}

impl EngineDocumentRefs {
    fn names_detector(&self, id: i32) -> bool {
        self.detectors.iter().any(|d| d.id == id)
    }
}

/// The references to write for one engine instance of the node being
/// updated by
/// [`NodeTable::update_with_engine_documents`](crate::NodeTable::update_with_engine_documents).
///
/// `applied` describes the agent's `config` and `pending` its `draft`; `None`
/// leaves that slot as stored.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EngineDocumentWrite {
    pub agent_key: String,
    pub applied: Option<EngineDocumentRefs>,
    pub pending: Option<EngineDocumentRefs>,
}

/// The stored state of one engine instance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EngineInstanceState {
    pub instance: ModelInstance,
    /// Whether the instance was last recorded as stopped.
    pub stopped: bool,
    /// The references of the agent's `config`.
    pub applied: EngineDocumentRefs,
    /// The references of the agent's `draft`.
    pub pending: EngineDocumentRefs,
    /// The highest detector id any document of the instance's agent lookup
    /// key has named, or 0 if none has. A new detector takes an id above it:
    /// a written document naming an id at most this that neither stored
    /// document names is refused.
    pub last_detector_id: i32,
}

/// The number of raw events engine instances skipped for one customer, for
/// one exclusion-list entry on one UTC day, summed over the instances of one
/// engine kind.
///
/// A Semi-supervised Engine's count is of the raw events it skipped before
/// detection; an Unsupervised Engine's is of the raw events its detectors
/// removed from their detection results. The two count different things, so
/// they are never added together.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EngineExclusionTotal {
    /// [`AgentKind::SemiSupervised`] or [`AgentKind::Unsupervised`].
    pub engine: AgentKind,
    /// The id of the exclusion-list entry.
    pub entry: u64,
    /// The UTC day the counted raw events fall on.
    pub day: jiff::civil::Date,
    /// The sum of the counts, saturating at `u64::MAX`.
    pub count: u64,
}

/// A detector of an engine instance whose applied or pending document names
/// a model.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelUse {
    pub instance: ModelInstance,
    pub detector_id: i32,
    /// Whether the applied document's detector names the model.
    pub applied: bool,
    /// Whether the pending document's detector names the model.
    pub pending: bool,
}

/// The status a detector last reported, and when it was stored.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DetectorStatus {
    pub state: DetectorState,
    /// When the detector's last round finished.
    #[serde(with = "crate::timestamp::ts_nanoseconds_saturating_option")]
    pub finished_at: Option<Timestamp>,
    /// The outcome of the detector's last round.
    pub outcome: Option<RoundOutcome>,
    pub reason: Option<String>,
    /// The number of events the detector's last round produced.
    pub events: u64,
    pub sources: Vec<DetectorSourceStatus>,
    /// The status of each detection model in the detector's last round, as
    /// the report listed them, stored verbatim and in order.
    pub detection_models: Vec<DetectionModelStatus>,
    /// The number of raw events the detector's last round skipped per
    /// exclusion-list entry and day, as the report listed them, stored
    /// verbatim and in order.
    pub excluded: Vec<ExcludedCount>,
    /// When the Central Manager stored the report.
    #[serde(with = "crate::timestamp::ts_nanoseconds_saturating")]
    pub reported_at: Timestamp,
}

/// The state of a detector.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum DetectorState {
    Running,
    Disabled,
    NoModel,
    PausedForRun,
}

/// The outcome of a detector's round.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum RoundOutcome {
    Succeeded,
    Failed,
}

/// The status of one source of a detector.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DetectorSourceStatus {
    pub source: String,
    pub state: SourceState,
    pub reason: Option<String>,
}

/// The state of a detector's source.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum SourceState {
    Served,
    ServedByNoNode,
    Failed,
}

/// A refusal to write an engine document's references, a detector status, an
/// engine instance's stopped state, a round filter report or a
/// Semi-supervised Engine instance's exclusion report.
///
/// It is returned inside the `anyhow::Error` of the refusing method, so a
/// caller can `downcast_ref` it.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum EngineDocumentError {
    /// The agent key does not name an Unsupervised Engine agent of the node.
    #[error("agent {agent_key:?} of node {node_id} is not an Unsupervised Engine agent")]
    NotUnsupervisedAgent { node_id: u32, agent_key: String },
    /// The agent key does not name a Semi-supervised Engine agent of the
    /// node.
    #[error("agent {agent_key:?} of node {node_id} is not a Semi-supervised Engine agent")]
    NotSemiSupervisedAgent { node_id: u32, agent_key: String },
    /// The agent key is listed twice among the documents to write.
    #[error("agent {agent_key:?} is listed more than once")]
    DuplicateAgentKey { agent_key: String },
    /// An agent kept under one key changes its kind to or from Unsupervised.
    #[error("agent {agent_key:?} cannot change its kind to or from Unsupervised")]
    KindChanged { agent_key: String },
    /// A detector names a model that does not exist.
    #[error("agent {agent_key:?} names model {model:?}, which does not exist")]
    ModelNotFound { agent_key: String, model: String },
    /// A detector names a model that belongs to another instance.
    #[error("agent {agent_key:?} names model {model:?}, which belongs to another instance")]
    ModelOfAnotherInstance { agent_key: String, model: String },
    /// Two detectors of one document name the same model.
    #[error("a document of agent {agent_key:?} names model {model:?} more than once")]
    DuplicateModel { agent_key: String, model: String },
    /// Two detectors of one document have the same id.
    #[error("a document of agent {agent_key:?} has detector id {detector_id} more than once")]
    DuplicateDetectorId { agent_key: String, detector_id: i32 },
    /// A detector names a model indicator that does not exist.
    #[error("agent {agent_key:?} names indicator {indicator:?}, which does not exist")]
    IndicatorNotFound {
        agent_key: String,
        indicator: String,
    },
    /// The agent's `draft` changes without its pending references.
    #[error("the draft of agent {agent_key:?} changes without its pending references")]
    DraftWithoutReferences { agent_key: String },
    /// The agent's `config` changes without its applied references.
    #[error("the config of agent {agent_key:?} changes without its applied references")]
    ConfigWithoutReferences { agent_key: String },
    /// The stored document a written slot describes, the agent's `config`
    /// for the applied references or its `draft` for the pending ones, is
    /// not the one the update was made from.
    #[error("the stored config or draft of agent {agent_key:?} is not the one in `old`")]
    StaleDocument { agent_key: String },
    /// A plain node update changes an engine document or an engine agent's
    /// kind.
    #[error(
        "the config, draft or kind of Unsupervised Engine agent {agent_key:?} changes only \
         through NodeTable::update_with_engine_documents"
    )]
    RequiresEngineDocuments { agent_key: String },
    /// A detector status names a detector id in neither document.
    #[error(
        "detector {detector_id} is in neither document of agent {agent_key:?} of node {node_id}"
    )]
    UnknownDetector {
        node_id: u32,
        agent_key: String,
        detector_id: i32,
    },
    /// The applied endpoint detector and its status do not match the report.
    #[error(
        "round filter report for detector {detector_id}, model {model:?}, at {finished_at} of agent {agent_key:?} of node {node_id} does not match its applied scope and status"
    )]
    RoundFilterReportRefused {
        node_id: u32,
        agent_key: String,
        detector_id: i32,
        model: String,
        finished_at: i64,
    },
    /// A written document names a detector id that is at most the
    /// instance's `last_detector_id` and that neither stored document names.
    #[error(
        "detector id {detector_id} of agent {agent_key:?} was used by a removed detector; a \
         detector id is never reused"
    )]
    DetectorIdRetired { agent_key: String, detector_id: i32 },
}

/// The stored record of one engine instance.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub(crate) struct Row {
    pub(crate) stopped: bool,
    pub(crate) applied: EngineDocumentRefs,
    pub(crate) pending: EngineDocumentRefs,
    /// The last status of each detector, by detector id.
    pub(crate) statuses: BTreeMap<i32, DetectorStatus>,
    /// Filter reports by detector id and model name.
    pub(crate) round_filter_reports: BTreeMap<(i32, String), RoundFilterReport>,
}

impl Row {
    /// Returns whether either slot has a detector with the id.
    pub(crate) fn names_detector(&self, id: i32) -> bool {
        self.applied.names_detector(id) || self.pending.names_detector(id)
    }

    /// Drops statuses and round reports no longer named by either slot.
    pub(crate) fn retain_named_statuses(&mut self) {
        let Self {
            applied,
            pending,
            statuses,
            round_filter_reports,
            ..
        } = self;
        statuses.retain(|id, _| applied.names_detector(*id) || pending.names_detector(*id));
        round_filter_reports.retain(|(id, model), _| {
            applied
                .detectors
                .iter()
                .chain(&pending.detectors)
                .any(|d| d.id == *id && d.model == *model)
        });
    }

    /// Returns whether a report matches an applied host detector's current round.
    pub(crate) fn accepts_round_filter_report(
        &self,
        id: i32,
        model: &str,
        report: &RoundFilterReport,
    ) -> bool {
        self.applied
            .detectors
            .iter()
            .any(|d| d.id == id && d.model == model && d.endpoint_scope.is_some())
            && self
                .statuses
                .get(&id)
                .and_then(|s| s.finished_at)
                .is_some_and(|at| at.as_nanosecond() == i128::from(report.finished_at))
    }

    pub(crate) fn into_state(
        self,
        instance: ModelInstance,
        last_detector_id: i32,
    ) -> EngineInstanceState {
        EngineInstanceState {
            instance,
            stopped: self.stopped,
            applied: self.applied,
            pending: self.pending,
            last_detector_id,
        }
    }
}

/// Returns the key of the instance's row, which is also the key of its
/// agent row.
pub(crate) fn key(node_id: u32, agent_key: &str) -> Vec<u8> {
    let mut key = node_id.to_be_bytes().to_vec();
    key.extend(agent_key.as_bytes());
    key
}

/// Returns the agent lookup key of an engine instance, `<agent_key>.<hostname>`,
/// which keys its detector id mark.
pub(crate) fn lookup_key(agent_key: &str, hostname: &str) -> String {
    format!("{agent_key}.{hostname}")
}

/// Returns the instance whose row, or whose agent row, is at `key`.
pub(crate) fn instance_of(key: &[u8]) -> Result<ModelInstance> {
    let (node_id, agent_key) = key
        .split_at_checked(size_of::<u32>())
        .ok_or_else(|| anyhow!("engine instance key is too short"))?;
    let node_id = u32::from_be_bytes(node_id.try_into()?);
    let agent_key = std::str::from_utf8(agent_key)
        .context("engine instance key is not UTF-8")?
        .to_string();
    Ok(ModelInstance { node_id, agent_key })
}

/// The `engine instances` column family.
pub(crate) struct EngineInstances<'d> {
    map: Map<'d>,
}

impl<'d> EngineInstances<'d> {
    pub(crate) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        Map::open(db, super::ENGINE_INSTANCES).map(|map| Self { map })
    }

    /// Returns the row at `key`, read for update within `txn`.
    pub(crate) fn get_for_update(
        &self,
        txn: &Transaction<OptimisticTransactionDB>,
        key: &[u8],
    ) -> Result<Option<Row>> {
        txn.get_for_update_cf(self.map.cf, key, EXCLUSIVE)
            .context("cannot read engine instance")?
            .map(|value| super::deserialize(&value))
            .transpose()
    }

    /// Returns the row of `instance`.
    pub(crate) fn get(&self, instance: &ModelInstance) -> Result<Option<Row>> {
        self.map
            .get(&key(instance.node_id, &instance.agent_key))?
            .map(|value| super::deserialize(value.as_ref()))
            .transpose()
    }

    /// Writes the row at `key` within `txn`.
    pub(crate) fn put(
        &self,
        txn: &Transaction<OptimisticTransactionDB>,
        key: &[u8],
        row: &Row,
    ) -> Result<()> {
        self.map
            .put_with_transaction(key, &super::serialize(row)?, txn)
    }

    /// Deletes the row at `key` within `txn`; an absent row is not an error.
    pub(crate) fn delete(
        &self,
        txn: &Transaction<OptimisticTransactionDB>,
        key: &[u8],
    ) -> Result<()> {
        self.map.delete_with_transaction(key, txn)
    }

    /// Returns every row with its instance as `txn` sees it, ordered by key:
    /// node id, then agent key.
    ///
    /// The scan is not tracked by `txn`: a row written after it does not
    /// conflict with the transaction.
    pub(crate) fn scan(
        &self,
        txn: &Transaction<OptimisticTransactionDB>,
    ) -> Result<Vec<(ModelInstance, Row)>> {
        txn.iterator_cf(self.map.cf, IteratorMode::Start)
            .map(|entry| {
                let (key, value) = entry.context("cannot read engine instances")?;
                Ok((instance_of(&key)?, super::deserialize(&value)?))
            })
            .collect()
    }

    /// Returns every stored row with its instance, ordered by key.
    pub(crate) fn all(&self) -> Result<Vec<(ModelInstance, Row)>> {
        self.map
            .db
            .iterator_cf(self.map.cf, IteratorMode::Start)
            .map(|entry| {
                let (key, value) = entry.context("cannot read engine instances")?;
                Ok((instance_of(&key)?, super::deserialize(&value)?))
            })
            .collect()
    }
}

/// The `detector id marks` column family.
pub(crate) struct DetectorIdMarks<'d> {
    map: Map<'d>,
}

impl<'d> DetectorIdMarks<'d> {
    pub(crate) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        Map::open(db, super::DETECTOR_ID_MARKS).map(|map| Self { map })
    }

    /// Returns the mark of `lookup_key`, read for update within `txn`; 0 if
    /// there is none.
    pub(crate) fn get_for_update(
        &self,
        txn: &Transaction<OptimisticTransactionDB>,
        lookup_key: &str,
    ) -> Result<i32> {
        txn.get_for_update_cf(self.map.cf, lookup_key.as_bytes(), EXCLUSIVE)
            .context("cannot read detector id mark")?
            .map_or(Ok(0), |value| super::deserialize(&value))
    }

    /// Returns the mark of `lookup_key`; 0 if there is none.
    pub(crate) fn get(&self, lookup_key: &str) -> Result<i32> {
        self.map
            .get(lookup_key.as_bytes())?
            .map_or(Ok(0), |value| super::deserialize(value.as_ref()))
    }

    /// Writes the mark of `lookup_key` within `txn`.
    pub(crate) fn put(
        &self,
        txn: &Transaction<OptimisticTransactionDB>,
        lookup_key: &str,
        last_detector_id: i32,
    ) -> Result<()> {
        self.map.put_with_transaction(
            lookup_key.as_bytes(),
            &super::serialize(&last_detector_id)?,
            txn,
        )
    }
}

/// The `engine exclusion reports` column family.
pub(crate) struct EngineExclusionReports<'d> {
    map: Map<'d>,
}

impl<'d> EngineExclusionReports<'d> {
    pub(crate) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        Map::open(db, super::ENGINE_EXCLUSION_REPORTS).map(|map| Self { map })
    }

    /// Returns the report stored at `key`.
    pub(crate) fn get(&self, key: &[u8]) -> Result<Option<EngineExclusionReport>> {
        Ok(self
            .map
            .get(key)?
            .map(|value| exclusion_report_of(value.as_ref()))
            .transpose()?
            .map(|(_, report)| report))
    }

    /// Returns every report stored for customer `customer_id` with its
    /// instance, ordered by key.
    pub(crate) fn of_customer(
        &self,
        customer_id: u32,
    ) -> Result<Vec<(ModelInstance, EngineExclusionReport)>> {
        let mut reports = Vec::new();
        for entry in self.map.db.iterator_cf(self.map.cf, IteratorMode::Start) {
            let (key, value) = entry.context("cannot read engine exclusion reports")?;
            let (customer, report) = exclusion_report_of(&value)?;
            if customer == Some(customer_id) {
                reports.push((instance_of(&key)?, report));
            }
        }
        Ok(reports)
    }

    /// Writes `report`, made for customer `customer_id`, at `key` within
    /// `txn`, replacing the stored one.
    pub(crate) fn put(
        &self,
        txn: &Transaction<OptimisticTransactionDB>,
        key: &[u8],
        customer_id: Option<u32>,
        report: &EngineExclusionReport,
    ) -> Result<()> {
        self.map
            .put_with_transaction(key, &super::serialize(&(customer_id, report))?, txn)
    }

    /// Deletes the report at `key` within `txn`; an absent row is not an
    /// error.
    pub(crate) fn delete(
        &self,
        txn: &Transaction<OptimisticTransactionDB>,
        key: &[u8],
    ) -> Result<()> {
        self.map.delete_with_transaction(key, txn)
    }

    /// Deletes every report stored for customer `customer_id` within `txn`,
    /// and returns the number deleted.
    ///
    /// The rows are those of the snapshot of `txn`, so a deletion conflicts
    /// with a report stored at the same key since.
    pub(crate) fn delete_of_customer(&self, txn: &Txn<'_>, customer_id: u32) -> Result<usize> {
        let mut deleted = 0;
        for entry in txn.iterator_cf(self.map.cf, IteratorMode::Start) {
            let (key, value) = entry.context("cannot read engine exclusion reports")?;
            if exclusion_report_of(&value)?.0 == Some(customer_id) {
                txn.delete_cf(self.map.cf, &key)
                    .context("cannot delete engine exclusion report")?;
                deleted += 1;
            }
        }
        Ok(deleted)
    }
}

/// Returns the customer and the report a row of the `engine exclusion
/// reports` family holds.
fn exclusion_report_of(value: &[u8]) -> Result<(Option<u32>, EngineExclusionReport)> {
    super::deserialize(value).context("cannot read engine exclusion report")
}
