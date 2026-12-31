//! The `training definitions` table: the definition each Unsupervised
//! Engine model is trained from, keyed by its name, which models share.

use anyhow::{Context, Result};
use jiff::Timestamp;
use rocksdb::{IteratorMode, OptimisticTransactionDB, Transaction};
use serde::{Deserialize, Serialize};

use super::{ModelInstance, RunId};
use crate::{ClusteringModelTypeRef, EXCLUSIVE, Map};

/// The clustering method a training definition trains a model with.
///
/// A model record's `kind` names it as `Multifield`, `Prefix` or
/// `Timeseries`; the `Distribution` method is not trained by runs.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum ModelMethod {
    Multidimension,
    Prefix,
    Timeseries,
}

/// The definition a model is trained from.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TrainingDefinition {
    /// The name of the definition, which is also the name of its model.
    pub name: String,
    pub customer_id: u32,
    /// The engine instance the definition trains on; `None` is the "no
    /// instance" state.
    pub instance: Option<ModelInstance>,
    pub method: ModelMethod,
    /// The Giganto kind name of the raw events the model reads, such as
    /// `http`, `process_create` or `log`.
    pub raw_event_kind: String,
    /// The log kind a `log` definition reads. It is stored as the caller
    /// gave it, for any `raw_event_kind`.
    pub log_kind: Option<String>,
    pub sources: Vec<String>,
    /// The name of the model indicator in `suspicious_tokens`, if any.
    pub indicator: Option<String>,
    /// The clustering model type the definition trains as, as the caller
    /// gave it: what [`check_training_definition`] returned for the text,
    /// or, for a clone, the type of its source model, which may be an
    /// earlier catalog version.
    ///
    /// [`check_training_definition`]: crate::check_training_definition
    pub clustering_model_type: ClusteringModelTypeRef,
    /// The definition's TOML text as the caller validated it: the settings
    /// of the model's next training, editable between runs. The settings
    /// that trained the current model are the model record's
    /// `trained_definition`, which editing this never changes.
    pub definition: String,
    /// Whether the definition was created by a clone that has not succeeded
    /// yet.
    pub cloning: bool,
    /// The last run of the definition.
    pub last_run: Option<RunId>,
    #[serde(with = "crate::timestamp::ts_nanoseconds_saturating")]
    pub created_at: Timestamp,
    /// When the definition was last changed by
    /// [`Store::update_training_definition`](crate::Store::update_training_definition).
    #[serde(with = "crate::timestamp::ts_nanoseconds_saturating")]
    pub updated_at: Timestamp,
}

/// A training definition to create.
///
/// `method`, `raw_event_kind`, `log_kind`, `sources` and `indicator` are
/// what the caller extracted from its own parse of `definition`; the store
/// does not parse it. `raw_event_kind` is the Giganto kind name of the raw
/// events the model reads, and `log_kind` the log kind of a `log`
/// definition; both are stored verbatim and neither is validated.
///
/// `clustering_model_type` is what
/// [`check_training_definition`](crate::check_training_definition) returned
/// for `definition`, or, for a clone, the stored type of the source model.
/// It is stored verbatim and checked against neither the catalog nor the
/// text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NewTrainingDefinition {
    pub name: String,
    pub customer_id: u32,
    pub instance: ModelInstance,
    pub method: ModelMethod,
    pub raw_event_kind: String,
    pub log_kind: Option<String>,
    pub sources: Vec<String>,
    pub indicator: Option<String>,
    pub clustering_model_type: ClusteringModelTypeRef,
    pub definition: String,
}

/// The new settings of a training definition, extracted by the caller from
/// its own parse of `definition`.
///
/// `clustering_model_type` is what
/// [`check_training_definition`](crate::check_training_definition) returned
/// for `definition`; it is stored verbatim.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrainingDefinitionUpdate {
    pub method: ModelMethod,
    pub raw_event_kind: String,
    pub log_kind: Option<String>,
    pub sources: Vec<String>,
    pub indicator: Option<String>,
    pub clustering_model_type: ClusteringModelTypeRef,
    pub definition: String,
}

/// The `training definitions` column family.
pub(crate) struct TrainingDefinitions<'d> {
    map: Map<'d>,
}

impl<'d> TrainingDefinitions<'d> {
    pub(crate) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        Map::open(db, super::TRAINING_DEFINITIONS).map(|map| Self { map })
    }

    /// Returns the definition `name`, read for update within `txn`.
    pub(crate) fn get_for_update(
        &self,
        txn: &Transaction<OptimisticTransactionDB>,
        name: &str,
    ) -> Result<Option<TrainingDefinition>> {
        txn.get_for_update_cf(self.map.cf, name.as_bytes(), EXCLUSIVE)
            .context("cannot read training definition")?
            .map(|value| super::deserialize(&value))
            .transpose()
    }

    /// Returns the definition `name`.
    pub(crate) fn get(&self, name: &str) -> Result<Option<TrainingDefinition>> {
        self.map
            .get(name.as_bytes())?
            .map(|value| super::deserialize(value.as_ref()))
            .transpose()
    }

    /// Returns the definition `name` as `snapshot` holds it.
    pub(crate) fn get_in_snapshot(
        &self,
        snapshot: &rocksdb::SnapshotWithThreadMode<'_, OptimisticTransactionDB>,
        name: &str,
    ) -> Result<Option<TrainingDefinition>> {
        snapshot
            .get_cf(self.map.cf, name.as_bytes())
            .context("cannot read training definition")?
            .map(|value| super::deserialize(&value))
            .transpose()
    }

    /// Writes `definition` under its name within `txn`.
    pub(crate) fn put(
        &self,
        txn: &Transaction<OptimisticTransactionDB>,
        definition: &TrainingDefinition,
    ) -> Result<()> {
        if !definition.sources.is_empty()
            || crate::clustering_model_types().iter().any(|kind| {
                kind.raw_event_kind.is_host_kind()
                    && matches!(kind.fixed_value("raw_event_kind"),
                        Some(crate::DefinitionValue::String(name)) if *name == definition.raw_event_kind)
            })
        {
            super::confirmation_release::clear_empty(
                self.map.db,
                txn,
                b"definition",
                definition.name.as_bytes(),
            )?;
        }
        self.map.put_with_transaction(
            definition.name.as_bytes(),
            &super::serialize(definition)?,
            txn,
        )
    }

    /// Deletes the definition `name` within `txn`; an absent definition is
    /// not an error.
    pub(crate) fn delete(
        &self,
        txn: &Transaction<OptimisticTransactionDB>,
        name: &str,
    ) -> Result<()> {
        super::confirmation_release::clear_empty(self.map.db, txn, b"definition", name.as_bytes())?;
        self.map.delete_with_transaction(name.as_bytes(), txn)
    }

    /// Returns every definition as `txn` sees it, ordered by name.
    ///
    /// The scan is not tracked by `txn`: a definition written after it does
    /// not conflict with the transaction.
    pub(crate) fn scan(
        &self,
        txn: &Transaction<OptimisticTransactionDB>,
    ) -> Result<Vec<TrainingDefinition>> {
        txn.iterator_cf(self.map.cf, IteratorMode::Start)
            .map(|entry| {
                let (_, value) = entry.context("cannot read training definitions")?;
                super::deserialize(&value)
            })
            .collect()
    }

    /// Returns every definition, ordered by name.
    pub(crate) fn all(&self) -> Result<Vec<TrainingDefinition>> {
        self.map
            .db
            .iterator_cf(self.map.cf, IteratorMode::Start)
            .map(|entry| {
                let (_, value) = entry.context("cannot read training definitions")?;
                super::deserialize(&value)
            })
            .collect()
    }
}
