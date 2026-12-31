#![allow(deprecated)]
use jiff::Timestamp;
use review_protocol::types::RuleLikeness;
use serde::{Deserialize, Serialize};

use crate::types::Cluster;

/// The recorded time when a cluster was made.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum ClusterFirstSeen {
    /// The cluster was made when the model was trained.
    Training,
    /// A later analysis round made the cluster, at this time in nanoseconds
    /// since the Unix epoch.
    At(i64),
    /// The engine has no record of when the cluster was made. Readers must
    /// not display this as `Training`.
    Unknown,
}

/// A training column value of the members a cluster had when it was made.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct ClusterColumnValue {
    /// The zero-based position in the training definition, the same number as
    /// [`ColumnStats::column_index`](crate::ColumnStats::column_index).
    pub column: u32,
    /// The value recorded for this column when the cluster was made.
    pub value: ClusterValue,
}

/// A column value of the members a cluster had when it was made.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub enum ClusterValue {
    /// The most frequent value of an `enum` column, which may be empty.
    Common {
        /// The most frequent value.
        value: String,
        /// Whether every member has this value.
        uniform: bool,
    },
    /// The median of a numeric column, in its original unit.
    Median(f64),
    /// No member had a usable value.
    Missing,
}

/// An engine update to a cluster.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct UpdateClusterRequest {
    pub cluster_id: u32,
    pub detector_id: i32,
    pub signature: String,
    pub score: Option<f64>,
    pub size: i64,
    pub event_ids: Vec<crate::types::Id>,
    pub status_id: i32,
    pub labels: Option<Vec<String>>,
    /// The rule likeness of the cluster. Only a
    /// [`Compared`](RuleLikeness::Compared) replaces the stored result; `None`
    /// and [`NotCompared`](RuleLikeness::NotCompared) leave it as it is.
    pub rule_likeness: Option<RuleLikeness>,
    /// When the cluster was made, as recorded by the engine.
    pub first_seen: ClusterFirstSeen,
    /// The column values of the members when the cluster was made. An empty
    /// list means that no values are recorded. Stored as received.
    pub column_values: Vec<ClusterColumnValue>,
}

struct ClusterDbSchema {
    id: i32,
    cluster_id: u32,
    category_id: i32,
    detector_id: i32,
    event_ids: Vec<Option<i64>>,
    sensors: Vec<Option<String>>,
    labels: Option<Vec<Option<String>>>,
    qualifier_id: i32,
    status_id: i32,
    signature: String,
    size: i64,
    score: Option<f64>,
    last_modification_time: Option<Timestamp>,
    model_id: u32,
}

impl From<ClusterDbSchema> for Cluster {
    fn from(c: ClusterDbSchema) -> Self {
        let event_ids: Vec<i64> = c.event_ids.into_iter().flatten().collect();
        let sensors: Vec<String> = c.sensors.into_iter().flatten().collect();
        let labels: Option<Vec<String>> = c
            .labels
            .map(|labels| labels.into_iter().flatten().collect());
        Cluster {
            id: c.id,
            cluster_id: c.cluster_id,
            category_id: c.category_id,
            detector_id: c.detector_id,
            event_ids,
            sensors,
            labels,
            qualifier_id: c.qualifier_id,
            status_id: c.status_id,
            signature: c.signature,
            size: c.size,
            score: c.score,
            last_modification_time: c.last_modification_time,
            model_id: c.model_id,
        }
    }
}
