//! The `TimeSeriesGenerationPolicy` table.
//!
//! A time series generation policy is a `Draft` until it is fixed, and
//! `Fixed` from then on. A draft's generation spec and name can change, and
//! it cannot be assigned; a fixed policy's spec is frozen, only its name can
//! change, and it is assigned to a Time Series Generator agent through
//! [`IndexedTable::assign`]. A policy is in use while a timeseries training
//! definition, a detector of a timeseries model or a timeseries model names
//! its ID as a source, or the applied or pending document of a
//! Semi-supervised Engine agent selects it in its `time_series_sources`, and
//! is deleted only by
//! [`IndexedTable::remove_unused`], which refuses while it is in use, or by
//! [`IndexedTable::remove_customer_policies`], for the deletion of its
//! customer.
//!
//! The spec of a policy is checked as it is inserted and as a draft is
//! updated, against the network raw event kinds, the time-series type
//! catalog, the customer's networks and the customer's device identification
//! (DAI) sites; see [`TimeSeriesGenerationPolicyError`].
//!
//! # The site of a policy
//!
//! Every policy has one site of its customer, whose records alone it is meant
//! to count, and a history of that site: rows of an effective time and a site
//! ([`PolicySite`]). The site of the policy is that of the last row, which can
//! be scheduled, that is, effective only later. This crate stores the site;
//! the generator filters the records by it.
//!
//! A policy counts, of each of its sensors, the channels its site lists and,
//! if the sensor itself is in the site, the channels no site lists. Its
//! sensors can be in several sites, but each must be in the policy's site or
//! have a listed channel in it. This is checked against the site table as
//! stored, which includes changes scheduled for the next 5-minute boundary,
//! and not against the assignment in effect.
//!
//! - **Insert.** The site is the one given, or else the only one that the
//!   sensors and all their listed channels are in. If they are in several, a
//!   site must be given. The history is one row effective at `i64::MIN`,
//!   because a policy counts stored records from the beginning.
//! - **Update of a draft.** The site changes to the one given. If none is
//!   given, a draft whose sensors stay as they are keeps its site, and one
//!   whose sensors change gets it as an insert does. Changing the site or the
//!   sensors replaces the whole history with one row at `i64::MIN`; any other
//!   update keeps the history. The order of the sensors does not count as a
//!   change of them here.
//! - **Update of a fixed policy.** The site cannot change.
//! - **Write of the customer's site table.** A policy, draft or fixed, keeps
//!   its site, follows its records to another one, or blocks the write; see
//!   [`DaiSiteWriteCheck`](crate::DaiSiteWriteCheck). Following
//!   adds a row effective at the next 5-minute boundary and replaces one
//!   already there.
//!
//! The history is not trimmed. A save for a customer that has no stored site
//! creates its default site in the same transaction.
//!
//! The site check reads and increments the customer's `dai site policy guard`
//! row first, as every write of the customer's sites does, so a policy save
//! and a site change racing for one customer conflict and the retried one
//! checks again. Assigning, fixing and deleting a policy, and renaming a fixed
//! one, do not take the guard. A site write reads each policy it moves for
//! update, so these conflict with it on the policy itself.
//!
//! # Transactions
//!
//! Every writer is one optimistic transaction, retried from the start on a
//! commit conflict; a refusal returns without committing and changes
//! nothing. The uses a writer checks are found by scanning the training
//! definitions, the `engine instances` rows, the Semi-supervised Engine agent
//! rows and the models inside its transaction, reading each one examined for
//! update, so a concurrent change of an existing one conflicts. A scan is not
//! tracked: a use created by a concurrent transaction after the scan does not
//! conflict, as with the guards of `model_guard`. A Semi-supervised Engine
//! agent write that adds or changes a document selecting a policy reads the
//! policy for update and writes it back unchanged, so it and a delete of the
//! policy conflict whichever commits first.

use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap, HashSet},
    fmt,
    net::IpAddr,
};

use anyhow::{Context, Result, bail};
use jiff::Timestamp;
use review_protocol::types::{
    CounterpartScope, EndpointRole, GroupByUnit, Measure, RawEventKind, TimeSeriesTypeRef,
};
use rocksdb::{IteratorMode, OptimisticTransactionDB, Transaction};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::{
    Dai, EngineInstanceRow, EngineInstances, EntryError, Model, ModelInstance, ModelMethod,
    OwnedNetworkTable, TrainingDefinition, TrainingDefinitions, UniqueKey, dai::Snapshot,
    engine_instance_key,
};
use crate::{
    Agent, AgentConfig, AgentKind, EXCLUSIVE, Indexable, IndexedMap, IndexedMapUpdate,
    IndexedTable, Iterable, Map, NodeTable, Table, TimeSeriesType,
    collections::{Indexed, KeyIndex},
    detection_model::time_series_source_ids,
    model::ClusteringMethod,
    time_series_type::{find as find_time_series_type, time_series_types},
    types::FromKeyValue,
};

/// The key of the Data Store name in a Time Series Generator's configuration.
const GIGANTO_NAME: &str = "giganto_name";

/// The raw event kinds a policy may count: the network kinds.
pub(crate) const NETWORK_RAW_EVENT_KINDS: [RawEventKind; 20] = [
    RawEventKind::Bootp,
    RawEventKind::Conn,
    RawEventKind::DceRpc,
    RawEventKind::Dhcp,
    RawEventKind::Dns,
    RawEventKind::Ftp,
    RawEventKind::Http,
    RawEventKind::Icmp,
    RawEventKind::Kerberos,
    RawEventKind::Ldap,
    RawEventKind::MalformedDns,
    RawEventKind::Mqtt,
    RawEventKind::Nfs,
    RawEventKind::Ntlm,
    RawEventKind::Radius,
    RawEventKind::Rdp,
    RawEventKind::Smb,
    RawEventKind::Smtp,
    RawEventKind::Ssh,
    RawEventKind::Tls,
];

/// The step a policy's `utc_offset` must be a multiple of, in seconds.
const UTC_OFFSET_STEP: i32 = 3600;
/// The lowest `utc_offset`, in seconds: UTC−12.
const MIN_UTC_OFFSET: i32 = -43_200;
/// The highest `utc_offset`, in seconds: UTC+14.
const MAX_UTC_OFFSET: i32 = 50_400;

type Txn<'a> = Transaction<'a, OptimisticTransactionDB>;

/// A time series generation policy: what a Time Series Generator counts, how
/// it splits the counts into series, and how it slots and windows them.
///
/// Grouped series split by internal IP or by a customer network registered as
/// Intranet or Gateway. Grouping by customer network requires a catalog type.
///
/// The fields from `raw_event_kind` to `time_series_type` are the generation
/// spec. The customer's internal networks, which the policy is sent with, are
/// not stored: the Central Manager fills them when it sends the policy.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TimeSeriesGenerationPolicy {
    pub id: u32,
    pub name: String,
    /// The raw event kind the policy counts, one of the network kinds.
    pub raw_event_kind: RawEventKind,
    /// The value counted per slot.
    pub measure: Measure,
    /// The endpoint whose internal IP or customer network splits the series;
    /// `None` for one series for the whole policy.
    pub group_by: Option<EndpointRole>,
    /// The unit `group_by` splits by.
    pub group_by_unit: GroupByUnit,
    /// The filter on whether the other endpoint is internal.
    pub counterpart_scope: CounterpartScope,
    pub slot_size: SlotSize,
    pub window_size: WindowSize,
    /// The offset from UTC, in seconds, that aligns window boundaries to
    /// local time.
    pub utc_offset: i32,
    /// The source IP a raw event must have to be counted, if any.
    pub src_ip: Option<IpAddr>,
    /// The destination IP a raw event must have to be counted, if any.
    pub dst_ip: Option<IpAddr>,
    /// The names of the sensors whose raw events are counted.
    pub sensors: Vec<String>,
    /// The catalog type the policy was made from; `None` for a custom
    /// policy.
    pub time_series_type: Option<TimeSeriesTypeRef>,
    /// The customer the policy belongs to.
    pub customer_id: u32,
    pub state: PolicyState,
    /// The Time Series Generator agent the policy is assigned to.
    pub assignee: Option<ModelInstance>,
    /// The `giganto_name` of the generator the policy was last assigned to,
    /// `None` if that generator had none. Unassigning the policy and
    /// removing the generator leave it as it is.
    pub data_store: Option<String>,
    #[serde(with = "crate::timestamp::ts_nanoseconds_saturating")]
    pub creation_time: Timestamp,
    /// The token of the policy's site, the one of the last row of
    /// `site_history`. It can be scheduled, and not be in effect yet.
    // The site and its history are last, so that a row stored without them
    // always ends early when read.
    pub site: String,
    /// The sites the policy has had, in the order of their effective times,
    /// which are distinct. The first row of a new policy is effective at
    /// `i64::MIN`.
    pub site_history: Vec<PolicySite>,
}

impl TimeSeriesGenerationPolicy {
    /// Gives the policy the site `site` from the beginning, in place of its
    /// whole history.
    fn reset_site(&mut self, site: String) {
        self.site_history = vec![PolicySite {
            effective_time: i64::MIN,
            site: site.clone(),
        }];
        self.site = site;
    }

    /// Gives the policy the site `site` from `effective_time` on, in place of
    /// any row effective then or later.
    fn move_to_site(&mut self, site: &str, effective_time: i64) {
        self.site_history
            .retain(|row| row.effective_time < effective_time);
        self.site_history.push(PolicySite {
            effective_time,
            site: site.to_string(),
        });
        self.site = site.to_string();
    }

    /// Returns whether `site` is the policy's site in the row in effect at
    /// `now` or in a later one.
    pub(super) fn has_site_from(&self, site: &str, now: i64) -> bool {
        let in_effect = self
            .site_history
            .partition_point(|row| row.effective_time <= now)
            .saturating_sub(1);
        self.site_history
            .iter()
            .skip(in_effect)
            .any(|row| row.site == site)
    }
}

/// A row of the site history of a time series generation policy.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PolicySite {
    /// When the site takes effect, in nanoseconds since the UNIX epoch;
    /// `i64::MIN` for a site the policy has from the beginning.
    pub effective_time: i64,
    /// The token of the site.
    pub site: String,
}

impl FromKeyValue for TimeSeriesGenerationPolicy {
    fn from_key_value(_key: &[u8], value: &[u8]) -> anyhow::Result<Self> {
        super::deserialize(value)
    }
}

impl UniqueKey for TimeSeriesGenerationPolicy {
    type AsBytes<'a> = &'a [u8];

    fn unique_key(&self) -> &[u8] {
        self.name.as_bytes()
    }
}

impl Indexable for TimeSeriesGenerationPolicy {
    fn key(&self) -> Cow<'_, [u8]> {
        Cow::Borrowed(self.name.as_bytes())
    }

    fn index(&self) -> u32 {
        self.id
    }

    fn make_indexed_key(key: Cow<[u8]>, _index: u32) -> Cow<[u8]> {
        key
    }

    fn value(&self) -> Vec<u8> {
        super::serialize(&self).expect("serializable")
    }

    fn set_index(&mut self, index: u32) {
        self.id = index;
    }
}

/// The length of one slot of a series.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[repr(u32)]
pub enum SlotSize {
    FiveMinutes = 0,
    TenMinutes = 1,
    FifteenMinutes = 2,
    ThirtyMinutes = 3,
    OneHour = 4,
}

/// The length of one window of a series, which is one series sample.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[repr(u32)]
pub enum WindowSize {
    SixHours = 0,
    TwelveHours = 1,
    OneDay = 2,
}

/// The state of a time series generation policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub enum PolicyState {
    /// The generation spec and the name can change, and the policy cannot be
    /// assigned.
    Draft,
    /// The generation spec is frozen and only the name can change. A policy
    /// never leaves this state.
    Fixed,
}

/// A time series generation policy to insert: its name, its generation spec,
/// its customer and its site.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NewTimeSeriesGenerationPolicy {
    pub name: String,
    pub raw_event_kind: RawEventKind,
    pub measure: Measure,
    pub group_by: Option<EndpointRole>,
    pub group_by_unit: GroupByUnit,
    pub counterpart_scope: CounterpartScope,
    pub slot_size: SlotSize,
    pub window_size: WindowSize,
    pub utc_offset: i32,
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub sensors: Vec<String>,
    pub time_series_type: Option<TimeSeriesTypeRef>,
    pub customer_id: u32,
    /// The token of the policy's site. `None` for the only site the sensors
    /// and all their listed channels are in; if they are in several, the
    /// policy is refused with
    /// [`SiteRequired`](TimeSeriesGenerationPolicyError::SiteRequired).
    pub site: Option<String>,
}

/// What uses a time series generation policy, by naming its decimal ID as a
/// source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PolicyUse {
    /// A timeseries training definition.
    Definition { name: String },
    /// A detector of an engine instance's applied or pending document, whose
    /// model is a timeseries model.
    Detector {
        instance: ModelInstance,
        detector_id: i32,
        /// Whether the applied document's detector names the policy.
        applied: bool,
        /// Whether the pending document's detector names the policy.
        pending: bool,
    },
    /// A Semi-supervised Engine (Hog) agent whose applied or pending
    /// document selects the policy in its `time_series_sources`.
    HogInstance {
        instance: ModelInstance,
        /// Whether the agent's `config` selects the policy.
        applied: bool,
        /// Whether the agent's `draft` selects the policy.
        pending: bool,
    },
    /// A timeseries model whose current classifier was trained on the
    /// policy.
    Model { name: String },
}

impl fmt::Display for PolicyUse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Definition { name } => write!(f, "training definition {name:?}"),
            Self::Detector {
                instance,
                detector_id,
                applied,
                pending,
            } => write!(
                f,
                "detector {detector_id} of the {} document of agent {:?} of node {}",
                documents(*applied, *pending),
                instance.agent_key,
                instance.node_id
            ),
            Self::HogInstance {
                instance,
                applied,
                pending,
            } => write!(
                f,
                "the {} document of Semi-supervised Engine agent {:?} of node {}",
                documents(*applied, *pending),
                instance.agent_key,
                instance.node_id
            ),
            Self::Model { name } => write!(f, "model {name:?}"),
        }
    }
}

/// Names the documents of an engine instance that use a policy: the applied
/// one, the pending one, or both.
fn documents(applied: bool, pending: bool) -> &'static str {
    match (applied, pending) {
        (true, true) => "applied and pending",
        (true, false) => "applied",
        _ => "pending",
    }
}

/// Lists `uses` for an error message.
fn list_uses(uses: &[PolicyUse]) -> String {
    uses.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// A refusal of a time series generation policy write.
///
/// It is returned inside the `anyhow::Error` of the refusing method, so a
/// caller can `downcast_ref` it.
///
/// The spec checks run as a policy is inserted and as a draft is updated, in
/// the order of the variants from `UnsupportedRawEventKind` to
/// `SiteRequired`, and the first that fails is returned. The site checks,
/// `UnknownSite`, `SensorsNotInSite` and `SiteRequired`, are the last of
/// them, made inside the transaction that writes the policy; an update that
/// leaves a fixed policy's spec as it is does not make them, and neither do
/// the other writers.
///
/// The name checks, `EmptyName` and then `NameTaken`, run after every spec
/// check. [`IndexedTable::update`] says where `NotFound`, `Changed` and
/// `SpecFixed` come in the order.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum TimeSeriesGenerationPolicyError {
    /// No time series generation policy has the ID.
    #[error("no time series generation policy has ID {id}")]
    NotFound { id: u32 },
    /// The stored name or generation spec is not the `old` of an update:
    /// somebody else changed the policy after it was read.
    ///
    /// It holds nothing of what is stored now.
    #[error(
        "time series generation policy {id} has changed since it was read; read it again before \
         updating it"
    )]
    Changed { id: u32 },
    /// An update changes the generation spec or the site of a fixed policy.
    #[error("time series generation policy {id} is fixed; only its name can change")]
    SpecFixed { id: u32 },
    /// An assignment names a draft without fixing it.
    #[error("time series generation policy {id} is a draft; fix the policy before assigning it")]
    Draft { id: u32 },
    /// An unassignment asks to fix the policy.
    #[error("time series generation policy {id} can be fixed only by assigning it")]
    FixWithoutAssignee { id: u32 },
    /// The assignee is not a Time Series Generator agent.
    #[error("agent {agent_key:?} of node {node_id} is not a Time Series Generator agent")]
    NotTimeSeriesGenerator { node_id: u32, agent_key: String },
    /// The assignee's node has no applied profile, or one of another
    /// customer.
    #[error("node {node_id} does not belong to customer {customer_id}")]
    CustomerMismatch {
        node_id: u32,
        /// The customer of the node's applied profile; `None` if it has none.
        node_customer_id: Option<u32>,
        customer_id: u32,
    },
    /// An entry of the policy's `sensors`, the first in order, is not a
    /// sensor name of its customer.
    #[error(
        "time series generation policy {id} reads {sensor:?}, which is not a sensor of customer \
         {customer_id}"
    )]
    NotSensorOfCustomer {
        id: u32,
        sensor: String,
        customer_id: u32,
    },
    /// The policy is in use, which refuses its unassignment and its delete.
    #[error("the time series generation policy is in use by {}", list_uses(.0))]
    PolicyInUse(Vec<PolicyUse>),
    /// The policy is in use, and the new assignee's Data Store is not the
    /// one the policy's series are kept in.
    #[error(
        "time series generation policy {id} is in use by {}; the generator's Data Store \
         {giganto_name:?} is not the policy's {data_store:?}",
        list_uses(uses)
    )]
    DataStoreMismatch {
        id: u32,
        data_store: Option<String>,
        /// The new assignee's `giganto_name`; `None` if it has none or an
        /// empty one.
        giganto_name: Option<String>,
        uses: Vec<PolicyUse>,
    },
    /// `raw_event_kind` is not one of the network raw event kinds.
    #[error("raw event kind {raw_event_kind:?} is not a network raw event kind")]
    UnsupportedRawEventKind { raw_event_kind: RawEventKind },
    /// `measure` sums a Conn field, and `raw_event_kind` is not Conn.
    #[error("a sum is measured only on Conn, not on {raw_event_kind:?}")]
    SumRequiresConn { raw_event_kind: RawEventKind },
    /// `utc_offset` is not a whole number of hours from −12 to +14 hours.
    #[error("UTC offset {utc_offset} is not a multiple of 3600 seconds from -43200 through 50400")]
    InvalidUtcOffset { utc_offset: i32 },
    /// `sensors` is empty, or has an empty name or a name twice.
    #[error("sensors must be one or more distinct, non-empty names")]
    InvalidSensors,
    /// `group_by` is `None`, and `group_by_unit` is not `Ip` or
    /// `counterpart_scope` is not `Any`.
    #[error("a policy without group_by has the group_by_unit Ip and the counterpart_scope Any")]
    UngroupedScope,
    /// A custom policy uses `OwnedNetwork`, which requires a time-series type.
    #[error("the group_by_unit OwnedNetwork requires a time-series type")]
    NetworkUnitNotSupported,
    /// A custom policy filters by the IP of the endpoint it groups by.
    #[error("a custom policy grouped by {group_by:?} cannot filter by the IP of that endpoint")]
    SameRoleAddressFilter { group_by: EndpointRole },
    /// The catalog has no time-series type of the id, or has it at another
    /// version.
    #[error("no time-series type {id:?} at version {version}")]
    UnknownTimeSeriesType { id: String, version: u32 },
    /// A spec value of a policy made from a type is not the type's.
    #[error("{field} differs from the time-series type's")]
    TypeMismatch {
        /// The name of the first policy field that differs.
        field: &'static str,
    },
    /// A policy made from a type filters by IP.
    #[error("a policy made from a time-series type cannot filter by IP")]
    AddressFilterWithType,
    /// The policy groups by an endpoint, and its customer has no internal
    /// address: no address whose narrowest containing network is an
    /// `Intranet` or `Gateway` network.
    #[error("customer {customer_id} has no Intranet or Gateway network to group by")]
    NoInternalNetwork { customer_id: u32 },
    /// The site given is not a site of the policy's customer.
    #[error("customer {customer_id} has no site {site:?}")]
    UnknownSite { customer_id: u32, site: String },
    /// Sensors of the policy are not in the policy's site and have no listed
    /// channel in it, as the customer's site table is stored, which includes
    /// changes that take effect at the next 5-minute boundary.
    #[error(
        "neither the sensor nor a channel of it is in site {site:?} of customer {customer_id}: {}",
        sensors.join(", ")
    )]
    SensorsNotInSite {
        customer_id: u32,
        site: String,
        /// Each such sensor, in the policy's order.
        sensors: Vec<String>,
    },
    /// No site is given, and the policy's sensors and their listed channels
    /// are in more than one site of its customer, as the site table is
    /// stored: one of the sites has to be chosen.
    #[error(
        "the sensors of the policy and their channels are in more than one site of customer \
         {customer_id}: {}; choose one",
        list_sites(sites)
    )]
    SiteRequired {
        customer_id: u32,
        /// Each site token with the policy's sensors that are in the site or
        /// have a listed channel in it; sites ordered by token, sensors in
        /// the policy's order.
        sites: Vec<(String, Vec<String>)>,
    },
    /// The name of a new policy, or the new name of a policy, is empty.
    #[error("a time series generation policy must have a name; enter one")]
    EmptyName,
    /// Another policy has the name.
    ///
    /// Names are unique over all customers, so that policy may belong to a
    /// customer the caller must not see. Only the name the caller sent is
    /// held, and nothing else of that policy.
    #[error(
        "the time series generation policy name {name:?} is already in use; choose another name"
    )]
    NameTaken { name: String },
}

/// Lists `sites` for an error message.
fn list_sites(sites: &[(String, Vec<String>)]) -> String {
    sites
        .iter()
        .map(|(site, sensors)| format!("{site} ({})", sensors.join(", ")))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Functions for the `time series generation policy` indexed map.
///
/// A time series generation policy ID is never reused: the Data Store keeps
/// a policy's time series, and the Time Series Generator its checkpoint,
/// under that ID after the policy is deleted. A policy is deleted with
/// [`remove_unused`](IndexedTable::remove_unused), or with
/// [`remove_customer_policies`](IndexedTable::remove_customer_policies), both
/// of which retire its ID, and the recycling `remove` writers are not
/// available for this table.
impl<'d> IndexedTable<'d, TimeSeriesGenerationPolicy> {
    /// Opens the `time series generation policy` table in the database.
    ///
    /// Returns `None` if the table does not exist.
    pub(super) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        IndexedMap::new(db, super::TIME_SERIES_GENERATION_POLICY)
            .map(IndexedTable::new)
            .ok()
    }

    /// Inserts a new policy, a [`PolicyState::Draft`] with no assignee and no
    /// Data Store, and returns its ID.
    ///
    /// The spec is checked first; the customer's networks, and its DAI sites
    /// for the site of the policy, are read in the transaction that writes
    /// the policy. The policy gets the site given, or else the only one its
    /// sensors and all their listed channels are in, from the beginning: its
    /// history is one row effective at `i64::MIN`. If the customer has no
    /// stored site, its default site is created in the same transaction.
    ///
    /// # Errors
    ///
    /// Returns a [`TimeSeriesGenerationPolicyError`] inside the error, and
    /// changes nothing, checked in this order: the first spec check that
    /// fails; `EmptyName` if the name is empty; `NameTaken` if a policy, of
    /// any customer, has the name. Returns an error, and changes nothing, if
    /// the database operation fails.
    /// Also refuses supplied moved sensors while confirmation release is in progress.
    pub fn insert(&self, policy: NewTimeSeriesGenerationPolicy) -> Result<u32> {
        self.insert_with_catalog(policy, time_series_types())
    }

    /// Inserts a new policy as [`insert`](Self::insert) does, checking a
    /// policy made from a type against `catalog`.
    pub(crate) fn insert_with_catalog(
        &self,
        policy: NewTimeSeriesGenerationPolicy,
        catalog: &[TimeSeriesType],
    ) -> Result<u32> {
        let networks = self.customer_networks()?;
        let dai = self.dai()?;
        let record = TimeSeriesGenerationPolicy {
            id: 0,
            name: policy.name,
            raw_event_kind: policy.raw_event_kind,
            measure: policy.measure,
            group_by: policy.group_by,
            group_by_unit: policy.group_by_unit,
            counterpart_scope: policy.counterpart_scope,
            slot_size: policy.slot_size,
            window_size: policy.window_size,
            utc_offset: policy.utc_offset,
            src_ip: policy.src_ip,
            dst_ip: policy.dst_ip,
            sensors: policy.sensors,
            time_series_type: policy.time_series_type,
            customer_id: policy.customer_id,
            state: PolicyState::Draft,
            assignee: None,
            data_store: None,
            creation_time: Timestamp::now(),
            // Set in the transaction, which reads the customer's sites.
            site: String::new(),
            site_history: Vec::new(),
        };
        check_spec(&record, catalog)?;
        self.write(|txn| {
            super::confirmation_release::check_source_change(
                self.indexed_map.db(),
                txn,
                &record.sensors,
                None,
            )?;
            dai.lock_customer(txn, record.customer_id)?;
            check_internal_network(&networks, txn, &record)?;
            let site = dai.policy_site(
                txn,
                record.customer_id,
                &record.sensors,
                policy.site.as_deref(),
            )?;
            let mut placed = record.clone();
            placed.reset_site(site);
            self.indexed_map
                .insert_with_transaction(placed, txn)
                .map_err(|error| name_refusal(error, &record.name))
        })
    }

    /// Updates the `TimeSeriesGenerationPolicy` from `old` to `new`, given
    /// `id`.
    ///
    /// Only the name, the generation spec and the site change. The stored
    /// policy is read first, as its state and customer decide the checks. The
    /// spec of a [`PolicyState::Draft`] policy is checked as
    /// [`insert`](Self::insert) checks it, in the same transaction as the
    /// write. The spec and the site of a [`PolicyState::Fixed`] policy cannot
    /// change, and are not checked.
    ///
    /// If `new` gives no site, a policy whose sensors stay as they are keeps
    /// its site, and a draft whose sensors change gets it as
    /// [`insert`](Self::insert) finds it. A change of the site or of the
    /// sensors of a draft replaces its whole site history with one row
    /// effective at `i64::MIN`; any other update keeps the history. If `old`
    /// gives no site, the stored one is not compared.
    ///
    /// # Errors
    ///
    /// Returns a [`TimeSeriesGenerationPolicyError`] inside the error, and
    /// changes nothing. For a draft that is `old`, checked in this order:
    /// the first spec check that fails; `EmptyName` if the new name is
    /// empty; `NameTaken` if another policy, of any customer, has it.
    /// Otherwise, checked in this order: `EmptyName`; `NotFound` if no
    /// policy has the ID; `Changed` if the stored policy is not `old`;
    /// `NameTaken`; `SpecFixed` if the policy is fixed and `new` has another
    /// spec or gives another site. Returns an error, and changes nothing, if
    /// the database operation fails.
    /// Also refuses supplied moved sensors while confirmation release is in progress.
    pub fn update(&mut self, id: u32, old: &Update, new: &Update) -> Result<()> {
        self.update_with_catalog(id, old, new, time_series_types())
    }

    /// Updates the policy as [`update`](Self::update) does, checking a draft
    /// made from a type against `catalog`.
    pub(crate) fn update_with_catalog(
        &self,
        id: u32,
        old: &Update,
        new: &Update,
        catalog: &[TimeSeriesType],
    ) -> Result<()> {
        let networks = self.customer_networks()?;
        let dai = self.dai()?;
        self.write_by_id(id, |txn| {
            super::confirmation_release::check_source_change(
                self.indexed_map.db(),
                txn,
                &new.sensors,
                None,
            )?;
            let mut new = Cow::Borrowed(new);
            // An unknown ID, a stored policy that is not `old`, and an empty
            // or a taken name are refused by the write below, whose refusals
            // `update_refusal` gives their types; a fixed policy's spec is
            // refused by `Update::apply`.
            if let Some(stored) = self.get_by_id_in_transaction(id, txn)?
                && stored.state == PolicyState::Draft
                && old.verify(&stored)
            {
                if stored
                    .sensors
                    .iter()
                    .any(|sensor| !new.sensors.contains(sensor))
                {
                    super::confirmation_release::remember_policy(
                        self.indexed_map.db(),
                        txn,
                        &stored,
                    )?;
                }
                let kept = same_sensors(&new.sensors, &stored.sensors).then(|| stored.site.clone());
                let updated = new.apply(stored)?;
                check_spec(&updated, catalog)?;
                dai.lock_customer(txn, updated.customer_id)?;
                check_internal_network(&networks, txn, &updated)?;
                let site = dai.policy_site(
                    txn,
                    updated.customer_id,
                    &updated.sensors,
                    new.site.as_deref().or(kept.as_deref()),
                )?;
                new.to_mut().site = Some(site);
            }
            self.indexed_map
                .update_with_transaction(id, old, new.as_ref(), txn)
                .map_err(|error| update_refusal(error, id, &new.name))
        })
    }

    /// Moves a [`PolicyState::Draft`] policy to [`PolicyState::Fixed`].
    ///
    /// Fixing a fixed policy changes nothing and succeeds. Nothing moves a
    /// policy back to a draft.
    ///
    /// # Errors
    ///
    /// Returns [`TimeSeriesGenerationPolicyError::NotFound`] inside the error
    /// if no policy has the ID. Returns an error, and changes nothing, if the
    /// database operation fails.
    pub fn fix(&self, id: u32) -> Result<()> {
        self.write(|txn| {
            let mut policy = self.policy_for_update(txn, id)?;
            if policy.state == PolicyState::Fixed {
                return Ok(());
            }
            policy.state = PolicyState::Fixed;
            self.put_row(txn, &policy)
        })
    }

    /// Assigns the policy to the Time Series Generator agent `assignee`, or
    /// unassigns it if `assignee` is `None`, in one transaction.
    ///
    /// With `fix`, a draft is fixed and assigned in the same transaction; a
    /// refused assignment leaves it a draft. An assignment sets
    /// `data_store` to the generator's applied `giganto_name`, or to `None`
    /// if it has none or an empty one; an unassignment leaves it as it is.
    /// A policy left without sensors by confirmation release cannot be assigned
    /// until sensors are supplied again.
    ///
    /// # Errors
    ///
    /// Returns a [`TimeSeriesGenerationPolicyError`] inside the error, and
    /// changes nothing, checked in this order: `NotFound`. For an
    /// unassignment: `FixWithoutAssignee` if `fix` is set; `PolicyInUse`
    /// while the policy is in use. For an assignment: `Draft` if the policy
    /// is a draft and `fix` is not set; `NotTimeSeriesGenerator` if
    /// `assignee` is not an [`AgentKind::TimeSeriesGenerator`] agent;
    /// `CustomerMismatch` if the assignee's node has no applied profile or
    /// one of another customer; `NotSensorOfCustomer`, naming the first
    /// entry of the policy's `sensors` that is not a sensor name of its
    /// customer;
    /// `DataStoreMismatch` while the policy is in use, unless the
    /// generator's `giganto_name` is non-empty and equals `data_store`.
    /// Returns an error, and changes nothing, if the database operation
    /// fails, or if confirmation release left the policy without sensors. The
    /// latter returns [`crate::ConfirmationSourcesRemoved::Policy`], checked
    /// after `Draft` and before
    /// `NotTimeSeriesGenerator`.
    pub fn assign(&self, id: u32, assignee: Option<&ModelInstance>, fix: bool) -> Result<()> {
        let db = self.indexed_map.db();
        let nodes = NodeTable::open(db).context("node table must be present")?;
        let agents = Map::open(db, super::AGENTS).context("agent table must be present")?;
        self.write(|txn| {
            let mut policy = self.policy_for_update(txn, id)?;
            let Some(assignee) = assignee else {
                if fix {
                    return Err(TimeSeriesGenerationPolicyError::FixWithoutAssignee { id }.into());
                }
                let uses = uses_in_transaction(db, txn, id)?;
                if !uses.is_empty() {
                    return Err(TimeSeriesGenerationPolicyError::PolicyInUse(uses).into());
                }
                policy.assignee = None;
                return self.put_row(txn, &policy);
            };

            if policy.state == PolicyState::Draft && !fix {
                return Err(TimeSeriesGenerationPolicyError::Draft { id }.into());
            }
            if super::confirmation_release::is_released_empty(
                db,
                txn,
                b"policy",
                &id.to_be_bytes(),
                policy.sensors.is_empty(),
            )? {
                return Err(crate::ConfirmationSourcesRemoved::Policy { id }.into());
            }
            let agent_key = engine_instance_key(assignee.node_id, &assignee.agent_key);
            let stored = txn
                .get_for_update_cf(agents.cf, &agent_key, EXCLUSIVE)
                .context("cannot read agent")?;
            let generator = stored
                .as_deref()
                .map(|value| Agent::from_key_value(&agent_key, value))
                .transpose()?
                .filter(|agent| agent.kind == AgentKind::TimeSeriesGenerator);
            let (Some(agent), Some(stored)) = (generator, stored) else {
                return Err(TimeSeriesGenerationPolicyError::NotTimeSeriesGenerator {
                    node_id: assignee.node_id,
                    agent_key: assignee.agent_key.clone(),
                }
                .into());
            };
            // Writing the agent row back unchanged makes a removal of the
            // agent, which deletes the row and clears its assignments,
            // conflict with this assignment whichever commits second.
            agents.put_with_transaction(&agent_key, &stored, txn)?;
            let customer_id = policy.customer_id;
            let node_customer_id = nodes
                .applied_profile_in_transaction(assignee.node_id, txn)?
                .map(|profile| profile.customer_id);
            if node_customer_id != Some(customer_id) {
                return Err(TimeSeriesGenerationPolicyError::CustomerMismatch {
                    node_id: assignee.node_id,
                    node_customer_id,
                    customer_id,
                }
                .into());
            }
            for sensor in &policy.sensors {
                if !nodes.is_sensor_name_in_transaction(txn, customer_id, sensor)? {
                    return Err(TimeSeriesGenerationPolicyError::NotSensorOfCustomer {
                        id,
                        sensor: sensor.clone(),
                        customer_id,
                    }
                    .into());
                }
            }
            let giganto_name = giganto_name(&agent);
            let uses = uses_in_transaction(db, txn, id)?;
            if !uses.is_empty() && (giganto_name.is_none() || giganto_name != policy.data_store) {
                return Err(TimeSeriesGenerationPolicyError::DataStoreMismatch {
                    id,
                    data_store: policy.data_store.clone(),
                    giganto_name,
                    uses,
                }
                .into());
            }

            policy.state = PolicyState::Fixed;
            policy.assignee = Some(assignee.clone());
            policy.data_store = giganto_name;
            self.put_row(txn, &policy)
        })
    }

    /// Deletes the policy unless it is in use, reading its uses and
    /// deleting it in one transaction, and returns its key. Its ID is
    /// retired, so no later insert is given it.
    ///
    /// # Errors
    ///
    /// Returns a [`TimeSeriesGenerationPolicyError`] inside the error, and
    /// changes nothing: `NotFound` if no policy has the ID; `PolicyInUse`,
    /// listing every use, while the policy is in use. Returns an error, and
    /// changes nothing, if the database operation fails.
    pub fn remove_unused(&self, id: u32) -> Result<Vec<u8>> {
        let db = self.indexed_map.db();
        self.write(|txn| {
            let policy = self.policy_for_update(txn, id)?;
            super::confirmation_release::remember_policy(db, txn, &policy)?;
            let uses = uses_in_transaction(db, txn, id)?;
            if !uses.is_empty() {
                return Err(TimeSeriesGenerationPolicyError::PolicyInUse(uses).into());
            }
            self.indexed_map
                .deactivate_with_transaction(id, txn)
                .map_err(|error| match error.downcast_ref() {
                    Some(EntryError::NotFound) => {
                        TimeSeriesGenerationPolicyError::NotFound { id }.into()
                    }
                    _ => error,
                })
        })
    }

    /// Deletes every policy of the customer `customer_id`, in use or not, in
    /// one transaction, and returns their IDs in ascending order. Their IDs
    /// are retired, so no later insert is given one.
    ///
    /// This is for the deletion of the customer only. Any other delete goes
    /// through [`remove_unused`](Self::remove_unused), which refuses a policy
    /// in use.
    ///
    /// # Errors
    ///
    /// Returns an error, and changes nothing, if the database operation
    /// fails.
    pub fn remove_customer_policies(&self, customer_id: u32) -> Result<Vec<u32>> {
        let db = self.indexed_map.db();
        let committed_index = || {
            db.get_cf(self.indexed_map.cf(), [])
                .context("cannot read the time series generation policy index")
        };
        self.write(|txn| {
            let index = committed_index()?;
            let mut ids: Vec<u32> = self
                .scan(txn)?
                .into_iter()
                .filter(|policy| policy.customer_id == customer_id)
                .map(|policy| policy.id)
                .collect();
            ids.sort_unstable();
            #[cfg(test)]
            super::run_hook(super::HookPoint::PolicyScan, db);
            for &id in &ids {
                if let Some(policy) = self.get_by_id_in_transaction(id, txn)? {
                    super::confirmation_release::remember_policy(db, txn, &policy)?;
                }
                if let Err(error) = self.indexed_map.deactivate_with_transaction(id, txn) {
                    // The ID is one the scan found, not the caller's: either
                    // somebody else deleted the policy since, or the index
                    // is damaged.
                    if committed_index()? != index {
                        return Err(crate::util::conflict(
                            "a time series generation policy changed",
                        ));
                    }
                    return Err(EntryError::untyped(error));
                }
            }
            Ok(ids)
        })
    }

    /// Clears, within `txn`, every assignment to `instance`, leaving each
    /// policy's `data_store` as it is.
    ///
    /// The policies it clears are read for update, so a concurrent change
    /// of one conflicts with `txn`; the scan that finds them is not tracked.
    pub(crate) fn unassign_in_transaction(
        &self,
        txn: &Txn<'_>,
        instance: &ModelInstance,
    ) -> Result<()> {
        for scanned in self.scan(txn)? {
            if scanned.assignee.as_ref() != Some(instance) {
                continue;
            }
            let Some(mut policy) = self.get_by_id_in_transaction(scanned.id, txn)? else {
                continue;
            };
            if policy.assignee.as_ref() != Some(instance) {
                continue;
            }
            policy.assignee = None;
            self.put_row(txn, &policy)?;
        }
        Ok(())
    }

    /// Gives the policy `id` the site `site` from `effective_time` on, within
    /// `txn`, and leaves everything else of it as it is.
    ///
    /// The index and the policy are read for update, so a concurrent change,
    /// rename or deletion of the policy conflicts with `txn` whichever
    /// commits first. A policy deleted before is left deleted.
    pub(super) fn move_in_transaction(
        &self,
        txn: &Txn<'_>,
        id: u32,
        site: &str,
        effective_time: i64,
    ) -> Result<()> {
        let Some(mut policy) = self
            .get_by_id_in_transaction(id, txn)
            .with_context(|| format!("cannot read time series generation policy {id}"))?
        else {
            return Ok(());
        };
        policy.move_to_site(site, effective_time);
        self.put_row(txn, &policy)
    }

    /// Returns the policies assigned to `instance`, in name order.
    pub(crate) fn assigned_to(
        &self,
        instance: &ModelInstance,
    ) -> Result<Vec<TimeSeriesGenerationPolicy>> {
        let mut policies = Vec::new();
        for policy in self.iter(rocksdb::Direction::Forward, None) {
            let policy = policy?;
            if policy.assignee.as_ref() == Some(instance) {
                policies.push(policy);
            }
        }
        Ok(policies)
    }

    /// Returns the uses of the policy `id`, as
    /// [`Store::time_series_generation_policy_uses`](crate::Store::time_series_generation_policy_uses)
    /// describes them.
    pub(crate) fn uses(&self, id: u32) -> Result<Vec<PolicyUse>> {
        let db = self.indexed_map.db();
        let definitions = TrainingDefinitions::open(db)
            .context("training definition table must be present")?
            .all()?;
        let rows = EngineInstances::open(db)
            .context("engine instance table must be present")?
            .all()?;
        let models = IndexedTable::<Model>::open(db)
            .context("model table must be present")?
            .iter(rocksdb::Direction::Forward, None)
            .collect::<Result<Vec<_>>>()?;
        let mut hogs = Vec::new();
        for agent in Table::<Agent>::open(db)
            .context("agent table must be present")?
            .iter(rocksdb::Direction::Forward, None)
        {
            let agent = agent.context("cannot read agents")?;
            if agent.kind == AgentKind::SemiSupervised {
                hogs.push(agent);
            }
        }
        Ok(collect_uses(id, &definitions, &rows, &hogs, &models))
    }

    /// Returns the policy `id` as `txn` sees it, or `None` if no policy has
    /// the ID.
    ///
    /// The index and the policy are read for update, and the policy is
    /// written back unchanged, so that a concurrent change or removal of it
    /// conflicts with `txn` whichever of the two commits first.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub(crate) fn read_for_update_in_transaction(
        &self,
        txn: &Txn<'_>,
        id: u32,
    ) -> Result<Option<TimeSeriesGenerationPolicy>> {
        let Some(policy) = self
            .get_by_id_in_transaction(id, txn)
            .with_context(|| format!("cannot read time series generation policy {id}"))?
        else {
            return Ok(None);
        };
        self.put_row(txn, &policy)?;
        Ok(Some(policy))
    }

    /// Returns the policy `id` as `snapshot` holds it, or `None` if no policy has
    /// the ID.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub(crate) fn get_in_snapshot(
        &self,
        snapshot: &rocksdb::SnapshotWithThreadMode<'_, OptimisticTransactionDB>,
        id: u32,
    ) -> Result<Option<TimeSeriesGenerationPolicy>> {
        let cf = self.indexed_map.cf();
        let Some(index) = snapshot
            .get_cf(cf, [])
            .context("cannot read the time series generation policy index")?
        else {
            return Ok(None);
        };
        let index = KeyIndex::from_bytes(index)?;
        let Some(key) = index.get(id)? else {
            return Ok(None);
        };
        snapshot
            .get_cf(
                cf,
                TimeSeriesGenerationPolicy::make_indexed_key(Cow::Borrowed(key), id),
            )
            .with_context(|| format!("cannot read time series generation policy {id}"))?
            .map(|value| super::deserialize(&value))
            .transpose()
    }

    /// Returns each policy's id with all of the policy's sensors, in the
    /// policy's order, reading the policies from one snapshot.
    ///
    /// Whether a sensor still belongs to the policy's customer, or to a node
    /// at all, is not looked at.
    pub(crate) fn policy_sensors(&self) -> Result<HashMap<u32, Vec<String>>> {
        let snapshot = self.indexed_map.db().snapshot();
        Ok(self
            .scan_in_snapshot(&snapshot)?
            .into_iter()
            .map(|policy| (policy.id, policy.sensors))
            .collect())
    }

    /// Returns the policy `id`, read for update within `txn`, refusing an ID
    /// no policy has.
    fn policy_for_update(&self, txn: &Txn<'_>, id: u32) -> Result<TimeSeriesGenerationPolicy> {
        self.get_by_id_in_transaction(id, txn)?
            .ok_or_else(|| TimeSeriesGenerationPolicyError::NotFound { id }.into())
    }

    /// Writes `policy` over its stored row within `txn`. Its name, and so
    /// its key and the index, must be the stored one.
    pub(super) fn put_row(&self, txn: &Txn<'_>, policy: &TimeSeriesGenerationPolicy) -> Result<()> {
        if !policy.sensors.is_empty() {
            super::confirmation_release::clear_empty(
                self.indexed_map.db(),
                txn,
                b"policy",
                &policy.id.to_be_bytes(),
            )?;
        }
        txn.put_cf(
            self.indexed_map.cf(),
            policy.indexed_key(),
            Indexable::value(policy),
        )
        .context("failed to write time series generation policy")
    }

    /// Returns every policy as `txn` sees it, ordered by name.
    ///
    /// The scan is not tracked by `txn`: a policy written after it does not
    /// conflict with the transaction.
    pub(super) fn scan(&self, txn: &Txn<'_>) -> Result<Vec<TimeSeriesGenerationPolicy>> {
        policies_from(txn.iterator_cf(self.indexed_map.cf(), IteratorMode::Start))
    }

    /// Returns every policy as `snapshot` holds it, ordered by name.
    pub(super) fn scan_in_snapshot(
        &self,
        snapshot: &Snapshot<'_>,
    ) -> Result<Vec<TimeSeriesGenerationPolicy>> {
        policies_from(snapshot.iterator_cf(self.indexed_map.cf(), IteratorMode::Start))
    }

    /// Opens the DAI configuration tables of the policy's database.
    fn dai(&self) -> Result<Dai<'_>> {
        Dai::open(self.indexed_map.db()).context("DAI configuration tables must be present")
    }

    /// Opens the `customer networks` table of the policy's database.
    fn customer_networks(&self) -> Result<OwnedNetworkTable<'_>> {
        OwnedNetworkTable::open(self.indexed_map.db())
            .context("customer networks table must be present")
    }

    /// Runs `attempt` in an optimistic transaction and commits it, retrying
    /// from the start on a commit conflict. A refusal `attempt` returns ends
    /// the write without committing.
    fn write<T>(&self, mut attempt: impl FnMut(&Txn<'_>) -> Result<T>) -> Result<T> {
        let db = self.indexed_map.db();
        crate::util::retry_on_contention(|| {
            let txn = db.transaction();
            let value = attempt(&txn)?;
            #[cfg(test)]
            super::run_hook(super::HookPoint::PolicyCommit, db);
            txn.commit()
                .context("failed to commit time series generation policy changes")?;
            Ok(value)
        })
    }

    /// Runs `attempt`, a write of the policy `id`, as [`write`](Self::write)
    /// does, and also from the start if it fails after the index or the
    /// policy changed during it.
    ///
    /// The index, the row it leads to and the customer's sites are read one
    /// after the other. If the policy is renamed or deleted in between, the
    /// row is missing or another policy's, and if a site write moves it, the
    /// sites are not those its stored site is of. What `attempt` returns is
    /// then not a refusal of either state. A commit would find the conflict;
    /// a refusal never gets there.
    fn write_by_id<T>(&self, id: u32, mut attempt: impl FnMut(&Txn<'_>) -> Result<T>) -> Result<T> {
        // An ID the index does not have reads as an error, and is refused by
        // the write.
        let stored = || self.get_by_id(id).ok().flatten();
        self.write(|txn| {
            let index = self.index_row(txn)?;
            let policy = stored();
            attempt(txn).or_else(|error| {
                if self.index_row(txn).is_ok_and(|now| now != index) || stored() != policy {
                    bail!("Resource busy: the time series generation policy changed");
                }
                Err(error)
            })
        })
    }

    /// Returns the stored index row, which every insert, rename and delete
    /// of a policy changes.
    fn index_row(&self, txn: &Txn<'_>) -> Result<Option<Vec<u8>>> {
        txn.get_cf(self.indexed_map.cf(), [])
            .context("cannot read the time series generation policy index")
    }
}

/// Returns the policies of `rows`, the rows of the table, in their order.
fn policies_from(
    rows: impl Iterator<Item = Result<(Box<[u8]>, Box<[u8]>), rocksdb::Error>>,
) -> Result<Vec<TimeSeriesGenerationPolicy>> {
    let mut policies = Vec::new();
    for row in rows {
        let (key, value) = row.context("cannot read time series generation policies")?;
        if !key.is_empty() {
            policies.push(super::deserialize(&value)?);
        }
    }
    Ok(policies)
}

/// Returns the [`TimeSeriesGenerationPolicyError`] for a refusal of `name` by
/// the indexed map, and any other `error` as it is.
fn name_refusal(error: anyhow::Error, name: &str) -> anyhow::Error {
    match error.downcast_ref() {
        Some(EntryError::Empty) => TimeSeriesGenerationPolicyError::EmptyName.into(),
        Some(EntryError::Taken) => TimeSeriesGenerationPolicyError::NameTaken {
            name: name.to_string(),
        }
        .into(),
        _ => error,
    }
}

/// Returns the [`TimeSeriesGenerationPolicyError`] for a refusal by the
/// indexed map of an update of the policy `id` to `name`, and any other
/// `error` as it is.
fn update_refusal(error: anyhow::Error, id: u32, name: &str) -> anyhow::Error {
    match error.downcast_ref() {
        Some(EntryError::NotFound) => TimeSeriesGenerationPolicyError::NotFound { id }.into(),
        Some(EntryError::Changed) => TimeSeriesGenerationPolicyError::Changed { id }.into(),
        _ => name_refusal(error, name),
    }
}

/// Checks the spec of `policy`, the checks that need no database read, and
/// returns the first that fails. A policy made from a type is checked
/// against `catalog`.
fn check_spec(
    policy: &TimeSeriesGenerationPolicy,
    catalog: &[TimeSeriesType],
) -> Result<(), TimeSeriesGenerationPolicyError> {
    use TimeSeriesGenerationPolicyError as E;

    if !NETWORK_RAW_EVENT_KINDS.contains(&policy.raw_event_kind) {
        return Err(E::UnsupportedRawEventKind {
            raw_event_kind: policy.raw_event_kind,
        });
    }
    if matches!(policy.measure, Measure::Sum(_)) && policy.raw_event_kind != RawEventKind::Conn {
        return Err(E::SumRequiresConn {
            raw_event_kind: policy.raw_event_kind,
        });
    }
    if policy.utc_offset % UTC_OFFSET_STEP != 0
        || !(MIN_UTC_OFFSET..=MAX_UTC_OFFSET).contains(&policy.utc_offset)
    {
        return Err(E::InvalidUtcOffset {
            utc_offset: policy.utc_offset,
        });
    }
    let mut seen = HashSet::with_capacity(policy.sensors.len());
    if policy.sensors.is_empty()
        || policy
            .sensors
            .iter()
            .any(|sensor| sensor.is_empty() || !seen.insert(sensor.as_str()))
    {
        return Err(E::InvalidSensors);
    }
    if policy.group_by.is_none()
        && (policy.group_by_unit != GroupByUnit::Ip
            || policy.counterpart_scope != CounterpartScope::Any)
    {
        return Err(E::UngroupedScope);
    }
    if policy.group_by_unit == GroupByUnit::OwnedNetwork && policy.time_series_type.is_none() {
        return Err(E::NetworkUnitNotSupported);
    }
    let Some(type_ref) = &policy.time_series_type else {
        let same_role_filter = match policy.group_by {
            Some(EndpointRole::Source) => policy.src_ip.is_some(),
            Some(EndpointRole::Destination) => policy.dst_ip.is_some(),
            None => false,
        };
        if let (true, Some(group_by)) = (same_role_filter, policy.group_by) {
            return Err(E::SameRoleAddressFilter { group_by });
        }
        return Ok(());
    };
    let Some(ts_type) = find_time_series_type(catalog, &type_ref.id)
        .filter(|ts_type| ts_type.version == type_ref.version)
    else {
        return Err(E::UnknownTimeSeriesType {
            id: type_ref.id.clone(),
            version: type_ref.version,
        });
    };
    if let Some(field) = first_type_mismatch(policy, ts_type) {
        return Err(E::TypeMismatch { field });
    }
    if policy.src_ip.is_some() || policy.dst_ip.is_some() {
        return Err(E::AddressFilterWithType);
    }
    Ok(())
}

/// Returns the name of the first spec field of `policy` that is not the
/// value of `ts_type`, comparing the fields a type fixes in the order of
/// [`TimeSeriesType`]; `None` if every one is the type's.
fn first_type_mismatch(
    policy: &TimeSeriesGenerationPolicy,
    ts_type: &TimeSeriesType,
) -> Option<&'static str> {
    [
        (
            "raw_event_kind",
            policy.raw_event_kind == ts_type.raw_event_kind,
        ),
        ("measure", policy.measure == ts_type.measure),
        ("group_by", policy.group_by == Some(ts_type.group_by)),
        (
            "group_by_unit",
            policy.group_by_unit == ts_type.group_by_unit,
        ),
        (
            "counterpart_scope",
            policy.counterpart_scope == ts_type.counterpart_scope,
        ),
        ("slot_size", policy.slot_size == ts_type.slot_size),
        ("window_size", policy.window_size == ts_type.window_size),
    ]
    .into_iter()
    .find_map(|(field, same)| (!same).then_some(field))
}

/// Checks, within `txn`, that the customer of a `policy` that groups by an
/// endpoint has at least one internal address, the
/// [`OwnedNetworkSet::internal_group`](crate::OwnedNetworkSet::internal_group)
/// of its networks defining the addresses eligible for either unit. The
/// customer's networks are read for update, so a concurrent change of them
/// conflicts with `txn`.
fn check_internal_network(
    networks: &OwnedNetworkTable<'_>,
    txn: &Txn<'_>,
    policy: &TimeSeriesGenerationPolicy,
) -> Result<()> {
    if policy.group_by.is_none() {
        return Ok(());
    }
    let has_internal = networks
        .get_in_transaction(txn, policy.customer_id)?
        .is_some_and(|set| !set.internal_groups().is_empty());
    if has_internal {
        Ok(())
    } else {
        Err(TimeSeriesGenerationPolicyError::NoInternalNetwork {
            customer_id: policy.customer_id,
        }
        .into())
    }
}

/// Returns the applied `giganto_name` of a Time Series Generator agent;
/// `None` if its configuration has none or an empty one.
fn giganto_name(agent: &Agent) -> Option<String> {
    let config = agent.config.as_ref()?;
    let table = config.as_ref().parse::<toml::Table>().ok()?;
    table
        .get(GIGANTO_NAME)?
        .as_str()
        .filter(|name| !name.is_empty())
        .map(str::to_string)
}

/// Returns the uses of the policy `id` as `txn` sees them, reading every
/// training definition, `engine instances` row, Semi-supervised Engine agent
/// row and model it examines for update, so a concurrent change of one
/// conflicts with `txn`. The scans that find them are not tracked.
fn uses_in_transaction(
    db: &OptimisticTransactionDB,
    txn: &Txn<'_>,
    id: u32,
) -> Result<Vec<PolicyUse>> {
    let training_definitions =
        TrainingDefinitions::open(db).context("training definition table must be present")?;
    let mut definitions = Vec::new();
    for scanned in training_definitions.scan(txn)? {
        if let Some(definition) = training_definitions.get_for_update(txn, &scanned.name)? {
            definitions.push(definition);
        }
    }
    let engine_instances =
        EngineInstances::open(db).context("engine instance table must be present")?;
    let mut rows = Vec::new();
    for (instance, _) in engine_instances.scan(txn)? {
        let key = engine_instance_key(instance.node_id, &instance.agent_key);
        if let Some(row) = engine_instances.get_for_update(txn, &key)? {
            rows.push((instance, row));
        }
    }
    let agents = Map::open(db, super::AGENTS).context("agent table must be present")?;
    let mut hogs = Vec::new();
    for entry in txn.iterator_cf(agents.cf, IteratorMode::Start) {
        let (key, value) = entry.context("cannot read agents")?;
        if Agent::from_key_value(&key, &value)?.kind != AgentKind::SemiSupervised {
            continue;
        }
        let Some(value) = txn
            .get_for_update_cf(agents.cf, &key, EXCLUSIVE)
            .context("cannot read agent")?
        else {
            continue;
        };
        let agent = Agent::from_key_value(&key, &value)?;
        if agent.kind == AgentKind::SemiSupervised {
            hogs.push(agent);
        }
    }
    let model_table = IndexedTable::<Model>::open(db).context("model table must be present")?;
    let mut models = Vec::new();
    for scanned in model_table.scan(txn)? {
        if let Some(model) = model_table.load_model_by_name_in_transaction(&scanned.name, txn)? {
            models.push(model);
        }
    }
    #[cfg(test)]
    super::config_revision::run_hook(super::HookPoint::PolicyUses, db);
    Ok(collect_uses(id, &definitions, &rows, &hogs, &models))
}

/// Returns whether `document`, a document of a Semi-supervised Engine agent,
/// selects the policy `id`: whether its `time_series_sources` has an entry
/// that is a string parsing as `id`.
fn selects(document: Option<&AgentConfig>, id: u32) -> bool {
    document.is_some_and(|document| time_series_source_ids(document.as_ref()).contains(&id))
}

/// Returns the uses of the policy `id` among `definitions`, `rows`, `hogs`
/// and `models`: the timeseries definitions, in the order given, then the
/// detectors of timeseries models, in the order of `rows`, then detector id,
/// that name the policy's decimal ID as a source, then the Semi-supervised
/// Engine agents of `hogs` whose `config` or `draft` selects the policy, in
/// node id, then agent key order, then the timeseries models, in the order
/// given, that name the policy's decimal ID as a source.
///
/// A detector's model is timeseries if the model record of its name has the
/// timeseries method. Engine documents name only stored models, and a model
/// cannot be deleted while a detector names it, so every detector's model is
/// among `models`.
fn collect_uses(
    id: u32,
    definitions: &[TrainingDefinition],
    rows: &[(ModelInstance, EngineInstanceRow)],
    hogs: &[Agent],
    models: &[Model],
) -> Vec<PolicyUse> {
    let source = id.to_string();
    let timeseries_kind = ClusteringMethod::Timeseries.to_string();
    let model_is_timeseries = |name: &str| {
        models
            .iter()
            .any(|model| model.name == name && model.kind == timeseries_kind)
    };

    let mut uses: Vec<PolicyUse> = definitions
        .iter()
        .filter(|definition| {
            definition.method == ModelMethod::Timeseries && definition.sources.contains(&source)
        })
        .map(|definition| PolicyUse::Definition {
            name: definition.name.clone(),
        })
        .collect();

    for (instance, row) in rows {
        let mut detectors: BTreeMap<i32, (bool, bool)> = BTreeMap::new();
        let names_policy = |detector: &&super::EngineDetectorRef| {
            detector.sources.contains(&source) && model_is_timeseries(&detector.model)
        };
        for detector in row.applied.detectors.iter().filter(names_policy) {
            detectors.entry(detector.id).or_default().0 = true;
        }
        for detector in row.pending.detectors.iter().filter(names_policy) {
            detectors.entry(detector.id).or_default().1 = true;
        }
        uses.extend(
            detectors
                .into_iter()
                .map(|(detector_id, (applied, pending))| PolicyUse::Detector {
                    instance: instance.clone(),
                    detector_id,
                    applied,
                    pending,
                }),
        );
    }

    let mut hog_uses: Vec<(&Agent, bool, bool)> = hogs
        .iter()
        .filter_map(|agent| {
            let applied = selects(agent.config.as_ref(), id);
            let pending = selects(agent.draft.as_ref(), id);
            (applied || pending).then_some((agent, applied, pending))
        })
        .collect();
    hog_uses.sort_unstable_by(|(a, ..), (b, ..)| (a.node_id, &a.key).cmp(&(b.node_id, &b.key)));
    uses.extend(
        hog_uses
            .into_iter()
            .map(|(agent, applied, pending)| PolicyUse::HogInstance {
                instance: ModelInstance {
                    node_id: agent.node_id,
                    agent_key: agent.key.clone(),
                },
                applied,
                pending,
            }),
    );

    uses.extend(
        models
            .iter()
            .filter(|model| {
                model.kind == timeseries_kind && model.trained_sources.contains(&source)
            })
            .map(|model| PolicyUse::Model {
                name: model.name.clone(),
            }),
    );
    uses
}

/// Returns whether two lists of distinct sensors name the same ones, in
/// whatever order.
fn same_sensors(a: &[String], b: &[String]) -> bool {
    a.len() == b.len() && {
        let names: HashSet<&String> = a.iter().collect();
        b.iter().all(|sensor| names.contains(sensor))
    }
}

/// The name, the generation spec and the site of a policy, for
/// [`IndexedTable::update`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Update {
    pub name: String,
    pub raw_event_kind: RawEventKind,
    pub measure: Measure,
    pub group_by: Option<EndpointRole>,
    pub group_by_unit: GroupByUnit,
    pub counterpart_scope: CounterpartScope,
    pub slot_size: SlotSize,
    pub window_size: WindowSize,
    pub utc_offset: i32,
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub sensors: Vec<String>,
    pub time_series_type: Option<TimeSeriesTypeRef>,
    /// The token of the policy's site.
    ///
    /// `None` in the old value does not compare the site. In the new value it
    /// keeps the site while the sensors stay as they are, and otherwise finds
    /// it as [`NewTimeSeriesGenerationPolicy::site`] describes.
    pub site: Option<String>,
}

impl Update {
    /// Returns whether the generation spec is that of `value`, and the site
    /// too if one is given; the name is not part of it.
    fn same_spec(&self, value: &TimeSeriesGenerationPolicy) -> bool {
        self.raw_event_kind == value.raw_event_kind
            && self.measure == value.measure
            && self.group_by == value.group_by
            && self.group_by_unit == value.group_by_unit
            && self.counterpart_scope == value.counterpart_scope
            && self.slot_size == value.slot_size
            && self.window_size == value.window_size
            && self.utc_offset == value.utc_offset
            && self.src_ip == value.src_ip
            && self.dst_ip == value.dst_ip
            && self.sensors == value.sensors
            && self.time_series_type == value.time_series_type
            && self.site.as_ref().is_none_or(|site| *site == value.site)
    }
}

impl From<TimeSeriesGenerationPolicy> for Update {
    fn from(input: TimeSeriesGenerationPolicy) -> Self {
        Self {
            name: input.name,
            raw_event_kind: input.raw_event_kind,
            measure: input.measure,
            group_by: input.group_by,
            group_by_unit: input.group_by_unit,
            counterpart_scope: input.counterpart_scope,
            slot_size: input.slot_size,
            window_size: input.window_size,
            utc_offset: input.utc_offset,
            src_ip: input.src_ip,
            dst_ip: input.dst_ip,
            sensors: input.sensors,
            time_series_type: input.time_series_type,
            site: Some(input.site),
        }
    }
}

impl IndexedMapUpdate for Update {
    type Entry = TimeSeriesGenerationPolicy;

    fn key(&self) -> Option<Cow<'_, [u8]>> {
        Some(Cow::Borrowed(self.name.as_bytes()))
    }

    /// Applies the name, the generation spec and the site, if one is given, to
    /// the stored `value`, refusing a change of a fixed policy's spec or site.
    ///
    /// A change of the site or of the sensors restarts the site history.
    fn apply(&self, mut value: Self::Entry) -> Result<Self::Entry, anyhow::Error> {
        if value.state == PolicyState::Fixed && !self.same_spec(&value) {
            return Err(TimeSeriesGenerationPolicyError::SpecFixed { id: value.id }.into());
        }
        let site = self.site.as_ref().unwrap_or(&value.site);
        if *site != value.site || !same_sensors(&self.sensors, &value.sensors) {
            value.reset_site(site.clone());
        }
        value.name.clone_from(&self.name);
        value.raw_event_kind = self.raw_event_kind;
        value.measure = self.measure;
        value.group_by = self.group_by;
        value.group_by_unit = self.group_by_unit;
        value.counterpart_scope = self.counterpart_scope;
        value.slot_size = self.slot_size;
        value.window_size = self.window_size;
        value.utc_offset = self.utc_offset;
        value.src_ip = self.src_ip;
        value.dst_ip = self.dst_ip;
        value.sensors.clone_from(&self.sensors);
        value.time_series_type.clone_from(&self.time_series_type);
        Ok(value)
    }

    fn verify(&self, value: &Self::Entry) -> bool {
        self.name == value.name && self.same_spec(value)
    }
}

#[cfg(test)]
mod test {
    use std::net::{IpAddr, Ipv4Addr};

    use anyhow::{Result, anyhow};
    use review_protocol::types::{ConnField, DetectionModel, ThreatRole};
    use rocksdb::Direction;

    use super::*;
    use crate::tables::{HookPoint, set_hook};
    use crate::test::{DbGuard, acquire_db_permit};
    use crate::{
        AgentStatus, EngineDetectorRef, EngineDocumentRefs, EngineDocumentWrite, HostNetworkGroup,
        ModelOwner, NewTrainingDefinition, Node, NodeProfile, OwnedNetwork, Store,
        TimeSeriesGenerationPolicyUpdate, TrainedWith, event::NetworkType,
    };

    const CUSTOMER: u32 = 1;
    const OTHER_CUSTOMER: u32 = 2;
    /// A customer with no nodes, whose networks the network check tests set.
    const NETWORK_CUSTOMER: u32 = 3;
    const SENSOR_HOST: &str = "sensor.example";
    const SENSOR_NAME: &str = "piglet.sensor.example";
    const OTHER_SENSOR_NAME: &str = "piglet.other.example";
    const GENERATOR: &str = "crusher@ds-a";
    const OTHER_STORE_GENERATOR: &str = "crusher@ds-b";
    const EMPTY_STORE_GENERATOR: &str = "crusher@empty";
    const NO_STORE_GENERATOR: &str = "crusher@none";
    const SAME_STORE_GENERATOR: &str = "crusher@ds-a-2";
    const ENGINE: &str = "reconverge";
    const SENSOR: &str = "piglet";

    /// A store with two nodes of [`CUSTOMER`] and one of [`OTHER_CUSTOMER`],
    /// each customer with an `Intranet` network.
    ///
    /// `node` is the sensor at [`SENSOR_HOST`], with the generator
    /// [`GENERATOR`] (Data Store `ds-a`) and an Unsupervised Engine;
    /// `generators` has the generators [`OTHER_STORE_GENERATOR`] (`ds-b`),
    /// [`EMPTY_STORE_GENERATOR`] (an empty one), [`NO_STORE_GENERATOR`] (none)
    /// and [`SAME_STORE_GENERATOR`] (`ds-a`); `other_node` is the sensor
    /// `other.example` with a generator of Data Store `ds-a`.
    struct Fixture {
        _permit: DbGuard<'static>,
        store: Store,
        _db_dir: tempfile::TempDir,
        _backup_dir: tempfile::TempDir,
        node: u32,
        generators: u32,
        other_node: u32,
    }

    impl Fixture {
        fn reopen(self) -> Self {
            let Self {
                store,
                _permit: permit,
                _db_dir: data,
                _backup_dir: backup,
                node,
                generators,
                other_node,
            } = self;
            drop(store);
            let store = Store::new(data.path(), backup.path(), None).unwrap();
            Self {
                store,
                _permit: permit,
                _db_dir: data,
                _backup_dir: backup,
                node,
                generators,
                other_node,
            }
        }

        fn generator(&self) -> ModelInstance {
            instance(self.node, GENERATOR)
        }

        fn table(&self) -> IndexedTable<'_, TimeSeriesGenerationPolicy> {
            self.store.time_series_generation_policy_map()
        }

        fn policy(&self, id: u32) -> TimeSeriesGenerationPolicy {
            self.table().get_by_id(id).unwrap().unwrap()
        }

        fn insert(&self, name: &str) -> u32 {
            self.table().insert(new_policy(name)).unwrap()
        }

        /// Inserts a fixed policy assigned to [`GENERATOR`].
        fn assigned(&self, name: &str) -> u32 {
            let id = self.insert(name);
            self.table()
                .assign(id, Some(&self.generator()), true)
                .unwrap();
            id
        }
    }

    fn instance(node_id: u32, agent_key: &str) -> ModelInstance {
        ModelInstance {
            node_id,
            agent_key: agent_key.to_string(),
        }
    }

    fn agent(key: &str, kind: AgentKind, config: Option<&str>) -> Agent {
        let mut agent = Agent::new(
            0,
            key.to_string(),
            kind,
            AgentStatus::Enabled,
            config.map(ToString::to_string),
            None,
        )
        .unwrap();
        agent.instance = Some(1);
        agent
    }

    fn insert_node(
        store: &Store,
        name: &str,
        customer_id: u32,
        hostname: &str,
        agents: Vec<Agent>,
    ) -> u32 {
        store
            .node_map()
            .put(&Node {
                id: 0,
                host_address: None,
                name: name.to_string(),
                name_draft: None,
                profile: Some(NodeProfile {
                    customer_id,
                    description: String::new(),
                    hostname: hostname.to_string(),
                }),
                profile_draft: None,
                agents,
                external_services: Vec::new(),
                creation_time: jiff::Timestamp::now(),
            })
            .unwrap()
    }

    fn setup() -> Fixture {
        let permit = acquire_db_permit();
        let db_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = Store::new(db_dir.path(), backup_dir.path(), None).unwrap();
        let node = insert_node(
            &store,
            "node",
            CUSTOMER,
            SENSOR_HOST,
            vec![
                agent(SENSOR, AgentKind::Sensor, None),
                agent(
                    GENERATOR,
                    AgentKind::TimeSeriesGenerator,
                    Some("giganto_name = \"ds-a\""),
                ),
                agent(ENGINE, AgentKind::Unsupervised, None),
            ],
        );
        let generators = insert_node(
            &store,
            "generators",
            CUSTOMER,
            "generators.example",
            vec![
                agent(
                    OTHER_STORE_GENERATOR,
                    AgentKind::TimeSeriesGenerator,
                    Some("giganto_name = \"ds-b\""),
                ),
                agent(
                    EMPTY_STORE_GENERATOR,
                    AgentKind::TimeSeriesGenerator,
                    Some("giganto_name = \"\""),
                ),
                agent(NO_STORE_GENERATOR, AgentKind::TimeSeriesGenerator, None),
                agent(
                    SAME_STORE_GENERATOR,
                    AgentKind::TimeSeriesGenerator,
                    Some("giganto_name = \"ds-a\"\nlog_path = \"/tmp\""),
                ),
            ],
        );
        let other_node = insert_node(
            &store,
            "other-node",
            OTHER_CUSTOMER,
            "other.example",
            vec![
                agent(SENSOR, AgentKind::Sensor, None),
                agent(
                    GENERATOR,
                    AgentKind::TimeSeriesGenerator,
                    Some("giganto_name = \"ds-a\""),
                ),
            ],
        );
        for customer_id in [CUSTOMER, OTHER_CUSTOMER] {
            set_networks(&store, customer_id, &[NetworkType::Intranet]);
        }
        Fixture {
            _permit: permit,
            store,
            _db_dir: db_dir,
            _backup_dir: backup_dir,
            node,
            generators,
            other_node,
        }
    }

    /// Replaces the networks of `customer_id` with one network of each of
    /// `types`.
    fn set_networks(store: &Store, customer_id: u32, types: &[NetworkType]) {
        let table = store.customer_networks_map();
        let revision = table
            .get(customer_id)
            .unwrap()
            .map_or(0, |set| set.revision + 1);
        let networks = types
            .iter()
            .zip(1_u8..)
            .map(|(network_type, n)| OwnedNetwork {
                name: format!("network-{n}"),
                network_type: *network_type,
                group: HostNetworkGroup::new(
                    Vec::new(),
                    vec![format!("10.{n}.0.0/16").parse().unwrap()],
                    Vec::new(),
                ),
            })
            .collect();
        table.replace(customer_id, revision, networks).unwrap();
    }

    /// A valid custom policy of [`CUSTOMER`], grouped by source, reading
    /// [`SENSOR_NAME`].
    fn new_policy(name: &str) -> NewTimeSeriesGenerationPolicy {
        NewTimeSeriesGenerationPolicy {
            name: name.to_string(),
            raw_event_kind: RawEventKind::Conn,
            measure: Measure::Count,
            group_by: Some(EndpointRole::Source),
            group_by_unit: GroupByUnit::Ip,
            counterpart_scope: CounterpartScope::Any,
            slot_size: SlotSize::FifteenMinutes,
            window_size: WindowSize::TwelveHours,
            utc_offset: 0,
            src_ip: None,
            dst_ip: None,
            sensors: vec![SENSOR_NAME.to_string()],
            time_series_type: None,
            customer_id: CUSTOMER,
            site: None,
        }
    }

    fn policy_error(error: &anyhow::Error) -> &TimeSeriesGenerationPolicyError {
        error
            .downcast_ref::<TimeSeriesGenerationPolicyError>()
            .unwrap_or_else(|| panic!("not a time series generation policy error: {error:#}"))
    }

    /// Builds a deterministic `TimeSeriesGenerationPolicy` for the
    /// literal-byte contract test. It locks the encoding only, and does not
    /// pass the spec checks.
    fn deterministic_time_series_generation_policy() -> TimeSeriesGenerationPolicy {
        let creation_time = crate::test::from_second(1_700_000_000, 123_456_789);
        TimeSeriesGenerationPolicy {
            id: 42,
            name: "fixture-policy".to_string(),
            raw_event_kind: RawEventKind::Conn,
            measure: Measure::Sum(ConnField::RespBytes),
            group_by: Some(EndpointRole::Destination),
            group_by_unit: GroupByUnit::Ip,
            counterpart_scope: CounterpartScope::External,
            slot_size: SlotSize::ThirtyMinutes,
            window_size: WindowSize::OneDay,
            utc_offset: -18_000,
            src_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))),
            sensors: vec![
                "piglet.sensor-node-1".to_string(),
                "piglet.sensor-node-2".to_string(),
            ],
            time_series_type: Some(TimeSeriesTypeRef {
                id: "conn_resp_bytes".to_string(),
                version: 2,
            }),
            customer_id: 3,
            state: PolicyState::Fixed,
            assignee: Some(instance(5, "crusher@sensor-node-1")),
            data_store: Some("001.giganto.store-node".to_string()),
            creation_time,
            site: "k3v9x2ab".to_string(),
            site_history: vec![
                PolicySite {
                    effective_time: i64::MIN,
                    site: "a0b1c2d3".to_string(),
                },
                PolicySite {
                    effective_time: 1_700_000_100_000_000_000,
                    site: "k3v9x2ab".to_string(),
                },
            ],
        }
    }

    /// Locks the on-disk bincode byte contract for the persisted
    /// `TimeSeriesGenerationPolicy` record.
    ///
    /// Expected bytes come from the committed literal fixture (not from the
    /// production serializer inside this test). `creation_time` is pinned to
    /// `2023-11-14T22:13:20.123456789Z` so the encoding stays deterministic.
    /// Regenerate with `dump_time_series_generation_policy_literal_fixture_bytes`
    /// if the stored layout changes.
    ///
    /// Variants not covered: raw event kinds other than `Conn`;
    /// `Measure::Count`; `ConnField` values other than `RespBytes`;
    /// `EndpointRole::Source`; `GroupByUnit::OwnedNetwork`;
    /// `CounterpartScope::{Any,Internal}`; `SlotSize` values other than
    /// `ThirtyMinutes`; `WindowSize` values other than `OneDay`;
    /// `PolicyState::Draft`; `None` optional fields; zero `utc_offset`; empty
    /// `sensors`; `IPv6` addresses; empty `name`.
    #[test]
    fn time_series_generation_policy_literal_bytes_contract() -> Result<()> {
        const FIXTURE_BYTES: &[u8] = include_bytes!(
            "../../tests/fixtures/time_series_generation_policy_literal_bytes_v0_63.bin"
        );

        let decoded = TimeSeriesGenerationPolicy::from_key_value(b"fixture-policy", FIXTURE_BYTES)?;
        let expected = deterministic_time_series_generation_policy();
        assert_eq!(decoded, expected);

        let serialized = Indexable::value(&expected);
        assert_eq!(serialized.as_slice(), FIXTURE_BYTES);

        Ok(())
    }

    #[test]
    #[ignore = "run manually to regenerate \
                tests/fixtures/time_series_generation_policy_literal_bytes_v0_63.bin"]
    fn dump_time_series_generation_policy_literal_fixture_bytes() {
        let bytes = Indexable::value(&deterministic_time_series_generation_policy());
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/time_series_generation_policy_literal_bytes_v0_63.bin");
        std::fs::write(path, bytes).expect("write fixture");
    }

    #[test]
    fn a_new_policy_is_an_unassigned_draft() {
        let f = setup();
        let id = f.insert("a");
        let policy = f.policy(id);
        assert_eq!(policy.state, PolicyState::Draft);
        assert_eq!(policy.assignee, None);
        assert_eq!(policy.data_store, None);
        assert_eq!(policy.customer_id, CUSTOMER);
        assert_eq!(policy.sensors, [SENSOR_NAME]);
        let sites = f.store.dai_sites(CUSTOMER).unwrap();
        let default = sites.first().unwrap().token.clone();
        assert_eq!(
            policy.site_history,
            [PolicySite {
                effective_time: i64::MIN,
                site: default.clone(),
            }]
        );
        let new = new_policy("a");
        let stored: TimeSeriesGenerationPolicyUpdate = policy.into();
        assert_eq!(
            stored,
            TimeSeriesGenerationPolicyUpdate {
                name: new.name,
                raw_event_kind: new.raw_event_kind,
                measure: new.measure,
                group_by: new.group_by,
                group_by_unit: new.group_by_unit,
                counterpart_scope: new.counterpart_scope,
                slot_size: new.slot_size,
                window_size: new.window_size,
                utc_offset: new.utc_offset,
                src_ip: new.src_ip,
                dst_ip: new.dst_ip,
                sensors: new.sensors,
                time_series_type: new.time_series_type,
                site: Some(default),
            }
        );
    }

    #[test]
    fn a_draft_spec_and_name_can_be_updated() {
        let f = setup();
        let id = f.insert("a");
        let old: TimeSeriesGenerationPolicyUpdate = f.policy(id).into();
        let new = TimeSeriesGenerationPolicyUpdate {
            name: "b".to_string(),
            raw_event_kind: RawEventKind::Dns,
            measure: Measure::Count,
            group_by: Some(EndpointRole::Destination),
            group_by_unit: GroupByUnit::Ip,
            counterpart_scope: CounterpartScope::Internal,
            slot_size: SlotSize::OneHour,
            window_size: WindowSize::OneDay,
            utc_offset: 3600,
            src_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            dst_ip: None,
            sensors: vec![OTHER_SENSOR_NAME.to_string(), SENSOR_NAME.to_string()],
            time_series_type: None,
            site: None,
        };

        f.table().update(id, &old, &new).unwrap();

        let policy = f.policy(id);
        assert_eq!(policy.name, "b");
        assert!(new.verify(&policy));
        assert_eq!(policy.state, PolicyState::Draft);
        assert_eq!(f.table().count().unwrap(), 1);
    }

    #[test]
    fn fix_is_one_way_and_repeatable() {
        let f = setup();
        let id = f.insert("a");

        f.table().fix(id).unwrap();
        let fixed = f.policy(id);
        assert_eq!(fixed.state, PolicyState::Fixed);

        f.table().fix(id).unwrap();
        assert_eq!(f.policy(id), fixed);

        let error = f.table().fix(id + 1).unwrap_err();
        assert_eq!(
            policy_error(&error),
            &TimeSeriesGenerationPolicyError::NotFound { id: id + 1 }
        );
    }

    /// A fixed policy refuses a change of any spec field, without running
    /// the spec checks, and its name changes freely, even after its
    /// customer's networks no longer pass them.
    #[test]
    fn a_fixed_spec_cannot_change_but_its_name_can() {
        let f = setup();
        let id = f.insert("a");
        f.table().fix(id).unwrap();
        let old: TimeSeriesGenerationPolicyUpdate = f.policy(id).into();

        let changes: [fn(&mut TimeSeriesGenerationPolicyUpdate); 13] = [
            |u| u.site = Some("nosuch00".to_string()),
            |u| u.raw_event_kind = RawEventKind::Http,
            |u| u.measure = Measure::Sum(ConnField::OrigBytes),
            |u| u.group_by = None,
            |u| u.group_by_unit = GroupByUnit::OwnedNetwork,
            |u| u.counterpart_scope = CounterpartScope::Internal,
            |u| u.slot_size = SlotSize::FiveMinutes,
            |u| u.window_size = WindowSize::SixHours,
            |u| u.utc_offset = 1,
            |u| u.src_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            |u| u.dst_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            |u| u.sensors = vec![OTHER_SENSOR_NAME.to_string()],
            |u| {
                u.time_series_type = Some(TimeSeriesTypeRef {
                    id: "conn_count".to_string(),
                    version: 1,
                });
            },
        ];
        for change in changes {
            let mut new = old.clone();
            new.name = "renamed".to_string();
            change(&mut new);
            let error = f.table().update(id, &old, &new).unwrap_err();
            assert_eq!(
                policy_error(&error),
                &TimeSeriesGenerationPolicyError::SpecFixed { id }
            );
            assert!(
                format!("{error:#}").contains(&format!(
                    "time series generation policy {id} is fixed; only its name can change"
                )),
                "{error:#}"
            );
            assert_eq!(f.policy(id).name, "a");
        }

        set_networks(&f.store, CUSTOMER, &[NetworkType::Extranet]);
        let mut renamed = old.clone();
        renamed.name = "renamed".to_string();
        f.table().update(id, &old, &renamed).unwrap();
        let policy = f.policy(id);
        assert_eq!(policy.name, "renamed");
        assert_eq!(policy.state, PolicyState::Fixed);
    }

    #[test]
    fn assigning_a_draft_without_fix_is_refused() {
        let f = setup();
        let id = f.insert("a");

        let error = f
            .table()
            .assign(id, Some(&f.generator()), false)
            .unwrap_err();
        assert_eq!(
            policy_error(&error),
            &TimeSeriesGenerationPolicyError::Draft { id }
        );
        let policy = f.policy(id);
        assert_eq!(policy.state, PolicyState::Draft);
        assert_eq!(policy.assignee, None);
    }

    #[test]
    fn assigning_with_fix_fixes_and_assigns_together() {
        let f = setup();
        let id = f.insert("a");

        f.table().assign(id, Some(&f.generator()), true).unwrap();

        let policy = f.policy(id);
        assert_eq!(policy.state, PolicyState::Fixed);
        assert_eq!(policy.assignee, Some(f.generator()));
        assert_eq!(policy.data_store.as_deref(), Some("ds-a"));
        assert_eq!(
            f.store
                .time_series_generation_policies_assigned_to(&f.generator())
                .unwrap(),
            vec![policy]
        );
    }

    #[test]
    fn a_refused_assignment_with_fix_leaves_a_draft() {
        let f = setup();
        let id = f.insert("a");

        let error = f
            .table()
            .assign(id, Some(&instance(f.node, ENGINE)), true)
            .unwrap_err();
        assert!(matches!(
            policy_error(&error),
            TimeSeriesGenerationPolicyError::NotTimeSeriesGenerator { .. }
        ));
        let policy = f.policy(id);
        assert_eq!(policy.state, PolicyState::Draft);
        assert_eq!(policy.assignee, None);
    }

    #[test]
    fn assignment_refusals() {
        let f = setup();
        let id = f.insert("a");
        f.table().fix(id).unwrap();
        let refusal = |assignee: &ModelInstance| {
            let error = f.table().assign(id, Some(assignee), false).unwrap_err();
            policy_error(&error).clone()
        };

        for agent_key in [ENGINE, SENSOR, "missing"] {
            assert_eq!(
                refusal(&instance(f.node, agent_key)),
                TimeSeriesGenerationPolicyError::NotTimeSeriesGenerator {
                    node_id: f.node,
                    agent_key: agent_key.to_string(),
                }
            );
        }
        assert_eq!(
            refusal(&instance(f.other_node, GENERATOR)),
            TimeSeriesGenerationPolicyError::CustomerMismatch {
                node_id: f.other_node,
                node_customer_id: Some(OTHER_CUSTOMER),
                customer_id: CUSTOMER,
            }
        );

        // Each list names, first, a sensor that is not the customer's, after
        // any number of the customer's.
        for (sensors, not_a_sensor) in [
            // The second sensor belongs to another customer.
            (vec![SENSOR_NAME, OTHER_SENSOR_NAME], OTHER_SENSOR_NAME),
            (vec![OTHER_SENSOR_NAME, SENSOR_HOST], OTHER_SENSOR_NAME),
            (vec![SENSOR_HOST], SENSOR_HOST),
            (
                vec![SENSOR_NAME, "piglet.generators.example"],
                "piglet.generators.example",
            ),
            (vec!["piglet."], "piglet."),
        ] {
            let draft = f
                .table()
                .insert(NewTimeSeriesGenerationPolicy {
                    sensors: sensors.iter().map(ToString::to_string).collect(),
                    ..new_policy(&format!("draft-{sensors:?}"))
                })
                .unwrap();
            let error = f
                .table()
                .assign(draft, Some(&f.generator()), true)
                .unwrap_err();
            assert_eq!(
                policy_error(&error),
                &TimeSeriesGenerationPolicyError::NotSensorOfCustomer {
                    id: draft,
                    sensor: not_a_sensor.to_string(),
                    customer_id: CUSTOMER,
                }
            );
            assert_eq!(f.policy(draft).state, PolicyState::Draft);
            assert_eq!(f.policy(draft).assignee, None);
        }

        let error = f.table().assign(id, None, true).unwrap_err();
        assert_eq!(
            policy_error(&error),
            &TimeSeriesGenerationPolicyError::FixWithoutAssignee { id }
        );
        assert_eq!(f.policy(id).assignee, None);
    }

    #[test]
    fn an_unused_policy_is_reassigned_and_unassigned_freely() {
        let f = setup();
        let id = f.assigned("a");

        for (agent_key, data_store) in [
            (EMPTY_STORE_GENERATOR, None),
            (OTHER_STORE_GENERATOR, Some("ds-b")),
            (NO_STORE_GENERATOR, None),
        ] {
            let assignee = instance(f.generators, agent_key);
            f.table().assign(id, Some(&assignee), false).unwrap();
            let policy = f.policy(id);
            assert_eq!(policy.assignee, Some(assignee));
            assert_eq!(policy.data_store.as_deref(), data_store);
        }

        f.table()
            .assign(
                id,
                Some(&instance(f.generators, OTHER_STORE_GENERATOR)),
                false,
            )
            .unwrap();
        f.table().assign(id, None, false).unwrap();
        let policy = f.policy(id);
        assert_eq!(policy.assignee, None);
        assert_eq!(policy.data_store.as_deref(), Some("ds-b"));
        assert_eq!(policy.state, PolicyState::Fixed);
    }

    #[test]
    fn a_policy_in_use_keeps_its_data_store() {
        let f = setup();
        let id = f.assigned("a");
        define(&f, "series", ModelMethod::Timeseries, &id.to_string());
        let uses = vec![PolicyUse::Definition {
            name: "series".to_string(),
        }];

        let error = f.table().assign(id, None, false).unwrap_err();
        assert_eq!(
            policy_error(&error),
            &TimeSeriesGenerationPolicyError::PolicyInUse(uses.clone())
        );
        assert!(error.to_string().contains("training definition \"series\""));
        assert_eq!(f.policy(id).assignee, Some(f.generator()));

        for (agent_key, giganto_name) in [
            (OTHER_STORE_GENERATOR, Some("ds-b")),
            (EMPTY_STORE_GENERATOR, None),
            (NO_STORE_GENERATOR, None),
        ] {
            let error = f
                .table()
                .assign(id, Some(&instance(f.generators, agent_key)), false)
                .unwrap_err();
            assert_eq!(
                policy_error(&error),
                &TimeSeriesGenerationPolicyError::DataStoreMismatch {
                    id,
                    data_store: Some("ds-a".to_string()),
                    giganto_name: giganto_name.map(ToString::to_string),
                    uses: uses.clone(),
                }
            );
            assert_eq!(f.policy(id).assignee, Some(f.generator()));
        }

        let same_store = instance(f.generators, SAME_STORE_GENERATOR);
        f.table().assign(id, Some(&same_store), false).unwrap();
        let policy = f.policy(id);
        assert_eq!(policy.assignee, Some(same_store));
        assert_eq!(policy.data_store.as_deref(), Some("ds-a"));
    }

    #[test]
    fn a_policy_in_use_without_a_data_store_cannot_be_reassigned() {
        let f = setup();
        let id = f.insert("a");
        f.table()
            .assign(
                id,
                Some(&instance(f.generators, EMPTY_STORE_GENERATOR)),
                true,
            )
            .unwrap();
        assert_eq!(f.policy(id).data_store, None);
        define(&f, "series", ModelMethod::Timeseries, &id.to_string());

        for agent_key in [EMPTY_STORE_GENERATOR, NO_STORE_GENERATOR] {
            let error = f
                .table()
                .assign(id, Some(&instance(f.generators, agent_key)), false)
                .unwrap_err();
            assert!(matches!(
                policy_error(&error),
                TimeSeriesGenerationPolicyError::DataStoreMismatch { .. }
            ));
        }
        let error = f
            .table()
            .assign(id, Some(&f.generator()), false)
            .unwrap_err();
        assert!(matches!(
            policy_error(&error),
            TimeSeriesGenerationPolicyError::DataStoreMismatch { .. }
        ));
    }

    #[test]
    fn removing_the_generator_unassigns_its_policies_in_the_same_commit() {
        let f = setup();
        let first = f.assigned("a");
        let second = f.assigned("b");
        let other = f.insert("c");
        let other_generator = instance(f.generators, OTHER_STORE_GENERATOR);
        f.table()
            .assign(other, Some(&other_generator), true)
            .unwrap();

        let stored = f.store.node_map().get_by_id(f.node).unwrap().unwrap().0;
        let mut without = stored.clone();
        without.agents.retain(|agent| agent.key != GENERATOR);

        let mut failing = f.store.node_map();
        failing.set_before_commit_hook(Some(Box::new(|| Err(anyhow!("crash")))));
        failing
            .update(f.node, &stored.clone().into(), &without.clone().into())
            .unwrap_err();
        assert_eq!(f.policy(first).assignee, Some(f.generator()));

        f.store
            .node_map()
            .update(f.node, &stored.into(), &without.into())
            .unwrap();
        for id in [first, second] {
            let policy = f.policy(id);
            assert_eq!(policy.assignee, None);
            assert_eq!(policy.data_store.as_deref(), Some("ds-a"));
            assert_eq!(policy.state, PolicyState::Fixed);
        }
        assert_eq!(f.policy(other).assignee, Some(other_generator.clone()));
        assert_eq!(
            f.store
                .time_series_generation_policies_assigned_to(&f.generator())
                .unwrap(),
            Vec::new()
        );

        f.store.node_map().remove(f.generators).unwrap();
        let policy = f.policy(other);
        assert_eq!(policy.assignee, None);
        assert_eq!(policy.data_store.as_deref(), Some("ds-b"));
    }

    /// An assignment committed while the removal of its generator is in
    /// flight, after the removal found the policies to clear, makes the
    /// removal retry and clear it too.
    #[test]
    fn an_assignment_racing_the_generator_removal_is_cleared() {
        use std::cell::Cell;

        let f = setup();
        let id = f.insert("a");
        f.table().fix(id).unwrap();
        let stored = f.store.node_map().get_by_id(f.node).unwrap().unwrap().0;
        let mut without = stored.clone();
        without.agents.retain(|agent| agent.key != GENERATOR);

        let attempts = Cell::new(0);
        let mut nodes = f.store.node_map();
        nodes.set_before_commit_hook(Some(Box::new(|| {
            attempts.set(attempts.get() + 1);
            if attempts.get() == 1 {
                f.table().assign(id, Some(&f.generator()), false)?;
            }
            Ok(())
        })));
        nodes
            .update(f.node, &stored.into(), &without.into())
            .unwrap();
        drop(nodes);

        assert_eq!(attempts.get(), 2);
        let policy = f.policy(id);
        assert_eq!(policy.assignee, None);
        assert_eq!(policy.data_store.as_deref(), Some("ds-a"));
    }

    /// Stores a training definition `name` on the Unsupervised Engine of
    /// `node` that lists `source`.
    fn define(f: &Fixture, name: &str, method: ModelMethod, source: &str) {
        f.store
            .insert_training_definition(NewTrainingDefinition {
                name: name.to_string(),
                customer_id: CUSTOMER,
                instance: instance(f.node, ENGINE),
                method,
                raw_event_kind: "conn".to_string(),
                log_kind: None,
                sources: vec![source.to_string()],
                indicator: None,
                clustering_model_type: crate::ClusteringModelTypeRef::Custom,
                definition: "eps = 5.0".to_string(),
            })
            .unwrap();
    }

    /// Stores a model `name` of the Unsupervised Engine of `node`, of the
    /// method `kind`, trained on `sources`.
    fn add_model(f: &Fixture, name: &str, kind: &str, sources: &[String]) {
        let body = crate::model::Model {
            id: 0,
            name: name.to_string(),
            version: 1,
            kind: kind.to_string(),
            serialized_classifier: b"classifier".to_vec(),
            max_event_id_num: 10,
            raw_event_kind: "conn".to_string(),
            classification_id: 1,
            batch_info: Vec::new(),
            scores: [(1, 0.5)].into_iter().collect(),
            log_kind: None,
            clustering_model_type: crate::ClusteringModelTypeRef::Custom,
            training_read: crate::TrainingRead::default(),
            detection_model_states: Vec::new(),
            cluster_count_at_training: None,
            sample: None,
        };
        f.store
            .replace_model(
                body,
                ModelOwner {
                    customer_id: CUSTOMER,
                    instance: instance(f.node, ENGINE),
                },
                jiff::Timestamp::now(),
                TrainedWith {
                    run_id: 1,
                    definition: "eps = 5.0".to_string(),
                    sources: sources.to_vec(),
                },
            )
            .unwrap();
    }

    fn detector(id: i32, model: &str, source: &str) -> EngineDetectorRef {
        EngineDetectorRef {
            id,
            model: model.to_string(),
            endpoint_scope: None,
            sources: vec![source.to_string()],
            indicator: None,
        }
    }

    /// Writes the applied and pending documents of the Unsupervised Engine
    /// of `node`.
    fn write_documents(
        f: &Fixture,
        applied: Vec<EngineDetectorRef>,
        pending: Vec<EngineDetectorRef>,
    ) {
        let stored = f.store.node_map().get_by_id(f.node).unwrap().unwrap().0;
        let mut new = stored.clone();
        let engine = new.agents.iter_mut().find(|a| a.key == ENGINE).unwrap();
        engine.config = Some("revision = 1".to_string().try_into().unwrap());
        engine.draft = Some("revision = 2".to_string().try_into().unwrap());
        f.store
            .node_map()
            .update_with_engine_documents(
                f.node,
                &stored.into(),
                &new.into(),
                &[EngineDocumentWrite {
                    agent_key: ENGINE.to_string(),
                    applied: Some(EngineDocumentRefs { detectors: applied }),
                    pending: Some(EngineDocumentRefs { detectors: pending }),
                }],
            )
            .unwrap();
    }

    /// Makes the policy `id` used by a timeseries definition, applied and
    /// pending detectors and a model, and names it from a multidimension
    /// definition, model and detector that do not use it.
    fn use_everywhere(f: &Fixture, id: u32) -> Vec<PolicyUse> {
        let source = id.to_string();
        define(f, "a-series", ModelMethod::Timeseries, &source);
        define(f, "b-multi", ModelMethod::Multidimension, &source);
        add_model(f, "series", "Timeseries", std::slice::from_ref(&source));
        add_model(f, "series-2", "Timeseries", &[]);
        add_model(f, "series-3", "Timeseries", &[]);
        add_model(f, "multi", "Multifield", std::slice::from_ref(&source));
        write_documents(
            f,
            vec![
                detector(1, "series", &source),
                detector(2, "multi", &source),
                detector(3, "series-3", "99"),
            ],
            vec![
                detector(1, "series", &source),
                detector(4, "series-2", &source),
            ],
        );
        let engine = instance(f.node, ENGINE);
        vec![
            PolicyUse::Definition {
                name: "a-series".to_string(),
            },
            PolicyUse::Detector {
                instance: engine.clone(),
                detector_id: 1,
                applied: true,
                pending: true,
            },
            PolicyUse::Detector {
                instance: engine,
                detector_id: 4,
                applied: false,
                pending: true,
            },
            PolicyUse::Model {
                name: "series".to_string(),
            },
        ]
    }

    #[test]
    fn uses_list_timeseries_definitions_detectors_and_models() {
        let f = setup();
        let id = f.assigned("a");
        let unused = f.insert("b");
        let uses = use_everywhere(&f, id);

        assert_eq!(
            f.store.time_series_generation_policy_uses(id).unwrap(),
            uses
        );
        assert_eq!(
            f.store.time_series_generation_policy_uses(unused).unwrap(),
            Vec::new()
        );

        // The transaction's view finds the same uses.
        let txn = f.store.states.db().transaction();
        assert_eq!(
            uses_in_transaction(f.store.states.db(), &txn, id).unwrap(),
            uses
        );
    }

    #[test]
    fn a_non_timeseries_definition_is_not_a_use() {
        let f = setup();
        for name in ["a", "b", "c", "d"] {
            f.insert(name);
        }
        define(&f, "multi", ModelMethod::Multidimension, "3");
        define(&f, "prefix", ModelMethod::Prefix, "3");
        assert_eq!(
            f.store.time_series_generation_policy_uses(3).unwrap(),
            Vec::new()
        );
        f.table().remove_unused(3).unwrap();
    }

    #[test]
    fn remove_unused_refuses_a_policy_in_use() {
        let f = setup();
        let id = f.assigned("a");
        let uses = use_everywhere(&f, id);

        let error = f.table().remove_unused(id).unwrap_err();
        assert_eq!(
            policy_error(&error),
            &TimeSeriesGenerationPolicyError::PolicyInUse(uses)
        );
        assert!(f.table().get_by_id(id).unwrap().is_some());

        let error = f.table().remove_unused(id + 1).unwrap_err();
        assert_eq!(
            policy_error(&error),
            &TimeSeriesGenerationPolicyError::NotFound { id: id + 1 }
        );
    }

    #[test]
    fn a_draft_can_always_be_removed() {
        let f = setup();
        let id = f.insert("a");
        assert_eq!(f.table().remove_unused(id).unwrap(), b"a".to_vec());
        assert!(f.table().get_by_id(id).unwrap().is_none());
    }

    #[test]
    fn remove_customer_policies_removes_policies_in_use() {
        let f = setup();
        let used = f.assigned("a");
        let draft = f.insert("b");
        let other = f
            .table()
            .insert(NewTimeSeriesGenerationPolicy {
                customer_id: OTHER_CUSTOMER,
                ..new_policy("c")
            })
            .unwrap();
        use_everywhere(&f, used);

        assert_eq!(
            f.table().remove_customer_policies(CUSTOMER).unwrap(),
            vec![used, draft]
        );
        assert!(f.table().get_by_id(used).unwrap().is_none());
        assert!(f.table().get_by_id(draft).unwrap().is_none());
        assert!(f.table().get_by_id(other).unwrap().is_some());
        assert_eq!(
            f.table().remove_customer_policies(CUSTOMER).unwrap(),
            Vec::<u32>::new()
        );
        assert_eq!(f.insert("d"), other + 1);
    }

    #[test]
    fn deleted_id_is_not_reused() {
        let f = setup();
        let ids: Vec<u32> = ["a", "b", "c"]
            .into_iter()
            .map(|name| f.insert(name))
            .collect();
        assert_eq!(ids, vec![0, 1, 2]);

        f.table().remove_unused(1).unwrap();
        assert!(f.table().get_by_id(1).unwrap().is_none());
        assert_eq!(f.insert("d"), 3);
    }

    #[test]
    fn insert_after_deleting_every_policy_takes_a_new_id() {
        let f = setup();
        for name in ["a", "b", "c"] {
            f.insert(name);
        }
        for id in [2, 0, 1] {
            f.table().remove_unused(id).unwrap();
        }
        assert_eq!(f.table().count().unwrap(), 0);
        assert_eq!(f.insert("d"), 3);
    }

    #[test]
    fn deleted_name_is_reusable_under_a_new_id() {
        let f = setup();
        let old = f.insert("a");
        f.table().remove_unused(old).unwrap();

        let new = f.insert("a");
        assert_ne!(new, old);
        assert!(f.table().get_by_id(old).unwrap().is_none());
        assert_eq!(f.policy(new).name, "a");
    }

    #[test]
    fn count_and_iteration_skip_deleted_ids() {
        let f = setup();
        for name in ["a", "b", "c"] {
            f.insert(name);
        }
        f.table().remove_unused(1).unwrap();

        assert_eq!(f.table().count().unwrap(), 2);
        let ids: Vec<u32> = f
            .table()
            .iter(Direction::Forward, None)
            .map(|policy| policy.unwrap().id)
            .collect();
        assert_eq!(ids, vec![0, 2]);
    }

    /// Test-only time-series types, not part of the shipped catalog.
    const TEST_TYPES: &[TimeSeriesType] = &[
        test_type(
            "test_conn_bytes",
            2,
            RawEventKind::Conn,
            Measure::Sum(ConnField::OrigBytes),
            EndpointRole::Source,
            GroupByUnit::Ip,
            CounterpartScope::External,
        ),
        test_type(
            "test_dns_count",
            1,
            RawEventKind::Dns,
            Measure::Count,
            EndpointRole::Destination,
            GroupByUnit::Ip,
            CounterpartScope::Internal,
        ),
        test_type(
            "test_network_unit",
            1,
            RawEventKind::Conn,
            Measure::Count,
            EndpointRole::Source,
            GroupByUnit::OwnedNetwork,
            CounterpartScope::Any,
        ),
    ];

    const fn test_type(
        id: &'static str,
        version: u32,
        raw_event_kind: RawEventKind,
        measure: Measure,
        group_by: EndpointRole,
        group_by_unit: GroupByUnit,
        counterpart_scope: CounterpartScope,
    ) -> TimeSeriesType {
        TimeSeriesType {
            id,
            version,
            order: 0,
            raw_event_kind,
            method: ModelMethod::Timeseries,
            measure,
            group_by,
            group_by_unit,
            counterpart_scope,
            slot_size: SlotSize::FifteenMinutes,
            window_size: WindowSize::OneDay,
            threat_role: ThreatRole::Actor,
            fixed: &[],
            operator_values: &[],
            detection_models: &[DetectionModel::WindowOutlier],
            ip_columns: &[],
            description_en: "",
            description_ko: "",
        }
    }

    /// A policy of [`CUSTOMER`] made from the test type `test_conn_bytes`,
    /// with every value of the type.
    fn typed_policy(name: &str) -> NewTimeSeriesGenerationPolicy {
        NewTimeSeriesGenerationPolicy {
            measure: Measure::Sum(ConnField::OrigBytes),
            counterpart_scope: CounterpartScope::External,
            window_size: WindowSize::OneDay,
            time_series_type: Some(TimeSeriesTypeRef {
                id: "test_conn_bytes".to_string(),
                version: 2,
            }),
            ..new_policy(name)
        }
    }

    /// Inserts `policy`, checked against [`TEST_TYPES`].
    fn try_insert(f: &Fixture, policy: NewTimeSeriesGenerationPolicy) -> Result<u32> {
        f.table().insert_with_catalog(policy, TEST_TYPES)
    }

    /// Inserts `policy`, checked against [`TEST_TYPES`], asserting that it
    /// is accepted.
    fn accepted(f: &Fixture, policy: NewTimeSeriesGenerationPolicy) {
        let name = policy.name.clone();
        let id = try_insert(f, policy).unwrap_or_else(|e| panic!("{name}: {e:#}"));
        assert_eq!(f.policy(id).name, name);
    }

    /// Inserts `policy`, checked against [`TEST_TYPES`], asserting that it is
    /// refused with a spec error and nothing is written, and returns the
    /// error.
    fn refused(
        f: &Fixture,
        policy: NewTimeSeriesGenerationPolicy,
    ) -> TimeSeriesGenerationPolicyError {
        let before = f.table().count().unwrap();
        let error = try_insert(f, policy).unwrap_err();
        assert_eq!(f.table().count().unwrap(), before);
        policy_error(&error).clone()
    }

    /// A custom policy `name` changed by `change`.
    fn custom(
        name: &str,
        change: impl FnOnce(&mut NewTimeSeriesGenerationPolicy),
    ) -> NewTimeSeriesGenerationPolicy {
        let mut policy = new_policy(name);
        change(&mut policy);
        policy
    }

    /// A policy `name` made from `test_conn_bytes` changed by `change`.
    fn typed(
        name: &str,
        change: impl FnOnce(&mut NewTimeSeriesGenerationPolicy),
    ) -> NewTimeSeriesGenerationPolicy {
        let mut policy = typed_policy(name);
        change(&mut policy);
        policy
    }

    #[test]
    fn only_network_raw_event_kinds_are_accepted() {
        let f = setup();
        for kind in NETWORK_RAW_EVENT_KINDS {
            accepted(
                &f,
                custom(&format!("{kind:?}"), |p| p.raw_event_kind = kind),
            );
        }
        for kind in [
            RawEventKind::Arp,
            RawEventKind::ProcessCreate,
            RawEventKind::Netflow5,
            RawEventKind::Netflow9,
            RawEventKind::FileCreate,
        ] {
            assert_eq!(
                refused(&f, custom("refused", |p| p.raw_event_kind = kind)),
                TimeSeriesGenerationPolicyError::UnsupportedRawEventKind {
                    raw_event_kind: kind
                }
            );
        }
    }

    #[test]
    fn a_sum_requires_conn() {
        let f = setup();
        accepted(
            &f,
            custom("conn-sum", |p| {
                p.measure = Measure::Sum(ConnField::Duration);
            }),
        );
        assert_eq!(
            refused(
                &f,
                custom("dns-sum", |p| {
                    p.raw_event_kind = RawEventKind::Dns;
                    p.measure = Measure::Sum(ConnField::OrigPkts);
                })
            ),
            TimeSeriesGenerationPolicyError::SumRequiresConn {
                raw_event_kind: RawEventKind::Dns
            }
        );
        accepted(
            &f,
            custom("dns-count", |p| p.raw_event_kind = RawEventKind::Dns),
        );
    }

    #[test]
    fn the_utc_offset_is_a_whole_hour_from_minus_12_to_plus_14() {
        let f = setup();
        for utc_offset in [-43_200, -3600, 0, 3600, 32_400, 50_400] {
            accepted(
                &f,
                custom(&format!("offset{utc_offset}"), |p| {
                    p.utc_offset = utc_offset;
                }),
            );
        }
        for utc_offset in [50_401, 1800, -1800, 54_000, -46_800, 1, i32::MIN, i32::MAX] {
            assert_eq!(
                refused(&f, custom("refused", |p| p.utc_offset = utc_offset)),
                TimeSeriesGenerationPolicyError::InvalidUtcOffset { utc_offset }
            );
        }
    }

    #[test]
    fn sensors_are_distinct_non_empty_names() {
        let f = setup();
        for sensors in [
            Vec::new(),
            vec![String::new()],
            vec![SENSOR_NAME.to_string(), String::new()],
            vec![SENSOR_NAME.to_string(), SENSOR_NAME.to_string()],
            vec![
                SENSOR_NAME.to_string(),
                OTHER_SENSOR_NAME.to_string(),
                SENSOR_NAME.to_string(),
            ],
        ] {
            assert_eq!(
                refused(&f, custom("refused", |p| p.sensors = sensors.clone())),
                TimeSeriesGenerationPolicyError::InvalidSensors,
                "{sensors:?}"
            );
        }
        // Whether a sensor is the customer's is checked at assignment only.
        accepted(
            &f,
            custom("two-sensors", |p| {
                p.sensors = vec![SENSOR_NAME.to_string(), OTHER_SENSOR_NAME.to_string()];
            }),
        );
    }

    #[test]
    fn an_ungrouped_policy_counts_every_counterpart_by_ip() {
        let f = setup();
        accepted(&f, custom("ungrouped", |p| p.group_by = None));
        for scope in [CounterpartScope::Internal, CounterpartScope::External] {
            assert_eq!(
                refused(
                    &f,
                    custom("refused", |p| {
                        p.group_by = None;
                        p.counterpart_scope = scope;
                    })
                ),
                TimeSeriesGenerationPolicyError::UngroupedScope
            );
        }
        assert_eq!(
            refused(
                &f,
                custom("refused", |p| {
                    p.group_by = None;
                    p.group_by_unit = GroupByUnit::OwnedNetwork;
                })
            ),
            TimeSeriesGenerationPolicyError::UngroupedScope
        );
        for scope in [CounterpartScope::Internal, CounterpartScope::External] {
            accepted(
                &f,
                custom(&format!("grouped-{scope:?}"), |p| {
                    p.counterpart_scope = scope;
                }),
            );
        }
    }

    #[test]
    fn the_owned_network_unit_requires_a_type() {
        let f = setup();
        assert_eq!(
            refused(
                &f,
                custom("refused", |p| p.group_by_unit = GroupByUnit::OwnedNetwork)
            ),
            TimeSeriesGenerationPolicyError::NetworkUnitNotSupported
        );
        accepted(
            &f,
            custom("network", |p| {
                p.group_by_unit = GroupByUnit::OwnedNetwork;
                p.window_size = WindowSize::OneDay;
                p.time_series_type = Some(TimeSeriesTypeRef {
                    id: "test_network_unit".to_string(),
                    version: 1,
                });
            }),
        );
    }

    #[test]
    fn a_custom_policy_cannot_filter_by_the_ip_it_groups_by() {
        let f = setup();
        let ip = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        for (group_by, src_ip, dst_ip) in [
            (EndpointRole::Source, ip, None),
            (EndpointRole::Source, ip, ip),
            (EndpointRole::Destination, None, ip),
            (EndpointRole::Destination, ip, ip),
        ] {
            assert_eq!(
                refused(
                    &f,
                    custom("refused", |p| {
                        p.group_by = Some(group_by);
                        p.src_ip = src_ip;
                        p.dst_ip = dst_ip;
                    })
                ),
                TimeSeriesGenerationPolicyError::SameRoleAddressFilter { group_by }
            );
        }
        accepted(
            &f,
            custom("source-dst-filter", |p| {
                p.group_by = Some(EndpointRole::Source);
                p.dst_ip = ip;
            }),
        );
        accepted(
            &f,
            custom("destination-src-filter", |p| {
                p.group_by = Some(EndpointRole::Destination);
                p.src_ip = ip;
            }),
        );
        accepted(
            &f,
            custom("ungrouped-filters", |p| {
                p.group_by = None;
                p.src_ip = ip;
                p.dst_ip = ip;
            }),
        );
    }

    #[test]
    fn a_type_policy_names_a_catalog_type_at_its_version() {
        let f = setup();
        accepted(&f, typed_policy("typed"));
        for (id, version) in [
            ("unknown_type", 2),
            ("test_conn_bytes", 1),
            ("test_conn_bytes", 3),
        ] {
            assert_eq!(
                refused(
                    &f,
                    typed("refused", |p| {
                        p.time_series_type = Some(TimeSeriesTypeRef {
                            id: id.to_string(),
                            version,
                        });
                    })
                ),
                TimeSeriesGenerationPolicyError::UnknownTimeSeriesType {
                    id: id.to_string(),
                    version
                }
            );
        }
        // `insert` checks against the shipped catalog, which has no
        // `test_conn_bytes`.
        let error = f.table().insert(typed_policy("shipped")).unwrap_err();
        assert_eq!(
            policy_error(&error),
            &TimeSeriesGenerationPolicyError::UnknownTimeSeriesType {
                id: "test_conn_bytes".to_string(),
                version: 2
            }
        );
    }

    #[test]
    fn a_policy_of_each_shipped_type_passes_every_save_check() {
        let f = setup();
        assert_eq!(time_series_types().len(), 23);
        for t in time_series_types() {
            let policy = NewTimeSeriesGenerationPolicy {
                name: t.id.to_string(),
                raw_event_kind: t.raw_event_kind,
                measure: t.measure,
                group_by: Some(t.group_by),
                group_by_unit: t.group_by_unit,
                counterpart_scope: t.counterpart_scope,
                slot_size: t.slot_size,
                window_size: t.window_size,
                utc_offset: 0,
                src_ip: None,
                dst_ip: None,
                sensors: vec![SENSOR_NAME.to_string()],
                time_series_type: Some(TimeSeriesTypeRef {
                    id: t.id.to_string(),
                    version: t.version,
                }),
                customer_id: CUSTOMER,
                site: None,
            };
            let expected = input_update(policy.clone());
            let id = f
                .table()
                .insert(policy)
                .unwrap_or_else(|e| panic!("{}: {e:#}", t.id));
            let inserted = f.policy(id);
            assert!(expected.verify(&inserted), "{}", t.id);
            assert_eq!(inserted.name, t.id);
            assert_eq!(inserted.group_by_unit, t.group_by_unit);
            let old: TimeSeriesGenerationPolicyUpdate = inserted.clone().into();
            let new = changed(&old, |u| {
                u.name = format!("{} renamed", t.id);
                u.utc_offset = 3600;
            });
            f.table().update(id, &old, &new).unwrap();
            let updated = f.policy(id);
            assert!(new.verify(&updated), "{}", t.id);
            assert_eq!(updated.state, PolicyState::Draft);
            f.table().fix(id).unwrap();
            assert_eq!(
                f.policy(id),
                TimeSeriesGenerationPolicy {
                    state: PolicyState::Fixed,
                    ..updated
                }
            );
            let old: TimeSeriesGenerationPolicyUpdate = f.policy(id).into();
            let changed_spec = changed(&old, |u| u.utc_offset = 0);
            assert_eq!(
                refused_unwritten(&f, || f.table().update(id, &old, &changed_spec)),
                TimeSeriesGenerationPolicyError::SpecFixed { id }
            );
        }
    }

    fn input_update(input: NewTimeSeriesGenerationPolicy) -> TimeSeriesGenerationPolicyUpdate {
        TimeSeriesGenerationPolicyUpdate {
            name: input.name,
            raw_event_kind: input.raw_event_kind,
            measure: input.measure,
            group_by: input.group_by,
            group_by_unit: input.group_by_unit,
            counterpart_scope: input.counterpart_scope,
            slot_size: input.slot_size,
            window_size: input.window_size,
            utc_offset: input.utc_offset,
            src_ip: input.src_ip,
            dst_ip: input.dst_ip,
            sensors: input.sensors,
            time_series_type: input.time_series_type,
            site: input.site,
        }
    }

    #[test]
    fn a_draft_can_change_between_ip_and_network_types() {
        let f = setup();
        let id = shipped_policy(&f, "draft", "host_daily_activity_source");
        let original = f.policy(id);
        for type_id in [
            "network_daily_activity_source",
            "host_daily_activity_source",
        ] {
            let old = f.policy(id).into();
            let new = input_update(shipped_input("draft", type_id));
            f.table().update(id, &old, &new).unwrap();
            assert!(new.verify(&f.policy(id)));
            assert_eq!(f.policy(id).site_history, original.site_history);
        }
        assert_eq!(f.policy(id), original);
        f.table().fix(id).unwrap();
        let old = f.policy(id).into();
        let new = input_update(shipped_input("draft", "network_daily_activity_source"));
        assert_eq!(
            refused_unwritten(&f, || f.table().update(id, &old, &new)),
            TimeSeriesGenerationPolicyError::SpecFixed { id }
        );
    }

    #[test]
    fn network_type_refusals_apply_on_insert_and_draft_update() {
        use TimeSeriesGenerationPolicyError as E;
        type Change = fn(&mut NewTimeSeriesGenerationPolicy);

        let f = setup();
        for t in time_series_types()
            .iter()
            .filter(|t| t.group_by_unit == GroupByUnit::OwnedNetwork)
        {
            let id = shipped_policy(&f, t.id, t.id);
            let old = f.policy(id).into();
            let cases: [(Change, E); 8] = [
                (|p| p.time_series_type = None, E::NetworkUnitNotSupported),
                (
                    |p| {
                        p.group_by = None;
                        p.time_series_type = None;
                    },
                    E::UngroupedScope,
                ),
                (|p| p.group_by = None, E::UngroupedScope),
                (
                    |p| p.time_series_type.as_mut().unwrap().id = "unknown".to_string(),
                    E::UnknownTimeSeriesType {
                        id: "unknown".to_string(),
                        version: 1,
                    },
                ),
                (
                    |p| p.time_series_type.as_mut().unwrap().version = 2,
                    E::UnknownTimeSeriesType {
                        id: t.id.to_string(),
                        version: 2,
                    },
                ),
                (
                    |p| p.group_by_unit = GroupByUnit::Ip,
                    E::TypeMismatch {
                        field: "group_by_unit",
                    },
                ),
                (
                    |p| p.src_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                    E::AddressFilterWithType,
                ),
                (
                    |p| p.dst_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                    E::AddressFilterWithType,
                ),
            ];
            for (change, expected) in cases {
                let mut input = shipped_input("refused", t.id);
                change(&mut input);
                assert_eq!(
                    refused_unwritten(&f, || f.table().insert(input.clone())),
                    expected,
                    "{}",
                    t.id
                );
                let new = input_update(input);
                assert_eq!(
                    refused_unwritten(&f, || f.table().update(id, &old, &new)),
                    expected,
                    "{}",
                    t.id
                );
            }
        }
        // The reverse mismatch must also reach the type comparison.
        let id = shipped_policy(&f, "ip", "host_daily_activity_source");
        let old = f.policy(id).into();
        let mut input = shipped_input("refused", "host_daily_activity_source");
        input.group_by_unit = GroupByUnit::OwnedNetwork;
        let expected = E::TypeMismatch {
            field: "group_by_unit",
        };
        assert_eq!(
            refused_unwritten(&f, || f.table().insert(input.clone())),
            expected
        );
        let new = input_update(input);
        assert_eq!(
            refused_unwritten(&f, || f.table().update(id, &old, &new)),
            expected
        );
    }

    #[test]
    fn network_policy_checks_precede_the_internal_address_check() {
        use TimeSeriesGenerationPolicyError as E;

        let f = setup();
        let id = shipped_policy(&f, "network", "network_daily_activity_source");
        let old = f.policy(id).into();
        set_networks(&f.store, CUSTOMER, &[NetworkType::Extranet]);
        let mut input = shipped_input("refused", "network_daily_activity_source");
        input.group_by = None;
        input.time_series_type = None;
        input.src_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        for expected in [
            E::UngroupedScope,
            E::NetworkUnitNotSupported,
            E::SameRoleAddressFilter {
                group_by: EndpointRole::Source,
            },
            E::AddressFilterWithType,
            E::NoInternalNetwork {
                customer_id: CUSTOMER,
            },
        ] {
            assert_eq!(
                refused_unwritten(&f, || f.table().insert(input.clone())),
                expected
            );
            let new = input_update(input.clone());
            assert_eq!(
                refused_unwritten(&f, || f.table().update(id, &old, &new)),
                expected
            );
            match expected {
                E::UngroupedScope => input.group_by = Some(EndpointRole::Source),
                E::NetworkUnitNotSupported => input.group_by_unit = GroupByUnit::Ip,
                E::SameRoleAddressFilter { .. } => {
                    input.group_by_unit = GroupByUnit::OwnedNetwork;
                    input.time_series_type =
                        shipped_input("", "network_daily_activity_source").time_series_type;
                }
                E::AddressFilterWithType => input.src_ip = None,
                E::NoInternalNetwork { .. } => {}
                error => panic!("unexpected check {error}"),
            }
        }
    }

    /// A policy saved with a shipped type at version 1 still resolves to that
    /// type after the type's allowed detection models changed, which does not
    /// raise its version: inserting it and updating it as a draft, both of
    /// which check the type, succeed.
    #[test]
    fn a_policy_at_version_1_of_a_type_whose_models_changed_still_resolves() {
        let f = setup();
        for id in [
            "host_daily_activity_source",
            "host_daily_rdp",
            "server_daily_tls",
        ] {
            let t = find_time_series_type(time_series_types(), id).unwrap();
            assert_eq!(t.version, 1, "{id}");
            let policy = NewTimeSeriesGenerationPolicy {
                name: id.to_string(),
                raw_event_kind: t.raw_event_kind,
                measure: t.measure,
                group_by: Some(t.group_by),
                group_by_unit: t.group_by_unit,
                counterpart_scope: t.counterpart_scope,
                slot_size: t.slot_size,
                window_size: t.window_size,
                utc_offset: 0,
                src_ip: None,
                dst_ip: None,
                sensors: vec![SENSOR_NAME.to_string()],
                time_series_type: Some(TimeSeriesTypeRef {
                    id: id.to_string(),
                    version: 1,
                }),
                customer_id: CUSTOMER,
                site: None,
            };
            let policy_id = f
                .table()
                .insert(policy)
                .unwrap_or_else(|e| panic!("{id}: {e:#}"));
            let stored = f.policy(policy_id);
            assert_eq!(stored.state, PolicyState::Draft, "{id}");
            assert_eq!(
                stored.time_series_type,
                Some(TimeSeriesTypeRef {
                    id: id.to_string(),
                    version: 1,
                }),
                "{id}"
            );

            let old: TimeSeriesGenerationPolicyUpdate = stored.into();
            let mut renamed = old.clone();
            renamed.name = format!("{id} renamed");
            f.table()
                .update(policy_id, &old, &renamed)
                .unwrap_or_else(|e| panic!("{id}: {e:#}"));
            assert_eq!(f.policy(policy_id).name, format!("{id} renamed"));
        }
    }

    #[test]
    // Every field a type fixes is checked in turn; splitting the test would
    // only scatter the order the comparison follows.
    #[allow(clippy::too_many_lines)]
    fn a_type_policy_has_the_type_values() {
        let f = setup();
        let mismatch = |field| TimeSeriesGenerationPolicyError::TypeMismatch { field };
        let dns_type = Some(TimeSeriesTypeRef {
            id: "test_dns_count".to_string(),
            version: 1,
        });
        // `test_dns_count` counts Dns, so a Count policy of another kind
        // reaches the type comparison.
        assert_eq!(
            refused(
                &f,
                custom("refused", |p| {
                    p.raw_event_kind = RawEventKind::Http;
                    p.group_by = Some(EndpointRole::Destination);
                    p.counterpart_scope = CounterpartScope::Internal;
                    p.window_size = WindowSize::OneDay;
                    p.time_series_type.clone_from(&dns_type);
                })
            ),
            mismatch("raw_event_kind")
        );
        assert_eq!(
            refused(&f, typed("refused", |p| p.measure = Measure::Count)),
            mismatch("measure")
        );
        assert_eq!(
            refused(
                &f,
                typed("refused", |p| p.measure =
                    Measure::Sum(ConnField::RespBytes))
            ),
            mismatch("measure")
        );
        assert_eq!(
            refused(
                &f,
                typed("refused", |p| p.group_by = Some(EndpointRole::Destination))
            ),
            mismatch("group_by")
        );
        // An ungrouped policy counts every counterpart, which a type that
        // filters them does not.
        assert_eq!(
            refused(
                &f,
                custom("refused", |p| {
                    p.group_by = None;
                    p.time_series_type = Some(TimeSeriesTypeRef {
                        id: "test_network_unit".to_string(),
                        version: 1,
                    });
                })
            ),
            mismatch("group_by")
        );
        assert_eq!(
            refused(
                &f,
                custom("refused", |p| {
                    p.time_series_type = Some(TimeSeriesTypeRef {
                        id: "test_network_unit".to_string(),
                        version: 1,
                    });
                    p.window_size = WindowSize::OneDay;
                })
            ),
            mismatch("group_by_unit")
        );
        assert_eq!(
            refused(
                &f,
                typed("refused", |p| p.counterpart_scope = CounterpartScope::Any)
            ),
            mismatch("counterpart_scope")
        );
        assert_eq!(
            refused(&f, typed("refused", |p| p.slot_size = SlotSize::OneHour)),
            mismatch("slot_size")
        );
        assert_eq!(
            refused(
                &f,
                typed("refused", |p| p.window_size = WindowSize::SixHours)
            ),
            mismatch("window_size")
        );
        // The first field that differs is named.
        assert_eq!(
            refused(
                &f,
                typed("refused", |p| {
                    p.measure = Measure::Count;
                    p.slot_size = SlotSize::OneHour;
                    p.window_size = WindowSize::SixHours;
                })
            ),
            mismatch("measure")
        );
        assert_eq!(
            refused(
                &f,
                typed("refused", |p| {
                    p.counterpart_scope = CounterpartScope::Any;
                    p.window_size = WindowSize::SixHours;
                })
            ),
            mismatch("counterpart_scope")
        );
        // The operator values are the policy's own.
        accepted(
            &f,
            typed("typed-operator-values", |p| {
                p.utc_offset = 32_400;
                p.sensors = vec![OTHER_SENSOR_NAME.to_string(), SENSOR_NAME.to_string()];
            }),
        );
        accepted(
            &f,
            custom("typed-dns", |p| {
                p.raw_event_kind = RawEventKind::Dns;
                p.group_by = Some(EndpointRole::Destination);
                p.counterpart_scope = CounterpartScope::Internal;
                p.window_size = WindowSize::OneDay;
                p.time_series_type = dns_type;
            }),
        );
    }

    #[test]
    fn a_type_policy_cannot_filter_by_ip() {
        let f = setup();
        let ip = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        for (src_ip, dst_ip) in [(ip, None), (None, ip), (ip, ip)] {
            assert_eq!(
                refused(
                    &f,
                    typed("refused", |p| {
                        p.src_ip = src_ip;
                        p.dst_ip = dst_ip;
                    })
                ),
                TimeSeriesGenerationPolicyError::AddressFilterWithType
            );
        }
    }

    #[test]
    fn a_grouped_policy_needs_an_internal_network() {
        let f = setup();
        let of_customer = |name: &str, group_by| {
            custom(name, |p| {
                p.customer_id = NETWORK_CUSTOMER;
                p.group_by = group_by;
            })
        };
        let no_internal = TimeSeriesGenerationPolicyError::NoInternalNetwork {
            customer_id: NETWORK_CUSTOMER,
        };

        // No networks stored at all.
        assert_eq!(
            refused(&f, of_customer("refused", Some(EndpointRole::Source))),
            no_internal
        );
        for types in [
            Vec::new(),
            vec![NetworkType::Extranet],
            vec![NetworkType::Extranet, NetworkType::Extranet],
        ] {
            set_networks(&f.store, NETWORK_CUSTOMER, &types);
            for group_by in [EndpointRole::Source, EndpointRole::Destination] {
                assert_eq!(
                    refused(&f, of_customer("refused", Some(group_by))),
                    no_internal,
                    "{types:?}"
                );
            }
        }
        // An ungrouped policy splits by no IP.
        accepted(&f, of_customer("ungrouped", None));
        // A type policy groups too.
        assert_eq!(
            refused(&f, typed("refused", |p| p.customer_id = NETWORK_CUSTOMER)),
            no_internal
        );

        for types in [
            vec![NetworkType::Intranet],
            vec![NetworkType::Gateway],
            vec![NetworkType::Extranet, NetworkType::Gateway],
        ] {
            set_networks(&f.store, NETWORK_CUSTOMER, &types);
            accepted(
                &f,
                of_customer(&format!("grouped-{types:?}"), Some(EndpointRole::Source)),
            );
        }
    }

    /// The customer's internal addresses are decided by the narrowest owned
    /// network, so an Intranet network an Extranet network matches leaves
    /// nothing to group by.
    #[test]
    fn a_grouped_policy_needs_an_internal_address() {
        let f = setup();
        let replace = |networks: &[(NetworkType, &[&str])]| {
            let table = f.store.customer_networks_map();
            let revision = table
                .get(NETWORK_CUSTOMER)
                .unwrap()
                .map_or(0, |set| set.revision + 1);
            let networks = networks
                .iter()
                .zip(1_u8..)
                .map(|((network_type, cidrs), n)| OwnedNetwork {
                    name: format!("network-{n}"),
                    network_type: *network_type,
                    group: HostNetworkGroup::new(
                        Vec::new(),
                        cidrs.iter().map(|cidr| cidr.parse().unwrap()).collect(),
                        Vec::new(),
                    ),
                })
                .collect();
            table.replace(NETWORK_CUSTOMER, revision, networks).unwrap();
        };
        let grouped = |name: &str| {
            custom(name, |p| {
                p.customer_id = NETWORK_CUSTOMER;
                p.group_by = Some(EndpointRole::Source);
            })
        };
        let no_internal = TimeSeriesGenerationPolicyError::NoInternalNetwork {
            customer_id: NETWORK_CUSTOMER,
        };

        for networks in [
            // The only Intranet entry is also an Extranet one.
            &[
                (NetworkType::Intranet, &["10.1.0.0/16"][..]),
                (NetworkType::Extranet, &["10.1.0.0/16", "192.0.2.0/24"][..]),
            ][..],
            // An Intranet network with no entries.
            &[
                (NetworkType::Intranet, &[][..]),
                (NetworkType::Extranet, &["10.1.0.0/16"][..]),
            ][..],
        ] {
            replace(networks);
            assert_eq!(refused(&f, grouped("refused")), no_internal, "{networks:?}");
        }

        replace(&[
            (NetworkType::Intranet, &["10.0.0.0/8"]),
            (NetworkType::Extranet, &["10.200.0.0/16"]),
        ]);
        accepted(&f, grouped("grouped"));
    }

    /// A policy that breaks several requirements is refused for the
    /// lowest-numbered one; fixing that one reveals the next.
    #[test]
    fn the_first_failing_check_is_reported() {
        use TimeSeriesGenerationPolicyError as E;
        type Fix = fn(&mut NewTimeSeriesGenerationPolicy);

        let f = setup();
        set_networks(&f.store, NETWORK_CUSTOMER, &[NetworkType::Extranet]);
        let ip = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        let mut policy = new_policy("broken");
        policy.raw_event_kind = RawEventKind::ProcessCreate;
        policy.measure = Measure::Sum(ConnField::OrigBytes);
        policy.utc_offset = 1800;
        policy.sensors = Vec::new();
        policy.group_by = None;
        policy.counterpart_scope = CounterpartScope::Internal;
        policy.group_by_unit = GroupByUnit::OwnedNetwork;
        policy.src_ip = ip;
        policy.customer_id = NETWORK_CUSTOMER;

        let steps: [(E, Fix); 6] = [
            (
                E::UnsupportedRawEventKind {
                    raw_event_kind: RawEventKind::ProcessCreate,
                },
                |p| p.raw_event_kind = RawEventKind::Dns,
            ),
            (
                E::SumRequiresConn {
                    raw_event_kind: RawEventKind::Dns,
                },
                |p| p.raw_event_kind = RawEventKind::Conn,
            ),
            (E::InvalidUtcOffset { utc_offset: 1800 }, |p| {
                p.utc_offset = 3600;
            }),
            (E::InvalidSensors, |p| {
                p.sensors = vec![SENSOR_NAME.to_string()];
            }),
            (E::UngroupedScope, |p| {
                p.group_by = Some(EndpointRole::Source);
            }),
            (E::NetworkUnitNotSupported, |p| {
                p.group_by_unit = GroupByUnit::Ip;
            }),
        ];
        for (expected, fix) in steps {
            assert_eq!(refused(&f, policy.clone()), expected);
            fix(&mut policy);
        }
        assert_eq!(
            refused(&f, policy.clone()),
            E::SameRoleAddressFilter {
                group_by: EndpointRole::Source
            }
        );
        policy.src_ip = None;
        assert_eq!(
            refused(&f, policy.clone()),
            E::NoInternalNetwork {
                customer_id: NETWORK_CUSTOMER
            }
        );

        // With a type, the type checks come before the network check, in
        // their order.
        let mut policy = typed("broken-typed", |p| {
            p.customer_id = NETWORK_CUSTOMER;
            p.measure = Measure::Count;
            p.src_ip = ip;
            p.time_series_type = Some(TimeSeriesTypeRef {
                id: "test_conn_bytes".to_string(),
                version: 1,
            });
        });
        assert_eq!(
            refused(&f, policy.clone()),
            E::UnknownTimeSeriesType {
                id: "test_conn_bytes".to_string(),
                version: 1
            }
        );
        policy.time_series_type = typed_policy("").time_series_type;
        assert_eq!(
            refused(&f, policy.clone()),
            E::TypeMismatch { field: "measure" }
        );
        policy.measure = Measure::Sum(ConnField::OrigBytes);
        assert_eq!(refused(&f, policy.clone()), E::AddressFilterWithType);
        policy.src_ip = None;
        assert_eq!(
            refused(&f, policy.clone()),
            E::NoInternalNetwork {
                customer_id: NETWORK_CUSTOMER
            }
        );
        set_networks(&f.store, NETWORK_CUSTOMER, &[NetworkType::Gateway]);
        accepted(&f, policy);
    }

    /// A draft update runs the spec checks of an insert, against the stored
    /// policy's customer, and a refused one changes nothing.
    #[test]
    // One refusal per spec check, then the accepted updates, on one draft.
    #[allow(clippy::too_many_lines)]
    fn a_draft_update_runs_the_spec_checks() {
        use TimeSeriesGenerationPolicyError as E;
        type Change = fn(&mut TimeSeriesGenerationPolicyUpdate);

        let f = setup();
        let id = f.insert("a");
        let old: TimeSeriesGenerationPolicyUpdate = f.policy(id).into();
        let stored = f.policy(id);
        let update = |new: &TimeSeriesGenerationPolicyUpdate| {
            f.table().update_with_catalog(id, &old, new, TEST_TYPES)
        };
        let ip = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        let type_ref = typed_policy("").time_series_type;

        let refusals: [(Change, E); 10] = [
            (
                |u| u.raw_event_kind = RawEventKind::Netflow5,
                E::UnsupportedRawEventKind {
                    raw_event_kind: RawEventKind::Netflow5,
                },
            ),
            (
                |u| {
                    u.raw_event_kind = RawEventKind::Dns;
                    u.measure = Measure::Sum(ConnField::Duration);
                },
                E::SumRequiresConn {
                    raw_event_kind: RawEventKind::Dns,
                },
            ),
            (
                |u| u.utc_offset = 50_401,
                E::InvalidUtcOffset { utc_offset: 50_401 },
            ),
            (|u| u.sensors = Vec::new(), E::InvalidSensors),
            (
                |u| {
                    u.group_by = None;
                    u.counterpart_scope = CounterpartScope::Internal;
                },
                E::UngroupedScope,
            ),
            (
                |u| u.group_by_unit = GroupByUnit::OwnedNetwork,
                E::NetworkUnitNotSupported,
            ),
            (
                |u| u.src_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                E::SameRoleAddressFilter {
                    group_by: EndpointRole::Source,
                },
            ),
            (
                |u| {
                    u.time_series_type = Some(TimeSeriesTypeRef {
                        id: "unknown_type".to_string(),
                        version: 1,
                    });
                },
                E::UnknownTimeSeriesType {
                    id: "unknown_type".to_string(),
                    version: 1,
                },
            ),
            (
                |u| {
                    u.time_series_type = Some(TimeSeriesTypeRef {
                        id: "test_conn_bytes".to_string(),
                        version: 2,
                    });
                },
                E::TypeMismatch { field: "measure" },
            ),
            (
                |u| {
                    u.measure = Measure::Sum(ConnField::OrigBytes);
                    u.counterpart_scope = CounterpartScope::External;
                    u.window_size = WindowSize::OneDay;
                    u.dst_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
                    u.time_series_type = Some(TimeSeriesTypeRef {
                        id: "test_conn_bytes".to_string(),
                        version: 2,
                    });
                },
                E::AddressFilterWithType,
            ),
        ];
        for (change, expected) in refusals {
            let mut new = old.clone();
            new.name = "renamed".to_string();
            change(&mut new);
            let error = update(&new).unwrap_err();
            assert_eq!(policy_error(&error), &expected, "{new:?}");
            assert_eq!(f.policy(id), stored);
        }

        // The customer's networks are read as the draft is updated.
        set_networks(&f.store, CUSTOMER, &[NetworkType::Extranet]);
        let mut renamed = old.clone();
        renamed.name = "renamed".to_string();
        let error = update(&renamed).unwrap_err();
        assert_eq!(
            policy_error(&error),
            &E::NoInternalNetwork {
                customer_id: CUSTOMER
            }
        );
        assert_eq!(f.policy(id), stored);
        let ungrouped = TimeSeriesGenerationPolicyUpdate {
            group_by: None,
            dst_ip: ip,
            src_ip: ip,
            ..renamed.clone()
        };
        update(&ungrouped).unwrap();
        assert!(ungrouped.verify(&f.policy(id)));

        // A type policy that matches its type is accepted.
        set_networks(&f.store, CUSTOMER, &[NetworkType::Gateway]);
        let typed_update = TimeSeriesGenerationPolicyUpdate {
            name: "typed".to_string(),
            measure: Measure::Sum(ConnField::OrigBytes),
            group_by: Some(EndpointRole::Source),
            counterpart_scope: CounterpartScope::External,
            window_size: WindowSize::OneDay,
            src_ip: None,
            dst_ip: None,
            time_series_type: type_ref,
            ..ungrouped.clone()
        };
        f.table()
            .update_with_catalog(id, &ungrouped, &typed_update, TEST_TYPES)
            .unwrap();
        let policy = f.policy(id);
        assert!(typed_update.verify(&policy));
        assert_eq!(policy.state, PolicyState::Draft);
    }

    /// An unknown ID, and a stored policy that is not `old`, are refused
    /// before the spec checks.
    #[test]
    fn an_update_refuses_an_unknown_or_changed_policy_before_the_checks() {
        let f = setup();
        let id = f.insert("a");
        let old: TimeSeriesGenerationPolicyUpdate = f.policy(id).into();
        let invalid = TimeSeriesGenerationPolicyUpdate {
            raw_event_kind: RawEventKind::Netflow5,
            ..old.clone()
        };

        let error = f.table().update(id + 1, &old, &invalid).unwrap_err();
        assert_eq!(
            policy_error(&error),
            &TimeSeriesGenerationPolicyError::NotFound { id: id + 1 }
        );

        let stale = TimeSeriesGenerationPolicyUpdate {
            utc_offset: 3600,
            ..old.clone()
        };
        let error = f.table().update(id, &stale, &invalid).unwrap_err();
        assert_eq!(
            policy_error(&error),
            &TimeSeriesGenerationPolicyError::Changed { id }
        );
        assert_eq!(f.policy(id).raw_event_kind, RawEventKind::Conn);
    }

    /// `old` changed by `change`.
    fn changed(
        old: &TimeSeriesGenerationPolicyUpdate,
        change: impl FnOnce(&mut TimeSeriesGenerationPolicyUpdate),
    ) -> TimeSeriesGenerationPolicyUpdate {
        let mut new = old.clone();
        change(&mut new);
        new
    }

    /// Asserts that `write` is refused with a policy error and that nothing
    /// at all is written to the database, and returns the error.
    fn refused_unwritten<T: std::fmt::Debug>(
        f: &Fixture,
        write: impl FnOnce() -> Result<T>,
    ) -> TimeSeriesGenerationPolicyError {
        let db = f.store.states.db();
        let before = db.latest_sequence_number();
        let error = write().unwrap_err();
        assert_eq!(db.latest_sequence_number(), before, "{error:#}");
        let refusal = policy_error(&error).clone();
        // Nothing around the refusal says more than the refusal itself. A
        // changed fixed spec has the context `invalid update`.
        if !matches!(refusal, TimeSeriesGenerationPolicyError::SpecFixed { .. }) {
            assert_eq!(error.chain().count(), 1, "{error:#}");
        }
        refusal
    }

    /// An empty name, and the name of another policy of the same or another
    /// customer, are refused on an insert and on an update of a draft and of
    /// a fixed policy, and a refused insert uses no ID.
    #[test]
    fn empty_and_duplicate_names_are_refused() {
        use TimeSeriesGenerationPolicyError as E;

        let f = setup();
        let draft = f.insert("draft");
        let fixed = f.insert("fixed");
        f.table().fix(fixed).unwrap();
        f.insert("same");
        let other = f
            .table()
            .insert(custom("other", |p| {
                p.customer_id = OTHER_CUSTOMER;
                p.sensors = vec![OTHER_SENSOR_NAME.to_string()];
            }))
            .unwrap();
        let expected = |name: &str| match name {
            "" => E::EmptyName,
            _ => E::NameTaken {
                name: name.to_string(),
            },
        };

        for name in ["", "same", "other"] {
            assert_eq!(
                refused_unwritten(&f, || f.table().insert(new_policy(name))),
                expected(name)
            );
            for id in [draft, fixed] {
                let old: TimeSeriesGenerationPolicyUpdate = f.policy(id).into();
                let new = changed(&old, |u| u.name = name.to_string());
                assert_eq!(
                    refused_unwritten(&f, || f.table().update(id, &old, &new)),
                    expected(name)
                );
            }
        }
        assert_eq!(f.insert("next"), other + 1);
    }

    /// The texts are for a person, and hold no more than the ID or the name
    /// the caller sent.
    #[test]
    fn name_and_changed_refusals_hold_only_what_the_caller_sent() {
        use TimeSeriesGenerationPolicyError as E;

        let cases = [
            (
                E::NameTaken {
                    name: "other".to_string(),
                },
                "the time series generation policy name \"other\" is already in use; choose \
                 another name",
                "NameTaken { name: \"other\" }",
            ),
            (
                E::EmptyName,
                "a time series generation policy must have a name; enter one",
                "EmptyName",
            ),
            (
                E::Changed { id: 7 },
                "time series generation policy 7 has changed since it was read; read it again \
                 before updating it",
                "Changed { id: 7 }",
            ),
        ];
        for (error, text, debug) in cases {
            assert_eq!(error.to_string(), text);
            assert_eq!(format!("{error:?}"), debug);
        }
    }

    /// An update of a draft or a fixed policy that was changed or deleted
    /// after it was read, or that never was, is refused.
    #[test]
    fn an_update_of_a_changed_or_deleted_policy_is_refused() {
        use TimeSeriesGenerationPolicyError as E;

        for fix in [false, true] {
            let f = setup();
            let id = f.insert("a");
            if fix {
                f.table().fix(id).unwrap();
            }
            let old: TimeSeriesGenerationPolicyUpdate = f.policy(id).into();
            let renamed = changed(&old, |u| u.name = "b".to_string());
            f.table().update(id, &old, &renamed).unwrap();
            let late = changed(&old, |u| u.name = "c".to_string());
            assert_eq!(
                refused_unwritten(&f, || f.table().update(id, &old, &late)),
                E::Changed { id }
            );

            f.table().remove_unused(id).unwrap();
            for id in [id, id + 1] {
                assert_eq!(
                    refused_unwritten(&f, || f.table().update(id, &renamed, &late)),
                    E::NotFound { id }
                );
            }
        }
    }

    #[test]
    fn an_update_that_keeps_the_name_or_changes_nothing_succeeds() {
        let f = setup();
        let id = f.insert("a");
        let old: TimeSeriesGenerationPolicyUpdate = f.policy(id).into();
        let new = changed(&old, |u| u.utc_offset = 3600);
        f.table().update(id, &old, &new).unwrap();
        assert!(new.verify(&f.policy(id)));

        for fix in [false, true] {
            if fix {
                f.table().fix(id).unwrap();
            }
            let stored = f.policy(id);
            f.table().update(id, &new, &new).unwrap();
            assert_eq!(f.policy(id), stored);
        }
    }

    /// A failing spec check, whether it reads the database or not, is
    /// reported before an empty and a taken name.
    #[test]
    fn the_spec_checks_come_before_the_name_checks() {
        use TimeSeriesGenerationPolicyError as E;

        let f = setup();
        let id = f.insert("a");
        f.insert("taken");
        let old: TimeSeriesGenerationPolicyUpdate = f.policy(id).into();
        let assert_refused = |utc_offset: i32, expected: &E| {
            for name in ["", "taken"] {
                let insert = custom(name, |p| p.utc_offset = utc_offset);
                assert_eq!(
                    &refused_unwritten(&f, || f.table().insert(insert)),
                    expected
                );
                let new = changed(&old, |u| {
                    u.name = name.to_string();
                    u.utc_offset = utc_offset;
                });
                assert_eq!(
                    &refused_unwritten(&f, || f.table().update(id, &old, &new)),
                    expected
                );
            }
        };

        assert_refused(1800, &E::InvalidUtcOffset { utc_offset: 1800 });
        set_networks(&f.store, CUSTOMER, &[NetworkType::Extranet]);
        assert_refused(
            0,
            &E::NoInternalNetwork {
                customer_id: CUSTOMER,
            },
        );
    }

    /// When the stored policy is not a draft that is `old`, an update is
    /// refused for the first of: an empty name, an unknown ID, a changed
    /// policy, a taken name, a fixed spec.
    #[test]
    fn the_refusals_of_an_update_are_ordered() {
        use TimeSeriesGenerationPolicyError as E;

        let f = setup();
        let draft = f.insert("draft");
        let fixed = f.insert("fixed");
        f.table().fix(fixed).unwrap();
        let unknown = f.insert("taken") + 1;
        let taken = || E::NameTaken {
            name: "taken".to_string(),
        };

        for id in [draft, fixed, unknown] {
            let old: TimeSeriesGenerationPolicyUpdate =
                f.policy(if id == unknown { draft } else { id }).into();
            let stale = changed(&old, |u| u.utc_offset = 3600);
            let update = |old: &TimeSeriesGenerationPolicyUpdate, name: &str| {
                let new = changed(old, |u| {
                    u.name = name.to_string();
                    u.utc_offset = 1800;
                });
                refused_unwritten(&f, || f.table().update(id, old, &new))
            };
            assert_eq!(update(&stale, ""), E::EmptyName);
            let not_old = if id == unknown {
                E::NotFound { id }
            } else {
                E::Changed { id }
            };
            for name in ["taken", "new"] {
                assert_eq!(update(&stale, name), not_old);
            }
            if id == fixed {
                assert_eq!(update(&old, ""), E::EmptyName);
                assert_eq!(update(&old, "taken"), taken());
                assert_eq!(update(&old, "new"), E::SpecFixed { id });
            }
        }
    }

    /// An insert that finds its name free, and then loses the commit to
    /// another insert with the name, is retried and refused.
    #[test]
    fn of_two_concurrent_inserts_with_one_name_one_is_stored() {
        let f = setup();
        set_hook(HookPoint::PolicyCommit, |db| {
            let id = IndexedTable::<TimeSeriesGenerationPolicy>::open(db)
                .unwrap()
                .insert(custom("a", |p| p.utc_offset = 3600))
                .unwrap();
            assert_eq!(id, 0);
        });

        let error = f.table().insert(new_policy("a")).unwrap_err();
        assert_eq!(
            policy_error(&error),
            &TimeSeriesGenerationPolicyError::NameTaken {
                name: "a".to_string()
            }
        );
        assert_eq!(f.table().count().unwrap(), 1);
        assert_eq!(f.policy(0).utc_offset, 3600);
        assert_eq!(f.insert("b"), 1);
    }

    /// Of two updates from one `old`, the one that commits second is
    /// refused, wherever in it the first commits: before its commit, or
    /// between its reads of the index and of the policy, where a rename
    /// leaves no policy under the name the index gave.
    #[test]
    fn of_two_concurrent_updates_from_one_old_one_is_stored() {
        type Change = fn(&mut TimeSeriesGenerationPolicyUpdate);

        let first: [Change; 2] = [|u| u.name = "b".to_string(), |u| u.utc_offset = 3600];
        for point in [HookPoint::PolicyCommit, HookPoint::IndexedUpdate] {
            for (change, fix) in [(first[0], false), (first[0], true), (first[1], false)] {
                let f = setup();
                let id = f.insert("a");
                if fix {
                    f.table().fix(id).unwrap();
                }
                let old: TimeSeriesGenerationPolicyUpdate = f.policy(id).into();
                let winner = changed(&old, change);
                let (hook_old, hook_new) = (old.clone(), winner.clone());
                set_hook(point, move |db| {
                    IndexedTable::<TimeSeriesGenerationPolicy>::open(db)
                        .unwrap()
                        .update(id, &hook_old, &hook_new)
                        .unwrap();
                });

                // The second update takes the name the first may have taken,
                // which is no other policy's.
                let new = changed(&old, |u| u.name = "b".to_string());
                let error = f.table().update(id, &old, &new).unwrap_err();
                assert_eq!(
                    policy_error(&error),
                    &TimeSeriesGenerationPolicyError::Changed { id }
                );
                assert!(winner.verify(&f.policy(id)));
                assert_eq!(f.table().count().unwrap(), 1);
            }
        }
    }

    #[test]
    fn an_update_racing_the_delete_of_its_policy_is_refused() {
        for point in [HookPoint::PolicyCommit, HookPoint::IndexedUpdate] {
            let f = setup();
            let id = f.insert("a");
            let old: TimeSeriesGenerationPolicyUpdate = f.policy(id).into();
            set_hook(point, move |db| {
                IndexedTable::<TimeSeriesGenerationPolicy>::open(db)
                    .unwrap()
                    .remove_unused(id)
                    .unwrap();
            });

            let new = changed(&old, |u| u.name = "b".to_string());
            let error = f.table().update(id, &old, &new).unwrap_err();
            assert_eq!(
                policy_error(&error),
                &TimeSeriesGenerationPolicyError::NotFound { id }
            );
            assert_eq!(f.table().count().unwrap(), 0);
        }
    }

    /// An update to a name that was free when it started, and that an insert
    /// takes before it ends, is refused, and leaves both policies as they
    /// are.
    #[test]
    fn an_update_racing_an_insert_with_its_new_name_is_refused() {
        for point in [HookPoint::PolicyCommit, HookPoint::IndexedUpdate] {
            let f = setup();
            let id = f.insert("a");
            let old: TimeSeriesGenerationPolicyUpdate = f.policy(id).into();
            set_hook(point, move |db| {
                let inserted = IndexedTable::<TimeSeriesGenerationPolicy>::open(db)
                    .unwrap()
                    .insert(custom("b", |p| p.utc_offset = 3600))
                    .unwrap();
                assert_eq!(inserted, id + 1);
            });

            let new = changed(&old, |u| u.name = "b".to_string());
            let error = f.table().update(id, &old, &new).unwrap_err();
            assert_eq!(
                policy_error(&error),
                &TimeSeriesGenerationPolicyError::NameTaken {
                    name: "b".to_string()
                }
            );
            assert!(old.verify(&f.policy(id)));
            assert_eq!(f.policy(id + 1).utc_offset, 3600);
        }
    }

    /// A policy the index lists and that is not stored, and an index that
    /// cannot be read, are damage of the database, not refusals.
    #[test]
    fn a_database_failure_has_no_policy_error() {
        let f = setup();
        let id = f.insert("a");
        let old: TimeSeriesGenerationPolicyUpdate = f.policy(id).into();
        let new = changed(&old, |u| u.name = "b".to_string());
        let assert_untyped = |error: anyhow::Error| {
            assert!(
                error
                    .downcast_ref::<TimeSeriesGenerationPolicyError>()
                    .is_none(),
                "{error:#}"
            );
        };
        let db = f.store.states.db();
        let cf = db
            .cf_handle(crate::tables::TIME_SERIES_GENERATION_POLICY)
            .unwrap();

        db.delete_cf(cf, "a").unwrap();
        assert_untyped(f.table().update(id, &old, &new).unwrap_err());

        db.put_cf(cf, [], [0xff]).unwrap();
        assert_untyped(f.table().update(id, &old, &new).unwrap_err());
        assert_untyped(f.table().insert(new_policy("a")).unwrap_err());
    }

    /// The sensor of `second.example`, a node of [`CUSTOMER`].
    const SECOND_SENSOR_NAME: &str = "piglet.second.example";
    /// The sensor of `third.example`, a node of [`CUSTOMER`].
    const THIRD_SENSOR_NAME: &str = "piglet.third.example";

    /// Adds the sensor nodes `second.example` and `third.example` of
    /// [`CUSTOMER`].
    fn add_sensor_nodes(f: &Fixture) {
        for host in ["second.example", "third.example"] {
            insert_node(
                &f.store,
                host,
                CUSTOMER,
                host,
                vec![agent(SENSOR, AgentKind::Sensor, None)],
            );
        }
    }

    /// Moves the applied profile of the node named `name` to `customer_id`.
    fn move_node(f: &Fixture, name: &str, customer_id: u32) {
        let mut nodes = f.store.node_map();
        let node = nodes
            .iter(Direction::Forward, None)
            .map(Result::unwrap)
            .find(|node| node.name == name)
            .unwrap();
        let old = crate::NodeUpdate::from(node.clone());
        let mut new = crate::NodeUpdate::from(node.clone());
        new.profile.as_mut().unwrap().customer_id = customer_id;
        nodes.update(node.id, &old, &new).unwrap();
    }

    fn policy_with_sensors(name: &str, sensors: &[&str]) -> NewTimeSeriesGenerationPolicy {
        NewTimeSeriesGenerationPolicy {
            sensors: sensors.iter().map(ToString::to_string).collect(),
            ..new_policy(name)
        }
    }

    /// The lookup holds a policy's sensors in the policy's order, whether they
    /// are of its customer, of another one or of no node.
    #[test]
    fn the_policy_sensor_lookup_holds_all_sensors_of_each_policy() {
        let f = setup();
        assert_eq!(
            f.store.time_series_policy_sensors().unwrap(),
            crate::event::TimeSeriesPolicySensors::new(HashMap::new())
        );
        // `generators.example` has no sensor agent and `nowhere.example` no
        // node, so neither gives a sensor of the customer.
        let sensors = [
            OTHER_SENSOR_NAME,
            SENSOR_NAME,
            "piglet.generators.example",
            "piglet.nowhere.example",
        ];
        let id = f
            .table()
            .insert(policy_with_sensors("p", &sensors))
            .unwrap();
        let other = f
            .table()
            .insert(policy_with_sensors("q", &[OTHER_SENSOR_NAME]))
            .unwrap();
        assert_eq!(
            f.store.time_series_policy_sensors().unwrap(),
            crate::event::TimeSeriesPolicySensors::new(HashMap::from([
                (id, sensors.map(ToString::to_string).to_vec()),
                (other, vec![OTHER_SENSOR_NAME.to_string()]),
            ]))
        );
    }

    /// A header-less `WindowOutlier` event of the series `time_series_id`.
    fn header_less_window_outlier(time_series_id: &str) -> review_protocol::types::DetectionEvent {
        use review_protocol::types::{Detail, PrimarySubject, WindowOutlierDetail};

        let mut event = crate::event::fixture::subject_event(
            PrimarySubject::Host {
                ip: "192.0.2.1".parse().unwrap(),
                role: ThreatRole::Actor,
            },
            Vec::new(),
        );
        event.sensor = None;
        event.detection_model = DetectionModel::WindowOutlier;
        event.raw_event_kind = RawEventKind::Tls;
        event.category = None;
        event.detail = Detail::WindowOutlier(WindowOutlierDetail {
            time_series_id: time_series_id.to_string(),
            window_start: crate::event::fixture::time(),
            nearest_cluster_id: 1,
            distance: 2.0,
            top_slots: Vec::new(),
            truncated: 0,
            pcap_truncated: None,
        });
        event
    }

    /// Returns whether the stored event `event` is selected by a `sensors`
    /// condition listing `sensors` with the lookup built now.
    fn selected_by(
        f: &Fixture,
        event: &crate::event::StoredDetectionEvent,
        sensors: &[&str],
    ) -> bool {
        let lookup = f.store.time_series_policy_sensors().unwrap();
        selected_with(event, None, sensors, lookup)
    }

    /// As [`selected_by`], together with a `customers` condition listing
    /// `customer`.
    fn selected_for(
        f: &Fixture,
        event: &crate::event::StoredDetectionEvent,
        customer: u32,
        sensors: &[&str],
    ) -> bool {
        let lookup = f.store.time_series_policy_sensors().unwrap();
        selected_with(event, Some(vec![customer]), sensors, lookup)
    }

    fn selected_with(
        event: &crate::event::StoredDetectionEvent,
        customers: Option<Vec<u32>>,
        sensors: &[&str],
        lookup: crate::event::TimeSeriesPolicySensors,
    ) -> bool {
        let filter = crate::event::EventFilter::new(
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            customers,
            Some((sensors.iter().map(ToString::to_string).collect(), lookup)),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        );
        event.matches(&filter).unwrap().0
    }

    /// Stores `event` for [`CUSTOMER`] and returns it as read back.
    fn store_event(
        f: &Fixture,
        event: &review_protocol::types::DetectionEvent,
    ) -> crate::event::StoredDetectionEvent {
        let db = f.store.events();
        let key = db
            .put(event, &crate::event::fixture::stamp_of_customer(CUSTOMER))
            .unwrap();
        let (_, record) = db
            .iter_forward()
            .map(Result::unwrap)
            .find(|(stored, _)| *stored == key)
            .unwrap();
        assert_eq!(record.event(), event);
        record
    }

    #[test]
    fn a_header_less_time_series_event_is_selected_by_the_sensors_of_its_policy() {
        let f = setup();
        add_sensor_nodes(&f);
        let (s1, s2, s3) = (SENSOR_NAME, SECOND_SENSOR_NAME, THIRD_SENSOR_NAME);
        let p = f
            .table()
            .insert(policy_with_sensors("p", &[s1, s2]))
            .unwrap();
        let event = store_event(&f, &header_less_window_outlier(&format!("{p}/192.0.2.1")));
        // Each sensor of the policy selects the event, with its customer and
        // with no other.
        let assert_selected = || {
            for sensor in [s1, s2] {
                assert!(selected_by(&f, &event, &[sensor]), "{sensor}");
                assert!(selected_for(&f, &event, CUSTOMER, &[sensor]), "{sensor}");
                assert!(
                    !selected_for(&f, &event, OTHER_CUSTOMER, &[sensor]),
                    "{sensor}"
                );
            }
            assert!(!selected_by(&f, &event, &[s3]));
            assert!(!selected_for(&f, &event, CUSTOMER, &[s3]));
            assert!(!selected_by(&f, &event, &[]));
        };
        assert_selected();

        // A sensor moved to another customer still selects it, and so do the
        // sensors once all of them have moved.
        move_node(&f, "second.example", OTHER_CUSTOMER);
        assert_selected();
        move_node(&f, "node", OTHER_CUSTOMER);
        assert_selected();

        // So does a sensor whose node was removed.
        let second = f
            .store
            .node_map()
            .iter(Direction::Forward, None)
            .map(Result::unwrap)
            .find(|node| node.name == "second.example")
            .unwrap();
        f.store.node_map().remove(second.id).unwrap();
        assert_selected();

        // An id whose policy part is not a number is selected by no list.
        let not_a_number = store_event(&f, &header_less_window_outlier("p/192.0.2.1"));
        assert!(!selected_by(&f, &not_a_number, &[s1, s2, s3]));

        // Once the policy is deleted, no sensor selects it; a lookup built
        // before still holds the policy.
        let before = f.store.time_series_policy_sensors().unwrap();
        f.table().remove_unused(p).unwrap();
        assert!(!selected_by(&f, &event, &[s1]));
        assert!(!selected_by(&f, &event, &[s2]));
        assert!(!selected_by(&f, &event, &[s1, s2, s3]));
        assert!(selected_with(&event, None, &[s2], before));
    }

    // Semi-supervised Engine (Hog) documents selecting policies.

    const HOG: &str = "hog";

    /// Inserts a policy `name` of [`CUSTOMER`] made from the shipped type
    /// `type_id`, with every value of the type, reading [`SENSOR_NAME`], at
    /// UTC+9, and returns its id.
    fn shipped_policy(f: &Fixture, name: &str, type_id: &str) -> u32 {
        f.table().insert(shipped_input(name, type_id)).unwrap()
    }

    fn shipped_input(name: &str, type_id: &str) -> NewTimeSeriesGenerationPolicy {
        let t = crate::time_series_type::time_series_type(type_id).unwrap();
        NewTimeSeriesGenerationPolicy {
            raw_event_kind: t.raw_event_kind,
            measure: t.measure,
            group_by: Some(t.group_by),
            group_by_unit: t.group_by_unit,
            counterpart_scope: t.counterpart_scope,
            slot_size: t.slot_size,
            window_size: t.window_size,
            utc_offset: 32_400,
            time_series_type: Some(TimeSeriesTypeRef {
                id: type_id.to_string(),
                version: t.version,
            }),
            ..new_policy(name)
        }
    }

    /// A Hog document selecting the policies `ids`.
    fn sources(ids: &[u32]) -> String {
        let ids: Vec<_> = ids.iter().map(|id| format!("\"{id}\"")).collect();
        format!("time_series_sources = [{}]\n", ids.join(", "))
    }

    /// Returns node `node_id` as stored, and a copy whose Hog agent [`HOG`],
    /// added if it has none, has `config` and `draft`.
    fn with_hog(
        store: &Store,
        node_id: u32,
        config: Option<&str>,
        draft: Option<&str>,
    ) -> (Node, Node) {
        let stored = store.node_map().get_by_id(node_id).unwrap().unwrap().0;
        let mut new = stored.clone();
        let document = |text: Option<&str>| text.map(|t| t.to_string().try_into().unwrap());
        if let Some(hog) = new.agents.iter_mut().find(|a| a.key == HOG) {
            hog.config = document(config);
            hog.draft = document(draft);
        } else {
            let mut hog = agent(HOG, AgentKind::SemiSupervised, config);
            hog.draft = document(draft);
            new.agents.push(hog);
        }
        (stored, new)
    }

    /// Writes `nodes`, a stored node and its new value, through the node
    /// table of `db`.
    fn write_node(db: &OptimisticTransactionDB, (old, new): (Node, Node)) {
        NodeTable::open(db)
            .unwrap()
            .update(old.id, &old.into(), &new.into())
            .unwrap();
    }

    /// Gives the Hog agent of node `node_id` `config` and `draft`, adding it
    /// if the node has none.
    fn set_hog(f: &Fixture, node_id: u32, config: Option<&str>, draft: Option<&str>) {
        write_node(
            f.store.states.db(),
            with_hog(&f.store, node_id, config, draft),
        );
    }

    fn stored_hog(f: &Fixture) -> Agent {
        f.store.agents_map().get(f.node, HOG).unwrap().unwrap()
    }

    fn hog_use(node_id: u32, applied: bool, pending: bool) -> PolicyUse {
        PolicyUse::HogInstance {
            instance: instance(node_id, HOG),
            applied,
            pending,
        }
    }

    /// Asserts that the policy `id` has exactly `uses`, and that neither its
    /// delete nor its unassignment is accepted.
    fn assert_in_use(f: &Fixture, id: u32, uses: &[PolicyUse]) {
        assert_eq!(
            f.store.time_series_generation_policy_uses(id).unwrap(),
            uses
        );
        let expected = TimeSeriesGenerationPolicyError::PolicyInUse(uses.to_vec());
        let error = f.table().remove_unused(id).unwrap_err();
        assert_eq!(policy_error(&error), &expected);
        let error = f.table().assign(id, None, false).unwrap_err();
        assert_eq!(policy_error(&error), &expected);
        assert!(f.table().get_by_id(id).unwrap().is_some());
    }

    #[test]
    fn hog_documents_selecting_a_policy_are_its_uses() {
        let f = setup();
        let id = f.assigned("a");
        let selected = sources(&[id]);

        set_hog(&f, f.node, None, Some(&selected));
        assert_in_use(&f, id, &[hog_use(f.node, false, true)]);

        set_hog(&f, f.node, Some(&selected), Some(&selected));
        assert_in_use(&f, id, &[hog_use(f.node, true, true)]);

        // Another spelling of the id selects the policy too.
        set_hog(
            &f,
            f.node,
            Some(&format!("time_series_sources = [\"0{id}\"]")),
            None,
        );
        assert_in_use(&f, id, &[hog_use(f.node, true, false)]);

        // A document with no such entry selects nothing.
        set_hog(
            &f,
            f.node,
            Some(&format!("time_series_sources = [\"{}\"]", id + 1)),
            Some(&format!(
                "other = [\"{id}\"]\ntime_series_sources = \"{id}\""
            )),
        );
        assert_eq!(
            f.store.time_series_generation_policy_uses(id).unwrap(),
            Vec::new()
        );
        f.table().assign(id, None, false).unwrap();
        f.table().remove_unused(id).unwrap();
    }

    #[test]
    fn hog_uses_follow_detectors_and_precede_models() {
        let f = setup();
        let id = f.assigned("a");
        let mut uses = use_everywhere(&f, id);
        set_hog(&f, f.generators, None, Some(&sources(&[id])));
        set_hog(&f, f.node, Some(&sources(&[id])), None);
        assert!(f.node < f.generators);
        let model = uses.pop().unwrap();
        uses.extend([
            hog_use(f.node, true, false),
            hog_use(f.generators, false, true),
            model,
        ]);
        assert_in_use(&f, id, &uses);

        // The transaction's view finds the same uses.
        let txn = f.store.states.db().transaction();
        assert_eq!(
            uses_in_transaction(f.store.states.db(), &txn, id).unwrap(),
            uses
        );
    }

    /// An `engine instances` row as encoded before Hog instances were uses:
    /// a row whose applied document has detector 1 of the model `series`
    /// reading the source `"0"`.
    const PRE_HOG_ROW: &[u8] = &[
        0, 1, 2, 6, 115, 101, 114, 105, 101, 115, 1, 1, 48, 0, 0, 0, 0, 0,
    ];

    #[test]
    fn engine_instance_rows_written_before_hog_uses_still_read() {
        let f = setup();
        let id = f.assigned("a");
        assert_eq!(id, 0);
        add_model(&f, "series", "Timeseries", &[]);
        let row = EngineInstanceRow {
            applied: EngineDocumentRefs {
                detectors: vec![detector(1, "series", "0")],
            },
            ..EngineInstanceRow::default()
        };
        assert_eq!(super::super::serialize(&row).unwrap(), PRE_HOG_ROW);
        let db = f.store.states.db();
        let instances = Map::open(db, super::super::ENGINE_INSTANCES).unwrap();
        db.put_cf(
            instances.cf,
            engine_instance_key(f.node, ENGINE),
            PRE_HOG_ROW,
        )
        .unwrap();

        set_hog(&f, f.node, None, Some(&sources(&[id])));
        assert_in_use(
            &f,
            id,
            &[
                PolicyUse::Detector {
                    instance: instance(f.node, ENGINE),
                    detector_id: 1,
                    applied: true,
                    pending: false,
                },
                hog_use(f.node, false, true),
            ],
        );
    }

    #[test]
    fn an_applied_hog_document_is_completed_with_its_policies() {
        let f = setup();
        let rdp = shipped_policy(&f, "rdp", "server_daily_rdp");
        let bytes = shipped_policy(&f, "bytes", "host_daily_sent_bytes");
        let network = shipped_policy(&f, "network", "network_daily_activity_destination");
        let custom = f.insert("custom");
        let applied = sources(&[rdp, bytes, network, custom, 999]);
        let draft = format!("{}[detection_models.port_scan]\n", sources(&[rdp]));
        set_hog(&f, f.node, Some(&applied), Some(&draft));

        let lookup = |id| f.table().get_by_id(id).unwrap();
        let expected = crate::complete_engine_document(
            AgentKind::SemiSupervised,
            &applied,
            &|_| None,
            &lookup,
            crate::CompletionMode::Apply,
        )
        .unwrap();
        let stored = stored_hog(&f);
        assert_eq!(
            stored.config.as_ref().map(AsRef::as_ref),
            Some(expected.as_str())
        );
        // A draft is stored as written.
        assert_eq!(
            stored.draft.as_ref().map(AsRef::as_ref),
            Some(draft.as_str())
        );
        let hog = instance(f.node, HOG);
        assert_eq!(f.store.config_revision(&hog).unwrap(), Some(1));

        let parsed: toml::Table = expected.parse().unwrap();
        let policies = parsed["time_series_policies"].as_table().unwrap();
        let keys: Vec<_> = policies.keys().cloned().collect();
        let mut wanted = vec![rdp.to_string(), bytes.to_string(), network.to_string()];
        wanted.sort_unstable();
        assert_eq!(keys, wanted);
        let entry = &policies[&rdp.to_string()];
        assert_eq!(entry["type"].as_str(), Some("server_daily_rdp"));
        assert_eq!(entry["measure"].as_str(), Some("count"));
        assert_eq!(entry["utc_offset"].as_integer(), Some(32_400));
        assert_eq!(
            entry["sensors"].as_array().unwrap(),
            &vec![toml::Value::from(SENSOR_NAME)]
        );
        assert_eq!(
            policies[&bytes.to_string()]["measure"].as_str(),
            Some("sum_orig_bytes")
        );
        for (id, unit) in [(rdp, "ip"), (bytes, "ip"), (network, "owned_network")] {
            let entry = &policies[&id.to_string()];
            assert_eq!(entry["group_by_unit"].as_str(), Some(unit));
            assert_eq!(entry["customer"].as_integer(), Some(i64::from(CUSTOMER)));
        }
        let entry = &policies[&network.to_string()];
        assert_eq!(
            entry["type"].as_str(),
            Some("network_daily_activity_destination")
        );
        assert_eq!(entry["threat_role"].as_str(), Some("target"));
        assert_eq!(
            entry["models"].as_array().unwrap(),
            &vec![toml::Value::from("time_of_week_deviation")]
        );

        // Writing the completed document again changes nothing.
        set_hog(&f, f.node, Some(&expected), Some(&draft));
        assert_eq!(f.store.config_revision(&hog).unwrap(), Some(1));
        assert_eq!(f.store.recomplete_applied_documents().unwrap(), Vec::new());

        // Recompletion follows a change of a policy's value.
        let old = f.policy(network);
        let mut new: TimeSeriesGenerationPolicyUpdate = old.clone().into();
        new.utc_offset = 3_600;
        f.table().update(network, &old.into(), &new).unwrap();
        let recompleted = crate::complete_engine_document(
            AgentKind::SemiSupervised,
            &expected,
            &|_| None,
            &lookup,
            crate::CompletionMode::Recomplete,
        )
        .unwrap();
        assert_ne!(recompleted, expected);
        assert!(recompleted.contains("utc_offset = 3600"));
        assert_eq!(
            f.store.recomplete_applied_documents().unwrap(),
            vec![crate::RecompletedDocument {
                instance: hog.clone(),
                revision: 2,
                document: recompleted.clone(),
            }]
        );
        let stored = stored_hog(&f);
        assert_eq!(
            stored.config.as_ref().map(AsRef::as_ref),
            Some(recompleted.as_str())
        );
        assert_eq!(
            stored.draft.as_ref().map(AsRef::as_ref),
            Some(draft.as_str())
        );
        assert_eq!(f.store.recomplete_applied_documents().unwrap(), Vec::new());
        assert_eq!(f.store.config_revision(&hog).unwrap(), Some(2));
    }

    #[test]
    fn a_malformed_hog_document_is_refused() {
        let f = setup();
        for config in [
            "time_series_sources = \"1\"",
            "time_series_sources = [1]",
            "time_series_policies = 1",
        ] {
            let (old, new) = with_hog(&f.store, f.node, Some(config), None);
            let error = f
                .store
                .node_map()
                .update(old.id, &old.into(), &new.into())
                .unwrap_err();
            assert!(
                error.chain().any(|e| e
                    .downcast_ref::<crate::DetectionModelsSectionError>()
                    .is_some()),
                "{config}: {error:#}"
            );
            assert!(f.store.agents_map().get(f.node, HOG).unwrap().is_none());
        }
    }

    /// A Hog write to run on a database.
    type HogWriteRun = Box<dyn FnOnce(&OptimisticTransactionDB)>;

    /// A Hog write that selects a policy: one adding the Hog agent, through
    /// the node table or the agent table, one saving its draft, or one
    /// applying its document.
    #[derive(Clone, Copy, Debug)]
    enum HogWrite {
        CreateThroughNode,
        CreateThroughAgent,
        SaveDraft,
        Apply,
    }

    impl HogWrite {
        const ALL: [Self; 4] = [
            Self::CreateThroughNode,
            Self::CreateThroughAgent,
            Self::SaveDraft,
            Self::Apply,
        ];

        /// Prepares the Hog agent the write starts from, and returns the
        /// write, selecting the policy `id`, to run on a database, with the
        /// hook point it reaches after reading the policy.
        fn prepare(self, f: &Fixture, id: u32) -> (HogWriteRun, HookPoint) {
            let selected = sources(&[id]);
            match self {
                Self::CreateThroughNode => {
                    let nodes = with_hog(&f.store, f.node, Some(&selected), None);
                    (
                        Box::new(move |db| write_node(db, nodes)),
                        HookPoint::ModelLookup,
                    )
                }
                Self::CreateThroughAgent => {
                    let mut hog = agent(HOG, AgentKind::SemiSupervised, None);
                    hog.node_id = f.node;
                    hog.draft = Some(selected.try_into().unwrap());
                    (
                        Box::new(move |db| {
                            Table::<Agent>::open(db).unwrap().insert(&hog).unwrap();
                        }),
                        HookPoint::DraftPolicyLookup,
                    )
                }
                Self::SaveDraft => {
                    set_hog(f, f.node, Some(""), None);
                    let config = stored_hog(f).config.map(|c| c.as_ref().to_owned());
                    let nodes = with_hog(&f.store, f.node, config.as_deref(), Some(&selected));
                    (
                        Box::new(move |db| write_node(db, nodes)),
                        HookPoint::DraftPolicyLookup,
                    )
                }
                Self::Apply => {
                    set_hog(f, f.node, Some(""), Some(""));
                    let nodes = with_hog(&f.store, f.node, Some(&selected), Some(""));
                    (
                        Box::new(move |db| write_node(db, nodes)),
                        HookPoint::ModelLookup,
                    )
                }
            }
        }
    }

    #[test]
    fn a_policy_deleted_after_a_hog_write_read_it_makes_the_write_retry() {
        for write in HogWrite::ALL {
            let f = setup();
            let id = shipped_policy(&f, "rdp", "server_daily_rdp");
            let (run, point) = write.prepare(&f, id);
            let retried = std::rc::Rc::new(std::cell::Cell::new(false));
            let flag = retried.clone();
            set_hook(point, move |db| {
                IndexedTable::<TimeSeriesGenerationPolicy>::open(db)
                    .unwrap()
                    .remove_unused(id)
                    .unwrap();
                // The write reaches the point again only if it is retried.
                set_hook(point, move |_| flag.set(true));
            });
            run(f.store.states.db());
            assert!(retried.get(), "{write:?} was not retried");

            assert!(f.table().get_by_id(id).unwrap().is_none(), "{write:?}");
            let stored = stored_hog(&f);
            match write {
                HogWrite::CreateThroughNode | HogWrite::Apply => {
                    let config = stored.config.unwrap();
                    let parsed: toml::Table = config.as_ref().parse().unwrap();
                    assert!(
                        parsed["time_series_policies"]
                            .as_table()
                            .unwrap()
                            .is_empty(),
                        "{write:?}: {}",
                        config.as_ref()
                    );
                }
                HogWrite::CreateThroughAgent | HogWrite::SaveDraft => {
                    assert_eq!(
                        stored.draft.as_ref().map(AsRef::as_ref),
                        Some(sources(&[id]).as_str())
                    );
                }
            }
        }
    }

    #[test]
    fn a_hog_write_committed_after_a_delete_read_the_uses_makes_the_delete_retry() {
        for write in HogWrite::ALL {
            let f = setup();
            let id = shipped_policy(&f, "rdp", "server_daily_rdp");
            let (run, _) = write.prepare(&f, id);
            set_hook(HookPoint::PolicyUses, run);
            let error = f.table().remove_unused(id).unwrap_err();
            let (applied, pending) = match write {
                HogWrite::CreateThroughNode | HogWrite::Apply => (true, false),
                HogWrite::CreateThroughAgent | HogWrite::SaveDraft => (false, true),
            };
            assert_eq!(
                policy_error(&error),
                &TimeSeriesGenerationPolicyError::PolicyInUse(vec![hog_use(
                    f.node, applied, pending
                )]),
                "{write:?}"
            );
            assert!(f.table().get_by_id(id).unwrap().is_some(), "{write:?}");
            let stored = stored_hog(&f);
            if applied {
                let config = stored.config.unwrap();
                let parsed: toml::Table = config.as_ref().parse().unwrap();
                assert!(
                    parsed["time_series_policies"]
                        .as_table()
                        .unwrap()
                        .contains_key(&id.to_string()),
                    "{write:?}"
                );
            }
        }
    }

    /// Deletes that meet a policy that is gone return the table's own
    /// refusal or none, not that of the shared tables.
    #[test]
    fn a_delete_racing_a_delete_has_no_shared_refusal() {
        let f = setup();
        let id = f.insert("a");
        set_hook(HookPoint::PolicyUses, move |db| {
            IndexedTable::<TimeSeriesGenerationPolicy>::open(db)
                .unwrap()
                .remove_unused(id)
                .unwrap();
        });
        let error = f.table().remove_unused(id).unwrap_err();
        assert_eq!(
            policy_error(&error),
            &TimeSeriesGenerationPolicyError::NotFound { id }
        );
        assert!(!error.is::<EntryError>());

        let (first, second) = (f.insert("b"), f.insert("c"));
        set_hook(HookPoint::PolicyScan, move |db| {
            IndexedTable::<TimeSeriesGenerationPolicy>::open(db)
                .unwrap()
                .remove_unused(second)
                .unwrap();
        });
        assert_eq!(
            f.table().remove_customer_policies(CUSTOMER).unwrap(),
            vec![first]
        );
        assert_eq!(f.table().count().unwrap(), 0);

        // A stored policy that the index does not have is damage.
        let id = f.insert("d");
        let db = f.store.states.db();
        let cf = db
            .cf_handle(crate::tables::TIME_SERIES_GENERATION_POLICY)
            .unwrap();
        let row = db.get_cf(cf, "d").unwrap().unwrap();
        f.table().remove_unused(id).unwrap();
        db.put_cf(cf, "d", row).unwrap();
        let error = f.table().remove_customer_policies(CUSTOMER).unwrap_err();
        assert!(!error.is::<EntryError>());
        assert_eq!(error.to_string(), "cannot deactivate key");
    }
    #[test]
    fn release_cleans_assigned_fixed_and_draft_sources_without_changing_sites() {
        for failure in [
            None,
            Some("plan"),
            Some("policy snapshot"),
            Some("events"),
            Some("marks"),
            Some("policies"),
            Some("documents"),
            Some("receipts"),
            Some("pending"),
        ] {
            verify_release_cleanup(failure);
        }
    }

    #[allow(clippy::too_many_lines)] // Exercise linked cleanup after each cross-database interruption.
    fn verify_release_cleanup(failure: Option<&'static str>) {
        let mut f = setup();
        add_sensor_nodes(&f);
        let assigned = f.assigned("assigned");
        let fixed = f.insert("fixed");
        f.table().fix(fixed).unwrap();
        let draft = f.insert("draft");
        let before: Vec<_> = [assigned, fixed, draft]
            .into_iter()
            .map(|id| f.policy(id))
            .collect();
        use_everywhere(&f, assigned);
        let trained = f.store.model_map().load_model_by_name("series").unwrap();
        // An active run must not exempt its definition from cleanup.
        let run = f.store.start_training_run("a-series").unwrap();
        let engine = instance(f.node, ENGINE);
        let prior_revision = f.store.config_revision(&engine).unwrap().unwrap();
        let detector_mark = f
            .store
            .engine_instance_state(&engine)
            .unwrap()
            .last_detector_id;
        let text = format!(
            "# preserve\n[[detectors]]\nid=1\nsources=['{assigned}']\n[[detectors]]\nid=3\nsources=['keep'] # preserve\nthreshold=0.234\n"
        );
        let mut agent = f.store.agents_map().get(f.node, ENGINE).unwrap().unwrap();
        agent.config = Some(text.clone().try_into().unwrap());
        agent.draft = Some(text.try_into().unwrap());
        f.store
            .agents_map()
            .raw()
            .put(
                &agent.unique_key(),
                &super::super::with_newer_lifecycle(&agent),
            )
            .unwrap();
        let mut invalid = agent.clone();
        invalid.key = "invalid".to_string();
        invalid.config =
            Some(serde_json::from_value(serde_json::json!({"inner": "invalid = ["})).unwrap());
        invalid.draft = invalid.config.clone();
        f.store
            .agents_map()
            .raw()
            .put(&invalid.unique_key(), &super::super::Value::value(&invalid))
            .unwrap();
        let instances = f.store.states.engine_instances();
        let invalid_refs = EngineDocumentRefs {
            detectors: vec![detector(1, "series", SENSOR_NAME)],
        };
        super::super::txn::write(f.store.states.db(), |tx| {
            instances.put(
                tx,
                &invalid.unique_key(),
                &super::super::EngineInstanceRow {
                    applied: invalid_refs.clone(),
                    pending: invalid_refs.clone(),
                    ..Default::default()
                },
            )
        })
        .unwrap();
        let definitions = f.store.states.training_definitions();
        super::super::txn::write(f.store.states.db(), |tx| {
            for (name, text) in [
                (
                    "a-series",
                    format!("sources=['{assigned}'] # comment\neps=5.0\n"),
                ),
                ("b-multi", "invalid = [".to_string()),
            ] {
                let mut definition = definitions.get_for_update(tx, name)?.unwrap();
                definition.definition = text;
                definitions.put(tx, &definition)?;
            }
            Ok(())
        })
        .unwrap();

        let timestamp = jiff::Timestamp::UNIX_EPOCH;
        f.store.record_restore(timestamp, timestamp).unwrap();
        for confirmation in f.store.sensor_confirmations().unwrap() {
            f.store
                .answer_sensor(
                    &confirmation.sensor,
                    if confirmation.sensor == SENSOR_NAME {
                        crate::SensorAnswer::Moved(None)
                    } else {
                        crate::SensorAnswer::Correct
                    },
                )
                .unwrap();
        }

        let mut series_event = crate::event::fixture::network_time_of_week_event(None);
        if let review_protocol::types::Detail::TimeOfWeekDeviation(detail) =
            &mut series_event.detail
        {
            let (_, suffix) = detail.time_series_id.split_once('/').unwrap();
            detail.time_series_id = format!("{assigned}/{suffix}");
        }
        assert!(series_event.sensor.is_none());
        super::super::confirmation_release::begin(f.store.states.db()).unwrap();
        // Arrivals after the release plan is frozen must still be cleaned.
        let event_key = f
            .store
            .events()
            .put(
                &series_event,
                &crate::event::fixture::stamp_of_customer(CUSTOMER),
            )
            .unwrap();
        if let Some(step) = failure {
            super::super::confirmation_release::fail_at(step);
            assert!(f.store.release_confirmation_mode().is_err(), "{step}");
            f = f.reopen();
            assert!(f.store.restore_record().unwrap().unwrap().confirmation_mode);
            assert!(
                f.store
                    .answer_sensor(SENSOR_NAME, crate::SensorAnswer::Correct)
                    .is_err()
            );
        }
        f.store.release_confirmation_mode().unwrap();

        let agents = f.store.agents_map();
        assert!(
            f.store
                .events()
                .iter_forward()
                .all(|row| row.unwrap().0 != event_key)
        );
        assert_eq!(agents.get(f.node, "invalid").unwrap().unwrap(), invalid);
        let cleaned = agents.get(f.node, ENGINE).unwrap().unwrap();
        assert_eq!(
            agents
                .raw()
                .get(&cleaned.unique_key())
                .unwrap()
                .unwrap()
                .as_ref(),
            super::super::with_newer_lifecycle(&cleaned).as_slice()
        );
        let config = cleaned.config.as_ref().unwrap().as_ref();
        assert!(!config.contains(&format!("sources=['{assigned}']")));
        assert!(
            config.ends_with("[[detectors]]\nid=3\nsources=['keep'] # preserve\nthreshold=0.234\n")
        );
        assert_eq!(cleaned.config, cleaned.draft);
        assert!(f.store.config_revision(&engine).unwrap().unwrap() > prior_revision);
        assert_eq!(
            f.store
                .training_definition("b-multi")
                .unwrap()
                .unwrap()
                .definition,
            "invalid = ["
        );
        assert!(
            !f.store
                .training_definition("a-series")
                .unwrap()
                .unwrap()
                .definition
                .contains(&format!("'{assigned}'"))
        );
        f.store.fail_run(run.run.id, "test completed").unwrap();
        assert!(matches!(
            f.store
                .start_training_run("a-series")
                .unwrap_err()
                .downcast_ref::<crate::ConfirmationSourcesRemoved>(),
            Some(crate::ConfirmationSourcesRemoved::Definition { .. })
        ));
        let d = f.store.training_definition("b-multi").unwrap().unwrap();
        f.store
            .update_training_definition(
                "b-multi",
                crate::TrainingDefinitionUpdate {
                    method: d.method,
                    raw_event_kind: "process_create".into(),
                    log_kind: None,
                    sources: Vec::new(),
                    indicator: d.indicator,
                    clustering_model_type: crate::ClusteringModelTypeRef::Catalog {
                        id: "process_command_line_windows".into(),
                        version: 1,
                    },
                    definition: "endpoint_scope='all'\nos_family='windows'".into(),
                },
            )
            .unwrap();
        let endpoint_run = f.store.start_training_run("b-multi").unwrap();
        f.store
            .fail_run(endpoint_run.run.id, "test completed")
            .unwrap();
        for original in before {
            let mut expected = original.clone();
            expected.sensors.clear();
            expected.assignee = None;
            assert_eq!(f.policy(original.id), expected);
            assert!(matches!(
                f.table()
                    .assign(original.id, Some(&f.generator()), true)
                    .unwrap_err()
                    .downcast_ref::<crate::ConfirmationSourcesRemoved>(),
                Some(crate::ConfirmationSourcesRemoved::Policy { .. })
            ));
        }
        assert_eq!(
            f.store
                .training_definition("a-series")
                .unwrap()
                .unwrap()
                .sources,
            Vec::<String>::new()
        );
        assert_eq!(
            f.store
                .training_definition("a-series")
                .unwrap()
                .unwrap()
                .last_run,
            Some(run.run.id)
        );
        assert_eq!(
            f.store
                .source_references(&[assigned.to_string(), SENSOR_NAME.to_string()])
                .unwrap(),
            Vec::<crate::SourceReference>::new()
        );
        assert_eq!(
            f.store
                .model_map()
                .load_model_by_name("series")
                .unwrap()
                .trained_sources,
            trained.trained_sources
        );
        assert_eq!(
            f.store
                .model_map()
                .load_model_by_name("series")
                .unwrap()
                .trained_definition,
            trained.trained_definition
        );
        assert_eq!(
            f.store
                .engine_instance_state(&engine)
                .unwrap()
                .last_detector_id,
            detector_mark
        );
        let old = TimeSeriesGenerationPolicyUpdate::from(f.policy(draft));
        let mut replacement = old.clone();
        replacement.sensors = vec![SECOND_SENSOR_NAME.to_string()];
        f.table().update(draft, &old, &replacement).unwrap();
        f.table().assign(draft, Some(&f.generator()), true).unwrap();
        let definition = f.store.training_definition("a-series").unwrap().unwrap();
        f.store
            .update_training_definition(
                "a-series",
                crate::TrainingDefinitionUpdate {
                    method: definition.method,
                    raw_event_kind: definition.raw_event_kind,
                    log_kind: definition.log_kind,
                    sources: vec![draft.to_string()],
                    indicator: definition.indicator,
                    clustering_model_type: definition.clustering_model_type,
                    definition: format!("sources=['{draft}']\neps=5.0\n"),
                },
            )
            .unwrap();
        let run = f.store.start_training_run("a-series").unwrap();
        f.store.fail_run(run.run.id, "test completed").unwrap();
        let stored = f.store.node_map().get_by_id(f.node).unwrap().unwrap().0;
        let mut replacement = stored.clone();
        replacement
            .agents
            .iter_mut()
            .find(|a| a.key == ENGINE)
            .unwrap()
            .draft = Some("revision = 3".to_string().try_into().unwrap());
        let error = f
            .store
            .node_map()
            .update_with_engine_documents(
                f.node,
                &stored.into(),
                &replacement.into(),
                &[EngineDocumentWrite {
                    agent_key: ENGINE.to_string(),
                    applied: None,
                    pending: Some(EngineDocumentRefs {
                        detectors: vec![detector(1, "series", "keep")],
                    }),
                }],
            )
            .unwrap_err();
        assert!(matches!(
            error.downcast_ref::<crate::EngineDocumentError>(),
            Some(crate::EngineDocumentError::DetectorIdRetired { detector_id: 1, .. })
        ));
    }

    #[test]
    fn release_sees_policy_sensors_committed_during_planning() {
        let f = setup();
        let id = f
            .table()
            .insert(policy_with_sensors("populated", &[OTHER_SENSOR_NAME]))
            .unwrap();
        let timestamp = jiff::Timestamp::UNIX_EPOCH;
        f.store.record_restore(timestamp, timestamp).unwrap();
        for confirmation in f.store.sensor_confirmations().unwrap() {
            f.store
                .answer_sensor(
                    &confirmation.sensor,
                    if confirmation.sensor == SENSOR_NAME {
                        crate::SensorAnswer::Moved(None)
                    } else {
                        crate::SensorAnswer::Correct
                    },
                )
                .unwrap();
        }
        store_event(&f, &header_less_window_outlier(&format!("{id}/192.0.2.1")));
        let old = TimeSeriesGenerationPolicyUpdate::from(f.policy(id));
        let mut new = old.clone();
        new.sensors.push(SENSOR_NAME.to_string());
        super::super::txn::hook::before_next_commit(move |db| {
            IndexedTable::<TimeSeriesGenerationPolicy>::open(db)
                .unwrap()
                .update(id, &old, &new)
                .unwrap();
        });
        f.store.release_confirmation_mode().unwrap();
        super::super::txn::hook::assert_ran();
        assert_eq!(f.store.events().iter_forward().count(), 0);
        assert_eq!(f.policy(id).sensors, [OTHER_SENSOR_NAME]);
    }

    #[test]
    fn release_keeps_policy_sources_removed_any_time_since_restore() {
        for removal in [0, 1, 2] {
            for planned in [false, true] {
                let f = setup();
                let id = f.insert("former");
                let unrelated = f
                    .table()
                    .insert(policy_with_sensors("other", &[OTHER_SENSOR_NAME]))
                    .unwrap();
                let event = |id| header_less_window_outlier(&format!("{id}/192.0.2.1"));
                let stamp = crate::event::fixture::stamp_of_customer(CUSTOMER);
                let backup = f.store.events().put(&event(id), &stamp).unwrap();
                release_answers(&f);
                if planned {
                    super::super::confirmation_release::begin(f.store.states.db()).unwrap();
                }
                // The event may arrive either before or after the policy changes.
                let removed = f.store.events().put(&event(id), &stamp).unwrap();
                match removal {
                    0 => {
                        let old = TimeSeriesGenerationPolicyUpdate::from(f.policy(id));
                        let mut new = old.clone();
                        new.sensors = vec![OTHER_SENSOR_NAME.to_string()];
                        f.table().update(id, &old, &new).unwrap();
                    }
                    1 => {
                        f.table().remove_unused(id).unwrap();
                    }
                    2 => {
                        f.table().remove_customer_policies(CUSTOMER).unwrap();
                    }
                    _ => unreachable!(),
                }
                let late = f.store.events().put(&event(id), &stamp).unwrap();
                let kept = f.store.events().put(&event(unrelated), &stamp).unwrap();
                let f = f.reopen();
                super::super::confirmation_release::fail_at("policy snapshot");
                assert!(f.store.release_confirmation_mode().is_err());
                let f = f.reopen();
                f.store.release_confirmation_mode().unwrap();
                let keys: std::collections::BTreeSet<_> = f
                    .store
                    .events()
                    .iter_forward()
                    .map(|r| r.unwrap().0)
                    .collect();
                assert_eq!(keys, [backup, kept].into_iter().collect());
                assert!(!keys.contains(&removed));
                assert!(!keys.contains(&late));
            }
        }
    }

    #[test]
    fn a_new_restore_does_not_reuse_former_policy_sources() {
        for previous_restore in [false, true] {
            let f = setup();
            let id = f.insert("former");
            if previous_restore {
                release_answers(&f);
            }
            f.table().remove_unused(id).unwrap();
            release_answers(&f);
            let event = header_less_window_outlier(&format!("{id}/192.0.2.1"));
            let key = f
                .store
                .events()
                .put(&event, &crate::event::fixture::stamp_of_customer(CUSTOMER))
                .unwrap();
            let f = f.reopen();
            f.store.release_confirmation_mode().unwrap();
            assert_eq!(
                f.store
                    .events()
                    .iter_forward()
                    .map(|r| r.unwrap().0)
                    .collect::<Vec<_>>(),
                [key]
            );
        }
    }

    #[test]
    fn release_deletes_events_of_late_and_previously_moved_policy_sensors() {
        for step in ["plan", "events"] {
            let f = setup();
            let populated = f
                .table()
                .insert(policy_with_sensors("populated", &[OTHER_SENSOR_NAME]))
                .unwrap();
            let frozen = f.insert("frozen");
            let unrelated = f
                .table()
                .insert(policy_with_sensors("unrelated", &[OTHER_SENSOR_NAME]))
                .unwrap();
            let event = |id| header_less_window_outlier(&format!("{id}/192.0.2.1"));
            let stamp = crate::event::fixture::stamp_of_customer(CUSTOMER);
            let backup = f.store.events().put(&event(frozen), &stamp).unwrap();
            let timestamp = jiff::Timestamp::UNIX_EPOCH;
            f.store.record_restore(timestamp, timestamp).unwrap();
            for confirmation in f.store.sensor_confirmations().unwrap() {
                f.store
                    .answer_sensor(
                        &confirmation.sensor,
                        if confirmation.sensor == SENSOR_NAME {
                            crate::SensorAnswer::Moved(None)
                        } else {
                            crate::SensorAnswer::Correct
                        },
                    )
                    .unwrap();
            }
            super::super::confirmation_release::fail_at(step);
            assert!(f.store.release_confirmation_mode().is_err());
            let f = f.reopen();
            assert!(
                f.table()
                    .insert(policy_with_sensors("refused", &[SENSOR_NAME]))
                    .is_err()
            );
            let created = f
                .table()
                .insert(policy_with_sensors("created", &[OTHER_SENSOR_NAME]))
                .unwrap();
            for (id, sensors) in [
                (
                    populated,
                    vec![SENSOR_NAME.to_string(), OTHER_SENSOR_NAME.to_string()],
                ),
                (frozen, vec![OTHER_SENSOR_NAME.to_string()]),
            ] {
                let old = TimeSeriesGenerationPolicyUpdate::from(f.policy(id));
                let mut new = old.clone();
                new.sensors = sensors;
                if id == populated {
                    assert!(f.table().update(id, &old, &new).is_err());
                } else {
                    f.table().update(id, &old, &new).unwrap();
                }
            }
            let mut removed = Vec::new();
            let mut kept = vec![backup];
            removed.push(f.store.events().put(&event(frozen), &stamp).unwrap());
            kept.push(
                f.store
                    .events()
                    .put(
                        &event(frozen),
                        &crate::event::fixture::stamp_of_customer(OTHER_CUSTOMER),
                    )
                    .unwrap(),
            );
            for id in [created, populated, unrelated] {
                kept.push(f.store.events().put(&event(id), &stamp).unwrap());
            }
            // Repeat the event-stage failure after late policy writes as well.
            super::super::confirmation_release::fail_at("events");
            assert!(f.store.release_confirmation_mode().is_err());
            let f = f.reopen();
            assert!(f.store.restore_record().unwrap().unwrap().confirmation_mode);
            removed.push(f.store.events().put(&event(frozen), &stamp).unwrap());
            f.store.release_confirmation_mode().unwrap();
            let db = f.store.events();
            let mut actual: Vec<_> = db.iter_forward().map(|row| row.unwrap().0).collect();
            actual.sort_unstable();
            let mut expected = kept.clone();
            expected.sort_unstable();
            assert_eq!(actual, expected);
            assert!(removed.iter().all(|key| !actual.contains(key)));
            let filter = crate::event::EventFilter::new(
                None, None, None, None, None, None, None, None, None, None, None, None, None, None,
                None, None, None, None, None,
            );
            let page = db.read_by_arrival(&filter, None, 100, 100).unwrap();
            assert_eq!(
                page.events.iter().map(|(key, _)| *key).collect::<Vec<_>>(),
                kept
            );
            assert_eq!(f.policy(created).sensors, [OTHER_SENSOR_NAME]);
            for id in [populated, frozen, unrelated] {
                assert_eq!(f.policy(id).sensors, [OTHER_SENSOR_NAME]);
            }
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)] // Compare cross-customer documents and definitions in one release.
    fn release_cleans_foreign_hog_policies_and_mixed_training_sources() {
        for created_late in [false, true] {
            let f = setup();
            let existing = (!created_late).then(|| {
                f.table()
                    .insert(NewTimeSeriesGenerationPolicy {
                        customer_id: OTHER_CUSTOMER,
                        sensors: vec![OTHER_SENSOR_NAME.to_string()],
                        ..shipped_input("foreign-empty", "server_daily_rdp")
                    })
                    .unwrap()
            });
            let timestamp = jiff::Timestamp::UNIX_EPOCH;
            f.store.record_restore(timestamp, timestamp).unwrap();
            for confirmation in f.store.sensor_confirmations().unwrap() {
                f.store
                    .answer_sensor(
                        &confirmation.sensor,
                        if confirmation.sensor == SENSOR_NAME {
                            crate::SensorAnswer::Moved(None)
                        } else {
                            crate::SensorAnswer::Correct
                        },
                    )
                    .unwrap();
            }
            let empty = if let Some(id) = existing {
                let old = TimeSeriesGenerationPolicyUpdate::from(f.policy(id));
                let mut new = old.clone();
                new.sensors = vec![SENSOR_NAME.to_string()];
                f.table().update(id, &old, &new).unwrap();
                id
            } else {
                f.table()
                    .insert(NewTimeSeriesGenerationPolicy {
                        customer_id: OTHER_CUSTOMER,
                        ..shipped_input("foreign-empty", "server_daily_rdp")
                    })
                    .unwrap()
            };
            let mixed = f
                .table()
                .insert(NewTimeSeriesGenerationPolicy {
                    customer_id: OTHER_CUSTOMER,
                    sensors: vec![SENSOR_NAME.to_string(), OTHER_SENSOR_NAME.to_string()],
                    ..shipped_input("foreign-mixed", "server_daily_rdp")
                })
                .unwrap();
            let document = crate::complete_engine_document(
                AgentKind::SemiSupervised,
                &sources(&[empty, mixed]),
                &|_| None,
                &|id| f.table().get_by_id(id).unwrap(),
                crate::CompletionMode::Apply,
            )
            .unwrap();
            set_hog(&f, f.other_node, Some(&document), Some(&document));
            let unaffected_document = sources(&[]);
            set_hog(
                &f,
                f.node,
                Some(&unaffected_document),
                Some(&unaffected_document),
            );
            let unaffected = stored_hog(&f);
            let unaffected_revision = f.store.config_revision(&instance(f.node, HOG)).unwrap();
            let hog = instance(f.other_node, HOG);
            let revision = f.store.config_revision(&hog).unwrap().unwrap();
            let mixed_before = f.policy(mixed);
            let untouched = f
                .store
                .agents_map()
                .get(f.node, GENERATOR)
                .unwrap()
                .unwrap();
            define(
                &f,
                "mixed-sensors",
                ModelMethod::Multidimension,
                SENSOR_NAME,
            );
            define(
                &f,
                "mixed-policies",
                ModelMethod::Timeseries,
                &empty.to_string(),
            );
            define(&f, "endpoint", ModelMethod::Multidimension, "unused");
            super::super::txn::write(f.store.states.db(), |tx| {
                let definitions = f.store.states.training_definitions();
                for (name, sources, text) in [
                    (
                        "mixed-sensors",
                        vec![SENSOR_NAME.to_string(), OTHER_SENSOR_NAME.to_string()],
                        format!(
                            "sources=['{SENSOR_NAME}','{OTHER_SENSOR_NAME}']\neps=5.0 # keep\n"
                        ),
                    ),
                    (
                        "mixed-policies",
                        vec![empty.to_string(), mixed.to_string()],
                        format!("sources=['{empty}','{mixed}']\neps=5.0 # keep\n"),
                    ),
                    (
                        "endpoint",
                        Vec::new(),
                        "endpoint_scope='all'\nos_family='windows'\n".to_string(),
                    ),
                ] {
                    let mut definition = definitions.get_for_update(tx, name)?.unwrap();
                    definition.customer_id = OTHER_CUSTOMER;
                    definition.sources = sources;
                    definition.definition = text;
                    if name == "endpoint" {
                        definition.raw_event_kind = "process_create".to_string();
                    }
                    definitions.put(tx, &definition)?;
                }
                Ok(())
            })
            .unwrap();
            let endpoint = f.store.training_definition("endpoint").unwrap().unwrap();
            f.store.release_confirmation_mode().unwrap();
            assert_eq!(f.policy(empty).sensors, Vec::<String>::new());
            let mut expected = mixed_before;
            expected.sensors = vec![OTHER_SENSOR_NAME.to_string()];
            assert_eq!(f.policy(mixed), expected);
            let cleaned = f
                .store
                .agents_map()
                .get(f.other_node, HOG)
                .unwrap()
                .unwrap();
            for config in [cleaned.config, cleaned.draft] {
                let text = config.unwrap();
                let value: toml::Table = text.as_ref().parse().unwrap();
                assert_eq!(
                    value["time_series_sources"].as_array().unwrap(),
                    &[toml::Value::String(mixed.to_string())]
                );
                assert!(
                    value["time_series_policies"]
                        .get(empty.to_string().as_str())
                        .is_none()
                );
                assert_eq!(
                    value["time_series_policies"][mixed.to_string().as_str()]["sensors"]
                        .as_array()
                        .unwrap(),
                    &[toml::Value::String(OTHER_SENSOR_NAME.to_string())]
                );
            }
            assert!(f.store.config_revision(&hog).unwrap().unwrap() > revision);
            for (name, source) in [
                ("mixed-sensors", OTHER_SENSOR_NAME.to_string()),
                ("mixed-policies", mixed.to_string()),
            ] {
                let definition = f.store.training_definition(name).unwrap().unwrap();
                assert_eq!(definition.sources, [source]);
                assert!(definition.definition.ends_with("eps=5.0 # keep\n"));
                assert!(!definition.definition.contains(SENSOR_NAME));
                let run = f.store.start_training_run(name).unwrap();
                f.store.fail_run(run.run.id, "test completed").unwrap();
            }
            assert_eq!(
                f.store.training_definition("endpoint").unwrap().unwrap(),
                endpoint
            );
            let run = f.store.start_training_run("endpoint").unwrap();
            f.store.fail_run(run.run.id, "test completed").unwrap();
            assert_eq!(
                f.store
                    .agents_map()
                    .get(f.node, GENERATOR)
                    .unwrap()
                    .unwrap(),
                untouched
            );
            assert_eq!(stored_hog(&f), unaffected);
            assert_eq!(
                f.store.config_revision(&instance(f.node, HOG)).unwrap(),
                unaffected_revision
            );
            let revision = f.store.config_revision(&hog).unwrap();
            f.store.release_confirmation_mode().unwrap();
            assert_eq!(f.store.config_revision(&hog).unwrap(), revision);
        }
    }

    #[test]
    fn empty_records_in_a_never_restored_store_keep_their_existing_behavior() {
        let f = setup();
        let id = f.insert("empty");
        define(&f, "empty", ModelMethod::Timeseries, "unused");
        let definitions = f.store.states.training_definitions();
        super::super::txn::write(f.store.states.db(), |tx| {
            let mut policy = f.policy(id);
            policy.sensors.clear();
            f.table().put_row(tx, &policy)?;
            let mut definition = definitions.get_for_update(tx, "empty")?.unwrap();
            definition.sources.clear();
            definitions.put(tx, &definition)
        })
        .unwrap();
        f.table().assign(id, Some(&f.generator()), true).unwrap();
        let run = f.store.start_training_run("empty").unwrap();
        f.store.fail_run(run.run.id, "test completed").unwrap();
    }
    fn release_answers(f: &Fixture) {
        let t = jiff::Timestamp::UNIX_EPOCH;
        f.store.record_restore(t, t).unwrap();
        for c in f.store.sensor_confirmations().unwrap() {
            f.store
                .answer_sensor(
                    &c.sensor,
                    if c.sensor == SENSOR_NAME {
                        crate::SensorAnswer::Moved(None)
                    } else {
                        crate::SensorAnswer::Correct
                    },
                )
                .unwrap();
        }
    }

    fn foreign_definition(f: &Fixture, name: &str) -> NewTrainingDefinition {
        // A separate agent row avoids accidental serialization through the moved node.
        let mut agent = f.store.agents_map().get(f.node, ENGINE).unwrap().unwrap();
        agent.node_id = f.other_node;
        f.store
            .agents_map()
            .raw()
            .put(&agent.unique_key(), &super::super::Value::value(&agent))
            .unwrap();
        NewTrainingDefinition {
            name: name.to_string(),
            customer_id: OTHER_CUSTOMER,
            instance: instance(f.other_node, ENGINE),
            method: ModelMethod::Multidimension,
            raw_event_kind: "conn".to_string(),
            log_kind: None,
            sources: vec![SENSOR_NAME.to_string()],
            indicator: None,
            clustering_model_type: crate::ClusteringModelTypeRef::Custom,
            definition: format!("sources=['{SENSOR_NAME}']\neps=5.0"),
        }
    }

    #[test]
    fn release_refuses_source_inserts_after_each_scan_and_after_reopening() {
        for existing in [false, true] {
            for point in [HookPoint::ReleasePolicies, HookPoint::ReleaseDefinitions] {
                let f = std::rc::Rc::new(setup());
                if existing {
                    f.insert("existing");
                }
                let definition = foreign_definition(&f, "late");
                release_answers(&f);
                let captured = f.clone();
                set_hook(point, move |_| {
                    assert!(
                        captured
                            .table()
                            .insert(policy_with_sensors("late", &[SENSOR_NAME]))
                            .is_err()
                    );
                    assert!(
                        captured
                            .store
                            .insert_training_definition(definition)
                            .is_err()
                    );
                });
                f.store.release_confirmation_mode().unwrap();
                assert!(
                    f.table()
                        .iter(rocksdb::Direction::Forward, None)
                        .all(|p| p.unwrap().sensors.is_empty())
                );
                assert!(f.store.training_definition("late").unwrap().is_none());
            }
        }
        let f = setup();
        let definition = foreign_definition(&f, "late");
        release_answers(&f);
        super::super::confirmation_release::fail_at("events");
        assert!(f.store.release_confirmation_mode().is_err());
        let f = f.reopen();
        assert!(
            f.table()
                .insert(policy_with_sensors("late", &[SENSOR_NAME]))
                .is_err()
        );
        assert!(f.store.insert_training_definition(definition).is_err());
        f.store.release_confirmation_mode().unwrap();
    }

    #[test]
    fn source_writes_and_release_conflict_in_both_commit_orders() {
        for definition in [false, true] {
            for release_first in [false, true] {
                let f = std::rc::Rc::new(setup());
                let input = foreign_definition(&f, "racing");
                let staged_policy = if release_first && !definition {
                    let id = f.insert("staged");
                    let row = f.policy(id);
                    f.table().remove_unused(id).unwrap();
                    Some(row)
                } else {
                    None
                };
                release_answers(&f);
                if release_first {
                    // Prepare a source-supplying writer before planning. Even an
                    // empty policy table and a foreign agent must conflict.
                    let tx = f.store.states.db().transaction();
                    super::super::confirmation_release::check_source_change(
                        f.store.states.db(),
                        &tx,
                        &[SENSOR_NAME.to_string()],
                        None,
                    )
                    .unwrap();
                    if definition {
                        let now = jiff::Timestamp::now();
                        let row = crate::TrainingDefinition {
                            name: input.name,
                            customer_id: input.customer_id,
                            instance: Some(input.instance),
                            method: input.method,
                            raw_event_kind: input.raw_event_kind,
                            log_kind: input.log_kind,
                            sources: input.sources,
                            indicator: input.indicator,
                            clustering_model_type: input.clustering_model_type,
                            definition: input.definition,
                            cloning: false,
                            last_run: None,
                            created_at: now,
                            updated_at: now,
                        };
                        f.store
                            .states
                            .training_definitions()
                            .put(&tx, &row)
                            .unwrap();
                    } else {
                        // The production insert uses the same guard before this write.
                        f.table()
                            .indexed_map
                            .insert_with_transaction(staged_policy.unwrap(), &tx)
                            .unwrap();
                    }
                    f.store.release_confirmation_mode().unwrap();
                    assert!(tx.commit().is_err());
                } else {
                    let captured = f.clone();
                    super::super::txn::hook::before_next_commit(move |_| {
                        if definition {
                            captured.store.insert_training_definition(input).unwrap();
                        } else {
                            captured.insert("racing");
                        }
                    });
                    f.store.release_confirmation_mode().unwrap();
                    super::super::txn::hook::assert_ran();
                    if definition {
                        assert_eq!(
                            f.store
                                .training_definition("racing")
                                .unwrap()
                                .unwrap()
                                .sources,
                            Vec::<String>::new()
                        );
                    } else {
                        assert!(
                            f.table()
                                .iter(rocksdb::Direction::Forward, None)
                                .all(|p| p.unwrap().sensors.is_empty())
                        );
                    }
                }
            }
        }
    }
    #[test]
    fn permitted_source_insert_after_scan_invalidates_release_transaction() {
        for point in [HookPoint::ReleasePolicies, HookPoint::ReleaseDefinitions] {
            let f = std::rc::Rc::new(setup());
            let mut input = foreign_definition(&f, "unrelated");
            input.sources = vec![OTHER_SENSOR_NAME.to_string()];
            input.definition = format!("sources=['{OTHER_SENSOR_NAME}']\neps=5.0");
            release_answers(&f);
            let attempts = std::rc::Rc::new(std::cell::Cell::new(0));
            let observed = attempts.clone();
            let captured = f.clone();
            set_hook(point, move |_| {
                observed.set(1);
                if point == HookPoint::ReleasePolicies {
                    captured
                        .table()
                        .insert(policy_with_sensors("unrelated", &[OTHER_SENSOR_NAME]))
                        .unwrap();
                } else {
                    captured.store.insert_training_definition(input).unwrap();
                }
                set_hook(point, move |_| observed.set(2));
            });
            f.store.release_confirmation_mode().unwrap();
            assert_eq!(
                attempts.get(),
                2,
                "the scan must run again after the source writer commits first"
            );
            if point == HookPoint::ReleaseDefinitions {
                assert_eq!(
                    f.store
                        .training_definition("unrelated")
                        .unwrap()
                        .unwrap()
                        .sources,
                    [OTHER_SENSOR_NAME]
                );
            }
        }
    }
}
