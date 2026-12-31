//! The `network` table.

use std::{
    borrow::Cow,
    collections::{BTreeSet, HashMap, HashSet},
    fmt::Display,
    net::IpAddr,
    ops::ControlFlow,
};

use anyhow::{Context, Result, bail};
use jiff::Timestamp;
use num_derive::{FromPrimitive, ToPrimitive};
use rocksdb::{Direction, OptimisticTransactionDB};
use serde::{Deserialize, Serialize};
use strum_macros::EnumString;

#[cfg(test)]
use super::dai::Clock;
use super::{
    CustomerOf, DetectorIdMarks, EngineExclusionReports, EngineInstances, Model, ModelInstance,
    ModelRuns, SensorCustomerTable, TableIter as TI, TimeSeriesGenerationPolicy,
    TrainingDefinitions,
    agent::{SensorRole, sensor_hostname, sensor_role},
    dai::Dai,
    engine_instance::{self, EngineDetectorRef, EngineDocumentError, EngineDocumentWrite},
    sensor_customer::SensorHost,
};
use crate::{
    Agent, AgentKind, EXCLUSIVE, EntryError, ExternalService, Indexable, IndexedMap,
    IndexedMapUpdate, IndexedTable, Iterable, Map, Table as CrateTable, UniqueKey,
    collections::Indexed, model_guard::InstanceRecords, timestamp::ts_nanoseconds_saturating,
    training::INSTANCE_REMOVED, types::FromKeyValue,
};

#[derive(
    Serialize,
    Default,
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
#[repr(u8)]
#[strum(serialize_all = "snake_case")]
pub enum Status {
    Disabled = 0,
    #[default]
    Enabled = 1,
    ReloadFailed = 2,
    Unknown = u8::MAX,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Debug, Default)]
pub struct Config {
    inner: String,
}

impl TryFrom<String> for Config {
    type Error = anyhow::Error;

    fn try_from(inner: String) -> Result<Self> {
        let _ = &inner.parse::<toml::Table>()?;
        Ok(Self { inner })
    }
}

impl AsRef<str> for Config {
    fn as_ref(&self) -> &str {
        &self.inner
    }
}

impl Display for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.inner)
    }
}

/// Returns the sensor name of `node`: the [`AgentKind::Sensor`] package-id,
/// a dot and the hostname of the node's applied profile.
///
/// Returns `None` if the node has no applied profile, its hostname is empty,
/// or none of its agents is an [`AgentKind::Sensor`] agent.
#[must_use]
pub fn sensor_name(node: &Node) -> Option<String> {
    let profile = node.profile.as_ref()?;
    if !node
        .agents
        .iter()
        .any(|agent| agent.kind == AgentKind::Sensor)
    {
        return None;
    }
    sensor_name_of(&profile.hostname)
}

/// Returns the sensor name of a node with the applied hostname `hostname`
/// that carries a sensor agent, or `None` if `hostname` is empty.
fn sensor_name_of(hostname: &str) -> Option<String> {
    if hostname.is_empty() {
        return None;
    }
    let package_id = AgentKind::Sensor.package_id()?;
    Some(format!("{package_id}.{hostname}"))
}

/// The sensor names the nodes give, and which of them are the storage sensors
/// of one customer.
#[derive(Debug, Default)]
pub(crate) struct SensorNames {
    /// Every sensor name, each with the customer of the node that gives it.
    pub(crate) all: BTreeSet<(u32, String)>,
    /// The storage sensors of the customer asked for: each name that agents
    /// give the customer, all of them with the role [`SensorRole::Storage`].
    pub(crate) storage: BTreeSet<String>,
}

/// Calls `visit` for each [`AgentKind::Sensor`] agent of the node rows `nodes`
/// that gives a sensor name, reading the agents through `get_agent`: with the
/// customer of the node's applied profile, the sensor name of its hostname,
/// which is not empty, and the agent. A `Break` skips the other agents of the
/// node.
fn visit_sensor_agents(
    nodes: impl Iterator<Item = Result<(Box<[u8]>, Box<[u8]>), rocksdb::Error>>,
    get_agent: impl Fn(&[u8]) -> Result<Option<Agent>>,
    mut visit: impl FnMut(u32, &str, &Agent) -> ControlFlow<()>,
) -> Result<()> {
    for item in nodes {
        let (key, value) = item.context("cannot read nodes")?;
        if key.is_empty() {
            continue;
        }
        let inner: Inner = super::deserialize(&value)?;
        let Some(profile) = inner.profile.as_ref() else {
            continue;
        };
        let Some(name) = sensor_name_of(&profile.hostname) else {
            continue;
        };
        for agent_key in &inner.agents {
            let key = engine_instance::key(inner.id, agent_key);
            if let Some(agent) = get_agent(&key)?.filter(|agent| agent.kind == AgentKind::Sensor)
                && visit(profile.customer_id, &name, &agent).is_break()
            {
                break;
            }
        }
    }
    Ok(())
}

/// Decodes the agent row `row` stored under `key`, if there is one.
fn decode_agent(key: &[u8], row: Result<Option<Vec<u8>>, rocksdb::Error>) -> Result<Option<Agent>> {
    row.context("cannot read agent")?
        .map(|value| Agent::from_key_value(key, &value))
        .transpose()
}

/// Returns every sensor name the node rows `nodes` give, each with the
/// customer of the node that gives it, reading the agents through
/// `get_agent`: for each node whose applied profile has a non-empty hostname
/// and that carries an [`AgentKind::Sensor`] agent, the customer of that
/// profile and its sensor name.
fn sensor_names_from(
    nodes: impl Iterator<Item = Result<(Box<[u8]>, Box<[u8]>), rocksdb::Error>>,
    get_agent: impl Fn(&[u8]) -> Result<Option<Vec<u8>>, rocksdb::Error>,
) -> Result<BTreeSet<(u32, String)>> {
    let mut names = BTreeSet::new();
    let get_agent = |key: &[u8]| decode_agent(key, get_agent(key));
    visit_sensor_agents(nodes, get_agent, |customer, name, _| {
        names.insert((customer, name.to_string()));
        ControlFlow::Break(())
    })?;
    Ok(names)
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Debug)]
pub struct Node {
    pub id: u32,
    pub name: String,
    pub name_draft: Option<String>,
    pub profile: Option<Profile>,
    pub profile_draft: Option<Profile>,
    pub agents: Vec<Agent>,
    pub external_services: Vec<ExternalService>,
    pub creation_time: Timestamp,
    /// The operator-set host-to-host address, or automatic selection when absent.
    pub host_address: Option<IpAddr>,
}

/// A host-address compare-and-swap conflict with the value currently stored.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("host address changed: current value is {current:?}")]
pub struct HostAddressConflict {
    /// The operator-set address found in the node record.
    pub current: Option<IpAddr>,
}

/// A refusal of a node because another one has a hostname of its profile or
/// draft profile, in either of its own.
///
/// It holds what the caller sent and nothing of the other node, which may
/// belong to a customer the caller must not see. A name that another node has
/// is an [`EntryError::Taken`] instead.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("Hostname '{hostname}' is already in use by another node")]
pub struct HostnameInUse {
    /// The hostname the caller gave to the node.
    pub hostname: String,
}

#[derive(Debug)]
pub struct Update {
    pub name: Option<String>,
    pub name_draft: Option<String>,
    pub profile: Option<Profile>,
    pub profile_draft: Option<Profile>,
    pub agents: Vec<Agent>,
    pub external_services: Vec<ExternalService>,
}

impl UniqueKey for Node {
    type AsBytes<'a> = &'a [u8];

    fn unique_key(&self) -> &[u8] {
        self.name.as_bytes()
    }
}

impl From<Node> for Update {
    fn from(input: Node) -> Self {
        Self {
            name: Some(input.name),
            name_draft: input.name_draft,
            profile: input.profile,
            profile_draft: input.profile_draft,
            agents: input.agents,
            external_services: input.external_services,
        }
    }
}

impl<'i, 'j> Iterable<'i, TableIter<'j>> for Table<'_>
where
    'i: 'j,
{
    fn iter(&'i self, direction: Direction, from: Option<&[u8]>) -> TableIter<'j> {
        TableIter {
            node: self.node.iter(direction, from),
            agent: self.agent.clone(),
            external_service: self.external_service.clone(),
        }
    }

    fn prefix_iter(
        &'i self,
        direction: Direction,
        from: Option<&[u8]>,
        prefix: &[u8],
    ) -> TableIter<'j> {
        let iter = self.node.prefix_iter(direction, from, prefix);
        TableIter {
            node: iter,
            agent: self.agent.clone(),
            external_service: self.external_service.clone(),
        }
    }
}

pub struct Table<'d> {
    node: IndexedTable<'d, Inner>,
    agent: CrateTable<'d, Agent>,
    external_service: CrateTable<'d, ExternalService>,
    engine_instances: EngineInstances<'d>,
    engine_exclusion_reports: EngineExclusionReports<'d>,
    signature_statuses: Map<'d>,
    scenario_statuses: Map<'d>,
    detector_id_marks: DetectorIdMarks<'d>,
    model: IndexedTable<'d, Model>,
    model_indicator: Map<'d>,
    model_runs: ModelRuns<'d>,
    time_series_generation_policies: IndexedTable<'d, TimeSeriesGenerationPolicy>,
    training_definitions: TrainingDefinitions<'d>,
    sensor_customers: SensorCustomerTable<'d>,
    /// The clock of the writers, in place of the system clock.
    #[cfg(test)]
    clock: Option<Box<dyn Clock + 'd>>,
    /// Run by every writer after its checks and before its commit.
    #[cfg(test)]
    before_commit_hook: Option<BeforeCommitHook<'d>>,
}

/// A hook the tests run before a node writer commits; an error it returns
/// ends the write with that error.
#[cfg(test)]
pub(crate) type BeforeCommitHook<'d> = Box<dyn Fn() -> Result<()> + 'd>;

type NodeWithInvalidAgentExternalService = (Node, Vec<String>, Vec<String>);

impl<'d> Table<'d> {
    /// Opens the node table in the database.
    ///
    /// Returns `None` if the table does not exist.
    ///
    /// # Panics
    ///
    /// Panics if node map doesn't exist.
    pub fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        let node = IndexedMap::new(db, super::NODES)
            .map(IndexedTable::new)
            .expect("{super::NODES} must be present");
        let agent = Map::open(db, super::AGENTS).map(CrateTable::new)?;
        let external_service = Map::open(db, super::EXTERNAL_SERVICES).map(CrateTable::new)?;
        let engine_instances = EngineInstances::open(db)?;
        let engine_exclusion_reports = EngineExclusionReports::open(db)?;
        let signature_statuses = Map::open(db, super::SIGNATURE_STATUS)?;
        let scenario_statuses = Map::open(db, super::SCENARIO_STATUS)?;
        let detector_id_marks = DetectorIdMarks::open(db)?;
        let model = IndexedTable::<Model>::open(db)?;
        let model_indicator = Map::open(db, super::MODEL_INDICATORS)?;
        let model_runs = ModelRuns::open(db)?;
        let time_series_generation_policies = IndexedTable::<TimeSeriesGenerationPolicy>::open(db)?;
        let training_definitions = TrainingDefinitions::open(db)?;
        let sensor_customers = SensorCustomerTable::open(db)?;
        Some(Self {
            node,
            agent,
            external_service,
            engine_instances,
            engine_exclusion_reports,
            signature_statuses,
            scenario_statuses,
            detector_id_marks,
            model,
            model_indicator,
            model_runs,
            time_series_generation_policies,
            training_definitions,
            sensor_customers,
            #[cfg(test)]
            clock: None,
            #[cfg(test)]
            before_commit_hook: None,
        })
    }

    /// Sets the hook every writer runs after its checks and before its
    /// commit.
    #[cfg(test)]
    pub(crate) fn set_before_commit_hook(&mut self, hook: Option<BeforeCommitHook<'d>>) {
        self.before_commit_hook = hook;
    }

    #[cfg(test)]
    fn run_before_commit_hook(&self) -> Result<()> {
        self.before_commit_hook
            .as_ref()
            .map_or(Ok(()), |hook| hook())
    }

    /// Sets the clock every writer takes the time of its write from.
    #[cfg(test)]
    pub(crate) fn set_clock(&mut self, clock: impl Clock + 'd) {
        self.clock = Some(Box::new(clock));
    }

    /// Returns the current time, in nanoseconds since 1970 (UTC).
    #[cfg_attr(not(test), allow(clippy::unused_self))] // Only the tests set a clock.
    fn now(&self) -> Result<i64> {
        #[cfg(test)]
        if let Some(clock) = &self.clock {
            return clock.now();
        }
        super::now_nanos()
    }

    /// Returns what `profile` and the agents under `agent_keys`, the applied
    /// profile and the agents of node `node_id`, say about a sensor name as
    /// `txn` sees the agent rows now, reading them for update; `None` if the
    /// profile is missing or has no hostname.
    fn sensor_host<'a>(
        &self,
        txn: &rocksdb::Transaction<OptimisticTransactionDB>,
        node_id: u32,
        profile: Option<&Profile>,
        agent_keys: impl IntoIterator<Item = &'a String>,
    ) -> Result<Option<SensorHost>> {
        let Some((profile, name)) =
            profile.and_then(|profile| Some((profile, sensor_name_of(&profile.hostname)?)))
        else {
            return Ok(None);
        };
        let mut has_sensor = false;
        for agent_key in agent_keys {
            let key = engine_instance::key(node_id, agent_key);
            // A row that cannot be decoded is not taken for a sensor agent. An
            // error would keep the operator from removing it.
            has_sensor |= txn
                .get_for_update_cf(self.agent.raw().cf, &key, EXCLUSIVE)
                .context("cannot read agent")?
                .and_then(|value| Agent::from_key_value(&key, &value).ok())
                .is_some_and(|agent| agent.kind == AgentKind::Sensor);
        }
        Ok(Some(SensorHost {
            name,
            customer_id: profile.customer_id,
            has_sensor,
        }))
    }

    /// Records, within `txn`, a write of a node that gave the sensor name
    /// `before` and gives `after`, in the history of [`SensorCustomerTable`]. If
    /// a customer loses a name by it, what its device identification had not
    /// received from the sensor becomes evidence gaps of that customer, and if the
    /// name moves to another customer, the device identification of the sensor
    /// starts anew. If no node gives the name of `before` any more, the state of the
    /// sensor keeps the time of that until a node gives the name again. So `txn`
    /// holds the write already.
    fn record_sensor_host(
        &self,
        txn: &rocksdb::Transaction<OptimisticTransactionDB>,
        node_id: u32,
        before: Option<&SensorHost>,
        after: Option<&SensorHost>,
        removed: bool,
    ) -> Result<()> {
        let changes = self
            .sensor_customers
            .record(txn, node_id, before, after, removed, || self.now())?;
        let given_before = before.filter(|host| host.has_sensor);
        let given_after = after.filter(|host| host.has_sensor);
        let is_same_name =
            given_before.map(|host| &host.name) == given_after.map(|host| &host.name);
        if changes.lost.is_empty() && changes.moved.is_none() && is_same_name {
            return Ok(());
        }
        let dai = Dai::open(self.node.raw().db())
            .context("the device identification tables must exist")?;
        // What the customer lacks is read from the state that starts anew.
        for lost in &changes.lost {
            dai.keep_gaps_of_lost_sensor(txn, lost)?;
        }
        if let Some((after, time)) = after.zip(changes.moved) {
            dai.start_sensor_anew(txn, &after.name, time)?;
        }
        if is_same_name {
            return Ok(());
        }
        // A name the write closed is nobody's, so it counts for no customer.
        if let Some(removed) = given_before
            && !changes.lost.iter().any(|lost| lost.name == removed.name)
            && !self.gives_sensor_name_in_transaction(txn, &removed.name)?
        {
            dai.note_sensor_removal(txn, removed, || self.now())?;
        }
        if let Some(added) = given_after {
            dai.forget_sensor_removal(txn, &added.name)?;
        }
        Ok(())
    }

    /// Detaches, within `txn`, the records an agent leaves behind when it is
    /// removed from node `node_id`: the runs its instance performs fail with
    /// the reason "instance removed", a clone among them removing the target
    /// definition it reserved, as does a clone creating a definition on the
    /// instance; its models and training definitions are left with no
    /// instance; its `engine instances` row, with its references, detector
    /// statuses and stopped state, is deleted, as are its `engine exclusion
    /// reports`, `signature status` and `scenario status` rows; and every time
    /// series generation policy assigned to it is left unassigned, its
    /// `data_store` unchanged, since a later agent of a reused node id and the
    /// same key would otherwise inherit the assignment.
    ///
    /// Every writer that removes an agent calls this for each agent key it
    /// removes, whatever the agent's kind: the agent row may already be
    /// missing, and an agent without records changes nothing. The run id
    /// counter, the runs, definitions and models it changes and the deleted
    /// rows are tracked by the transaction, so a concurrent write of any of
    /// them conflicts with the removal instead of leaving a record behind;
    /// a record that gains the instance after the scans conflicts through
    /// the counter or the agent row the writer removes.
    fn remove_agent_records(
        &self,
        txn: &rocksdb::Transaction<OptimisticTransactionDB>,
        node_id: u32,
        agent_key: &str,
    ) -> Result<()> {
        let instance = ModelInstance {
            node_id,
            agent_key: agent_key.to_string(),
        };
        InstanceRecords {
            runs: &self.model_runs,
            definitions: &self.training_definitions,
            models: &self.model,
            engine_instances: &self.engine_instances,
        }
        .detach(txn, &instance, INSTANCE_REMOVED)?;
        let key = engine_instance::key(node_id, agent_key);
        self.engine_exclusion_reports.delete(txn, &key)?;
        self.signature_statuses.delete_with_transaction(&key, txn)?;
        self.scenario_statuses.delete_with_transaction(&key, txn)?;
        self.time_series_generation_policies
            .unassign_in_transaction(txn, &instance)
    }

    /// Returns whether `name` is a sensor name of customer `customer_id` as
    /// `txn` sees the nodes: the [`AgentKind::Sensor`] package-id, a dot and
    /// the non-empty hostname of the applied profile of a node of the
    /// customer that carries an [`AgentKind::Sensor`] agent.
    ///
    /// The node and agent rows that decide it are read for update, so a
    /// concurrent change of one conflicts with `txn`; the scan that finds
    /// the node is not tracked.
    pub(crate) fn is_sensor_name_in_transaction(
        &self,
        txn: &rocksdb::Transaction<OptimisticTransactionDB>,
        customer_id: u32,
        name: &str,
    ) -> Result<bool> {
        if super::sensor_confirmation::marked_names(&super::sensor_confirmation::marks_for_update(
            self.node.raw().db(),
            txn,
        )?)
        .contains(name)
        {
            return Ok(false);
        }
        let Some(hostname) = sensor_hostname(name) else {
            return Ok(false);
        };
        let of_customer = |inner: &Inner| {
            inner
                .profile
                .as_ref()
                .is_some_and(|p| p.customer_id == customer_id && p.hostname == hostname)
        };
        for item in txn.iterator_cf(self.node.raw().cf(), rocksdb::IteratorMode::Start) {
            let (key, value) = item.context("cannot read nodes")?;
            if key.is_empty() {
                continue;
            }
            let scanned: Inner = super::deserialize(&value)?;
            if !of_customer(&scanned) {
                continue;
            }
            let Some(inner) = self.node.get_by_id_in_transaction(scanned.id, txn)? else {
                continue;
            };
            if !of_customer(&inner) {
                continue;
            }
            for agent_key in &inner.agents {
                let key = engine_instance::key(inner.id, agent_key);
                if crate::engine_instance::agent_for_update(txn, self.agent.raw().cf, &key)?
                    .is_some_and(|agent| agent.kind == AgentKind::Sensor)
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Returns whether a node of any customer gives the sensor name `name` as
    /// `txn` sees the nodes. An agent row that cannot be decoded is not taken
    /// for a sensor agent, as in [`sensor_host`](Self::sensor_host).
    ///
    /// The rows of each node with the hostname of `name` and of its agents are
    /// read for update, so a concurrent change of one conflicts with `txn`; the
    /// scan that finds the nodes is not tracked.
    pub(super) fn gives_sensor_name_in_transaction(
        &self,
        txn: &rocksdb::Transaction<OptimisticTransactionDB>,
        name: &str,
    ) -> Result<bool> {
        Ok(self.sensor_node_in_transaction(txn, name)?.is_some())
    }

    /// Returns the identity and applied customer of a node that gives `name`,
    /// reading the node and agents for update.
    pub(super) fn sensor_node_in_transaction(
        &self,
        txn: &rocksdb::Transaction<OptimisticTransactionDB>,
        name: &str,
    ) -> Result<Option<(u32, u32)>> {
        Ok(self
            .sensor_nodes_in_transaction(txn, name)?
            .into_iter()
            .next())
    }

    /// Returns the identities and applied customers of all nodes giving `name`,
    /// reading each matching node and its agents for update.
    pub(super) fn sensor_nodes_in_transaction(
        &self,
        txn: &rocksdb::Transaction<OptimisticTransactionDB>,
        name: &str,
    ) -> Result<Vec<(u32, u32)>> {
        let Some(hostname) = sensor_hostname(name) else {
            return Ok(Vec::new());
        };
        let mut nodes = Vec::new();
        let cf = self.node.raw().cf();
        for item in txn.iterator_cf(cf, rocksdb::IteratorMode::Start) {
            let (key, value) = item.context("cannot read nodes")?;
            if key.is_empty() {
                continue;
            }
            let scanned: Inner = super::deserialize(&value)?;
            if scanned.profile.is_none_or(|p| p.hostname != hostname) {
                continue;
            }
            let Some(value) = txn
                .get_for_update_cf(cf, &key, EXCLUSIVE)
                .context("cannot read node")?
            else {
                continue;
            };
            let inner: Inner = super::deserialize(&value)?;
            if let Some(host) =
                self.sensor_host(txn, inner.id, inner.profile.as_ref(), &inner.agents)?
                && host.has_sensor
                && host.name == name
            {
                nodes.push((inner.id, host.customer_id));
            }
        }
        Ok(nodes)
    }

    /// Returns every sensor name the nodes give as `txn` sees them, each with
    /// the customer of the node that gives it, ordered by customer and then
    /// name: for each node whose applied profile has a non-empty hostname and
    /// that carries an [`AgentKind::Sensor`] agent, the customer of that
    /// profile and the [`AgentKind::Sensor`] package-id, a dot and the
    /// hostname. A name given by nodes of two customers is listed for each.
    ///
    /// Marked names are omitted. The marks are read for update, so the
    /// transaction conflicts with a concurrent marking; the node scan is not tracked.
    pub(crate) fn sensor_names_in_transaction(
        &self,
        txn: &rocksdb::Transaction<OptimisticTransactionDB>,
    ) -> Result<BTreeSet<(u32, String)>> {
        let mut names = sensor_names_from(
            txn.iterator_cf(self.node.raw().cf(), rocksdb::IteratorMode::Start),
            |key| txn.get_cf(self.agent.raw().cf, key),
        )?;
        let marks = super::sensor_confirmation::marks_for_update(self.node.raw().db(), txn)?;
        let marked = super::sensor_confirmation::marked_names(&marks);
        names.retain(|(_, name)| !marked.contains(name.as_str()));
        Ok(names)
    }

    /// Returns every sensor name the nodes give as `snapshot` holds them,
    /// each with the customer of the node that gives it, as
    /// [`sensor_names_in_transaction`](Self::sensor_names_in_transaction)
    /// lists them, omitting marked names.
    pub(crate) fn sensor_names_in_snapshot(
        &self,
        snapshot: &rocksdb::SnapshotWithThreadMode<impl rocksdb::DBAccess>,
    ) -> Result<BTreeSet<(u32, String)>> {
        let mut names = self.raw_sensor_names_in_snapshot(snapshot)?;
        let marks = super::sensor_confirmation::marks_in(self.node.raw().db(), snapshot)?;
        let marked = super::sensor_confirmation::marked_names(&marks);
        names.retain(|(_, name)| !marked.contains(name.as_str()));
        Ok(names)
    }

    /// Returns the given names including marks, reading their agents for update.
    pub(super) fn raw_sensor_names_in_transaction(
        &self,
        tx: &rocksdb::Transaction<OptimisticTransactionDB>,
    ) -> Result<BTreeSet<(u32, String)>> {
        sensor_names_from(
            tx.iterator_cf(self.node.raw().cf(), rocksdb::IteratorMode::Start),
            |key| tx.get_for_update_cf(self.agent.raw().cf, key, EXCLUSIVE),
        )
    }

    /// Returns names including marks, for the administrator's answer list.
    pub(super) fn raw_sensor_names_in_snapshot(
        &self,
        snapshot: &rocksdb::SnapshotWithThreadMode<impl rocksdb::DBAccess>,
    ) -> Result<BTreeSet<(u32, String)>> {
        sensor_names_from(
            snapshot.iterator_cf(self.node.raw().cf(), rocksdb::IteratorMode::Start),
            |key| snapshot.get_cf(self.agent.raw().cf, key),
        )
    }

    /// Returns every sensor name the nodes give as `snapshot` holds them, as
    /// [`sensor_names_in_snapshot`](Self::sensor_names_in_snapshot) lists
    /// them, and the storage sensors of customer `customer_id` among them.
    ///
    /// A name can come from more than one agent, of one node or of several.
    /// What the nodes of other customers give decides nothing.
    pub(crate) fn sensor_names_with_storage_in_snapshot(
        &self,
        snapshot: &rocksdb::SnapshotWithThreadMode<impl rocksdb::DBAccess>,
        customer_id: u32,
    ) -> Result<SensorNames> {
        self.sensor_names_with_storage_from(snapshot, customer_id, |key| {
            decode_agent(key, snapshot.get_cf(self.agent.raw().cf, key))
        })
    }

    /// Returns the sensor names as
    /// [`sensor_names_with_storage_in_snapshot`](Self::sensor_names_with_storage_in_snapshot)
    /// does, for a write of a node: an agent row that cannot be decoded is not
    /// taken for a sensor agent, as in [`sensor_host`](Self::sensor_host), so that
    /// the agent of one node never keeps another from being written.
    pub(crate) fn readable_sensor_names_with_storage_in_snapshot(
        &self,
        snapshot: &rocksdb::SnapshotWithThreadMode<impl rocksdb::DBAccess>,
        customer_id: u32,
    ) -> Result<SensorNames> {
        self.sensor_names_with_storage_from(snapshot, customer_id, |key| {
            Ok(snapshot
                .get_cf(self.agent.raw().cf, key)
                .context("cannot read agent")?
                .and_then(|value| Agent::from_key_value(key, &value).ok()))
        })
    }

    fn sensor_names_with_storage_from(
        &self,
        snapshot: &rocksdb::SnapshotWithThreadMode<impl rocksdb::DBAccess>,
        customer_id: u32,
        get_agent: impl Fn(&[u8]) -> Result<Option<Agent>>,
    ) -> Result<SensorNames> {
        let mut names = SensorNames::default();
        let mut others = BTreeSet::new();
        visit_sensor_agents(
            snapshot.iterator_cf(self.node.raw().cf(), rocksdb::IteratorMode::Start),
            get_agent,
            |customer, name, agent| {
                names.all.insert((customer, name.to_string()));
                if customer != customer_id {
                    return ControlFlow::Break(());
                }
                if sensor_role(agent) == SensorRole::Storage {
                    names.storage.insert(name.to_string());
                    ControlFlow::Continue(())
                } else {
                    others.insert(name.to_string());
                    ControlFlow::Break(())
                }
            },
        )?;
        let marks = super::sensor_confirmation::marks_in(self.node.raw().db(), snapshot)?;
        let marked = super::sensor_confirmation::marked_names(&marks);
        names
            .all
            .retain(|(_, name)| !marked.contains(name.as_str()));
        names
            .storage
            .retain(|name| !others.contains(name) && !marked.contains(name.as_str()));
        Ok(names)
    }

    /// Returns the applied profile of node `id`, read for update within
    /// `txn`; `None` if the node has none or does not exist.
    pub(crate) fn applied_profile_in_transaction(
        &self,
        id: u32,
        txn: &rocksdb::Transaction<OptimisticTransactionDB>,
    ) -> Result<Option<Profile>> {
        Ok(self
            .node
            .get_by_id_in_transaction(id, txn)?
            .and_then(|node| node.profile))
    }

    /// Returns the ids of the nodes whose applied profile is of customer
    /// `customer_id`, as `snapshot` holds them.
    pub(crate) fn ids_of_customer_in_snapshot(
        &self,
        snapshot: &rocksdb::SnapshotWithThreadMode<impl rocksdb::DBAccess>,
        customer_id: u32,
    ) -> Result<HashSet<u32>> {
        let mut ids = HashSet::new();
        for entry in snapshot.iterator_cf(self.node.raw().cf(), rocksdb::IteratorMode::Start) {
            let (key, value) = entry.context("cannot read nodes")?;
            // The index is kept under the empty key.
            if key.is_empty() {
                continue;
            }
            let node: Inner = super::deserialize(&value).context("cannot decode node")?;
            if node.profile.is_some_and(|p| p.customer_id == customer_id) {
                ids.insert(node.id);
            }
        }
        Ok(ids)
    }

    #[allow(unused)]
    pub(crate) fn agent_raw(&self) -> &Map<'_> {
        self.agent.raw()
    }

    /// Returns the total count of nodes available.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn count(&self) -> Result<usize> {
        self.node.count()
    }

    /// Checks if a hostname is already in use by any node within a transaction.
    /// This is used to atomically check hostname uniqueness.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    fn is_hostname_in_use_transaction(
        &self,
        txn: &rocksdb::Transaction<rocksdb::OptimisticTransactionDB>,
        hostname: &str,
    ) -> Result<bool> {
        use rocksdb::IteratorMode;

        let iter = txn.iterator_cf(self.node.raw().cf(), IteratorMode::Start);

        for item in iter {
            let (key, value) = item.context("Failed to read item from transaction iterator")?;

            // Skip the index entry (empty key)
            if key.is_empty() {
                continue;
            }

            let inner: Inner = super::deserialize(&value)?;

            if let Some(profile) = &inner.profile
                && profile.hostname == hostname
            {
                return Ok(true);
            }
            if let Some(profile_draft) = &inner.profile_draft
                && profile_draft.hostname == hostname
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Checks if a hostname is already in use by any node except the specified node ID within a transaction.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    fn is_hostname_in_use_except_transaction(
        &self,
        txn: &rocksdb::Transaction<rocksdb::OptimisticTransactionDB>,
        hostname: &str,
        except_id: u32,
    ) -> Result<bool> {
        use rocksdb::IteratorMode;

        let iter = txn.iterator_cf(self.node.raw().cf(), IteratorMode::Start);

        for item in iter {
            let (key, value) = item.context("Failed to read item from transaction iterator")?;

            // Skip the index entry (empty key)
            if key.is_empty() {
                continue;
            }

            let inner: Inner = super::deserialize(&value)?;

            if inner.id == except_id {
                continue;
            }

            if let Some(profile) = &inner.profile
                && profile.hostname == hostname
            {
                return Ok(true);
            }
            if let Some(profile_draft) = &inner.profile_draft
                && profile_draft.hostname == hostname
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Returns a tuple of `(node, invalid_agents, invalid_external_services)` when node with `id` exists.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn get_by_id(&self, id: u32) -> Result<Option<NodeWithInvalidAgentExternalService>> {
        let Some(inner) = self.node.get_by_id(id)? else {
            return Ok(None);
        };

        let mut agents = vec![];
        let mut invalid_agents = vec![];
        for aid in inner.agents {
            if let Some(agent) = self.agent.get(id, &aid)? {
                agents.push(agent);
            } else {
                invalid_agents.push(aid);
            }
        }

        let mut external_services = vec![];
        let mut invalid_external_services = vec![];
        for es_id in inner.external_services {
            if let Some(external_service) = self.external_service.get(id, &es_id)? {
                external_services.push(external_service);
            } else {
                invalid_external_services.push(es_id);
            }
        }

        let node = Node {
            id: inner.id,
            host_address: inner.host_address,
            name: inner.name,
            name_draft: inner.name_draft,
            profile: inner.profile,
            profile_draft: inner.profile_draft,
            agents,
            external_services,
            creation_time: inner.creation_time,
        };
        Ok(Some((node, invalid_agents, invalid_external_services)))
    }

    /// Inserts a node entry, returns the `id` of the inserted node.
    ///
    /// The node is given an id no node has had before: neither the id of a
    /// removed node nor one left on the free list of the table is handed out
    /// again. Each agent is stored as the agent table stores it: an engine
    /// instance's `config` is stored completed by
    /// [`complete_engine_document`](crate::complete_engine_document), and its
    /// first configuration revision is recorded in the same transaction, with
    /// the customer of the node's applied profile, else of its draft profile.
    ///
    /// The customer of the node's sensor name is recorded, in the same
    /// transaction, as [`SensorCustomerTable`] describes. If the name had another
    /// customer before, the device identification of the sensor starts anew in it.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::Empty`] inside the error if the name is empty, and
    /// [`EntryError::Taken`] if a node has it.
    ///
    /// Returns a [`HostnameInUse`] inside the error if another node has the
    /// hostname of the profile or of the draft profile.
    ///
    /// Returns an error if the database operation fails.
    ///
    /// Returns an error, and stores nothing, if an engine agent's `config`
    /// fails completion; the error carries the
    /// [`DetectionModelsSectionError`](crate::DetectionModelsSectionError).
    ///
    /// Returns a [`CustomerDeletionInProgress`](crate::CustomerDeletionInProgress)
    /// inside the error, and stores nothing, if the node gives a sensor name to a
    /// customer whose data is being deleted, or takes one from such a customer, as
    /// [`SensorCustomerTable`] describes.
    ///
    /// Returns an error, and changes nothing, if confirmation release is in
    /// progress and the write changes a moved sensor's node ownership or name,
    /// removes its sensor agent, or removes the node.
    pub fn put(&self, entry: &Node) -> Result<u32> {
        // Use optimistic transactions to atomically check hostname uniqueness and perform all writes
        // This ensures no race condition can occur between the check and insert
        crate::util::retry_on_contention(|| {
            let txn = self.node.raw().db().transaction();

            // Check hostname uniqueness within the transaction
            if let Some(profile) = &entry.profile
                && self.is_hostname_in_use_transaction(&txn, &profile.hostname)?
            {
                bail!(HostnameInUse {
                    hostname: profile.hostname.clone(),
                });
            }

            if let Some(profile_draft) = &entry.profile_draft
                && self.is_hostname_in_use_transaction(&txn, &profile_draft.hostname)?
            {
                bail!(HostnameInUse {
                    hostname: profile_draft.hostname.clone(),
                });
            }

            // Create the inner node entry
            let inner = Inner {
                host_address: entry.host_address,
                id: entry.id,
                name: entry.name.clone(),
                name_draft: entry.name_draft.clone(),
                profile: entry.profile.clone(),
                profile_draft: entry.profile_draft.clone(),
                creation_time: entry.creation_time,
                agents: entry.agents.iter().map(|a| a.key.clone()).collect(),
                external_services: entry
                    .external_services
                    .iter()
                    .map(|a| a.key.clone())
                    .collect(),
            };

            // Insert the node within the same transaction, under an id never
            // handed out before, so that an engine instance's node id and
            // agent key name one node only.
            let node_id = match self.node.raw().insert_fresh_with_transaction(inner, &txn) {
                Ok(id) => id,
                Err(e) => {
                    return Err(e);
                }
            };

            // Insert agents within the same transaction
            let customer =
                CustomerOf::of_profiles(entry.profile.as_ref(), entry.profile_draft.as_ref());
            for agent in &entry.agents {
                let mut agent = agent.clone();
                agent.node_id = node_id;
                self.agent.put_in_transaction(&txn, &agent, customer)?;
            }

            // Insert external services within the same transaction
            for external_service in &entry.external_services {
                let mut external_service = external_service.clone();
                external_service.node_id = node_id;
                self.external_service
                    .put_with_transaction(&external_service, &txn)?;
            }

            let after = self.sensor_host(
                &txn,
                node_id,
                entry.profile.as_ref(),
                entry.agents.iter().map(|agent| &agent.key),
            )?;
            self.record_sensor_host(&txn, node_id, None, after.as_ref(), false)?;

            #[cfg(test)]
            self.run_before_commit_hook()?;

            // Commit the entire transaction atomically
            txn.commit()
                .context("failed to insert node and associated data")?;
            Ok(node_id)
        })
    }

    /// Replaces the operator-set host-to-host address if it equals `old`.
    ///
    /// Changes only the address; `None` restores automatic selection. Callers
    /// enforce which addresses are acceptable: they reject unspecified,
    /// loopback, multicast and IPv4-mapped `IPv6` addresses, and nodes whose
    /// address is fixed by the installer. This method does not validate them.
    ///
    /// # Errors
    ///
    /// Returns a [`HostAddressConflict`] inside the error when the stored
    /// address differs from `old`, carrying the current value. Returns an
    /// ordinary error if `id` does not exist or a database operation fails.
    pub fn update_host_address(
        &self,
        id: u32,
        old: Option<IpAddr>,
        new: Option<IpAddr>,
    ) -> Result<()> {
        crate::util::retry_on_contention(|| {
            let txn = self.node.raw().db().transaction();
            let mut inner = self
                .node
                .get_by_id_in_transaction(id, &txn)
                .with_context(|| format!("reading node {id} for host address update"))?
                .ok_or_else(|| anyhow::anyhow!("no node with id {id}"))?;
            if inner.host_address != old {
                return Err(HostAddressConflict {
                    current: inner.host_address,
                }
                .into());
            }
            inner.host_address = new;
            txn.put_cf(self.node.raw().cf(), inner.key(), super::serialize(&inner)?)
                .with_context(|| format!("writing host address of node {id}"))?;
            #[cfg(test)]
            self.run_before_commit_hook()?;
            txn.commit()
                .with_context(|| format!("committing host address of node {id}"))?;
            Ok(())
        })
    }

    /// Removes a node with given `id`, with its agents, its external
    /// services and the records of its agents, detaching each agent's
    /// instance as [`Table::update`] does, returns `(key, invalid_agents,
    /// invalid_external_services)`.
    ///
    /// Everything is removed in one transaction, so a failure removes
    /// nothing, and the two lists of agents and external services that could
    /// not be removed are always empty.
    ///
    /// The node's id is retired, so no later [`Table::put`] is given it. The
    /// configuration revision history of its agents stays, readable by the
    /// id, and their keys have no current revision afterwards. The history of
    /// the customer of the node's sensor name stays too: see
    /// [`SensorCustomerTable`]. A removal is never refused because the data of a
    /// customer is being deleted.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::NotFound`] inside the error if no node has the
    /// `id`. Returns an error if the database operation fails.
    ///
    /// Returns an error, and changes nothing, if confirmation release is in
    /// progress and the write changes a moved sensor's node ownership or name,
    /// removes its sensor agent, or removes the node.
    pub fn remove(&self, id: u32) -> Result<(Vec<u8>, Vec<String>, Vec<String>)> {
        crate::util::retry_on_contention(|| {
            let txn = self.node.raw().db().transaction();
            let Some(inner) = self.node.get_by_id_in_transaction(id, &txn)? else {
                return Err(self.node.raw().absence::<Inner>(&txn, id, "No such id"));
            };
            let before = self.sensor_host(&txn, id, inner.profile.as_ref(), &inner.agents)?;
            for agent in &inner.agents {
                let mut key = id.to_be_bytes().to_vec();
                key.extend(agent.as_bytes());
                self.agent.delete_with_transaction(&key, &txn)?;
                self.remove_agent_records(&txn, id, agent)?;
            }
            for external_service in &inner.external_services {
                let mut key = id.to_be_bytes().to_vec();
                key.extend(external_service.as_bytes());
                self.external_service.delete_with_transaction(&key, &txn)?;
            }
            self.record_sensor_host(&txn, id, before.as_ref(), None, true)?;
            // The id is retired rather than freed, so no later node is given
            // it.
            let key = self.node.raw().deactivate_with_transaction(id, &txn)?;
            #[cfg(test)]
            self.run_before_commit_hook()?;
            txn.commit().context("failed to remove node")?;
            Ok((key, Vec::new(), Vec::new()))
        })
    }

    #[must_use]
    pub fn iter(&self, direction: Direction, from: Option<&[u8]>) -> TableIter<'_> {
        TableIter {
            node: self.node.iter(direction, from),
            agent: self.agent.clone(),
            external_service: self.external_service.clone(),
        }
    }

    /// Updates the `Node` from `old` to `new` using the specified `id`. The `id` is used for both
    /// the `Agent::node_id` and `ExternalService::node_id` fields, meaning those fields on each agent
    /// in both `old.agents` and `new.agents`, as well as each external service in both
    /// `old.external_services` and `new.external_services`, will be disregarded.
    ///
    /// All `Node`, `Agent`, and `ExternalService` writes execute inside a single optimistic
    /// transaction; either the entire update commits or no state change is observable.
    /// Returns the post-update `Node` constructed from the successfully-committed
    /// transaction attempt, with `creation_time` preserved from the existing record.
    /// The operator-set `host_address` is neither compared nor changed.
    ///
    /// Removing an agent removes its engine records — an Unsupervised Engine
    /// instance's document references, detector statuses and stopped state —
    /// in the same transaction, and detaches its instance there: the runs it
    /// performs, and a clone creating a definition on it, fail with the
    /// reason "instance removed", and its models and training definitions are
    /// left with no instance.
    ///
    /// An engine document is written only together with its references, by
    /// [`Table::update_with_engine_documents`]; this method refuses to change
    /// the `config`, `draft` or `kind` of an agent kept under one key in `old`
    /// and `new` when either side is [`AgentKind::Unsupervised`]. Adding or
    /// removing such an agent, or changing its install state, is accepted.
    ///
    /// Each agent is written as the agent table writes it: an engine
    /// instance's added or changed `config` is stored completed by
    /// [`complete_engine_document`](crate::complete_engine_document), and a
    /// new configuration revision is recorded in the same transaction when
    /// the completed document differs from the stored one, with the customer
    /// of the node's applied profile in `new`, else of its draft profile. An
    /// agent whose `config` bytes and kind stay as stored runs no completion
    /// and records nothing. The returned node holds each agent as committed,
    /// its `config` completed where completion ran.
    ///
    /// A change of the customer of the node's sensor name, or of the name, is
    /// recorded in the same transaction as [`SensorCustomerTable`] describes. If the
    /// name thereby gets another customer than the last it had, the device
    /// identification of the sensor starts anew in that transaction too.
    ///
    /// # Errors
    ///
    /// Returns an [`EntryError`] inside the error, and changes nothing:
    /// `Empty` if the new name is empty; `NotFound` if no node has the `id`,
    /// or an agent or external service changed from `old` is not stored;
    /// `Changed` if the stored node, or such an agent or external service, is
    /// not the one in `old`; `Taken` if another node has the new name. The
    /// node is checked before its agents, and these before its external
    /// services.
    ///
    /// Returns a [`HostnameInUse`] inside the error, and changes nothing, if
    /// another node has the hostname of the new profile or draft profile.
    ///
    /// Returns an error, and changes nothing, if the database operation
    /// fails.
    ///
    /// Returns an error, and changes nothing, if an engine agent's added or
    /// changed `config` fails completion; the error carries the
    /// [`DetectionModelsSectionError`](crate::DetectionModelsSectionError).
    ///
    /// Returns an [`EngineDocumentError::RequiresEngineDocuments`] inside the
    /// error, and changes nothing, if the update changes an Unsupervised
    /// Engine agent's `config`, `draft` or `kind`.
    ///
    /// Returns a [`CustomerDeletionInProgress`](crate::CustomerDeletionInProgress)
    /// inside the error, and changes nothing, if the update gives a sensor name to
    /// a customer whose data is being deleted, or takes one from such a customer,
    /// as [`SensorCustomerTable`] describes.
    ///
    /// Returns an error, and changes nothing, if confirmation release is in
    /// progress and the write changes a moved sensor's node ownership or name,
    /// removes its sensor agent, or removes the node.
    pub fn update(&mut self, id: u32, old: &Update, new: &Update) -> Result<Node> {
        refuse_engine_document_changes(old, new)?;
        self.update_in_transaction(id, old, new, &[])
    }

    /// Updates the `Node` from `old` to `new` as [`Table::update`] does, and
    /// writes, in the same optimistic transaction, the references of the
    /// engine documents of the node's Unsupervised Engine agents listed in
    /// `documents`.
    ///
    /// An accepted change of an Unsupervised Engine agent's `config` is
    /// stored completed by
    /// [`complete_engine_document`](crate::complete_engine_document) in
    /// [`CompletionMode::Apply`](crate::CompletionMode::Apply), with the
    /// clustering model type of each model its `[[detectors]]` name, read
    /// within the transaction, and records a new configuration revision when
    /// the completed document differs from the stored one, as
    /// [`Table::update`] describes. The record of each such model is also
    /// written back unchanged, so that a concurrent
    /// [`Store::complete_run`](crate::Store::complete_run) that changes its
    /// type conflicts with the update whichever commits first. A document
    /// that completion refuses, such as one holding a section the type of
    /// its detector's model does not allow, refuses the update.
    ///
    /// For each listed agent, a slot given as `Some` replaces the stored
    /// `applied` (the references of the agent's `config`) or `pending` (those
    /// of its `draft`) references, and the detector statuses of detector ids
    /// that appear in neither slot afterwards are dropped. An Unsupervised
    /// Engine agent kept from `old` whose `draft` changes has to be listed
    /// with `pending`, and one whose `config` changes with `applied`, so that
    /// a document never changes without its references.
    ///
    /// The models and indicators the written slots name, and the stored rows
    /// of the listed agents kept from `old`, are read within the transaction,
    /// so a concurrent removal of any of them, or a concurrent write of a
    /// listed agent's document, makes the update retry and check again. Each
    /// named indicator is also written back unchanged, so that a concurrent
    /// [`Store::remove_customer_unsupervised_records`](crate::Store::remove_customer_unsupervised_records)
    /// that would delete it conflicts and finds the detector on its retry.
    ///
    /// A detector id is never reused on an engine instance. The instance's
    /// `last_detector_id`, the highest id any of its documents has named, is
    /// kept under its agent lookup key, `<agent_key>.<hostname>`, where the
    /// hostname is that of the node's profile in `new`, or of its draft
    /// profile when it has none. It survives the removal of the agent and of
    /// the node, so an engine installed again on the same host with the same
    /// key continues from it. Each listed agent's mark is raised, in the same
    /// transaction, to every id its written slots name. A node with no
    /// hostname keeps no mark.
    ///
    /// # Errors
    ///
    /// Returns an error, and changes nothing, if [`Table::update`] would fail
    /// for any reason other than the engine document changes it refuses, or
    /// if the database operation fails. Returns an [`EngineDocumentError`]
    /// inside the error, and changes nothing, if
    ///
    /// - an agent key is listed twice, or does not name an
    ///   [`AgentKind::Unsupervised`] agent of `new` on the node (for an agent
    ///   kept from `old`, of its stored row);
    /// - an agent kept under one key changes its kind to or from
    ///   [`AgentKind::Unsupervised`];
    /// - a written slot names a model that does not exist or whose instance
    ///   is not the listed agent, names a model twice, repeats a detector id,
    ///   or names an indicator that does not exist;
    /// - an Unsupervised Engine agent's `draft` or `config` changes without
    ///   the matching slot;
    /// - a written slot's document, the stored `config` for `applied` or the
    ///   stored `draft` for `pending` of an agent kept from `old`, is not the
    ///   one in `old`;
    /// - a written slot names a detector id that is at most the agent's
    ///   `last_detector_id` and that neither of its stored slots names
    ///   ([`EngineDocumentError::DetectorIdRetired`]).
    ///
    /// Returns an error that carries the
    /// [`DetectionModelsSectionError`](crate::DetectionModelsSectionError),
    /// and changes nothing, if an Unsupervised Engine agent's changed
    /// `config` fails completion, and an error, changing nothing, if the
    /// record of a model it names cannot be read.
    pub fn update_with_engine_documents(
        &mut self,
        id: u32,
        old: &Update,
        new: &Update,
        documents: &[EngineDocumentWrite],
    ) -> Result<Node> {
        check_engine_documents(id, old, new, documents)?;
        self.update_in_transaction(id, old, new, documents)
    }

    /// Returns the highest detector id any document of `instance` has named,
    /// as the detector id mark of its agent lookup key records it; 0 if there
    /// is none, or if the instance's node does not exist or has no hostname.
    pub(crate) fn last_detector_id(&self, instance: &ModelInstance) -> Result<i32> {
        let Some(node) = self.node.get_by_id(instance.node_id)? else {
            return Ok(0);
        };
        engine_hostname(node.profile.as_ref(), node.profile_draft.as_ref()).map_or(Ok(0), |host| {
            self.detector_id_marks
                .get(&engine_instance::lookup_key(&instance.agent_key, host))
        })
    }

    /// Checks, within `txn`, what the documents to write rely on in the
    /// database: the stored row of each listed agent kept from `old`, the
    /// models and indicators of each written slot, and the detector id mark
    /// of each listed agent on the hostname the node has in `new`; writes
    /// each named indicator back unchanged.
    fn check_engine_documents_in_transaction(
        &self,
        txn: &rocksdb::Transaction<OptimisticTransactionDB>,
        id: u32,
        old: &Update,
        new: &Update,
        documents: &[EngineDocumentWrite],
    ) -> Result<()> {
        let hostname = engine_hostname(new.profile.as_ref(), new.profile_draft.as_ref());
        for document in documents {
            let agent_key = &document.agent_key;
            if let Some(old_agent) = old.agents.iter().find(|a| a.key == *agent_key) {
                let key = engine_instance::key(id, agent_key);
                let stored = txn
                    .get_for_update_cf(self.agent.raw().cf, &key, EXCLUSIVE)
                    .context("cannot read agent")?
                    .map(|value| Agent::from_key_value(&key, &value))
                    .transpose()?;
                let Some(stored) = stored.filter(|agent| agent.kind == AgentKind::Unsupervised)
                else {
                    return Err(EngineDocumentError::NotUnsupervisedAgent {
                        node_id: id,
                        agent_key: agent_key.clone(),
                    }
                    .into());
                };
                // The agent update below compares the stored row with `old`
                // only when the agent changes, so a document kept unchanged
                // would otherwise have its references replaced from a stale
                // `old`.
                if (document.applied.is_some() && stored.config != old_agent.config)
                    || (document.pending.is_some() && stored.draft != old_agent.draft)
                {
                    return Err(EngineDocumentError::StaleDocument {
                        agent_key: agent_key.clone(),
                    }
                    .into());
                }
            }
            let instance = ModelInstance {
                node_id: id,
                agent_key: agent_key.clone(),
            };
            for detector in written_detectors(document) {
                let Some(model) = self
                    .model
                    .load_model_by_name_in_transaction(&detector.model, txn)?
                else {
                    return Err(EngineDocumentError::ModelNotFound {
                        agent_key: agent_key.clone(),
                        model: detector.model.clone(),
                    }
                    .into());
                };
                if model.instance.as_ref() != Some(&instance) {
                    return Err(EngineDocumentError::ModelOfAnotherInstance {
                        agent_key: agent_key.clone(),
                        model: detector.model.clone(),
                    }
                    .into());
                }
                if let Some(indicator) = &detector.indicator {
                    let Some(value) = txn
                        .get_for_update_cf(self.model_indicator.cf, indicator.as_bytes(), EXCLUSIVE)
                        .context("cannot read model indicator")?
                    else {
                        return Err(EngineDocumentError::IndicatorNotFound {
                            agent_key: agent_key.clone(),
                            indicator: indicator.clone(),
                        }
                        .into());
                    };
                    // Written back unchanged so that a concurrent removal of
                    // the customer of the indicator's model, which reads it
                    // for update before it looks for what names it,
                    // conflicts.
                    txn.put_cf(self.model_indicator.cf, indicator.as_bytes(), &value)
                        .context("cannot write model indicator")?;
                }
            }
            // An id the stored row still names is the same detector; any
            // other id at most the mark was a detector's that is gone, and
            // the engine may still hold that detector's state under it.
            if let Some(hostname) = hostname {
                let last_detector_id = self
                    .detector_id_marks
                    .get_for_update(txn, &engine_instance::lookup_key(agent_key, hostname))?;
                let stored = self
                    .engine_instances
                    .get_for_update(txn, &engine_instance::key(id, agent_key))?
                    .unwrap_or_default();
                if let Some(detector) = written_detectors(document)
                    .find(|d| d.id <= last_detector_id && !stored.names_detector(d.id))
                {
                    return Err(EngineDocumentError::DetectorIdRetired {
                        agent_key: agent_key.clone(),
                        detector_id: detector.id,
                    }
                    .into());
                }
            }
        }
        Ok(())
    }

    /// Writes, within `txn`, the references of each listed agent, dropping
    /// the statuses of detector ids neither slot has afterwards, and raises
    /// the detector id mark of the agent on the hostname the node has in
    /// `new` to every id the written slots name.
    fn write_engine_documents(
        &self,
        txn: &rocksdb::Transaction<OptimisticTransactionDB>,
        id: u32,
        new: &Update,
        documents: &[EngineDocumentWrite],
    ) -> Result<()> {
        if !documents.is_empty() {
            super::confirmation_release::track_document_change(self.node.raw().db(), txn)?;
        }
        let hostname = engine_hostname(new.profile.as_ref(), new.profile_draft.as_ref());
        for document in documents {
            let key = engine_instance::key(id, &document.agent_key);
            let mut row = self
                .engine_instances
                .get_for_update(txn, &key)?
                .unwrap_or_default();
            if let Some(applied) = &document.applied {
                row.applied.clone_from(applied);
            }
            if let Some(pending) = &document.pending {
                row.pending.clone_from(pending);
            }
            row.retain_named_statuses();
            self.engine_instances.put(txn, &key, &row)?;
            if let Some(hostname) = hostname {
                let lookup_key = engine_instance::lookup_key(&document.agent_key, hostname);
                let last_detector_id = self.detector_id_marks.get_for_update(txn, &lookup_key)?;
                let highest = written_detectors(document)
                    .map(|d| d.id)
                    .fold(last_detector_id, i32::max);
                if highest > last_detector_id {
                    self.detector_id_marks.put(txn, &lookup_key, highest)?;
                }
            }
        }
        Ok(())
    }

    /// Updates the node as [`Table::update`] describes, and writes
    /// `documents`, which [`check_engine_documents`] has accepted, in the
    /// same transaction.
    #[allow(clippy::too_many_lines)]
    fn update_in_transaction(
        &mut self,
        id: u32,
        old: &Update,
        new: &Update,
        documents: &[EngineDocumentWrite],
    ) -> Result<Node> {
        use crate::collections::Indexed;

        let old_inner = InnerUpdate {
            name: old.name.clone(),
            name_draft: old.name_draft.clone(),
            profile: old.profile.clone(),
            profile_draft: old.profile_draft.clone(),
            agents: old.agents.iter().map(|a| a.key.clone()).collect(),
            external_services: old
                .external_services
                .iter()
                .map(|a| a.key.clone())
                .collect(),
        };
        let new_inner = InnerUpdate {
            name: new.name.clone(),
            name_draft: new.name_draft.clone(),
            profile: new.profile.clone(),
            profile_draft: new.profile_draft.clone(),
            agents: new.agents.iter().map(|a| a.key.clone()).collect(),
            external_services: new
                .external_services
                .iter()
                .map(|a| a.key.clone())
                .collect(),
        };

        crate::util::retry_on_contention(|| {
            let txn = self.node.raw().db().transaction();

            // Check hostname uniqueness within the transaction
            if let Some(new_profile) = &new.profile
                && self.is_hostname_in_use_except_transaction(&txn, &new_profile.hostname, id)?
            {
                bail!(HostnameInUse {
                    hostname: new_profile.hostname.clone(),
                });
            }

            if let Some(new_profile_draft) = &new.profile_draft
                && self.is_hostname_in_use_except_transaction(
                    &txn,
                    &new_profile_draft.hostname,
                    id,
                )?
            {
                bail!(HostnameInUse {
                    hostname: new_profile_draft.hostname.clone(),
                });
            }

            // Read the existing inner record under this transaction so the returned
            // Node observes the same snapshot that ultimately commits.
            let existing_inner: Inner = match self.node.get_by_id_in_transaction(id, &txn)? {
                Some(inner) => inner,
                None => return Err(self.node.raw().absence::<Inner>(&txn, id, "no such id")),
            };

            let before = self.sensor_host(
                &txn,
                id,
                existing_inner.profile.as_ref(),
                &existing_inner.agents,
            )?;

            self.check_engine_documents_in_transaction(&txn, id, old, new, documents)?;

            self.node
                .update_with_transaction(id, &old_inner, &new_inner, &txn)?;

            #[cfg(test)]
            super::run_hook(super::HookPoint::NodeParts, self.node.raw().db());

            // Process Agent diffs within the same transaction
            let mut old_agents: HashMap<_, _> = old.agents.iter().map(|a| (&a.key, a)).collect();
            let mut new_agents: HashMap<_, _> = new.agents.iter().map(|a| (&a.key, a)).collect();

            for to_remove in old_agents.keys().filter(|k| !new_agents.contains_key(*k)) {
                let mut key = id.to_be_bytes().to_vec();
                key.extend(to_remove.as_bytes());
                self.agent.delete_with_transaction(&key, &txn)?;
                self.remove_agent_records(&txn, id, to_remove)?;
            }
            old_agents.retain(|&k, _| new_agents.contains_key(k));

            // The rows as this attempt stores or keeps them, by key, for the
            // returned node.
            let customer =
                CustomerOf::of_profiles(new.profile.as_ref(), new.profile_draft.as_ref());
            let mut stored_agents: HashMap<String, Agent> = HashMap::new();
            for to_insert in new_agents
                .values()
                .filter(|v| !old_agents.contains_key(&v.key))
            {
                let mut to_insert: Agent = (*to_insert).clone();
                to_insert.node_id = id;
                match self.agent.put_in_transaction(&txn, &to_insert, customer) {
                    Ok(written) => {
                        stored_agents.insert(written.row.key.clone(), written.row);
                    }
                    Err(e) => {
                        return Err(e);
                    }
                }
            }
            new_agents.retain(|&k, _| old_agents.contains_key(k));

            let mut old_agents_v: Vec<_> = old_agents.values().collect();
            old_agents_v.sort_unstable_by_key(|a| a.key.clone());
            let mut new_agents_v: Vec<_> = new_agents.values().collect();
            new_agents_v.sort_unstable_by_key(|a| a.key.clone());
            for (old_a, new_a) in old_agents_v.into_iter().zip(new_agents_v) {
                if **old_a == **new_a {
                    // Nothing is written, so the stored row is what the node
                    // holds; it is read for update so that a concurrent write
                    // of it makes this attempt retry.
                    let key = engine_instance::key(id, &new_a.key);
                    if let Some(stored) = self.agent.get_for_update(&txn, &key)? {
                        stored_agents.insert(stored.key.clone(), stored);
                    }
                    continue;
                }
                let mut old_a = (*old_a).clone();
                old_a.node_id = id;
                let mut new_a = (*new_a).clone();
                new_a.node_id = id;
                match self
                    .agent
                    .update_in_transaction(&txn, &old_a, &new_a, customer)
                {
                    Ok(written) => {
                        stored_agents.insert(written.row.key.clone(), written.row);
                    }
                    Err(e) => {
                        return Err(self.part_refusal(id, &existing_inner, e));
                    }
                }
            }

            // Process ExternalService diffs within the same transaction
            let mut old_external_services: HashMap<_, _> =
                old.external_services.iter().map(|a| (&a.key, a)).collect();
            let mut new_external_services: HashMap<_, _> =
                new.external_services.iter().map(|a| (&a.key, a)).collect();

            for to_remove in old_external_services
                .keys()
                .filter(|k| !new_external_services.contains_key(*k))
            {
                let mut key = id.to_be_bytes().to_vec();
                key.extend(to_remove.as_bytes());
                self.external_service.delete_with_transaction(&key, &txn)?;
            }
            old_external_services.retain(|&k, _| new_external_services.contains_key(k));

            for to_insert in new_external_services
                .values()
                .filter(|v| !old_external_services.contains_key(&v.key))
            {
                let mut to_insert: ExternalService = (*to_insert).clone();
                to_insert.node_id = id;
                self.external_service
                    .put_with_transaction(&to_insert, &txn)?;
            }
            new_external_services.retain(|&k, _| old_external_services.contains_key(k));

            let mut old_es_v: Vec<_> = old_external_services.values().collect();
            old_es_v.sort_unstable_by_key(|a| a.key.clone());
            let mut new_es_v: Vec<_> = new_external_services.values().collect();
            new_es_v.sort_unstable_by_key(|a| a.key.clone());
            for (old_es, new_es) in old_es_v
                .into_iter()
                .zip(new_es_v)
                .filter(|(o, n)| **o != **n)
            {
                let mut old_es = (*old_es).clone();
                old_es.node_id = id;
                let mut new_es = (*new_es).clone();
                new_es.node_id = id;
                self.external_service
                    .update_with_transaction(&old_es, &new_es, &txn)
                    .map_err(|e| self.part_refusal(id, &existing_inner, e))?;
            }

            self.write_engine_documents(&txn, id, new, documents)?;

            let after =
                self.sensor_host(&txn, id, new_inner.profile.as_ref(), &new_inner.agents)?;
            self.record_sensor_host(&txn, id, before.as_ref(), after.as_ref(), false)?;

            #[cfg(test)]
            self.run_before_commit_hook()?;

            // Commit all writes atomically
            txn.commit().context("failed to update node")?;
            {
                // Build the post-update Node from this committed attempt's snapshot.
                let final_name = new
                    .name
                    .clone()
                    .unwrap_or_else(|| existing_inner.name.clone());
                // Looked up without removal: the node lists its agent
                // keys as given, duplicates included, and a fresh read
                // returns the stored row once per listed key.
                let final_agents: Vec<Agent> = new
                    .agents
                    .iter()
                    .filter_map(|a| stored_agents.get(&a.key).cloned())
                    .collect();
                let final_external_services: Vec<ExternalService> = new
                    .external_services
                    .iter()
                    .map(|a| {
                        let mut a = a.clone();
                        a.node_id = id;
                        a
                    })
                    .collect();
                Ok(Node {
                    id,
                    host_address: existing_inner.host_address,
                    name: final_name,
                    name_draft: new.name_draft.clone(),
                    profile: new.profile.clone(),
                    profile_draft: new.profile_draft.clone(),
                    agents: final_agents,
                    external_services: final_external_services,
                    creation_time: existing_inner.creation_time,
                })
            }
        })
    }

    /// Returns `error`, met while an update of the node `id` wrote one of its
    /// agents or external services, or a conflict if it is a refusal and the
    /// node is no longer `read`, as the update read it before.
    ///
    /// The node and its parts are read one after the other. If somebody else
    /// changes them together in between, the refusal is that of the node. A
    /// commit would find the conflict; a refusal never gets there.
    fn part_refusal(&self, id: u32, read: &Inner, error: anyhow::Error) -> anyhow::Error {
        if !error.is::<EntryError>() {
            return error;
        }
        match self.node.get_by_id(id) {
            Ok(Some(now)) if now.value() == read.value() => error,
            Ok(_) => crate::util::conflict("the node changed while its parts were read"),
            Err(error) => error,
        }
    }

    /// Updates the status of an agent specified by `agent_key`, which belongs to the node whose
    /// hostname matches the given `hostname`.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - An error occurs while iterating over nodes.
    /// - No node exists with a profile matching the given `hostname`.
    /// - No agent exists with the given `agent_key`.
    /// - The database operation fails.
    pub fn update_agent_status_by_hostname(
        &mut self,
        hostname: &str,
        agent_key: &str,
        new_status: Status,
    ) -> Result<()> {
        let mut target_node = None;
        for result in self.iter(Direction::Forward, None) {
            let node = result.context("Failed to iterate over nodes")?;
            if node
                .profile
                .as_ref()
                .is_some_and(|p| p.hostname == hostname)
            {
                target_node = Some(node);
                break;
            }
        }
        let node =
            target_node.ok_or_else(|| anyhow::anyhow!("No node found for hostname: {hostname}"))?;

        #[cfg(test)]
        super::run_hook(super::HookPoint::EntryRead, self.node.raw().db());

        let updated = match node.agents.iter().find(|agent| agent.key == agent_key) {
            Some(agent) => self.agent.set_status(&agent.unique_key(), new_status)?,
            None => false,
        };
        if !updated {
            bail!("No agent found with key: {agent_key} for hostname: {hostname}");
        }
        Ok(())
    }
}

/// Refuses, for [`Table::update`], a change of the `config`, `draft` or
/// `kind` of an agent kept under one key when either side is
/// [`AgentKind::Unsupervised`].
fn refuse_engine_document_changes(old: &Update, new: &Update) -> Result<()> {
    for (old_agent, new_agent) in kept_agents(old, new) {
        if (old_agent.kind == AgentKind::Unsupervised || new_agent.kind == AgentKind::Unsupervised)
            && (old_agent.kind != new_agent.kind
                || old_agent.config != new_agent.config
                || old_agent.draft != new_agent.draft)
        {
            return Err(EngineDocumentError::RequiresEngineDocuments {
                agent_key: new_agent.key.clone(),
            }
            .into());
        }
    }
    Ok(())
}

/// Checks, for [`Table::update_with_engine_documents`], what `documents`
/// require of `old` and `new` and of themselves.
fn check_engine_documents(
    id: u32,
    old: &Update,
    new: &Update,
    documents: &[EngineDocumentWrite],
) -> Result<()> {
    for (old_agent, new_agent) in kept_agents(old, new) {
        if old_agent.kind != new_agent.kind
            && (old_agent.kind == AgentKind::Unsupervised
                || new_agent.kind == AgentKind::Unsupervised)
        {
            return Err(EngineDocumentError::KindChanged {
                agent_key: new_agent.key.clone(),
            }
            .into());
        }
    }

    let mut listed = HashSet::new();
    for document in documents {
        let agent_key = &document.agent_key;
        if !listed.insert(agent_key.as_str()) {
            return Err(EngineDocumentError::DuplicateAgentKey {
                agent_key: agent_key.clone(),
            }
            .into());
        }
        if !new
            .agents
            .iter()
            .any(|a| a.key == *agent_key && a.kind == AgentKind::Unsupervised)
        {
            return Err(EngineDocumentError::NotUnsupervisedAgent {
                node_id: id,
                agent_key: agent_key.clone(),
            }
            .into());
        }
        for refs in [&document.applied, &document.pending].into_iter().flatten() {
            let mut models = HashSet::new();
            let mut detector_ids = HashSet::new();
            for detector in &refs.detectors {
                if !detector_ids.insert(detector.id) {
                    return Err(EngineDocumentError::DuplicateDetectorId {
                        agent_key: agent_key.clone(),
                        detector_id: detector.id,
                    }
                    .into());
                }
                if !models.insert(detector.model.as_str()) {
                    return Err(EngineDocumentError::DuplicateModel {
                        agent_key: agent_key.clone(),
                        model: detector.model.clone(),
                    }
                    .into());
                }
            }
        }
    }

    for (old_agent, new_agent) in kept_agents(old, new) {
        if new_agent.kind != AgentKind::Unsupervised {
            continue;
        }
        let document = documents.iter().find(|d| d.agent_key == new_agent.key);
        if old_agent.draft != new_agent.draft && document.is_none_or(|d| d.pending.is_none()) {
            return Err(EngineDocumentError::DraftWithoutReferences {
                agent_key: new_agent.key.clone(),
            }
            .into());
        }
        if old_agent.config != new_agent.config && document.is_none_or(|d| d.applied.is_none()) {
            return Err(EngineDocumentError::ConfigWithoutReferences {
                agent_key: new_agent.key.clone(),
            }
            .into());
        }
    }
    Ok(())
}

/// Returns the agents kept under one key in `old` and `new`, as `(old, new)`
/// pairs.
fn kept_agents<'a>(
    old: &'a Update,
    new: &'a Update,
) -> impl Iterator<Item = (&'a Agent, &'a Agent)> + 'a {
    new.agents.iter().filter_map(|new_agent| {
        old.agents
            .iter()
            .find(|a| a.key == new_agent.key)
            .map(|old_agent| (old_agent, new_agent))
    })
}

/// Returns the hostname of a node whose profiles are `profile` and
/// `profile_draft` that its engine instances' agent lookup keys name: the
/// applied profile's, or the draft's when there is no applied profile.
/// Returns `None` if that profile is missing or its hostname is empty: no
/// engine instance can be installed on such a node, so no detector id mark is
/// kept for it.
///
/// A node with installed rows cannot change its hostname, so the hostname
/// stays the one its installed engine instances' data directories are on.
fn engine_hostname<'a>(
    profile: Option<&'a Profile>,
    profile_draft: Option<&'a Profile>,
) -> Option<&'a str> {
    profile
        .or(profile_draft)
        .map(|profile| profile.hostname.as_str())
        .filter(|hostname| !hostname.is_empty())
}

/// Returns the detectors of the slots `document` writes.
fn written_detectors(document: &EngineDocumentWrite) -> impl Iterator<Item = &EngineDetectorRef> {
    [&document.applied, &document.pending]
        .into_iter()
        .flatten()
        .flat_map(|refs| &refs.detectors)
}

pub struct TableIter<'d> {
    node: TI<'d, Inner>,
    agent: CrateTable<'d, Agent>,
    external_service: CrateTable<'d, ExternalService>,
}

impl Iterator for TableIter<'_> {
    type Item = Result<Node, anyhow::Error>;

    fn next(&mut self) -> Option<Self::Item> {
        self.node.next().map(|res| {
            res.and_then(|inner| {
                let mut agents = vec![];
                for aid in inner.agents {
                    if let Some(agent) = self.agent.get(inner.id, &aid)? {
                        agents.push(agent);
                    }
                }

                let mut external_services = vec![];
                for es_id in inner.external_services {
                    if let Some(external_service) = self.external_service.get(inner.id, &es_id)? {
                        external_services.push(external_service);
                    }
                }

                Ok(Node {
                    id: inner.id,
                    host_address: inner.host_address,
                    name: inner.name,
                    name_draft: inner.name_draft,
                    profile: inner.profile,
                    profile_draft: inner.profile_draft,
                    agents,
                    external_services,
                    creation_time: inner.creation_time,
                })
            })
        })
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Debug, Default)]
pub struct Profile {
    pub customer_id: u32,
    pub description: String,
    pub hostname: String,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Debug)]
pub(crate) struct Inner {
    pub id: u32,
    pub name: String,
    pub name_draft: Option<String>,
    pub profile: Option<Profile>,
    pub profile_draft: Option<Profile>,
    #[serde(with = "ts_nanoseconds_saturating")]
    pub creation_time: Timestamp,
    pub agents: Vec<String>,
    pub external_services: Vec<String>,
    pub host_address: Option<IpAddr>,
}

impl FromKeyValue for Inner {
    fn from_key_value(_key: &[u8], value: &[u8]) -> anyhow::Result<Self> {
        super::deserialize(value)
    }
}

impl Indexable for Inner {
    fn key(&self) -> Cow<'_, [u8]> {
        Cow::from(self.name.as_bytes())
    }

    fn index(&self) -> u32 {
        self.id
    }

    fn make_indexed_key(key: Cow<[u8]>, _index: u32) -> Cow<[u8]> {
        key
    }

    fn value(&self) -> Vec<u8> {
        super::serialize(self).expect("serializable")
    }

    fn set_index(&mut self, index: u32) {
        self.id = index;
    }
}

/// Functions for the `node` indexed map.
impl IndexedTable<'_, Inner> {
    pub(crate) fn raw(&self) -> &IndexedMap<'_> {
        &self.indexed_map
    }
}

struct InnerUpdate {
    pub name: Option<String>,
    pub name_draft: Option<String>,
    pub profile: Option<Profile>,
    pub profile_draft: Option<Profile>,
    pub agents: Vec<String>,
    pub external_services: Vec<String>,
}

impl From<Inner> for InnerUpdate {
    fn from(input: Inner) -> InnerUpdate {
        Self {
            name: Some(input.name),
            name_draft: input.name_draft,
            profile: input.profile,
            profile_draft: input.profile_draft,
            agents: input.agents,
            external_services: input.external_services,
        }
    }
}

impl IndexedMapUpdate for InnerUpdate {
    type Entry = Inner;

    fn key(&self) -> Option<Cow<'_, [u8]>> {
        self.name.as_deref().map(|n| Cow::Borrowed(n.as_bytes()))
    }

    fn apply(&self, mut value: Self::Entry) -> Result<Self::Entry, anyhow::Error> {
        if let Some(n) = self.name.as_deref() {
            n.clone_into(&mut value.name);
        }
        value.name_draft.clone_from(&self.name_draft);
        value.profile.clone_from(&self.profile);
        value.profile_draft.clone_from(&self.profile_draft);
        value.agents.clone_from(&self.agents);
        value.external_services.clone_from(&self.external_services);
        Ok(value)
    }

    fn verify(&self, value: &Self::Entry) -> bool {
        if let Some(n) = self.name.as_deref()
            && n != value.name
        {
            return false;
        }
        if self.name_draft != value.name_draft {
            return false;
        }
        if self.profile != value.profile {
            return false;
        }
        if self.profile_draft != value.profile_draft {
            return false;
        }
        if self.agents != value.agents {
            return false;
        }
        self.external_services == value.external_services
    }
}

#[cfg(test)]
mod test {
    #[test]
    fn references_written_alone_before_final_commit_are_rescanned() {
        use crate::{EngineDetectorRef, EngineDocumentRefs};

        let (_permit, store) = setup_store();
        store.node_map().put(&host_address_node("moved")).unwrap();
        let t = jiff::Timestamp::now();
        store.record_restore(t, t).unwrap();
        let confirmations = store.sensor_confirmations().unwrap();
        let sensor = confirmations.first().unwrap().sensor.clone();
        for c in confirmations {
            store
                .answer_sensor(&c.sensor, crate::SensorAnswer::Moved(None))
                .unwrap();
        }
        let refs = EngineDocumentRefs {
            detectors: vec![EngineDetectorRef {
                id: 1,
                model: "model".to_string(),
                sources: vec![sensor],
                endpoint_scope: None,
                indicator: None,
            }],
        };
        // The first transaction plans; the second has scanned all engine rows.
        crate::tables::txn::hook::before_next_commit(move |_| {
            crate::tables::txn::hook::before_next_commit(move |db| {
                let table = Table::open(db).unwrap();
                let update: Update =
                    create_node(999, "refs-only", None, None, None, vec![], vec![]).into();
                crate::tables::txn::write(db, |tx| {
                    table.write_engine_documents(
                        tx,
                        999,
                        &update,
                        &[EngineDocumentWrite {
                            agent_key: "engine".to_string(),
                            applied: Some(refs.clone()),
                            pending: Some(refs.clone()),
                        }],
                    )
                })
                .unwrap();
            });
        });
        store.release_confirmation_mode().unwrap();
        crate::tables::txn::hook::assert_ran();
        let table = store.node_map();
        assert!(table.agent.get(999, "engine").unwrap().is_none());
        let row = table
            .engine_instances
            .get(&ModelInstance {
                node_id: 999,
                agent_key: "engine".to_string(),
            })
            .unwrap()
            .unwrap();
        assert_eq!(row.applied.detectors, Vec::new());
        assert_eq!(row.pending.detectors, Vec::new());
    }

    #[test]
    fn iteration_reports_corrupt_associated_agent() {
        let (_permit, store) = setup_store();
        let kinds = [AgentKind::Sensor];
        let agents = create_agents(0, &kinds, &[None], &[None]);
        let node = create_node(0, "corrupt-agent", None, None, None, agents, vec![]);
        let table = store.node_map();
        let id = table.put(&node).unwrap();
        let mut key = id.to_be_bytes().to_vec();
        key.extend(node.agents[0].key.as_bytes());
        table.agent.map.put(&key, &[0; 3]).unwrap();
        let valid = create_node(0, "valid-node", None, None, None, vec![], vec![]);
        let valid_id = table.put(&valid).unwrap();
        let mut iter = table.iter(Direction::Forward, None);
        assert!(iter.next().unwrap().is_err());
        assert_eq!(iter.next().unwrap().unwrap().id, valid_id);
        assert!(iter.next().is_none());
        assert!(table.get_by_id(id).is_err());
    }

    #[test]
    fn iteration_reports_corrupt_associated_external_service() {
        let (_permit, store) = setup_store();
        let services = create_external_services(0, &[ExternalServiceKind::DataStore], &[None]);
        let node = create_node(0, "corrupt-service", None, None, None, vec![], services);
        let table = store.node_map();
        let id = table.put(&node).unwrap();
        let mut key = id.to_be_bytes().to_vec();
        key.extend(node.external_services[0].key.as_bytes());
        table.external_service.map.put(&key, &[0; 3]).unwrap();

        let valid = create_node(0, "valid-node", None, None, None, vec![], vec![]);
        let valid_id = table.put(&valid).unwrap();
        let mut iter = table.iter(Direction::Forward, None);
        assert!(iter.next().unwrap().is_err());
        assert_eq!(iter.next().unwrap().unwrap().id, valid_id);
        assert!(iter.next().is_none());
        assert!(table.get_by_id(id).is_err());
    }

    #[test]
    fn iteration_omits_missing_associated_records() {
        let (_permit, store) = setup_store();
        let agents = create_agents(
            0,
            &[AgentKind::Sensor, AgentKind::Unsupervised],
            &[None, None],
            &[None, None],
        );
        let services = create_external_services(
            0,
            &[
                ExternalServiceKind::DataStore,
                ExternalServiceKind::TiContainer,
            ],
            &[None, None],
        );
        let mut node = create_node(0, "missing-records", None, None, None, agents, services);
        let table = store.node_map();
        let id = table.put(&node).unwrap();
        let mut agent_key = id.to_be_bytes().to_vec();
        agent_key.extend(node.agents[0].key.as_bytes());
        table.agent.map.delete(&agent_key).unwrap();
        let mut service_key = id.to_be_bytes().to_vec();
        service_key.extend(node.external_services[0].key.as_bytes());
        table.external_service.map.delete(&service_key).unwrap();

        node.id = id;
        node.agents.remove(0);
        node.external_services.remove(0);
        for agent in &mut node.agents {
            agent.node_id = id;
        }
        for service in &mut node.external_services {
            service.node_id = id;
        }
        let mut iter = table.iter(Direction::Forward, None);
        assert_eq!(iter.next().unwrap().unwrap(), node);
        assert!(iter.next().is_none());
    }

    use std::{
        net::{IpAddr, SocketAddr},
        sync::Arc,
    };

    use num_traits::ToPrimitive;

    use super::*;
    use crate::test::{DbGuard, acquire_db_permit};
    use crate::{AgentKind, ExternalServiceKind, Lifecycle, Store};

    type PortNumber = u16;

    #[allow(clippy::struct_excessive_bools)]
    #[derive(Default, Debug, Clone, Serialize, Deserialize, PartialEq)]
    struct Piglet {
        pub data_store_ip: Option<IpAddr>,
        pub data_store_port: Option<PortNumber>,
        pub save_packets: bool,
        pub http: bool,
        pub office: bool,
        pub exe: bool,
        pub pdf: bool,
        pub vbs: bool,
        pub txt: bool,
        pub smtp_eml: bool,
        pub ftp: bool,
    }

    #[derive(Default, Debug, Clone, Serialize, Deserialize, PartialEq)]
    struct Hog {
        pub data_store_ip: Option<IpAddr>,
        pub data_store_port: Option<PortNumber>,
        pub protocols: Option<Vec<String>>,

        pub sensors: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
    struct DataStore {
        pub data_store_addr: SocketAddr,
        pub ack_transmission: u16,
    }

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
    struct TiContainer {
        pub ti_container_graphql_addr: SocketAddr,
    }

    fn setup_store() -> (DbGuard<'static>, Arc<Store>) {
        let permit = acquire_db_permit();
        let db_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::new(db_dir.path(), backup_dir.path(), None).unwrap());
        (permit, store)
    }

    fn create_node(
        id: u32,
        name: &str,
        name_draft: Option<&str>,
        profile: Option<Profile>,
        profile_draft: Option<Profile>,
        agents: Vec<Agent>,
        external_services: Vec<ExternalService>,
    ) -> Node {
        let creation_time = jiff::Timestamp::now();
        Node {
            id,
            host_address: None,
            name: name.to_string(),
            name_draft: name_draft.map(ToString::to_string),
            profile,
            profile_draft,
            agents,
            external_services,
            creation_time,
        }
    }

    fn create_agents(
        node_id: u32,
        kinds: &[AgentKind],
        configs: &[Option<Config>],
        drafts: &[Option<Config>],
    ) -> Vec<Agent> {
        kinds
            .iter()
            .zip(configs)
            .zip(drafts)
            .map(|((kind, config), draft)| Agent {
                node_id,
                key: kind.to_u32().unwrap().to_string(),
                kind: *kind,
                status: Status::Enabled,
                config: config.clone(),
                draft: draft.clone(),
                installed_version: None,
                installed_commit: None,
                lifecycle: Lifecycle::NotInstalled,
                bound_addrs: Vec::new(),
                instance: None,
                run_as_root: false,
                run_as_root_draft: None,
                privilege_profile: None,
            })
            .collect()
    }

    fn create_external_services(
        node_id: u32,
        kinds: &[ExternalServiceKind],
        drafts: &[Option<Config>],
    ) -> Vec<ExternalService> {
        kinds
            .iter()
            .zip(drafts)
            .map(|(kind, draft)| ExternalService {
                node_id,
                key: kind.to_u32().unwrap().to_string(),
                kind: *kind,
                status: Status::Enabled,
                draft: draft.clone(),
                installed_version: None,
                installed_commit: None,
                lifecycle: Lifecycle::NotInstalled,
                bound_addrs: Vec::new(),
                instance: None,
                applied_config_digest: None,
                applied_listen_port: None,
            })
            .collect()
    }

    fn create_agent_configs(kinds: &[AgentKind]) -> Vec<Option<Config>> {
        let ip = "127.0.0.1".parse::<IpAddr>().unwrap();
        let data_store_port = 1234;

        kinds
            .iter()
            .map(|kind| match kind {
                AgentKind::SemiSupervised => {
                    let config = Hog {
                        data_store_ip: Some(ip),
                        data_store_port: Some(data_store_port),
                        ..Default::default()
                    };
                    // Completed, as every write of a Hog `config` stores it.
                    let document = crate::complete_engine_document(
                        AgentKind::SemiSupervised,
                        &toml::to_string(&config).unwrap(),
                        &|_| None,
                        &|_| None,
                        crate::CompletionMode::Apply,
                    )
                    .unwrap();
                    Some(document.try_into().unwrap())
                }
                AgentKind::Sensor => {
                    let config = Piglet {
                        data_store_ip: Some(ip),
                        data_store_port: Some(data_store_port),
                        ..Default::default()
                    };
                    Some(toml::to_string(&config).unwrap().try_into().unwrap())
                }
                AgentKind::TimeSeriesGenerator
                | AgentKind::Unsupervised
                | AgentKind::LogCollector => Some(String::new().try_into().unwrap()),
            })
            .collect()
    }

    fn create_external_service_configs(kinds: &[ExternalServiceKind]) -> Vec<Option<Config>> {
        let ip = "127.0.0.1".parse::<IpAddr>().unwrap();
        let data_store_port = 1234;
        let ti_container_port = 4567;

        kinds
            .iter()
            .map(|kind| match kind {
                ExternalServiceKind::DataStore => {
                    let config = DataStore {
                        data_store_addr: SocketAddr::new(ip, data_store_port),
                        ack_transmission: 1000,
                    };
                    Some(toml::to_string(&config).unwrap().try_into().unwrap())
                }
                ExternalServiceKind::TiContainer => {
                    let config = TiContainer {
                        ti_container_graphql_addr: SocketAddr::new(ip, ti_container_port),
                    };
                    Some(toml::to_string(&config).unwrap().try_into().unwrap())
                }
                ExternalServiceKind::Siro => {
                    Some("listen_port = 9000".to_string().try_into().unwrap())
                }
                ExternalServiceKind::Flared => {
                    Some("listen_port = 9001".to_string().try_into().unwrap())
                }
                ExternalServiceKind::Arc => {
                    Some("listen_port = 9002".to_string().try_into().unwrap())
                }
            })
            .collect()
    }

    const FIXTURE_AGENT_CONFIG: &str = "enabled = true";
    const FIXTURE_AGENT_DRAFT: &str = "enabled = false";
    const FIXTURE_EXTERNAL_SERVICE_DRAFT: &str = "port = 8080";

    fn host_address_node(name: &str) -> Node {
        create_node(
            0,
            name,
            Some("draft name"),
            Some(Profile {
                customer_id: 1,
                description: "applied profile".to_string(),
                hostname: format!("{name}.example.com"),
            }),
            Some(Profile {
                customer_id: 1,
                description: "draft profile".to_string(),
                hostname: format!("draft.{name}.example.com"),
            }),
            create_agents(0, &[AgentKind::Sensor], &[None], &[None]),
            create_external_services(0, &[ExternalServiceKind::DataStore], &[None]),
        )
    }

    fn stored_node(table: &Table<'_>, id: u32) -> Node {
        let (node, invalid_agents, invalid_services) = table.get_by_id(id).unwrap().unwrap();
        assert_eq!(invalid_agents, Vec::<String>::new());
        assert_eq!(invalid_services, Vec::<String>::new());
        node
    }

    #[test]
    fn host_address_round_trips() {
        let (_permit, store) = setup_store();
        let table = store.node_map();
        let addresses = [
            Some("192.0.2.1".parse().unwrap()),
            Some("2001:db8::1".parse().unwrap()),
            None,
        ];
        let mut expected = Vec::new();
        for (i, address) in addresses.into_iter().enumerate() {
            let mut node = host_address_node(&format!("host-{i}"));
            node.host_address = address;
            let id = table.put(&node).unwrap();
            let stored = stored_node(&table, id);
            assert_eq!(stored.host_address, address);
            expected.push(stored);
        }
        let iterated = table
            .iter(Direction::Forward, None)
            .collect::<Result<Vec<_>>>()
            .unwrap();
        assert_eq!(iterated, expected);
        let prefixed = table
            .prefix_iter(Direction::Forward, None, b"host-")
            .collect::<Result<Vec<_>>>()
            .unwrap();
        assert_eq!(prefixed, expected);
    }

    #[test]
    fn host_address_compare_and_swap() {
        let (_permit, store) = setup_store();
        let table = store.node_map();
        let id = table.put(&host_address_node("host")).unwrap();
        let mut expected = stored_node(&table, id);
        let v4 = Some("192.0.2.1".parse().unwrap());
        let v6 = Some("2001:db8::1".parse().unwrap());

        for (old, new) in [(None, v4), (v4, v6), (v6, v6), (v6, None), (None, None)] {
            table.update_host_address(id, old, new).unwrap();
            expected.host_address = new;
            assert_eq!(stored_node(&table, id), expected);
        }

        // Both directions of stale optional values, and a different Some.
        for (current, old) in [(None, v4), (v4, None), (v4, v6)] {
            table
                .update_host_address(id, expected.host_address, current)
                .unwrap();
            expected.host_address = current;
            let error = table.update_host_address(id, old, v6).unwrap_err();
            assert_eq!(
                error.downcast_ref::<crate::HostAddressConflict>(),
                Some(&HostAddressConflict { current })
            );
            assert_eq!(stored_node(&table, id), expected);
        }
        let error = table.update_host_address(u32::MAX, None, v4).unwrap_err();
        assert!(error.downcast_ref::<HostAddressConflict>().is_none());
        assert_eq!(stored_node(&table, id), expected);
    }

    #[test]
    fn host_address_setter_leaves_validation_to_callers() {
        let (_permit, store) = setup_store();
        let table = store.node_map();
        let id = table.put(&host_address_node("host")).unwrap();
        let mut current = None;
        for address in ["0.0.0.0", "127.0.0.1", "224.0.0.1", "::ffff:192.0.2.1"] {
            let new = Some(address.parse().unwrap());
            table.update_host_address(id, current, new).unwrap();
            assert_eq!(stored_node(&table, id).host_address, new);
            current = new;
        }
    }

    #[test]
    fn host_address_survives_node_edit_and_apply() {
        let (_permit, store) = setup_store();
        let mut table = store.node_map();
        for with_documents in [false, true] {
            let id = table
                .put(&host_address_node(&format!("host-{with_documents}")))
                .unwrap();
            let address = Some("2001:db8::42".parse().unwrap());
            let mut node = stored_node(&table, id);
            // Update values can be derived from a stale node without the address.
            table.update_host_address(id, None, address).unwrap();
            for apply in [false, true] {
                let old = node.clone().into();
                if apply {
                    node.name = node.name_draft.take().unwrap();
                    node.profile = node.profile_draft.take();
                } else {
                    node.name_draft = Some(format!("edited-{with_documents}"));
                    node.profile.as_mut().unwrap().description = "edited profile".to_string();
                    node.profile_draft.as_mut().unwrap().description = "edited draft".to_string();
                    node.agents.first_mut().unwrap().draft = Some(Config::default());
                    node.external_services.first_mut().unwrap().draft = Some(Config::default());
                }
                // An arbitrary different value is also discarded by Node -> Update.
                node.host_address = Some("192.0.2.99".parse().unwrap());
                let new = node.clone().into();
                let returned = if with_documents {
                    table.update_with_engine_documents(id, &old, &new, &[])
                } else {
                    table.update(id, &old, &new)
                }
                .unwrap();
                node.host_address = address;
                assert_eq!(returned, node);
                assert_eq!(stored_node(&table, id), node);
            }
        }
    }

    #[test]
    fn host_address_survives_engine_document_write() {
        let (_permit, store) = setup_store();
        let mut table = store.node_map();
        let mut node = host_address_node("engine-host");
        node.agents = create_agents(0, &[AgentKind::Unsupervised], &[None], &[None]);
        let id = table.put(&node).unwrap();
        let mut node = stored_node(&table, id);
        let address = Some("192.0.2.42".parse().unwrap());
        table.update_host_address(id, None, address).unwrap();
        let old = node.clone().into();
        let agent = node.agents.first_mut().unwrap();
        agent.draft = Some(Config::try_from("revision = 1".to_string()).unwrap());
        let documents = [EngineDocumentWrite {
            agent_key: agent.key.clone(),
            applied: None,
            pending: Some(crate::EngineDocumentRefs::default()),
        }];
        let returned = table
            .update_with_engine_documents(id, &old, &node.clone().into(), &documents)
            .unwrap();
        node.host_address = address;
        assert_eq!(returned, node);
        assert_eq!(stored_node(&table, id), node);
    }

    #[test]
    fn host_address_is_removed_with_node() {
        let (_permit, store) = setup_store();
        let table = store.node_map();
        let mut node = host_address_node("host");
        node.host_address = Some("192.0.2.42".parse().unwrap());
        let id = table.put(&node).unwrap();
        table.remove(id).unwrap();
        assert!(table.get_by_id(id).unwrap().is_none());
        assert!(table.iter(Direction::Forward, None).next().is_none());
        assert!(
            table
                .update_host_address(id, node.host_address, None)
                .unwrap_err()
                .downcast_ref::<HostAddressConflict>()
                .is_none()
        );
        for address in [None, Some("2001:db8::42".parse().unwrap())] {
            node.host_address = address;
            let new_id = table.put(&node).unwrap();
            assert_eq!(stored_node(&table, new_id).host_address, address);
            table.remove(new_id).unwrap();
        }
    }

    #[test]
    fn racing_host_address_setters_have_one_winner() {
        use std::{cell::Cell, sync::Barrier, thread};

        let (_permit, store) = setup_store();
        let table = store.node_map();
        for old in [None, Some("192.0.2.1".parse().unwrap())] {
            let mut node = host_address_node(&format!("host-{old:?}"));
            node.host_address = old;
            let id = table.put(&node).unwrap();
            let before = stored_node(&table, id);
            let barrier = Barrier::new(2);
            let addresses = [
                Some("192.0.2.2".parse().unwrap()),
                Some("2001:db8::2".parse().unwrap()),
            ];
            let results = thread::scope(|scope| {
                let writers = addresses.map(|new| {
                    let store = &store;
                    let barrier = &barrier;
                    scope.spawn(move || {
                        let fired = Cell::new(false);
                        let mut table = store.node_map();
                        table.set_before_commit_hook(Some(Box::new(|| {
                            if !fired.replace(true) {
                                barrier.wait();
                            }
                            Ok(())
                        })));
                        table.update_host_address(id, old, new)
                    })
                });
                writers.map(|writer| writer.join().unwrap())
            });
            assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
            let winner = results.iter().position(Result::is_ok).unwrap();
            let mut expected = before;
            expected.host_address = addresses.get(winner).copied().unwrap();
            assert_eq!(stored_node(&table, id), expected);
            let error = results.into_iter().find_map(Result::err).unwrap();
            assert_eq!(
                error.downcast_ref::<HostAddressConflict>(),
                Some(&HostAddressConflict {
                    current: expected.host_address
                })
            );
        }
    }

    #[test]
    fn racing_host_address_and_node_edits_keep_both_changes() {
        use std::{cell::Cell, sync::mpsc, thread};

        let (_permit, store) = setup_store();
        for with_documents in [false, true] {
            for pause_setter in [false, true] {
                let mut table = store.node_map();
                let id = table
                    .put(&host_address_node(&format!(
                        "host-{with_documents}-{pause_setter}"
                    )))
                    .unwrap();
                let before = stored_node(&table, id);
                let mut expected = before.clone();
                expected.name.push_str("-renamed");
                expected.profile = expected.profile_draft.take();
                expected.agents.first_mut().unwrap().draft = Some(Config::default());
                expected.external_services.first_mut().unwrap().draft = Some(Config::default());
                let address = Some("192.0.2.42".parse().unwrap());
                let old = before.into();
                let new = expected.clone().into();
                let write = |table: &mut Table<'_>, setter| {
                    if setter {
                        table.update_host_address(id, None, address).map(|()| None)
                    } else if with_documents {
                        table
                            .update_with_engine_documents(id, &old, &new, &[])
                            .map(Some)
                    } else {
                        table.update(id, &old, &new).map(Some)
                    }
                };
                let (ready_tx, ready_rx) = mpsc::channel();
                let (resume_tx, resume_rx) = mpsc::channel();
                let (first, second) = thread::scope(|scope| {
                    let store = &store;
                    let write = &write;
                    let paused = scope.spawn(move || {
                        let fired = Cell::new(false);
                        let mut table = store.node_map();
                        table.set_before_commit_hook(Some(Box::new(|| {
                            if !fired.replace(true) {
                                ready_tx.send(())?;
                                resume_rx.recv()?;
                            }
                            Ok(())
                        })));
                        write(&mut table, pause_setter)
                    });
                    ready_rx.recv().unwrap();
                    let second = write(&mut table, !pause_setter);
                    resume_tx.send(()).unwrap();
                    (paused.join().unwrap(), second)
                });
                let first = first.unwrap();
                let second = second.unwrap();
                let returned = if pause_setter {
                    assert!(first.is_none());
                    second.unwrap()
                } else {
                    assert!(second.is_none());
                    first.unwrap()
                };
                // A retried edit returns the address committed by the setter;
                // an edit committed first returns the address it observed.
                expected.host_address = if pause_setter { None } else { address };
                assert_eq!(returned, expected);
                expected.host_address = address;
                assert_eq!(stored_node(&table, id), expected);
            }
        }
    }

    /// Builds a deterministic public `Node` for the serde baseline test.
    fn deterministic_node() -> Node {
        let creation_time = "2000-02-29T12:34:56.123456789Z"
            .parse::<jiff::Timestamp>()
            .expect("valid RFC3339 timestamp");
        Node {
            id: 42,
            host_address: Some("192.0.2.42".parse().unwrap()),
            name: "fixture-node".to_string(),
            name_draft: Some("fixture-draft".to_string()),
            profile: Some(Profile {
                customer_id: 7,
                description: "fixture profile".to_string(),
                hostname: "fixture.example.com".to_string(),
            }),
            profile_draft: Some(Profile {
                customer_id: 8,
                description: "fixture profile draft".to_string(),
                hostname: "draft.fixture.example.com".to_string(),
            }),
            agents: vec![
                Agent::new(
                    42,
                    "1".to_string(),
                    AgentKind::Unsupervised,
                    Status::Enabled,
                    Some(FIXTURE_AGENT_CONFIG.to_string()),
                    None,
                )
                .expect("valid agent config"),
                Agent::new(
                    42,
                    "3".to_string(),
                    AgentKind::SemiSupervised,
                    Status::Enabled,
                    None,
                    Some(FIXTURE_AGENT_DRAFT.to_string()),
                )
                .expect("valid agent draft"),
            ],
            external_services: vec![
                ExternalService::new(
                    42,
                    "0".to_string(),
                    ExternalServiceKind::DataStore,
                    Status::Enabled,
                    None,
                )
                .expect("valid external service"),
                ExternalService::new(
                    42,
                    "1".to_string(),
                    ExternalServiceKind::TiContainer,
                    Status::Enabled,
                    Some(FIXTURE_EXTERNAL_SERVICE_DRAFT.to_string()),
                )
                .expect("valid external service draft"),
            ],
            creation_time,
        }
    }

    /// Builds a deterministic `Inner` for the literal-byte contract test.
    fn deterministic_node_inner() -> Inner {
        let creation_time = "2000-02-29T12:34:56.123456789Z"
            .parse::<jiff::Timestamp>()
            .expect("valid RFC3339 timestamp");
        Inner {
            host_address: Some("192.0.2.42".parse().unwrap()),
            id: 42,
            name: "fixture-node".to_string(),
            name_draft: Some("fixture-draft".to_string()),
            profile: Some(Profile {
                customer_id: 7,
                description: "fixture profile".to_string(),
                hostname: "fixture.example.com".to_string(),
            }),
            profile_draft: Some(Profile {
                customer_id: 8,
                description: "fixture profile draft".to_string(),
                hostname: "draft.fixture.example.com".to_string(),
            }),
            creation_time,
            agents: vec!["1".to_string(), "3".to_string()],
            external_services: vec!["0".to_string(), "1".to_string()],
        }
    }

    /// Locks the on-disk bincode byte contract for the persisted `Inner` record.
    ///
    /// Expected bytes come from the committed literal fixture (not from the
    /// production serializer inside this test). `creation_time` is pinned to
    /// `2000-02-29T12:34:56.123456789Z` so the encoding stays deterministic.
    #[test]
    fn node_inner_literal_bytes_contract() -> Result<()> {
        const FIXTURE_BYTES: &[u8] =
            include_bytes!("../../tests/fixtures/node_inner_literal_v0_62.bin");

        let decoded = Inner::from_key_value(b"fixture-node", FIXTURE_BYTES)?;
        let expected = deterministic_node_inner();
        assert_eq!(decoded, expected);

        let serialized = Indexable::value(&expected);
        assert_eq!(serialized.as_slice(), FIXTURE_BYTES);

        Ok(())
    }

    /// Locks the public `Node` serde contract separately from the persisted
    /// `Inner` record.
    ///
    /// Expected JSON comes from the committed literal fixture (not from the
    /// production serializer inside this test). `creation_time` is pinned to
    /// `2000-02-29T12:34:56.123456789Z` so the encoding stays deterministic.
    #[test]
    fn node_public_serde_baseline() -> Result<()> {
        const FIXTURE_JSON: &str = include_str!("../../tests/fixtures/node_public_serde.json");

        let expected = deterministic_node();
        let decoded: Node = serde_json::from_str(FIXTURE_JSON)?;
        assert_eq!(decoded, expected);

        let serialized = serde_json::to_string(&expected)?;
        assert_eq!(serialized, FIXTURE_JSON);

        Ok(())
    }

    #[test]
    fn node_creation() {
        let agent_kinds = vec![
            AgentKind::Unsupervised,
            AgentKind::Sensor,
            AgentKind::SemiSupervised,
            AgentKind::TimeSeriesGenerator,
        ];
        let agent_configs1 = create_agent_configs(&agent_kinds);
        let agent_configs2 = vec![None, None, None, None];
        let profile = Profile::default();
        let agents = create_agents(1, &agent_kinds, &agent_configs1, &agent_configs2);

        let external_service_kinds = vec![
            ExternalServiceKind::DataStore,
            ExternalServiceKind::TiContainer,
        ];
        let external_service_config = create_external_service_configs(&external_service_kinds);
        let external_services =
            create_external_services(1, &external_service_kinds, &external_service_config);

        let node = create_node(
            1,
            "test",
            None,
            Some(profile),
            None,
            agents,
            external_services,
        );
        assert_eq!(
            node.agents.into_iter().map(|a| a.key).collect::<Vec<_>>(),
            agent_kinds
                .into_iter()
                .map(|k| k.to_u32().unwrap().to_string())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            node.external_services
                .into_iter()
                .map(|a| a.key)
                .collect::<Vec<_>>(),
            external_service_kinds
                .into_iter()
                .map(|k| k.to_u32().unwrap().to_string())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn put_and_get() {
        let (_permit, store) = setup_store();

        let agent_kinds = vec![
            AgentKind::Unsupervised,
            AgentKind::Sensor,
            AgentKind::SemiSupervised,
        ];
        let agent_configs1: Vec<_> = create_agent_configs(&agent_kinds);
        let agent_configs2 = vec![None, None, None];
        let profile = Profile::default();
        let agents = create_agents(456, &agent_kinds, &agent_configs1, &agent_configs2);

        let external_service_kinds = vec![
            ExternalServiceKind::DataStore,
            ExternalServiceKind::TiContainer,
        ];
        let external_service_config = create_external_service_configs(&external_service_kinds);
        let external_services =
            create_external_services(456, &external_service_kinds, &external_service_config);

        let mut node = create_node(
            123,
            "test",
            None,
            Some(profile),
            None,
            agents,
            external_services,
        );
        let node_table = store.node_map();
        assert_eq!(node_table.count().unwrap(), 0);
        let res = node_table.put(&node);
        assert!(res.is_ok());

        // update node id to the actual id in database.
        node.id = res.unwrap();
        node.agents.iter_mut().for_each(|a| a.node_id = node.id);
        node.external_services
            .iter_mut()
            .for_each(|a| a.node_id = node.id);

        let res = node_table.get_by_id(node.id).unwrap();
        assert!(res.is_some());

        let (returned, invalid_agents, invalid_external_services) = res.unwrap();
        assert_eq!(invalid_agents, Vec::<String>::new());
        assert_eq!(invalid_external_services, Vec::<String>::new());
        assert_eq!(returned, node);
    }

    /// `NodeTable` writes its own `Iterable` implementation over an
    /// `IndexedTable<Inner>`, so it is the one iteration route that is neither
    /// the blanket `Table` implementation nor a table-specific inherent
    /// iterator, and it composes each `Node` from three column families. Its
    /// inherent `iter` shadows the trait method under method syntax, so that
    /// half is called through UFCS to keep the trait route the thing under
    /// test.
    #[test]
    fn generic_iteration_yields_every_stored_node() {
        let (_permit, store) = setup_store();

        let agent_kinds = vec![AgentKind::Sensor];
        let agent_configs = create_agent_configs(&agent_kinds);
        let external_service_kinds = vec![ExternalServiceKind::DataStore];
        let external_service_configs = create_external_service_configs(&external_service_kinds);

        let node_table = store.node_map();
        let mut names = vec![];
        for name in ["node-a", "node-b"] {
            // Two nodes cannot share a hostname, so each carries its own.
            let profile = Profile {
                hostname: format!("{name}.example.com"),
                ..Profile::default()
            };
            let node = create_node(
                0,
                name,
                None,
                Some(profile),
                None,
                create_agents(0, &agent_kinds, &agent_configs, &[None]),
                create_external_services(0, &external_service_kinds, &external_service_configs),
            );
            node_table.put(&node).unwrap();
            names.push(name.to_string());
        }

        for iterated in [
            Iterable::iter(&node_table, Direction::Forward, None)
                .collect::<Result<Vec<_>>>()
                .unwrap(),
            node_table
                .prefix_iter(Direction::Forward, None, b"")
                .collect::<Result<Vec<_>>>()
                .unwrap(),
        ] {
            let mut read: Vec<_> = iterated
                .iter()
                .map(|node| node.name.clone())
                .collect::<Vec<_>>();
            read.sort_unstable();
            assert_eq!(read, names);
            // The agent and the external service come from their own column
            // families, so an empty one would mean the composition was skipped.
            for node in &iterated {
                assert_eq!(node.agents.len(), 1);
                assert_eq!(node.external_services.len(), 1);
            }
        }
    }

    #[test]
    fn remove() {
        let (_permit, store) = setup_store();

        let agent_kinds = vec![
            AgentKind::Unsupervised,
            AgentKind::Sensor,
            AgentKind::SemiSupervised,
        ];
        let agent_configs1: Vec<_> = create_agent_configs(&agent_kinds);
        let agent_configs2 = vec![None, None, None];
        let profile = Profile::default();
        let agents = create_agents(1, &agent_kinds, &agent_configs1, &agent_configs2);

        let external_service_kinds = vec![
            ExternalServiceKind::DataStore,
            ExternalServiceKind::TiContainer,
        ];
        let external_service_config = create_external_service_configs(&external_service_kinds);
        let external_services =
            create_external_services(1, &external_service_kinds, &external_service_config);

        let mut node = create_node(
            1,
            "test",
            None,
            None,
            Some(profile),
            agents,
            external_services,
        );

        let node_table = store.node_map();
        assert_eq!(node_table.count().unwrap(), 0);
        assert_eq!(store.agents_map().iter(Direction::Forward, None).count(), 0);
        assert_eq!(
            store
                .external_service_map()
                .iter(Direction::Forward, None)
                .count(),
            0
        );
        let res = node_table.put(&node);
        assert!(res.is_ok());

        // update node id to the actual id in database.
        node.id = res.unwrap();
        node.agents.iter_mut().for_each(|a| a.node_id = node.id);
        node.external_services
            .iter_mut()
            .for_each(|a| a.node_id = node.id);

        assert_eq!(node_table.count().unwrap(), 1);
        assert_eq!(store.agents_map().iter(Direction::Forward, None).count(), 3);
        assert_eq!(
            store
                .external_service_map()
                .iter(Direction::Forward, None)
                .count(),
            2
        );

        assert!(node_table.remove(node.id).is_ok());
        let res = node_table.get_by_id(node.id).unwrap();
        assert!(res.is_none());

        assert_eq!(store.agents_map().iter(Direction::Forward, None).count(), 0);
        assert_eq!(
            store
                .external_service_map()
                .iter(Direction::Forward, None)
                .count(),
            0
        );
    }

    #[test]
    fn update() {
        let (_permit, store) = setup_store();

        let agent_kinds = vec![
            AgentKind::Unsupervised,
            AgentKind::Sensor,
            AgentKind::SemiSupervised,
        ];
        let agent_configs1: Vec<_> = create_agent_configs(&agent_kinds);
        let agent_configs2 = vec![None, None, None];
        let profile = Profile::default();
        let agents = create_agents(123, &agent_kinds, &agent_configs1, &agent_configs2);

        let external_service_kinds = vec![
            ExternalServiceKind::DataStore,
            ExternalServiceKind::TiContainer,
        ];
        let external_service_config = create_external_service_configs(&external_service_kinds);
        let external_services =
            create_external_services(123, &external_service_kinds, &external_service_config);

        let mut node = create_node(
            456,
            "test",
            None,
            None,
            Some(profile.clone()),
            agents.clone(),
            external_services.clone(),
        );
        let mut node_table = store.node_map();

        let res = node_table.put(&node);
        assert!(res.is_ok());

        // update node id to the actual id in database.
        node.id = res.unwrap();
        node.agents.iter_mut().for_each(|a| a.node_id = node.id);
        node.external_services
            .iter_mut()
            .for_each(|a| a.node_id = node.id);

        let id = node.id;

        let update = Update {
            name: Some("test".to_string()),
            name_draft: Some("update".to_string()),
            profile: Some(profile.clone()),
            profile_draft: Some(profile.clone()),
            agents: agents[1..].to_vec(),
            external_services: external_services[1..].to_vec(),
        };
        let old = node.clone().into();

        let returned = node_table.update(id, &old, &update).unwrap();

        let updated = node_table.get_by_id(id).unwrap();
        assert!(updated.is_some());
        let (updated, invalid_agents, invalid_external_services) = updated.unwrap();

        assert_eq!(invalid_agents, Vec::<String>::new());
        assert_eq!(invalid_external_services, Vec::<String>::new());

        node.name_draft = Some("update".to_string());
        node.profile = Some(profile.clone());
        node.profile_draft = Some(profile.clone());
        node.agents = node.agents.into_iter().skip(1).collect();
        node.external_services = node.external_services.into_iter().skip(1).collect();

        assert_eq!(updated, node);
        assert_eq!(returned, node);
    }

    #[test]
    fn update_agents_drafts_only() {
        let (_permit, store) = setup_store();

        let agent_kinds = vec![AgentKind::Unsupervised, AgentKind::SemiSupervised];
        let agent_configs1: Vec<_> = create_agent_configs(&agent_kinds);
        let agent_configs2 = vec![None, None, None];
        let profile = Profile::default();
        let agents = create_agents(123, &agent_kinds, &agent_configs1, &agent_configs2);

        let external_service_kinds = vec![
            ExternalServiceKind::DataStore,
            ExternalServiceKind::TiContainer,
        ];
        let external_service_config = create_external_service_configs(&external_service_kinds);
        let external_services =
            create_external_services(123, &external_service_kinds, &external_service_config);

        let mut node = create_node(
            456,
            "test",
            None,
            None,
            Some(profile.clone()),
            agents.clone(),
            external_services.clone(),
        );

        let mut node_table = store.node_map();

        let res = node_table.put(&node);
        assert!(res.is_ok());

        // update node id to the actual id in database.
        node.id = res.unwrap();
        node.agents.iter_mut().for_each(|a| a.node_id = node.id);
        node.external_services
            .iter_mut()
            .for_each(|a| a.node_id = node.id);

        let id = node.id;

        let old = node.clone().into();
        let mut update = node.clone();
        let mut update_agents: Vec<_> = update
            .agents
            .into_iter()
            .skip(1) // remove Reconverge
            .map(|mut a| {
                // update draft of Hog
                a.draft = Some("my_key=10".to_string().try_into().unwrap());
                a
            })
            .collect();
        update_agents.extend(create_agents(
            id,
            &[AgentKind::Sensor],
            &[Some(
                toml::to_string(&Piglet::default())
                    .unwrap()
                    .try_into()
                    .unwrap(),
            )],
            &[Some("my_key=10".to_string().try_into().unwrap())],
        )); // Add Piglet
        update.agents = update_agents;

        let update = update.into();
        assert!(node_table.update(id, &old, &update).is_ok());

        let updated = node_table.get_by_id(id).unwrap();
        assert!(updated.is_some());
        let (updated, invalid_agents, invalid_external_services) = updated.unwrap();
        assert_eq!(invalid_agents, Vec::<String>::new());
        assert_eq!(invalid_external_services, Vec::<String>::new());

        assert_eq!(updated.agents, update.agents);
    }

    #[test]
    fn update_agent_status_by_hostname() {
        let (_permit, store) = setup_store();
        let kinds = vec![AgentKind::Sensor, AgentKind::SemiSupervised];
        let configs: Vec<_> = create_agent_configs(&kinds);

        let profile = Profile {
            hostname: "test-hostname".to_string(),
            ..Default::default()
        };

        let agents = create_agents(456, &kinds, &configs, &configs);

        let mut node = create_node(
            456,
            "test",
            Some("test"),
            Some(profile.clone()),
            Some(profile.clone()),
            agents.clone(),
            vec![],
        );

        let mut node_table = store.node_map();

        let res = node_table.put(&node);
        assert!(res.is_ok());

        node.id = res.unwrap();
        node.agents.iter_mut().for_each(|a| a.node_id = node.id);

        let id = node.id;

        assert!(
            node_table
                .update_agent_status_by_hostname(
                    "test-hostname",
                    "3", // The agent key of `AgentKind::SemiSupervised` was set to "3" in `create_agents`.
                    Status::Disabled
                )
                .is_ok()
        );

        let updated = node_table.get_by_id(id).unwrap();
        assert!(updated.is_some());
        let (updated, invalid, _) = updated.unwrap();
        assert_eq!(invalid, Vec::<String>::new());

        // Check that the status of the `AgentKind::Sensor` agent was not updated.
        assert_eq!(updated.agents[0].status, Status::Enabled);

        // Check that the status of the `AgentKind::SemiSupervised` agent was updated.
        assert_eq!(updated.agents[1].status, Status::Disabled);
    }

    /// Writing a status must not disturb the install state stored beside it, and
    /// the read that returns the new status must return the lifecycle with it.
    ///
    /// `update_agent_status_by_hostname` is the crate's only status-only write
    /// path, so it is the one place where a record rebuilt from a status instead
    /// of read back whole would silently reset the four install fields.
    #[test]
    fn update_agent_status_by_hostname_preserves_install_state() {
        let (_permit, store) = setup_store();
        let kinds = vec![AgentKind::Sensor, AgentKind::SemiSupervised];
        let configs: Vec<_> = create_agent_configs(&kinds);

        let profile = Profile {
            hostname: "test-hostname".to_string(),
            ..Default::default()
        };

        let mut agents = create_agents(456, &kinds, &configs, &configs);
        let target = agents.get_mut(1).expect("two agents");
        target.installed_version = Some("1.2.3".to_string());
        target.installed_commit = Some("deadbeef".to_string());
        target.lifecycle = Lifecycle::Running;
        target.bound_addrs = vec![("addr".to_string(), "127.0.0.1:1111".to_string())];

        let mut node = create_node(
            456,
            "test",
            Some("test"),
            Some(profile.clone()),
            Some(profile),
            agents,
            vec![],
        );

        let mut node_table = store.node_map();
        let id = node_table.put(&node).unwrap();
        node.id = id;
        node.agents.iter_mut().for_each(|a| a.node_id = id);

        node_table
            .update_agent_status_by_hostname("test-hostname", "3", Status::Disabled)
            .unwrap();

        let (updated, invalid_agents, invalid_external_services) =
            node_table.get_by_id(id).unwrap().unwrap();
        assert_eq!(invalid_agents, Vec::<String>::new());
        assert_eq!(invalid_external_services, Vec::<String>::new());

        // One read returns the new status and the untouched lifecycle together.
        let updated_agent = updated.agents.get(1).expect("two agents");
        assert_eq!(updated_agent.status, Status::Disabled);
        assert_eq!(updated_agent.lifecycle, Lifecycle::Running);
        assert_eq!(updated_agent.installed_version.as_deref(), Some("1.2.3"));
        assert_eq!(updated_agent.installed_commit.as_deref(), Some("deadbeef"));
        assert_eq!(
            updated_agent.bound_addrs,
            vec![("addr".to_string(), "127.0.0.1:1111".to_string())]
        );

        // The agent that was not targeted is untouched in both fields.
        let untouched = updated.agents.first().expect("two agents");
        assert_eq!(untouched.status, Status::Enabled);
        assert_eq!(untouched.lifecycle, Lifecycle::NotInstalled);
    }

    #[test]
    fn hostname_uniqueness_on_put() {
        let (_permit, store) = setup_store();
        let node_table = store.node_map();

        let profile1 = Profile {
            customer_id: 1,
            description: "Customer 1 Node".to_string(),
            hostname: "unique-hostname".to_string(),
        };

        let profile2 = Profile {
            customer_id: 2,
            description: "Customer 2 Node".to_string(),
            hostname: "unique-hostname".to_string(), // Same hostname as profile1
        };

        let node1 = create_node(0, "node1", None, Some(profile1), None, vec![], vec![]);
        let node2 = create_node(0, "node2", None, Some(profile2), None, vec![], vec![]);

        // First node should succeed
        let result1 = node_table.put(&node1);
        assert!(result1.is_ok());

        // Second node with same hostname should fail
        let result2 = node_table.put(&node2);
        assert!(result2.is_err());
        assert!(
            result2
                .unwrap_err()
                .to_string()
                .contains("Hostname 'unique-hostname' is already in use")
        );
    }

    #[test]
    fn hostname_uniqueness_on_put_with_draft() {
        let (_permit, store) = setup_store();
        let node_table = store.node_map();

        let profile = Profile {
            customer_id: 1,
            description: "Node with profile".to_string(),
            hostname: "hostname-in-use".to_string(),
        };

        let draft_profile = Profile {
            customer_id: 2,
            description: "Node with draft".to_string(),
            hostname: "hostname-in-use".to_string(), // Same hostname as profile
        };

        let node1 = create_node(0, "node1", None, Some(profile), None, vec![], vec![]);
        let node2 = create_node(0, "node2", None, None, Some(draft_profile), vec![], vec![]);

        // First node should succeed
        let result1 = node_table.put(&node1);
        assert!(result1.is_ok());

        // Second node with same hostname in draft should fail
        let result2 = node_table.put(&node2);
        assert!(result2.is_err());
        assert!(
            result2
                .unwrap_err()
                .to_string()
                .contains("Hostname 'hostname-in-use' is already in use")
        );
    }

    #[test]
    fn hostname_uniqueness_on_update() {
        let (_permit, store) = setup_store();
        let mut node_table = store.node_map();

        let profile1 = Profile {
            customer_id: 1,
            description: "Node 1".to_string(),
            hostname: "hostname1".to_string(),
        };

        let profile2 = Profile {
            customer_id: 2,
            description: "Node 2".to_string(),
            hostname: "hostname2".to_string(),
        };

        let node1 = create_node(
            0,
            "node1",
            None,
            Some(profile1.clone()),
            None,
            vec![],
            vec![],
        );
        let node2 = create_node(0, "node2", None, Some(profile2), None, vec![], vec![]);

        let _id1 = node_table.put(&node1).unwrap();
        let id2 = node_table.put(&node2).unwrap();

        // Try to update node2 to use the same hostname as node1
        let old = Update {
            name: Some("node2".to_string()),
            name_draft: None,
            profile: Some(Profile {
                customer_id: 2,
                description: "Node 2".to_string(),
                hostname: "hostname2".to_string(),
            }),
            profile_draft: None,
            agents: vec![],
            external_services: vec![],
        };

        let new = Update {
            name: Some("node2".to_string()),
            name_draft: None,
            profile: Some(Profile {
                customer_id: 2,
                description: "Node 2".to_string(),
                hostname: "hostname1".to_string(), // Trying to use hostname1
            }),
            profile_draft: None,
            agents: vec![],
            external_services: vec![],
        };

        // Update should fail due to hostname conflict
        let result = node_table.update(id2, &old, &new);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Hostname 'hostname1' is already in use")
        );
    }

    #[test]
    fn hostname_uniqueness_allows_same_node_update() {
        let (_permit, store) = setup_store();
        let mut node_table = store.node_map();

        let profile = Profile {
            customer_id: 1,
            description: "Node 1".to_string(),
            hostname: "hostname1".to_string(),
        };

        let node = create_node(
            0,
            "node1",
            None,
            Some(profile.clone()),
            None,
            vec![],
            vec![],
        );
        let id = node_table.put(&node).unwrap();

        // Update the same node with the same hostname should succeed
        let old = Update {
            name: Some("node1".to_string()),
            name_draft: None,
            profile: Some(profile.clone()),
            profile_draft: None,
            agents: vec![],
            external_services: vec![],
        };

        let new = Update {
            name: Some("node1".to_string()),
            name_draft: Some("updated-node1".to_string()),
            profile: Some(profile), // Same hostname
            profile_draft: None,
            agents: vec![],
            external_services: vec![],
        };

        // Update should succeed since it's the same node
        let result = node_table.update(id, &old, &new);
        assert!(result.is_ok());
    }

    #[test]
    fn hostname_uniqueness_different_hostnames_allowed() {
        let (_permit, store) = setup_store();
        let node_table = store.node_map();

        let profile1 = Profile {
            customer_id: 1,
            description: "Customer 1 Node".to_string(),
            hostname: "hostname1".to_string(),
        };

        let profile2 = Profile {
            customer_id: 2,
            description: "Customer 2 Node".to_string(),
            hostname: "hostname2".to_string(), // Different hostname
        };

        let node1 = create_node(0, "node1", None, Some(profile1), None, vec![], vec![]);
        let node2 = create_node(0, "node2", None, Some(profile2), None, vec![], vec![]);

        // Both nodes should succeed as they have different hostnames
        let result1 = node_table.put(&node1);
        assert!(result1.is_ok());

        let result2 = node_table.put(&node2);
        assert!(result2.is_ok());
    }

    #[test]
    fn update_external_services_draft() {
        let (_permit, store) = setup_store();

        let agent_kinds = vec![AgentKind::Unsupervised, AgentKind::SemiSupervised];
        let agent_configs1: Vec<_> = create_agent_configs(&agent_kinds);
        let agent_configs2 = vec![None, None, None];
        let profile = Profile::default();
        let agents = create_agents(123, &agent_kinds, &agent_configs1, &agent_configs2);

        let external_service_kinds = vec![
            ExternalServiceKind::DataStore,
            ExternalServiceKind::TiContainer,
        ];
        let external_service_config = create_external_service_configs(&external_service_kinds);
        let external_services =
            create_external_services(123, &external_service_kinds, &external_service_config);

        let mut node = create_node(
            456,
            "test",
            None,
            None,
            Some(profile.clone()),
            agents.clone(),
            external_services.clone(),
        );

        let mut node_table = store.node_map();

        let res = node_table.put(&node);
        assert!(res.is_ok());

        // update node id to the actual id in database.
        node.id = res.unwrap();
        node.agents.iter_mut().for_each(|a| a.node_id = node.id);
        node.external_services
            .iter_mut()
            .for_each(|a| a.node_id = node.id);

        let id = node.id;

        let old = node.clone().into();
        let mut update = node.clone();
        let update_external_services: Vec<_> = update
            .external_services
            .into_iter()
            .skip(1) // remove Reconverge
            .map(|mut a| {
                // update draft of ti container
                a.draft = Some("my_key=10".to_string().try_into().unwrap());
                a
            })
            .collect();
        update.external_services = update_external_services;

        let update = update.into();
        assert!(node_table.update(id, &old, &update).is_ok());

        let updated = node_table.get_by_id(id).unwrap();
        assert!(updated.is_some());
        let (updated, invalid_agents, invalid_external_services) = updated.unwrap();
        assert_eq!(invalid_agents, Vec::<String>::new());
        assert_eq!(invalid_external_services, Vec::<String>::new());

        assert_eq!(updated.external_services, update.external_services);
    }

    /// A node `update` that changes only one external service's `draft`
    /// leaves the applied config the host reported on that row as stored.
    #[test]
    fn update_external_service_draft_keeps_applied_config() {
        let (_permit, store) = setup_store();

        let external_service_kinds = vec![
            ExternalServiceKind::Siro,
            ExternalServiceKind::Flared,
            ExternalServiceKind::Arc,
        ];
        let external_service_drafts = create_external_service_configs(&external_service_kinds);
        let mut external_services =
            create_external_services(0, &external_service_kinds, &external_service_drafts);
        for (external_service, port) in external_services.iter_mut().zip([9000, u16::MAX, 9002]) {
            external_service.applied_config_digest = Some(format!("sha256:{port}"));
            external_service.applied_listen_port = Some(port);
        }

        let mut node = create_node(
            0,
            "test",
            None,
            Some(Profile::default()),
            None,
            Vec::new(),
            external_services,
        );

        let mut node_table = store.node_map();
        let id = node_table.put(&node).unwrap();
        node.id = id;
        for external_service in &mut node.external_services {
            external_service.node_id = id;
        }
        let (stored, invalid_agents, invalid_external_services) =
            node_table.get_by_id(id).unwrap().unwrap();
        assert_eq!(invalid_agents, Vec::<String>::new());
        assert_eq!(invalid_external_services, Vec::<String>::new());
        assert_eq!(stored, node);

        let old: Update = stored.clone().into();
        let mut edited = stored.clone();
        edited
            .external_services
            .iter_mut()
            .find(|service| service.kind == ExternalServiceKind::Arc)
            .expect("the node includes an Arc service")
            .draft = Some(r#"edited = "true""#.to_string().try_into().unwrap());
        let new: Update = edited.clone().into();
        node_table.update(id, &old, &new).unwrap();

        let (updated, _, _) = node_table.get_by_id(id).unwrap().unwrap();
        assert_eq!(updated.external_services, edited.external_services);
        for (updated, stored) in updated
            .external_services
            .iter()
            .zip(&stored.external_services)
        {
            assert_eq!(updated.applied_config_digest, stored.applied_config_digest);
            assert_eq!(updated.applied_listen_port, stored.applied_listen_port);
        }
        let arc = updated
            .external_services
            .iter()
            .find(|service| service.kind == ExternalServiceKind::Arc)
            .unwrap();
        assert_eq!(arc.applied_config_digest.as_deref(), Some("sha256:9002"));
        assert_eq!(arc.applied_listen_port, Some(9002));
        let original_arc = stored
            .external_services
            .iter()
            .find(|service| service.kind == ExternalServiceKind::Arc)
            .unwrap();
        assert_ne!(arc.draft, original_arc.draft);

        node_table.remove(id).unwrap();
        assert!(node_table.get_by_id(id).unwrap().is_none());
        let services = store.external_service_map();
        for service in &stored.external_services {
            assert!(services.get(id, &service.key).unwrap().is_none());
        }
        assert_eq!(services.iter(Direction::Forward, None).count(), 0);
    }

    /// The install state written on an agent and on an external service must
    /// survive `Node::update`'s single atomic diff, which compares whole
    /// records, and must not disturb `config` or `draft`.
    #[test]
    fn update_install_state_on_agents_and_external_services() {
        let (_permit, store) = setup_store();

        let agent_kinds = vec![AgentKind::Unsupervised, AgentKind::SemiSupervised];
        let agent_configs = create_agent_configs(&agent_kinds);
        let agent_drafts = vec![None, None];
        let agents = create_agents(0, &agent_kinds, &agent_configs, &agent_drafts);

        let external_service_kinds = vec![ExternalServiceKind::DataStore];
        let external_service_drafts = create_external_service_configs(&external_service_kinds);
        let external_services =
            create_external_services(0, &external_service_kinds, &external_service_drafts);

        let mut node = create_node(
            0,
            "test",
            None,
            Some(Profile::default()),
            None,
            agents,
            external_services,
        );

        let mut node_table = store.node_map();
        let id = node_table.put(&node).unwrap();
        node.id = id;
        node.agents.iter_mut().for_each(|a| a.node_id = id);
        node.external_services
            .iter_mut()
            .for_each(|e| e.node_id = id);

        let old: Update = node.clone().into();

        let mut new_node = node.clone();
        let agent = new_node.agents.get_mut(1).expect("two agents");
        agent.installed_version = Some("1.2.3".to_string());
        agent.installed_commit = Some("f0f0f0f".to_string());
        agent.lifecycle = Lifecycle::Running;
        agent.status = Status::ReloadFailed;
        // Agents bind no service address in practice, but the diff must carry
        // whatever is on the record rather than assuming the field is empty.
        agent.bound_addrs = vec![("addr".to_string(), "127.0.0.1:1111".to_string())];
        let external_service = new_node
            .external_services
            .first_mut()
            .expect("one external service");
        external_service.installed_version = Some("0.9.0-alpha".to_string());
        external_service.installed_commit = Some("abcdef1".to_string());
        external_service.lifecycle = Lifecycle::Failed;
        external_service.bound_addrs = vec![
            ("ingest_srv_addr".to_string(), "10.0.0.1:38370".to_string()),
            ("publish_srv_addr".to_string(), "10.0.0.1:38371".to_string()),
        ];
        let new: Update = new_node.clone().into();

        let returned = node_table.update(id, &old, &new).unwrap();
        assert_eq!(returned.agents, new_node.agents);
        assert_eq!(returned.external_services, new_node.external_services);

        // A single read returns `status` and `lifecycle` together.
        let (updated, invalid_agents, invalid_external_services) =
            node_table.get_by_id(id).unwrap().unwrap();
        assert_eq!(invalid_agents, Vec::<String>::new());
        assert_eq!(invalid_external_services, Vec::<String>::new());

        let updated_agent = updated.agents.get(1).expect("two agents");
        assert_eq!(updated_agent.installed_version.as_deref(), Some("1.2.3"));
        assert_eq!(updated_agent.installed_commit.as_deref(), Some("f0f0f0f"));
        assert_eq!(updated_agent.lifecycle, Lifecycle::Running);
        assert_eq!(updated_agent.status, Status::ReloadFailed);
        assert_eq!(
            updated_agent.bound_addrs,
            vec![("addr".to_string(), "127.0.0.1:1111".to_string())]
        );
        assert_eq!(updated_agent.config, node.agents.get(1).unwrap().config);
        assert_eq!(updated_agent.draft, node.agents.get(1).unwrap().draft);

        // The untouched agent keeps the values it was registered with.
        let untouched_agent = updated.agents.first().expect("two agents");
        assert_eq!(untouched_agent.installed_version, None);
        assert_eq!(untouched_agent.installed_commit, None);
        assert_eq!(untouched_agent.lifecycle, Lifecycle::NotInstalled);
        assert_eq!(untouched_agent.bound_addrs, Vec::<(String, String)>::new());

        let updated_external_service = updated
            .external_services
            .first()
            .expect("one external service");
        assert_eq!(
            updated_external_service.installed_version.as_deref(),
            Some("0.9.0-alpha")
        );
        assert_eq!(
            updated_external_service.installed_commit.as_deref(),
            Some("abcdef1")
        );
        assert_eq!(updated_external_service.lifecycle, Lifecycle::Failed);
        assert_eq!(
            updated_external_service.bound_addrs,
            vec![
                ("ingest_srv_addr".to_string(), "10.0.0.1:38370".to_string()),
                ("publish_srv_addr".to_string(), "10.0.0.1:38371".to_string()),
            ]
        );
        assert_eq!(
            updated_external_service.draft,
            node.external_services.first().unwrap().draft
        );
    }

    /// Returns `value` with the byte encoding the lifecycle replaced by
    /// `number`.
    ///
    /// The byte is located by comparing `value` against the same record
    /// serialized under a different lifecycle, so the forgery does not hard-code
    /// the layout of the private persisted struct.
    fn forge_lifecycle_byte(value: &[u8], other: &[u8], number: u8) -> Vec<u8> {
        let position = value
            .iter()
            .zip(other)
            .position(|(a, b)| a != b)
            .expect("the two records differ in the lifecycle byte");
        let mut forged = value.to_vec();
        *forged.get_mut(position).expect("position is in bounds") = number;
        forged
    }

    /// A node read must still return an agent and an external service whose
    /// stored lifecycle number this build does not recognize.
    ///
    /// `get_by_id` propagates a failed record deserialization, so storing the
    /// lifecycle as a `Lifecycle` instead of a raw index would not merely lose
    /// the field: a single row written by a newer build would fail the whole
    /// node read. `TableIter` is worse still — it drops such a record silently,
    /// so the instance would vanish from the node it belongs to.
    #[test]
    fn node_read_survives_an_unknown_lifecycle_number() {
        use crate::tables::Value as ValueTrait;

        let (_permit, store) = setup_store();

        let agent_kinds = vec![AgentKind::Unsupervised];
        let agent_configs = create_agent_configs(&agent_kinds);
        let agents = create_agents(0, &agent_kinds, &agent_configs, &agent_configs);

        let external_service_kinds = vec![ExternalServiceKind::DataStore];
        let external_service_drafts = create_external_service_configs(&external_service_kinds);
        let external_services =
            create_external_services(0, &external_service_kinds, &external_service_drafts);

        let mut node = create_node(
            0,
            "test",
            None,
            Some(Profile::default()),
            None,
            agents,
            external_services,
        );

        let node_table = store.node_map();
        let id = node_table.put(&node).unwrap();
        node.id = id;
        node.agents.iter_mut().for_each(|a| a.node_id = id);
        node.external_services
            .iter_mut()
            .for_each(|e| e.node_id = id);

        let agent = node.agents.first().expect("one agent").clone();
        let mut relabelled_agent = agent.clone();
        relabelled_agent.lifecycle = Lifecycle::Removing;
        let agent_table = store.agents_map();
        agent_table
            .raw()
            .put(
                &agent.unique_key(),
                &forge_lifecycle_byte(&agent.value(), &relabelled_agent.value(), 9),
            )
            .unwrap();

        let external_service = node
            .external_services
            .first()
            .expect("one external service")
            .clone();
        let mut relabelled_external_service = external_service.clone();
        relabelled_external_service.lifecycle = Lifecycle::Removing;
        let external_service_table = store.external_service_map();
        external_service_table
            .raw()
            .put(
                &external_service.unique_key(),
                &forge_lifecycle_byte(
                    &external_service.value(),
                    &relabelled_external_service.value(),
                    9,
                ),
            )
            .unwrap();

        let (read, invalid_agents, invalid_external_services) =
            node_table.get_by_id(id).unwrap().unwrap();
        assert_eq!(invalid_agents, Vec::<String>::new());
        assert_eq!(invalid_external_services, Vec::<String>::new());

        let read_agent = read.agents.first().expect("one agent");
        assert_eq!(read_agent.lifecycle, Lifecycle::Unknown);
        assert_ne!(read_agent.lifecycle, Lifecycle::NotInstalled);
        assert_eq!(read_agent.key, agent.key);
        assert_eq!(read_agent.kind, agent.kind);
        assert_eq!(read_agent.status, agent.status);
        assert_eq!(read_agent.config, agent.config);
        assert_eq!(read_agent.draft, agent.draft);

        let read_external_service = read
            .external_services
            .first()
            .expect("one external service");
        assert_eq!(read_external_service.lifecycle, Lifecycle::Unknown);
        assert_ne!(read_external_service.lifecycle, Lifecycle::NotInstalled);
        assert_eq!(read_external_service.key, external_service.key);
        assert_eq!(read_external_service.kind, external_service.kind);
        assert_eq!(read_external_service.status, external_service.status);
        assert_eq!(read_external_service.draft, external_service.draft);
    }

    #[test]
    fn update_returns_node_with_added_agent() {
        let (_permit, store) = setup_store();

        let initial_kinds = vec![AgentKind::Unsupervised];
        let initial_configs = create_agent_configs(&initial_kinds);
        let initial_drafts = vec![None];
        let profile = Profile::default();
        let agents = create_agents(0, &initial_kinds, &initial_configs, &initial_drafts);

        let mut node = create_node(0, "test", None, Some(profile), None, agents, vec![]);
        let mut node_table = store.node_map();
        let id = node_table.put(&node).unwrap();
        node.id = id;
        node.agents.iter_mut().for_each(|a| a.node_id = id);

        let old: Update = node.clone().into();
        let added_kinds = vec![AgentKind::Sensor];
        let added_configs = create_agent_configs(&added_kinds);
        let added_drafts = vec![None];
        let added = create_agents(id, &added_kinds, &added_configs, &added_drafts);

        let mut new_agents = node.agents.clone();
        new_agents.extend(added.clone());
        let new = Update {
            name: Some(node.name.clone()),
            name_draft: node.name_draft.clone(),
            profile: node.profile.clone(),
            profile_draft: node.profile_draft.clone(),
            agents: new_agents.clone(),
            external_services: vec![],
        };

        let returned = node_table.update(id, &old, &new).unwrap();
        assert_eq!(returned.agents, new_agents);
    }

    #[test]
    fn update_returns_node_with_removed_agent() {
        let (_permit, store) = setup_store();

        let kinds = vec![AgentKind::Unsupervised, AgentKind::Sensor];
        let configs = create_agent_configs(&kinds);
        let drafts = vec![None, None];
        let profile = Profile::default();
        let agents = create_agents(0, &kinds, &configs, &drafts);

        let mut node = create_node(0, "test", None, Some(profile), None, agents, vec![]);
        let mut node_table = store.node_map();
        let id = node_table.put(&node).unwrap();
        node.id = id;
        node.agents.iter_mut().for_each(|a| a.node_id = id);

        let old: Update = node.clone().into();
        let kept_agents: Vec<_> = node.agents.iter().take(1).cloned().collect();
        let new = Update {
            name: Some(node.name.clone()),
            name_draft: node.name_draft.clone(),
            profile: node.profile.clone(),
            profile_draft: node.profile_draft.clone(),
            agents: kept_agents.clone(),
            external_services: vec![],
        };

        let returned = node_table.update(id, &old, &new).unwrap();
        assert_eq!(returned.agents, kept_agents);
        assert_eq!(returned.agents.len(), 1);
    }

    #[test]
    fn update_returns_node_with_changed_profile() {
        let (_permit, store) = setup_store();

        let initial_profile = Profile {
            customer_id: 1,
            description: "initial".to_string(),
            hostname: "initial-host".to_string(),
        };
        let mut node = create_node(
            0,
            "test",
            None,
            Some(initial_profile.clone()),
            None,
            vec![],
            vec![],
        );
        let mut node_table = store.node_map();
        let id = node_table.put(&node).unwrap();
        node.id = id;

        let new_profile = Profile {
            customer_id: 1,
            description: "updated".to_string(),
            hostname: "updated-host".to_string(),
        };

        let old: Update = node.clone().into();
        let new = Update {
            name: Some(node.name.clone()),
            name_draft: None,
            profile: Some(new_profile.clone()),
            profile_draft: None,
            agents: vec![],
            external_services: vec![],
        };

        let returned = node_table.update(id, &old, &new).unwrap();
        assert_eq!(returned.profile, Some(new_profile));
    }

    #[test]
    fn update_preserves_creation_time() {
        let (_permit, store) = setup_store();

        let profile = Profile::default();
        let mut node = create_node(0, "test", None, Some(profile), None, vec![], vec![]);
        let original_creation_time = node.creation_time;

        let mut node_table = store.node_map();
        let id = node_table.put(&node).unwrap();
        node.id = id;

        let old: Update = node.clone().into();
        let new = Update {
            name: Some(node.name.clone()),
            name_draft: Some("draft".to_string()),
            profile: node.profile.clone(),
            profile_draft: None,
            agents: vec![],
            external_services: vec![],
        };

        let returned = node_table.update(id, &old, &new).unwrap();
        assert_eq!(returned.creation_time, original_creation_time);
    }

    #[test]
    fn update_noop_returns_unchanged_node() {
        let (_permit, store) = setup_store();

        let kinds = vec![AgentKind::Unsupervised];
        let configs = create_agent_configs(&kinds);
        let drafts = vec![None];
        let profile = Profile::default();
        let agents = create_agents(0, &kinds, &configs, &drafts);
        let mut node = create_node(
            0,
            "test",
            Some("draft"),
            Some(profile),
            None,
            agents,
            vec![],
        );

        let mut node_table = store.node_map();
        let id = node_table.put(&node).unwrap();
        node.id = id;
        node.agents.iter_mut().for_each(|a| a.node_id = id);

        let old: Update = node.clone().into();
        let new: Update = node.clone().into();

        let returned = node_table.update(id, &old, &new).unwrap();
        assert_eq!(returned, node);
    }

    /// Puts a node that lists one Sensor agent twice and returns it with
    /// its id filled in.
    fn put_node_with_duplicate_agent(node_table: &mut Table) -> Node {
        let kinds = vec![AgentKind::Sensor];
        let configs = create_agent_configs(&kinds);
        let agents = create_agents(0, &kinds, &configs, &[None]);
        let mut doubled = agents.clone();
        doubled.extend(agents);
        let mut node = create_node(
            0,
            "test",
            None,
            Some(Profile::default()),
            None,
            doubled,
            vec![],
        );
        let id = node_table.put(&node).unwrap();
        node.id = id;
        node.agents.iter_mut().for_each(|a| a.node_id = id);
        node
    }

    #[test]
    fn update_returns_every_listed_duplicate_agent() {
        let (_permit, store) = setup_store();
        let mut node_table = store.node_map();
        let node = put_node_with_duplicate_agent(&mut node_table);
        let id = node.id;

        // Unchanged agents.
        let old: Update = node.clone().into();
        let returned = node_table.update(id, &old, &old).unwrap();
        let (read, _, _) = node_table.get_by_id(id).unwrap().unwrap();
        assert_eq!(read.agents.len(), 2);
        assert_eq!(returned.agents, read.agents);
        assert_eq!(returned, read);

        // The returned node serves as the next update's `old`, here with a
        // changed agent.
        let mut changed = returned.clone();
        changed
            .agents
            .iter_mut()
            .for_each(|a| a.status = Status::Disabled);
        let old: Update = returned.into();
        let new: Update = changed.into();
        let returned = node_table.update(id, &old, &new).unwrap();
        let (read, _, _) = node_table.get_by_id(id).unwrap().unwrap();
        assert_eq!(read.agents.len(), 2);
        assert!(read.agents.iter().all(|a| a.status == Status::Disabled));
        assert_eq!(returned, read);
    }

    #[test]
    fn update_with_engine_documents_returns_every_listed_duplicate_agent() {
        let (_permit, store) = setup_store();
        let mut node_table = store.node_map();
        let node = put_node_with_duplicate_agent(&mut node_table);
        let id = node.id;

        let old: Update = node.clone().into();
        let returned = node_table
            .update_with_engine_documents(id, &old, &old, &[])
            .unwrap();
        let (read, _, _) = node_table.get_by_id(id).unwrap().unwrap();
        assert_eq!(read.agents.len(), 2);
        assert_eq!(returned, read);

        let mut changed = returned.clone();
        changed
            .agents
            .iter_mut()
            .for_each(|a| a.status = Status::Disabled);
        let old: Update = returned.into();
        let new: Update = changed.into();
        let returned = node_table
            .update_with_engine_documents(id, &old, &new, &[])
            .unwrap();
        let (read, _, _) = node_table.get_by_id(id).unwrap().unwrap();
        assert_eq!(read.agents.len(), 2);
        assert!(read.agents.iter().all(|a| a.status == Status::Disabled));
        assert_eq!(returned, read);
    }

    #[test]
    fn update_atomic_rollback_on_agent_failure() {
        let (_permit, store) = setup_store();

        let kinds = vec![AgentKind::Sensor];
        let configs = create_agent_configs(&kinds);
        let drafts = vec![None];
        let profile = Profile {
            customer_id: 1,
            description: "original".to_string(),
            hostname: "original-host".to_string(),
        };
        let agents = create_agents(0, &kinds, &configs, &drafts);
        let mut node = create_node(0, "test", None, Some(profile.clone()), None, agents, vec![]);

        let mut node_table = store.node_map();
        let id = node_table.put(&node).unwrap();
        node.id = id;
        node.agents.iter_mut().for_each(|a| a.node_id = id);

        // Construct an `old` with a stale agent value (different draft) so the
        // agent.update_with_transaction step fails with "old value mismatch"
        // *after* the node-inner update has already been staged within the txn.
        let stale_drafts: Vec<Option<Config>> =
            vec![Some("stale_key=1".to_string().try_into().unwrap())];
        let stale_agents = create_agents(id, &kinds, &configs, &stale_drafts);

        let old = Update {
            name: Some(node.name.clone()),
            name_draft: None,
            profile: Some(profile.clone()),
            profile_draft: None,
            agents: stale_agents,
            external_services: vec![],
        };
        let new_profile = Profile {
            customer_id: 1,
            description: "modified".to_string(),
            hostname: "modified-host".to_string(),
        };
        let new_drafts: Vec<Option<Config>> =
            vec![Some("new_key=2".to_string().try_into().unwrap())];
        let new_agents = create_agents(id, &kinds, &configs, &new_drafts);
        let new = Update {
            name: Some(node.name.clone()),
            name_draft: None,
            profile: Some(new_profile),
            profile_draft: None,
            agents: new_agents,
            external_services: vec![],
        };

        let result = node_table.update(id, &old, &new);
        assert!(result.is_err());

        // Verify that no state change occurred — the node and its agent still
        // reflect the pre-update state.
        let (after, invalid_agents, _) = node_table.get_by_id(id).unwrap().unwrap();
        assert_eq!(invalid_agents, Vec::<String>::new());
        assert_eq!(after.profile, Some(profile));
        assert_eq!(after.agents, node.agents);
    }

    /// The caller gives no old agent, so a write of it between the read and
    /// the update is kept rather than refused, and one that is gone is
    /// reported as one that was never there.
    #[test]
    fn a_status_update_racing_another_write_has_no_shared_refusal() {
        use crate::tables::{HookPoint, set_hook};

        const HOSTNAME: &str = "host.example.com";
        for point in [HookPoint::EntryRead, HookPoint::EntryCommit] {
            let (_permit, store) = setup_store();
            let mut table = store.node_map();
            let id = table.put(&host_address_node("host")).unwrap();
            let agent = stored_node(&table, id).agents.remove(0);
            let key = agent.key.clone();

            let mut other = agent.clone();
            other.installed_version = Some("1.2.3".to_string());
            let hook_other = other.clone();
            set_hook(point, move |db| {
                let table = CrateTable::<Agent>::open(db).unwrap();
                table.update(&agent, &hook_other).unwrap();
            });
            table
                .update_agent_status_by_hostname(HOSTNAME, &key, Status::Disabled)
                .unwrap();
            other.status = Status::Disabled;
            assert_eq!(table.agent.get(id, &key).unwrap(), Some(other));

            let hook_key = key.clone();
            set_hook(point, move |db| {
                let table = CrateTable::<Agent>::open(db).unwrap();
                table.delete(id, &hook_key).unwrap();
            });
            let error = table
                .update_agent_status_by_hostname(HOSTNAME, &key, Status::Enabled)
                .unwrap_err();
            assert!(!error.is::<EntryError>(), "{error:?}");
            assert_eq!(
                error.to_string(),
                format!("No agent found with key: {key} for hostname: {HOSTNAME}")
            );
            assert_eq!(table.agent.get(id, &key).unwrap(), None);
        }
    }

    /// A lifecycle this build does not know reads as `Unknown`, and a status
    /// update does not store that over it.
    #[test]
    fn a_status_update_keeps_what_it_cannot_store_back() {
        use crate::tables::Value;

        let (_permit, store) = setup_store();
        let mut table = store.node_map();
        let id = table.put(&host_address_node("host")).unwrap();
        let mut agent = stored_node(&table, id).agents.remove(0);
        let row = agent.value();
        agent.lifecycle = Lifecycle::Unknown;
        let unknown = agent.value();
        // The two rows differ in the byte of the lifecycle alone.
        let mut newer = unknown.clone();
        let at = row.iter().zip(&unknown).position(|(a, b)| a != b).unwrap();
        *newer.get_mut(at).unwrap() = 7;
        let key = agent.unique_key();
        table.agent.raw().put(&key, &newer).unwrap();

        let error = table
            .update_agent_status_by_hostname("host.example.com", &agent.key, Status::Disabled)
            .unwrap_err();
        assert!(!error.is::<EntryError>(), "{error:?}");
        assert_eq!(error.to_string(), "old value mismatch");
        let stored = table.agent.raw().get(&key).unwrap().unwrap();
        assert_eq!(stored.as_ref(), newer);
    }

    fn assert_refusal(error: &anyhow::Error, variant: EntryError, text: &str) {
        assert_eq!(error.downcast_ref(), Some(&variant), "{error:?}");
        assert_eq!(error.to_string(), text);
    }

    #[test]
    fn a_hostname_in_use_has_a_type() {
        let (_permit, store) = setup_store();
        let mut table = store.node_map();
        let profile = |hostname: &str| {
            Some(Profile {
                customer_id: 1,
                description: String::new(),
                hostname: hostname.to_string(),
            })
        };
        let node =
            |name: &str, applied, draft| create_node(0, name, None, applied, draft, vec![], vec![]);
        table.put(&node("a", profile("applied"), None)).unwrap();
        table.put(&node("b", None, profile("draft"))).unwrap();
        let id = table.put(&node("c", profile("own"), None)).unwrap();
        let stored = stored_node(&table, id);
        let old: Update = stored.clone().into();

        for hostname in ["applied", "draft"] {
            for (applied, draft) in [
                (profile(hostname), None),
                (profile("free"), profile(hostname)),
            ] {
                let put = table
                    .put(&node("d", applied.clone(), draft.clone()))
                    .unwrap_err();
                let mut new: Update = stored.clone().into();
                (new.profile, new.profile_draft) = (applied, draft);
                let update = table.update(id, &old, &new).unwrap_err();
                for error in [put, update] {
                    assert_eq!(
                        error.downcast_ref(),
                        Some(&HostnameInUse {
                            hostname: hostname.to_string()
                        }),
                        "{error:?}"
                    );
                    assert!(!error.is::<EntryError>(), "{error:?}");
                    assert_eq!(
                        error.to_string(),
                        format!("Hostname '{hostname}' is already in use by another node")
                    );
                }
            }
        }
        assert_eq!(table.count().unwrap(), 3);
        assert_eq!(stored_node(&table, id), stored);
    }

    #[test]
    fn the_refusals_have_a_type() {
        let (_permit, store) = setup_store();
        let mut table = store.node_map();
        let id = table.put(&host_address_node("host")).unwrap();
        table.put(&host_address_node("other")).unwrap();
        let node = stored_node(&table, id);
        let old: Update = node.clone().into();

        let mut taken = host_address_node("third");
        taken.name = "other".to_string();
        let error = table.put(&taken).unwrap_err();
        assert_refusal(&error, EntryError::Taken, "key already exists");
        taken.name = String::new();
        let error = table.put(&taken).unwrap_err();
        assert_refusal(&error, EntryError::Empty, "key shouldn't be empty");

        let unknown: Update = host_address_node("unknown").into();
        let error = table.update(9, &unknown, &unknown).unwrap_err();
        assert_refusal(&error, EntryError::NotFound, "no such id");
        let error = table.remove(9).unwrap_err();
        assert_refusal(&error, EntryError::NotFound, "No such id");

        let update = |change: fn(&mut Node)| -> Update {
            let mut node = node.clone();
            change(&mut node);
            node.into()
        };
        let edit_agent = |node: &mut Node| {
            node.agents.first_mut().unwrap().draft = Some(Config::default());
        };
        let edit_service = |node: &mut Node| {
            node.external_services.first_mut().unwrap().draft = Some(Config::default());
        };
        for (old, new, variant, text) in [
            (
                update(|_| ()),
                update(|node| node.name = String::new()),
                EntryError::Empty,
                "key shouldn't be empty",
            ),
            (
                update(|node| node.name = "stale".to_string()),
                update(|_| ()),
                EntryError::Changed,
                "entry changed",
            ),
            (
                update(|_| ()),
                update(|node| node.name = "other".to_string()),
                EntryError::Taken,
                "new key already exists",
            ),
            (
                update(edit_agent),
                update(|_| ()),
                EntryError::Changed,
                "old value mismatch",
            ),
            (
                update(edit_service),
                update(|_| ()),
                EntryError::Changed,
                "old value mismatch",
            ),
        ] {
            let error = table.update(id, &old, &new).unwrap_err();
            assert_refusal(&error, variant, text);
            assert_eq!(stored_node(&table, id), node);
        }

        // An agent or external service that is not stored.
        table.agent.delete(id, &node.agents[0].key).unwrap();
        let error = table.update(id, &old, &update(edit_agent)).unwrap_err();
        assert_refusal(&error, EntryError::NotFound, "no such entry");
        table
            .external_service
            .delete(id, &node.external_services[0].key)
            .unwrap();
        let error = table.update(id, &old, &update(edit_service)).unwrap_err();
        assert_refusal(&error, EntryError::NotFound, "no such entry");
    }

    /// An id whose row is missing is not one that no node has.
    #[test]
    fn a_missing_row_of_a_listed_node_is_untyped() {
        let (_permit, store) = setup_store();
        let mut table = store.node_map();
        let id = table.put(&host_address_node("host")).unwrap();
        let old: Update = stored_node(&table, id).into();
        let raw = table.node.raw();
        raw.db().delete_cf(raw.cf(), "host").unwrap();

        let error = table.update(id, &old, &old).unwrap_err();
        assert!(!error.is::<EntryError>(), "{error:?}");
        assert_eq!(format!("{error:#}"), "no such id: corrupt index");
        let error = table.remove(id).unwrap_err();
        assert!(!error.is::<EntryError>(), "{error:?}");
        assert_eq!(format!("{error:#}"), "No such id: corrupt index");
    }

    /// A node update that loses against another write of the node is refused
    /// as it is if it comes second, also when the other commits between its
    /// reads of the node and of the node's agents and external services.
    #[test]
    fn the_loser_of_two_node_writes_is_refused_as_the_second() {
        use crate::tables::{HookPoint, set_hook};

        type Winner = fn(&mut Table<'_>, u32, &Node);
        let winners: [(Winner, EntryError); 4] = [
            (
                |table, id, old| {
                    let mut new = old.clone();
                    new.agents.clear();
                    new.external_services.clear();
                    table.update(id, &old.clone().into(), &new.into()).unwrap();
                },
                EntryError::Changed,
            ),
            (
                |table, id, old| {
                    let mut new = old.clone();
                    new.name = "renamed".to_string();
                    new.agents.clear();
                    table.update(id, &old.clone().into(), &new.into()).unwrap();
                },
                EntryError::Changed,
            ),
            (
                |table, id, _| drop(table.remove(id).unwrap()),
                EntryError::NotFound,
            ),
            (
                |table, id, old| {
                    let mut new = old.clone();
                    new.agents.first_mut().unwrap().status = Status::Disabled;
                    table.update(id, &old.clone().into(), &new.into()).unwrap();
                },
                EntryError::Changed,
            ),
        ];
        for (winner, variant) in winners {
            for point in [HookPoint::IndexedUpdate, HookPoint::NodeParts] {
                let (_permit, store) = setup_store();
                let mut table = store.node_map();
                let id = table.put(&host_address_node("host")).unwrap();
                let old = stored_node(&table, id);
                let mut new = old.clone();
                new.agents.first_mut().unwrap().draft = Some(Config::default());
                new.external_services.first_mut().unwrap().draft = Some(Config::default());
                let hook_old = old.clone();
                set_hook(point, move |db| {
                    winner(&mut Table::open(db).unwrap(), id, &hook_old);
                });
                let error = table.update(id, &old.into(), &new.into()).unwrap_err();
                assert_eq!(error.downcast_ref(), Some(&variant), "{point:?} {error:?}");
            }
        }
    }
}
