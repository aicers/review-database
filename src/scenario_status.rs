//! The last status that each Semi-supervised Engine instance reported about
//! the detection scenarios of its customer.
//!
//! The `scenario status` table has one row per instance, keyed as the
//! instance's agent row. It holds the report, when it was received and the
//! customer it belongs to: that of the applied profile of the instance's node
//! when the report was stored.
//!
//! An engine can send a report made for an earlier customer just after its
//! node moved, and the samples of a report hold addresses of the customer. So
//! a report is stored without the scenarios that are not in the stored list of
//! its customer, and read by customer without them and without the reports of
//! engines whose node has moved since.
//!
//! The `NodeTable` writer that removes the agent deletes the row with it.

#[cfg(test)]
mod tests;

use std::collections::HashSet;

use anyhow::{Context, Result};
use jiff::Timestamp;
use review_protocol::types::ScenarioStatusReport;
use rocksdb::{ColumnFamily, IteratorMode, OptimisticTransactionDB};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    Agent, AgentKind, EXCLUSIVE, EngineDocumentError, ModelInstance, Store,
    signature::{Txn, deserialize, serialize},
    tables,
    types::FromKeyValue,
};

/// The last scenario status report of an engine instance, as
/// [`Store::scenario_statuses`] returns it for a customer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EngineScenarioStatus {
    pub instance: ModelInstance,
    /// The report, with only the scenarios of the customer's stored list.
    pub report: ScenarioStatusReport,
    /// When the report was received.
    pub received_at: Timestamp,
}

/// The stored row of an engine instance.
#[derive(Debug, Deserialize, PartialEq, Serialize)]
struct Row {
    customer_id: u32,
    #[serde(with = "crate::timestamp::ts_nanoseconds_saturating")]
    received_at: Timestamp,
    report: ScenarioStatusReport,
}

/// The column families of the scenario lists and statuses.
struct Families<'d> {
    db: &'d OptimisticTransactionDB,
    lists: &'d ColumnFamily,
    status: &'d ColumnFamily,
}

impl<'d> Families<'d> {
    fn open(store: &'d Store) -> Self {
        let db = store.states.db();
        let cf = |name| {
            db.cf_handle(name)
                .expect("StateDb::open creates every family of MAP_NAMES")
        };
        Self {
            db,
            lists: cf(tables::DETECTION_SCENARIOS),
            status: cf(tables::SCENARIO_STATUS),
        }
    }
}

/// Returns the IDs of the scenarios in `list`, the stored row of customer
/// `customer_id`; none if it has no row.
fn listed(customer_id: u32, list: Option<&[u8]>) -> Result<HashSet<Uuid>> {
    Ok(list
        .map(|value| tables::decode_detection_scenarios(customer_id, value))
        .transpose()?
        .map_or_default(|list| list.scenarios.iter().map(|s| s.id).collect()))
}

impl Store {
    /// Stores the scenario status report a Semi-supervised Engine instance
    /// sent and when it was received, replacing the one stored before, also if
    /// that was for another customer.
    ///
    /// The report belongs to the customer of the applied profile of the
    /// instance's node at the time it is stored. The scenarios that are not in
    /// the stored list of that customer are taken out of it, all of them if
    /// the customer has no list; everything else is stored as received. If the
    /// node has no applied profile, nothing is stored and what was stored
    /// before stays.
    ///
    /// The write is one transaction that reads the instance's agent row, its
    /// node and the customer's list for update, so a write racing the agent's
    /// removal, the node's move to another customer or a change of the list
    /// conflicts with it.
    ///
    /// # Errors
    ///
    /// Returns an error, and changes nothing, if the database operation fails
    /// or the customer's list cannot be decoded. Returns an
    /// [`EngineDocumentError`] inside the error, and changes nothing, if the
    /// instance's agent row is missing or is not an
    /// [`AgentKind::SemiSupervised`] agent.
    pub fn set_scenario_status_report(
        &self,
        instance: &ModelInstance,
        report: &ScenarioStatusReport,
        received_at: Timestamp,
    ) -> Result<()> {
        let agents = self.states.agents();
        let f = Families::open(self);
        let key = tables::engine_instance_key(instance.node_id, &instance.agent_key);
        crate::util::retry_on_contention(|| {
            let txn = Txn::begin(f.db);
            if txn
                .get_for_update_cf(agents.raw().cf, &key, EXCLUSIVE)
                .context("cannot read agent")?
                .map(|value| Agent::from_key_value(&key, &value))
                .transpose()?
                .is_none_or(|agent| agent.kind != AgentKind::SemiSupervised)
            {
                return Err(EngineDocumentError::NotSemiSupervisedAgent {
                    node_id: instance.node_id,
                    agent_key: instance.agent_key.clone(),
                }
                .into());
            }
            let Some(customer_id) = self.customer_of_report(txn.raw(), instance.node_id)? else {
                return Ok(());
            };
            let list_key = customer_id.to_be_bytes();
            let list = txn
                .get_for_update_cf(f.lists, list_key, EXCLUSIVE)
                .context("cannot read detection scenarios")?;
            let listed = listed(customer_id, list.as_deref())?;
            let row = Row {
                customer_id,
                received_at,
                report: ScenarioStatusReport {
                    list_revision: report.list_revision,
                    scenarios: report
                        .scenarios
                        .iter()
                        .filter(|scenario| listed.contains(&scenario.id))
                        .cloned()
                        .collect(),
                },
            };
            txn.put_cf(f.status, &key, serialize(&row)?)
                .context("cannot write scenario status")?;
            // The list is written back unchanged so that a concurrent
            // `remove_customer_scenarios`, whose scan does not see this row,
            // conflicts with this write instead of leaving the row behind.
            // Without a list there is nothing to conflict on, and nothing to
            // leave behind either: the report has no scenario, as if it were
            // stored after the removal.
            if let Some(list) = list {
                txn.put_cf(f.lists, list_key, list)
                    .context("cannot write detection scenarios")?;
            }
            txn.commit()
                .context("failed to store a scenario status report")
        })
    }

    /// Returns the last scenario status report of every engine instance of
    /// customer `customer_id`, ordered by node id, then agent key.
    ///
    /// Only reports stored for this customer count, and only those of
    /// instances whose node has an applied profile with the customer's id now:
    /// after a node moved to another customer, neither customer gets the
    /// report from before the move. A scenario that is not in the customer's
    /// stored list is left out of a report, whose `list_revision` stays as
    /// received.
    ///
    /// Everything is read from one snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails or a stored row cannot
    /// be decoded.
    pub fn scenario_statuses(&self, customer_id: u32) -> Result<Vec<EngineScenarioStatus>> {
        let f = Families::open(self);
        let snapshot = f.db.snapshot();
        let list = snapshot
            .get_cf(f.lists, customer_id.to_be_bytes())
            .context("cannot read detection scenarios")?;
        let listed = listed(customer_id, list.as_deref())?;
        let nodes = self
            .states
            .nodes()
            .ids_of_customer_in_snapshot(&snapshot, customer_id)?;

        let mut statuses = Vec::new();
        for entry in snapshot.iterator_cf(f.status, IteratorMode::Start) {
            let (key, value) = entry.context("cannot read scenario statuses")?;
            let row = decode(&value)?;
            let instance = tables::engine_instance_of(&key)?;
            if row.customer_id != customer_id || !nodes.contains(&instance.node_id) {
                continue;
            }
            let mut report = row.report;
            report.scenarios.retain(|s| listed.contains(&s.id));
            statuses.push(EngineScenarioStatus {
                instance,
                report,
                received_at: row.received_at,
            });
        }
        Ok(statuses)
    }

    /// Removes, in one transaction, the detection scenario list of customer
    /// `customer_id` and every scenario status stored for it, and returns
    /// whether there was a list and how many statuses were removed.
    ///
    /// A status goes by the customer it was stored for, not by the one its
    /// node belongs to now: one stored for this customer is removed also if
    /// the node has moved, and one stored for another customer stays. A
    /// customer with neither a list nor a status is not an error.
    ///
    /// An engine whose node still belongs to the customer stores a status
    /// again with its next report, without any scenario.
    ///
    /// # Errors
    ///
    /// Returns an error, and removes nothing, if the database operation fails
    /// or a stored status cannot be decoded.
    pub fn remove_customer_scenarios(&self, customer_id: u32) -> Result<(bool, usize)> {
        let f = Families::open(self);
        let list_key = customer_id.to_be_bytes();
        crate::util::retry_on_contention(|| {
            let txn = Txn::begin(f.db);
            // Read for update: see the write of the list in
            // `set_scenario_status_report`.
            let had_list = txn
                .get_for_update_cf(f.lists, list_key, EXCLUSIVE)
                .context("cannot read detection scenarios")?
                .is_some();
            if had_list {
                txn.delete_cf(f.lists, list_key)
                    .context("cannot delete detection scenarios")?;
            }
            let mut statuses = 0;
            for entry in txn.iterator_cf(f.status, IteratorMode::Start) {
                let (key, value) = entry.context("cannot read scenario statuses")?;
                if decode(&value)?.customer_id == customer_id {
                    txn.delete_cf(f.status, &key)
                        .context("cannot delete scenario status")?;
                    statuses += 1;
                }
            }
            #[cfg(test)]
            tests::run_before_removal_commit(self);
            txn.commit()
                .context("failed to remove the detection scenarios of a customer")?;
            Ok((had_list, statuses))
        })
    }
}

fn decode(value: &[u8]) -> Result<Row> {
    deserialize(value).context("cannot decode scenario status")
}
