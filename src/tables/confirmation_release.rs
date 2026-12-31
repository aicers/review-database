//! Restartable application of the answers about restored sensors.
use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use rocksdb::{IteratorMode, OptimisticTransactionDB, WriteOptions};
use serde::{Deserialize, Serialize};

use super::{sensor_confirmation, txn};
use crate::{
    Agent, AgentKind, EngineDocumentRefs, IndexedTable, Store, Table, TimeSeriesGenerationPolicy,
};

pub(super) const PLAN: &[u8] = b"sensor confirmation release";
const GENERATION: &[u8] = b"confirmation restore generation";
const RECEIPT_GUARD: &[u8] = b"confirmation pending guard/";
const POLICY_SENSORS: &[u8] = b"confirmation former policy sensors";
const RECEIPTS_PER_TRANSACTION: usize = 500;
const RECEIPT_PREFIX: &[u8] = b"confirmation pending receipt/";
const EMPTY: &[u8] = b"confirmation empty sources/";

/// The sensor names that still need an answer before release can finish.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("sensors have no confirmation answer: {sensors:?}")]
pub struct UnansweredSensors {
    /// All unanswered sensor names, in name order.
    pub sensors: Vec<String>,
}

/// A record that needs replacement sources after confirmation release.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ConfirmationSourcesRemoved {
    /// A policy that needs at least one sensor before assignment.
    #[error(
        "time series generation policy {id}: sources removed by confirmation release must be replaced first"
    )]
    Policy { id: u32 },
    /// A training definition that needs sources or conversion to an endpoint kind.
    #[error(
        "training definition {name:?}: sources removed by confirmation release must be replaced first"
    )]
    Definition { name: String },
}

/// A frozen move answer and the customer that loses the sensor.
#[derive(Clone, Deserialize, Serialize)]
pub(super) struct Move {
    pub(super) sensor: String,
    pub(super) customer: u32,
    pub(super) answer_time: Option<i64>,
    pub(super) time: i64,
}

/// The durable inputs of a release, independent of partially applied writes.
#[derive(Deserialize, Serialize)]
pub(super) struct Plan {
    pub(super) moves: Vec<Move>,
    policies: BTreeMap<u32, Vec<String>>,
    arrival_boundary: Option<i64>,
}

/// Clears release progress and former policy sensors, leaving receipts for batched cleanup.
pub(super) fn reset(db: &OptimisticTransactionDB, tx: &txn::Txn<'_>) -> Result<()> {
    let meta = sensor_confirmation::meta(db)?;
    txn::delete(tx, &meta, PLAN)?;
    txn::delete(tx, &meta, POLICY_SENSORS)
}

/// Starts a fresh receipt namespace without scanning the previous restore's receipts.
pub(super) fn new_restore(db: &OptimisticTransactionDB, tx: &txn::Txn<'_>) -> Result<()> {
    reset(db, tx)?;
    let meta = sensor_confirmation::meta(db)?;
    let next = generation(db, tx)?
        .checked_add(1)
        .context("restore generation exhausted")?;
    txn::put(tx, &meta, GENERATION, &super::serialize(&next)?)
}

fn generation(db: &OptimisticTransactionDB, tx: &txn::Txn<'_>) -> Result<u64> {
    sensor_confirmation::decode(txn::get_for_update(
        tx,
        &sensor_confirmation::meta(db)?,
        GENERATION,
    )?)
}

fn receipt_prefix(generation: u64) -> Vec<u8> {
    [RECEIPT_PREFIX, &generation.to_be_bytes()].concat()
}

/// Records a receipt only after the caller has found a pending row after upsert.
pub(super) fn received_pending(
    db: &OptimisticTransactionDB,
    tx: &txn::Txn<'_>,
    sensor: &str,
    key: &[u8],
) -> Result<()> {
    let meta = sensor_confirmation::meta(db)?;
    let Some(value) = txn::get_for_update(tx, &meta, super::RESTORE_RECORD)? else {
        return Ok(());
    };
    let record: super::RestoreRecord = super::deserialize(&value)?;
    if record.confirmation_mode {
        // Only a moved sensor's arrivals can invalidate the final receipt scan.
        let guard = [
            RECEIPT_GUARD,
            &super::senta_endpoint::KeyWriter::default()
                .str(sensor)
                .finish(),
        ]
        .concat();
        txn::get_for_update(tx, &meta, &guard)?;
        txn::put(tx, &meta, &guard, b"")?;
        txn::put(
            tx,
            &meta,
            &[&receipt_prefix(generation(db, tx)?), key].concat(),
            b"",
        )?;
    }
    Ok(())
}

/// Removes the current restore's receipt together with its pending row.
pub(super) fn removed_pending(
    db: &OptimisticTransactionDB,
    tx: &txn::Txn<'_>,
    key: &[u8],
) -> Result<()> {
    let meta = sensor_confirmation::meta(db)?;
    let receipt = [&receipt_prefix(generation(db, tx)?), key].concat();
    // Avoid writing anything extra for ordinary observations outside the mode.
    if txn::get_for_update(tx, &meta, &receipt)?.is_some() {
        txn::delete(tx, &meta, &receipt)?;
    }
    Ok(())
}

fn received_keys(
    db: &OptimisticTransactionDB,
    tx: &txn::Txn<'_>,
    moves: &[Move],
) -> Result<BTreeSet<Vec<u8>>> {
    let meta = sensor_confirmation::meta(db)?;
    let namespace = receipt_prefix(generation(db, tx)?);
    let mut keys = BTreeSet::new();
    for sensor in moves.iter().map(|m| &m.sensor).collect::<BTreeSet<_>>() {
        let sensor = super::senta_endpoint::KeyWriter::default()
            .str(sensor)
            .finish();
        txn::get_for_update(tx, &meta, &[RECEIPT_GUARD, &sensor].concat())?;
        let prefix = [&namespace, sensor.as_slice()].concat();
        for row in tx.iterator_cf(
            meta.cf,
            IteratorMode::From(&prefix, rocksdb::Direction::Forward),
        ) {
            let (key, _) = row.context("reading pending observation receipts")?;
            if !key.starts_with(&prefix) {
                break;
            }
            keys.insert(key[namespace.len()..].to_vec());
            txn::delete(tx, &meta, &key)?;
        }
    }
    Ok(keys)
}

/// Deletes stale receipts in independent bounded transactions, including on startup in the mode.
pub(crate) fn cleanup_receipts(db: &OptimisticTransactionDB) -> Result<()> {
    let meta = sensor_confirmation::meta(db)?;
    // Ordinary opens do not need to read restore metadata or commit a transaction.
    let first = db
        .iterator_cf(
            meta.cf,
            IteratorMode::From(RECEIPT_PREFIX, rocksdb::Direction::Forward),
        )
        .next()
        .transpose()
        .context("looking for stale observation receipts")?;
    if first.is_none_or(|(key, _)| !key.starts_with(RECEIPT_PREFIX)) {
        return Ok(());
    }
    let mut from = RECEIPT_PREFIX.to_vec();
    loop {
        let next = txn::write(db, |tx| {
            let active = txn::get_for_update(tx, &meta, super::RESTORE_RECORD)?
                .map(|v| super::deserialize::<super::RestoreRecord>(&v))
                .transpose()?
                .is_some_and(|r| r.confirmation_mode);
            let current = receipt_prefix(generation(db, tx)?);
            let mut last = None;
            for row in tx
                .iterator_cf(
                    meta.cf,
                    IteratorMode::From(&from, rocksdb::Direction::Forward),
                )
                .take(RECEIPTS_PER_TRANSACTION)
            {
                let (key, _) = row.context("reading stale observation receipts")?;
                if !key.starts_with(RECEIPT_PREFIX) {
                    break;
                }
                if !active || !key.starts_with(&current) {
                    txn::delete(tx, &meta, &key)?;
                }
                last = Some([key.as_ref(), &[0]].concat());
            }
            Ok(last)
        })?;
        let Some(next) = next else {
            break;
        };
        from = next;
        #[cfg(test)]
        checkpoint("receipt batch")?;
    }
    Ok(())
}

/// Keeps a policy's former sources in the restore that saw their removal.
pub(super) fn remember_policy(
    db: &OptimisticTransactionDB,
    tx: &txn::Txn<'_>,
    policy: &TimeSeriesGenerationPolicy,
) -> Result<()> {
    let meta = sensor_confirmation::meta(db)?;
    let Some(value) = txn::get_for_update(tx, &meta, super::RESTORE_RECORD)? else {
        return Ok(());
    };
    let record: super::RestoreRecord = super::deserialize(&value)?;
    if record.confirmation_mode {
        let mut former: BTreeMap<u32, BTreeSet<String>> =
            sensor_confirmation::decode(txn::get_for_update(tx, &meta, POLICY_SENSORS)?)?;
        former
            .entry(policy.id)
            .or_default()
            .extend(policy.sensors.iter().cloned());
        txn::put(tx, &meta, POLICY_SENSORS, &super::serialize(&former)?)?;
    }
    Ok(())
}

fn empty_key(kind: &[u8], id: &[u8]) -> Vec<u8> {
    [EMPTY, kind, b"/", id].concat()
}

/// Removes a source restriction after replacement or deletion.
pub(super) fn clear_empty(
    db: &OptimisticTransactionDB,
    tx: &txn::Txn<'_>,
    kind: &[u8],
    id: &[u8],
) -> Result<()> {
    let meta = sensor_confirmation::meta(db)?;
    let key = empty_key(kind, id);
    if txn::get_for_update(tx, &meta, &key)?.is_some() {
        txn::delete(tx, &meta, &key)?;
    }
    Ok(())
}

/// Returns whether release emptied the record and it remains empty.
pub(crate) fn is_released_empty(
    db: &OptimisticTransactionDB,
    tx: &txn::Txn<'_>,
    kind: &[u8],
    id: &[u8],
    empty: bool,
) -> Result<bool> {
    Ok(empty
        && txn::get_for_update(tx, &sensor_confirmation::meta(db)?, &empty_key(kind, id))?
            .is_some())
}

/// Refuses changes to a planned sensor until release finishes.
pub(super) fn check_node_change(
    db: &OptimisticTransactionDB,
    tx: &txn::Txn<'_>,
    names: impl Iterator<Item = impl AsRef<str>>,
) -> Result<()> {
    let meta = sensor_confirmation::meta(db)?;
    if let Some(value) = txn::get_for_update(tx, &meta, PLAN)? {
        let plan: Plan = super::deserialize(&value)?;
        for name in names {
            ensure!(
                !plan.moves.iter().any(|m| m.sensor == name.as_ref()),
                "confirmation release is in progress for sensor {}",
                name.as_ref()
            );
        }
    }
    track_document_change(db, tx)
}

/// Invalidates release scans when an engine document or node changes in the mode.
pub(super) fn track_document_change(db: &OptimisticTransactionDB, tx: &txn::Txn<'_>) -> Result<()> {
    let meta = sensor_confirmation::meta(db)?;
    // New rows have no existing key for the release scan to track.
    if let Some(value) = txn::get_for_update(tx, &meta, super::RESTORE_RECORD)? {
        let record: super::RestoreRecord = super::deserialize(&value)?;
        if record.confirmation_mode {
            txn::put(tx, &meta, super::RESTORE_RECORD, &value)?;
        }
    }
    Ok(())
}

/// Checks all current node sensors, including sensors added after planning.
fn answered_sensors(
    db: &OptimisticTransactionDB,
    tx: &txn::Txn<'_>,
) -> Result<BTreeSet<(u32, String)>> {
    let meta = sensor_confirmation::meta(db)?;
    let answers: BTreeMap<String, sensor_confirmation::SensorAnswer> = sensor_confirmation::decode(
        txn::get_for_update(tx, &meta, sensor_confirmation::ANSWERS)?,
    )?;
    let given = super::NodeTable::open(db)
        .context("node tables must exist")?
        .raw_sensor_names_in_transaction(tx)?;
    let unanswered: BTreeSet<_> = given
        .iter()
        .filter(|(_, s)| !answers.contains_key(s))
        .map(|(_, s)| s.clone())
        .collect();
    ensure!(
        unanswered.is_empty(),
        UnansweredSensors {
            sensors: unanswered.into_iter().collect()
        }
    );
    Ok(given)
}

/// Serializes source-supplying writes with planning and final cleanup.
/// Metadata-only training updates deliberately bypass this guard.
pub(crate) fn check_source_change(
    db: &OptimisticTransactionDB,
    tx: &txn::Txn<'_>,
    sources: &[String],
    text: Option<&str>,
) -> Result<()> {
    let meta = sensor_confirmation::meta(db)?;
    if let Some(value) = txn::get_for_update(tx, &meta, PLAN)? {
        let plan: Plan = super::deserialize(&value)?;
        let moved: BTreeSet<_> = plan.moves.iter().map(|m| m.sensor.as_str()).collect();
        let empty: BTreeSet<_> = IndexedTable::<TimeSeriesGenerationPolicy>::open(db)
            .context("policy table must exist")?
            .scan(tx)?
            .into_iter()
            .filter(|p| {
                !p.sensors.is_empty() && p.sensors.iter().all(|s| moved.contains(s.as_str()))
            })
            .map(|p| p.id.to_string())
            .collect();
        let removed = |s: &str| moved.contains(s) || empty.contains(s);
        ensure!(
            !sources.iter().any(|s| removed(s))
                && text.is_none_or(|t| crate::detection_model::remove_sources(t, &removed) == t),
            "confirmation release is in progress for supplied sources"
        );
    }
    if let Some(value) = txn::get_for_update(tx, &meta, super::RESTORE_RECORD)? {
        let record: super::RestoreRecord = super::deserialize(&value)?;
        if record.confirmation_mode {
            txn::put(tx, &meta, super::RESTORE_RECORD, &value)?;
        }
    }
    Ok(())
}

/// Adds a newly answered moved sensor without discarding frozen policy inputs.
pub(super) fn extend_plan(
    db: &OptimisticTransactionDB,
    tx: &txn::Txn<'_>,
    sensor: &str,
    time: Option<i64>,
) -> Result<()> {
    let meta = sensor_confirmation::meta(db)?;
    let Some(value) = txn::get_for_update(tx, &meta, PLAN)? else {
        return Ok(());
    };
    let mut plan: Plan = super::deserialize(&value)?;
    let effective_time = time.map_or_else(|| sensor_confirmation::backup_time(db, tx), Ok)?;
    for (customer, name) in super::NodeTable::open(db)
        .context("node tables must exist")?
        .raw_sensor_names_in_transaction(tx)?
        .into_iter()
        .filter(|(_, name)| name == sensor)
    {
        plan.moves.push(Move {
            sensor: name,
            customer,
            answer_time: time,
            time: effective_time,
        });
    }
    for policy in IndexedTable::<TimeSeriesGenerationPolicy>::open(db)
        .context("policy table must exist")?
        .scan(tx)?
    {
        plan.policies
            .entry(policy.id)
            .or_default()
            .extend(policy.sensors);
    }
    txn::put(tx, &meta, PLAN, &super::serialize(&plan)?)
}

/// Finds moved answers for current sensors that the durable plan does not cover.
fn missing_moves(
    db: &OptimisticTransactionDB,
    tx: &txn::Txn<'_>,
    given: &BTreeSet<(u32, String)>,
) -> Result<Vec<Move>> {
    let meta = sensor_confirmation::meta(db)?;
    let plan = txn::get_for_update(tx, &meta, PLAN)?
        .map(|value| super::deserialize::<Plan>(&value))
        .transpose()?;
    let answers: BTreeMap<String, sensor_confirmation::SensorAnswer> = sensor_confirmation::decode(
        txn::get_for_update(tx, &meta, sensor_confirmation::ANSWERS)?,
    )?;
    let mut missing = Vec::new();
    for (customer, sensor) in given {
        if plan
            .as_ref()
            .is_some_and(|p| p.moves.iter().any(|m| &m.sensor == sensor))
        {
            continue;
        }
        if let Some(sensor_confirmation::SensorAnswer::Moved(time)) = answers.get(sensor) {
            missing.push(Move {
                sensor: sensor.clone(),
                customer: *customer,
                answer_time: *time,
                time: time.map_or_else(|| sensor_confirmation::backup_time(db, tx), Ok)?,
            });
        }
    }
    Ok(missing)
}

/// Freezes complete answers and original policy sensors durably.
pub(super) fn begin(db: &OptimisticTransactionDB) -> Result<Option<Plan>> {
    let meta = sensor_confirmation::meta(db)?;
    let mut sync = WriteOptions::default();
    sync.set_sync(true);
    txn::write_opt(db, &sync, |tx| {
        let Some(value) = txn::get_for_update(tx, &meta, super::RESTORE_RECORD)? else {
            return Ok(None);
        };
        let record: super::RestoreRecord = super::deserialize(&value)?;
        if !record.confirmation_mode {
            return Ok(None);
        }
        let boundary = txn::get_for_update(tx, &meta, super::restore_record::ARRIVAL_BOUNDARY)?
            .context("damaged restore record: missing event arrival boundary")?;
        let arrival_boundary = super::deserialize(&boundary)
            .context("damaged restore record: invalid event arrival boundary")?;
        let given = answered_sensors(db, tx)?;
        let missing = missing_moves(db, tx, &given)?;
        if let Some(value) = txn::get_for_update(tx, &meta, PLAN)? {
            let mut plan: Plan = super::deserialize(&value)?;
            for m in missing {
                extend_plan(db, tx, &m.sensor, m.answer_time)?;
            }
            if let Some(value) = txn::get_for_update(tx, &meta, PLAN)? {
                plan = super::deserialize(&value)?;
            }
            return Ok(Some(plan));
        }
        let moves = missing;
        let policies = IndexedTable::<TimeSeriesGenerationPolicy>::open(db)
            .context("policy table must exist")?
            .scan(tx)?
            .into_iter()
            .map(|p| (p.id, p.sensors))
            .collect();
        let plan = Plan {
            moves,
            policies,
            arrival_boundary,
        };
        txn::put(tx, &meta, PLAN, &super::serialize(&plan)?)?;
        Ok(Some(plan))
    })
}

/// Applies the frozen release and ends confirmation mode after both databases are synced.
#[allow(clippy::too_many_lines)] // Keep the cross-database boundary and final transaction together.
pub(crate) fn release(store: &Store) -> Result<()> {
    let db = store.states.db();
    let meta = sensor_confirmation::meta(db)?;
    let mut sync = WriteOptions::default();
    sync.set_sync(true);
    let plan = begin(db)?;
    let Some(plan) = plan else {
        return cleanup_receipts(db);
    };
    #[cfg(test)]
    checkpoint("plan")?;
    let events = store.events();
    // Ingestion commits under this lock, including the endpoint writer. Keep
    // it until the mode is off, so no arrival falls between deletion and release.
    let arrival_guard = events.lock_arrival();
    // Another release may have finished while this caller waited for ingestion.
    if super::restore_record::read(db)?.is_none_or(|record| !record.confirmation_mode) {
        drop(arrival_guard);
        return cleanup_receipts(db);
    }
    let frozen = super::serialize(&plan)?;
    ensure!(
        meta.get(PLAN)?
            .as_ref()
            .is_some_and(|stored| stored.as_ref() == frozen.as_slice()),
        "restore changed during confirmation release"
    );
    if !plan.moves.is_empty() {
        // Policies can gain sensors after planning, including between retries.
        // Read them after locking arrivals: no event can arrive after this
        // snapshot until the mode is off. Keep frozen sensors too, for policies
        // that lost them since planning.
        let mut policy_sensors = plan.policies.clone();
        let snapshot = db.snapshot();
        let former: BTreeMap<u32, BTreeSet<String>> = sensor_confirmation::decode(
            snapshot
                .get_cf(meta.cf, POLICY_SENSORS)
                .context("reading former policy sensors")?,
        )?;
        for (id, sensors) in former {
            policy_sensors.entry(id).or_default().extend(sensors);
        }
        for policy in IndexedTable::<TimeSeriesGenerationPolicy>::open(db)
            .context("policy table must exist")?
            .scan_in_snapshot(&snapshot)?
        {
            policy_sensors
                .entry(policy.id)
                .or_default()
                .extend(policy.sensors);
        }
        #[cfg(test)]
        checkpoint("policy snapshot")?;
        events.remove_restored(plan.arrival_boundary, |record| {
            let event = record.event();
            let end = match &event.target {
                review_protocol::types::Target::RawEvent { time, .. } => *time,
                review_protocol::types::Target::Subject { window, .. } => window.end,
            };
            let end = if matches!(
                event.detail,
                review_protocol::types::Detail::ScenarioMatch(_)
                    | review_protocol::types::Detail::PolicyScenarioMatch(_)
            ) {
                event.time
            } else {
                end
            };
            let sensors = event_sensors(event);
            plan.moves.iter().any(|m| {
                record.stamp().customer_id == m.customer
                    && end.as_nanosecond() >= i128::from(m.time)
                    && (sensors.contains(&m.sensor.as_str())
                        || (event.sensor.is_none()
                            && event
                                .detail
                                .time_series_id()
                                .and_then(|id| id.split('/').next()?.parse::<u32>().ok())
                                .and_then(|id| policy_sensors.get(&id))
                                .is_some_and(|sensors| sensors.contains(&m.sensor))))
            })
        })?;
    }
    #[cfg(test)]
    checkpoint("events")?;
    txn::write_opt(db, &sync, |tx| {
        // Conflict with a new restore, answers, and observation ingestion.
        let Some(value) = txn::get_for_update(tx, &meta, super::RESTORE_RECORD)? else {
            return Ok(());
        };
        let mut record: super::RestoreRecord = super::deserialize(&value)?;
        if !record.confirmation_mode {
            return Ok(());
        }
        ensure!(
            txn::get_for_update(tx, &meta, PLAN)?.as_deref() == Some(frozen.as_slice()),
            "restore changed during confirmation release"
        );
        let given = answered_sensors(db, tx)?;
        ensure!(
            missing_moves(db, tx, &given)?.is_empty(),
            "new moved sensors appeared during confirmation release; repeat release to apply them"
        );
        if plan.moves.is_empty() {
            record.confirmation_mode = false;
            txn::put(
                tx,
                &meta,
                super::RESTORE_RECORD,
                &super::serialize(&record)?,
            )?;
            return reset(db, tx);
        }
        let sensors: BTreeSet<_> = plan.moves.iter().map(|m| m.sensor.clone()).collect();
        let history =
            super::SensorCustomerTable::open(db).context("sensor history table must exist")?;
        for m in &plan.moves {
            history.mark_sensor(tx, &m.sensor, m.answer_time)?;
        }
        #[cfg(test)]
        checkpoint("marks")?;
        let policies = IndexedTable::<TimeSeriesGenerationPolicy>::open(db)
            .context("policy table must exist")?;
        let mut empty = BTreeSet::new();
        for scanned in policies.scan(tx)? {
            let Some(mut policy) = policies.get_by_id_in_transaction(scanned.id, tx)? else {
                continue;
            };
            let before = policy.sensors.len();
            policy.sensors.retain(|s| !sensors.contains(s));
            if before != policy.sensors.len() {
                if policy.sensors.is_empty() {
                    empty.insert(policy.id);
                    policy.assignee = None;
                    txn::put(
                        tx,
                        &meta,
                        &empty_key(b"policy", &policy.id.to_be_bytes()),
                        b"",
                    )?;
                }
                policies.put_row(tx, &policy)?;
            }
        }
        #[cfg(test)]
        checkpoint("policies")?;
        #[cfg(test)]
        super::run_hook(super::HookPoint::ReleasePolicies, db);
        let removed =
            |s: &str| sensors.contains(s) || s.parse::<u32>().is_ok_and(|id| empty.contains(&id));
        let definitions =
            super::TrainingDefinitions::open(db).context("training definitions must exist")?;
        for scanned in definitions.scan(tx)? {
            let Some(mut d) = definitions.get_for_update(tx, &scanned.name)? else {
                continue;
            };
            let original = d.clone();
            d.sources.retain(|s| !removed(s));
            d.definition = clean_text(&d.definition, &removed)?;
            if d != original {
                if d.sources.is_empty()
                    && (!original.sources.is_empty() || original.definition != d.definition)
                {
                    txn::put(tx, &meta, &empty_key(b"definition", d.name.as_bytes()), b"")?;
                }
                definitions.put(tx, &d)?;
            }
        }
        #[cfg(test)]
        super::run_hook(super::HookPoint::ReleaseDefinitions, db);
        clean_agents(db, tx, &removed)?;
        let instances = super::EngineInstances::open(db).context("engine instances must exist")?;
        for (instance, _) in instances.scan(tx)? {
            let Some(mut row) = instances.get_for_update(
                tx,
                &super::engine_instance_key(instance.node_id, &instance.agent_key),
            )?
            else {
                continue;
            };
            let before = (row.applied.clone(), row.pending.clone());
            clean_refs(&mut row.applied, &removed);
            clean_refs(&mut row.pending, &removed);
            if before.0 == row.applied && before.1 == row.pending {
                continue;
            }
            row.retain_named_statuses();
            instances.put(
                tx,
                &super::engine_instance_key(instance.node_id, &instance.agent_key),
                &row,
            )?;
        }
        #[cfg(test)]
        checkpoint("documents")?;
        let keys = received_keys(db, tx, &plan.moves)?;
        #[cfg(test)]
        checkpoint("receipts")?;
        super::Dai::open(db)
            .context("DAI tables must exist")?
            .release_pending(tx, &plan.moves, &keys)?;
        #[cfg(test)]
        checkpoint("pending")?;
        record.confirmation_mode = false;
        txn::put(
            tx,
            &meta,
            super::RESTORE_RECORD,
            &super::serialize(&record)?,
        )?;
        reset(db, tx)
    })?;
    drop(arrival_guard);
    #[cfg(test)]
    checkpoint("mode off")?;
    cleanup_receipts(db)
}

/// Returns every sensor explicitly named by an event, independent of the entry's time.
#[allow(clippy::too_many_lines)] // Every detail variant must explicitly decide its sensors.
fn event_sensors(event: &review_protocol::types::DetectionEvent) -> Vec<&str> {
    use review_protocol::types::Detail;

    let mut sensors: Vec<_> = event.sensor.as_deref().into_iter().collect();
    match &event.detail {
        Detail::EndpointTelemetryGap(detail) => {
            sensors.push(&detail.network_sensor);
        }
        Detail::SourceConcentratedOutlier(detail) => {
            sensors.extend(detail.representatives.iter().map(|r| r.sensor.as_str()));
        }
        Detail::ClusterNovelty(detail) => {
            sensors.extend(detail.representatives.iter().map(|r| r.sensor.as_str()));
        }
        Detail::ClusterInflowSurge(detail) => {
            sensors.extend(detail.representatives.iter().map(|r| r.sensor.as_str()));
        }
        Detail::EmergingPattern(detail) => {
            sensors.extend(detail.representatives.iter().map(|r| r.sensor.as_str()));
        }
        Detail::NetworkPasswordSpray(detail) => {
            sensors.extend(detail.servers.iter().map(|s| s.sensor.as_str()));
        }
        Detail::NetworkPasswordGuessing(detail) => {
            sensors.extend(detail.servers.iter().map(|s| s.sensor.as_str()));
        }
        Detail::AccountEnumeration(detail) => {
            sensors.extend(detail.servers.iter().map(|s| s.sensor.as_str()));
        }
        Detail::NetworkKerberoasting(detail) => {
            sensors.extend(detail.servers.iter().map(|s| s.sensor.as_str()));
        }
        Detail::AsRepRoasting(detail) => {
            sensors.extend(detail.servers.iter().map(|s| s.sensor.as_str()));
        }
        Detail::RogueIpv6Router(detail) => {
            sensors.extend(detail.segments.iter().map(|s| s.sensor.as_str()));
            sensors.extend(detail.learned.iter().map(|r| r.segment.sensor.as_str()));
        }
        Detail::Ipv6AddressConflict(detail) => {
            sensors.push(&detail.segment.sensor);
        }
        Detail::RemoteFileEncryption(detail) => {
            sensors.extend(detail.servers.iter().map(|s| s.sensor.as_str()));
        }
        Detail::CredentialStoreRead(detail) => {
            sensors.extend(detail.servers.iter().map(|s| s.sensor.as_str()));
        }
        Detail::ReverseConnection(detail) => {
            sensors.extend([
                detail.inbound.sensor.as_str(),
                detail.outbound.sensor.as_str(),
            ]);
        }
        Detail::WatchlistMatch(_)
        | Detail::CryptocurrencyMiningPool(_)
        | Detail::LockyRansomware
        | Detail::SuspiciousTlsTraffic
        | Detail::PortScan(_)
        | Detail::MultiHostPortScan(_)
        | Detail::ExternalDdos(_)
        | Detail::RdpBruteForce(_)
        | Detail::FtpBruteForce(_)
        | Detail::RepeatedHttpSessions(_)
        | Detail::FtpPlainText
        | Detail::LdapPlainText
        | Detail::NonBrowser
        | Detail::TorExitNode
        | Detail::DomainGenerationAlgorithm
        | Detail::DnsCovertChannel
        | Detail::UnusualDestinationPattern(_)
        | Detail::LabelDbMatch(_)
        | Detail::FarOutlier(_)
        | Detail::WindowOutlier(_)
        | Detail::EtSignature(_)
        | Detail::EtPolicySignature(_)
        | Detail::SigmaSignature(_)
        | Detail::ArpDhcpMismatch(_)
        | Detail::RogueDhcpServer(_)
        | Detail::ThreatFeedMatch(_)
        | Detail::AgenticAttackSignature(_)
        | Detail::AgenticAttackIndicator(_)
        | Detail::HostLogonBruteForce(_)
        | Detail::PasswordSpray(_)
        | Detail::DefenderAlert(_)
        | Detail::Kerberoasting(_)
        | Detail::HostStateChange(_)
        | Detail::RepeatedOutlier(_)
        | Detail::EndpointVerdict(_)
        | Detail::CustomerFirstSeenBinary(_)
        | Detail::WindowClusterNovelty(_)
        | Detail::WindowClusterShift(_)
        | Detail::TimeOfWeekDeviation(_)
        | Detail::TimeSeriesFirstSeen(_)
        | Detail::ScenarioMatch(_)
        | Detail::PolicyScenarioMatch(_)
        | Detail::PeriodicConnections(_)
        | Detail::LargeOutboundTransfer(_)
        | Detail::NewDestinationUpload(_)
        | Detail::RemoteExecutionFirstSeen(_)
        | Detail::RemoteAdminFirstSeen(_)
        | Detail::RemoteAdminFanOut(_)
        | Detail::ListedAddressLogon(_)
        | Detail::RoastedAccountLogon(_)
        | Detail::SnortSignature(_)
        | Detail::YaraSignature(_) => {}
    }
    sensors
}

fn clean_refs(refs: &mut EngineDocumentRefs, removed: &impl Fn(&str) -> bool) {
    refs.detectors.retain_mut(|d| {
        let before = d.sources.len();
        d.sources.retain(|s| !removed(s));
        before == 0 || !d.sources.is_empty()
    });
}

fn clean_agents(
    db: &OptimisticTransactionDB,
    tx: &txn::Txn<'_>,
    removed: &impl Fn(&str) -> bool,
) -> Result<()> {
    let agents = Table::<Agent>::open(db).context("agents must exist")?;
    for entry in tx.iterator_cf(agents.raw().cf, IteratorMode::Start) {
        let (key, _) = entry.context("reading engine agents")?;
        let Some(stored) = agents.get_for_update(tx, &key)? else {
            continue;
        };
        if !matches!(
            stored.kind,
            AgentKind::Unsupervised | AgentKind::SemiSupervised
        ) {
            continue;
        }
        let mut new = stored.clone();
        for slot in [&mut new.config, &mut new.draft] {
            if let Some(config) = slot {
                let text = clean_text(config.as_ref(), removed)?;
                if text != config.as_ref() {
                    *slot = Some(crate::AgentConfig::try_from(text)?);
                }
            }
        }
        if new != stored {
            if new.config != stored.config {
                super::ConfigRevisions::open(db)
                    .context("revision tables must exist")?
                    .record_cleaned(tx, &new)?;
            }
            agents.write_cleaned_documents(tx, &new)?;
        }
    }
    Ok(())
}

fn clean_text(text: &str, removed: &impl Fn(&str) -> bool) -> Result<String> {
    let cleaned = crate::detection_model::remove_sources(text, removed);
    if cleaned != text {
        cleaned
            .parse::<toml::Table>()
            .context("validating TOML after removing sources")?;
    }
    Ok(cleaned)
}

#[cfg(test)]
mod tests {
    fn clean_text(text: &str, removed: &impl Fn(&str) -> bool) -> String {
        super::clean_text(text, removed).unwrap()
    }

    #[test]
    fn cleans_every_toml_container_and_preserves_other_detectors() {
        let removed = |s: &str| matches!(s, "piglet.moved" | "42");
        let keep = "[[detectors]]\nid = 3\nsources = ['keep'] # unchanged\nthreshold = 0.234\n";
        let text = format!(
            "# header\n[[detectors]]\nid=1\nsources=['piglet.moved']\n[[detectors]]\nid=2\nsources=['piglet.moved', 'keep']\nsource_sensors={{ '42'=['piglet.moved'], '43'=['piglet.moved','keep'] }}\n{keep}"
        );
        let crlf = text.replace('\n', "\r\n");
        assert!(clean_text(&crlf, &removed).ends_with(&keep.replace('\n', "\r\n")));
        let no_newline = text.trim_end();
        assert!(!clean_text(no_newline, &removed).ends_with('\n'));
        let cleaned = clean_text(&text, &removed);
        assert!(cleaned.ends_with(keep), "{cleaned}");
        let value: toml::Table = cleaned.parse().unwrap();
        let detectors = value["detectors"].as_array().unwrap();
        assert_eq!(detectors.len(), 2);
        assert_eq!(detectors[0]["sources"].as_array().unwrap().len(), 1);
        assert!(detectors[0]["source_sensors"].get("42").is_none());
        for text in [
            "detectors=[{id=1,sources=['piglet.moved']},{id=2,sources=['keep']}]",
            "detectors=[{id=1,sources=['piglet.moved','keep']}]",
            "time_series_sources=['42','43']\n[time_series_policies.42]\nsensors=['piglet.moved']\n[time_series_policies.43]\nsensors=['piglet.moved','keep']\n",
            "time_series_sources=['42','43']\ntime_series_policies={42={sensors=['piglet.moved']},43={sensors=['piglet.moved','keep']}}",
            "sources=['piglet.moved','keep']\n[extra]\nvalue='unchanged'",
            "sources=['keep', 'piglet.moved',]",
            "sources=['keep' # a, b\n, 'piglet.moved']",
            "sources=['keep' # a, b\n, 'piglet.moved',]",
            "[[detectors]]\nid=1\nsources=['keep' # a, b\n, 'piglet.moved']",
            "sources=['keep' # a, b\n, 'piglet.moved', 'piglet.moved']",
            "detectors=[{id=1,sources=['keep'],source_sensors.42=['piglet.moved'],source_sensors.43=['piglet.moved','keep']}]",
            "sources=['piglet.moved', 'keep', 'piglet.moved']",
            "sources=['piglet.moved',]",
            "time_series_policies={42.sensors=['piglet.moved'],43.sensors=['piglet.moved','keep'],43.slot_size='keep'}",
            "time_series_policies.42.sensors=['piglet.moved']\ntime_series_policies.43.sensors=['piglet.moved','keep']",
            "[[detectors]]\nid=1\nsources=['piglet.moved']\n[detectors.rule_likeness]\nenabled=true\n[[detectors]]\nid=2\nsources=['keep']",
        ] {
            let cleaned = clean_text(text, &removed);
            assert!(!cleaned.contains("piglet.moved"), "{cleaned}");
            assert!(cleaned.parse::<toml::Table>().is_ok(), "{cleaned}");
            assert_eq!(clean_text(&cleaned, &removed), cleaned);
        }
        for text in [
            "invalid = [",
            "# untouched\nsources = ['keep']\n",
            "[[detectors]]\nid=1\nendpoint_scope='all'\n",
        ] {
            assert_eq!(clean_text(text, &removed), text);
        }
    }
}

#[cfg(test)]
thread_local! {
    static FAILURE: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(super) fn fail_at(step: &'static str) {
    FAILURE.set(Some(step));
}

#[cfg(test)]
fn checkpoint(step: &str) -> Result<()> {
    if FAILURE.get() == Some(step) {
        FAILURE.set(None);
        anyhow::bail!("injected release failure at {step}");
    }
    Ok(())
}
