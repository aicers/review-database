//! Answers about restored sensors and marks that suspend their ownership.
use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use rocksdb::{DBAccess, OptimisticTransactionDB, SnapshotWithThreadMode};
use serde::{Deserialize, Serialize};

use super::{META, NodeTable, RESTORE_RECORD, RestoreRecord, txn};
use crate::Map;

pub(super) const ANSWERS: &[u8] = b"sensor confirmation answers";
const MARKS: &[u8] = b"sensor ownership marks";
const REUSED_NAMES: &[u8] = b"reused inactive sensor names";

/// An administrator's answer about a sensor in a restored store.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum SensorAnswer {
    /// The restored customer is correct.
    Correct,
    /// The sensor moved, optionally at this UTC nanosecond timestamp.
    Moved(Option<i64>),
}

/// A sensor given by a node, including its unanswered state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SensorConfirmation {
    /// The sensor name.
    pub sensor: String,
    /// The customer of the node's applied profile.
    pub customer_id: u32,
    /// The stored answer, or none if unanswered.
    pub answer: Option<SensorAnswer>,
}

/// A sensor whose ownership is suspended until its node changes customer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MarkedSensor {
    /// The sensor name.
    pub sensor: String,
    /// The customer of the node's applied profile.
    pub customer_id: u32,
    /// The earliest move boundary retained by the mark, in UTC nanoseconds
    /// since 1970.
    pub since: i64,
}

/// A move time outside the inclusive backup-to-present interval.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("sensor move time is before the backup or after the present")]
pub struct InvalidSensorMoveTime;

/// A name used by a marked node, and the end of that use, if it left the name.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub(super) struct MarkedAlias {
    pub(super) until: Option<i64>,
    pub(super) customers: BTreeSet<u32>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct Mark {
    pub(super) sensor: String,
    pub(super) active: bool,
    pub(super) customer_id: u32,
    pub(super) since: i64,
    pub(super) move_time: Option<i64>,
    /// The rename time of the current name, only if it already had history.
    pub(super) renamed_at: Option<i64>,
    pub(super) aliases: BTreeMap<String, MarkedAlias>,
}

pub(super) type Marks = BTreeMap<u32, Mark>;

#[must_use]
pub(super) fn marked_names(marks: &Marks) -> BTreeSet<&str> {
    marks
        .values()
        .filter(|mark| mark.active)
        .map(|mark| mark.sensor.as_str())
        .collect()
}

pub(super) fn marked_owner(marks: &Marks, sensor: &str) -> Result<Option<(u32, u32)>> {
    if let Some((id, mark)) = marks
        .iter()
        .find(|(_, mark)| mark.active && mark.sensor == sensor)
    {
        return Ok(Some((*id, mark.customer_id)));
    }
    let mut found = marks.iter().filter(|(_, mark)| mark.sensor == sensor);
    let Some((id, mark)) = found.next() else {
        return Ok(None);
    };
    ensure!(
        found.next().is_none(),
        "several marked nodes last used sensor {sensor}"
    );
    Ok(Some((*id, mark.customer_id)))
}

fn validate_marks(marks: &Marks) -> Result<()> {
    let mut names = BTreeSet::new();
    for (id, mark) in marks {
        ensure!(
            mark.aliases.contains_key(&mark.sensor),
            "mark of node {id} has no current name"
        );
        if mark.active {
            ensure!(
                names.insert(mark.sensor.as_str()),
                "several active marks name sensor {}",
                mark.sensor
            );
        }
        for (name, alias) in &mark.aliases {
            ensure!(
                alias.until.is_none() == (mark.active && name == &mark.sensor),
                "mark of node {id} has an invalid boundary for sensor {name}"
            );
            ensure!(
                !alias.customers.is_empty(),
                "mark of node {id} has no customers for sensor {name}"
            );
        }
    }
    Ok(())
}

pub(super) fn meta(db: &OptimisticTransactionDB) -> Result<Map<'_>> {
    Map::open(db, META).context("the meta table must exist")
}

pub(super) fn decode<T: serde::de::DeserializeOwned + Default>(
    value: Option<Vec<u8>>,
) -> Result<T> {
    value
        .map_or_else(|| Ok(T::default()), |v| super::deserialize(&v))
        .context("cannot decode sensor confirmation state")
}

pub(super) fn marks_in(
    db: &OptimisticTransactionDB,
    snapshot: &SnapshotWithThreadMode<'_, impl DBAccess>,
) -> Result<Marks> {
    let marks = decode(
        snapshot
            .get_cf(meta(db)?.cf, MARKS)
            .context("cannot read sensor marks")?,
    )?;
    validate_marks(&marks)?;
    Ok(marks)
}

pub(super) fn marks_for_update(db: &OptimisticTransactionDB, tx: &txn::Txn<'_>) -> Result<Marks> {
    let marks = decode(txn::get_for_update(tx, &meta(db)?, MARKS)?)?;
    validate_marks(&marks)?;
    Ok(marks)
}

pub(super) fn put_marks(
    db: &OptimisticTransactionDB,
    tx: &txn::Txn<'_>,
    marks: &Marks,
) -> Result<()> {
    validate_marks(marks)?;
    txn::put(tx, &meta(db)?, MARKS, &super::serialize(marks)?)
}

/// Returns the marked nodes whose last name another node gave to a customer
/// while absent.
pub(super) fn reused_names_for_update(
    db: &OptimisticTransactionDB,
    tx: &txn::Txn<'_>,
) -> Result<BTreeSet<u32>> {
    decode(txn::get_for_update(tx, &meta(db)?, REUSED_NAMES)?)
}

/// Keeps reuse separate from marks so their stored representation stays readable.
pub(super) fn put_reused_names(
    db: &OptimisticTransactionDB,
    tx: &txn::Txn<'_>,
    reused: &BTreeSet<u32>,
) -> Result<()> {
    txn::put(tx, &meta(db)?, REUSED_NAMES, &super::serialize(reused)?)
}

pub(super) fn clear_answers(db: &OptimisticTransactionDB, tx: &txn::Txn<'_>) -> Result<()> {
    txn::delete(tx, &meta(db)?, ANSWERS)
}

pub(super) fn backup_time(db: &OptimisticTransactionDB, tx: &txn::Txn<'_>) -> Result<i64> {
    let value =
        txn::get_for_update(tx, &meta(db)?, RESTORE_RECORD)?.context("store was never restored")?;
    let record: RestoreRecord = super::deserialize(&value)?;
    Ok(i64::try_from(
        record
            .backup_taken_at
            .min(record.restored_at)
            .as_nanosecond(),
    )?)
}

pub(crate) fn answer(
    db: &OptimisticTransactionDB,
    sensor: &str,
    answer: SensorAnswer,
) -> Result<()> {
    let meta = meta(db)?;
    let nodes = NodeTable::open(db).context("the node tables must exist")?;
    txn::write(db, |tx| {
        let value =
            txn::get_for_update(tx, &meta, RESTORE_RECORD)?.context("store was never restored")?;
        let record: RestoreRecord = super::deserialize(&value)?;
        ensure!(record.confirmation_mode, "confirmation mode is off");
        let mut answers: BTreeMap<String, SensorAnswer> =
            decode(txn::get_for_update(tx, &meta, ANSWERS)?)?;
        ensure!(
            txn::get_for_update(tx, &meta, super::confirmation_release::PLAN)?.is_none()
                || !answers.contains_key(sensor),
            "confirmation release is in progress"
        );
        ensure!(
            nodes.gives_sensor_name_in_transaction(tx, sensor)?,
            "no node gives sensor {sensor}"
        );
        if let SensorAnswer::Moved(Some(time)) = answer {
            let lower = record
                .backup_taken_at
                .min(record.restored_at)
                .as_nanosecond();
            if i128::from(time) < lower || time > super::now_nanos()? {
                return Err(InvalidSensorMoveTime.into());
            }
        }
        if let SensorAnswer::Moved(time) = answer {
            super::confirmation_release::extend_plan(db, tx, sensor, time)?;
        }
        answers.insert(sensor.to_string(), answer);
        txn::put(tx, &meta, ANSWERS, &super::serialize(&answers)?)
    })
}

pub(crate) fn list(db: &OptimisticTransactionDB) -> Result<Vec<SensorConfirmation>> {
    let snapshot = db.snapshot();
    let answers: BTreeMap<String, SensorAnswer> = decode(snapshot.get_cf(meta(db)?.cf, ANSWERS)?)?;
    Ok(NodeTable::open(db)
        .context("the node tables must exist")?
        .raw_sensor_names_in_snapshot(&snapshot)?
        .into_iter()
        .map(|(customer_id, sensor)| SensorConfirmation {
            answer: answers.get(&sensor).copied(),
            customer_id,
            sensor,
        })
        .collect())
}

pub(crate) fn marked(db: &OptimisticTransactionDB) -> Result<Vec<MarkedSensor>> {
    let mut sensors: Vec<_> = marks_in(db, &db.snapshot())?
        .into_values()
        .filter(|mark| mark.active)
        .map(|mark| MarkedSensor {
            sensor: mark.sensor,
            customer_id: mark.customer_id,
            since: mark.since,
        })
        .collect();
    sensors.sort_unstable_by(|a, b| a.sensor.cmp(&b.sensor));
    Ok(sensors)
}
