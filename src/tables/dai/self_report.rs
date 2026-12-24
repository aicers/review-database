//! The *self-report* of a device: what an endpoint on it reports of its host in
//! its os and hardware tables, as its classification takes it over, and when a
//! device is computed again because of these tables.
//!
//! [`DaiDeviceClassification`](crate::DaiDeviceClassification) has the rules of
//! the values. This module reads the tables, and never a software or port
//! table.
//!
//! # When a device is computed again
//!
//! A stored classification says which os and hardware tables of the device's
//! endpoints it was computed with ([`ClassificationRow::seen`]), used or not.
//! [`Dai::follow_state_tables`], a step of the processing of endpoints (see
//! `endpoint_link`), compares them with those stored now, and computes the
//! device again if one was stored since, became usable since, or is of an
//! endpoint that left the device. Going by what is stored rather than by a
//! record in memory, it finds the same after a restart.
//!
//! A table that was usable without a gap and is confirmed is no reason, however
//! long ago the computation was, and even if its endpoint is now the one
//! confirmed last. It writes nothing either. A gap is
//!
//! - more than 30 days between two confirmations of the table that follow each
//!   other, the time it was taken at included; or
//! - a time in which the endpoint's key counted as duplicated.
//!
//! A table confirmed after a gap became usable again, and the device is
//! computed, also if nothing computed it while the table was not usable. The
//! head of a table says since when it has no gap (see `host_state`), and the
//! classification keeps what it said at the computation: the two differ if
//! there was one since. Only confirmations stored with the table count, so one
//! left out because it is at most an hour later than the stored one closes no
//! gap.
//!
//! No write happens when a table stops being usable. A caller looks for the
//! devices whose classification used such a table
//! ([`Dai::expired_self_reports`]) and has them computed
//! ([`Dai::recompute_self_reports`]).
//!
//! # Concurrency
//!
//! A computation reads the tables untracked, after it read the classification
//! for update. A table stored while it runs is not missed: the processing of the
//! endpoint, which reads the heads of its tables and the classification for
//! update, finds that the stored classification does not have it.
//!
//! No error message or log line here holds a text of a table.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
};

use anyhow::{Context, Result, bail, ensure};
use review_protocol::types::{
    DaiHostOsFamily, DaiHostRows, DaiHostTable, DaiHostTableId, DaiObservationKind,
};
use rocksdb::IteratorMode;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Dai, DaiRead, Txn,
    change_feed::{FeedChange, is_learning},
    classify::Classifier,
    customer_key,
    device::{ChangeSource, DeviceEdits, DeviceRow, decode_device_key},
    endpoint::EndpointRow,
    host_state::HeadRow,
    kind_number,
};
use crate::classification::{
    ClassificationTables, DaiDeviceClassification, DaiOsFamily, SelfReport,
};

/// The most devices one
/// [`Store::recompute_dai_self_reports`](crate::Store::recompute_dai_self_reports)
/// call takes.
pub const DAI_SELF_REPORT_MAX_DEVICES: usize = 100;

/// The stored value of a `dai device classification` row.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct ClassificationRow {
    pub(super) result: DaiDeviceClassification,
    /// The tables of the endpoints on the device when it was computed, of those
    /// that had one.
    pub(super) seen: BTreeMap<Uuid, SeenTables>,
}

/// The os and the hardware table of an endpoint as a computation saw them.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct SeenTables {
    os: Option<SeenTable>,
    hardware: Option<SeenTable>,
}

/// What tells a stored table from the others of its endpoint and from itself
/// before a gap, with whether it was usable when the device was computed.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct SeenTable {
    taken_at: i64,
    content_hash: String,
    /// Since when it was usable without a gap; see
    /// [`HeadRow::unbroken_since`].
    unbroken_since: i64,
    usable: bool,
}

impl SeenTable {
    /// Returns whether a computation that saw `before` in the place of this
    /// table has to be made again: the table was stored or became usable since.
    ///
    /// One that was usable then and had a gap since may have been computed
    /// without, or not at all.
    fn is_news(&self, before: Option<&Self>) -> bool {
        before.is_none_or(|before| {
            (self.taken_at, &self.content_hash) != (before.taken_at, &before.content_hash)
                || (self.usable && !(before.usable && self.unbroken_since == before.unbroken_since))
        })
    }
}

/// A stored os or hardware table.
struct StateTable {
    seen: SeenTable,
    confirmed_at: i64,
}

impl StateTable {
    fn new(head: HeadRow, endpoint: &EndpointRow, now: i64) -> Self {
        Self {
            seen: SeenTable {
                usable: endpoint.is_usable(head.confirmed_at, now),
                taken_at: head.taken_at,
                content_hash: head.content_hash,
                unbroken_since: head.unbroken_since,
            },
            confirmed_at: head.confirmed_at,
        }
    }
}

/// The stored os and hardware table of an endpoint.
struct EndpointTables {
    os: Option<StateTable>,
    hardware: Option<StateTable>,
}

/// The os and hardware tables of the endpoints of a device, read at one time.
pub(super) struct StateTables {
    /// The time they were read at.
    now: i64,
    /// Each endpoint of the device with its tables.
    endpoints: BTreeMap<Uuid, EndpointTables>,
}

impl StateTables {
    /// Returns the endpoint whose self-report is that of the device, with its
    /// usable tables, or `None` if no os table is usable.
    fn used(&self) -> Option<UsedTables<'_>> {
        fn usable(table: Option<&StateTable>) -> Option<&StateTable> {
            table.filter(|table| table.seen.usable)
        }
        self.endpoints
            .iter()
            .filter_map(|(endpoint, tables)| {
                Some(UsedTables {
                    endpoint: *endpoint,
                    os: usable(tables.os.as_ref())?,
                    hardware: usable(tables.hardware.as_ref()),
                })
            })
            .max_by_key(|used| (used.os.confirmed_at, Reverse(used.endpoint)))
    }

    /// Returns the time of a change these tables cause: when the later one of
    /// those used was confirmed, or the time they were read at if none is.
    fn change_time(&self) -> i64 {
        self.used().map_or(self.now, |used| {
            let os = used.os.confirmed_at;
            used.hardware
                .map_or(os, |hardware| hardware.confirmed_at.max(os))
        })
    }

    /// Returns whether a computation that saw `before` has to be made again.
    fn are_news(&self, before: &BTreeMap<Uuid, SeenTables>) -> bool {
        let is_news = |table: Option<&StateTable>, before: Option<&SeenTable>| {
            table.is_some_and(|table| table.seen.is_news(before))
        };
        let left = |endpoint| !self.endpoints.contains_key(endpoint);
        before.keys().any(left)
            || self.endpoints.iter().any(|(endpoint, tables)| {
                let before = before.get(endpoint);
                is_news(tables.os.as_ref(), before.and_then(|seen| seen.os.as_ref()))
                    || is_news(
                        tables.hardware.as_ref(),
                        before.and_then(|seen| seen.hardware.as_ref()),
                    )
            })
    }

    /// Returns what the stored classification keeps of the tables.
    pub(super) fn into_seen(self) -> BTreeMap<Uuid, SeenTables> {
        self.endpoints
            .into_iter()
            .map(|(endpoint, tables)| {
                let seen = SeenTables {
                    os: tables.os.map(|table| table.seen),
                    hardware: tables.hardware.map(|table| table.seen),
                };
                (endpoint, seen)
            })
            .filter(|(_, seen)| *seen != SeenTables::default())
            .collect()
    }
}

/// The endpoint whose self-report is that of a device, with its usable tables.
struct UsedTables<'a> {
    endpoint: Uuid,
    os: &'a StateTable,
    hardware: Option<&'a StateTable>,
}

/// The source of the changes a table makes to a device.
pub(super) fn table_source() -> ChangeSource {
    ChangeSource::Observation(kind_number(DaiObservationKind::HostState))
}

impl Dai<'_> {
    /// Returns the os and hardware tables of the endpoints of the device whose
    /// row is `row`, as `reader` sees them at `now`.
    pub(super) fn state_tables(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        row: &DeviceRow,
        now: i64,
    ) -> Result<StateTables> {
        let mut endpoints = BTreeMap::new();
        for endpoint in row.endpoints()? {
            let row = self
                .endpoint_seen_by(reader, customer, endpoint)?
                .unwrap_or_default();
            let stored = |table| -> Result<Option<StateTable>> {
                let id = DaiHostTableId { endpoint, table };
                let head = self.host_table_head_seen_by(reader, customer, id)?;
                Ok(head.map(|head| StateTable::new(head, &row, now)))
            };
            let tables = EndpointTables {
                os: stored(DaiHostTable::Os)?,
                hardware: stored(DaiHostTable::Hardware)?,
            };
            endpoints.insert(endpoint, tables);
        }
        Ok(StateTables { now, endpoints })
    }

    /// Returns the self-report the tables `read`, which `reader` sees, give
    /// their device by the pack of `tables`, or `None` without a usable os
    /// table.
    pub(super) fn self_report(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        read: &StateTables,
        tables: &ClassificationTables,
    ) -> Result<Option<SelfReport>> {
        let Some(used) = read.used() else {
            return Ok(None);
        };
        let endpoint = used.endpoint;
        let rows =
            |table| self.host_table_rows(reader, customer, DaiHostTableId { endpoint, table });
        let DaiHostRows::Os(os) = rows(DaiHostTable::Os)? else {
            bail!("the os table of an endpoint has rows of another one");
        };
        let hardware = if used.hardware.is_some() {
            let DaiHostRows::Hardware(hardware) = rows(DaiHostTable::Hardware)? else {
                bail!("the hardware table of an endpoint has rows of another one");
            };
            hardware
        } else {
            Vec::new()
        };
        Ok(Some(SelfReport::new(
            tables,
            endpoint,
            self.enrolled_os_family(reader, customer, endpoint)?,
            os.first(),
            hardware.first(),
        )))
    }

    /// Returns the OS family `endpoint` was enrolled with. If the enrollment is
    /// gone or names neither Windows nor Linux, it is that of its status
    /// reports.
    pub(super) fn enrolled_os_family(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        endpoint: Uuid,
    ) -> Result<Option<DaiOsFamily>> {
        let enrolled = self.senta_endpoint_in(reader, endpoint)?;
        let by_enrollment = enrolled.and_then(|enrolled| {
            [DaiOsFamily::Windows, DaiOsFamily::Linux]
                .into_iter()
                .find(|family| enrolled.os.trim().eq_ignore_ascii_case(&family.to_string()))
        });
        if by_enrollment.is_some() {
            return Ok(by_enrollment);
        }
        Ok(self
            .endpoint_seen_by(reader, customer, endpoint)?
            .and_then(|row| row.os_family)
            .map(|family| match family {
                DaiHostOsFamily::Windows => DaiOsFamily::Windows,
                DaiHostOsFamily::Linux => DaiOsFamily::Linux,
            }))
    }

    /// Computes `device` again within `txn` at `now` if its stored
    /// classification does not have all os and hardware tables of its endpoints
    /// as they are, and writes what that changes to the change feed. If it has
    /// them, whatever confirmed them since, nothing is written.
    ///
    /// The caller has read the heads of the tables it goes by for update.
    pub(super) fn follow_state_tables(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        device: Uuid,
        now: i64,
    ) -> Result<()> {
        let mut edits = DeviceEdits::default();
        let edit = edits.existing(self, txn, customer, device)?;
        let stored = self
            .lock_classification_row(txn, customer, device)?
            .unwrap_or_default();
        let tables = self.state_tables(txn, customer, &edit.row, now)?;
        if !tables.are_news(&stored.seen) {
            return Ok(());
        }
        edit.mark_inputs_changed();
        self.flush_table_changes(txn, customer, edits, tables.change_time(), now)
    }

    /// Writes `edits`, the changes tables confirmed at `time` make, within `txn`
    /// at `now`, and appends those of the type, the OS family and the roles of a
    /// device to the change feed, as an observation of that time does.
    ///
    /// Nothing of a new device is: an operator approved its endpoint.
    pub(super) fn flush_table_changes(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        edits: DeviceEdits,
        time: i64,
        now: i64,
    ) -> Result<()> {
        let classifier = Classifier::new(now);
        let mut changes =
            edits.flush_collecting(self, txn, customer, table_source(), time, &classifier)?;
        let created: BTreeSet<Uuid> = changes
            .iter()
            .filter_map(|change| match change {
                FeedChange::NewDevice { device } => Some(*device),
                _ => None,
            })
            .collect();
        changes.retain(|change| match change {
            FeedChange::NewDevice { device }
            | FeedChange::DeviceTypeChanged { device, .. }
            | FeedChange::OsChanged { device, .. }
            | FeedChange::RolesChanged { device, .. } => !created.contains(device),
            _ => true,
        });
        if changes.is_empty() || is_learning(&self.host_settings(txn, customer)?, time) {
            return Ok(());
        }
        self.append_changes(txn, customer, now, time, changes)
    }

    // ---- Tables that stopped being usable ----

    /// Returns whether `endpoint` has a table `table` that is usable at `now`,
    /// as `reader` sees it.
    pub(super) fn is_table_usable(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        id: DaiHostTableId,
        now: i64,
    ) -> Result<bool> {
        let Some(head) = self.host_table_head_seen_by(reader, customer, id)? else {
            return Ok(false);
        };
        Ok(self
            .endpoint_seen_by(reader, customer, id.endpoint)?
            .unwrap_or_default()
            .is_usable(head.confirmed_at, now))
    }

    /// Returns, in id order, the customer's devices whose classification used a
    /// table that is not usable at `now`, as
    /// [`Store::dai_expired_self_reports`](crate::Store::dai_expired_self_reports)
    /// describes.
    pub(crate) fn expired_self_reports(&self, customer: u32, now: i64) -> Result<Vec<Uuid>> {
        let snapshot = self.db.snapshot();
        let mut opts = rocksdb::ReadOptions::default();
        opts.set_iterate_range(rocksdb::PrefixRange(customer_key(customer)));
        let mut expired = Vec::new();
        for entry in snapshot.iter_rows(&self.classifications, opts, IteratorMode::Start) {
            let (key, value) = entry.context("cannot read DAI device classifications")?;
            let row: ClassificationRow = super::super::deserialize(&value)?;
            let Some(endpoint) = row.result.self_report else {
                continue;
            };
            let used_hardware = row
                .seen
                .get(&endpoint)
                .and_then(|tables| tables.hardware.as_ref())
                .is_some_and(|table| table.usable);
            let usable = |table| {
                let id = DaiHostTableId { endpoint, table };
                self.is_table_usable(&snapshot, customer, id, now)
            };
            if !usable(DaiHostTable::Os)? || (used_hardware && !usable(DaiHostTable::Hardware)?) {
                expired.push(decode_device_key(&key)?.1);
            }
        }
        Ok(expired)
    }

    /// Computes `devices` again at `now`, each in a transaction of its own, as
    /// [`Store::recompute_dai_self_reports`](crate::Store::recompute_dai_self_reports)
    /// describes.
    pub(crate) fn recompute_self_reports(
        &self,
        customer: u32,
        devices: &[Uuid],
        now: i64,
    ) -> Result<()> {
        ensure!(
            devices.len() <= DAI_SELF_REPORT_MAX_DEVICES,
            "at most {DAI_SELF_REPORT_MAX_DEVICES} devices are computed at once, not {}",
            devices.len()
        );
        for device in devices.iter().copied().collect::<BTreeSet<_>>() {
            let is_on = self.write_if(|txn| {
                if !self
                    .host_settings(txn, customer)?
                    .device_account_identification
                {
                    return Ok((false, false));
                }
                let mut edits = DeviceEdits::default();
                // One merged away was computed with the device it is now.
                let Some(edit) = edits.get(self, txn, customer, device)? else {
                    return Ok((true, false));
                };
                edit.mark_inputs_changed();
                let time = self
                    .state_tables(txn, customer, &edit.row, now)?
                    .change_time();
                let classifier = Classifier::new(now);
                edits.flush(self, txn, customer, table_source(), time, &classifier)?;
                #[cfg(test)]
                super::run_before_commit_hook(self.db);
                Ok((true, true))
            })?;
            if !is_on {
                break;
            }
        }
        Ok(())
    }
}
