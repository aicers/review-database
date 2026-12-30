//! The tables of the alerts.
//!
//! Three column families and two counters in `meta` make up one table,
//! [`AlertTable`]:
//!
//! | Family | Key | Value |
//! | --- | --- | --- |
//! | `alerts` | number | the [`Alert`] |
//! | `alert events` | event number | the [`AlertEvent`] |
//! | `alert indexes` | a byte for the index, then as below | |
//!
//! | Index | Key | Value |
//! | --- | --- | --- |
//! | [`OPEN`] | kind and target | the number of the open alert |
//! | [`OPENED`] | time of opening, number | empty |
//! | [`OPENED_OF_CUSTOMER`] | customer or none, time of opening, number | empty |
//! | [`CLOSED`] | time of closing, number | empty |
//! | [`CLOSED_OF_CUSTOMER`] | customer or none, time of closing, number | empty |
//! | [`EVENTS`] | number, event number | empty |
//! | [`DELETED`] | number | empty |
//!
//! Names end with a terminator and times and numbers sort as such; see
//! [`KeyWriter`].
//!
//! # Conflicts
//!
//! A transaction that opens an alert reads the [`OPEN`] key of its target for
//! update, and one that changes, closes or deletes an alert reads its row for
//! update. So of any two on one target or alert, the one that commits later is
//! decided anew.
//!
//! A transaction that appends an event reads and writes the counter of the event
//! numbers. So events are committed in the order of their numbers, and a reader
//! that sees one has seen all that will ever have a lower number.
//!
//! # Deleting
//!
//! An alert can have more events than one step may delete. So one transaction
//! removes the alert with its other index entries and puts it into [`DELETED`],
//! and others then delete its events. A reader leaves out the events of the alerts
//! in there. Every deletion first finishes what is in there.

mod delete;
mod row;
#[cfg(test)]
mod tests;

use std::{collections::BTreeSet, ops::Range};

use anyhow::{Context, Result};
use rocksdb::{
    DBIteratorWithThreadMode, Direction, IteratorMode, OptimisticTransactionDB, PrefixRange,
    ReadOptions, SnapshotWithThreadMode,
};
use thiserror::Error;

pub(super) use self::row::backup_data_number;
pub use self::row::{
    Alert, AlertCause, AlertChange, AlertChannelLoss, AlertCloseReason, AlertClosing,
    AlertCondition, AlertEvent, AlertEventKind, AlertKind, AlertLevel, AlertPort, AlertPosition,
    AlertSensor, AlertThreshold, AlertThresholds, AlertValue, AlertWorst, ClockCause,
    ComponentStopCause, HostStopCause, MetricsMissingTarget, NewAlert, NoTrafficTarget,
    PacketRetentionCause, StoppedTarget,
};
use super::{
    senta_endpoint::{KeyReader, KeyWriter},
    txn::{Txn, delete, get_for_update, put, write},
};
use crate::Map;

/// The most channels an alert for storage loss holds.
pub const MAX_ALERT_CHANNELS: usize = 10;

/// The first byte of the keys of each index.
const OPEN: u8 = 0;
const OPENED: u8 = 1;
const OPENED_OF_CUSTOMER: u8 = 2;
const CLOSED: u8 = 3;
const CLOSED_OF_CUSTOMER: u8 = 4;
const EVENTS: u8 = 5;
const DELETED: u8 = 6;

/// The length of a number at the end of a key.
const NUMBER_LEN: usize = size_of::<u64>();
/// The length of a time and a number at the end of a key.
const PLACE_LEN: usize = size_of::<i64>() + NUMBER_LEN;

type Snapshot<'d> = SnapshotWithThreadMode<'d, OptimisticTransactionDB>;

/// A refusal of a write to the alerts. Nothing was written.
///
/// It is returned inside the `anyhow::Error` of the refusing method, so a caller
/// can `downcast_ref` it. If a write is refused for several reasons, the first in
/// the order of the variants is returned.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum AlertError {
    /// There is no alert of this number: it was deleted, by age or with the data
    /// of its customer, or never opened.
    #[error("alert {number} is gone")]
    Gone { number: u64 },
    /// The alert is closed.
    #[error("alert {number} is closed")]
    Closed { number: u64 },
    /// The alert does not have the worst value, cause or channels to set.
    #[error("alert {number} is of the kind {kind:?} and lacks what is to be changed")]
    NotOfKind { number: u64, kind: AlertKind },
    /// There are more than [`MAX_ALERT_CHANNELS`] channels.
    #[error("an alert holds at most {MAX_ALERT_CHANNELS} channels, not {count}")]
    TooManyChannels { count: usize },
    /// A percentage, a number of hours or a threshold is infinite or not a number.
    #[error("a value of an alert is not a finite number")]
    NotFinite,
    /// The alert holds thresholds, and its kind has no levels to set.
    #[error("an alert of the kind {kind:?} holds no thresholds")]
    ThresholdsNotOfKind { kind: AlertKind },
    /// The alert for a watched channel does not belong to the customer of the
    /// channel.
    #[error("an alert for a channel of customer {customer_id} must belong to that customer")]
    OtherCustomer {
        /// The customer of the channel.
        customer_id: u32,
    },
    /// An alert of the same kind and target is open.
    #[error("alert {number} of the same kind and target is open")]
    AlreadyOpen {
        /// The number of the open alert.
        number: u64,
    },
}

/// Which alerts to read, by the customer they belong to.
///
/// [`all`](Self::all) stands for every alert. A caller limited to some customers
/// uses [`of`](Self::of).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AlertScope {
    /// The customers, or `None` for every customer.
    pub customers: Option<BTreeSet<u32>>,
    /// Whether alerts that belong to no customer are included.
    pub without_customer: bool,
}

impl AlertScope {
    /// Returns the scope of every alert.
    #[must_use]
    pub fn all() -> Self {
        Self {
            customers: None,
            without_customer: true,
        }
    }

    /// Returns the scope of the alerts of `customers`, without those that belong
    /// to no customer.
    #[must_use]
    pub fn of(customers: impl IntoIterator<Item = u32>) -> Self {
        Self {
            customers: Some(customers.into_iter().collect()),
            without_customer: false,
        }
    }

    fn contains(&self, customer_id: Option<u32>) -> bool {
        customer_id.map_or(self.without_customer, |id| {
            self.customers.as_ref().is_none_or(|ids| ids.contains(&id))
        })
    }
}

/// Which alerts [`AlertTable::list`] returns: those that match every filter given.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AlertFilter {
    /// The customers.
    pub scope: AlertScope,
    /// A period, in nanoseconds since the Unix epoch, UTC, that includes its start
    /// and excludes its end. An alert matches if it was open at any time in it. It
    /// is open from its opening on, at least at that time, and until before its
    /// closing.
    pub period: Option<Range<i64>>,
    /// The hosts. An alert for a watched channel, for overdue sets or for overdue
    /// deltas has no host and never matches.
    pub hosts: Option<BTreeSet<String>>,
    /// The kinds.
    pub kinds: Option<BTreeSet<AlertKind>>,
    /// The highest level the alert had.
    pub highest_level: Option<AlertLevel>,
}

impl AlertFilter {
    /// Returns a filter by nothing but `scope`.
    #[must_use]
    pub fn new(scope: AlertScope) -> Self {
        Self {
            scope,
            period: None,
            hosts: None,
            kinds: None,
            highest_level: None,
        }
    }

    /// Returns whether `alert` matches everything but the scope.
    fn matches(&self, alert: &Alert) -> bool {
        self.period.as_ref().is_none_or(|period| {
            alert.opened < period.end
                && (alert.opened >= period.start
                    || alert
                        .closed
                        .is_none_or(|closing| closing.time > period.start))
        }) && self.hosts.as_ref().is_none_or(|hosts| {
            alert
                .condition
                .host()
                .is_some_and(|host| hosts.contains(host))
        }) && self
            .kinds
            .as_ref()
            .is_none_or(|kinds| kinds.contains(&alert.condition.kind()))
            && self
                .highest_level
                .is_none_or(|level| level == alert.highest_level)
    }
}

/// The tables of the alerts and their events.
///
/// The caller judges the values of the sensors, hosts and Data Stores, and opens,
/// changes and closes the alerts. This crate stores them, keeps two open alerts
/// for one target apart, writes the events and deletes.
///
/// All times are in nanoseconds since the Unix epoch, UTC, and are those of the
/// server's clock, apart from the time of the last value, which can come from the
/// clock of a sensor. The table does not compare them with each other.
///
/// # Kinds, targets and values
///
/// | Kind | Target | Value |
/// | --- | --- | --- |
/// | [`CpuUsage`](AlertKind::CpuUsage), [`MemoryUsage`](AlertKind::MemoryUsage) | Host | Percent |
/// | [`DiskUsage`](AlertKind::DiskUsage) | File system of a host, by mount point | Percent |
/// | [`ReceiveErrors`](AlertKind::ReceiveErrors), [`CaptureLoss`](AlertKind::CaptureLoss) | Input port of a sensor | Percent |
/// | [`StorageLoss`](AlertKind::StorageLoss) | Sensor | Percent |
/// | [`UnsentRecords`](AlertKind::UnsentRecords) | Sensor | Number of records, and percent of those created |
/// | [`PacketRetention`](AlertKind::PacketRetention) | Sensor | Hours |
/// | [`LinkDown`](AlertKind::LinkDown) | Input port of a sensor | |
/// | [`NoTraffic`](AlertKind::NoTraffic) | Input port of a sensor, or watched channel | |
/// | [`ComponentStopped`](AlertKind::ComponentStopped) | Component of a host, Data Store, or the host itself | |
/// | [`NoDataStoreConnection`](AlertKind::NoDataStoreConnection) | Sensor | |
/// | [`MetricsMissing`](AlertKind::MetricsMissing) | Sensor, or the host itself | |
/// | [`Clock`](AlertKind::Clock) | Host | Offset in microseconds |
/// | [`BackupSetOverdue`](AlertKind::BackupSetOverdue), [`BackupDeltaOverdue`](AlertKind::BackupDeltaOverdue) | The installation | |
/// | [`BackupDataIncomplete`](AlertKind::BackupDataIncomplete) | Large data of a host | |
///
/// Every target but a watched channel and the installation includes its host, so the
/// same mount point, port name or key on two hosts makes two targets. A value can be
/// absent, which differs from 0; see [`AlertValue`].
///
/// # Alerts about the backups
///
/// Alerts of the kinds [`BackupSetOverdue`](AlertKind::BackupSetOverdue),
/// [`BackupDeltaOverdue`](AlertKind::BackupDeltaOverdue) and
/// [`BackupDataIncomplete`](AlertKind::BackupDataIncomplete) are about the backups of
/// the whole installation. **They belong to no customer**, so the caller opens them
/// without one. They hold the time of the last backup that counts when they open, and
/// have no worst value and no cause to change. Their kinds have no levels in the
/// [thresholds](crate::AlertThresholdTable), so they hold none either.
///
/// # One open alert for each target
///
/// While an alert is open, another one of the same kind and target is refused with
/// [`AlertError::AlreadyOpen`], which names the open one. This also holds for two
/// that are opened at the same time.
///
/// # Numbers
///
/// The numbers of alerts, and those of events over all alerts, ascend from 1. A
/// number is never assigned twice, also after the alert is deleted and after a
/// restart.
///
/// **Restoring a backup also restores the last numbers assigned.** So numbers that
/// were assigned after the backup can be assigned again, to other alerts and
/// events. A caller that keeps numbers elsewhere, such as the last event it sent,
/// has to take this into account when it restores a backup.
///
/// # Events
///
/// Opening an alert, each change of its level and closing it append one event, in
/// the transaction of the change. Closing appends only the closing event, whatever
/// the level is. Nothing else appends one. A refused or failed write leaves
/// neither a change nor an event.
///
/// Once a reader has seen an event, no event with a lower number appears. So a
/// reader that asks [`events`](Self::events) for those after the last number it
/// saw gets every event exactly once, also while others write. Events are deleted
/// with their alert, so a reader that falls behind by more than the caller keeps
/// closed alerts, or a customer's data, misses those.
///
/// # Left to the caller
///
/// * **Deciding** when an alert opens, changes and closes, which value is worse,
///   and closing the alerts of a host that was paused or removed. An alert for a
///   watched channel stays open when the channel is removed.
/// * **Stopping first.** Before it deletes the data of a customer, the caller stops
///   opening alerts for it. One that opens after the last step stays until another
///   run.
/// * **Who may see an alert.** No method checks who asks. A caller limited to some
///   customers states them as the scope, or checks the customer of the alert.
///
/// # Deleting
///
/// [`retention_step`](Self::retention_step) deletes by age and
/// [`customer_deletion_step`](Self::customer_deletion_step) for a customer, each in
/// bounded steps.
#[derive(Clone)]
pub struct AlertTable<'d> {
    db: &'d OptimisticTransactionDB,
    alerts: Map<'d>,
    events: Map<'d>,
    indexes: Map<'d>,
    meta: Map<'d>,
}

impl<'d> AlertTable<'d> {
    /// Opens the tables of the alerts in the database.
    ///
    /// Returns `None` if one of them does not exist.
    pub(super) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        Some(Self {
            db,
            alerts: Map::open(db, super::ALERTS)?,
            events: Map::open(db, super::ALERT_EVENTS)?,
            indexes: Map::open(db, super::ALERT_INDEXES)?,
            meta: Map::open(db, super::META)?,
        })
    }

    /// Opens an alert, appends its opening event and returns the number of the
    /// alert.
    ///
    /// # Errors
    ///
    /// Returns an [`AlertError`], and writes nothing, if an alert of the same kind
    /// and target is open, if it holds more than [`MAX_ALERT_CHANNELS`] channels or
    /// a fraction that is not finite, if it holds thresholds and is about the
    /// backups, or if an alert for a watched channel does not belong to the customer
    /// of the channel.
    ///
    /// Returns an error if the database operation fails.
    pub fn open_alert(&self, new: &NewAlert) -> Result<u64> {
        check_condition(&new.condition)?;
        check_thresholds(new.condition.kind(), &new.thresholds)?;
        if let AlertCondition::NoTraffic {
            target: NoTrafficTarget::Channel { customer_id, .. },
        } = new.condition
            && new.customer_id != Some(customer_id)
        {
            return Err(AlertError::OtherCustomer { customer_id }.into());
        }
        let target = open_key(&new.condition);
        write(self.db, |txn| {
            if let Some(number) = get_for_update(txn, &self.indexes, &target)? {
                let number = decode_number(&number)?;
                return Err(AlertError::AlreadyOpen { number }.into());
            }
            let number = self.next_number(txn, super::ALERT_NUMBER_COUNTER)?;
            let alert = Alert {
                number,
                customer_id: new.customer_id,
                level: new.level,
                highest_level: new.level,
                condition: new.condition.clone(),
                thresholds: new.thresholds,
                last_value: new.last_value,
                opened: new.opened,
                closed: None,
            };
            put(txn, &self.indexes, &target, &number.to_be_bytes())?;
            for key in opened_keys(&alert) {
                put(txn, &self.indexes, &key, &[])?;
            }
            self.put_alert(txn, &alert)?;
            self.append_event(txn, &alert, alert.opened, AlertEventKind::Opened)?;
            Ok(number)
        })
    }

    /// Changes the open alert `number` as `change` says.
    ///
    /// If the level changes, an event with the time `time` is appended, and the
    /// highest level follows. `time` is otherwise not used. Stating the level that
    /// the alert has is no change of it.
    ///
    /// # Errors
    ///
    /// Returns an [`AlertError`], and writes nothing, if the alert is gone or
    /// closed, if it does not have the worst value, cause or channels to set, if
    /// there are more than [`MAX_ALERT_CHANNELS`] channels, or if a fraction is not
    /// finite.
    ///
    /// Returns an error if the stored alert cannot be decoded or the database
    /// operation fails.
    pub fn change(&self, number: u64, time: i64, change: &AlertChange) -> Result<()> {
        write(self.db, |txn| {
            let mut alert = self.open_for_update(txn, number)?;
            if !alert.condition.apply(change) {
                let kind = alert.condition.kind();
                return Err(AlertError::NotOfKind { number, kind }.into());
            }
            check_condition(&alert.condition)?;
            if let Some(last_value) = change.last_value {
                alert.last_value = last_value;
            }
            let changed_level = change.level.filter(|level| *level != alert.level);
            if let Some(level) = changed_level {
                alert.level = level;
                alert.highest_level = alert.highest_level.max(level);
                self.append_event(txn, &alert, time, AlertEventKind::LevelChanged)?;
            }
            self.put_alert(txn, &alert)
        })
    }

    /// Closes the open alert `number` at `time` for `reason`, and appends its
    /// closing event.
    ///
    /// # Errors
    ///
    /// Returns [`AlertError::Gone`] or [`AlertError::Closed`], and writes nothing,
    /// if the alert is.
    ///
    /// Returns an error if the stored alert cannot be decoded or the database
    /// operation fails.
    pub fn close(&self, number: u64, time: i64, reason: AlertCloseReason) -> Result<()> {
        write(self.db, |txn| {
            let mut alert = self.open_for_update(txn, number)?;
            let closing = AlertClosing { time, reason };
            alert.closed = Some(closing);
            delete(txn, &self.indexes, &open_key(&alert.condition))?;
            for key in closed_keys(&alert, closing) {
                put(txn, &self.indexes, &key, &[])?;
            }
            self.put_alert(txn, &alert)?;
            self.append_event(txn, &alert, time, AlertEventKind::Closed(reason))
        })
    }

    /// Returns the alert `number` with its events in order of their numbers, as of
    /// one moment, or `None` if it is gone.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or a stored row cannot be
    /// decoded.
    pub fn get(&self, number: u64) -> Result<Option<(Alert, Vec<AlertEvent>)>> {
        let snapshot = self.db.snapshot();
        let Some(alert) = self.read_alert(&snapshot, number)? else {
            return Ok(None);
        };
        let events = keys(&snapshot, &self.indexes, prefix(&events_prefix(number)))
            .map(|key| {
                let event = last_number(&key?)?;
                let row = snapshot
                    .get_cf(self.events.cf, event.to_be_bytes())
                    .context("cannot read an alert event")?
                    .with_context(|| format!("event {event} of alert {number} is missing"))?;
                decode_event(&row)
            })
            .collect::<Result<_>>()?;
        Ok(Some((alert, events)))
    }

    /// Returns the open alerts in `scope`, in order of their opening.
    ///
    /// Closed alerts are not gone through.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or a stored row cannot be
    /// decoded.
    pub fn open_alerts(&self, scope: &AlertScope) -> Result<Vec<Alert>> {
        let snapshot = self.db.snapshot();
        let mut alerts = Vec::new();
        for entry in snapshot.iterator_cf_opt(self.indexes.cf, prefix(&[OPEN]), IteratorMode::Start)
        {
            let (_, number) = entry.context("cannot read the open alerts")?;
            let alert = self.indexed_alert(&snapshot, decode_number(&number)?)?;
            if scope.contains(alert.customer_id) {
                alerts.push(alert);
            }
        }
        alerts.sort_unstable_by_key(Alert::position);
        Ok(alerts)
    }

    /// Returns the alerts in `scope` that closed after `after`, the latest closing
    /// first, at most `limit` of them. Of those that closed at the same time, the
    /// one with the highest number comes first.
    ///
    /// Only the alerts returned are gone through, and for a scope of every customer
    /// without those that belong to none also one entry of each customer.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or a stored row cannot be
    /// decoded.
    pub fn closed_alerts(
        &self,
        scope: &AlertScope,
        after: i64,
        limit: usize,
    ) -> Result<Vec<Alert>> {
        let Some(first) = after.checked_add(1) else {
            return Ok(Vec::new());
        };
        let snapshot = self.db.snapshot();
        let bounds = Bounds {
            lower: time_bytes(first),
            upper: AFTER_ALL.to_vec(),
        };
        self.places(
            &snapshot,
            [CLOSED, CLOSED_OF_CUSTOMER],
            scope,
            &bounds,
            Direction::Reverse,
        )?
        .take(limit)
        .map(|place| self.indexed_alert(&snapshot, last_number(&place?)?))
        .collect()
    }

    /// Returns the alerts, open and closed, that match `filter`, in order of their
    /// opening or in the opposite order with [`Direction::Reverse`], at most `limit`
    /// of them. Those that opened at the same time are in order of their numbers.
    ///
    /// With `after`, the list goes on after that place, which
    /// [`Alert::position`] returns for the last alert of the page before. So a
    /// caller that goes on until a page has fewer than `limit` alerts gets each
    /// matching alert once. An alert that opens in the meantime can be on a page or
    /// not.
    ///
    /// The filters by period, host, kind and level are applied to each alert in the
    /// scope, so a page that few alerts match can go through all of them.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or a stored row cannot be
    /// decoded.
    pub fn list(
        &self,
        filter: &AlertFilter,
        direction: Direction,
        after: Option<AlertPosition>,
        limit: usize,
    ) -> Result<Vec<Alert>> {
        if limit == 0 || filter.period.as_ref().is_some_and(Range::is_empty) {
            return Ok(Vec::new());
        }
        let mut bounds = Bounds {
            lower: Vec::new(),
            upper: filter
                .period
                .as_ref()
                .map_or_else(|| AFTER_ALL.to_vec(), |period| time_bytes(period.end)),
        };
        if let Some(after) = after {
            let place = place_bytes(after.opened, after.number);
            match direction {
                Direction::Forward => bounds.lower = [&place[..], &[0]].concat(),
                Direction::Reverse => bounds.upper = bounds.upper.min(place),
            }
        }
        let snapshot = self.db.snapshot();
        let mut alerts = Vec::new();
        for place in self.places(
            &snapshot,
            [OPENED, OPENED_OF_CUSTOMER],
            &filter.scope,
            &bounds,
            direction,
        )? {
            let alert = self.indexed_alert(&snapshot, last_number(&place?)?)?;
            if filter.matches(&alert) {
                alerts.push(alert);
                if alerts.len() == limit {
                    break;
                }
            }
        }
        Ok(alerts)
    }

    /// Returns the events with a number higher than `after`, in order of their
    /// numbers, at most `limit` of them. 0 stands for before the first event.
    ///
    /// A caller that follows the events asks for those after the last number it
    /// saw; see [`AlertTable`] for what it gets. The numbers can have gaps.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or a stored row cannot be
    /// decoded.
    pub fn events(&self, after: u64, limit: usize) -> Result<Vec<AlertEvent>> {
        let Some(first) = after.checked_add(1) else {
            return Ok(Vec::new());
        };
        let snapshot = self.db.snapshot();
        let deleted = keys(&snapshot, &self.indexes, prefix(&[DELETED]))
            .map(|key| last_number(&key?))
            .collect::<Result<BTreeSet<_>>>()?;
        let mut opts = ReadOptions::default();
        opts.set_iterate_lower_bound(first.to_be_bytes());
        snapshot
            .iterator_cf_opt(self.events.cf, opts, IteratorMode::Start)
            .map(|row| decode_event(&row.context("cannot read the alert events")?.1))
            .filter(|event| !matches!(event, Ok(event) if deleted.contains(&event.alert)))
            .take(limit)
            .collect()
    }

    /// Returns the places, each a time and a number as [`place_bytes`] writes them,
    /// of the alerts in `scope` within `bounds`, from the first of the two indexes,
    /// of all alerts, or from the second, of those of each customer.
    fn places<'s>(
        &self,
        snapshot: &'s Snapshot<'_>,
        [of_all, of_customer]: [u8; 2],
        scope: &AlertScope,
        bounds: &Bounds,
        direction: Direction,
    ) -> Result<Places<'s>> {
        let prefixes = match (&scope.customers, scope.without_customer) {
            (None, true) => vec![vec![of_all]],
            (None, false) => self.customers(snapshot, of_customer)?,
            (Some(customers), without) => without
                .then_some(None)
                .into_iter()
                .chain(customers.iter().copied().map(Some))
                .map(|customer| customer_prefix(of_customer, customer))
                .collect(),
        };
        let mut sources = Vec::new();
        for prefix in prefixes {
            let lower = [&prefix[..], &bounds.lower].concat();
            let upper = [&prefix[..], &bounds.upper].concat();
            if lower >= upper {
                continue;
            }
            let mut opts = ReadOptions::default();
            opts.set_iterate_lower_bound(lower);
            opts.set_iterate_upper_bound(upper);
            let mode = match direction {
                Direction::Forward => IteratorMode::Start,
                Direction::Reverse => IteratorMode::End,
            };
            let mut rows = snapshot.iterator_cf_opt(self.indexes.cf, opts, mode);
            if let Some(place) = next_place(&mut rows)? {
                sources.push((place, rows));
            }
        }
        Ok(Places { sources, direction })
    }

    /// Returns the prefix in `index` of every customer that has an entry there,
    /// reading one entry of each.
    fn customers(&self, snapshot: &Snapshot<'_>, index: u8) -> Result<Vec<Vec<u8>>> {
        let mut prefixes = Vec::new();
        let mut rows = snapshot.raw_iterator_cf_opt(self.indexes.cf, prefix(&[index]));
        // The entries of alerts without a customer come first.
        rows.seek(after_places(&customer_prefix(index, None)));
        while let Some(key) = rows.key() {
            let prefix = key
                .len()
                .checked_sub(PLACE_LEN)
                .and_then(|len| key.get(..len))
                .context("a key of the alert indexes is too short")?
                .to_vec();
            rows.seek(after_places(&prefix));
            prefixes.push(prefix);
        }
        rows.status().context("cannot read the alert indexes")?;
        Ok(prefixes)
    }

    fn read_alert(&self, snapshot: &Snapshot<'_>, number: u64) -> Result<Option<Alert>> {
        snapshot
            .get_cf(self.alerts.cf, number.to_be_bytes())
            .context("cannot read an alert")?
            .map(|row| decode_alert(number, &row))
            .transpose()
    }

    /// Reads the alert `number`, which an index of `snapshot` names.
    fn indexed_alert(&self, snapshot: &Snapshot<'_>, number: u64) -> Result<Alert> {
        self.read_alert(snapshot, number)?
            .with_context(|| format!("alert {number} is missing"))
    }

    /// Reads the alert `number` for update within `txn`, and refuses one that is
    /// gone or closed.
    fn open_for_update(&self, txn: &Txn<'_>, number: u64) -> Result<Alert> {
        let row = get_for_update(txn, &self.alerts, &number.to_be_bytes())?
            .ok_or(AlertError::Gone { number })?;
        let alert = decode_alert(number, &row)?;
        if alert.closed.is_some() {
            return Err(AlertError::Closed { number }.into());
        }
        Ok(alert)
    }

    fn put_alert(&self, txn: &Txn<'_>, alert: &Alert) -> Result<()> {
        let row = super::serialize(alert)?;
        put(txn, &self.alerts, &alert.number.to_be_bytes(), &row)
    }

    /// Appends, within `txn`, the event of `alert` as it is after the change.
    fn append_event(
        &self,
        txn: &Txn<'_>,
        alert: &Alert,
        time: i64,
        kind: AlertEventKind,
    ) -> Result<()> {
        let event = AlertEvent {
            number: self.next_number(txn, super::ALERT_EVENT_NUMBER_COUNTER)?,
            alert: alert.number,
            time,
            level: alert.level,
            kind,
        };
        let key = event_key(event.alert, event.number);
        put(txn, &self.indexes, &key, &[])?;
        let row = super::serialize(&event)?;
        put(txn, &self.events, &event.number.to_be_bytes(), &row)
    }

    /// Returns the next number of `counter`, writing it within `txn` as the last.
    fn next_number(&self, txn: &Txn<'_>, counter: &[u8]) -> Result<u64> {
        let last = get_for_update(txn, &self.meta, counter)?
            .map_or(Ok(0), |value| decode_number(&value))?;
        let number = last.checked_add(1).context("every number is assigned")?;
        put(txn, &self.meta, counter, &number.to_be_bytes())?;
        Ok(number)
    }
}

/// The places that a reader of an index wants, without the prefix: from `lower`
/// on and before `upper`.
struct Bounds {
    lower: Vec<u8>,
    upper: Vec<u8>,
}

/// Sorts after every place.
const AFTER_ALL: [u8; PLACE_LEN + 1] = [u8::MAX; PLACE_LEN + 1];

type Rows<'s> = DBIteratorWithThreadMode<'s, OptimisticTransactionDB>;
type Place = [u8; PLACE_LEN];

/// The places in several parts of an index, merged in one order.
struct Places<'s> {
    /// The next place of each part that has one, with the rows after it.
    sources: Vec<(Place, Rows<'s>)>,
    direction: Direction,
}

impl Iterator for Places<'_> {
    type Item = Result<Place>;

    fn next(&mut self) -> Option<Self::Item> {
        let places = self
            .sources
            .iter()
            .enumerate()
            .map(|(at, (place, _))| (*place, at));
        let (place, at) = match self.direction {
            Direction::Forward => places.min(),
            Direction::Reverse => places.max(),
        }?;
        let (next, rows) = self.sources.get_mut(at)?;
        match next_place(rows) {
            Ok(Some(place)) => *next = place,
            Ok(None) => drop(self.sources.swap_remove(at)),
            Err(error) => {
                // Nothing after an error, as the order would be broken.
                self.sources.clear();
                return Some(Err(error));
            }
        }
        Some(Ok(place))
    }
}

fn next_place(rows: &mut Rows<'_>) -> Result<Option<Place>> {
    rows.next()
        .map(|row| {
            let (key, _) = row.context("cannot read the alert indexes")?;
            key.last_chunk::<PLACE_LEN>()
                .copied()
                .context("a key of the alert indexes is too short")
        })
        .transpose()
}

fn check_condition(condition: &AlertCondition) -> Result<(), AlertError> {
    if let AlertCondition::StorageLoss { channels, .. } = condition
        && channels.len() > MAX_ALERT_CHANNELS
    {
        return Err(AlertError::TooManyChannels {
            count: channels.len(),
        });
    }
    if condition.is_finite() {
        Ok(())
    } else {
        Err(AlertError::NotFinite)
    }
}

fn check_thresholds(kind: AlertKind, thresholds: &AlertThresholds) -> Result<(), AlertError> {
    let finite = [thresholds.warning, thresholds.critical]
        .into_iter()
        .flatten()
        .filter_map(|threshold| threshold.value)
        .all(f64::is_finite);
    if !finite {
        Err(AlertError::NotFinite)
    } else if !kind.has_thresholds() && *thresholds != AlertThresholds::default() {
        Err(AlertError::ThresholdsNotOfKind { kind })
    } else {
        Ok(())
    }
}

/// Returns the options of an iterator over the keys that start with `prefix`.
fn prefix(prefix: &[u8]) -> ReadOptions {
    let mut opts = ReadOptions::default();
    opts.set_iterate_range(PrefixRange(prefix));
    opts
}

/// Returns the keys of `map` in `snapshot` within `opts`, in order.
fn keys<'s>(
    snapshot: &'s Snapshot<'_>,
    map: &Map<'_>,
    opts: ReadOptions,
) -> impl Iterator<Item = Result<Box<[u8]>>> + use<'s> {
    snapshot
        .iterator_cf_opt(map.cf, opts, IteratorMode::Start)
        .map(|row| Ok(row.context("cannot read the alert indexes")?.0))
}

fn open_key(condition: &AlertCondition) -> Vec<u8> {
    condition
        .write_target(KeyWriter::default().byte(OPEN))
        .finish()
}

/// Returns the prefix, in the index `index`, of the alerts of `customer`.
fn customer_prefix(index: u8, customer: Option<u32>) -> Vec<u8> {
    let key = KeyWriter::default().byte(index);
    match customer {
        None => key.byte(0),
        Some(customer_id) => key.byte(1).u32(customer_id),
    }
    .finish()
}

fn opened_keys(alert: &Alert) -> [Vec<u8>; 2] {
    let place = place_bytes(alert.opened, alert.number);
    [
        [&[OPENED], &place[..]].concat(),
        [
            customer_prefix(OPENED_OF_CUSTOMER, alert.customer_id),
            place,
        ]
        .concat(),
    ]
}

fn closed_keys(alert: &Alert, closing: AlertClosing) -> [Vec<u8>; 2] {
    let place = place_bytes(closing.time, alert.number);
    [
        [&[CLOSED], &place[..]].concat(),
        [
            customer_prefix(CLOSED_OF_CUSTOMER, alert.customer_id),
            place,
        ]
        .concat(),
    ]
}

fn events_prefix(alert: u64) -> Vec<u8> {
    KeyWriter::default().byte(EVENTS).u64(alert).finish()
}

fn event_key(alert: u64, event: u64) -> Vec<u8> {
    [&events_prefix(alert)[..], &event.to_be_bytes()].concat()
}

fn deleted_key(alert: u64) -> Vec<u8> {
    KeyWriter::default().byte(DELETED).u64(alert).finish()
}

fn time_bytes(time: i64) -> Vec<u8> {
    KeyWriter::default().i64(time).finish()
}

/// Returns the end of the key of an alert in an index by time.
fn place_bytes(time: i64, number: u64) -> Vec<u8> {
    KeyWriter::default().i64(time).u64(number).finish()
}

/// Returns a key after those that `prefix` and a place make up.
fn after_places(prefix: &[u8]) -> Vec<u8> {
    [prefix, &AFTER_ALL].concat()
}

/// Reads the number at the end of a key.
fn last_number(key: &[u8]) -> Result<u64> {
    key.last_chunk::<NUMBER_LEN>()
        .copied()
        .map(u64::from_be_bytes)
        .context("a key of the alert indexes is too short")
}

/// Reads a value that is a number.
fn decode_number(value: &[u8]) -> Result<u64> {
    let mut reader = KeyReader::new(value);
    let number = reader.u64()?;
    reader.finish()?;
    Ok(number)
}

fn decode_alert(number: u64, row: &[u8]) -> Result<Alert> {
    super::deserialize(row).with_context(|| format!("cannot decode alert {number}"))
}

fn decode_event(row: &[u8]) -> Result<AlertEvent> {
    super::deserialize(row).context("cannot decode an alert event")
}
