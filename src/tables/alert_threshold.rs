//! The `alert thresholds` table.
//!
//! | Key | Value |
//! | --- | --- |
//! | 0 | the levels set for the installation |
//! | 1, hostname | the own set of the host |
//! | 2 | empty: the guard of the own sets |
//!
//! A row holds a list of levels, each with its kind, so a kind that is added later
//! changes no stored row. The row of the installation is laid over the defaults,
//! which a level that no row holds has.
//!
//! # Conflicts
//!
//! No host may ever have a warning above its critical level. So a write of an own
//! set reads the revision of the installation for update, and writes the guard. A
//! write for the installation reads the guard for update before it goes through the
//! own sets. Of two writes that could invert a host together, the one that commits
//! later is therefore decided anew.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result};
use rocksdb::{
    IteratorMode, OptimisticTransactionDB, PrefixRange, ReadOptions, SnapshotWithThreadMode,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::{
    alert::{AlertKind, AlertLevel, AlertThreshold, AlertThresholds},
    alert_setting::{AlertSetting, AlertSettingRevision, Revisions, Unit},
    senta_endpoint::{KeyReader, KeyWriter},
    txn::{Txn, delete, get_for_update, put, write},
};
use crate::Map;

const INSTALLATION: u8 = 0;
const HOST: u8 = 1;
const GUARD: u8 = 2;

/// Levels with their settings, by kind and level.
type Levels = BTreeMap<(AlertKind, AlertLevel), AlertThreshold>;
type Snapshot<'d> = SnapshotWithThreadMode<'d, OptimisticTransactionDB>;

/// A level that a kind of alert has.
struct LevelRule {
    kind: AlertKind,
    level: AlertLevel,
    /// The default, lowest and highest value, or `None` if there is none to set.
    value: Option<[f64; 3]>,
}

const fn level(kind: AlertKind, level: AlertLevel, value: Option<[f64; 3]>) -> LevelRule {
    LevelRule { kind, level, value }
}

/// Every level there is. All are on by default. The kinds of the backups have none.
const LEVELS: [LevelRule; 24] = {
    use AlertKind::{
        CaptureLoss, Clock, ComponentStopped, CpuUsage, DiskUsage, LinkDown, MemoryUsage,
        MetricsMissing, NoDataStoreConnection, NoTraffic, PacketRetention, ReceiveErrors,
        StorageLoss, UnsentRecords,
    };
    use AlertLevel::{Critical, Warning};
    [
        level(CpuUsage, Warning, Some([80.0, 10.0, 100.0])),
        level(CpuUsage, Critical, Some([95.0, 10.0, 100.0])),
        level(MemoryUsage, Warning, Some([80.0, 10.0, 100.0])),
        level(MemoryUsage, Critical, Some([95.0, 10.0, 100.0])),
        level(DiskUsage, Warning, Some([80.0, 10.0, 100.0])),
        level(DiskUsage, Critical, Some([95.0, 10.0, 100.0])),
        level(ReceiveErrors, Warning, Some([0.01, 0.001, 100.0])),
        level(ReceiveErrors, Critical, Some([0.1, 0.001, 100.0])),
        level(CaptureLoss, Warning, Some([0.1, 0.001, 100.0])),
        level(CaptureLoss, Critical, Some([1.0, 0.001, 100.0])),
        level(StorageLoss, Warning, Some([0.1, 0.001, 100.0])),
        level(StorageLoss, Critical, Some([1.0, 0.001, 100.0])),
        level(UnsentRecords, Warning, None),
        level(UnsentRecords, Critical, Some([1.0, 0.001, 100.0])),
        level(PacketRetention, Warning, None),
        level(PacketRetention, Critical, Some([168.0, 24.0, 8_760.0])),
        level(LinkDown, Critical, None),
        level(NoTraffic, Warning, None),
        level(NoTraffic, Critical, None),
        level(ComponentStopped, Critical, None),
        level(NoDataStoreConnection, Critical, None),
        level(MetricsMissing, Warning, None),
        level(Clock, Warning, Some([0.5, 0.1, 60.0])),
        level(Clock, Critical, Some([1.0, 0.1, 60.0])),
    ]
};

/// A refusal of a write to the alert thresholds. Nothing was written.
///
/// It is returned inside the `anyhow::Error` of the refusing method, so a caller
/// can `downcast_ref` it. A write that is based on an old revision is refused with
/// [`AlertSettingChanged`](crate::AlertSettingChanged) instead, whatever else is
/// wrong with it.
#[derive(Clone, Debug, Error, PartialEq)]
pub enum AlertThresholdError {
    /// The kind does not have the level.
    #[error("alerts of the kind {kind:?} have no level {level:?}")]
    NoSuchLevel { kind: AlertKind, level: AlertLevel },
    /// The level can be set for the installation only: the warning for watched
    /// channels without traffic.
    #[error("the level {level:?} of the kind {kind:?} cannot be set for a host")]
    InstallationOnly { kind: AlertKind, level: AlertLevel },
    /// The level needs a value and has none, or has none to set and is given one.
    #[error("the level {level:?} of the kind {kind:?} needs a value or takes none")]
    ValueMismatch { kind: AlertKind, level: AlertLevel },
    /// The value is outside its range or not a number. This also applies to a level
    /// that is off.
    #[error("{value} is not from {min} through {max} for the level {level:?} of {kind:?}")]
    OutOfRange {
        kind: AlertKind,
        level: AlertLevel,
        value: f64,
        /// The lowest allowed value.
        min: f64,
        /// The highest allowed value.
        max: f64,
    },
    /// A warning would be above the critical level while both are on.
    #[error("the warning would be above the critical level: {}", inverted(.installation, .hosts))]
    Inverted {
        /// The kinds of which the set of the installation itself would be inverted,
        /// and with it every host that sets neither level.
        installation: Vec<AlertKind>,
        /// Each host with an own set that would be inverted, once for each kind, in
        /// order.
        hosts: Vec<InvertedAlertThreshold>,
    },
}

/// A host of which a warning would be above the critical level.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvertedAlertThreshold {
    /// The hostname.
    pub host: String,
    /// The kind of alert.
    pub kind: AlertKind,
}

fn inverted(installation: &[AlertKind], hosts: &[InvertedAlertThreshold]) -> String {
    installation
        .iter()
        .map(|kind| format!("{kind:?} of the installation"))
        .chain(
            hosts
                .iter()
                .map(|of| format!("{:?} of host {:?}", of.kind, of.host)),
        )
        .collect::<Vec<_>>()
        .join(", ")
}

/// A complete set of alert thresholds: that of the installation, or the merged one
/// of a host.
///
/// It always holds every level that there is. The default value holds the defaults
/// that [`AlertThresholdTable`] lists.
#[derive(Clone, Debug, PartialEq)]
pub struct AlertThresholdSet(Levels);

impl Default for AlertThresholdSet {
    fn default() -> Self {
        let levels = LEVELS.iter().map(|of| {
            let value = of.value.map(|[default, ..]| default);
            ((of.kind, of.level), AlertThreshold { on: true, value })
        });
        Self(levels.collect())
    }
}

impl AlertThresholdSet {
    /// Returns the setting of the level `level` of `kind`, or `None` if the kind
    /// does not have it.
    #[must_use]
    pub fn get(&self, kind: AlertKind, level: AlertLevel) -> Option<AlertThreshold> {
        self.0.get(&(kind, level)).copied()
    }

    /// Returns the settings of both levels of `kind`, as an alert holds them.
    #[must_use]
    pub fn of(&self, kind: AlertKind) -> AlertThresholds {
        AlertThresholds {
            warning: self.get(kind, AlertLevel::Warning),
            critical: self.get(kind, AlertLevel::Critical),
        }
    }

    /// Sets the level `level` of `kind`. Whether it is allowed is checked when the
    /// set is written.
    pub fn set(&mut self, kind: AlertKind, level: AlertLevel, threshold: AlertThreshold) {
        self.0.insert((kind, level), threshold);
    }

    /// Returns every level with its setting, in order of the kinds.
    pub fn iter(&self) -> impl Iterator<Item = (AlertKind, AlertLevel, AlertThreshold)> + '_ {
        self.0
            .iter()
            .map(|((kind, level), threshold)| (*kind, *level, *threshold))
    }

    /// Returns this set with `levels` in place of its own.
    fn with(&self, levels: &Levels) -> Self {
        let mut merged = self.clone();
        merged.0.extend(levels);
        merged
    }

    /// Returns the kinds whose warning is above the critical level while both are
    /// on.
    fn inverted(&self) -> impl Iterator<Item = AlertKind> + '_ {
        let value = |threshold: Option<AlertThreshold>| {
            threshold
                .filter(|threshold| threshold.on)
                .and_then(|threshold| threshold.value)
        };
        LEVELS
            .iter()
            .filter(|of| of.level == AlertLevel::Critical)
            .map(|of| of.kind)
            .filter(move |kind| {
                let AlertThresholds { warning, critical } = self.of(*kind);
                matches!(
                    (value(warning), value(critical)),
                    (Some(warning), Some(critical)) if warning > critical
                )
            })
    }
}

/// An input port of a sensor on a host that is named elsewhere.
#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub struct AlertSensorPort {
    /// The agent key of the sensor.
    pub sensor: String,
    /// The name of the input port.
    pub port: String,
}

/// The own alert thresholds of a host: what differs from the installation.
///
/// The default value is that of a host without an own set.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct HostAlertThresholds {
    /// The levels that the host sets, each with whether it is on and its value.
    /// Every other level follows the installation, also when that changes later.
    pub levels: BTreeMap<(AlertKind, AlertLevel), AlertThreshold>,
    /// The input ports for which the alert for no traffic is off.
    pub no_traffic_off: BTreeSet<AlertSensorPort>,
}

impl HostAlertThresholds {
    /// Returns whether the host sets nothing of its own.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.levels.is_empty() && self.no_traffic_off.is_empty()
    }
}

/// The alert thresholds in effect for a host.
#[derive(Clone, Debug, PartialEq)]
pub struct MergedAlertThresholds {
    /// Every level: that of the host where it sets one, else that of the
    /// installation.
    pub levels: AlertThresholdSet,
    /// The input ports of the host for which the alert for no traffic is off,
    /// whatever the level is.
    pub no_traffic_off: BTreeSet<AlertSensorPort>,
}

/// The `alert thresholds` table: one set for the installation, and an own set of
/// each host that differs.
///
/// # Levels
///
/// These are the levels of each kind with their defaults, which a new store has
/// without anyone writing them, and the allowed values, both limits included. Each
/// level is on by default and can be turned off on its own. "On" stands for a level
/// that has no value to set, and an empty cell for one that the kind does not have.
///
/// | Kind | Warning | Critical | Allowed values |
/// | --- | --- | --- | --- |
/// | [`CpuUsage`](AlertKind::CpuUsage) | 80 % | 95 % | 10 to 100 % |
/// | [`MemoryUsage`](AlertKind::MemoryUsage) | 80 % | 95 % | 10 to 100 % |
/// | [`DiskUsage`](AlertKind::DiskUsage) | 80 % | 95 % | 10 to 100 % |
/// | [`ReceiveErrors`](AlertKind::ReceiveErrors) | 0.01 % | 0.1 % | 0.001 to 100 % |
/// | [`CaptureLoss`](AlertKind::CaptureLoss) | 0.1 % | 1 % | 0.001 to 100 % |
/// | [`StorageLoss`](AlertKind::StorageLoss) | 0.1 % | 1 % | 0.001 to 100 % |
/// | [`UnsentRecords`](AlertKind::UnsentRecords) | on | 1 % | 0.001 to 100 % |
/// | [`PacketRetention`](AlertKind::PacketRetention) | on | 168 hours | 24 to 8,760 hours |
/// | [`LinkDown`](AlertKind::LinkDown) | | on | |
/// | [`NoTraffic`](AlertKind::NoTraffic) | on, for watched channels | on, for input ports | |
/// | [`ComponentStopped`](AlertKind::ComponentStopped) | | on | |
/// | [`NoDataStoreConnection`](AlertKind::NoDataStoreConnection) | | on | |
/// | [`MetricsMissing`](AlertKind::MetricsMissing) | on | | |
/// | [`Clock`](AlertKind::Clock) | 0.5 s | 1 s | 0.1 to 60 s |
/// | [`BackupSetOverdue`](AlertKind::BackupSetOverdue) | | | |
/// | [`BackupDeltaOverdue`](AlertKind::BackupDeltaOverdue) | | | |
/// | [`BackupDataIncomplete`](AlertKind::BackupDataIncomplete) | | | |
///
/// The alerts about the backups have no levels, so they can be neither turned off nor
/// set. An installation that does not want backups never sets them up.
///
/// The threshold of a clock is in **seconds**, while an alert holds the offset in
/// microseconds.
///
/// # Sets of hosts
///
/// A host's own set names only the levels that differ. The merged set has the
/// host's level where it sets one, and that of the installation everywhere else,
/// also when that changes later. The warning for watched channels without traffic
/// can be set for the installation only, because such an alert has no host.
///
/// # What is refused
///
/// * A level that the kind does not have.
/// * A value outside its range or not a number, also of a level that is off.
/// * A write after which, for the installation or for any host, the warning would be
///   above the critical level while both are on. Equal values are allowed. This also
///   holds when the sets of a host and of the installation are written at the same
///   time. The refusal names each host and kind.
///
/// Each is an [`AlertThresholdError`].
///
/// # Revisions
///
/// The set of the installation and the own set of each host each have a revision,
/// which every read returns, also if nothing was ever written. **Every write states
/// the revision it is based on**, and is refused with
/// [`AlertSettingChanged`](crate::AlertSettingChanged) if the set was written since.
/// Every accepted write gives the set a new revision, also one that changes nothing.
/// [Removing a host](crate::MonitoredHostTable::remove_host) gives its own set a new
/// one too, also if it had none. A revision is never used again for the same set.
///
/// No method checks who asks.
#[derive(Clone)]
pub struct AlertThresholdTable<'d> {
    db: &'d OptimisticTransactionDB,
    map: Map<'d>,
    revisions: Revisions<'d>,
}

impl<'d> AlertThresholdTable<'d> {
    /// Opens the `alert thresholds` table in the database.
    ///
    /// Returns `None` if it or the table of the revisions does not exist.
    pub(super) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        Some(Self {
            db,
            map: Map::open(db, super::ALERT_THRESHOLDS)?,
            revisions: Revisions::open(db)?,
        })
    }

    /// Returns the set of the installation.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or the stored set cannot be
    /// decoded.
    pub fn installation(&self) -> Result<AlertSetting<AlertThresholdSet>> {
        let snapshot = self.db.snapshot();
        Ok(AlertSetting {
            value: self.read_installation(&snapshot)?,
            revision: self
                .revisions
                .get(&snapshot, Unit::InstallationThresholds)?,
        })
    }

    /// Replaces the set of the installation, based on the revision `based_on`, and
    /// returns its new revision.
    ///
    /// # Errors
    ///
    /// Returns [`AlertSettingChanged`](crate::AlertSettingChanged) or an
    /// [`AlertThresholdError`], and writes nothing, as [`AlertThresholdTable`]
    /// describes. [`AlertThresholdError::Inverted`] names every host with an own set
    /// that the change would invert.
    ///
    /// Returns an error if a stored set cannot be decoded or the database operation
    /// fails.
    pub fn set_installation(
        &self,
        set: &AlertThresholdSet,
        based_on: AlertSettingRevision,
    ) -> Result<AlertSettingRevision> {
        let row = super::serialize(&set.0)?;
        write(self.db, |txn| {
            let unit = Unit::InstallationThresholds;
            self.revisions.check(txn, unit, based_on)?;
            check_levels(&set.0)?;
            // The own sets are read after the guard. One that is written after that
            // makes the commit fail.
            get_for_update(txn, &self.map, &[GUARD])?;
            let installation: Vec<_> = set.inverted().collect();
            let mut hosts = Vec::new();
            for (host, own) in self.own_sets(&self.db.snapshot())? {
                hosts.extend(inverted_kinds(&host, &set.with(&own.levels)));
            }
            if !installation.is_empty() || !hosts.is_empty() {
                return Err(AlertThresholdError::Inverted {
                    installation,
                    hosts,
                }
                .into());
            }
            put(txn, &self.map, &[INSTALLATION], &row)?;
            self.revisions.renew(txn, unit)
        })
    }

    /// Returns the own set of `host`, which is empty if it has none.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or the stored set cannot be
    /// decoded.
    pub fn host(&self, host: &str) -> Result<AlertSetting<HostAlertThresholds>> {
        let snapshot = self.db.snapshot();
        Ok(AlertSetting {
            value: self.read_host(&snapshot, host)?,
            revision: self.revisions.get(&snapshot, Unit::HostThresholds(host))?,
        })
    }

    /// Replaces the own set of `host`, based on the revision `based_on`, and returns
    /// its new revision. An empty set removes it.
    ///
    /// The table does not check that the host, or a sensor or port of it, exists.
    ///
    /// # Errors
    ///
    /// Returns [`AlertSettingChanged`](crate::AlertSettingChanged) or an
    /// [`AlertThresholdError`], and writes nothing, as [`AlertThresholdTable`]
    /// describes.
    ///
    /// Returns an error if the stored set of the installation cannot be decoded or
    /// the database operation fails.
    pub fn set_host(
        &self,
        host: &str,
        set: &HostAlertThresholds,
        based_on: AlertSettingRevision,
    ) -> Result<AlertSettingRevision> {
        let key = host_key(host);
        let row = super::serialize(set)?;
        write(self.db, |txn| {
            let unit = Unit::HostThresholds(host);
            self.revisions.check(txn, unit, based_on)?;
            check_levels(&set.levels)?;
            let warning_for_channels = (AlertKind::NoTraffic, AlertLevel::Warning);
            if set.levels.contains_key(&warning_for_channels) {
                let (kind, level) = warning_for_channels;
                return Err(AlertThresholdError::InstallationOnly { kind, level }.into());
            }
            // A set of the installation that is written after this makes the commit
            // fail.
            self.revisions.lock(txn, Unit::InstallationThresholds)?;
            let merged = self
                .read_installation(&self.db.snapshot())?
                .with(&set.levels);
            let hosts: Vec<_> = inverted_kinds(host, &merged).collect();
            if !hosts.is_empty() {
                return Err(AlertThresholdError::Inverted {
                    installation: Vec::new(),
                    hosts,
                }
                .into());
            }
            put(txn, &self.map, &[GUARD], &[])?;
            if set.is_empty() {
                delete(txn, &self.map, &key)?;
            } else {
                put(txn, &self.map, &key, &row)?;
            }
            self.revisions.renew(txn, unit)
        })
    }

    /// Removes the own set of `host`, based on the revision `based_on`, and returns
    /// its new revision. It succeeds if the host has none.
    ///
    /// # Errors
    ///
    /// Returns [`AlertSettingChanged`](crate::AlertSettingChanged), and writes
    /// nothing, if the set was written since that revision.
    ///
    /// Returns an error if the database operation fails.
    pub fn remove_host(
        &self,
        host: &str,
        based_on: AlertSettingRevision,
    ) -> Result<AlertSettingRevision> {
        self.set_host(host, &HostAlertThresholds::default(), based_on)
    }

    /// Returns the merged set of `host`: its own levels, and those of the
    /// installation for every other.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or a stored set cannot be
    /// decoded.
    pub fn merged(&self, host: &str) -> Result<MergedAlertThresholds> {
        let snapshot = self.db.snapshot();
        let own = self.read_host(&snapshot, host)?;
        Ok(MergedAlertThresholds {
            levels: self.read_installation(&snapshot)?.with(&own.levels),
            no_traffic_off: own.no_traffic_off,
        })
    }

    /// Returns every host that has an own set, with it, in order of the hostnames.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or a stored set cannot be
    /// decoded.
    pub fn hosts(&self) -> Result<Vec<(String, AlertSetting<HostAlertThresholds>)>> {
        let snapshot = self.db.snapshot();
        self.own_sets(&snapshot)?
            .into_iter()
            .map(|(host, value)| {
                let revision = self.revisions.get(&snapshot, Unit::HostThresholds(&host))?;
                Ok((host, AlertSetting { value, revision }))
            })
            .collect()
    }

    /// Removes, within `txn`, the own set of `host` and gives it a new revision,
    /// whatever revision it has.
    pub(super) fn forget_host(&self, txn: &Txn<'_>, host: &str) -> Result<()> {
        // The set of the installation is not inverted, so the host cannot be either.
        delete(txn, &self.map, &host_key(host))?;
        self.revisions
            .renew(txn, Unit::HostThresholds(host))
            .map(drop)
    }

    fn read_installation(&self, snapshot: &Snapshot<'_>) -> Result<AlertThresholdSet> {
        let mut set = AlertThresholdSet::default();
        if let Some(row) = snapshot
            .get_cf(self.map.cf, [INSTALLATION])
            .context("cannot read the alert thresholds of the installation")?
        {
            let levels: Levels = super::deserialize(&row)
                .context("cannot decode the alert thresholds of the installation")?;
            set.0.extend(levels);
        }
        Ok(set)
    }

    fn read_host(&self, snapshot: &Snapshot<'_>, host: &str) -> Result<HostAlertThresholds> {
        snapshot
            .get_cf(self.map.cf, host_key(host))
            .with_context(|| format!("cannot read the alert thresholds of host {host:?}"))?
            .map_or_else(
                || Ok(HostAlertThresholds::default()),
                |row| decode_host(host, &row),
            )
    }

    fn own_sets(&self, snapshot: &Snapshot<'_>) -> Result<Vec<(String, HostAlertThresholds)>> {
        let mut opts = ReadOptions::default();
        opts.set_iterate_range(PrefixRange([HOST]));
        snapshot
            .iterator_cf_opt(self.map.cf, opts, IteratorMode::Start)
            .map(|row| {
                let (key, row) = row.context("cannot read the alert thresholds of the hosts")?;
                let mut reader = KeyReader::new(&key);
                reader.byte()?;
                let host = reader.str()?;
                reader.finish()?;
                let set = decode_host(&host, &row)?;
                Ok((host, set))
            })
            .collect()
    }
}

fn host_key(host: &str) -> Vec<u8> {
    KeyWriter::default().byte(HOST).str(host).finish()
}

fn decode_host(host: &str, row: &[u8]) -> Result<HostAlertThresholds> {
    super::deserialize(row)
        .with_context(|| format!("cannot decode the alert thresholds of host {host:?}"))
}

fn inverted_kinds(
    host: &str,
    merged: &AlertThresholdSet,
) -> impl Iterator<Item = InvertedAlertThreshold> {
    merged.inverted().map(|kind| InvertedAlertThreshold {
        host: host.to_string(),
        kind,
    })
}

/// Checks that every one of `levels` exists and has a value that it can have.
fn check_levels(levels: &Levels) -> Result<(), AlertThresholdError> {
    for (&(kind, level), threshold) in levels {
        let of = LEVELS
            .iter()
            .find(|of| of.kind == kind && of.level == level)
            .ok_or(AlertThresholdError::NoSuchLevel { kind, level })?;
        match (threshold.value, of.value) {
            (None, None) => {}
            (Some(value), Some([_, min, max])) => {
                // This also refuses what is not a number.
                if !(min..=max).contains(&value) {
                    return Err(AlertThresholdError::OutOfRange {
                        kind,
                        level,
                        value,
                        min,
                        max,
                    });
                }
            }
            _ => return Err(AlertThresholdError::ValueMismatch { kind, level }),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
