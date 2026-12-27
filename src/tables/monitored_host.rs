//! The `unregistered hosts` and `host components` tables, and the removal of a host
//! from all tables of the alerts' settings.
//!
//! | Table | Key | Value |
//! | --- | --- | --- |
//! | `unregistered hosts` | hostname | when it was first seen |
//! | `host components` | hostname, component | when it was first seen |

use anyhow::{Context, Result};
use rocksdb::{IteratorMode, OptimisticTransactionDB, PrefixRange, ReadOptions};

use super::{
    alert_pause::AlertPauseTable,
    alert_threshold::AlertThresholdTable,
    senta_endpoint::{KeyReader, KeyWriter},
    txn::{delete, get_for_update, put, write},
};
use crate::Map;

/// A host that was seen but is not registered as a node.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnregisteredHost {
    /// The hostname.
    pub host: String,
    /// When the host was first seen, in nanoseconds since the Unix epoch, UTC.
    pub first_seen: i64,
}

/// A component that has run on a host.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostComponent {
    /// The hostname.
    pub host: String,
    /// The component: the key of an agent or of an external service, such as a Data
    /// Store, or the package ID of a core component.
    pub component: String,
    /// When the component was first seen running or connected, in nanoseconds since
    /// the Unix epoch, UTC.
    pub first_seen: i64,
}

/// The hosts without a node, and the components that have run on each host.
///
/// The caller records a host that it sees and that is not registered as a node, and
/// each component that it sees running or connected, so that one that never ran is
/// not reported as stopped. Recording an entry again changes nothing: the time of the
/// first record stays. The tables do not look at the nodes, so the caller also
/// [forgets](Self::forget_unregistered) a host once it is registered.
///
/// # Removing a host
///
/// [`remove_host`](Self::remove_host) removes all that is set or recorded for a host.
/// The caller uses it when an administrator takes a host off the list and when a node
/// is deleted, and closes the alerts of the host itself.
///
/// No method checks who asks.
#[derive(Clone)]
pub struct MonitoredHostTable<'d> {
    db: &'d OptimisticTransactionDB,
    unregistered: Map<'d>,
    components: Map<'d>,
    thresholds: AlertThresholdTable<'d>,
    pauses: AlertPauseTable<'d>,
}

impl<'d> MonitoredHostTable<'d> {
    /// Opens the tables in the database.
    ///
    /// Returns `None` if one that it writes does not exist.
    pub(super) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        Some(Self {
            db,
            unregistered: Map::open(db, super::UNREGISTERED_HOSTS)?,
            components: Map::open(db, super::HOST_COMPONENTS)?,
            thresholds: AlertThresholdTable::open(db)?,
            pauses: AlertPauseTable::open(db)?,
        })
    }

    /// Records that `host`, which is not registered as a node, was first seen at
    /// `first_seen`, and returns whether it was not recorded before.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn record_unregistered(&self, host: &str, first_seen: i64) -> Result<bool> {
        self.record(&self.unregistered, &host_key(host), first_seen)
    }

    /// Returns the recorded hosts without a node, in order of the hostnames.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or a stored row cannot be
    /// decoded.
    pub fn unregistered(&self) -> Result<Vec<UnregisteredHost>> {
        self.db
            .iterator_cf(self.unregistered.cf, IteratorMode::Start)
            .map(|row| {
                let (key, value) = row.context("cannot read the unregistered hosts")?;
                let mut reader = KeyReader::new(&key);
                let host = reader.str()?;
                reader.finish()?;
                let first_seen = decode_time(&value)?;
                Ok(UnregisteredHost { host, first_seen })
            })
            .collect()
    }

    /// Removes the record of `host` as one without a node, and nothing else of it.
    /// Returns whether there was one.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn forget_unregistered(&self, host: &str) -> Result<bool> {
        self.forget(&self.unregistered, &host_key(host))
    }

    /// Records that `component` was first seen running or connected on `host` at
    /// `first_seen`, and returns whether it was not recorded before.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn record_component(&self, host: &str, component: &str, first_seen: i64) -> Result<bool> {
        self.record(
            &self.components,
            &component_key(host, component),
            first_seen,
        )
    }

    /// Returns the recorded components, of all hosts or of `host` only, in order of the
    /// hostnames and components.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or a stored row cannot be
    /// decoded.
    pub fn components(&self, host: Option<&str>) -> Result<Vec<HostComponent>> {
        let mut opts = ReadOptions::default();
        if let Some(host) = host {
            opts.set_iterate_range(PrefixRange(host_key(host)));
        }
        self.db
            .iterator_cf_opt(self.components.cf, opts, IteratorMode::Start)
            .map(|row| {
                let (key, value) = row.context("cannot read the components of the hosts")?;
                let mut reader = KeyReader::new(&key);
                let host = reader.str()?;
                let component = reader.str()?;
                reader.finish()?;
                Ok(HostComponent {
                    host,
                    component,
                    first_seen: decode_time(&value)?,
                })
            })
            .collect()
    }

    /// Removes the record of `component` on `host`, and returns whether there was one.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn forget_component(&self, host: &str, component: &str) -> Result<bool> {
        self.forget(&self.components, &component_key(host, component))
    }

    /// Removes `host`, at `time` in nanoseconds since the Unix epoch, UTC: its record
    /// as one without a node, its components, its own alert thresholds and its pause,
    /// all in one transaction. It succeeds if there are none.
    ///
    /// It needs no revision, and gives the own thresholds and the pause of the host new
    /// ones, also if it had neither. So a write that is based on what was read before is
    /// refused. These revisions are all that stays of the settings.
    ///
    /// The alerts, excluded periods and metrics of the host stay. The period of a pause
    /// that is in effect ends at `time`, also of an earlier one that was replaced by one
    /// that has not started. The caller closes the open alerts of the host, and
    /// [ends](crate::ExcludedPeriodTable::end) its other periods that are not over.
    ///
    /// # Errors
    ///
    /// Returns an error, and removes nothing, if a stored row of the host cannot be
    /// decoded or the database operation fails.
    pub fn remove_host(&self, host: &str, time: i64) -> Result<()> {
        write(self.db, |txn| {
            delete(txn, &self.unregistered, &host_key(host))?;
            // One that is recorded after this search counts as recorded after the
            // removal.
            for of in self.components(Some(host))? {
                delete(txn, &self.components, &component_key(host, &of.component))?;
            }
            self.thresholds.forget_host(txn, host)?;
            self.pauses.forget_host(txn, host, time)
        })
    }

    /// Writes `first_seen` at `key` if there is no row, and returns whether it did.
    fn record(&self, map: &Map<'_>, key: &[u8], first_seen: i64) -> Result<bool> {
        write(self.db, |txn| {
            if get_for_update(txn, map, key)?.is_some() {
                return Ok(false);
            }
            let value = KeyWriter::default().i64(first_seen).finish();
            put(txn, map, key, &value)?;
            Ok(true)
        })
    }

    /// Deletes the row at `key`, and returns whether there was one.
    fn forget(&self, map: &Map<'_>, key: &[u8]) -> Result<bool> {
        write(self.db, |txn| {
            let existed = get_for_update(txn, map, key)?.is_some();
            delete(txn, map, key)?;
            Ok(existed)
        })
    }
}

fn host_key(host: &str) -> Vec<u8> {
    KeyWriter::default().str(host).finish()
}

fn component_key(host: &str, component: &str) -> Vec<u8> {
    KeyWriter::default().str(host).str(component).finish()
}

fn decode_time(value: &[u8]) -> Result<i64> {
    let mut reader = KeyReader::new(value);
    let time = reader.i64()?;
    reader.finish()?;
    Ok(time)
}

#[cfg(test)]
mod tests;
