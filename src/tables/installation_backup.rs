//! The state of the backups of the whole installation.
//!
//! The state is a single value of the `meta` map. So every write takes effect as a
//! whole, every read returns the state as of one moment, and a store or a backup
//! made before the state existed has the same column families and simply reads as
//! having none.
//!
//! The types here are stored, and so are the types of `review-protocol` that they
//! hold: a variant as its place in the enum, and a field by its place in the struct.
//! **A new variant goes after the last, and no field is added, removed or moved.**
//! The tests compare the stored form with bytes written by hand.

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use review_protocol::types::node::{
    BackupData, BackupFailure, BackupKind, BackupListRef, BackupRefusal, BackupStep,
    MissingBackupData,
};
use rocksdb::OptimisticTransactionDB;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use super::{
    INSTALLATION_BACKUP_STATE, META,
    alert::backup_data_number,
    txn::{get_for_update, put, write},
};
use crate::Map;

/// Everything that is stored about the backups of the installation, as of one
/// moment.
///
/// All times are in nanoseconds since the Unix epoch, UTC.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct InstallationBackupState {
    /// The last answer of the anchor host, or `None` before the first one. That
    /// differs from an answer that backups are not set up.
    pub observation: Option<BackupObservation>,
    /// The time from which the age of a backup counts while there is no completed
    /// one. `None` until a caller gave it.
    pub counting_start: Option<i64>,
    /// The sets.
    pub set: BackupsOfKind,
    /// The deltas.
    pub delta: BackupsOfKind,
    /// The large data that the last completed set should hold, in order of the
    /// hosts.
    pub large_data: Vec<BackupLargeData>,
}

impl InstallationBackupState {
    /// Returns what is stored about the backups of `kind`.
    #[must_use]
    pub fn of(&self, kind: BackupKind) -> &BackupsOfKind {
        match kind {
            BackupKind::Set => &self.set,
            BackupKind::Delta => &self.delta,
        }
    }

    /// Returns whether a follow-up set is due: whether the last completed set was
    /// signed without waiting for large data.
    #[must_use]
    pub fn is_follow_up_set_due(&self) -> bool {
        self.set
            .last_completed
            .as_ref()
            .is_some_and(|set| !set.waited_for_large_data)
    }

    fn of_mut(&mut self, kind: BackupKind) -> &mut BackupsOfKind {
        match kind {
            BackupKind::Set => &mut self.set,
            BackupKind::Delta => &mut self.delta,
        }
    }

    /// Returns what the observed backups are set up with, if they are.
    fn setup(&self) -> Option<&BackupSetup> {
        self.observation.as_ref()?.setup.as_ref()
    }

    /// Replaces the large data by `expected`, after a set that lacks `missing` was
    /// completed at `completed_at`.
    fn update_large_data(
        &mut self,
        expected: &[(String, BackupData)],
        missing: &[MissingBackupData],
        completed_at: i64,
        new_since: i64,
    ) {
        let earlier: BTreeMap<_, _> = std::mem::take(&mut self.large_data)
            .into_iter()
            .map(|of| ((of.host, backup_data_number(of.data)), of.age))
            .collect();
        let entries: BTreeMap<_, _> = expected
            .iter()
            .map(|(host, data)| {
                let key = (host.clone(), backup_data_number(*data));
                let is_missing = missing
                    .iter()
                    .any(|missing| missing.host == *host && missing.data == *data);
                let age = if is_missing {
                    let earlier = earlier.get(&key).copied();
                    earlier.unwrap_or(BackupLargeDataAge::NeverComplete { since: new_since })
                } else {
                    BackupLargeDataAge::LastComplete(completed_at)
                };
                (key, (*data, age))
            })
            .collect();
        self.large_data = entries
            .into_iter()
            .map(|((host, _), (data, age))| BackupLargeData { host, data, age })
            .collect();
    }
}

/// What the anchor host last answered about its state.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BackupObservation {
    /// When it was observed.
    pub observed_at: i64,
    /// What the backups are set up with, or `None` if they are not set up.
    pub setup: Option<BackupSetup>,
    /// Why the host would refuse a step now, or `None` if it would not.
    pub refusal: Option<BackupRefusal>,
    /// The free bytes in the folder, or `None` if they are unknown.
    pub free_bytes: Option<u64>,
}

/// What the backups of an installation are set up with.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BackupSetup {
    /// The generation: the identifier of all backups that one set of keys opens.
    pub generation: String,
    /// The identifier of the prepared backup storage.
    pub storage: String,
    /// The identifier of the installation.
    pub installation: String,
    /// The backup directory.
    pub directory: String,
    /// When the generation started.
    pub generation_started_at: i64,
    /// Whether the recovery file of the generation was confirmed.
    pub recovery_confirmed: bool,
}

/// What is stored about the sets, or about the deltas.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct BackupsOfKind {
    /// The completed backup with the highest number.
    pub last_completed: Option<CompletedBackup>,
    /// The failure that was recorded last. It stays when a later backup is
    /// completed.
    pub last_failure: Option<FailedBackup>,
    /// The current run.
    pub run: Option<BackupRun>,
}

impl BackupsOfKind {
    /// Ends the current run if it is `run`; if that is not known, if it has the
    /// number `number`.
    fn end_run(&mut self, run: Option<Uuid>, number: Option<u64>) {
        self.run.take_if(|current| match run {
            Some(run) => current.id == run,
            None => number.is_some() && current.number.map(|of| of.number) == number,
        });
    }
}

/// A completed set or delta.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CompletedBackup {
    /// The signed list, with the generation, the kind and the number.
    pub list: BackupListRef,
    /// When its copying started.
    pub copying_started_at: i64,
    /// When it was completed.
    pub completed_at: i64,
    /// The installed versions it was made with, by component.
    pub versions: BTreeMap<String, String>,
    /// What is missing in it, by host and data.
    pub missing: Vec<MissingBackupData>,
    /// Whether a set was signed after waiting for large data. It has no meaning for
    /// a delta.
    pub waited_for_large_data: bool,
}

/// A failed attempt to make a set or a delta.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FailedBackup {
    /// When it failed.
    pub failed_at: i64,
    /// Why it failed.
    pub cause: BackupFailureCause,
    /// The detail text as the host sent it, or empty if it sent none.
    pub detail: String,
    /// The host on which it failed, if known.
    pub host: Option<String>,
    /// The step that failed, if known.
    pub step: Option<BackupStep>,
    /// The number of the backup, if it had one.
    pub number: Option<u64>,
}

/// Why a backup failed.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum BackupFailureCause {
    /// A step or the run failed.
    Failed(BackupFailure),
    /// A host refused a request.
    Refused(BackupRefusal),
}

/// The current attempt to make a set or a delta.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BackupRun {
    /// The ID that the caller chose.
    pub id: Uuid,
    /// When it started.
    pub started_at: i64,
    /// What the anchor host answered when it gave the run its number, or `None`
    /// before that.
    pub number: Option<BackupRunNumber>,
}

/// The number of a run, and what the anchor host decided with it.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BackupRunNumber {
    /// The number.
    pub number: u64,
    /// Whether a set waits for large data before it is signed. It has no meaning for
    /// a delta.
    pub waits_for_large_data: bool,
}

/// How old the copy of some large data of a host is.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BackupLargeData {
    /// The hostname.
    pub host: String,
    /// The data.
    pub data: BackupData,
    /// The time from which its age counts.
    pub age: BackupLargeDataAge,
}

/// The time from which the age of some large data counts.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum BackupLargeDataAge {
    /// No completed set has held it whole.
    NeverComplete {
        /// The time that the caller gave for new data.
        since: i64,
    },
    /// When the last set that held it whole was completed.
    LastComplete(i64),
}

impl BackupLargeDataAge {
    /// Returns when the last set that held the data whole was completed, or `None`
    /// if there was none.
    #[must_use]
    pub fn last_complete(self) -> Option<i64> {
        match self {
            Self::NeverComplete { .. } => None,
            Self::LastComplete(time) => Some(time),
        }
    }

    /// Returns the time from which the age counts, whether or not a set has held the
    /// data.
    #[must_use]
    pub fn counts_from(self) -> i64 {
        match self {
            Self::NeverComplete { since: time } | Self::LastComplete(time) => time,
        }
    }
}

/// A completed backup to record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NewCompletedBackup {
    /// The run that made it. If it is not known, the current run is recognized by
    /// the number.
    pub run: Option<Uuid>,
    /// The identifier of the storage on which it was made.
    pub storage: String,
    /// The backup.
    pub backup: CompletedBackup,
    /// Every host and data that a set should hold, whether it is missing or not. It
    /// is not used for a delta.
    pub large_data: Vec<(String, BackupData)>,
    /// The time from which the age counts of large data that is missing in this set
    /// and not stored yet. It is not used for a delta.
    pub new_large_data_since: i64,
}

/// A refusal of a write to the state of the backups. Nothing was written.
///
/// It is returned inside the `anyhow::Error` of the refusing method, so a caller
/// can `downcast_ref` it. If a write is refused for several reasons, the first in
/// the order of the variants is returned.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum InstallationBackupError {
    /// The completed backup is of another generation or storage than the observed
    /// one, or no backups are observed to be set up.
    #[error("backup {number} is of another generation or storage than the current one")]
    OtherGeneration { number: u64 },
    /// A backup of the same kind with a higher number is completed.
    #[error("backup {number} is older than the last completed one of its kind, {last}")]
    Superseded {
        number: u64,
        /// The number of the last completed backup of the kind.
        last: u64,
    },
    /// The last completed backup of the same kind has the same number and another
    /// signed list.
    #[error("backup {number} is recorded with another signed list")]
    OtherList { number: u64 },
    /// The run to number is not the current one of its kind.
    #[error("backup run {run} is not the current one of its kind")]
    NotCurrentRun { run: Uuid },
}

/// The state of the backups of the installation.
///
/// The caller decides when a backup is due, asks the hosts to make it, and records
/// here what they answer. No method compares a time with another one or with the
/// clock.
///
/// Each write takes effect as a whole or not at all, and [`state`](Self::state)
/// returns everything as of one moment.
///
/// # Generation and storage
///
/// What is stored about completed backups, failures, runs and large data belongs to
/// the generation and the storage that were [observed](Self::observe) last, and is
/// dropped when one of them changes. A completed backup states both, so a late one
/// is refused. **A run and a failure state neither**: a caller does not record those
/// of an earlier generation or storage after the change.
///
/// # Restoring
///
/// The state is in every backup that this crate makes of the store, and restoring
/// one brings it back as it was then.
#[derive(Clone)]
pub struct InstallationBackups<'d> {
    db: &'d OptimisticTransactionDB,
    meta: Map<'d>,
}

impl<'d> InstallationBackups<'d> {
    /// Opens the state in the database.
    ///
    /// Returns `None` if the map that holds it does not exist.
    pub(super) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        Some(Self {
            db,
            meta: Map::open(db, META)?,
        })
    }

    /// Returns the state, which is the default value in a new store.
    ///
    /// # Errors
    ///
    /// Returns an error if the state cannot be read or decoded.
    pub fn state(&self) -> Result<InstallationBackupState> {
        let row = self
            .db
            .get_cf(self.meta.cf, INSTALLATION_BACKUP_STATE)
            .context("cannot read the state of the installation backups")?;
        decode(row.as_deref())
    }

    /// Records what the anchor host answered.
    ///
    /// If its generation or storage differs from the stored one, the completed
    /// backups, the failures, the current runs and the large data are dropped, and
    /// `counting_start` replaces the stored one. This also holds for the first
    /// observation, and for every one of backups that are not set up. Otherwise
    /// nothing but the observation changes, and `counting_start` is not used.
    ///
    /// # Errors
    ///
    /// Returns an error if the stored state cannot be decoded or the database
    /// operation fails.
    pub fn observe(&self, observation: &BackupObservation, counting_start: i64) -> Result<()> {
        self.update(|state| {
            let is_same = match (state.setup(), &observation.setup) {
                (Some(old), Some(new)) => {
                    old.generation == new.generation && old.storage == new.storage
                }
                _ => false,
            };
            if !is_same {
                *state = InstallationBackupState {
                    counting_start: Some(counting_start),
                    ..InstallationBackupState::default()
                };
            }
            state.observation = Some(observation.clone());
            Ok(())
        })
    }

    /// Sets the time from which the age of a backup counts while there is no
    /// completed one, and changes nothing else.
    ///
    /// This is for the end of the confirmation mode after a restore.
    ///
    /// # Errors
    ///
    /// Returns an error if the stored state cannot be decoded or the database
    /// operation fails.
    pub fn set_counting_start(&self, counting_start: i64) -> Result<()> {
        self.update(|state| {
            state.counting_start = Some(counting_start);
            Ok(())
        })
    }

    /// Records that the run `run` of `kind` started at `started_at`, in place of the
    /// current run of the kind. It has no number yet.
    ///
    /// # Errors
    ///
    /// Returns an error if the stored state cannot be decoded or the database
    /// operation fails.
    pub fn start_run(&self, kind: BackupKind, run: Uuid, started_at: i64) -> Result<()> {
        self.update(|state| {
            state.of_mut(kind).run = Some(BackupRun {
                id: run,
                started_at,
                number: None,
            });
            Ok(())
        })
    }

    /// Records the number that the anchor host gave to the current run `run` of
    /// `kind`.
    ///
    /// # Errors
    ///
    /// Returns [`InstallationBackupError::NotCurrentRun`], and writes nothing, if
    /// `run` is not the current run of the kind.
    ///
    /// Returns an error if the stored state cannot be decoded or the database
    /// operation fails.
    pub fn number_run(&self, kind: BackupKind, run: Uuid, number: BackupRunNumber) -> Result<()> {
        self.update(|state| {
            let current = state.of_mut(kind).run.as_mut();
            let current = current
                .filter(|current| current.id == run)
                .ok_or(InstallationBackupError::NotCurrentRun { run })?;
            current.number = Some(number);
            Ok(())
        })
    }

    /// Records a completed backup in place of the last one of its kind, and ends the
    /// current run of the kind if that made it.
    ///
    /// A set also replaces the large data by what `new` names. What is not missing in
    /// the set gets its time of completion, and what is missing keeps its earlier
    /// time.
    ///
    /// The numbers decide which backup is later, never the times. Recording the last
    /// completed backup of a kind again succeeds and changes nothing; it is
    /// recognized by its [list](CompletedBackup::list).
    ///
    /// # Errors
    ///
    /// Returns an [`InstallationBackupError`], and writes nothing, if the backup is
    /// of another generation or storage than the stored one, if its number is lower
    /// than that of the last completed one of its kind, or if it has the same number
    /// and another list.
    ///
    /// Returns an error if the stored state cannot be decoded or the database
    /// operation fails.
    pub fn complete(&self, new: &NewCompletedBackup) -> Result<()> {
        let backup = &new.backup;
        let number = backup.list.number;
        self.update(|state| {
            if !state.setup().is_some_and(|setup| {
                setup.generation == backup.list.generation && setup.storage == new.storage
            }) {
                return Err(InstallationBackupError::OtherGeneration { number });
            }
            let of_kind = state.of_mut(backup.list.kind);
            if let Some(last) = &of_kind.last_completed {
                if last.list == backup.list {
                    return Ok(());
                }
                let last = last.list.number;
                if number < last {
                    return Err(InstallationBackupError::Superseded { number, last });
                }
                if number == last {
                    return Err(InstallationBackupError::OtherList { number });
                }
            }
            of_kind.end_run(new.run, Some(number));
            of_kind.last_completed = Some(backup.clone());
            if backup.list.kind == BackupKind::Set {
                state.update_large_data(
                    &new.large_data,
                    &backup.missing,
                    backup.completed_at,
                    new.new_large_data_since,
                );
            }
            Ok(())
        })
    }

    /// Records a failure in place of the last one of `kind`, and ends the current run
    /// of the kind if that is `run`. If `run` is `None`, the current run is recognized
    /// by the number of the failure.
    ///
    /// # Errors
    ///
    /// Returns an error if the stored state cannot be decoded or the database
    /// operation fails.
    pub fn fail(&self, kind: BackupKind, run: Option<Uuid>, failure: &FailedBackup) -> Result<()> {
        self.update(|state| {
            let of_kind = state.of_mut(kind);
            of_kind.end_run(run, failure.number);
            of_kind.last_failure = Some(failure.clone());
            Ok(())
        })
    }

    /// Changes the stored state by `change` in one transaction. An error of `change`
    /// leaves it as it is.
    fn update(
        &self,
        change: impl Fn(&mut InstallationBackupState) -> Result<(), InstallationBackupError>,
    ) -> Result<()> {
        write(self.db, |txn| {
            let row = get_for_update(txn, &self.meta, INSTALLATION_BACKUP_STATE)?;
            let mut state = decode(row.as_deref())?;
            change(&mut state)?;
            let row = super::serialize(&state)?;
            put(txn, &self.meta, INSTALLATION_BACKUP_STATE, &row)
        })
    }
}

fn decode(row: Option<&[u8]>) -> Result<InstallationBackupState> {
    row.map_or_else(
        || Ok(InstallationBackupState::default()),
        |row| {
            super::deserialize(row).context("cannot decode the state of the installation backups")
        },
    )
}
