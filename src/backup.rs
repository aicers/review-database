//! Database backup utilities.
//!
//! Besides the scheduled backups ([`create`], [`list`], [`restore`]), which
//! hold the database only and stay on the host, this module makes what a backup
//! of the whole installation takes from the store: a consistent copy of it
//! ([`begin_copy`]) and an export of the endpoint tables
//! ([`export_endpoint_tables`]). [`check_output`] checks either one.

mod check;
mod copy;
mod export;
mod output;
#[cfg(test)]
mod output_tests;
mod source;

use std::{
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError, RwLock},
};

use anyhow::{Context, Result};
use jiff::Timestamp;
use rocksdb::backup::BackupEngineInfo;

pub use self::{
    check::{CheckError, check_output},
    copy::{PendingCopy, begin_copy},
    export::export_endpoint_tables,
    output::{OutputError, OutputInfo, OutputKind},
};
use crate::{
    DEFAULT_STATES, Store,
    migration::DATABASE_FORMAT_VERSION,
    tables::{
        DirId, mark_restored, open_rocksdb_backup_engine, open_state_dbs, restore_rocksdb_backup,
    },
};

/// The number of names [`restore_states_offline`] tries for its working
/// directory before giving up.
const WORK_DIR_ATTEMPTS: u32 = 100;
/// The directory, inside the working directory, the backup is restored into.
const RESTORED_DIR: &str = "restored";
/// The directory, inside the working directory, the replaced database is moved
/// to until the restored one has taken its place.
const REPLACED_DIR: &str = "replaced";
/// The directory, inside the working directory, that receives the info log
/// RocksDB writes while [`check_not_in_use`] probes a database's lock.
///
/// Left to itself, RocksDB would rotate the database's own `LOG` before it
/// even reaches the lock, which would disturb a live database the check then
/// refuses to touch.
const PROBE_LOG_DIR: &str = "probe-log";

#[allow(clippy::module_name_repetitions)]
pub struct BackupInfo {
    pub id: u32,
    pub timestamp: Timestamp,
    pub size: u64,
}

impl From<BackupEngineInfo> for BackupInfo {
    fn from(backup: BackupEngineInfo) -> Self {
        Self {
            id: backup.backup_id,
            timestamp: Timestamp::from_second(backup.timestamp).unwrap_or(Timestamp::UNIX_EPOCH),
            size: backup.size,
        }
    }
}

/// Creates a new database backup, keeping the specified number of backups.
///
/// With `flush`, the tables are first written out from memory, so the backup
/// holds next to nothing of the journals (WAL), and the database can delete its
/// own. Without, the backup holds a copy of all journals there are. Either way
/// it holds every change made before the call.
///
/// A short read guard obtains the backup lock, which is acquired without a
/// store guard. Another short read guard detaches the database handle. Copying
/// and purging then hold no store lock. Creates and [`restore`] serialize;
/// listing waits only for purge. This synchronous call blocks its calling
/// thread; async callers must use a blocking thread.
///
/// Transactions are captured atomically, but a sequence of transactions can
/// be split, just as by a crash.
///
/// # Errors
///
/// Returns an error if backup fails, also if the tables cannot be written out.
/// Then no backup is added, and none is removed. A purge failure is logged;
/// the completed backup remains and the call succeeds.
///
/// # Panics
///
/// Panics if the lock is poisoned, which should never happen as the backup
/// operation does not panic.
pub fn create(store: &Arc<RwLock<Store>>, flush: bool, backups_to_keep: u32) -> Result<()> {
    // TODO: This function should be expanded to support PostgreSQL backups as well.
    let locks = Arc::clone(
        &store
            .read()
            .expect("read lock should not be poisoned as backup does not panic")
            .states
            .backups,
    );
    let _operation = locks
        .operation
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    #[cfg(test)]
    output::hook::run(output::hook::Point::BackupSerialized);
    let (db, path) = store
        .read()
        .expect("read lock should not be poisoned as backup does not panic")
        .states
        .detach_backup()
        .ok_or_else(|| anyhow::anyhow!("database is closed"))?;
    #[cfg(test)]
    output::hook::run(output::hook::Point::BackupDetached);
    copy_and_purge(&db, &path, &locks, flush, backups_to_keep)
}

/// Coordination shared by operations on one store's backup directory.
///
/// `operation` is acquired without a store guard. A caller already holding
/// exclusive store access waits for backup handles instead: an operation can
/// own this mutex while still waiting to detach under a store read guard.
/// `directory` excludes purge from every engine opened for listing; copying
/// publishes completed metadata atomically and does not need this lock.
#[derive(Default)]
pub(crate) struct BackupLocks {
    operation: Mutex<()>,
    /// Excludes purge from engines opened for listing.
    pub(crate) directory: RwLock<()>,
}

/// Copies the database and applies retention without a store guard.
///
/// The caller retains a counted backup handle throughout this call.
///
/// # Errors
///
/// Returns an error if opening the engine or copying fails. Purge failures
/// are logged because the completed backup remains valid.
pub(crate) fn copy_and_purge(
    db: &rocksdb::OptimisticTransactionDB,
    path: &Path,
    locks: &BackupLocks,
    flush: bool,
    keep: u32,
) -> Result<()> {
    let mut engine = open_rocksdb_backup_engine(path)
        .with_context(|| format!("opening backups in {}", path.display()))?;
    engine
        .create_new_backup_flush(db, flush)
        .with_context(|| format!("creating backup in {}", path.display()))?;
    #[cfg(test)]
    output::hook::run(output::hook::Point::BackupCopied);
    let _directory = locks
        .directory
        .write()
        .unwrap_or_else(PoisonError::into_inner);
    if let Err(error) = engine.purge_old_backups(usize::try_from(keep)?) {
        tracing::warn!("purging backups in {}: {error}", path.display());
    }
    Ok(())
}

/// Lists finished backups without waiting for a backup copy.
///
/// Holds a store read guard only to clone the directory and its lock. It
/// releases that guard before waiting for purge, and excludes purge while
/// the backup engine is open. Listing never holds up the store while waiting.
///
/// # Errors
///
/// Returns an error if the backup engine cannot be opened.
///
/// # Panics
///
/// Panics if the store lock is poisoned, which should never happen as reading
/// backup information does not panic.
pub fn list(store: &Arc<RwLock<Store>>) -> Result<Vec<BackupInfo>> {
    // TODO: This function should be expanded to support PostgreSQL backups as well.
    let (path, locks) = {
        let store = store
            .read()
            .expect("read lock should not be poisoned as get_backup_info does not panic");
        (
            store.states.backup_path().to_owned(),
            Arc::clone(&store.states.backups),
        )
    };
    #[cfg(test)]
    output::hook::run(output::hook::Point::ListingDetached);
    Ok(read_backup_info(&path, &locks)?
        .into_iter()
        .map(std::convert::Into::into)
        .collect())
}

/// Reads finished backup metadata while excluding purge.
///
/// # Errors
///
/// Returns an error if the backup engine cannot be opened.
pub(crate) fn read_backup_info(path: &Path, locks: &BackupLocks) -> Result<Vec<BackupEngineInfo>> {
    let _directory = locks
        .directory
        .read()
        .unwrap_or_else(PoisonError::into_inner);
    let engine = open_rocksdb_backup_engine(path)
        .with_context(|| format!("opening backups in {}", path.display()))?;
    Ok(engine.get_backup_info())
}

/// Restores the database from a backup with the specified ID.
///
/// With `None`, the latest backup is restored. Changes made after the backup are
/// gone. The backup lock is acquired before the store write lock, so waiting
/// for a running backup leaves the store usable. The write lock covers restore.
///
/// # Errors
///
/// Returns a [`RestoreRefusal`] inside the error, before closing anything, if
/// the backups cannot be opened, if no backup has the specified ID, if
/// `backup_id` is `None` and there is no backup, or if the backup's database
/// format cannot be determined or is not the current one. With `None`, only
/// the latest backup is checked; an older one is never restored in its place.
/// A refused call leaves `states.db`, the backups and the `VERSION` markers
/// unchanged, and the database stays open. A backup taken at another format
/// is restored offline with [`restore_states_offline`] followed by
/// [`crate::write_version_markers`].
///
/// Returns an error if the restore operation fails after the check has
/// passed, in which case the database is left closed, or if the restored
/// database's applied classification pack cannot be loaded, in which case the
/// database is left open; see [`Store::restore_from_backup`].
///
/// # Panics
///
/// Panics if the lock is poisoned, which should never happen as the restore
/// operation does not panic.
pub fn restore(store: &Arc<RwLock<Store>>, backup_id: Option<u32>) -> Result<()> {
    // TODO: This function should be expanded to support PostgreSQL backups as well.
    let locks = Arc::clone(
        &store
            .read()
            .expect("read lock should not be poisoned as restore does not panic")
            .states
            .backups,
    );
    let _operation = locks
        .operation
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let mut store = store
        .write()
        .expect("write lock should not be poisoned as restore does not panic");
    match &backup_id {
        Some(id) => store.restore_from_backup(*id),
        None => store.restore_from_latest_backup(),
    }
}

/// A refusal of a restore into the open database, made before anything is
/// changed.
///
/// [`restore`], [`Store::restore_from_backup`] and
/// [`Store::restore_from_latest_backup`] return it inside an
/// [`anyhow::Error`], so that a caller can `downcast_ref` it. With it,
/// `states.db`, the backups and the `VERSION` markers are unchanged and the
/// database is still open. An error without it says nothing about that: the
/// database may be closed, or be the restored one.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RestoreRefusal {
    /// No ID was given, and there is no backup.
    #[error("no backup to restore; nothing was restored")]
    NoBackup,
    /// No backup has the requested ID.
    #[error("no backup with id {id}; nothing was restored")]
    BackupNotFound {
        /// The requested backup ID.
        id: u32,
    },
    /// The database format of the backup cannot be determined.
    #[error("cannot determine the database format of backup {id}: {source}; nothing was restored")]
    UnknownFormat {
        /// The ID of the backup.
        id: u32,
        /// The error RocksDB reported.
        #[source]
        source: rocksdb::Error,
    },
    /// The backup is not in the current database format.
    #[error(
        "backup {id} is not in database format {}: unexpected column families [{}], missing \
         column families [{}]; nothing was restored",
        DATABASE_FORMAT_VERSION,
        quoted(unexpected),
        quoted(missing)
    )]
    OtherFormat {
        /// The ID of the backup.
        id: u32,
        /// The column families of the backup that the format does not have,
        /// sorted.
        unexpected: Vec<String>,
        /// The column families of the format that the backup lacks, sorted.
        missing: Vec<String>,
    },
    /// The backup engine could not be opened.
    #[error("cannot open the backups: {source}; nothing was restored")]
    OpenBackupEngine {
        /// The error RocksDB reported.
        #[source]
        source: rocksdb::Error,
    },
}

/// Returns `names`, each in double quotes, separated by commas.
fn quoted(names: &[String]) -> String {
    names
        .iter()
        .map(|name| format!("\"{name}\""))
        .collect::<Vec<_>>()
        .join(", ")
}

/// An error returned by [`restore_states_offline`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum OfflineRestoreError {
    /// The backup directory holds no backup with the requested id.
    #[error("no states backup with id {id} in {}", backup.display())]
    BackupNotFound {
        /// The requested backup id.
        id: u32,
        /// The states backup directory that was searched.
        backup: PathBuf,
    },
    /// Another process, or another handle in this one, holds the lock of the
    /// states database.
    #[error("states database {} is in use", database.display())]
    DatabaseInUse {
        /// The states database directory.
        database: PathBuf,
        /// The lock failure RocksDB reported, or `None` if a [`Store`] in this
        /// process has the database open, under whatever path.
        #[source]
        source: Option<rocksdb::Error>,
    },
    /// The backup engine could not be opened.
    #[error("cannot open the states backup engine in {}", backup.display())]
    OpenBackupEngine {
        /// The states backup directory.
        backup: PathBuf,
        /// The error RocksDB reported.
        #[source]
        source: rocksdb::Error,
    },
    /// The working directory the backup is restored into could not be
    /// created.
    #[error("cannot create the restore working directory {}", path.display())]
    WorkDir {
        /// The working directory that could not be created.
        path: PathBuf,
        /// The error the file system reported.
        #[source]
        source: io::Error,
    },
    /// Whether the states database is in use could not be determined.
    #[error("cannot check whether states database {} is in use", database.display())]
    LockCheck {
        /// The states database directory.
        database: PathBuf,
        /// The error RocksDB reported.
        #[source]
        source: rocksdb::Error,
    },
    /// The backup engine failed while restoring the backup.
    #[error("cannot restore states backup {id} into {}", database.display())]
    Restore {
        /// The requested backup id.
        id: u32,
        /// The directory the backup was being restored into.
        database: PathBuf,
        /// The error RocksDB reported.
        #[source]
        source: rocksdb::Error,
    },
    /// The restored database could not be marked for the next open of the
    /// store to write a new DAI restore generation and move the DAI cursors
    /// back; the states database is left as it was.
    #[error(
        "cannot mark the restored states database {} for the DAI restore step",
        database.display()
    )]
    DaiRestoreMarker {
        /// The directory the backup was restored into.
        database: PathBuf,
        /// The error RocksDB reported.
        #[source]
        source: rocksdb::Error,
    },
    /// The restored database could not take the place of the states
    /// database, which is left as it was.
    #[error("cannot replace states database {} with the restored backup", database.display())]
    Replace {
        /// The states database directory.
        database: PathBuf,
        /// The error the file system reported.
        #[source]
        source: io::Error,
    },
    /// The states database was moved aside, but neither the restored
    /// database nor the original could then be put in its place.
    #[error(
        "cannot replace states database {} with the restored backup; the original is in {}",
        database.display(),
        original.display()
    )]
    ReplaceIncomplete {
        /// The states database directory.
        database: PathBuf,
        /// Where the original states database now is.
        original: PathBuf,
        /// The error the file system reported.
        #[source]
        source: io::Error,
    },
    /// The restored database is in place, but the data directory recording
    /// that could not be flushed to disk.
    #[error("cannot flush data directory {}", data_dir.display())]
    Sync {
        /// The data directory.
        data_dir: PathBuf,
        /// The error the file system reported.
        #[source]
        source: io::Error,
    },
}

/// Restores the states database from the backup with the specified ID
/// without loading or migrating the current database.
///
/// This is the offline counterpart of [`restore`]. It needs no [`Store`] and
/// never loads or migrates the database it replaces, so it works when that
/// database was left in a shape the running binary cannot open, such as one a
/// newer build has already migrated. The database is `data_dir/states.db` and
/// the backup is `backup_dir/states.db`, the same layout [`Store::new`] opens.
/// The backup engine is the only thing opened in full. The current database
/// is touched only to move it aside and to probe its lock with open attempts
/// that stop before reading it (see below). The restore uses the same options
/// as the online path, so both write the same files. The latest backup is
/// never substituted for a missing `backup_id`.
///
/// This function does not touch the `VERSION` markers. A rollback runs these
/// steps in order:
///
/// 1. Stop every process that opens the data directory (`REview`).
/// 2. Call this function with the backup id taken before the update.
/// 3. Call [`write_version_markers`](crate::write_version_markers) with
///    `data_dir`, `backup_dir`, and the format version recorded with that
///    backup, so both markers describe the restored contents.
/// 4. Start `REview` again.
///
/// The caller serializes this sequence against
/// [`migrate_data_dir`](crate::migrate_data_dir), against [`Store::new`], and
/// against any other restore or marker write for the same directories.
///
/// # Protecting a live database
///
/// Should a process still have the database open despite step 1, the call is
/// refused rather than restoring beneath it.
///
/// A [`Store`] in this process is recognized by the directory it has open
/// rather than by the path it was given, so one opened through another path
/// to the same database, such as `data_dir/.` or a symbolic link, is refused
/// too. This check comes before any probe of the lock below, because probing
/// the database under a path the [`Store`] did not use would release its lock.
/// From that check until the restored database is in place, opening a
/// [`Store`] in this process waits for this call.
///
/// Every other holder is recognized through RocksDB's lock. RocksDB's restore
/// deletes the database's `LOCK` file along with everything else in the
/// directory it restores into, so no lock can exclude other processes from a
/// restore in place. The backup is therefore restored into a new directory that no other
/// process opens, and swapped in only afterwards:
///
/// 1. The database's RocksDB lock is probed, and the call refused if another
///    holder has it. RocksDB offers no way to take its lock without starting
///    an open, so the probe starts one that fails, by its options, right
///    after taking the lock and before reading anything.
/// 2. The backup is restored into `restored` inside a working directory,
///    `states.db.restore-<pid>-<n>`, which this call creates beside the
///    database under a name nothing else holds. If the restored database has
///    the device identification (DAI) cursor families, a marker is written
///    into it, and the next [`Store`] opened on it writes a new DAI restore
///    generation and moves the DAI cursors back, as an online restore does
///    (see [`Store::restore_from_backup`]).
/// 3. The lock is probed again, catching a process that opened the database
///    during the restore. The [`Store`] check above is repeated first, and
///    held from here until step 5 has moved the restored database in.
/// 4. The database is moved into the working directory as `replaced`, and
///    `replaced` probed once more, catching another process that opened the
///    database between the previous probe and the move, since its lock
///    follows the file. If the lock is held, the database is moved back and
///    the call refused.
/// 5. The restored database is moved to `states.db`, the data directory is
///    flushed to disk so the version markers the caller writes next cannot
///    outlive the swap, and the working directory is removed.
///
/// A handle opened in this process other than through a [`Store`] is
/// recognized only if it spelled the path the same way and was opened before
/// the probe in step 3: RocksDB recognizes a lock held by this process only
/// under the path it was taken at, and probing `replaced` in step 4 would
/// release one taken since. This is why the caller serializes this call
/// against any such handle.
///
/// Nothing is created at, or removed from, `states.db` while the database is
/// moved aside. A process that opens `states.db` between moving the database
/// aside in step 4 and moving the restored one in during step 5 finds no
/// database there. If it creates one, the restored database cannot take its
/// place, the original cannot be moved back either, and the call returns
/// [`OfflineRestoreError::ReplaceIncomplete`] without touching what that
/// process created.
///
/// The restore needs free space for a full copy of the backup beside the
/// database until the swap, and the restored directory takes over the
/// permissions of the one it replaces. If this process is killed before it
/// finishes, the working directory is left behind and may hold the original
/// database as `replaced`.
///
/// # Errors
///
/// Returns [`OfflineRestoreError::BackupNotFound`] if `backup_dir` holds no
/// backup with `backup_id`, and [`OfflineRestoreError::DatabaseInUse`] if
/// another holder has the database's lock. Neither changes the database or
/// the backups. Returns [`OfflineRestoreError::ReplaceIncomplete`], naming
/// where the original database was left, if it was moved aside and could not
/// be moved back. Returns another variant if the backup engine or the
/// working directory cannot be opened or created, if the lock cannot be
/// checked, if the restore or the swap fails, or if the data directory
/// cannot be flushed.
pub fn restore_states_offline(
    data_dir: &Path,
    backup_dir: &Path,
    backup_id: u32,
) -> Result<(), OfflineRestoreError> {
    restore_states_offline_with(data_dir, backup_dir, backup_id, || {}, || {})
}

/// Runs [`restore_states_offline`], calling `before_swap` after the last
/// probe of the database in place and before it is moved aside, and
/// `before_move_in` after the database has been moved aside and probed there
/// and before the restored database is moved in.
///
/// Both run while opening a [`Store`] in this process waits, so a [`Store`]
/// either opens on this thread never finishes opening. `before_move_in` does
/// not run if there is no database to move aside.
fn restore_states_offline_with(
    data_dir: &Path,
    backup_dir: &Path,
    backup_id: u32,
    before_swap: impl FnOnce(),
    before_move_in: impl FnOnce(),
) -> Result<(), OfflineRestoreError> {
    // TODO: This function should be expanded to support PostgreSQL backups as well.
    let database = data_dir.join(DEFAULT_STATES);
    let backup = backup_dir.join(DEFAULT_STATES);

    // Opening the backup engine creates its directory, which would leave an
    // empty backup directory behind a call that is about to be refused.
    if !backup.is_dir() {
        return Err(OfflineRestoreError::BackupNotFound {
            id: backup_id,
            backup,
        });
    }
    let mut engine = match open_rocksdb_backup_engine(&backup) {
        Ok(engine) => engine,
        Err(source) => return Err(OfflineRestoreError::OpenBackupEngine { backup, source }),
    };
    if !engine
        .get_backup_info()
        .iter()
        .any(|info| info.backup_id == backup_id)
    {
        return Err(OfflineRestoreError::BackupNotFound {
            id: backup_id,
            backup,
        });
    }

    let work = create_work_dir(data_dir)?;
    let result = restore_through(
        &work,
        data_dir,
        &database,
        &mut engine,
        backup_id,
        before_swap,
        before_move_in,
    );
    // The working directory holds the original database when it could not
    // be moved back, and is kept for the caller to recover it from.
    if !matches!(result, Err(OfflineRestoreError::ReplaceIncomplete { .. }))
        && let Err(e) = std::fs::remove_dir_all(&work)
    {
        tracing::warn!(
            "cannot remove the restore working directory {}: {e}",
            work.display()
        );
    }
    result
}

/// Creates a working directory beside the states database that no other
/// caller holds, and returns its path.
fn create_work_dir(data_dir: &Path) -> Result<PathBuf, OfflineRestoreError> {
    let pid = std::process::id();
    let mut attempt = 0;
    loop {
        let path = data_dir.join(format!("{DEFAULT_STATES}.restore-{pid}-{attempt}"));
        match std::fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(e)
                if e.kind() == io::ErrorKind::AlreadyExists && attempt + 1 < WORK_DIR_ATTEMPTS =>
            {
                attempt += 1;
            }
            Err(source) => return Err(OfflineRestoreError::WorkDir { path, source }),
        }
    }
}

/// Restores backup `backup_id` into `work` and swaps it in for `database`.
fn restore_through(
    work: &Path,
    data_dir: &Path,
    database: &Path,
    engine: &mut rocksdb::backup::BackupEngine,
    backup_id: u32,
    before_swap: impl FnOnce(),
    before_move_in: impl FnOnce(),
) -> Result<(), OfflineRestoreError> {
    let log_dir = work.join(PROBE_LOG_DIR);
    let restored = work.join(RESTORED_DIR);
    let replaced = work.join(REPLACED_DIR);

    // Refuse a database that is in use before spending a restore on it.
    {
        let open = open_state_dbs();
        if let Some(id) = DirId::of_dir(database) {
            check_not_open_here(&open, id, database)?;
            check_not_in_use(database, database, &log_dir)?;
        }
    }

    restore_rocksdb_backup(engine, &restored, backup_id).map_err(|source| {
        OfflineRestoreError::Restore {
            id: backup_id,
            database: restored.clone(),
            source,
        }
    })?;
    // The restored database carries the marker into the swap, so the store
    // opened on it next renews the DAI restore generation and moves the DAI
    // cursors back, as an online restore does.
    mark_restored(&restored).map_err(|source| OfflineRestoreError::DaiRestoreMarker {
        database: restored.clone(),
        source,
    })?;

    let replace_err = |source| OfflineRestoreError::Replace {
        database: database.to_path_buf(),
        source,
    };
    // Held until the restored database is in place, so that no `Store` in
    // this process opens the database in the meantime.
    let open = open_state_dbs();
    let moved_aside = if let Some(id) = DirId::of_dir(database) {
        check_not_open_here(&open, id, database)?;
        check_not_in_use(database, database, &log_dir)?;
        let permissions = std::fs::metadata(database)
            .map_err(replace_err)?
            .permissions();
        std::fs::set_permissions(&restored, permissions).map_err(replace_err)?;
        before_swap();
        std::fs::rename(database, &replaced).map_err(replace_err)?;
        // Probing `database` again would need something there to probe, which
        // another process could open meanwhile, so only the moved database is
        // probed. A handle in this process opened since the last probe would
        // lose its lock to this one, which the caller rules out by
        // serializing against migration.
        if let Err(e) = check_not_in_use(database, &replaced, &log_dir) {
            put_back(database, &replaced)?;
            return Err(e);
        }
        before_move_in();
        true
    } else {
        before_swap();
        false
    };

    if let Err(source) = std::fs::rename(&restored, database) {
        if moved_aside {
            put_back(database, &replaced)?;
        }
        return Err(replace_err(source));
    }
    drop(open);

    // The caller writes the version markers next. Without this, a power loss
    // could keep those markers but lose the swap, pairing them with the
    // database this call replaced.
    std::fs::File::open(data_dir)
        .and_then(|dir| dir.sync_all())
        .map_err(|source| OfflineRestoreError::Sync {
            data_dir: data_dir.to_path_buf(),
            source,
        })
}

/// Checks that no [`Store`] in this process has the database with identity
/// `id` open, whatever path it was opened under.
///
/// # Errors
///
/// Returns [`OfflineRestoreError::DatabaseInUse`], naming `database`, if one
/// does.
fn check_not_open_here(
    open: &[DirId],
    id: DirId,
    database: &Path,
) -> Result<(), OfflineRestoreError> {
    if open.contains(&id) {
        return Err(OfflineRestoreError::DatabaseInUse {
            database: database.to_path_buf(),
            source: None,
        });
    }
    Ok(())
}

/// Moves the original database back from `replaced` to `database`.
///
/// The move fails rather than overwrite a database another process has
/// created at `database` meanwhile.
///
/// # Errors
///
/// Returns [`OfflineRestoreError::ReplaceIncomplete`] if the move fails.
fn put_back(database: &Path, replaced: &Path) -> Result<(), OfflineRestoreError> {
    std::fs::rename(replaced, database).map_err(|source| OfflineRestoreError::ReplaceIncomplete {
        database: database.to_path_buf(),
        original: replaced.to_path_buf(),
        source,
    })
}

/// Takes and releases the RocksDB lock of the database at `path`.
///
/// RocksDB offers no way to take its lock without an open attempt, so this
/// opens the database with `error_if_exists` set and `create_if_missing`
/// cleared. RocksDB takes the lock before it reads anything, and then fails
/// on one of those two options before it writes anything, releasing the lock
/// again. Its info log goes to `log_dir` rather than into the database.
///
/// A lock held by this process is recognized only at the path it was taken
/// under, while one held by another process is recognized wherever the
/// database has since been moved.
///
/// # Errors
///
/// Returns [`OfflineRestoreError::DatabaseInUse`] if the lock is held, or
/// [`OfflineRestoreError::LockCheck`] if the attempt fails in any other way;
/// both name `database`.
fn check_not_in_use(
    database: &Path,
    path: &Path,
    log_dir: &Path,
) -> Result<(), OfflineRestoreError> {
    let mut opts = rocksdb::Options::default();
    opts.create_if_missing(false);
    opts.set_error_if_exists(true);
    opts.set_db_log_dir(log_dir);

    // Success is unreachable with the options above, but the lock was free.
    let Err(source) = rocksdb::DB::open(&opts, path) else {
        return Ok(());
    };
    if is_lock_conflict(&source) {
        return Err(OfflineRestoreError::DatabaseInUse {
            database: database.to_path_buf(),
            source: Some(source),
        });
    }
    if passed_lock(&source) {
        return Ok(());
    }
    Err(OfflineRestoreError::LockCheck {
        database: database.to_path_buf(),
        source,
    })
}

/// Returns whether `error` is RocksDB reporting that its lock is held.
///
/// `PosixFileSystem::LockFile` reports a lock held by another process as
/// "While lock file", and one held by this process as "lock hold by current
/// process".
fn is_lock_conflict(error: &rocksdb::Error) -> bool {
    let message: &str = error.as_ref();
    error.kind() == rocksdb::ErrorKind::IOError
        && (message.contains("While lock file") || message.contains("lock hold by current process"))
}

/// Returns whether `error` is one an open attempt reports only after taking
/// the lock, which the options in [`check_not_in_use`] make it fail with.
fn passed_lock(error: &rocksdb::Error) -> bool {
    let message: &str = error.as_ref();
    error.kind() == rocksdb::ErrorKind::InvalidArgument
        && (message.contains("error_if_exists is true")
            || message.contains("create_if_missing is false"))
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeSet,
        ffi::OsString,
        io::{BufRead, BufReader, Read, Write},
        net::{IpAddr, Ipv4Addr},
        path::Path,
        process::{Child, ChildStdout, Command, Stdio},
        sync::{Arc, RwLock},
    };

    use review_protocol::types::{
        Detail, DetectionEvent, DetectionModel, DetectionScenario, EngineExclusionReport,
        EventCategory, ExcludedCount, RawEventBody, RawEventKind, ScenarioState, ScenarioStatus,
        ScenarioStatusReport, SignatureSource, SignatureStatusReport, Target, TruncatedCount,
        TruncationKey, TruncationOrigin,
        node::{BackupData, BackupKind},
        raw_event,
    };

    use super::{
        OfflineRestoreError, RestoreRefusal, create, list, restore, restore_states_offline,
    };
    use crate::test::acquire_db_permit;
    use crate::{
        Agent, AgentKind, AgentStatus, AlertCondition, AlertKind, AlertLevel, AlertPause,
        AlertThreshold, AlertThresholds, AlertValue, ChannelFields, ChannelMember, ChannelSegment,
        CustomerDataDeletionJob, CustomerDataDeletionService, CustomerDataDeletionServiceResult,
        CustomerDataDeletionStatus, DEFAULT_STATES, DataStoreMinute, DetectionEventStamp,
        HostAlertThresholds, HostNetworkGroup, Lifecycle, MetricMinuteValues, ModelInstance,
        NewAlert, Node, NodeProfile, OwnedNetwork, OwnedNetworkSet, PacketHold, PolledMinute,
        SensorCustomerParts, Store,
        event::NetworkType,
        migration::DATABASE_FORMAT_VERSION,
        tables::{
            CONFIG_REVISIONS, DAI_ACCOUNT_ALIASES, DAI_ACCOUNT_BARE_NAMES, DAI_ACCOUNT_EVIDENCE,
            DAI_ACCOUNT_NAMES, DAI_ACCOUNTS, DAI_CLASSIFICATION_PACK_ARCHIVES,
            DAI_CLASSIFICATION_PACKS, DAI_CLASSIFICATION_RECOMPUTE, DAI_LOGONS,
            DAI_NETBIOS_PENDING, DAI_NETBIOS_REALMS, ENGINE_EXCLUSION_REPORTS,
            INDICATOR_LIST_ARCHIVES, INDICATOR_LIST_DEFINITIONS, INDICATOR_LIST_MANUAL_REVISIONS,
            INDICATOR_LIST_SETS, INDICATOR_LIST_VERSIONS, INDICATOR_LISTS, INDICATOR_PUSH_REVISION,
            MAP_NAMES, SENTA_ENDPOINT_IP_HISTORY, SENTA_ENDPOINT_SHELL_CLOSE_STATEMENTS,
            SENTA_ENDPOINTS, SIGNATURE_CONVERSION_ATTEMPTS, SIGNATURE_PUSH_REVISION,
            SIGNATURE_RULE_OVERRIDES, SIGNATURE_RULE_SETS, SIGNATURE_SOURCE_ARCHIVES,
            SIGNATURE_SOURCE_VERSIONS, SIGNATURE_SOURCES, SIGNATURE_STATUS,
            SIGNATURE_TRUNCATION_SUMS, TIME_SERIES_GENERATION_POLICY, open_rocksdb_backup_engine,
        },
    };

    // Channels stop the worker at exact phases; timeouts diagnose a lock regression.
    fn paused_backup(
        store: Arc<RwLock<Store>>,
        point: super::output::hook::Point,
    ) -> (
        std::thread::JoinHandle<()>,
        std::sync::mpsc::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (reached, ready) = std::sync::mpsc::channel();
        let (resume, go) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            super::output::hook::set(move |p| {
                if p == point {
                    reached.send(()).unwrap();
                    go.recv_timeout(std::time::Duration::from_secs(30)).unwrap();
                }
            });
            create(&store, true, 1).unwrap();
            super::output::hook::clear();
        });
        (worker, ready, resume)
    }

    #[test]
    fn backup_releases_store_at_both_phases() {
        let _permit = acquire_db_permit();
        for point in [
            super::output::hook::Point::BackupDetached,
            super::output::hook::Point::BackupCopied,
        ] {
            let data = tempfile::tempdir().unwrap();
            let backups = tempfile::tempdir().unwrap();
            let store = open_current_store(data.path(), backups.path());
            let (worker, ready, resume) = paused_backup(Arc::clone(&store), point);
            ready
                .recv_timeout(std::time::Duration::from_secs(10))
                .unwrap();
            std::thread::scope(|scope| {
                let writer = scope.spawn(|| drop(store.write().unwrap()));
                writer.join().unwrap();
                scope.spawn(|| put_event(&store)).join().unwrap();
                scope.spawn(|| live_event_count(&store)).join().unwrap();
            });
            let ids: Vec<_> = list(&store).unwrap().into_iter().map(|b| b.id).collect();
            assert_eq!(
                ids,
                if point == super::output::hook::Point::BackupCopied {
                    vec![1]
                } else {
                    vec![]
                }
            );
            resume.send(()).unwrap();
            worker.join().unwrap();
        }
    }

    #[test]
    fn concurrent_creates_serialize() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backups = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backups.path());
        std::thread::scope(|scope| {
            let first = scope.spawn(|| create(&store, true, 2));
            let second = scope.spawn(|| create(&store, false, 2));
            first.join().unwrap().unwrap();
            second.join().unwrap().unwrap();
        });
        assert_eq!(list(&store).unwrap().len(), 2);
        for id in [1, 2] {
            restore(&store, Some(id)).unwrap();
            put_event(&store);
        }
    }

    #[test]
    fn restore_and_direct_operations_wait_for_backup_handles() {
        let _permit = acquire_db_permit();
        for action in 0..4 {
            let data = tempfile::tempdir().unwrap();
            let backups = tempfile::tempdir().unwrap();
            let store = open_current_store(data.path(), backups.path());
            create(&store, true, 1).unwrap();
            let (worker, ready, resume) =
                paused_backup(Arc::clone(&store), super::output::hook::Point::BackupCopied);
            ready
                .recv_timeout(std::time::Duration::from_secs(10))
                .unwrap();
            let (entered, waiting) = std::sync::mpsc::channel();
            let other = Arc::clone(&store);
            let operation = std::thread::spawn(move || {
                if action == 0 {
                    entered.send(()).unwrap();
                    restore(&other, None).unwrap();
                } else {
                    let mut guard = other.write().unwrap();
                    entered.send(()).unwrap();
                    match action {
                        1 => guard.restore_from_backup(2),
                        2 => guard.restore_from_latest_backup(),
                        _ => guard.purge_old_backups(1),
                    }
                    .unwrap();
                }
            });
            waiting
                .recv_timeout(std::time::Duration::from_secs(10))
                .unwrap();
            if action == 0 {
                drop(store.write().unwrap());
            }
            resume.send(()).unwrap();
            worker.join().unwrap();
            operation.join().unwrap();
            put_event(&store);
            assert_eq!(live_event_count(&store), 1);
        }
    }

    #[test]
    fn direct_restore_selects_a_backup_only_after_retention_finishes() {
        let _permit = acquire_db_permit();
        for by_id in [false, true] {
            let data = tempfile::tempdir().unwrap();
            let backups = tempfile::tempdir().unwrap();
            let store = open_current_store(data.path(), backups.path());
            create(&store, true, 1).unwrap();
            put_event(&store);
            let (worker, ready, resume) = paused_backup(
                Arc::clone(&store),
                super::output::hook::Point::BackupDetached,
            );
            ready
                .recv_timeout(std::time::Duration::from_secs(10))
                .unwrap();
            let (entered, waiting) = std::sync::mpsc::channel();
            let other = Arc::clone(&store);
            let direct = std::thread::spawn(move || {
                let mut guard = other.write().unwrap();
                entered.send(()).unwrap();
                if by_id {
                    // Backup 1 exists now but the pending create will purge it.
                    let error = guard.restore_from_backup(1).unwrap_err();
                    assert!(matches!(
                        error.downcast_ref(),
                        Some(RestoreRefusal::BackupNotFound { id: 1 })
                    ));
                } else {
                    guard.restore_from_latest_backup().unwrap();
                }
            });
            waiting
                .recv_timeout(std::time::Duration::from_secs(10))
                .unwrap();
            resume.send(()).unwrap();
            worker.join().unwrap();
            direct.join().unwrap();
            assert_eq!(live_event_count(&store), 1);
            put_event(&store);
            assert_eq!(live_event_count(&store), 2);
        }
    }

    #[test]
    fn direct_operations_do_not_wait_for_a_create_waiting_to_detach() {
        let _permit = acquire_db_permit();
        for action in 0..4 {
            let data = tempfile::tempdir().unwrap();
            let backups = tempfile::tempdir().unwrap();
            let store = open_current_store(data.path(), backups.path());
            put_event(&store);
            create(&store, true, 2).unwrap();
            let (worker, ready, resume) = paused_backup(
                Arc::clone(&store),
                super::output::hook::Point::BackupSerialized,
            );
            ready
                .recv_timeout(std::time::Duration::from_secs(10))
                .unwrap();
            // A create may own the operation mutex before obtaining its handle.
            // Direct operations already own the store and must not wait for it.
            let (finished, done) = std::sync::mpsc::channel();
            let other = Arc::clone(&store);
            let direct = std::thread::spawn(move || {
                let mut guard = other.write().unwrap();
                resume.send(()).unwrap();
                match action {
                    0 => guard.restore_from_backup(1),
                    1 => guard.restore_from_latest_backup(),
                    2 => guard.purge_old_backups(1),
                    _ => guard.backup(true, 2),
                }
                .unwrap();
                finished.send(()).unwrap();
            });
            // Reopening all column families can take longer under suite-wide I/O load.
            done.recv_timeout(std::time::Duration::from_secs(60))
                .unwrap();
            direct.join().unwrap();
            worker.join().unwrap();
            restore(&store, None).unwrap();
            assert_eq!(live_event_count(&store), 1);
        }
    }

    #[test]
    fn live_backup_preserves_whole_transactions() {
        let _permit = acquire_db_permit();
        for flush in [false, true] {
            let data = tempfile::tempdir().unwrap();
            let backups = tempfile::tempdir().unwrap();
            let store = open_current_store(data.path(), backups.path());
            let write_pair = |n: u64| {
                let guard = store.read().unwrap();
                let db = guard.states.db();
                let txn = db.transaction();
                txn.put(b"left", n.to_be_bytes()).unwrap();
                txn.put(b"right", n.to_be_bytes()).unwrap();
                txn.commit().unwrap();
            };
            write_pair(0);
            store
                .read()
                .unwrap()
                .states
                .db()
                .put(b"before", b"committed before backup")
                .unwrap();
            let (committed, ready) = std::sync::mpsc::channel();
            let running = std::sync::atomic::AtomicBool::new(true);
            std::thread::scope(|scope| {
                let writer = scope.spawn(|| {
                    let mut n = 1;
                    while running.load(std::sync::atomic::Ordering::Relaxed) {
                        write_pair(n);
                        if n == 1 {
                            committed.send(()).unwrap();
                        }
                        n += 1;
                    }
                });
                ready
                    .recv_timeout(std::time::Duration::from_secs(10))
                    .unwrap();
                create(&store, flush, 1).unwrap();
                running.store(false, std::sync::atomic::Ordering::Relaxed);
                writer.join().unwrap();
            });
            restore(&store, None).unwrap();
            let guard = store.read().unwrap();
            let db = guard.states.db();
            assert_eq!(
                db.get(b"before").unwrap().as_deref(),
                Some(b"committed before backup".as_slice())
            );
            let left = db.get(b"left").unwrap().unwrap();
            assert!(left.as_slice() >= 1_u64.to_be_bytes().as_slice());
            assert_eq!(Some(left), db.get(b"right").unwrap());
        }
    }

    #[test]
    fn listing_during_copy_and_purge_and_export_during_purge() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backups = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backups.path());
        let export = store.read().unwrap().states.detach().unwrap();
        let running = std::sync::atomic::AtomicBool::new(true);
        std::thread::scope(|scope| {
            let copies = scope.spawn(|| {
                for _ in 0..10 {
                    put_event(&store);
                    create(&store, true, 1).unwrap();
                }
                running.store(false, std::sync::atomic::Ordering::Relaxed);
            });
            while running.load(std::sync::atomic::Ordering::Relaxed) {
                let infos = list(&store).unwrap();
                assert!(infos.iter().all(|info| info.size > 0));
            }
            copies.join().unwrap();
        });
        store.write().unwrap().purge_old_backups(1).unwrap();
        assert!(!export.is_interrupted());
        drop(export);
        restore(&store, None).unwrap();
        assert_eq!(live_event_count(&store), 10);
    }

    #[test]
    fn listing_waits_for_purge_without_holding_the_store() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backups = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backups.path());
        let locks = Arc::clone(&store.read().unwrap().states.backups);
        std::thread::scope(|scope| {
            let directory = locks.directory.write().unwrap();
            let (reached, ready) = std::sync::mpsc::channel();
            let other = Arc::clone(&store);
            let worker = scope.spawn(move || {
                super::output::hook::set(move |point| {
                    if point == super::output::hook::Point::ListingDetached {
                        reached.send(()).unwrap();
                    }
                });
                let result = list(&other);
                super::output::hook::clear();
                result.unwrap()
            });
            ready
                .recv_timeout(std::time::Duration::from_secs(10))
                .unwrap();
            drop(store.try_write().unwrap());
            put_event(&store);
            assert_eq!(live_event_count(&store), 1);
            drop(directory);
            assert!(worker.join().unwrap().is_empty());
        });
    }

    #[test]
    fn failed_copy_keeps_existing_backups() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backups = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backups.path());
        put_event(&store);
        create(&store, true, 1).unwrap();
        // Prevent the next private directory from being created.
        let private = backups.path().join(DEFAULT_STATES).join("private");
        std::fs::write(private.join("2"), b"obstacle").unwrap();
        assert!(create(&store, true, 1).is_err());
        assert_eq!(
            list(&store)
                .unwrap()
                .iter()
                .map(|i| i.id)
                .collect::<Vec<_>>(),
            [1]
        );
        restore(&store, Some(1)).unwrap();
        assert_eq!(live_event_count(&store), 1);
    }

    #[test]
    fn failed_purge_leaves_database_open() {
        use std::os::unix::fs::PermissionsExt;

        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backups = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backups.path());
        create(&store, true, 2).unwrap();
        // Metadata stays readable but its directory cannot be changed.
        let meta = backups.path().join(DEFAULT_STATES).join("meta");
        super::output::hook::set({
            let meta = meta.clone();
            move |point| {
                if point == super::output::hook::Point::BackupCopied {
                    std::fs::set_permissions(&meta, std::fs::Permissions::from_mode(0o555))
                        .unwrap();
                }
            }
        });
        create(&store, true, 1).unwrap();
        super::output::hook::clear();
        assert_eq!(list(&store).unwrap().len(), 2);
        assert!(store.write().unwrap().purge_old_backups(1).is_err());
        std::fs::set_permissions(meta, std::fs::Permissions::from_mode(0o755)).unwrap();
        put_event(&store);
        assert_eq!(live_event_count(&store), 1);
        restore(&store, Some(2)).unwrap();
    }

    /// Run explicitly on the host; uses at most about 18 `GiB` including backups.
    #[test]
    #[ignore = "manual large-store latency measurement"]
    fn measure_backup_lock_latency() {
        use std::{
            sync::atomic::{AtomicBool, Ordering},
            time::{Duration, Instant},
        };
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backups = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backups.path());
        {
            let guard = store.read().unwrap();
            let db = guard.states.db();
            let mut value = vec![0; 1024 * 1024];
            for n in 0_u64..8192 {
                rand::fill(value.as_mut_slice());
                db.put(n.to_be_bytes(), &value).unwrap();
                if n % 64 == 63 {
                    db.flush().unwrap();
                }
                if n % 1024 == 1023 {
                    eprintln!("filled {} MiB", n + 1);
                }
            }
        }
        for old in [true, false] {
            let running = AtomicBool::new(true);
            std::thread::scope(|scope| {
                let reader = scope.spawn(|| {
                    let mut longest = Duration::ZERO;
                    while running.load(Ordering::Relaxed) {
                        let start = Instant::now();
                        let guard = store.read().unwrap();
                        guard.states.db().get(0_u64.to_be_bytes()).unwrap();
                        drop(guard);
                        longest = longest.max(start.elapsed());
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    longest
                });
                let writer = scope.spawn(|| {
                    let mut longest = Duration::ZERO;
                    while running.load(Ordering::Relaxed) {
                        let start = Instant::now();
                        let guard = store.read().unwrap();
                        guard.states.db().put(b"probe", b"value").unwrap();
                        drop(guard);
                        longest = longest.max(start.elapsed());
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    longest
                });
                let exclusive = scope.spawn(|| {
                    let mut longest = Duration::ZERO;
                    while running.load(Ordering::Relaxed) {
                        let start = Instant::now();
                        drop(store.write().unwrap());
                        longest = longest.max(start.elapsed());
                        std::thread::yield_now();
                    }
                    longest
                });
                let start = Instant::now();
                if old {
                    store.write().unwrap().backup(true, 1).unwrap();
                } else {
                    create(&store, true, 1).unwrap();
                }
                let elapsed = start.elapsed();
                running.store(false, Ordering::Relaxed);
                eprintln!(
                    "old={old}: backup={elapsed:?}, read={:?}, write={:?}, exclusive={:?}",
                    reader.join().unwrap(),
                    writer.join().unwrap(),
                    exclusive.join().unwrap()
                );
            });
            store.write().unwrap().purge_old_backups(0).unwrap();
        }
        drop(store);
        // Remove the large store explicitly as soon as measurement finishes.
        data.close().unwrap();
        backups.close().unwrap();
    }

    fn example_event() -> DetectionEvent {
        let time = jiff::Timestamp::now();
        DetectionEvent {
            time,
            sensor: Some("collector1".to_string()),
            detection_model: DetectionModel::DnsCovertChannel,
            raw_event_kind: RawEventKind::Dns,
            category: Some(EventCategory::CommandAndControl),
            target: Target::RawEvent {
                time,
                body: RawEventBody::Dns(raw_event::Dns {
                    orig_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    orig_port: 10000,
                    resp_addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
                    resp_port: 53,
                    proto: 17,
                    start_time: crate::test::utc_nanos(1970, 1, 1, 0, 1, 1),
                    duration: 0,
                    orig_pkts: 0,
                    resp_pkts: 0,
                    orig_l2_bytes: 0,
                    resp_l2_bytes: 0,
                    query: "foo.com".to_string(),
                    trans_id: 1,
                    rtt: 1,
                    qclass: 0,
                    qtype: 0,
                    rcode: 0,
                    aa_flag: false,
                    tc_flag: false,
                    rd_flag: false,
                    ra_flag: false,
                    ad_flag: false,
                    cd_flag: false,
                    answers: vec![raw_event::DnsResourceRecord {
                        name: "foo.com".to_string(),
                        rtype: 1,
                        class: 1,
                        ttl: 1,
                        data: raw_event::DnsRecordData::Address(IpAddr::V4(Ipv4Addr::new(
                            1, 1, 1, 1,
                        ))),
                    }],
                    authorities: Vec::new(),
                    additionals: Vec::new(),
                    edns: None,
                    origin: raw_event::CaptureOrigin::default(),
                }),
            },
            score: 0.8,
            detail: Detail::DnsCovertChannel,
            origin: None,
            site: None,
        }
    }

    fn example_stamp() -> DetectionEventStamp {
        DetectionEventStamp {
            engine_instance: ModelInstance {
                node_id: 1,
                agent_key: "semi-supervised".to_string(),
            },
            customer_id: 1,
            clustering_model_id: None,
            trained_at: None,
            installed_version: Some("1.0.0".to_string()),
            installed_commit: None,
            config_revision: Some(1),
            clustering_model_type: None,
        }
    }

    #[test]
    fn db_backup_list() {
        let _permit = acquire_db_permit();
        let db_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();

        let store = Arc::new(RwLock::new(
            Store::new(db_dir.path(), backup_dir.path(), None).unwrap(),
        ));

        {
            let store = store.read().expect("test holds no other locks");
            let db = store.events();
            assert!(db.iter_forward().next().is_none());
        }

        let event = example_event();

        // backing up 1
        {
            let mut store = store.write().expect("test holds no other locks");
            let db = store.events();
            db.put(&event, &example_stamp()).unwrap();
            let res = store.backup(true, 3);
            assert!(res.is_ok());
        }
        // backing up 2
        {
            let mut store = store.write().expect("test holds no other locks");
            let db = store.events();
            db.put(&event, &example_stamp()).unwrap();
            let res = store.backup(true, 3);
            assert!(res.is_ok());
        }

        // backing up 3
        {
            let mut store = store.write().expect("test holds no other locks");
            let db = store.events();
            db.put(&event, &example_stamp()).unwrap();
            let res = store.backup(true, 3);
            assert!(res.is_ok());
        }

        // get backup list
        let backup_list = list(&store).unwrap();
        assert_eq!(backup_list.len(), 3);
        assert_eq!(backup_list[0].id, 1);
        assert_eq!(backup_list[1].id, 2);
        assert_eq!(backup_list[2].id, 3);
    }

    /// Names the environment variable that points [`hold_states_db_lock`] at
    /// the database whose lock it holds.
    const LOCK_HOLDER_DB_ENV: &str = "REVIEW_DATABASE_TEST_LOCK_HOLDER_DB";
    /// The line [`hold_states_db_lock`] prints once it holds the lock.
    const LOCK_HELD_LINE: &str = "states-db-lock-held";
    /// The file each directory [`add_neighbors`] creates holds.
    const NEIGHBOR_FILE: &str = "keep";

    fn open_store(data_dir: &Path, backup_dir: &Path) -> Arc<RwLock<Store>> {
        Arc::new(RwLock::new(Store::new(data_dir, backup_dir, None).unwrap()))
    }

    fn put_event(store: &Arc<RwLock<Store>>) {
        let store = store.read().expect("test holds no other locks");
        store
            .events()
            .put(&example_event(), &example_stamp())
            .unwrap();
    }

    fn event_count(data_dir: &Path, backup_dir: &Path) -> usize {
        let store = Store::new(data_dir, backup_dir, None).unwrap();
        store.events().iter_forward().count()
    }

    fn dir_entries(dir: &Path) -> BTreeSet<OsString> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect()
    }

    /// Creates a store holding one event in backup 1 and two in backup 2,
    /// then writes a third event after both backups.
    fn store_with_two_backups(data_dir: &Path, backup_dir: &Path) {
        let store = open_store(data_dir, backup_dir);
        put_event(&store);
        create(&store, true, 3).unwrap();
        put_event(&store);
        create(&store, true, 3).unwrap();
        put_event(&store);
        let ids: Vec<u32> = list(&store).unwrap().iter().map(|b| b.id).collect();
        assert_eq!(ids, [1, 2]);
    }

    /// Creates, beside the database, directories an offline restore must not
    /// touch: one under the working-directory name this process tries first,
    /// and one under the name an earlier version of the probe used.
    fn add_neighbors(data_dir: &Path) -> Vec<std::path::PathBuf> {
        let neighbors = vec![
            data_dir.join(format!("{DEFAULT_STATES}.restore-{}-0", std::process::id())),
            data_dir.join(format!("{DEFAULT_STATES}.lock-probe")),
        ];
        for dir in &neighbors {
            std::fs::create_dir(dir).unwrap();
            std::fs::write(dir.join(NEIGHBOR_FILE), dir.as_os_str().as_encoded_bytes()).unwrap();
        }
        neighbors
    }

    fn assert_neighbors_kept(neighbors: &[std::path::PathBuf]) {
        for dir in neighbors {
            assert_eq!(dir_entries(dir), BTreeSet::from([NEIGHBOR_FILE.into()]));
            assert_eq!(
                std::fs::read(dir.join(NEIGHBOR_FILE)).unwrap(),
                dir.as_os_str().as_encoded_bytes()
            );
        }
    }

    /// A child test process holding the RocksDB lock of a database.
    ///
    /// RocksDB's file lock does not conflict with itself within one process,
    /// so a lock held elsewhere needs another process.
    struct LockHolder {
        child: Child,
        stdout: BufReader<ChildStdout>,
    }

    impl LockHolder {
        /// Starts a child process and waits until it holds the lock of
        /// `database`.
        fn start(database: &Path) -> Self {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "backup::tests::hold_states_db_lock",
                    "--ignored",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(LOCK_HOLDER_DB_ENV, database)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut stdout = BufReader::new(child.stdout.take().unwrap());
            let mut held = false;
            let mut line = String::new();
            while stdout.read_line(&mut line).unwrap() > 0 {
                if line.contains(LOCK_HELD_LINE) {
                    held = true;
                    break;
                }
                line.clear();
            }
            if !held {
                let status = child.wait().unwrap();
                panic!("the child process exited with {status} before taking the lock");
            }
            Self { child, stdout }
        }

        /// Makes the child release the lock and asserts it exits cleanly.
        fn stop(mut self) {
            drop(self.child.stdin.take());
            std::io::copy(&mut self.stdout, &mut std::io::sink()).unwrap();
            assert!(self.child.wait().unwrap().success());
        }
    }

    #[test]
    fn offline_restore_restores_the_requested_backup() {
        let _permit = acquire_db_permit();
        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        store_with_two_backups(data_dir.path(), backup_dir.path());
        assert_eq!(event_count(data_dir.path(), backup_dir.path()), 3);
        let neighbors = add_neighbors(data_dir.path());
        let before = dir_entries(data_dir.path());

        restore_states_offline(data_dir.path(), backup_dir.path(), 1).unwrap();

        assert_eq!(dir_entries(data_dir.path()), before);
        assert_neighbors_kept(&neighbors);
        assert_eq!(event_count(data_dir.path(), backup_dir.path()), 1);
    }

    #[cfg(unix)]
    #[test]
    fn offline_restore_keeps_the_database_permissions() {
        use std::os::unix::fs::PermissionsExt;

        const MODE: u32 = 0o700;

        let _permit = acquire_db_permit();
        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let database = data_dir.path().join(DEFAULT_STATES);
        store_with_two_backups(data_dir.path(), backup_dir.path());
        std::fs::set_permissions(&database, std::fs::Permissions::from_mode(MODE)).unwrap();

        restore_states_offline(data_dir.path(), backup_dir.path(), 1).unwrap();

        let mode = std::fs::metadata(&database).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, MODE);
    }

    #[test]
    fn offline_restore_replaces_a_newer_migrated_database() {
        const NEWER_VERSION: &str = "99.0.0";
        const FUTURE_CF: &str = "future_cf";

        let _permit = acquire_db_permit();
        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let database = data_dir.path().join(DEFAULT_STATES);
        store_with_two_backups(data_dir.path(), backup_dir.path());

        // Leave the database as a newer build would after migrating it: a
        // newer marker, a column family this build does not know, and keys
        // written after the backup.
        std::fs::write(data_dir.path().join("VERSION"), NEWER_VERSION).unwrap();
        {
            let mut opts = rocksdb::Options::default();
            opts.create_missing_column_families(true);
            let mut cfs = rocksdb::DB::list_cf(&opts, &database).unwrap();
            cfs.push(FUTURE_CF.to_string());
            let db = rocksdb::DB::open_cf(&opts, &database, &cfs).unwrap();
            let future = db.cf_handle(FUTURE_CF).unwrap();
            db.put_cf(future, b"future key", b"future value").unwrap();
            db.put(b"future default key", b"future value").unwrap();
        }
        assert!(Store::new(data_dir.path(), backup_dir.path(), None).is_err());

        restore_states_offline(data_dir.path(), backup_dir.path(), 1).unwrap();

        // The restore neither migrated nor stamped anything.
        assert_eq!(
            std::fs::read_to_string(data_dir.path().join("VERSION")).unwrap(),
            NEWER_VERSION
        );
        let cfs = rocksdb::DB::list_cf(&rocksdb::Options::default(), &database).unwrap();
        assert!(!cfs.iter().any(|cf| cf == FUTURE_CF));
        {
            let db = rocksdb::DB::open_cf_for_read_only(
                &rocksdb::Options::default(),
                &database,
                &cfs,
                false,
            )
            .unwrap();
            assert!(db.get(b"future default key").unwrap().is_none());
        }

        crate::write_version_markers(
            data_dir.path(),
            backup_dir.path(),
            crate::migration::DATABASE_FORMAT_VERSION,
        )
        .unwrap();
        assert_eq!(event_count(data_dir.path(), backup_dir.path()), 1);
    }

    #[test]
    fn offline_restore_recreates_a_missing_database() {
        let _permit = acquire_db_permit();
        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        store_with_two_backups(data_dir.path(), backup_dir.path());
        let before = dir_entries(data_dir.path());
        std::fs::remove_dir_all(data_dir.path().join(DEFAULT_STATES)).unwrap();

        restore_states_offline(data_dir.path(), backup_dir.path(), 2).unwrap();

        assert_eq!(dir_entries(data_dir.path()), before);
        assert_eq!(event_count(data_dir.path(), backup_dir.path()), 2);
    }

    #[test]
    fn offline_restore_refuses_a_missing_backup_id() {
        let _permit = acquire_db_permit();
        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let database = data_dir.path().join(DEFAULT_STATES);
        let backup = backup_dir.path().join(DEFAULT_STATES);
        store_with_two_backups(data_dir.path(), backup_dir.path());
        let data_before = dir_entries(data_dir.path());
        let database_before = dir_entries(&database);
        let backup_before = dir_entries(&backup);

        let err = restore_states_offline(data_dir.path(), backup_dir.path(), 3).unwrap_err();

        assert!(
            matches!(err, OfflineRestoreError::BackupNotFound { id: 3, .. }),
            "{err:?}"
        );
        assert_eq!(dir_entries(data_dir.path()), data_before);
        assert_eq!(dir_entries(&database), database_before);
        assert_eq!(dir_entries(&backup), backup_before);
        assert_eq!(event_count(data_dir.path(), backup_dir.path()), 3);
    }

    #[test]
    fn offline_restore_refuses_a_missing_backup_directory() {
        let _permit = acquire_db_permit();
        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();

        let err = restore_states_offline(data_dir.path(), backup_dir.path(), 1).unwrap_err();

        assert!(
            matches!(err, OfflineRestoreError::BackupNotFound { id: 1, .. }),
            "{err:?}"
        );
        assert!(dir_entries(backup_dir.path()).is_empty());
        assert!(dir_entries(data_dir.path()).is_empty());
    }

    #[test]
    fn offline_restore_refuses_a_database_open_in_this_process() {
        let _permit = acquire_db_permit();
        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let database = data_dir.path().join(DEFAULT_STATES);
        store_with_two_backups(data_dir.path(), backup_dir.path());
        let neighbors = add_neighbors(data_dir.path());

        {
            let _store = open_store(data_dir.path(), backup_dir.path());
            let data_before = dir_entries(data_dir.path());
            let database_before = dir_entries(&database);

            let err = restore_states_offline(data_dir.path(), backup_dir.path(), 1).unwrap_err();

            assert!(
                matches!(err, OfflineRestoreError::DatabaseInUse { .. }),
                "{err:?}"
            );
            assert_eq!(dir_entries(data_dir.path()), data_before);
            assert_eq!(dir_entries(&database), database_before);
            assert_neighbors_kept(&neighbors);
        }
        assert_eq!(event_count(data_dir.path(), backup_dir.path()), 3);
    }

    #[test]
    fn offline_restore_refuses_a_database_open_in_another_process() {
        let _permit = acquire_db_permit();
        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let database = data_dir.path().join(DEFAULT_STATES);
        store_with_two_backups(data_dir.path(), backup_dir.path());
        let neighbors = add_neighbors(data_dir.path());

        let holder = LockHolder::start(&database);
        let data_before = dir_entries(data_dir.path());
        let database_before = dir_entries(&database);

        let err = restore_states_offline(data_dir.path(), backup_dir.path(), 1).unwrap_err();

        assert!(
            matches!(err, OfflineRestoreError::DatabaseInUse { .. }),
            "{err:?}"
        );
        assert_eq!(dir_entries(data_dir.path()), data_before);
        assert_eq!(dir_entries(&database), database_before);
        assert_neighbors_kept(&neighbors);
        holder.stop();
        assert_eq!(event_count(data_dir.path(), backup_dir.path()), 3);
    }

    #[test]
    fn offline_restore_refuses_a_database_opened_just_before_the_swap() {
        let _permit = acquire_db_permit();
        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let database = data_dir.path().join(DEFAULT_STATES);
        store_with_two_backups(data_dir.path(), backup_dir.path());
        let neighbors = add_neighbors(data_dir.path());
        let data_before = dir_entries(data_dir.path());

        // Another process opens the database after every probe of it in
        // place has passed, with the backup already restored beside it.
        let mut holder = None;
        let mut database_before = BTreeSet::new();
        let err = super::restore_states_offline_with(
            data_dir.path(),
            backup_dir.path(),
            1,
            || {
                holder = Some(LockHolder::start(&database));
                database_before = dir_entries(&database);
            },
            || {},
        )
        .unwrap_err();

        assert!(
            matches!(err, OfflineRestoreError::DatabaseInUse { .. }),
            "{err:?}"
        );
        assert_eq!(dir_entries(data_dir.path()), data_before);
        assert_eq!(dir_entries(&database), database_before);
        assert_neighbors_kept(&neighbors);
        holder.expect("the swap was reached").stop();
        assert_eq!(event_count(data_dir.path(), backup_dir.path()), 3);
    }

    #[test]
    fn offline_restore_refuses_a_database_open_in_this_process_under_another_path() {
        let _permit = acquire_db_permit();
        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let links = tempfile::tempdir().unwrap();
        let database = data_dir.path().join(DEFAULT_STATES);
        store_with_two_backups(data_dir.path(), backup_dir.path());
        let neighbors = add_neighbors(data_dir.path());
        let link = links.path().join("data");
        std::os::unix::fs::symlink(data_dir.path(), &link).unwrap();

        let store = open_store(data_dir.path(), backup_dir.path());
        let data_before = dir_entries(data_dir.path());
        let database_before = dir_entries(&database);
        for alias in [data_dir.path().join("."), link] {
            let err = restore_states_offline(&alias, backup_dir.path(), 1).unwrap_err();

            assert!(
                matches!(err, OfflineRestoreError::DatabaseInUse { source: None, .. }),
                "{alias:?}: {err:?}"
            );
            assert_eq!(dir_entries(data_dir.path()), data_before);
            assert_eq!(dir_entries(&database), database_before);
            assert_neighbors_kept(&neighbors);
        }
        put_event(&store);
        drop(store);
        assert_eq!(event_count(data_dir.path(), backup_dir.path()), 4);
    }

    #[test]
    fn offline_restore_makes_a_store_opened_in_this_process_during_the_swap_wait() {
        let _permit = acquire_db_permit();
        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        store_with_two_backups(data_dir.path(), backup_dir.path());
        let neighbors = add_neighbors(data_dir.path());
        let data_before = dir_entries(data_dir.path());
        let alias = data_dir.path().join(".");

        // Another thread opens a store, through another path to the database,
        // after every probe of it in place has passed. The store must end up
        // with the restored database rather than the one being replaced.
        let events_seen = std::thread::scope(|scope| {
            let mut opener = None;
            super::restore_states_offline_with(
                data_dir.path(),
                backup_dir.path(),
                1,
                || {
                    opener = Some(scope.spawn(|| {
                        let store = open_store(&alias, backup_dir.path());
                        let count = store.read().unwrap().events().iter_forward().count();
                        put_event(&store);
                        count
                    }));
                },
                || {},
            )
            .unwrap();
            opener.expect("the swap was reached").join().unwrap()
        });

        assert_eq!(events_seen, 1);
        assert_eq!(dir_entries(data_dir.path()), data_before);
        assert_neighbors_kept(&neighbors);
        assert_eq!(event_count(data_dir.path(), backup_dir.path()), 2);
    }

    #[test]
    fn offline_restore_leaves_a_database_created_while_moved_aside() {
        let _permit = acquire_db_permit();
        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let database = data_dir.path().join(DEFAULT_STATES);
        store_with_two_backups(data_dir.path(), backup_dir.path());
        let neighbors = add_neighbors(data_dir.path());
        let original_before = dir_entries(&database);

        // Another process creates a new database at `states.db` after the
        // original has been moved aside and probed there, and before the
        // restored one is moved in.
        let mut holder = None;
        let mut created = BTreeSet::new();
        let err = super::restore_states_offline_with(
            data_dir.path(),
            backup_dir.path(),
            1,
            || {},
            || {
                assert!(!database.exists());
                holder = Some(LockHolder::start(&database));
                created = dir_entries(&database);
            },
        )
        .unwrap_err();

        let OfflineRestoreError::ReplaceIncomplete { original, .. } = err else {
            panic!("{err:?}");
        };
        assert_eq!(dir_entries(&original), original_before);
        assert_eq!(dir_entries(&database), created);
        assert_neighbors_kept(&neighbors);
        holder.expect("the move-in was reached").stop();

        // The original is intact where the error says it is.
        std::fs::remove_dir_all(&database).unwrap();
        std::fs::rename(&original, &database).unwrap();
        assert_eq!(event_count(data_dir.path(), backup_dir.path()), 3);
    }

    /// Holds the lock of the database named by [`LOCK_HOLDER_DB_ENV`] until
    /// stdin closes, creating the database if it is missing.
    ///
    /// This runs only as the child process of [`LockHolder::start`].
    #[test]
    #[ignore = "run as a child process by LockHolder::start"]
    fn hold_states_db_lock() {
        let Some(database) = std::env::var_os(LOCK_HOLDER_DB_ENV) else {
            return;
        };
        let mut opts = rocksdb::Options::default();
        opts.create_if_missing(true);
        let cfs = rocksdb::DB::list_cf(&opts, &database).unwrap_or_default();
        let _db = rocksdb::DB::open_cf(&opts, &database, cfs).unwrap();
        let mut stdout = std::io::stdout();
        writeln!(stdout, "{LOCK_HELD_LINE}").unwrap();
        stdout.flush().unwrap();
        std::io::stdin().read_to_end(&mut Vec::new()).unwrap();
    }

    /// What a refused online restore must leave as it was.
    #[derive(Debug, PartialEq)]
    struct RestoreState {
        backup_ids: Vec<u32>,
        families: BTreeSet<String>,
        data_version: Vec<u8>,
        backup_version: Vec<u8>,
    }

    impl RestoreState {
        fn read(store: &Arc<RwLock<Store>>, data_dir: &Path, backup_dir: &Path) -> Self {
            let families =
                rocksdb::DB::list_cf(&rocksdb::Options::default(), data_dir.join(DEFAULT_STATES))
                    .unwrap();
            Self {
                backup_ids: list(store).unwrap().iter().map(|b| b.id).collect(),
                families: families.into_iter().collect(),
                data_version: std::fs::read(data_dir.join("VERSION")).unwrap(),
                backup_version: std::fs::read(backup_dir.join("VERSION")).unwrap(),
            }
        }
    }

    /// Writes both `VERSION` markers at the current format and opens a store
    /// on them.
    fn open_current_store(data_dir: &Path, backup_dir: &Path) -> Arc<RwLock<Store>> {
        crate::write_version_markers(data_dir, backup_dir, DATABASE_FORMAT_VERSION).unwrap();
        open_store(data_dir, backup_dir)
    }

    fn live_event_count(store: &Arc<RwLock<Store>>) -> usize {
        let store = store.read().expect("test holds no other locks");
        store.events().iter_forward().count()
    }

    /// Asserts that a refused online restore left `store` open and serving,
    /// and everything in `before` unchanged.
    fn assert_still_open(
        store: &Arc<RwLock<Store>>,
        data_dir: &Path,
        backup_dir: &Path,
        before: &RestoreState,
    ) {
        let count = live_event_count(store);
        put_event(store);
        assert_eq!(live_event_count(store), count + 1);
        assert_eq!(&RestoreState::read(store, data_dir, backup_dir), before);
    }

    /// Adds to the backup engine in `backup_dir` a backup of a plain database
    /// holding exactly `families`.
    fn add_backup_with_families(backup_dir: &Path, families: &[&str]) {
        let source = tempfile::tempdir().unwrap();
        let mut opts = rocksdb::Options::default();
        opts.create_if_missing(true);
        opts.create_missing_column_families(true);
        let db = rocksdb::DB::open_cf(&opts, source.path(), families).unwrap();
        db.put(b"key", b"value").unwrap();
        let mut engine = open_rocksdb_backup_engine(&backup_dir.join(DEFAULT_STATES)).unwrap();
        engine.create_new_backup_flush(&db, true).unwrap();
    }

    /// The area that held the policies of the Time Series Generator before
    /// they became time series generation policies. No build of this one
    /// opens a store or restores a backup that has it.
    const RETIRED_POLICY_AREA: &str = "sampling policy";

    /// The column families every backup of an older format lacks, quoted and
    /// in the order the refusal lists them.
    const MISSING_FROM_OLDER: &str = "\"alert events\", \"alert indexes\", \"alert pauses\", \"alert setting revisions\", \"alert thresholds\", \"alerts\", \
                                      \"channels\", \"config revision history\", \"config revisions\", \
                                      \"customer data deletion jobs\", \"customer network changes\", \
                                      \"dai account aliases\", \
                                      \"dai account bare names\", \"dai account bindings\", \"dai account changes\", \"dai account devices\", \"dai account evidence\", \
                                      \"dai account names\", \"dai account sessions\", \"dai account sids\", \"dai accounts\", \
                                      \"dai active answers\", \"dai active query daily\", \
                                      \"dai active query ips\", \"dai active query range guard\", \
                                      \"dai active query settings\", \"dai active query sites\", \
                                      \"dai arp creations\", \"dai arp ips\", \"dai arp macs\", \
                                      \"dai bindings\", \
                                      \"dai change feed\", \"dai change feed heads\", \
                                      \"dai check account matches\", \"dai check matches\", \"dai check settings\", \"dai check state\", \
                                      \"dai classification pack archives\", \
                                      \"dai classification packs\", \
                                      \"dai classification recompute\", \"dai conflicts\", \
                                      \"dai counters\", \"dai coverage daily\", \
                                      \"dai coverage state\", \"dai cursors\", \
                                      \"dai customer settings\", \"dai customer sites\", \"dai cut slot notices\", \"dai cut slots\", \"dai device accounts\", \"dai device aliases\", \
                                      \"dai device attributes\", \"dai device bindings\", \"dai device changes\", \
                                      \"dai device classification\", \
                                      \"dai device identifiers\", \"dai devices\", \"dai dhcp fingerprints\", \
                                      \"dai domains\", \"dai duid devices\", \"dai duid sightings\", \"dai duplicate candidates\", \
                                      \"dai earliest pending\", \"dai endpoint addresses\", \"dai endpoint hardware\", \"dai endpoint reports\", \"dai endpoints\", \"dai evidence\", \
                                      \"dai fingerprint labels\", \"dai fixed ip ends\", \"dai fixed ips\", \"dai host evidence\", \"dai host gaps\", \"dai host macs\", \"dai host observations\", \"dai host port alerts\", \"dai host ranges\", \"dai host snapshot parts\", \"dai host snapshots\", \"dai host state\", \"dai host status\", \"dai ip activity\", \"dai ip os families\", \"dai ip sent\", \"dai ip state\", \"dai late dhcpv6 replies\", \
                                      \"dai logon sessions\", \"dai logons\", \"dai merge blocks\", \"dai merge queue\", \"dai meta\", \"dai ndp exclusions\", \"dai ndp macs\", \"dai netbios pending\", \
                                      \"dai netbios realms\", \"dai network sites\", \"dai observation summaries\", \
                                      \"dai observations\", \"dai pending\", \"dai privileged baselines\", \"dai privileged members\", \"dai radius sessions\", \
                                      \"dai range blocks\", \"dai range days\", \
                                      \"dai range ignores\", \"dai range subnets\", \
                                      \"dai record gaps\", \"dai relay sites\", \"dai resolver points\", \
                                      \"dai send parts\", \
                                      \"dai sensor departures\", \"dai sensor gaps\", \
                                      \"dai sensor kind receipts\", \"dai sensor site history\", \
                                      \"dai sensor state\", \"dai services\", \
                                      \"dai shared ip candidates\", \"dai shared ip history\", \"dai shared ips\", \
                                      \"dai site policy guard\", \
                                      \"dai slot sends\", \"dai software products\", \"dai software strings\", \
                                      \"dai unknown fingerprint devices\", \"dai unknown fingerprints\", \"dai unknown site addresses\", \"detection event arrival\", \"detection scenarios\", \
                                      \"endpoint pack bytes\", \"endpoint pack guard\", \"endpoint pack markers\", \"endpoint packs\", \"endpoint target revision\", \"engine exclusion reports\", \"excluded periods\", \
                                      \"format 0.63\", \"host components\", \"indicator list archives\", \
                                      \"indicator list definitions\", \"indicator list manual revisions\", \
                                      \"indicator list sets\", \"indicator list versions\", \
                                      \"indicator lists\", \"indicator push revision\", \
                                      \"metric hours\", \"metric last stored\", \"metric marked hours\", \
                                      \"metric messages\", \"metric minutes\", \"model samples\", \
                                      \"packet_holds\", \"rule outlines digest\", \"scenario status\", \"sensor_customers\", \
                                      \"senta active list\", \
                                      \"senta document results\", \
                                      \"senta endpoint address roots\", \
                                      \"senta endpoint commands\", \
                                      \"senta endpoint current documents\", \
                                      \"senta endpoint customers\", \
                                      \"senta endpoint enrollment attempts\", \
                                      \"senta endpoint events\", \"senta endpoint installs\", \
                                      \"senta endpoint ip history\", \
                                      \"senta endpoint keyset documents\", \
                                      \"senta endpoint recovery key documents\", \
                                      \"senta endpoint shell close statements\", \
                                      \"senta endpoints\", \"senta giganto entries\", \
                                      \"senta giganto last received\", \"senta giganto losses\", \
                                      \"senta status reports\", \"senta unenroll requests\", \
                                      \"signature conversion attempts\", \
                                      \"signature endpoint results\", \
                                      \"signature push revision\", \
                                      \"signature rule overrides\", \"signature rule sets\", \
                                      \"signature source archives\", \
                                      \"signature source versions\", \"signature sources\", \
                                      \"signature status\", \"signature truncation sums\", \
                                      \"time series generation policy\", \"training filter reports\", \
                                      \"unregistered hosts\", \"watched channels\"";

    const OBSERVED_FAMILIES: [&str; 2] = ["dai device attributes", "dai dhcp fingerprints"];

    /// The families of the device classification packs and of the devices
    /// classified with them, which every backup of the `0.90.0` release and
    /// earlier lacks.
    const CLASSIFICATION_FAMILIES: [&str; 8] = [
        DAI_CLASSIFICATION_PACK_ARCHIVES,
        DAI_CLASSIFICATION_PACKS,
        DAI_CLASSIFICATION_RECOMPUTE,
        "dai device classification",
        "dai software products",
        "dai fingerprint labels",
        "dai unknown fingerprints",
        "dai unknown fingerprint devices",
    ];

    /// The families of the DAI accounts, which every backup of the `0.90.0`
    /// release and earlier lacks.
    const ACCOUNT_FAMILIES: [&str; 5] = [
        DAI_ACCOUNT_BARE_NAMES,
        DAI_ACCOUNT_EVIDENCE,
        DAI_ACCOUNT_NAMES,
        DAI_ACCOUNTS,
        DAI_LOGONS,
    ];

    /// The RADIUS session and account-product families absent from earlier backups.
    const RADIUS_FAMILIES: [&str; 3] = [
        "dai radius sessions",
        "dai account bindings",
        "dai device accounts",
    ];

    /// The families of `NetBIOS` learning, the `NetBIOS` realm table and the
    /// account aliases, which every backup of the `0.92.0` release and
    /// earlier lacks.
    const NETBIOS_FAMILIES: [&str; 3] =
        [DAI_ACCOUNT_ALIASES, DAI_NETBIOS_PENDING, DAI_NETBIOS_REALMS];

    /// The families of the O20 (ARP) binding state, which every backup of
    /// the `0.90.0` release and earlier lacks.
    const ARP_FAMILIES: [&str; 3] = ["dai arp creations", "dai arp ips", "dai arp macs"];
    const SHARED_IP_FAMILIES: [&str; 4] = [
        "dai ip os families",
        "dai shared ip candidates",
        "dai shared ip history",
        "dai shared ips",
    ];
    const CHANGE_FEED_FAMILIES: [&str; 2] = ["dai change feed", "dai change feed heads"];
    /// The devices each DAI account used, which every backup of the `0.97.0`
    /// release and earlier lacks.
    const ACCOUNT_DEVICE_FAMILY: &str = "dai account devices";
    const COVERAGE_FAMILIES: [&str; 2] = ["dai coverage daily", "dai coverage state"];
    /// The families of the DAI checks, which every backup of the `0.97.0`
    /// release and earlier lacks.
    const CHECK_FAMILIES: [&str; 3] =
        ["dai check matches", "dai check settings", "dai check state"];
    const DUPLICATE_FAMILY: &str = "dai duplicate candidates";
    /// The families of the DAI host evidence, which every backup of the
    /// `0.97.0` release and earlier lacks.
    const HOST_FAMILIES: [&str; 6] = [
        "dai host gaps",
        "dai host observations",
        "dai host snapshot parts",
        "dai host snapshots",
        "dai host state",
        "dai host status",
    ];
    /// The families of the sites of the addresses endpoints report, which
    /// every backup of the `0.98.0` release and earlier lacks.
    const ADDRESS_SITE_FAMILIES: [&str; 2] = ["dai network sites", "dai unknown site addresses"];
    /// The families that tie endpoints to DAI devices, which every backup of
    /// the `0.98.0` release and earlier lacks.
    const DAI_ENDPOINT_FAMILIES: [&str; 4] = [
        "dai endpoint addresses",
        "dai endpoint hardware",
        "dai endpoint reports",
        "dai endpoints",
    ];
    /// The families of the merges of DAI devices without an operator, which
    /// every backup of the `0.99.1` release and earlier lacks.
    const AUTO_MERGE_FAMILIES: [&str; 3] = ["dai host macs", "dai merge blocks", "dai merge queue"];
    /// The families of the logon sessions of endpoints, which every backup of the
    /// `0.99.1` release and earlier lacks.
    const LOGON_SESSION_FAMILIES: [&str; 2] = ["dai account sessions", "dai logon sessions"];

    /// The family of the binding evidence of endpoints, which every backup of the
    /// `0.99.1` release and earlier lacks.
    const HOST_EVIDENCE_FAMILY: &str = "dai host evidence";
    /// The families of the SIDs and domains that domain controllers tell of, which
    /// every backup of the `0.100.0` release and earlier lacks.
    const DOMAIN_FAMILIES: [&str; 2] = ["dai account sids", "dai domains"];
    /// The family of the unregistered addresses endpoints report, which every
    /// backup of the `0.101.0` release and earlier lacks.
    const HOST_RANGE_FAMILY: &str = "dai host ranges";
    /// The families of the members of privileged groups and the changes of accounts,
    /// which every backup of the `0.101.0` release and earlier lacks.
    const PRIVILEGED_FAMILIES: [&str; 3] = [
        "dai account changes",
        "dai privileged baselines",
        "dai privileged members",
    ];
    /// The families that link the DUIDs of `DHCPv6` clients to endpoints, which every
    /// backup of the `0.101.0` release and earlier lacks.
    const DUID_FAMILIES: [&str; 2] = ["dai duid devices", "dai late dhcpv6 replies"];
    /// The family of what the leases of a DUID showed, which every backup of the
    /// `0.106.0` release and earlier lacks.
    const DUID_SIGHTING_FAMILY: &str = "dai duid sightings";
    /// The families of the matches of members of privileged groups and of the newly
    /// opened ports, which every backup of the `0.101.0` release and earlier lacks.
    const ALERT_FAMILIES: [&str; 2] = ["dai check account matches", "dai host port alerts"];
    /// The family of the channels of each customer, which every backup of the
    /// `0.102.0` release and earlier lacks.
    const CHANNEL_FAMILY: &str = "channels";
    /// The family of the packet holds of each customer, which every backup of
    /// the `0.103.0` release and earlier lacks.
    const PACKET_HOLD_FAMILY: &str = "packet_holds";
    /// The families of the O37 (neighbor discovery) binding state, which every
    /// backup of the `0.104.0` release and earlier lacks.
    const NDP_FAMILIES: [&str; 2] = ["dai ndp exclusions", "dai ndp macs"];
    /// The families of the detection scenarios of each customer and of what the
    /// engines report about them, which every backup of the `0.107.0` release
    /// and earlier lacks.
    const SCENARIO_FAMILIES: [&str; 2] = ["detection scenarios", "scenario status"];
    /// The families of the metrics of sensors, hosts and Data Stores, which every
    /// backup of the `0.108.0` release and earlier lacks.
    const METRIC_FAMILIES: [&str; 5] = [
        "metric hours",
        "metric last stored",
        "metric marked hours",
        "metric messages",
        "metric minutes",
    ];
    /// The families of the alerts, their settings and what goes with them, which every
    /// backup of the `0.109.0` release and earlier lacks.
    const HEALTH_FAMILIES: [&str; 10] = [
        "alert events",
        "alert indexes",
        "alert pauses",
        "alert setting revisions",
        "alert thresholds",
        "alerts",
        "excluded periods",
        "host components",
        "unregistered hosts",
        "watched channels",
    ];
    /// The families of the sites of each customer and of their history, which
    /// every backup of the `0.103.0` release and earlier lacks.
    const SITE_FAMILIES: [&str; 2] = ["dai customer sites", "dai sensor site history"];
    /// The families that held them until then, in the order of
    /// [`SITE_FAMILIES`]. Their rows cannot be read any more.
    const RETIRED_SITE_FAMILIES: [&str; 2] = ["dai sites", "dai sensor sites"];
    /// The families of the counts engines report for each customer, which
    /// every backup of the `0.104.0` release and earlier lacks.
    const COUNT_FAMILIES: [&str; 2] = [ENGINE_EXCLUSION_REPORTS, SIGNATURE_TRUNCATION_SUMS];
    /// The families that held them until then, without a customer, in the
    /// order of [`COUNT_FAMILIES`]. Their rows cannot be read any more.
    const RETIRED_COUNT_FAMILIES: [&str; 2] =
        ["engine exclusion counts", "signature truncation daily"];
    /// The family of the evidence gaps of each customer, which every backup of
    /// the `0.105.0` release and earlier lacks.
    const SENSOR_GAP_FAMILY: &str = "dai sensor gaps";
    /// The family that held them until then, without a customer. Its rows cannot
    /// be read any more.
    const RETIRED_GAP_FAMILY: &str = "dai catchup gaps";
    /// The family of the last receipt of each sensor and kind, which every
    /// backup of the `0.106.0` release and earlier lacks.
    const KIND_RECEIPT_FAMILY: &str = "dai sensor kind receipts";
    /// The family that held them until then, without a customer. Its rows cannot
    /// be read any more.
    const RETIRED_KIND_STATE_FAMILY: &str = "dai sensor kind state";
    /// The family of the times in which customers had sensors they lost, which
    /// every backup of the `0.105.0` release and earlier lacks.
    const SENSOR_DEPARTURE_FAMILY: &str = "dai sensor departures";
    /// The families of the slots of which observations were left out, which every
    /// backup of the `0.107.0` release and earlier lacks.
    const CUT_SLOT_FAMILIES: [&str; 2] = ["dai cut slot notices", "dai cut slots"];
    /// The families of what tells how long a device was silent, which every backup of the
    /// `0.108.0` release and earlier lacks.
    const WATCHED_FAMILIES: [&str; 3] = ["dai fixed ip ends", "dai ip sent", "dai record gaps"];
    /// The family of the removed triage responses, which every backup of the
    /// `0.104.0` release and earlier has.
    const RETIRED_RESPONSE_FAMILY: &str = "triage response";
    /// The family of the customer data deletion jobs, which every backup of the
    /// `0.104.0` release and earlier lacks.
    const JOB_FAMILY: &str = "customer data deletion jobs";
    /// The family that held them until then, without the periods of the sensors.
    /// Its rows cannot be read any more.
    const RETIRED_JOB_FAMILY: &str = "customer deletion jobs";
    /// [`RETIRED_JOB_FAMILY`], [`RETIRED_GAP_FAMILY`],
    /// [`RETIRED_KIND_STATE_FAMILY`], [`RETIRED_SITE_FAMILIES`],
    /// [`RETIRED_COUNT_FAMILIES`] and [`RETIRED_RESPONSE_FAMILY`], quoted and in
    /// the order a refusal lists them.
    const UNEXPECTED_FAMILIES: &str = "\"customer deletion jobs\", \"dai catchup gaps\", \
                                       \"dai sensor kind state\", \
                                       \"dai sensor sites\", \"dai sites\", \
                                       \"engine exclusion counts\", \
                                       \"signature truncation daily\", \
                                       \"triage response\"";

    /// Returns the name the family `name` had up to the `0.103.0` release.
    fn name_until_0_103_0(name: &'static str) -> &'static str {
        SITE_FAMILIES
            .into_iter()
            .zip(RETIRED_SITE_FAMILIES)
            .chain(COUNT_FAMILIES.into_iter().zip(RETIRED_COUNT_FAMILIES))
            .chain([
                (JOB_FAMILY, RETIRED_JOB_FAMILY),
                (SENSOR_GAP_FAMILY, RETIRED_GAP_FAMILY),
                (KIND_RECEIPT_FAMILY, RETIRED_KIND_STATE_FAMILY),
            ])
            .find_map(|(current, retired)| (current == name).then_some(retired))
            .unwrap_or(name)
    }
    /// The family of the history of the customer of each sensor name, which every
    /// backup of the `0.103.0` release and earlier lacks.
    const SENSOR_CUSTOMER_FAMILY: &str = "sensor_customers";

    /// The family of the times at which the networks of each customer changed,
    /// which every backup of the `0.106.0` release and earlier lacks.
    const NETWORK_CHANGE_FAMILY: &str = "customer network changes";

    /// The family of the digest of the rule outlines in use, which every backup
    /// of the `0.116.0` release and earlier lacks.
    const RULE_OUTLINES_FAMILY: &str = "rule outlines digest";

    fn with_endpoint_families(missing: &str) -> String {
        let mut names: Vec<_> = missing.split(", ").map(str::to_owned).collect();
        names.push("\"model samples\"".to_string());
        names.extend(ARP_FAMILIES.map(|name| format!("\"{name}\"")));
        names.extend(ENDPOINT_PACK_FAMILIES.map(|name| format!("\"{name}\"")));
        names.extend(OBSERVED_FAMILIES.map(|name| format!("\"{name}\"")));
        names.extend(CLASSIFICATION_FAMILIES.map(|name| format!("\"{name}\"")));
        names.extend(ACCOUNT_FAMILIES.map(|name| format!("\"{name}\"")));
        names.extend(RADIUS_FAMILIES.map(|name| format!("\"{name}\"")));
        names.extend(NETBIOS_FAMILIES.map(|name| format!("\"{name}\"")));
        names.extend(SHARED_IP_FAMILIES.map(|name| format!("\"{name}\"")));
        names.extend(CHANGE_FEED_FAMILIES.map(|name| format!("\"{name}\"")));
        names.push(format!("\"{ACCOUNT_DEVICE_FAMILY}\""));
        names.extend(COVERAGE_FAMILIES.map(|name| format!("\"{name}\"")));
        names.extend(CHECK_FAMILIES.map(|name| format!("\"{name}\"")));
        names.push(format!("\"{DUPLICATE_FAMILY}\""));
        names.extend(HOST_FAMILIES.map(|name| format!("\"{name}\"")));
        names.extend(ADDRESS_SITE_FAMILIES.map(|name| format!("\"{name}\"")));
        names.extend(DAI_ENDPOINT_FAMILIES.map(|name| format!("\"{name}\"")));
        names.extend(AUTO_MERGE_FAMILIES.map(|name| format!("\"{name}\"")));
        names.extend(LOGON_SESSION_FAMILIES.map(|name| format!("\"{name}\"")));
        names.push(format!("\"{HOST_EVIDENCE_FAMILY}\""));
        names.extend(DOMAIN_FAMILIES.map(|name| format!("\"{name}\"")));
        names.push(format!("\"{HOST_RANGE_FAMILY}\""));
        names.extend(PRIVILEGED_FAMILIES.map(|name| format!("\"{name}\"")));
        names.extend(DUID_FAMILIES.map(|name| format!("\"{name}\"")));
        names.push(format!("\"{DUID_SIGHTING_FAMILY}\""));
        names.extend(ALERT_FAMILIES.map(|name| format!("\"{name}\"")));
        names.push(format!("\"{CHANNEL_FAMILY}\""));
        names.push(format!("\"{PACKET_HOLD_FAMILY}\""));
        names.extend(NDP_FAMILIES.map(|name| format!("\"{name}\"")));
        names.push(format!("\"{INDICATOR_LIST_MANUAL_REVISIONS}\""));
        names.extend(SCENARIO_FAMILIES.map(|name| format!("\"{name}\"")));
        names.extend(METRIC_FAMILIES.map(|name| format!("\"{name}\"")));
        names.push(format!("\"{SIGNATURE_CONVERSION_ATTEMPTS}\""));
        names.extend(HEALTH_FAMILIES.map(|name| format!("\"{name}\"")));
        names.extend(SITE_FAMILIES.map(|name| format!("\"{name}\"")));
        names.push(format!("\"{SENSOR_CUSTOMER_FAMILY}\""));
        names.push(format!("\"{SENSOR_GAP_FAMILY}\""));
        names.push(format!("\"{SENSOR_DEPARTURE_FAMILY}\""));
        names.extend(CUT_SLOT_FAMILIES.map(|name| format!("\"{name}\"")));
        names.extend(WATCHED_FAMILIES.map(|name| format!("\"{name}\"")));
        names.push(format!("\"{KIND_RECEIPT_FAMILY}\""));
        names.push(format!("\"{NETWORK_CHANGE_FAMILY}\""));
        names.push(format!("\"{RULE_OUTLINES_FAMILY}\""));
        names.extend(COUNT_FAMILIES.map(|name| format!("\"{name}\"")));
        names.push(format!("\"{JOB_FAMILY}\""));
        // As the names sort, not the quoted ones: one can start another.
        names.sort_unstable_by(|a, b| a.trim_matches('"').cmp(b.trim_matches('"')));
        names.join(", ")
    }

    /// The endpoint pack and conversion families absent from older releases.
    const ENDPOINT_PACK_FAMILIES: [&str; 6] = [
        "endpoint pack bytes",
        "endpoint pack guard",
        "endpoint pack markers",
        "endpoint packs",
        "endpoint target revision",
        "signature endpoint results",
    ];

    /// The column families the signature rule source storage added, which
    /// every backup of the `0.72.0` release lacks.
    const SIGNATURE_FAMILIES: [&str; 8] = [
        SIGNATURE_SOURCES,
        SIGNATURE_SOURCE_VERSIONS,
        SIGNATURE_SOURCE_ARCHIVES,
        SIGNATURE_RULE_SETS,
        SIGNATURE_RULE_OVERRIDES,
        SIGNATURE_PUSH_REVISION,
        SIGNATURE_STATUS,
        SIGNATURE_TRUNCATION_SUMS,
    ];

    /// The indicator list families, which every backup of the `0.81.0`
    /// release and earlier lacks.
    const INDICATOR_FAMILIES: [&str; 7] = [
        INDICATOR_LISTS,
        INDICATOR_LIST_MANUAL_REVISIONS,
        INDICATOR_LIST_DEFINITIONS,
        INDICATOR_LIST_VERSIONS,
        INDICATOR_LIST_ARCHIVES,
        INDICATOR_LIST_SETS,
        INDICATOR_PUSH_REVISION,
    ];

    /// The six active query families absent from the 0.73.0 release.
    const ACTIVE_QUERY_FAMILIES: [&str; 6] = [
        "dai active query settings",
        "dai active query sites",
        "dai active query range guard",
        "dai active query ips",
        "dai active answers",
        "dai active query daily",
    ];

    /// The current column families with the time series generation policy
    /// area replaced by [`RETIRED_POLICY_AREA`].
    fn families_with_the_retired_policy_area() -> Vec<&'static str> {
        MAP_NAMES
            .into_iter()
            .map(|name| {
                if name == TIME_SERIES_GENERATION_POLICY {
                    RETIRED_POLICY_AREA
                } else {
                    name
                }
            })
            .collect()
    }

    /// The current column families with [`COUNT_FAMILIES`] replaced by
    /// [`RETIRED_COUNT_FAMILIES`].
    fn families_with_the_retired_count_families() -> Vec<&'static str> {
        MAP_NAMES
            .into_iter()
            .map(|name| {
                if COUNT_FAMILIES.contains(&name) {
                    name_until_0_103_0(name)
                } else {
                    name
                }
            })
            .collect()
    }

    /// The current column families with [`JOB_FAMILY`] replaced by
    /// [`RETIRED_JOB_FAMILY`].
    fn families_with_the_retired_job_family() -> Vec<&'static str> {
        MAP_NAMES
            .into_iter()
            .map(|name| {
                if name == JOB_FAMILY {
                    RETIRED_JOB_FAMILY
                } else {
                    name
                }
            })
            .collect()
    }

    /// The 51 column families `MAP_NAMES` held in format 0.62, among them the
    /// `format 0.61` and `format 0.62` marker families, the `hosts` family
    /// and [`RETIRED_POLICY_AREA`]. They are spelled out because no constant
    /// names those any more.
    const FAMILIES_V0_62: [&str; 51] = [
        "Tor exit nodes",
        "agents",
        "batch_info",
        "category",
        "cluster",
        "column stats",
        "configs",
        "core components",
        "csv column extras",
        "customer deletion jobs",
        "customer networks",
        "detector id marks",
        "engine instances",
        "external services",
        "format 0.61",
        "format 0.62",
        "hosts",
        "instance allocations",
        "label database",
        "meta",
        "model indicators",
        "model runs",
        "models",
        "network lists",
        "networks",
        "nodes",
        "operation attempt latest",
        "operation attempts",
        "outliers",
        "port allocations",
        "port allocations by attempt",
        "port allocations by instance",
        "previous batch_info",
        "previous cluster",
        "previous column stats",
        "previous csv column extras",
        "previous outliers",
        "previous scores",
        "previous time series",
        "qualifiers",
        "sampling policy",
        "scores",
        "statuses",
        "system log collectors",
        "templates",
        "time series",
        "traffic filter rules",
        "training definitions",
        "triage response",
        "trusted DNS servers",
        "trusted user agents",
    ];

    /// The column families of a `0.62` database.
    fn families_v0_62() -> Vec<&'static str> {
        FAMILIES_V0_62.to_vec()
    }

    /// The column families of a `0.61` database: those of `0.62` without
    /// `format 0.62`.
    fn families_v0_61() -> Vec<&'static str> {
        families_v0_62()
            .into_iter()
            .filter(|name| *name != "format 0.62")
            .collect()
    }

    /// The column families of a `0.60` database: those of `0.62` without
    /// `format 0.61` and `format 0.62`.
    fn families_v0_60() -> Vec<&'static str> {
        families_v0_61()
            .into_iter()
            .filter(|name| *name != "format 0.61")
            .collect()
    }

    /// The column families of an older format, a `0.62` database, which the
    /// tests below take as the representative older backup.
    fn older_format_families() -> Vec<&'static str> {
        families_v0_62()
    }

    fn private_dir(backup_dir: &Path, id: u32) -> std::path::PathBuf {
        backup_dir
            .join(DEFAULT_STATES)
            .join("private")
            .join(id.to_string())
    }

    fn refuses_an_older_format_backup_by_id(
        restore_by_id: impl FnOnce(&Arc<RwLock<Store>>, u32) -> anyhow::Result<()>,
    ) {
        let _permit = acquire_db_permit();
        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = open_current_store(data_dir.path(), backup_dir.path());
        put_event(&store);
        add_backup_with_families(backup_dir.path(), &older_format_families());
        let before = RestoreState::read(&store, data_dir.path(), backup_dir.path());
        assert_eq!(before.backup_ids, [1]);
        let private_before = dir_entries(&private_dir(backup_dir.path(), 1));

        let err = restore_by_id(&store, 1).unwrap_err();

        assert_eq!(
            err.to_string(),
            format!(
                "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected \
                 column families [\"{RETIRED_JOB_FAMILY}\", \"format 0.61\", \"format 0.62\", \"hosts\", \
                 \"{RETIRED_POLICY_AREA}\", \"{RETIRED_RESPONSE_FAMILY}\"], \
                 missing column families [{MISSING_FROM_OLDER}]; nothing was restored"
            )
        );
        assert_eq!(
            dir_entries(&private_dir(backup_dir.path(), 1)),
            private_before
        );
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data_dir.path(), backup_dir.path(), &before);
        drop(store);
        assert_eq!(event_count(data_dir.path(), backup_dir.path()), 2);
    }

    fn latest_refuses_without_falling_back(
        restore_latest: impl FnOnce(&Arc<RwLock<Store>>) -> anyhow::Result<()>,
    ) {
        let _permit = acquire_db_permit();
        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = open_current_store(data_dir.path(), backup_dir.path());
        put_event(&store);
        create(&store, true, 3).unwrap();
        put_event(&store);
        add_backup_with_families(backup_dir.path(), &older_format_families());
        let before = RestoreState::read(&store, data_dir.path(), backup_dir.path());
        assert_eq!(before.backup_ids, [1, 2]);

        let err = restore_latest(&store).unwrap_err();

        assert_eq!(
            err.to_string(),
            format!(
                "backup 2 is not in database format {DATABASE_FORMAT_VERSION}: unexpected \
                 column families [\"{RETIRED_JOB_FAMILY}\", \"format 0.61\", \"format 0.62\", \"hosts\", \
                 \"{RETIRED_POLICY_AREA}\", \"{RETIRED_RESPONSE_FAMILY}\"], \
                 missing column families [{MISSING_FROM_OLDER}]; nothing was restored"
            )
        );
        assert_eq!(live_event_count(&store), 2);
        assert_still_open(&store, data_dir.path(), backup_dir.path(), &before);

        store
            .write()
            .expect("test holds no other locks")
            .restore_from_backup(1)
            .unwrap();
        assert_eq!(live_event_count(&store), 1);
        drop(store);
        assert_eq!(event_count(data_dir.path(), backup_dir.path()), 1);
    }

    #[test]
    fn online_restore_refuses_an_older_format_backup_by_id() {
        refuses_an_older_format_backup_by_id(|store, id| {
            store
                .write()
                .expect("test holds no other locks")
                .restore_from_backup(id)
        });
    }

    /// A backup taken by a 0.60, 0.61 or 0.62 build lacks the `format 0.63`
    /// marker family, and the later two carry the `format 0.61` and
    /// `format 0.62` ones; none is in the current format. Each is refused by
    /// id and as the latest, restoring nothing, and the database stays open and
    /// serving, while a backup taken at the current format restores.
    #[test]
    fn online_restore_refuses_a_backup_of_each_earlier_family_set() {
        let _permit = acquire_db_permit();
        let retired =
            format!("\"hosts\", \"{RETIRED_POLICY_AREA}\", \"{RETIRED_RESPONSE_FAMILY}\"");
        for (families, unexpected) in [
            (
                families_v0_60(),
                format!("\"{RETIRED_JOB_FAMILY}\", {retired}"),
            ),
            (
                families_v0_61(),
                format!("\"{RETIRED_JOB_FAMILY}\", \"format 0.61\", {retired}"),
            ),
            (
                families_v0_62(),
                format!("\"{RETIRED_JOB_FAMILY}\", \"format 0.61\", \"format 0.62\", {retired}"),
            ),
        ] {
            let data_dir = tempfile::tempdir().unwrap();
            let backup_dir = tempfile::tempdir().unwrap();
            let store = open_current_store(data_dir.path(), backup_dir.path());
            put_event(&store);
            create(&store, true, 3).unwrap();
            put_event(&store);
            add_backup_with_families(backup_dir.path(), &families);
            let before = RestoreState::read(&store, data_dir.path(), backup_dir.path());
            assert_eq!(before.backup_ids, [1, 2]);
            let private_before = dir_entries(&private_dir(backup_dir.path(), 2));

            let expected = format!(
                "backup 2 is not in database format {DATABASE_FORMAT_VERSION}: unexpected column \
                 families [{unexpected}], missing column families [{MISSING_FROM_OLDER}]; \
                 nothing was restored"
            );
            let err = store
                .write()
                .expect("test holds no other locks")
                .restore_from_backup(2)
                .unwrap_err();
            assert_eq!(err.to_string(), expected);
            assert_eq!(live_event_count(&store), 2);
            assert_still_open(&store, data_dir.path(), backup_dir.path(), &before);
            let err = store
                .write()
                .expect("test holds no other locks")
                .restore_from_latest_backup()
                .unwrap_err();
            assert_eq!(err.to_string(), expected);
            assert_eq!(live_event_count(&store), 3);
            assert_still_open(&store, data_dir.path(), backup_dir.path(), &before);
            assert_eq!(
                dir_entries(&private_dir(backup_dir.path(), 2)),
                private_before
            );

            store
                .write()
                .expect("test holds no other locks")
                .restore_from_backup(1)
                .unwrap();
            assert_eq!(live_event_count(&store), 1);
        }
    }

    /// A new store has the time series generation policy area, and not
    /// [`RETIRED_POLICY_AREA`].
    #[test]
    fn a_new_store_has_the_time_series_generation_policy_area() {
        let _permit = acquire_db_permit();
        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        drop(open_current_store(data_dir.path(), backup_dir.path()));

        let families = rocksdb::DB::list_cf(
            &rocksdb::Options::default(),
            data_dir.path().join(DEFAULT_STATES),
        )
        .unwrap();
        assert!(
            families
                .iter()
                .any(|name| name == "time series generation policy")
        );
        assert!(!families.iter().any(|name| name == RETIRED_POLICY_AREA));
    }

    /// An existing 0.63 store without recent endpoint families opens with them
    /// empty, preserving the other families and version marker.
    #[test]
    fn opening_an_existing_store_creates_empty_endpoint_families() {
        let _permit = acquire_db_permit();
        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = open_current_store(data_dir.path(), backup_dir.path());
        put_event(&store);
        drop(store);
        let version = std::fs::read(data_dir.path().join("VERSION")).unwrap();
        {
            let mut db = rocksdb::DB::open_cf(
                &rocksdb::Options::default(),
                data_dir.path().join(DEFAULT_STATES),
                MAP_NAMES,
            )
            .unwrap();
            db.drop_cf(SENTA_ENDPOINT_IP_HISTORY).unwrap();
            db.drop_cf(SENTA_ENDPOINT_SHELL_CLOSE_STATEMENTS).unwrap();
        }
        let store = open_current_store(data_dir.path(), backup_dir.path());
        assert_eq!(live_event_count(&store), 1);
        assert_eq!(
            store
                .read()
                .unwrap()
                .senta_endpoint_ip_history_map()
                .iter()
                .count(),
            0
        );
        assert_eq!(
            store
                .read()
                .unwrap()
                .senta_endpoint_shell_close_statement_map()
                .rows_where(|_| true)
                .unwrap(),
            Vec::<crate::SentaEndpointShellCloseStatement>::new()
        );
        assert_eq!(
            std::fs::read(data_dir.path().join("VERSION")).unwrap(),
            version
        );
        assert_eq!(DATABASE_FORMAT_VERSION, "0.63.0");
        let families = rocksdb::DB::list_cf(
            &rocksdb::Options::default(),
            data_dir.path().join(DEFAULT_STATES),
        )
        .unwrap();
        assert!(
            families
                .iter()
                .any(|name| name == SENTA_ENDPOINT_IP_HISTORY)
        );
        assert!(
            families
                .iter()
                .any(|name| name == SENTA_ENDPOINT_SHELL_CLOSE_STATEMENTS)
        );
    }

    /// A store marked with the current format that still has
    /// [`RETIRED_POLICY_AREA`], [`RETIRED_SITE_FAMILIES`],
    /// [`RETIRED_COUNT_FAMILIES`] or [`RETIRED_JOB_FAMILY`], or that has
    /// [`RETIRED_RESPONSE_FAMILY`] besides the current ones, is not in the
    /// current format, and fails to open; nothing migrates it.
    #[test]
    fn a_current_format_store_with_a_retired_family_fails_to_open() {
        let _permit = acquire_db_permit();
        for (families, retired) in [
            (families_with_the_retired_policy_area(), RETIRED_POLICY_AREA),
            (
                MAP_NAMES.into_iter().map(name_until_0_103_0).collect(),
                RETIRED_SITE_FAMILIES[1],
            ),
            (
                families_with_the_retired_count_families(),
                RETIRED_COUNT_FAMILIES[0],
            ),
            (families_with_the_retired_job_family(), RETIRED_JOB_FAMILY),
            (
                MAP_NAMES
                    .into_iter()
                    .chain([RETIRED_RESPONSE_FAMILY])
                    .collect(),
                RETIRED_RESPONSE_FAMILY,
            ),
        ] {
            let data_dir = tempfile::tempdir().unwrap();
            let backup_dir = tempfile::tempdir().unwrap();
            crate::write_version_markers(
                data_dir.path(),
                backup_dir.path(),
                DATABASE_FORMAT_VERSION,
            )
            .unwrap();
            {
                let mut opts = rocksdb::Options::default();
                opts.create_if_missing(true);
                opts.create_missing_column_families(true);
                rocksdb::DB::open_cf(&opts, data_dir.path().join(DEFAULT_STATES), families)
                    .unwrap();
            }

            let Err(err) = Store::new(data_dir.path(), backup_dir.path(), None) else {
                panic!("a store with {retired:?} opened");
            };
            assert!(
                format!("{err:#}").contains(retired),
                "unexpected error: {err:#}"
            );
        }
    }

    /// A backup of the current format that has [`RETIRED_POLICY_AREA`] in
    /// place of the time series generation policy area is refused.
    #[test]
    fn online_restore_refuses_a_backup_with_the_retired_policy_area() {
        let _permit = acquire_db_permit();
        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = open_current_store(data_dir.path(), backup_dir.path());
        put_event(&store);
        add_backup_with_families(backup_dir.path(), &families_with_the_retired_policy_area());
        let before = RestoreState::read(&store, data_dir.path(), backup_dir.path());

        let err = store
            .write()
            .expect("test holds no other locks")
            .restore_from_backup(1)
            .unwrap_err();

        assert_eq!(
            err.to_string(),
            format!(
                "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected \
                 column families [\"{RETIRED_POLICY_AREA}\"], missing column families \
                 [\"time series generation policy\"]; nothing was restored"
            )
        );
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data_dir.path(), backup_dir.path(), &before);
    }

    /// A backup that lacks any one family of the current format is refused,
    /// naming that family, and nothing is restored. Among the families tried
    /// are ones that were once accepted as missing: the configuration
    /// revisions, the engine exclusion reports and the `senta` endpoints, one
    /// of the signature rule source families and each indicator list family.
    #[test]
    #[allow(clippy::too_many_lines)] // Every family group, one after the other.
    fn online_restore_refuses_a_backup_lacking_a_family() {
        let _permit = acquire_db_permit();
        for missing in [
            CONFIG_REVISIONS,
            ENGINE_EXCLUSION_REPORTS,
            SENTA_ENDPOINTS,
            SENTA_ENDPOINT_IP_HISTORY,
            SENTA_ENDPOINT_SHELL_CLOSE_STATEMENTS,
            SIGNATURE_SOURCES,
            INDICATOR_LISTS,
            INDICATOR_LIST_MANUAL_REVISIONS,
            INDICATOR_LIST_DEFINITIONS,
            INDICATOR_LIST_VERSIONS,
            INDICATOR_LIST_ARCHIVES,
            INDICATOR_LIST_SETS,
            INDICATOR_PUSH_REVISION,
            DAI_CLASSIFICATION_PACKS,
            DAI_CLASSIFICATION_RECOMPUTE,
            DAI_ACCOUNTS,
            DAI_LOGONS,
            "dai software products",
            "dai fingerprint labels",
            "dai unknown fingerprints",
            "dai unknown fingerprint devices",
            DUPLICATE_FAMILY,
            HOST_FAMILIES[0],
            HOST_FAMILIES[1],
            HOST_FAMILIES[2],
            HOST_FAMILIES[3],
            HOST_FAMILIES[4],
            HOST_FAMILIES[5],
            ADDRESS_SITE_FAMILIES[0],
            ADDRESS_SITE_FAMILIES[1],
            DAI_ENDPOINT_FAMILIES[0],
            DAI_ENDPOINT_FAMILIES[1],
            DAI_ENDPOINT_FAMILIES[2],
            DAI_ENDPOINT_FAMILIES[3],
            AUTO_MERGE_FAMILIES[0],
            AUTO_MERGE_FAMILIES[1],
            AUTO_MERGE_FAMILIES[2],
            LOGON_SESSION_FAMILIES[0],
            LOGON_SESSION_FAMILIES[1],
            HOST_EVIDENCE_FAMILY,
            DOMAIN_FAMILIES[0],
            DOMAIN_FAMILIES[1],
            HOST_RANGE_FAMILY,
            PRIVILEGED_FAMILIES[0],
            PRIVILEGED_FAMILIES[1],
            PRIVILEGED_FAMILIES[2],
            DUID_FAMILIES[0],
            DUID_FAMILIES[1],
            DUID_SIGHTING_FAMILY,
            ALERT_FAMILIES[0],
            ALERT_FAMILIES[1],
            CHANNEL_FAMILY,
            PACKET_HOLD_FAMILY,
            NDP_FAMILIES[0],
            NDP_FAMILIES[1],
            SCENARIO_FAMILIES[0],
            SCENARIO_FAMILIES[1],
            METRIC_FAMILIES[0],
            METRIC_FAMILIES[1],
            METRIC_FAMILIES[2],
            METRIC_FAMILIES[3],
            METRIC_FAMILIES[4],
            SIGNATURE_CONVERSION_ATTEMPTS,
            HEALTH_FAMILIES[0],
            HEALTH_FAMILIES[1],
            HEALTH_FAMILIES[2],
            HEALTH_FAMILIES[3],
            HEALTH_FAMILIES[4],
            HEALTH_FAMILIES[5],
            HEALTH_FAMILIES[6],
            HEALTH_FAMILIES[7],
            HEALTH_FAMILIES[8],
            HEALTH_FAMILIES[9],
            SITE_FAMILIES[0],
            SITE_FAMILIES[1],
            SENSOR_CUSTOMER_FAMILY,
            JOB_FAMILY,
            NETWORK_CHANGE_FAMILY,
            RULE_OUTLINES_FAMILY,
            crate::tables::MODEL_SAMPLES,
        ] {
            let data_dir = tempfile::tempdir().unwrap();
            let backup_dir = tempfile::tempdir().unwrap();
            let store = open_current_store(data_dir.path(), backup_dir.path());
            put_event(&store);
            let families: Vec<&str> = MAP_NAMES
                .into_iter()
                .filter(|name| *name != missing)
                .collect();
            assert_eq!(families.len(), MAP_NAMES.len() - 1);
            add_backup_with_families(backup_dir.path(), &families);
            let before = RestoreState::read(&store, data_dir.path(), backup_dir.path());
            let private_before = dir_entries(&private_dir(backup_dir.path(), 1));

            let err = store
                .write()
                .expect("test holds no other locks")
                .restore_from_backup(1)
                .unwrap_err();

            assert_eq!(
                err.to_string(),
                format!(
                    "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected \
                     column families [], missing column families [\"{missing}\"]; nothing was \
                     restored"
                ),
                "{missing}"
            );
            assert_eq!(
                dir_entries(&private_dir(backup_dir.path(), 1)),
                private_before
            );
            assert_eq!(live_event_count(&store), 1);
            assert_still_open(&store, data_dir.path(), backup_dir.path(), &before);
            drop(store);
            assert_eq!(event_count(data_dir.path(), backup_dir.path()), 2);
        }
    }

    /// A backup holding exactly the column families of the `0.72.0` release,
    /// the current ones without the signature and active query families, is
    /// refused by id and as the latest, naming the missing families as
    /// missing, and nothing is restored.
    #[allow(clippy::too_many_lines)] // Every family group, one after the other.
    #[test]
    fn online_restore_refuses_a_backup_of_the_0_72_0_families() {
        let _permit = acquire_db_permit();
        assert_eq!(MAP_NAMES.len(), 232);
        assert!(
            SIGNATURE_FAMILIES
                .iter()
                .all(|name| MAP_NAMES.contains(name))
        );
        let families: Vec<&str> = MAP_NAMES
            .into_iter()
            .filter(|name| {
                if SHARED_IP_FAMILIES.contains(name)
                    || CHANGE_FEED_FAMILIES.contains(name)
                    || *name == ACCOUNT_DEVICE_FAMILY
                    || COVERAGE_FAMILIES.contains(name)
                    || CHECK_FAMILIES.contains(name)
                    || *name == DUPLICATE_FAMILY
                    || HOST_FAMILIES.contains(name)
                    || ADDRESS_SITE_FAMILIES.contains(name)
                    || DAI_ENDPOINT_FAMILIES.contains(name)
                    || AUTO_MERGE_FAMILIES.contains(name)
                    || LOGON_SESSION_FAMILIES.contains(name)
                    || *name == HOST_EVIDENCE_FAMILY
                    || DOMAIN_FAMILIES.contains(name)
                    || *name == HOST_RANGE_FAMILY
                    || PRIVILEGED_FAMILIES.contains(name)
                    || DUID_FAMILIES.contains(name)
                    || *name == DUID_SIGHTING_FAMILY
                    || ALERT_FAMILIES.contains(name)
                    || *name == CHANNEL_FAMILY
                    || *name == PACKET_HOLD_FAMILY
                    || NDP_FAMILIES.contains(name)
                    || SCENARIO_FAMILIES.contains(name)
                    || METRIC_FAMILIES.contains(name)
                    || *name == SIGNATURE_CONVERSION_ATTEMPTS
                    || HEALTH_FAMILIES.contains(name)
                    || *name == INDICATOR_LIST_MANUAL_REVISIONS
                    || *name == SENSOR_CUSTOMER_FAMILY
                    || *name == SENSOR_DEPARTURE_FAMILY
                    || CUT_SLOT_FAMILIES.contains(name)
                    || WATCHED_FAMILIES.contains(name)
                    || *name == NETWORK_CHANGE_FAMILY
                    || *name == RULE_OUTLINES_FAMILY
                    || *name == crate::tables::MODEL_SAMPLES
                {
                    return false;
                }
                !ENDPOINT_PACK_FAMILIES.contains(name)
                    && !OBSERVED_FAMILIES.contains(name)
                    && !CLASSIFICATION_FAMILIES.contains(name)
                    && !ACCOUNT_FAMILIES.contains(name)
                    && !RADIUS_FAMILIES.contains(name)
                    && !NETBIOS_FAMILIES.contains(name)
                    && !ARP_FAMILIES.contains(name)
                    && !SIGNATURE_FAMILIES.contains(name)
                    && !ACTIVE_QUERY_FAMILIES.contains(name)
                    && !INDICATOR_FAMILIES.contains(name)
                    && *name != "training filter reports"
                    && *name != SENTA_ENDPOINT_IP_HISTORY
                    && *name != SENTA_ENDPOINT_SHELL_CLOSE_STATEMENTS
            })
            .map(name_until_0_103_0)
            .chain([RETIRED_RESPONSE_FAMILY])
            .collect();
        assert_eq!(families.len(), 105);
        let mut missing: Vec<&str> = SIGNATURE_FAMILIES
            .into_iter()
            .chain(ACTIVE_QUERY_FAMILIES)
            .chain(INDICATOR_FAMILIES)
            .chain(ENDPOINT_PACK_FAMILIES)
            .chain(OBSERVED_FAMILIES)
            .chain(CLASSIFICATION_FAMILIES)
            .chain(ACCOUNT_FAMILIES)
            .chain(NETBIOS_FAMILIES)
            .chain(RADIUS_FAMILIES)
            .chain(ARP_FAMILIES)
            .chain([
                "training filter reports",
                SENTA_ENDPOINT_IP_HISTORY,
                SENTA_ENDPOINT_SHELL_CLOSE_STATEMENTS,
            ])
            .collect();
        missing.extend(SHARED_IP_FAMILIES);
        missing.extend(CHANGE_FEED_FAMILIES);
        missing.push(ACCOUNT_DEVICE_FAMILY);
        missing.extend(COVERAGE_FAMILIES);
        missing.extend(CHECK_FAMILIES);
        missing.push(DUPLICATE_FAMILY);
        missing.extend(HOST_FAMILIES);
        missing.extend(ADDRESS_SITE_FAMILIES);
        missing.extend(DAI_ENDPOINT_FAMILIES);
        missing.extend(AUTO_MERGE_FAMILIES);
        missing.extend(LOGON_SESSION_FAMILIES);
        missing.push(HOST_EVIDENCE_FAMILY);
        missing.extend(DOMAIN_FAMILIES);
        missing.push(HOST_RANGE_FAMILY);
        missing.extend(PRIVILEGED_FAMILIES);
        missing.extend(DUID_FAMILIES);
        missing.push(DUID_SIGHTING_FAMILY);
        missing.extend(ALERT_FAMILIES);
        missing.push(CHANNEL_FAMILY);
        missing.push(PACKET_HOLD_FAMILY);
        missing.extend(NDP_FAMILIES);
        missing.extend(SCENARIO_FAMILIES);
        missing.extend(METRIC_FAMILIES);
        missing.push(SIGNATURE_CONVERSION_ATTEMPTS);
        missing.extend(HEALTH_FAMILIES);
        missing.extend(SITE_FAMILIES);
        missing.push(SENSOR_CUSTOMER_FAMILY);
        missing.push(JOB_FAMILY);
        missing.push(SENSOR_GAP_FAMILY);
        missing.push(KIND_RECEIPT_FAMILY);
        missing.push(SENSOR_DEPARTURE_FAMILY);
        missing.extend(CUT_SLOT_FAMILIES);
        missing.extend(WATCHED_FAMILIES);
        missing.push(NETWORK_CHANGE_FAMILY);
        missing.push(RULE_OUTLINES_FAMILY);
        missing.push(ENGINE_EXCLUSION_REPORTS);
        missing.push(crate::tables::MODEL_SAMPLES);
        missing.sort_unstable();
        let missing = missing
            .iter()
            .map(|name| format!("\"{name}\""))
            .collect::<Vec<_>>()
            .join(", ");

        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = open_current_store(data_dir.path(), backup_dir.path());
        put_event(&store);
        create(&store, true, 3).unwrap();
        put_event(&store);
        add_backup_with_families(backup_dir.path(), &families);
        let before = RestoreState::read(&store, data_dir.path(), backup_dir.path());
        assert_eq!(before.backup_ids, [1, 2]);
        let private_before = dir_entries(&private_dir(backup_dir.path(), 2));

        let expected = format!(
            "backup 2 is not in database format {DATABASE_FORMAT_VERSION}: unexpected column \
             families [\"{RETIRED_JOB_FAMILY}\", \"{RETIRED_GAP_FAMILY}\", \
             \"{RETIRED_KIND_STATE_FAMILY}\", \"dai sensor sites\", \
             \"dai sites\", \"engine exclusion counts\", \"{RETIRED_RESPONSE_FAMILY}\"], \
             missing column families [{missing}]; nothing was restored"
        );
        let err = store
            .write()
            .expect("test holds no other locks")
            .restore_from_backup(2)
            .unwrap_err();
        assert_eq!(err.to_string(), expected);
        assert_eq!(live_event_count(&store), 2);
        assert_still_open(&store, data_dir.path(), backup_dir.path(), &before);
        let err = store
            .write()
            .expect("test holds no other locks")
            .restore_from_latest_backup()
            .unwrap_err();
        assert_eq!(err.to_string(), expected);
        assert_eq!(live_event_count(&store), 3);
        assert_still_open(&store, data_dir.path(), backup_dir.path(), &before);
        assert_eq!(
            dir_entries(&private_dir(backup_dir.path(), 2)),
            private_before
        );
    }

    /// A 0.73.0 backup lacks active query, training report and IP history families and is refused
    /// by id and as the latest, without restoring anything.
    #[test]
    #[allow(clippy::too_many_lines)] // Every family group, one after the other.
    fn online_restore_refuses_a_backup_of_the_0_73_0_families() {
        let _permit = acquire_db_permit();
        assert_eq!(MAP_NAMES.len(), 232);
        assert!(
            ACTIVE_QUERY_FAMILIES
                .iter()
                .all(|name| MAP_NAMES.contains(name))
        );
        let families: Vec<&str> = MAP_NAMES
            .into_iter()
            .filter(|name| {
                if SHARED_IP_FAMILIES.contains(name)
                    || CHANGE_FEED_FAMILIES.contains(name)
                    || *name == ACCOUNT_DEVICE_FAMILY
                    || COVERAGE_FAMILIES.contains(name)
                    || CHECK_FAMILIES.contains(name)
                    || *name == DUPLICATE_FAMILY
                    || HOST_FAMILIES.contains(name)
                    || ADDRESS_SITE_FAMILIES.contains(name)
                    || DAI_ENDPOINT_FAMILIES.contains(name)
                    || AUTO_MERGE_FAMILIES.contains(name)
                    || LOGON_SESSION_FAMILIES.contains(name)
                    || *name == HOST_EVIDENCE_FAMILY
                    || DOMAIN_FAMILIES.contains(name)
                    || *name == HOST_RANGE_FAMILY
                    || PRIVILEGED_FAMILIES.contains(name)
                    || DUID_FAMILIES.contains(name)
                    || *name == DUID_SIGHTING_FAMILY
                    || ALERT_FAMILIES.contains(name)
                    || *name == CHANNEL_FAMILY
                    || *name == PACKET_HOLD_FAMILY
                    || NDP_FAMILIES.contains(name)
                    || SCENARIO_FAMILIES.contains(name)
                    || METRIC_FAMILIES.contains(name)
                    || *name == SIGNATURE_CONVERSION_ATTEMPTS
                    || HEALTH_FAMILIES.contains(name)
                    || *name == INDICATOR_LIST_MANUAL_REVISIONS
                    || *name == SENSOR_CUSTOMER_FAMILY
                    || *name == SENSOR_DEPARTURE_FAMILY
                    || CUT_SLOT_FAMILIES.contains(name)
                    || WATCHED_FAMILIES.contains(name)
                    || *name == NETWORK_CHANGE_FAMILY
                    || *name == RULE_OUTLINES_FAMILY
                    || *name == crate::tables::MODEL_SAMPLES
                {
                    return false;
                }
                !ENDPOINT_PACK_FAMILIES.contains(name)
                    && !OBSERVED_FAMILIES.contains(name)
                    && !CLASSIFICATION_FAMILIES.contains(name)
                    && !ACCOUNT_FAMILIES.contains(name)
                    && !RADIUS_FAMILIES.contains(name)
                    && !NETBIOS_FAMILIES.contains(name)
                    && !ARP_FAMILIES.contains(name)
                    && !ACTIVE_QUERY_FAMILIES.contains(name)
                    && !INDICATOR_FAMILIES.contains(name)
                    && *name != "training filter reports"
                    && *name != SENTA_ENDPOINT_IP_HISTORY
                    && *name != SENTA_ENDPOINT_SHELL_CLOSE_STATEMENTS
            })
            .map(name_until_0_103_0)
            .chain([RETIRED_RESPONSE_FAMILY])
            .collect();
        assert_eq!(families.len(), 113);
        let mut missing: Vec<&str> = ACTIVE_QUERY_FAMILIES
            .into_iter()
            .chain(INDICATOR_FAMILIES)
            .chain(ENDPOINT_PACK_FAMILIES)
            .chain(OBSERVED_FAMILIES)
            .chain(CLASSIFICATION_FAMILIES)
            .chain(ACCOUNT_FAMILIES)
            .chain(NETBIOS_FAMILIES)
            .chain(RADIUS_FAMILIES)
            .chain(ARP_FAMILIES)
            .chain([
                "training filter reports",
                SENTA_ENDPOINT_IP_HISTORY,
                SENTA_ENDPOINT_SHELL_CLOSE_STATEMENTS,
            ])
            .collect();
        missing.extend(SHARED_IP_FAMILIES);
        missing.extend(CHANGE_FEED_FAMILIES);
        missing.push(ACCOUNT_DEVICE_FAMILY);
        missing.extend(COVERAGE_FAMILIES);
        missing.extend(CHECK_FAMILIES);
        missing.push(DUPLICATE_FAMILY);
        missing.extend(HOST_FAMILIES);
        missing.extend(ADDRESS_SITE_FAMILIES);
        missing.extend(DAI_ENDPOINT_FAMILIES);
        missing.extend(AUTO_MERGE_FAMILIES);
        missing.extend(LOGON_SESSION_FAMILIES);
        missing.push(HOST_EVIDENCE_FAMILY);
        missing.extend(DOMAIN_FAMILIES);
        missing.push(HOST_RANGE_FAMILY);
        missing.extend(PRIVILEGED_FAMILIES);
        missing.extend(DUID_FAMILIES);
        missing.push(DUID_SIGHTING_FAMILY);
        missing.extend(ALERT_FAMILIES);
        missing.push(CHANNEL_FAMILY);
        missing.push(PACKET_HOLD_FAMILY);
        missing.extend(NDP_FAMILIES);
        missing.extend(SCENARIO_FAMILIES);
        missing.extend(METRIC_FAMILIES);
        missing.push(SIGNATURE_CONVERSION_ATTEMPTS);
        missing.extend(HEALTH_FAMILIES);
        missing.extend(SITE_FAMILIES);
        missing.push(SENSOR_CUSTOMER_FAMILY);
        missing.push(JOB_FAMILY);
        missing.push(SENSOR_GAP_FAMILY);
        missing.push(KIND_RECEIPT_FAMILY);
        missing.push(SENSOR_DEPARTURE_FAMILY);
        missing.extend(CUT_SLOT_FAMILIES);
        missing.extend(WATCHED_FAMILIES);
        missing.push(NETWORK_CHANGE_FAMILY);
        missing.push(RULE_OUTLINES_FAMILY);
        missing.extend(COUNT_FAMILIES);
        missing.push(crate::tables::MODEL_SAMPLES);
        missing.sort_unstable();
        let missing = missing
            .iter()
            .map(|name| format!("\"{name}\""))
            .collect::<Vec<_>>()
            .join(", ");

        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = open_current_store(data_dir.path(), backup_dir.path());
        put_event(&store);
        create(&store, true, 3).unwrap();
        put_event(&store);
        add_backup_with_families(backup_dir.path(), &families);
        let before = RestoreState::read(&store, data_dir.path(), backup_dir.path());
        assert_eq!(before.backup_ids, [1, 2]);
        let private_before = dir_entries(&private_dir(backup_dir.path(), 2));

        let expected = format!(
            "backup 2 is not in database format {DATABASE_FORMAT_VERSION}: unexpected column \
             families [{UNEXPECTED_FAMILIES}], missing column families [{missing}]; nothing was restored"
        );
        let err = store
            .write()
            .expect("test holds no other locks")
            .restore_from_backup(2)
            .unwrap_err();
        assert_eq!(err.to_string(), expected);
        assert_eq!(live_event_count(&store), 2);
        assert_still_open(&store, data_dir.path(), backup_dir.path(), &before);
        let err = store
            .write()
            .expect("test holds no other locks")
            .restore_from_latest_backup()
            .unwrap_err();
        assert_eq!(err.to_string(), expected);
        assert_eq!(live_event_count(&store), 3);
        assert_still_open(&store, data_dir.path(), backup_dir.path(), &before);
        assert_eq!(
            dir_entries(&private_dir(backup_dir.path(), 2)),
            private_before
        );
    }

    /// A 0.74.0 backup lacks the training filter report and IP history families and is refused
    /// by id and as the latest, without restoring anything.
    #[test]
    fn online_restore_refuses_a_backup_of_the_0_74_0_families() {
        let _permit = acquire_db_permit();
        assert_eq!(MAP_NAMES.len(), 232);
        let families: Vec<&str> = MAP_NAMES
            .into_iter()
            .filter(|name| {
                if SHARED_IP_FAMILIES.contains(name)
                    || CHANGE_FEED_FAMILIES.contains(name)
                    || *name == ACCOUNT_DEVICE_FAMILY
                    || COVERAGE_FAMILIES.contains(name)
                    || CHECK_FAMILIES.contains(name)
                    || *name == DUPLICATE_FAMILY
                    || HOST_FAMILIES.contains(name)
                    || ADDRESS_SITE_FAMILIES.contains(name)
                    || DAI_ENDPOINT_FAMILIES.contains(name)
                    || AUTO_MERGE_FAMILIES.contains(name)
                    || LOGON_SESSION_FAMILIES.contains(name)
                    || *name == HOST_EVIDENCE_FAMILY
                    || DOMAIN_FAMILIES.contains(name)
                    || *name == HOST_RANGE_FAMILY
                    || PRIVILEGED_FAMILIES.contains(name)
                    || DUID_FAMILIES.contains(name)
                    || *name == DUID_SIGHTING_FAMILY
                    || ALERT_FAMILIES.contains(name)
                    || *name == CHANNEL_FAMILY
                    || *name == PACKET_HOLD_FAMILY
                    || NDP_FAMILIES.contains(name)
                    || SCENARIO_FAMILIES.contains(name)
                    || METRIC_FAMILIES.contains(name)
                    || *name == SIGNATURE_CONVERSION_ATTEMPTS
                    || HEALTH_FAMILIES.contains(name)
                    || *name == INDICATOR_LIST_MANUAL_REVISIONS
                    || *name == SENSOR_CUSTOMER_FAMILY
                    || *name == SENSOR_DEPARTURE_FAMILY
                    || CUT_SLOT_FAMILIES.contains(name)
                    || WATCHED_FAMILIES.contains(name)
                    || *name == NETWORK_CHANGE_FAMILY
                    || *name == RULE_OUTLINES_FAMILY
                    || *name == crate::tables::MODEL_SAMPLES
                {
                    return false;
                }
                !ENDPOINT_PACK_FAMILIES.contains(name)
                    && !OBSERVED_FAMILIES.contains(name)
                    && !CLASSIFICATION_FAMILIES.contains(name)
                    && !ACCOUNT_FAMILIES.contains(name)
                    && !RADIUS_FAMILIES.contains(name)
                    && !NETBIOS_FAMILIES.contains(name)
                    && !ARP_FAMILIES.contains(name)
                    && !INDICATOR_FAMILIES.contains(name)
                    && *name != "training filter reports"
                    && *name != SENTA_ENDPOINT_IP_HISTORY
                    && *name != SENTA_ENDPOINT_SHELL_CLOSE_STATEMENTS
            })
            .map(name_until_0_103_0)
            .chain([RETIRED_RESPONSE_FAMILY])
            .collect();
        assert_eq!(families.len(), 119);
        let missing = "\"indicator list archives\", \"indicator list definitions\", \
                       \"indicator list sets\", \"indicator list versions\", \
                       \"indicator lists\", \"indicator push revision\", \
                       \"senta endpoint ip history\", \"senta endpoint shell close statements\", \
                       \"training filter reports\"";
        let missing = with_endpoint_families(missing);

        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = open_current_store(data_dir.path(), backup_dir.path());
        put_event(&store);
        create(&store, true, 3).unwrap();
        put_event(&store);
        add_backup_with_families(backup_dir.path(), &families);
        let before = RestoreState::read(&store, data_dir.path(), backup_dir.path());
        assert_eq!(before.backup_ids, [1, 2]);
        let private_before = dir_entries(&private_dir(backup_dir.path(), 2));

        let expected = format!(
            "backup 2 is not in database format {DATABASE_FORMAT_VERSION}: unexpected column \
             families [{UNEXPECTED_FAMILIES}], missing column families [{missing}]; nothing was restored"
        );
        let err = store
            .write()
            .expect("test holds no other locks")
            .restore_from_backup(2)
            .unwrap_err();
        assert_eq!(err.to_string(), expected);
        assert_eq!(live_event_count(&store), 2);
        assert_still_open(&store, data_dir.path(), backup_dir.path(), &before);
        let err = store
            .write()
            .expect("test holds no other locks")
            .restore_from_latest_backup()
            .unwrap_err();
        assert_eq!(err.to_string(), expected);
        assert_eq!(live_event_count(&store), 3);
        assert_still_open(&store, data_dir.path(), backup_dir.path(), &before);
        assert_eq!(
            dir_entries(&private_dir(backup_dir.path(), 2)),
            private_before
        );
    }

    /// A 0.81.0 backup lacks the six indicator list families and is refused by id
    /// and as the latest, without restoring anything.
    #[test]
    fn online_restore_refuses_a_backup_of_the_0_81_0_families() {
        let _permit = acquire_db_permit();
        assert_eq!(MAP_NAMES.len(), 232);
        let families: Vec<&str> = MAP_NAMES
            .into_iter()
            .filter(|name| {
                if SHARED_IP_FAMILIES.contains(name)
                    || CHANGE_FEED_FAMILIES.contains(name)
                    || *name == ACCOUNT_DEVICE_FAMILY
                    || COVERAGE_FAMILIES.contains(name)
                    || CHECK_FAMILIES.contains(name)
                    || *name == DUPLICATE_FAMILY
                    || HOST_FAMILIES.contains(name)
                    || ADDRESS_SITE_FAMILIES.contains(name)
                    || DAI_ENDPOINT_FAMILIES.contains(name)
                    || AUTO_MERGE_FAMILIES.contains(name)
                    || LOGON_SESSION_FAMILIES.contains(name)
                    || *name == HOST_EVIDENCE_FAMILY
                    || DOMAIN_FAMILIES.contains(name)
                    || *name == HOST_RANGE_FAMILY
                    || PRIVILEGED_FAMILIES.contains(name)
                    || DUID_FAMILIES.contains(name)
                    || *name == DUID_SIGHTING_FAMILY
                    || ALERT_FAMILIES.contains(name)
                    || *name == CHANNEL_FAMILY
                    || *name == PACKET_HOLD_FAMILY
                    || NDP_FAMILIES.contains(name)
                    || SCENARIO_FAMILIES.contains(name)
                    || METRIC_FAMILIES.contains(name)
                    || *name == SIGNATURE_CONVERSION_ATTEMPTS
                    || HEALTH_FAMILIES.contains(name)
                    || *name == INDICATOR_LIST_MANUAL_REVISIONS
                    || *name == SENSOR_CUSTOMER_FAMILY
                    || *name == SENSOR_DEPARTURE_FAMILY
                    || CUT_SLOT_FAMILIES.contains(name)
                    || WATCHED_FAMILIES.contains(name)
                    || *name == NETWORK_CHANGE_FAMILY
                    || *name == RULE_OUTLINES_FAMILY
                    || *name == crate::tables::MODEL_SAMPLES
                {
                    return false;
                }
                !ENDPOINT_PACK_FAMILIES.contains(name)
                    && !OBSERVED_FAMILIES.contains(name)
                    && !CLASSIFICATION_FAMILIES.contains(name)
                    && !ACCOUNT_FAMILIES.contains(name)
                    && !RADIUS_FAMILIES.contains(name)
                    && !NETBIOS_FAMILIES.contains(name)
                    && !ARP_FAMILIES.contains(name)
                    && !INDICATOR_FAMILIES.contains(name)
                    && *name != SENTA_ENDPOINT_SHELL_CLOSE_STATEMENTS
            })
            .map(name_until_0_103_0)
            .chain([RETIRED_RESPONSE_FAMILY])
            .collect();
        assert_eq!(families.len(), 121);
        let missing = "\"indicator list archives\", \"indicator list definitions\", \
                       \"indicator list sets\", \"indicator list versions\", \
                       \"indicator lists\", \"indicator push revision\", \
                       \"senta endpoint shell close statements\"";
        let missing = with_endpoint_families(missing);

        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = open_current_store(data_dir.path(), backup_dir.path());
        put_event(&store);
        create(&store, true, 3).unwrap();
        put_event(&store);
        add_backup_with_families(backup_dir.path(), &families);
        let before = RestoreState::read(&store, data_dir.path(), backup_dir.path());
        assert_eq!(before.backup_ids, [1, 2]);
        let private_before = dir_entries(&private_dir(backup_dir.path(), 2));

        let expected = format!(
            "backup 2 is not in database format {DATABASE_FORMAT_VERSION}: unexpected column \
             families [{UNEXPECTED_FAMILIES}], missing column families [{missing}]; nothing was restored"
        );
        let err = store
            .write()
            .expect("test holds no other locks")
            .restore_from_backup(2)
            .unwrap_err();
        assert_eq!(err.to_string(), expected);
        assert_eq!(live_event_count(&store), 2);
        assert_still_open(&store, data_dir.path(), backup_dir.path(), &before);
        let err = store
            .write()
            .expect("test holds no other locks")
            .restore_from_latest_backup()
            .unwrap_err();
        assert_eq!(err.to_string(), expected);
        assert_eq!(live_event_count(&store), 3);
        assert_still_open(&store, data_dir.path(), backup_dir.path(), &before);
        assert_eq!(
            dir_entries(&private_dir(backup_dir.path(), 2)),
            private_before
        );
    }

    /// A backup of the `0.90.0` release lacks the classification and software
    /// product families, the five account families, the three O20 (ARP) state
    /// families and the three `NetBIOS` families, and is refused by id and as
    /// the latest, without restoring anything.
    #[test]
    fn online_restore_refuses_a_backup_of_the_0_90_0_families() {
        let _permit = acquire_db_permit();
        let families: Vec<&str> = MAP_NAMES
            .into_iter()
            .filter(|name| {
                if SHARED_IP_FAMILIES.contains(name)
                    || CHANGE_FEED_FAMILIES.contains(name)
                    || *name == ACCOUNT_DEVICE_FAMILY
                    || COVERAGE_FAMILIES.contains(name)
                    || CHECK_FAMILIES.contains(name)
                    || *name == DUPLICATE_FAMILY
                    || HOST_FAMILIES.contains(name)
                    || ADDRESS_SITE_FAMILIES.contains(name)
                    || DAI_ENDPOINT_FAMILIES.contains(name)
                    || AUTO_MERGE_FAMILIES.contains(name)
                    || LOGON_SESSION_FAMILIES.contains(name)
                    || *name == HOST_EVIDENCE_FAMILY
                    || DOMAIN_FAMILIES.contains(name)
                    || *name == HOST_RANGE_FAMILY
                    || PRIVILEGED_FAMILIES.contains(name)
                    || DUID_FAMILIES.contains(name)
                    || *name == DUID_SIGHTING_FAMILY
                    || ALERT_FAMILIES.contains(name)
                    || *name == CHANNEL_FAMILY
                    || *name == PACKET_HOLD_FAMILY
                    || NDP_FAMILIES.contains(name)
                    || SCENARIO_FAMILIES.contains(name)
                    || METRIC_FAMILIES.contains(name)
                    || *name == SIGNATURE_CONVERSION_ATTEMPTS
                    || HEALTH_FAMILIES.contains(name)
                    || *name == INDICATOR_LIST_MANUAL_REVISIONS
                    || *name == SENSOR_CUSTOMER_FAMILY
                    || *name == SENSOR_DEPARTURE_FAMILY
                    || CUT_SLOT_FAMILIES.contains(name)
                    || WATCHED_FAMILIES.contains(name)
                    || *name == NETWORK_CHANGE_FAMILY
                    || *name == RULE_OUTLINES_FAMILY
                    || *name == crate::tables::MODEL_SAMPLES
                {
                    return false;
                }
                !CLASSIFICATION_FAMILIES.contains(name)
                    && !ACCOUNT_FAMILIES.contains(name)
                    && !RADIUS_FAMILIES.contains(name)
                    && !NETBIOS_FAMILIES.contains(name)
                    && !ARP_FAMILIES.contains(name)
            })
            .map(name_until_0_103_0)
            .chain([RETIRED_RESPONSE_FAMILY])
            .collect();
        assert_eq!(families.len(), 136);

        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = open_current_store(data_dir.path(), backup_dir.path());
        put_event(&store);
        add_backup_with_families(backup_dir.path(), &families);
        let before = RestoreState::read(&store, data_dir.path(), backup_dir.path());

        let expected = format!(
            "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected column \
             families [{UNEXPECTED_FAMILIES}], missing column families [\"alert events\", \"alert indexes\", \"alert pauses\", \"alert setting revisions\", \"alert thresholds\", \"alerts\", \"channels\", \"customer data deletion jobs\", \"customer network changes\", \"dai account aliases\", \
             \"dai account bare names\", \"dai account bindings\", \
             \"dai account changes\", \"dai account devices\", \"dai account evidence\", \"dai account names\", \"dai account sessions\", \"dai account sids\", \"dai accounts\", \
             \"dai arp creations\", \"dai arp ips\", \"dai arp macs\", \
             \"dai change feed\", \"dai change feed heads\", \
             \"dai check account matches\", \"dai check matches\", \"dai check settings\", \"dai check state\", \
             \"dai classification pack archives\", \"dai classification packs\", \
             \"dai classification recompute\", \"dai coverage daily\", \
             \"dai coverage state\", \"dai customer sites\", \"dai cut slot notices\", \"dai cut slots\", \"dai device accounts\", \"dai device classification\", \
             \"dai domains\", \"dai duid devices\", \"dai duid sightings\", \"dai duplicate candidates\", \
             \"dai endpoint addresses\", \"dai endpoint hardware\", \"dai endpoint reports\", \"dai endpoints\", \
             \"dai fingerprint labels\", \"dai fixed ip ends\", \"dai host evidence\", \"dai host gaps\", \"dai host macs\", \"dai host observations\", \"dai host port alerts\", \"dai host ranges\", \"dai host snapshot parts\", \"dai host snapshots\", \"dai host state\", \"dai host status\", \"dai ip os families\", \"dai ip sent\", \"dai late dhcpv6 replies\", \"dai logon sessions\", \"dai logons\", \"dai merge blocks\", \"dai merge queue\", \"dai ndp exclusions\", \"dai ndp macs\", \"dai netbios pending\", \"dai netbios realms\", \"dai network sites\", \"dai privileged baselines\", \"dai privileged members\", \"dai radius sessions\", \"dai record gaps\", \"dai sensor departures\", \"dai sensor gaps\", \"dai sensor kind receipts\", \"dai sensor site history\", \"dai shared ip candidates\", \"dai shared ip history\", \"dai shared ips\", \"dai software products\", \"dai unknown fingerprint devices\", \"dai unknown fingerprints\", \"dai unknown site addresses\", \"detection scenarios\", \"engine exclusion reports\", \"excluded periods\", \"host components\", \"indicator list manual revisions\", \"metric hours\", \"metric last stored\", \"metric marked hours\", \"metric messages\", \"metric minutes\", \"model samples\", \"packet_holds\", \"rule outlines digest\", \"scenario status\", \"sensor_customers\", \"signature conversion attempts\", \"signature truncation sums\", \"unregistered hosts\", \"watched channels\"]; nothing \
             was restored"
        );
        let err = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(err.to_string(), expected);
        let err = store
            .write()
            .unwrap()
            .restore_from_latest_backup()
            .unwrap_err();
        assert_eq!(err.to_string(), expected);
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data_dir.path(), backup_dir.path(), &before);
    }

    /// A backup of the `0.92.0` release lacks the three `NetBIOS` families and
    /// the software product, fingerprint and RADIUS families, and is refused
    /// by id and as the latest, without restoring anything.
    #[test]
    fn online_restore_refuses_a_backup_of_the_0_92_0_families() {
        let _permit = acquire_db_permit();
        let families: Vec<&str> = MAP_NAMES
            .into_iter()
            .filter(|name| {
                if SHARED_IP_FAMILIES.contains(name)
                    || CHANGE_FEED_FAMILIES.contains(name)
                    || *name == ACCOUNT_DEVICE_FAMILY
                    || COVERAGE_FAMILIES.contains(name)
                    || CHECK_FAMILIES.contains(name)
                    || *name == DUPLICATE_FAMILY
                    || HOST_FAMILIES.contains(name)
                    || ADDRESS_SITE_FAMILIES.contains(name)
                    || DAI_ENDPOINT_FAMILIES.contains(name)
                    || AUTO_MERGE_FAMILIES.contains(name)
                    || LOGON_SESSION_FAMILIES.contains(name)
                    || *name == HOST_EVIDENCE_FAMILY
                    || DOMAIN_FAMILIES.contains(name)
                    || *name == HOST_RANGE_FAMILY
                    || PRIVILEGED_FAMILIES.contains(name)
                    || DUID_FAMILIES.contains(name)
                    || *name == DUID_SIGHTING_FAMILY
                    || ALERT_FAMILIES.contains(name)
                    || *name == CHANNEL_FAMILY
                    || *name == PACKET_HOLD_FAMILY
                    || NDP_FAMILIES.contains(name)
                    || SCENARIO_FAMILIES.contains(name)
                    || METRIC_FAMILIES.contains(name)
                    || *name == SIGNATURE_CONVERSION_ATTEMPTS
                    || HEALTH_FAMILIES.contains(name)
                    || *name == INDICATOR_LIST_MANUAL_REVISIONS
                    || *name == SENSOR_CUSTOMER_FAMILY
                    || *name == SENSOR_DEPARTURE_FAMILY
                    || CUT_SLOT_FAMILIES.contains(name)
                    || WATCHED_FAMILIES.contains(name)
                    || *name == NETWORK_CHANGE_FAMILY
                    || *name == RULE_OUTLINES_FAMILY
                    || *name == crate::tables::MODEL_SAMPLES
                {
                    return false;
                }
                !RADIUS_FAMILIES.contains(name)
                    && !NETBIOS_FAMILIES.contains(name)
                    && ![
                        "dai software products",
                        "dai fingerprint labels",
                        "dai unknown fingerprint devices",
                        "dai unknown fingerprints",
                    ]
                    .contains(name)
            })
            .map(name_until_0_103_0)
            .chain([RETIRED_RESPONSE_FAMILY])
            .collect();
        assert_eq!(families.len(), 148);

        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = open_current_store(data_dir.path(), backup_dir.path());
        put_event(&store);
        add_backup_with_families(backup_dir.path(), &families);
        let before = RestoreState::read(&store, data_dir.path(), backup_dir.path());

        let expected = format!(
            "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected column \
             families [{UNEXPECTED_FAMILIES}], missing column families [\"alert events\", \"alert indexes\", \"alert pauses\", \"alert setting revisions\", \"alert thresholds\", \"alerts\", \"channels\", \"customer data deletion jobs\", \"customer network changes\", \"dai account aliases\", \
             \"dai account bindings\", \"dai account changes\", \"dai account devices\", \"dai account sessions\", \"dai account sids\", \"dai change feed\", \"dai change feed heads\", \
             \"dai check account matches\", \"dai check matches\", \"dai check settings\", \"dai check state\", \
             \"dai coverage daily\", \"dai coverage state\", \"dai customer sites\", \"dai cut slot notices\", \"dai cut slots\", \"dai device accounts\", \
             \"dai domains\", \"dai duid devices\", \"dai duid sightings\", \"dai duplicate candidates\", \
             \"dai endpoint addresses\", \"dai endpoint hardware\", \"dai endpoint reports\", \"dai endpoints\", \
             \"dai fingerprint labels\", \"dai fixed ip ends\", \"dai host evidence\", \"dai host gaps\", \"dai host macs\", \"dai host observations\", \"dai host port alerts\", \"dai host ranges\", \"dai host snapshot parts\", \"dai host snapshots\", \"dai host state\", \"dai host status\", \"dai ip os families\", \"dai ip sent\", \"dai late dhcpv6 replies\", \"dai logon sessions\", \"dai merge blocks\", \"dai merge queue\", \"dai ndp exclusions\", \"dai ndp macs\", \"dai netbios pending\", \"dai netbios realms\", \"dai network sites\", \"dai privileged baselines\", \"dai privileged members\", \"dai radius sessions\", \"dai record gaps\", \"dai sensor departures\", \"dai sensor gaps\", \"dai sensor kind receipts\", \"dai sensor site history\", \"dai shared ip candidates\", \"dai shared ip history\", \"dai shared ips\", \"dai software products\", \"dai unknown fingerprint devices\", \"dai unknown fingerprints\", \"dai unknown site addresses\", \"detection scenarios\", \"engine exclusion reports\", \"excluded periods\", \"host components\", \"indicator list manual revisions\", \"metric hours\", \"metric last stored\", \"metric marked hours\", \"metric messages\", \"metric minutes\", \"model samples\", \"packet_holds\", \"rule outlines digest\", \"scenario status\", \"sensor_customers\", \"signature conversion attempts\", \"signature truncation sums\", \"unregistered hosts\", \"watched channels\"]; nothing was restored"
        );
        let err = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(err.to_string(), expected);
        let err = store
            .write()
            .unwrap()
            .restore_from_latest_backup()
            .unwrap_err();
        assert_eq!(err.to_string(), expected);
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data_dir.path(), backup_dir.path(), &before);
    }

    #[test]
    fn online_restore_refuses_a_backup_without_radius_families() {
        let _permit = acquire_db_permit();
        let families: Vec<_> = MAP_NAMES
            .into_iter()
            .filter(|name| !RADIUS_FAMILIES.contains(name))
            .collect();
        assert_eq!(families.len(), MAP_NAMES.len() - RADIUS_FAMILIES.len());
        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = open_current_store(data_dir.path(), backup_dir.path());
        put_event(&store);
        add_backup_with_families(backup_dir.path(), &families);
        let before = RestoreState::read(&store, data_dir.path(), backup_dir.path());
        let err = store.write().unwrap().restore_from_backup(1).unwrap_err();
        for name in RADIUS_FAMILIES {
            assert!(err.to_string().contains(name));
        }
        assert_still_open(&store, data_dir.path(), backup_dir.path(), &before);
    }

    #[test]
    fn online_restore_refuses_a_backup_before_fingerprint_labels() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        let missing = [
            "dai fingerprint labels",
            "dai unknown fingerprints",
            "dai unknown fingerprint devices",
        ];
        let families: Vec<_> = MAP_NAMES
            .into_iter()
            .filter(|name| !missing.contains(name))
            .collect();
        add_backup_with_families(backup.path(), &families);
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        for family in missing {
            assert!(error.to_string().contains(family));
        }
    }

    #[test]
    fn online_restore_refuses_a_backup_before_shared_ip_candidates() {
        let _permit = acquire_db_permit();
        let missing = ["dai ip os families", "dai shared ip candidates"];
        let families: Vec<_> = MAP_NAMES
            .into_iter()
            .filter(|name| !missing.contains(name))
            .collect();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        put_event(&store);
        add_backup_with_families(backup.path(), &families);
        let before = RestoreState::read(&store, data.path(), backup.path());
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        for family in missing {
            assert!(error.to_string().contains(family));
        }
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    #[test]
    fn online_restore_refuses_a_backup_before_the_change_feed() {
        let _permit = acquire_db_permit();
        let missing = CHANGE_FEED_FAMILIES;
        let families: Vec<_> = MAP_NAMES
            .into_iter()
            .filter(|name| !missing.contains(name))
            .collect();
        assert_eq!(families.len(), MAP_NAMES.len() - missing.len());
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        put_event(&store);
        add_backup_with_families(backup.path(), &families);
        let before = RestoreState::read(&store, data.path(), backup.path());
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected \
                 column families [], missing column families [\"dai change feed\", \
                 \"dai change feed heads\"]; nothing was restored"
            )
        );
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    #[test]
    fn online_restore_refuses_a_backup_before_the_devices_of_accounts() {
        let _permit = acquire_db_permit();
        let families: Vec<_> = MAP_NAMES
            .into_iter()
            .filter(|name| *name != ACCOUNT_DEVICE_FAMILY)
            .collect();
        assert_eq!(families.len(), MAP_NAMES.len() - 1);
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        put_event(&store);
        add_backup_with_families(backup.path(), &families);
        let before = RestoreState::read(&store, data.path(), backup.path());
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected \
                 column families [], missing column families [\"dai account devices\"]; nothing \
                 was restored"
            )
        );
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    #[test]
    fn online_restore_refuses_a_backup_before_the_coverage() {
        let _permit = acquire_db_permit();
        let missing = COVERAGE_FAMILIES;
        let families: Vec<_> = MAP_NAMES
            .into_iter()
            .filter(|name| !missing.contains(name))
            .collect();
        assert_eq!(families.len(), MAP_NAMES.len() - missing.len());
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        put_event(&store);
        add_backup_with_families(backup.path(), &families);
        let before = RestoreState::read(&store, data.path(), backup.path());
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected \
                 column families [], missing column families [\"dai coverage daily\", \
                 \"dai coverage state\"]; nothing was restored"
            )
        );
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    /// A backup without the families of the DAI checks is refused, naming
    /// them, and nothing is restored.
    #[test]
    fn online_restore_refuses_a_backup_before_the_checks() {
        let _permit = acquire_db_permit();
        let missing = CHECK_FAMILIES;
        let families: Vec<_> = MAP_NAMES
            .into_iter()
            .filter(|name| !missing.contains(name))
            .collect();
        assert_eq!(families.len(), MAP_NAMES.len() - missing.len());
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        put_event(&store);
        add_backup_with_families(backup.path(), &families);
        let before = RestoreState::read(&store, data.path(), backup.path());
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected \
                 column families [], missing column families [\"dai check matches\", \
                 \"dai check settings\", \"dai check state\"]; nothing was restored"
            )
        );
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    /// A backup without the families of the merges without an operator is
    /// refused, naming them, and nothing is restored.
    #[test]
    fn online_restore_refuses_a_backup_before_the_automatic_merges() {
        let _permit = acquire_db_permit();
        let missing = AUTO_MERGE_FAMILIES;
        let families: Vec<_> = MAP_NAMES
            .into_iter()
            .filter(|name| !missing.contains(name))
            .collect();
        assert_eq!(families.len(), MAP_NAMES.len() - missing.len());
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        put_event(&store);
        add_backup_with_families(backup.path(), &families);
        let before = RestoreState::read(&store, data.path(), backup.path());
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected \
                 column families [], missing column families [\"dai host macs\", \
                 \"dai merge blocks\", \"dai merge queue\"]; nothing was restored"
            )
        );
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    /// A backup without the families of the logon sessions of endpoints is
    /// refused, naming them, and nothing is restored.
    #[test]
    fn online_restore_refuses_a_backup_before_the_logon_sessions() {
        let _permit = acquire_db_permit();
        let missing = LOGON_SESSION_FAMILIES;
        let families: Vec<_> = MAP_NAMES
            .into_iter()
            .filter(|name| !missing.contains(name))
            .collect();
        assert_eq!(families.len(), MAP_NAMES.len() - missing.len());
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        put_event(&store);
        add_backup_with_families(backup.path(), &families);
        let before = RestoreState::read(&store, data.path(), backup.path());
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected \
                 column families [], missing column families [\"dai account sessions\", \
                 \"dai logon sessions\"]; nothing was restored"
            )
        );
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    /// A backup without the family of the binding evidence of endpoints is
    /// refused, naming it, and nothing is restored.
    #[test]
    fn online_restore_refuses_a_backup_before_the_host_evidence() {
        let _permit = acquire_db_permit();
        let families: Vec<_> = MAP_NAMES
            .into_iter()
            .filter(|name| *name != HOST_EVIDENCE_FAMILY)
            .collect();
        assert_eq!(families.len(), MAP_NAMES.len() - 1);
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        put_event(&store);
        add_backup_with_families(backup.path(), &families);
        let before = RestoreState::read(&store, data.path(), backup.path());
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected \
                 column families [], missing column families [\"dai host evidence\"]; nothing \
                 was restored"
            )
        );
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    /// A backup without the families that domain controllers fill is
    /// refused, naming them, and nothing is restored.
    #[test]
    fn online_restore_refuses_a_backup_before_the_domains() {
        let _permit = acquire_db_permit();
        let families: Vec<_> = MAP_NAMES
            .into_iter()
            .filter(|name| !DOMAIN_FAMILIES.contains(name))
            .collect();
        assert_eq!(families.len(), MAP_NAMES.len() - DOMAIN_FAMILIES.len());
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        put_event(&store);
        add_backup_with_families(backup.path(), &families);
        let before = RestoreState::read(&store, data.path(), backup.path());
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected \
                 column families [], missing column families [\"dai account sids\", \
                 \"dai domains\"]; nothing was restored"
            )
        );
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    /// A backup without the family of the unregistered addresses endpoints report
    /// is refused, naming it, and nothing is restored.
    #[test]
    fn online_restore_refuses_a_backup_before_the_host_ranges() {
        let _permit = acquire_db_permit();
        let families: Vec<_> = MAP_NAMES
            .into_iter()
            .filter(|name| *name != HOST_RANGE_FAMILY)
            .collect();
        assert_eq!(families.len(), MAP_NAMES.len() - 1);
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        put_event(&store);
        add_backup_with_families(backup.path(), &families);
        let before = RestoreState::read(&store, data.path(), backup.path());
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected \
                 column families [], missing column families [\"dai host ranges\"]; nothing \
                 was restored"
            )
        );
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    /// A backup without the families of the privileged groups and the account
    /// changes is refused, naming them, and nothing is restored.
    #[test]
    fn online_restore_refuses_a_backup_before_the_privileged_groups() {
        let _permit = acquire_db_permit();
        let families: Vec<_> = MAP_NAMES
            .into_iter()
            .filter(|name| !PRIVILEGED_FAMILIES.contains(name))
            .collect();
        assert_eq!(families.len(), MAP_NAMES.len() - PRIVILEGED_FAMILIES.len());
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        put_event(&store);
        add_backup_with_families(backup.path(), &families);
        let before = RestoreState::read(&store, data.path(), backup.path());
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected \
                 column families [], missing column families [\"dai account changes\", \
                 \"dai privileged baselines\", \"dai privileged members\"]; nothing was restored"
            )
        );
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    /// A backup without the families that link DUIDs to endpoints is refused, naming
    /// them, and nothing is restored.
    #[test]
    fn online_restore_refuses_a_backup_before_the_linked_duids() {
        let _permit = acquire_db_permit();
        let families: Vec<_> = MAP_NAMES
            .into_iter()
            .filter(|name| !DUID_FAMILIES.contains(name))
            .collect();
        assert_eq!(families.len(), MAP_NAMES.len() - DUID_FAMILIES.len());
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        put_event(&store);
        add_backup_with_families(backup.path(), &families);
        let before = RestoreState::read(&store, data.path(), backup.path());
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected \
                 column families [], missing column families [\"dai duid devices\", \
                 \"dai late dhcpv6 replies\"]; nothing was restored"
            )
        );
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    /// A backup without the family of what the leases of a DUID showed is refused,
    /// naming it, and nothing is restored.
    #[test]
    fn online_restore_refuses_a_backup_before_the_duid_sightings() {
        let _permit = acquire_db_permit();
        let families: Vec<_> = MAP_NAMES
            .into_iter()
            .filter(|name| *name != DUID_SIGHTING_FAMILY)
            .collect();
        assert_eq!(families.len(), MAP_NAMES.len() - 1);
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        put_event(&store);
        add_backup_with_families(backup.path(), &families);
        let before = RestoreState::read(&store, data.path(), backup.path());
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected \
                 column families [], missing column families [\"dai duid sightings\"]; \
                 nothing was restored"
            )
        );
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    /// A backup without the families of the matches of members and the
    /// newly opened ports is refused, naming them, and nothing is restored.
    #[test]
    fn online_restore_refuses_a_backup_before_the_port_alerts() {
        let _permit = acquire_db_permit();
        let families: Vec<_> = MAP_NAMES
            .into_iter()
            .filter(|name| !ALERT_FAMILIES.contains(name))
            .collect();
        assert_eq!(families.len(), MAP_NAMES.len() - ALERT_FAMILIES.len());
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        put_event(&store);
        add_backup_with_families(backup.path(), &families);
        let before = RestoreState::read(&store, data.path(), backup.path());
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected \
                 column families [], missing column families [\"dai check account matches\", \
                 \"dai host port alerts\"]; nothing was restored"
            )
        );
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    /// A backup without the family of the channels is refused by id and as the
    /// latest, naming it, and the channels of the running database stay.
    #[test]
    fn online_restore_refuses_a_backup_before_the_channels() {
        let _permit = acquire_db_permit();
        let families: Vec<_> = MAP_NAMES
            .into_iter()
            .filter(|name| *name != CHANNEL_FAMILY)
            .collect();
        assert_eq!(families.len(), MAP_NAMES.len() - 1);
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        put_event(&store);
        let line = channel_fields("line", None);
        store.read().unwrap().channels_map().add(1, &line).unwrap();
        let channels = store.read().unwrap().channels_map().list(1).unwrap();
        add_backup_with_families(backup.path(), &families);
        let before = RestoreState::read(&store, data.path(), backup.path());

        let expected = format!(
            "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected \
             column families [], missing column families [\"channels\"]; nothing was restored"
        );
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(error.to_string(), expected);
        let error = store
            .write()
            .unwrap()
            .restore_from_latest_backup()
            .unwrap_err();
        assert_eq!(error.to_string(), expected);
        assert_eq!(
            store.read().unwrap().channels_map().list(1).unwrap(),
            channels
        );
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    /// A backup without the family of the packet holds is refused by id and as
    /// the latest, naming it, and the holds of the running database stay.
    #[test]
    fn online_restore_refuses_a_backup_before_the_packet_holds() {
        let _permit = acquire_db_permit();
        let families: Vec<_> = MAP_NAMES
            .into_iter()
            .filter(|name| *name != PACKET_HOLD_FAMILY)
            .collect();
        assert_eq!(families.len(), MAP_NAMES.len() - 1);
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        put_event(&store);
        let hold = packet_hold(1);
        let holds = || store.read().unwrap().packet_holds_map().list(1).unwrap();
        store
            .read()
            .unwrap()
            .packet_holds_map()
            .add(1, &hold)
            .unwrap();
        add_backup_with_families(backup.path(), &families);
        let before = RestoreState::read(&store, data.path(), backup.path());

        let expected = format!(
            "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected \
             column families [], missing column families [\"packet_holds\"]; nothing was restored"
        );
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(error.to_string(), expected);
        let error = store
            .write()
            .unwrap()
            .restore_from_latest_backup()
            .unwrap_err();
        assert_eq!(error.to_string(), expected);
        assert_eq!(holds(), [hold]);
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    /// A backup without the counted `IPv6` addresses, without the times of the
    /// exclusions, or without both is refused by id and as the latest, naming what it
    /// lacks, and nothing is restored.
    #[test]
    fn online_restore_refuses_a_backup_before_the_neighbor_discovery_state() {
        let _permit = acquire_db_permit();
        let [exclusions, macs] = NDP_FAMILIES;
        for missing in [vec![exclusions], vec![macs], NDP_FAMILIES.to_vec()] {
            let families: Vec<_> = MAP_NAMES
                .into_iter()
                .filter(|name| !missing.contains(name))
                .collect();
            assert_eq!(families.len(), MAP_NAMES.len() - missing.len());
            let data = tempfile::tempdir().unwrap();
            let backup = tempfile::tempdir().unwrap();
            let store = open_current_store(data.path(), backup.path());
            put_event(&store);
            add_backup_with_families(backup.path(), &families);
            let before = RestoreState::read(&store, data.path(), backup.path());

            let names: Vec<_> = missing.iter().map(|name| format!("\"{name}\"")).collect();
            let expected = format!(
                "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected \
                 column families [], missing column families [{}]; nothing was restored",
                names.join(", ")
            );
            let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
            assert_eq!(error.to_string(), expected);
            let error = store
                .write()
                .unwrap()
                .restore_from_latest_backup()
                .unwrap_err();
            assert_eq!(error.to_string(), expected);
            assert_eq!(live_event_count(&store), 1);
            assert_still_open(&store, data.path(), backup.path(), &before);
        }
    }

    /// A backup without the scenario lists, without the scenario statuses, or
    /// without both is refused by id and as the latest, naming what it lacks,
    /// and nothing is restored.
    #[test]
    fn online_restore_refuses_a_backup_before_the_detection_scenarios() {
        let _permit = acquire_db_permit();
        let [lists, statuses] = SCENARIO_FAMILIES;
        for missing in [vec![lists], vec![statuses], SCENARIO_FAMILIES.to_vec()] {
            let families: Vec<_> = MAP_NAMES
                .into_iter()
                .filter(|name| !missing.contains(name))
                .collect();
            assert_eq!(families.len(), MAP_NAMES.len() - missing.len());
            let data = tempfile::tempdir().unwrap();
            let backup = tempfile::tempdir().unwrap();
            let store = open_current_store(data.path(), backup.path());
            put_event(&store);
            store_scenarios(&store.read().unwrap(), 7);
            let stored = scenarios_of(&store, 7);
            add_backup_with_families(backup.path(), &families);
            let before = RestoreState::read(&store, data.path(), backup.path());

            let names: Vec<_> = missing.iter().map(|name| format!("\"{name}\"")).collect();
            let expected = format!(
                "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected \
                 column families [], missing column families [{}]; nothing was restored",
                names.join(", ")
            );
            let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
            assert_eq!(error.to_string(), expected);
            let error = store
                .write()
                .unwrap()
                .restore_from_latest_backup()
                .unwrap_err();
            assert_eq!(error.to_string(), expected);
            assert_eq!(live_event_count(&store), 1);
            assert_eq!(scenarios_of(&store, 7), stored);
            assert_still_open(&store, data.path(), backup.path(), &before);
        }
    }

    /// A backup without the families of the metrics, as every one of an earlier
    /// release, is refused by id and as the latest, naming them, and the metrics of
    /// the running database stay.
    #[test]
    fn online_restore_refuses_a_backup_before_the_metrics() {
        let _permit = acquire_db_permit();
        let families: Vec<_> = MAP_NAMES
            .into_iter()
            .filter(|name| !METRIC_FAMILIES.contains(name))
            .collect();
        assert_eq!(families.len(), MAP_NAMES.len() - METRIC_FAMILIES.len());
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        put_event(&store);
        let values = DataStoreMinute {
            customer_id: Some(1),
            answered: true,
        };
        let row = PolledMinute::DataStore {
            host: "host".to_string(),
            key: "giganto".to_string(),
            end: 60_000_000_000,
            values,
        };
        store
            .read()
            .unwrap()
            .metrics_map()
            .store_polled_minutes(&[row])
            .unwrap();
        add_backup_with_families(backup.path(), &families);
        let before = RestoreState::read(&store, data.path(), backup.path());

        let names = METRIC_FAMILIES.map(|name| format!("\"{name}\""));
        let expected = format!(
            "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected \
             column families [], missing column families [{}]; nothing was restored",
            names.join(", ")
        );
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(error.to_string(), expected);
        let error = store
            .write()
            .unwrap()
            .restore_from_latest_backup()
            .unwrap_err();
        assert_eq!(error.to_string(), expected);
        {
            let store = store.read().unwrap();
            let table = store.metrics_map();
            let sources = table.minute_sources(None).unwrap();
            let [source] = sources.as_slice() else {
                panic!("one source has rows");
            };
            let row = table.latest_minute(source).unwrap().unwrap();
            assert_eq!(row.values, MetricMinuteValues::DataStore(values));
        }
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    /// Stores something in every family of the alerts and their settings.
    fn fill_health_families(store: &Store) {
        let alerts = store.alerts_map();
        let alert = NewAlert {
            customer_id: Some(1),
            level: AlertLevel::Critical,
            condition: AlertCondition::CpuUsage {
                host: "host".to_string(),
                percent: AlertValue::new(97.5),
            },
            thresholds: AlertThresholds::default(),
            last_value: 1,
            opened: 2,
        };
        alerts.open_alert(&alert).unwrap();

        let mut own = HostAlertThresholds::default();
        let level = (AlertKind::CpuUsage, AlertLevel::Warning);
        own.levels.insert(level, AlertThreshold::at(50.0));
        let thresholds = store.alert_thresholds_map();
        let revision = thresholds.host("host").unwrap().revision;
        thresholds.set_host("host", &own, revision).unwrap();

        // This also leaves an excluded period.
        let pause = AlertPause {
            start: 1,
            end: 2,
            reason: "maintenance".to_string(),
        };
        let pauses = store.alert_pauses_map();
        let revision = pauses.get("host", 0).unwrap().revision;
        pauses.set("host", &pause, revision).unwrap();

        let hosts = store.monitored_hosts_map();
        hosts.record_unregistered("host", 1).unwrap();
        hosts.record_component("host", "roxyd", 1).unwrap();

        let channels = store.channels_map();
        let id = channels.add(1, &channel_fields("line", None)).unwrap();
        let revision = channels.watched(1).unwrap().revision;
        channels.set_watched(1, id, true, revision).unwrap();
    }

    /// A key and its value.
    type RawRow = (Box<[u8]>, Box<[u8]>);

    /// The rows of each family of the alerts and their settings.
    fn health_rows(store: &Store) -> Vec<Vec<RawRow>> {
        let db = store.states.db();
        HEALTH_FAMILIES
            .into_iter()
            .map(|name| {
                let cf = db.cf_handle(name).unwrap();
                db.iterator_cf(cf, rocksdb::IteratorMode::Start)
                    .collect::<Result<_, _>>()
                    .unwrap()
            })
            .collect()
    }

    /// A backup without the families of the alerts, as every one of an earlier
    /// release, is refused by id and as the latest, naming them, and those of the
    /// running database stay.
    #[test]
    fn online_restore_refuses_a_backup_before_the_alerts() {
        let _permit = acquire_db_permit();
        let families: Vec<_> = MAP_NAMES
            .into_iter()
            .filter(|name| !HEALTH_FAMILIES.contains(name))
            .collect();
        assert_eq!(families.len(), MAP_NAMES.len() - HEALTH_FAMILIES.len());
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        put_event(&store);
        fill_health_families(&store.read().unwrap());
        let rows = health_rows(&store.read().unwrap());
        add_backup_with_families(backup.path(), &families);
        let before = RestoreState::read(&store, data.path(), backup.path());

        let names = HEALTH_FAMILIES.map(|name| format!("\"{name}\""));
        let expected = format!(
            "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected \
             column families [], missing column families [{}]; nothing was restored",
            names.join(", ")
        );
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(error.to_string(), expected);
        let error = store
            .write()
            .unwrap()
            .restore_from_latest_backup()
            .unwrap_err();
        assert_eq!(error.to_string(), expected);
        assert_eq!(health_rows(&store.read().unwrap()), rows);
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    /// A backup holds the alerts, their settings and what goes with them, and
    /// restoring it brings back what was changed since.
    #[test]
    fn restoring_a_backup_brings_back_the_alerts_and_their_settings() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        fill_health_families(&store.read().unwrap());
        let backed_up = health_rows(&store.read().unwrap());
        assert!(backed_up.iter().all(|rows| !rows.is_empty()));
        create(&store, true, 3).unwrap();
        {
            let store = store.read().unwrap();
            assert!(store.alerts_map().customer_deletion_step(1).unwrap());
            store.monitored_hosts_map().remove_host("host", 1).unwrap();
            store.channels_map().remove_all(1).unwrap();
            let changed = health_rows(&store);
            assert!(changed.iter().zip(&backed_up).all(|(a, b)| a != b));
        }

        restore(&store, Some(1)).unwrap();

        assert_eq!(health_rows(&store.read().unwrap()), backed_up);
    }

    /// A backup holds the scenario lists and the statuses with their customers.
    #[test]
    fn restoring_a_backup_brings_back_the_detection_scenarios() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        store_scenarios(&store.read().unwrap(), 7);
        store_scenarios(&store.read().unwrap(), 8);
        let read = || [scenarios_of(&store, 7), scenarios_of(&store, 8)];
        let stored = read();
        for (list, statuses) in &stored {
            assert!(list.is_some());
            assert_eq!(statuses.len(), 1);
            assert_eq!(statuses[0].report.scenarios.len(), 1);
        }
        create(&store, true, 3).unwrap();
        assert_eq!(
            store.read().unwrap().remove_customer_scenarios(7).unwrap(),
            (true, 1)
        );
        assert_eq!(read(), [(None, Vec::new()), stored[1].clone()]);

        store.write().unwrap().restore_from_backup(1).unwrap();
        assert_eq!(read(), stored);
    }

    type StoredScenarios = (
        Option<crate::DetectionScenarioList>,
        Vec<crate::EngineScenarioStatus>,
    );

    fn scenarios_of(store: &Arc<RwLock<Store>>, customer_id: u32) -> StoredScenarios {
        let store = store.read().unwrap();
        (
            store.detection_scenarios_map().get(customer_id).unwrap(),
            store.scenario_statuses(customer_id).unwrap(),
        )
    }

    /// Stores a list of one scenario for customer `customer_id`, and a node of
    /// it with a Semi-supervised Engine that reports on the scenario.
    fn store_scenarios(store: &Store, customer_id: u32) {
        let id = uuid::Uuid::from_u128(customer_id.into());
        store
            .detection_scenarios_map()
            .replace(
                customer_id,
                4,
                vec![DetectionScenario {
                    id,
                    revision: 2,
                    name: "large upload".to_string(),
                    category: Some(EventCategory::Exfiltration),
                    state: ScenarioState::Trial,
                    rule: "title: large upload\n".to_string(),
                }],
            )
            .unwrap();
        let mut node = sensor_node(customer_id, &format!("engine-{customer_id}"));
        node.agents[0].key = "hog".to_string();
        node.agents[0].kind = AgentKind::SemiSupervised;
        let node_id = store.node_map().put(&node).unwrap();
        store
            .set_scenario_status_report(
                &ModelInstance {
                    node_id,
                    agent_key: "hog".to_string(),
                },
                &ScenarioStatusReport {
                    list_revision: 4,
                    scenarios: vec![ScenarioStatus {
                        id,
                        revision: 2,
                        state: ScenarioState::Trial,
                        error: None,
                        days: Vec::new(),
                        samples: Vec::new(),
                    }],
                },
                jiff::Timestamp::from_second(i64::from(customer_id)).unwrap(),
            )
            .unwrap();
    }

    fn packet_hold(id: u128) -> PacketHold {
        let time = |text: &str| text.parse().unwrap();
        PacketHold {
            id: uuid::Uuid::from_u128(id),
            sensors: vec!["sensor2".to_string(), "sensor1".to_string()],
            start: time("2026-12-24T01:02:03.123456789Z"),
            end: time("2026-12-24T02:00:00.000000001Z"),
            memo: "case".to_string(),
            marked_by: "alice".to_string(),
            marked_at: time("2026-12-25T00:00:00.5Z"),
        }
    }

    /// A backup holds the packet holds of every customer, and restoring it
    /// brings back those removed since and loses those added since.
    #[test]
    fn restoring_a_backup_brings_back_the_packet_holds() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        let list = |customer_id| {
            let store = store.read().unwrap();
            store.packet_holds_map().list(customer_id).unwrap()
        };
        {
            let store = store.read().unwrap();
            let table = store.packet_holds_map();
            for (customer_id, id) in [(1, 1), (1, 2), (2, 1)] {
                table.add(customer_id, &packet_hold(id)).unwrap();
            }
        }
        let backed_up = [vec![packet_hold(1), packet_hold(2)], vec![packet_hold(1)]];
        assert_eq!([list(1), list(2)], backed_up);
        create(&store, true, 3).unwrap();
        {
            let store = store.read().unwrap();
            let table = store.packet_holds_map();
            table.remove(1, packet_hold(1).id).unwrap();
            table.add(1, &packet_hold(3)).unwrap();
            table.remove_all(2).unwrap();
        }
        assert_eq!(list(1), [packet_hold(2), packet_hold(3)]);
        assert_eq!(list(2), []);

        restore(&store, Some(1)).unwrap();

        assert_eq!([list(1), list(2)], backed_up);
    }

    /// A backup holds the state of the installation backups and the alerts about
    /// them, and each way to restore it brings them back.
    #[test]
    fn restoring_a_backup_brings_back_the_installation_backup_state() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        let read = |store: &Arc<RwLock<Store>>| {
            let store = store.read().unwrap();
            let all = crate::AlertScope::all();
            (
                store.installation_backups().state().unwrap(),
                store.alerts_map().open_alerts(&all).unwrap(),
            )
        };
        create(&store, true, 3).unwrap();
        let empty = read(&store);
        {
            let store = store.read().unwrap();
            let backups = store.installation_backups();
            backups.set_counting_start(5).unwrap();
            backups
                .start_run(BackupKind::Set, uuid::Uuid::from_u128(1), 6)
                .unwrap();
            for condition in [
                AlertCondition::BackupSetOverdue {
                    last_completed: Some(1),
                },
                AlertCondition::BackupDeltaOverdue {
                    last_completed: None,
                },
                AlertCondition::BackupDataIncomplete {
                    host: "host".to_string(),
                    data: BackupData::InvestigationAgent,
                    last_complete: Some(2),
                },
            ] {
                let alert = NewAlert {
                    customer_id: None,
                    level: AlertLevel::Critical,
                    condition,
                    thresholds: AlertThresholds::default(),
                    last_value: 1,
                    opened: 2,
                };
                store.alerts_map().open_alert(&alert).unwrap();
            }
        }
        let filled = read(&store);
        assert!(filled.0.set.run.is_some());
        assert_eq!(filled.1.len(), 3);
        // The journal carries the state into a backup without a flush.
        create(&store, false, 3).unwrap();

        restore(&store, Some(1)).unwrap();
        assert_eq!(read(&store), empty);
        restore(&store, Some(2)).unwrap();
        assert_eq!(read(&store), filled);

        drop(store);
        for (id, expected) in [(1, empty), (2, filled)] {
            restore_states_offline(data.path(), backup.path(), id).unwrap();
            let store = open_current_store(data.path(), backup.path());
            assert_eq!(read(&store), expected);
        }
    }

    /// A restore brings back the restore record of the backup: with the mode
    /// on, released, or none at all. Neither a backup nor a restore changes it
    /// otherwise.
    #[test]
    fn restoring_a_backup_brings_back_its_restore_record() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        let record = || store.read().unwrap().restore_record().unwrap();
        let time = |second| jiff::Timestamp::new(second, 123_456_789).unwrap();

        create(&store, true, 3).unwrap();
        assert_eq!(record(), None);
        store
            .read()
            .unwrap()
            .record_restore(time(2), time(1))
            .unwrap();
        let on = record();
        assert!(on.as_ref().unwrap().confirmation_mode);
        // The journal carries the record into a backup without a flush.
        create(&store, false, 3).unwrap();
        assert_eq!(record(), on);
        store.read().unwrap().release_confirmation_mode().unwrap();
        let released = record();
        assert!(!released.as_ref().unwrap().confirmation_mode);
        create(&store, true, 3).unwrap();
        store
            .read()
            .unwrap()
            .record_restore(time(4), time(3))
            .unwrap();

        restore(&store, Some(2)).unwrap();
        assert_eq!(record(), on);
        restore(&store, None).unwrap();
        assert_eq!(record(), released);
        restore(&store, Some(1)).unwrap();
        assert_eq!(record(), None);

        drop(store);
        for (id, expected) in [(2, on), (3, released), (1, None)] {
            restore_states_offline(data.path(), backup.path(), id).unwrap();
            let store = open_current_store(data.path(), backup.path());
            assert_eq!(store.read().unwrap().restore_record().unwrap(), expected);
        }
    }

    /// A backup of the `0.103.0` release, which has the sites and their history
    /// and the counts of engines in the retired families, is refused by id and
    /// as the latest, naming the families it lacks, and the sites of the
    /// running database stay.
    #[test]
    fn online_restore_refuses_a_backup_with_the_retired_site_families() {
        let _permit = acquire_db_permit();
        let families: Vec<_> = MAP_NAMES
            .into_iter()
            .map(name_until_0_103_0)
            .chain([RETIRED_RESPONSE_FAMILY])
            .collect();
        assert!(
            RETIRED_SITE_FAMILIES
                .iter()
                .chain(&RETIRED_COUNT_FAMILIES)
                .chain(&[RETIRED_RESPONSE_FAMILY])
                .all(|name| families.contains(name) && !MAP_NAMES.contains(name))
        );
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        put_event(&store);
        let sites = || store.read().unwrap().dai_sites(1).unwrap();
        store.read().unwrap().ensure_default_site(1).unwrap();
        let stored = sites();
        assert_eq!(stored.len(), 1);
        add_backup_with_families(backup.path(), &families);
        let before = RestoreState::read(&store, data.path(), backup.path());

        let expected = format!(
            "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected column \
             families [{UNEXPECTED_FAMILIES}], missing column families \
             [\"{JOB_FAMILY}\", \"dai customer sites\", \"dai sensor gaps\", \
             \"dai sensor kind receipts\", \"dai sensor site history\", \
             \"engine exclusion reports\", \"signature truncation sums\"]; nothing was restored"
        );
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(error.to_string(), expected);
        let error = store
            .write()
            .unwrap()
            .restore_from_latest_backup()
            .unwrap_err();
        assert_eq!(error.to_string(), expected);
        assert_eq!(sites(), stored);
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    /// A backup with the counts of engines in the earlier form, without a
    /// customer, is refused by id and as the latest, naming the families it
    /// lacks, and the counts of the running database stay as they are.
    #[test]
    fn online_restore_refuses_a_backup_with_the_retired_count_families() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        put_event(&store);
        let day = jiff::civil::date(2026, 3, 14);
        store_engine_counts(&store.read().unwrap(), 7, day);
        let counts = || {
            let store = store.read().unwrap();
            (
                store.signature_truncation_daily(day, Some(&[7])).unwrap(),
                store.engine_exclusion_totals(7).unwrap(),
            )
        };
        let stored = counts();
        assert_eq!((stored.0.len(), stored.1.len()), (1, 1));
        add_backup_with_families(backup.path(), &families_with_the_retired_count_families());
        let before = RestoreState::read(&store, data.path(), backup.path());

        let expected = format!(
            "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected column \
             families [\"engine exclusion counts\", \"signature truncation daily\"], missing \
             column families [\"engine exclusion reports\", \"signature truncation sums\"]; \
             nothing was restored"
        );
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(error.to_string(), expected);
        let error = store
            .write()
            .unwrap()
            .restore_from_latest_backup()
            .unwrap_err();
        assert_eq!(error.to_string(), expected);
        assert_eq!(counts(), stored);
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    /// The receipts of the sensors name their customer, so a backup from before,
    /// which has them in another family, is refused by id and as the latest, and
    /// nothing is restored.
    #[test]
    fn online_restore_refuses_a_backup_with_the_receipts_without_customers() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        put_event(&store);
        let families = || {
            MAP_NAMES.into_iter().map(|name| match name {
                KIND_RECEIPT_FAMILY => RETIRED_KIND_STATE_FAMILY,
                name => name,
            })
        };
        assert!(!MAP_NAMES.contains(&RETIRED_KIND_STATE_FAMILY));
        assert!(families().any(|name| name == RETIRED_KIND_STATE_FAMILY));
        add_backup_with_families(backup.path(), &families().collect::<Vec<_>>());
        let before = RestoreState::read(&store, data.path(), backup.path());
        let expected = format!(
            "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected column \
             families [\"dai sensor kind state\"], missing column families \
             [\"dai sensor kind receipts\"]; nothing was restored"
        );
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(error.to_string(), expected);
        let error = store
            .write()
            .unwrap()
            .restore_from_latest_backup()
            .unwrap_err();
        assert_eq!(error.to_string(), expected);
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    /// The gaps of the sensors have their customer in the key, so a backup from
    /// before is refused, and the gaps stay as they are.
    #[test]
    fn online_restore_refuses_a_backup_with_the_gaps_without_customers() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        let families: Vec<&str> = MAP_NAMES
            .into_iter()
            .filter(|name| *name != SENSOR_DEPARTURE_FAMILY)
            .map(|name| match name {
                SENSOR_GAP_FAMILY => RETIRED_GAP_FAMILY,
                name => name,
            })
            .collect();
        assert_eq!(families.len(), MAP_NAMES.len() - 1);
        add_backup_with_families(backup.path(), &families);
        let before = RestoreState::read(&store, data.path(), backup.path());
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected column \
                 families [\"dai catchup gaps\"], missing column families \
                 [\"dai sensor departures\", \"dai sensor gaps\"]; nothing was restored"
            )
        );
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    /// A backup from before the slots with observations left out were recorded is
    /// refused by id and as the latest, and nothing is restored.
    #[test]
    fn online_restore_refuses_a_backup_before_the_cut_slots() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        put_event(&store);
        let families: Vec<&str> = MAP_NAMES
            .into_iter()
            .filter(|name| !CUT_SLOT_FAMILIES.contains(name))
            .collect();
        assert_eq!(families.len(), MAP_NAMES.len() - 2);
        add_backup_with_families(backup.path(), &families);
        let before = RestoreState::read(&store, data.path(), backup.path());
        let expected = format!(
            "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected column \
             families [], missing column families [\"dai cut slot notices\", \"dai cut slots\"]; nothing was restored"
        );
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(error.to_string(), expected);
        let error = store
            .write()
            .unwrap()
            .restore_from_latest_backup()
            .unwrap_err();
        assert_eq!(error.to_string(), expected);
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    /// A backup from before it was recorded what addresses sent and what sensors missed is
    /// refused by id and as the latest, and nothing is restored.
    #[test]
    fn online_restore_refuses_a_backup_before_the_watched_times() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        put_event(&store);
        let families: Vec<&str> = MAP_NAMES
            .into_iter()
            .filter(|name| !WATCHED_FAMILIES.contains(name))
            .collect();
        assert_eq!(families.len(), MAP_NAMES.len() - WATCHED_FAMILIES.len());
        add_backup_with_families(backup.path(), &families);
        let before = RestoreState::read(&store, data.path(), backup.path());
        let expected = format!(
            "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected column \
             families [], missing column families [\"dai fixed ip ends\", \"dai ip sent\", \"dai record gaps\"]; nothing was restored"
        );
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(error.to_string(), expected);
        let error = store
            .write()
            .unwrap()
            .restore_from_latest_backup()
            .unwrap_err();
        assert_eq!(error.to_string(), expected);
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    /// A backup holds the counts of engines with their customers.
    #[test]
    fn restoring_a_backup_brings_back_the_engine_counts() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        let day = jiff::civil::date(2026, 3, 14);
        store_engine_counts(&store.read().unwrap(), 7, day);
        let counts = || {
            let store = store.read().unwrap();
            (
                store.signature_truncation_daily(day, Some(&[7])).unwrap(),
                store.engine_exclusion_totals(7).unwrap(),
            )
        };
        let stored = counts();
        create(&store, true, 3).unwrap();
        assert_eq!(
            store
                .read()
                .unwrap()
                .remove_customer_engine_counts(7)
                .unwrap(),
            (1, 1)
        );
        assert_ne!(counts(), stored);

        store.write().unwrap().restore_from_backup(1).unwrap();
        assert_eq!(counts(), stored);
    }

    /// Stores a node of customer `customer_id` with a Semi-supervised Engine
    /// that reports a cut rule and an excluded entry on `day`.
    fn store_engine_counts(store: &Store, customer_id: u32, day: jiff::civil::Date) {
        let agent = crate::Agent::new(
            0,
            "hog".to_string(),
            crate::AgentKind::SemiSupervised,
            crate::AgentStatus::Enabled,
            None,
            None,
        )
        .unwrap();
        let node_id = store
            .node_map()
            .put(&crate::Node {
                id: 0,
                host_address: None,
                name: "node".to_string(),
                name_draft: None,
                profile: Some(crate::NodeProfile {
                    customer_id,
                    description: String::new(),
                    hostname: "node.example".to_string(),
                }),
                profile_draft: None,
                agents: vec![agent],
                external_services: Vec::new(),
                creation_time: jiff::Timestamp::UNIX_EPOCH,
            })
            .unwrap();
        let hog = ModelInstance {
            node_id,
            agent_key: "hog".to_string(),
        };
        store
            .network_lists_map()
            .replace(
                customer_id,
                1,
                vec![crate::NetworkListEntry {
                    id: 10,
                    name: "office".to_string(),
                    group: crate::HostNetworkGroup::new(Vec::new(), Vec::new(), Vec::new()),
                }],
                Vec::new(),
            )
            .unwrap();
        store
            .set_engine_exclusion_report(
                &hog,
                &EngineExclusionReport {
                    counts: vec![ExcludedCount {
                        entry: 10,
                        day,
                        count: 5,
                    }],
                },
            )
            .unwrap();
        let window = day
            .to_zoned_datetime(jiff::tz::TimeZone::UTC)
            .unwrap()
            .timestamp();
        store
            .set_signature_status_report(
                &hog,
                &SignatureStatusReport {
                    dropped_records: Vec::new(),
                    script_content: None,
                    yara: None,
                    kerberoasting: None,
                    listed_address_logon: None,
                    roasted_account_logon: None,
                    applied_revision: None,
                    first_seen_binary: None,
                    loaded: Vec::new(),
                    truncated: vec![TruncatedCount {
                        detection_model: DetectionModel::EtSignature,
                        key: TruncationKey::Rule {
                            source: SignatureSource::EtOpen,
                            rule_id: "1".to_string(),
                        },
                        origin: TruncationOrigin::Sensor("sensor".to_string()),
                        window_start: i64::try_from(window.as_nanosecond()).unwrap(),
                        count: 3,
                    }],
                    truncated_overflow: 0,
                    os_gated_skipped: Vec::new(),
                    home_net_fallback: false,
                    indicator_lists: Vec::new(),
                },
                window,
            )
            .unwrap();
    }

    fn channel_fields(name: &str, channel_vlan: Option<u16>) -> ChannelFields {
        ChannelFields {
            name: name.to_string(),
            segment: ChannelSegment::Decrypted,
            members: ["sensor1", "sensor2"]
                .map(|sensor| ChannelMember {
                    sensor: sensor.to_string(),
                    input_port: "0000:3b:00.0".to_string(),
                    channel_vlan,
                })
                .to_vec(),
            store_all: Some(true),
        }
    }

    /// A backup holds the channels of every customer, and restoring it brings
    /// back those changed, removed or added since.
    #[test]
    fn restoring_a_backup_brings_back_the_channels() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        let list = |customer_id| {
            let store = store.read().unwrap();
            store.channels_map().list(customer_id).unwrap()
        };
        {
            let store = store.read().unwrap();
            let table = store.channels_map();
            table.add(1, &channel_fields("tagged", Some(210))).unwrap();
            table.add(1, &channel_fields("untagged", None)).unwrap();
            table.add(2, &channel_fields("tagged", Some(210))).unwrap();
        }
        let backed_up = [list(1), list(2)];
        assert_eq!(backed_up.each_ref().map(Vec::len), [2, 1]);
        create(&store, true, 3).unwrap();
        {
            let store = store.read().unwrap();
            let table = store.channels_map();
            let changed = channel_fields("renamed", Some(20));
            table.update(1, &backed_up[0][0], &changed).unwrap();
            table.add(1, &channel_fields("new", Some(30))).unwrap();
            table.remove_all(2).unwrap();
        }
        assert_ne!([list(1), list(2)], backed_up);

        restore(&store, Some(1)).unwrap();

        assert_eq!([list(1), list(2)], backed_up);
    }

    fn sensor_node(customer_id: u32, hostname: &str) -> Node {
        Node {
            id: 0,
            name: hostname.to_string(),
            name_draft: None,
            profile: Some(NodeProfile {
                customer_id,
                description: String::new(),
                hostname: hostname.to_string(),
            }),
            profile_draft: None,
            agents: vec![Agent {
                node_id: 0,
                key: "piglet".to_string(),
                kind: AgentKind::Sensor,
                status: AgentStatus::Enabled,
                config: None,
                draft: None,
                installed_version: None,
                installed_commit: None,
                lifecycle: Lifecycle::NotInstalled,
                bound_addrs: Vec::new(),
                instance: None,
                run_as_root: false,
                run_as_root_draft: None,
                privilege_profile: None,
            }],
            external_services: Vec::new(),
            creation_time: jiff::Timestamp::UNIX_EPOCH,
            host_address: None,
        }
    }

    /// Stores nodes `a` and `b` of customer 1 and returns the ID of `a`.
    fn put_sensor_nodes(store: &Arc<RwLock<Store>>) -> u32 {
        let store = store.read().unwrap();
        let nodes = store.node_map();
        let id = nodes.put(&sensor_node(1, "a")).unwrap();
        nodes.put(&sensor_node(1, "b")).unwrap();
        id
    }

    /// Moves the node `id` of [`put_sensor_nodes`] to customer 2.
    fn move_sensor_node(store: &Arc<RwLock<Store>>, id: u32) {
        let store = store.read().unwrap();
        let mut nodes = store.node_map();
        let (old, _, _) = nodes.get_by_id(id).unwrap().unwrap();
        let mut new = old.clone();
        new.profile.as_mut().unwrap().customer_id = 2;
        nodes.update(id, &old.into(), &new.into()).unwrap();
    }

    /// Returns what the history says of customers 1 and 2 and of each of three
    /// names, over all time.
    fn sensor_customers(store: &Arc<RwLock<Store>>) -> Vec<SensorCustomerParts> {
        let store = store.read().unwrap();
        let table = store.sensor_customers_map();
        ["piglet.a", "piglet.b", "piglet.c"]
            .into_iter()
            .flat_map(|name| [(1, name), (2, name)])
            .map(|(customer, name)| table.parts(customer, name, i64::MIN..i64::MAX).unwrap())
            .collect()
    }

    /// A backup without the family of the sensor customers is refused by id and
    /// as the latest, naming it, and the history of the running database stays.
    #[test]
    fn online_restore_refuses_a_backup_before_the_sensor_customers() {
        let _permit = acquire_db_permit();
        let families: Vec<_> = MAP_NAMES
            .into_iter()
            .filter(|name| *name != SENSOR_CUSTOMER_FAMILY)
            .collect();
        assert_eq!(families.len(), MAP_NAMES.len() - 1);
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        put_event(&store);
        let id = put_sensor_nodes(&store);
        move_sensor_node(&store, id);
        let history = sensor_customers(&store);
        add_backup_with_families(backup.path(), &families);
        let before = RestoreState::read(&store, data.path(), backup.path());

        let expected = format!(
            "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected \
             column families [], missing column families [\"sensor_customers\"]; nothing was \
             restored"
        );
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(error.to_string(), expected);
        let error = store
            .write()
            .unwrap()
            .restore_from_latest_backup()
            .unwrap_err();
        assert_eq!(error.to_string(), expected);
        assert_eq!(sensor_customers(&store), history);
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    /// A backup holds the history of the customers of the sensors, and restoring
    /// it brings back what was changed, closed or added since.
    #[test]
    fn restoring_a_backup_brings_back_the_sensor_customers() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        let id = put_sensor_nodes(&store);
        let backed_up = sensor_customers(&store);
        // Customer 1 has one part of each of the two names, customer 2 none.
        let counts: Vec<_> = backed_up.iter().map(|of| of.parts.len()).collect();
        assert_eq!(counts, [1, 0, 1, 0, 0, 0]);
        create(&store, true, 3).unwrap();
        move_sensor_node(&store, id);
        {
            let store = store.read().unwrap();
            store.node_map().put(&sensor_node(2, "c")).unwrap();
            store.sensor_customers_map().forget_customer(1).unwrap();
        }
        let changed = sensor_customers(&store);
        let counts: Vec<_> = changed.iter().map(|of| of.parts.len()).collect();
        assert_eq!(counts, [0, 1, 0, 0, 0, 1]);

        restore(&store, Some(1)).unwrap();

        assert_eq!(sensor_customers(&store), backed_up);
    }

    /// Creates the data deletion job of customer 1 and returns it.
    fn create_deletion_job(store: &Arc<RwLock<Store>>) -> CustomerDataDeletionJob {
        let result = CustomerDataDeletionServiceResult {
            service: CustomerDataDeletionService::Review,
            host_fqdns: vec!["a".to_string()],
            status: CustomerDataDeletionStatus::InProgress,
            requested_at: 1,
            completed_at: None,
            error: None,
        };
        store
            .read()
            .unwrap()
            .create_customer_data_deletion_job(&CustomerDataDeletionJob::new(1, vec![result]))
            .unwrap()
    }

    fn deletion_job(store: &Arc<RwLock<Store>>) -> Option<CustomerDataDeletionJob> {
        let store = store.read().unwrap();
        store.customer_data_deletion_map().get(1).unwrap()
    }

    /// A backup holds the periods of the sensors in a data deletion job, and
    /// restoring it brings them back, also after the customer was removed from
    /// the history of the sensors.
    #[test]
    fn restoring_a_backup_brings_back_the_sensor_periods_of_a_deletion_job() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        let id = put_sensor_nodes(&store);
        move_sensor_node(&store, id);
        let job = create_deletion_job(&store);
        let periods: Vec<_> = job
            .sensor_periods
            .iter()
            .map(|of| (of.sensor.as_str(), of.periods.len()))
            .collect();
        assert_eq!(periods, [("piglet.a", 1), ("piglet.b", 1)]);
        assert!(job.sensor_periods[0].periods[0].end.is_some());
        create(&store, true, 3).unwrap();
        {
            let store = store.read().unwrap();
            store.sensor_customers_map().forget_customer(1).unwrap();
            store
                .customer_data_deletion_map()
                .put(&CustomerDataDeletionJob::new(1, Vec::new()))
                .unwrap();
        }
        assert_ne!(deletion_job(&store).as_ref(), Some(&job));

        restore(&store, Some(1)).unwrap();

        assert_eq!(deletion_job(&store), Some(job));
    }

    /// A backup with the data deletion jobs in the earlier form, without the
    /// periods of the sensors, is refused by id and as the latest, and the job of
    /// the running database stays.
    #[test]
    fn online_restore_refuses_a_backup_with_the_retired_job_family() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        put_event(&store);
        put_sensor_nodes(&store);
        let job = create_deletion_job(&store);
        add_backup_with_families(backup.path(), &families_with_the_retired_job_family());
        let before = RestoreState::read(&store, data.path(), backup.path());

        let expected = format!(
            "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected column \
             families [\"{RETIRED_JOB_FAMILY}\"], missing column families [\"{JOB_FAMILY}\"]; \
             nothing was restored"
        );
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(error.to_string(), expected);
        let error = store
            .write()
            .unwrap()
            .restore_from_latest_backup()
            .unwrap_err();
        assert_eq!(error.to_string(), expected);
        assert_eq!(deletion_job(&store), Some(job));
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    /// Returns the networks of customers 1 and 2, and the latest time at which
    /// each of their networks `office` and `lab` changed.
    #[allow(clippy::type_complexity)] // One tuple, compared as a whole.
    fn customer_networks(
        store: &Arc<RwLock<Store>>,
    ) -> (Vec<Option<OwnedNetworkSet>>, Vec<Option<jiff::Timestamp>>) {
        let store = store.read().unwrap();
        let table = store.customer_networks_map();
        let all = jiff::Timestamp::MIN..jiff::Timestamp::MAX;
        let changes = [(1, "office"), (1, "lab"), (2, "office"), (2, "lab")]
            .map(|(customer, name)| table.last_change(customer, name, all.clone()).unwrap());
        let networks = [1, 2].map(|customer| table.get(customer).unwrap());
        (networks.into(), changes.into())
    }

    /// Stores `office`, and `lab` if `lab` is given, as the networks of
    /// `customer`.
    fn put_networks(store: &Arc<RwLock<Store>>, customer: u32, office: &str, lab: Option<&str>) {
        let networks = [("office", Some(office)), ("lab", lab)]
            .into_iter()
            .filter_map(|(name, cidr)| {
                Some(OwnedNetwork {
                    name: name.to_string(),
                    network_type: NetworkType::Intranet,
                    group: HostNetworkGroup::new(vec![], vec![cidr?.parse().unwrap()], vec![]),
                })
            })
            .collect();
        let store = store.read().unwrap();
        store
            .customer_networks_map()
            .replace(customer, 1, networks)
            .unwrap();
    }

    /// A backup without the family of the network changes is refused by id and as
    /// the latest, naming it, and the times of the running database stay.
    #[test]
    fn online_restore_refuses_a_backup_before_the_network_changes() {
        let _permit = acquire_db_permit();
        let families: Vec<_> = MAP_NAMES
            .into_iter()
            .filter(|name| *name != NETWORK_CHANGE_FAMILY)
            .collect();
        assert_eq!(families.len(), MAP_NAMES.len() - 1);
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        put_event(&store);
        put_networks(&store, 1, "10.0.0.0/8", None);
        put_networks(&store, 1, "10.0.0.0/9", None);
        let stored = customer_networks(&store);
        assert!(stored.1[0].is_some());
        add_backup_with_families(backup.path(), &families);
        let before = RestoreState::read(&store, data.path(), backup.path());

        let expected = format!(
            "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected \
             column families [], missing column families [\"customer network changes\"]; \
             nothing was restored"
        );
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        assert_eq!(error.to_string(), expected);
        let error = store
            .write()
            .unwrap()
            .restore_from_latest_backup()
            .unwrap_err();
        assert_eq!(error.to_string(), expected);
        assert_eq!(customer_networks(&store), stored);
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data.path(), backup.path(), &before);
    }

    /// A backup holds the times at which networks changed, and restoring it
    /// brings back what was recorded or deleted since.
    #[test]
    fn restoring_a_backup_brings_back_the_network_changes() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        for customer in [1, 2] {
            put_networks(&store, customer, "10.0.0.0/8", Some("192.168.0.0/24"));
            put_networks(&store, customer, "10.0.0.0/9", Some("192.168.0.0/24"));
        }
        let backed_up = customer_networks(&store);
        let recorded: Vec<_> = backed_up.1.iter().map(Option::is_some).collect();
        assert_eq!(recorded, [true, false, true, false]);
        create(&store, true, 3).unwrap();
        put_networks(&store, 1, "10.0.0.0/10", None);
        {
            let store = store.read().unwrap();
            let table = store.customer_networks_map();
            assert!(table.remove(2).unwrap());
            table.forget_changes(2).unwrap();
        }
        let changed = customer_networks(&store);
        let recorded: Vec<_> = changed.1.iter().map(Option::is_some).collect();
        assert_eq!(recorded, [true, true, false, false]);
        assert_ne!(changed.1[0], backed_up.1[0]);

        restore(&store, Some(1)).unwrap();

        assert_eq!(customer_networks(&store), backed_up);
    }

    /// A backup that has every family of the current format and the family of
    /// a removed table, `hosts` or [`RETIRED_RESPONSE_FAMILY`], is refused by id
    /// and as the latest, naming that family, and nothing is restored.
    #[test]
    fn online_restore_refuses_a_backup_with_the_family_of_a_removed_table() {
        let _permit = acquire_db_permit();
        for removed in ["hosts", RETIRED_RESPONSE_FAMILY] {
            let data_dir = tempfile::tempdir().unwrap();
            let backup_dir = tempfile::tempdir().unwrap();
            let store = open_current_store(data_dir.path(), backup_dir.path());
            put_event(&store);
            let families: Vec<&str> = MAP_NAMES.into_iter().chain([removed]).collect();
            add_backup_with_families(backup_dir.path(), &families);
            let before = RestoreState::read(&store, data_dir.path(), backup_dir.path());
            let private_before = dir_entries(&private_dir(backup_dir.path(), 1));

            let expected = format!(
                "backup 1 is not in database format {DATABASE_FORMAT_VERSION}: unexpected \
                 column families [\"{removed}\"], missing column families []; nothing was \
                 restored"
            );
            let err = store
                .write()
                .expect("test holds no other locks")
                .restore_from_backup(1)
                .unwrap_err();
            assert_eq!(err.to_string(), expected);
            let err = store
                .write()
                .expect("test holds no other locks")
                .restore_from_latest_backup()
                .unwrap_err();
            assert_eq!(err.to_string(), expected);

            assert_eq!(
                dir_entries(&private_dir(backup_dir.path(), 1)),
                private_before
            );
            assert_eq!(live_event_count(&store), 1);
            assert_still_open(&store, data_dir.path(), backup_dir.path(), &before);
            drop(store);
            assert_eq!(event_count(data_dir.path(), backup_dir.path()), 2);
        }
    }

    #[test]
    fn online_restore_of_the_latest_refuses_without_falling_back() {
        latest_refuses_without_falling_back(|store| {
            store
                .write()
                .expect("test holds no other locks")
                .restore_from_latest_backup()
        });
    }

    #[test]
    fn online_restore_refuses_a_missing_backup_id() {
        let _permit = acquire_db_permit();
        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = open_current_store(data_dir.path(), backup_dir.path());
        put_event(&store);
        create(&store, true, 3).unwrap();
        let before = RestoreState::read(&store, data_dir.path(), backup_dir.path());
        assert_eq!(before.backup_ids, [1]);

        let err = store
            .write()
            .expect("test holds no other locks")
            .restore_from_backup(7)
            .unwrap_err();

        assert_eq!(err.to_string(), "no backup with id 7; nothing was restored");
        assert!(matches!(
            err.downcast_ref(),
            Some(RestoreRefusal::BackupNotFound { id: 7 })
        ));
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data_dir.path(), backup_dir.path(), &before);
        drop(store);
        assert_eq!(event_count(data_dir.path(), backup_dir.path()), 2);
    }

    #[test]
    fn online_restore_of_the_latest_refuses_when_there_is_no_backup() {
        let _permit = acquire_db_permit();
        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = open_current_store(data_dir.path(), backup_dir.path());
        put_event(&store);
        let before = RestoreState::read(&store, data_dir.path(), backup_dir.path());
        assert_eq!(before.backup_ids, Vec::<u32>::new());

        let err = store
            .write()
            .expect("test holds no other locks")
            .restore_from_latest_backup()
            .unwrap_err();

        assert_eq!(
            err.to_string(),
            "no backup to restore; nothing was restored"
        );
        assert!(matches!(err.downcast_ref(), Some(RestoreRefusal::NoBackup)));
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data_dir.path(), backup_dir.path(), &before);
        drop(store);
        assert_eq!(event_count(data_dir.path(), backup_dir.path()), 2);
    }

    #[test]
    fn online_restore_refuses_a_backup_whose_format_cannot_be_read() {
        let _permit = acquire_db_permit();
        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = open_current_store(data_dir.path(), backup_dir.path());
        put_event(&store);
        create(&store, true, 3).unwrap();

        // Keep the size, which is all the backup engine checks when it opens,
        // so backup 1 stays listed while its `CURRENT` names no manifest.
        let current = private_dir(backup_dir.path(), 1).join("CURRENT");
        let len = usize::try_from(std::fs::metadata(&current).unwrap().len()).unwrap();
        let mut garbage = vec![b'X'; len - 1];
        garbage.push(b'\n');
        std::fs::write(&current, garbage).unwrap();
        let before = RestoreState::read(&store, data_dir.path(), backup_dir.path());
        assert_eq!(before.backup_ids, [1]);

        let err = store
            .write()
            .expect("test holds no other locks")
            .restore_from_backup(1)
            .unwrap_err();

        let Some(refusal @ RestoreRefusal::UnknownFormat { id: 1, .. }) = err.downcast_ref() else {
            panic!("{err:?}");
        };
        assert!(std::error::Error::source(refusal).is_some());
        let err = err.to_string();
        assert!(
            err.starts_with("cannot determine the database format of backup 1: "),
            "{err}"
        );
        assert!(err.ends_with("; nothing was restored"), "{err}");
        assert_eq!(live_event_count(&store), 1);
        assert_still_open(&store, data_dir.path(), backup_dir.path(), &before);

        // Without `CURRENT`, the engine takes backup 1 for corrupt and no
        // longer lists it.
        std::fs::remove_file(&current).unwrap();
        let before = RestoreState::read(&store, data_dir.path(), backup_dir.path());
        assert_eq!(before.backup_ids, Vec::<u32>::new());

        let err = store
            .write()
            .expect("test holds no other locks")
            .restore_from_backup(1)
            .unwrap_err();

        assert_eq!(err.to_string(), "no backup with id 1; nothing was restored");
        assert_still_open(&store, data_dir.path(), backup_dir.path(), &before);
        drop(store);
        assert_eq!(event_count(data_dir.path(), backup_dir.path()), 3);
    }

    /// Each refusal reaches a caller of [`restore`] with its type, by ID and
    /// for the latest, and leaves the database open and unchanged.
    #[test]
    fn a_refused_restore_has_a_type() {
        let _permit = acquire_db_permit();
        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = open_current_store(data_dir.path(), backup_dir.path());
        let refused = |id| {
            let before = RestoreState::read(&store, data_dir.path(), backup_dir.path());
            // A context on the way up does not hide the type.
            let err = restore(&store, id).unwrap_err().context("restoring");
            assert_still_open(&store, data_dir.path(), backup_dir.path(), &before);
            err.downcast::<RestoreRefusal>().unwrap()
        };

        assert!(matches!(refused(None), RestoreRefusal::NoBackup));
        assert!(matches!(
            refused(Some(1)),
            RestoreRefusal::BackupNotFound { id: 1 }
        ));

        let families: Vec<_> = MAP_NAMES
            .into_iter()
            .filter(|name| *name != NETWORK_CHANGE_FAMILY)
            .chain(["other", "hosts"])
            .collect();
        add_backup_with_families(backup_dir.path(), &families);
        for id in [None, Some(1)] {
            let RestoreRefusal::OtherFormat {
                id,
                unexpected,
                missing,
            } = refused(id)
            else {
                panic!("the backup is in another format");
            };
            assert_eq!(id, 1);
            assert_eq!(unexpected, ["hosts", "other"]);
            assert_eq!(missing, [NETWORK_CHANGE_FAMILY]);
        }
    }

    /// Backups that cannot be opened are a refusal, too: the database stays
    /// open, and the text says that nothing was restored.
    #[test]
    fn a_restore_without_a_backup_engine_is_refused() {
        let _permit = acquire_db_permit();
        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = open_current_store(data_dir.path(), backup_dir.path());
        put_event(&store);
        // A file where the engine wants its directory.
        let states = backup_dir.path().join(DEFAULT_STATES);
        if states.exists() {
            std::fs::remove_dir_all(&states).unwrap();
        }
        std::fs::write(&states, b"not a directory").unwrap();

        for id in [None, Some(1)] {
            let err = restore(&store, id).unwrap_err();
            assert!(
                matches!(
                    err.downcast_ref(),
                    Some(RestoreRefusal::OpenBackupEngine { .. })
                ),
                "{err:?}"
            );
            let text = err.to_string();
            assert!(text.starts_with("cannot open the backups: "), "{text}");
            assert!(text.ends_with("; nothing was restored"), "{text}");
        }
        let count = live_event_count(&store);
        put_event(&store);
        assert_eq!(live_event_count(&store), count + 1);
    }

    /// A restore that fails after the check has no such type, as the database
    /// is closed by then.
    #[test]
    fn a_restore_that_fails_later_is_no_refusal() {
        let _permit = acquire_db_permit();
        for by_id in [false, true] {
            let data_dir = tempfile::tempdir().unwrap();
            let backup_dir = tempfile::tempdir().unwrap();
            let store = open_current_store(data_dir.path(), backup_dir.path());
            put_event(&store);
            create(&store, true, 3).unwrap();
            // The engine checks the size of a data file when it opens and its
            // checksum only when it restores, so keep the size.
            let shared = backup_dir
                .path()
                .join(DEFAULT_STATES)
                .join("shared_checksum");
            let mut damaged = 0;
            for entry in std::fs::read_dir(shared).unwrap() {
                let path = entry.unwrap().path();
                let len = usize::try_from(std::fs::metadata(&path).unwrap().len()).unwrap();
                std::fs::write(&path, vec![0; len]).unwrap();
                damaged += 1;
            }
            assert!(damaged > 0);

            let err = restore(&store, by_id.then_some(1)).unwrap_err();

            assert!(!err.is::<RestoreRefusal>(), "{err:?}");
            assert!(!err.to_string().contains("nothing was restored"), "{err}");
        }
    }

    #[test]
    fn a_backup_restores_the_training_sample_row() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = open_current_store(data.path(), backup.path());
        let bytes = include_bytes!("../tests/fixtures/model_format_4/test_model_4.bin");
        let model = crate::Model::from_serialized(bytes).unwrap();
        let sample = model.sample.clone().unwrap();
        let owner = crate::ModelOwner {
            customer_id: 1,
            instance: crate::ModelInstance {
                node_id: 1,
                agent_key: "engine".into(),
            },
        };
        let trained = crate::TrainedWith {
            run_id: 7,
            definition: String::new(),
            sources: vec![],
        };
        let id = store
            .read()
            .unwrap()
            .replace_model(model, owner, jiff::Timestamp::now(), trained)
            .unwrap()
            .id;
        create(&store, true, 3).unwrap();
        store.read().unwrap().delete_model("m").unwrap();
        assert_eq!(store.read().unwrap().model_sample(id).unwrap(), None);
        restore(&store, Some(1)).unwrap();
        assert_eq!(
            store.read().unwrap().model_sample(id).unwrap(),
            Some((7, sample))
        );
    }

    #[test]
    fn online_restore_of_a_current_format_backup_still_works() {
        let _permit = acquire_db_permit();
        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = open_current_store(data_dir.path(), backup_dir.path());
        let ip = std::net::Ipv4Addr::LOCALHOST.into();
        let endpoint_id = uuid::Uuid::from_bytes([42; 16]);
        store
            .read()
            .unwrap()
            .senta_endpoint_ip_history_map()
            .record(1, endpoint_id, &[ip], 0)
            .unwrap();
        put_event(&store);
        create(&store, true, 3).unwrap();
        put_event(&store);
        create(&store, true, 3).unwrap();
        put_event(&store);
        store
            .read()
            .unwrap()
            .senta_endpoint_ip_history_map()
            .delete_customer(1)
            .unwrap();
        let private_before = [1, 2].map(|id| dir_entries(&private_dir(backup_dir.path(), id)));

        store
            .write()
            .expect("test holds no other locks")
            .restore_from_backup(1)
            .unwrap();
        assert_eq!(live_event_count(&store), 1);
        assert_eq!(
            store
                .read()
                .unwrap()
                .senta_endpoint_ip_history_map()
                .endpoints_by_ip(1, ip, 0)
                .unwrap(),
            [endpoint_id]
        );

        store
            .write()
            .expect("test holds no other locks")
            .restore_from_latest_backup()
            .unwrap();
        assert_eq!(live_event_count(&store), 2);

        let private_after = [1, 2].map(|id| dir_entries(&private_dir(backup_dir.path(), id)));
        assert_eq!(private_after, private_before);
        drop(store);
        assert_eq!(event_count(data_dir.path(), backup_dir.path()), 2);
    }

    #[test]
    fn restore_refuses_an_older_format_backup_by_id() {
        refuses_an_older_format_backup_by_id(|store, id| restore(store, Some(id)));
    }

    #[test]
    fn restore_of_the_latest_refuses_without_falling_back() {
        latest_refuses_without_falling_back(|store| restore(store, None));
    }

    #[test]
    fn online_restore_refuses_a_backup_without_endpoint_pack_storage() {
        let _permit = acquire_db_permit();
        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = open_current_store(data_dir.path(), backup_dir.path());
        let families: Vec<_> = MAP_NAMES
            .into_iter()
            .filter(|name| !ENDPOINT_PACK_FAMILIES.contains(name))
            .collect();
        add_backup_with_families(backup_dir.path(), &families);
        let before = RestoreState::read(&store, data_dir.path(), backup_dir.path());
        let error = store.write().unwrap().restore_from_backup(1).unwrap_err();
        for family in ENDPOINT_PACK_FAMILIES {
            assert!(error.to_string().contains(family), "{error}");
        }
        assert_still_open(&store, data_dir.path(), backup_dir.path(), &before);
    }

    #[test]
    fn test_backup_info_timestamp_conversion() {
        use rocksdb::backup::BackupEngineInfo;

        use super::BackupInfo;

        // Test with a known timestamp in seconds (September 25, 2025, 00:42:20 UTC)
        let timestamp_seconds: i64 = 1_758_760_940;
        let backup_engine_info = BackupEngineInfo {
            backup_id: 1,
            timestamp: timestamp_seconds,
            size: 697_860,
            num_files: 10,
        };

        let backup_info: BackupInfo = backup_engine_info.into();

        // Verify the timestamp is correctly interpreted as seconds
        assert_eq!(backup_info.id, 1);
        assert_eq!(backup_info.size, 697_860);

        // The timestamp should be in 2025, not 1970
        let expected_timestamp = crate::test::from_second(timestamp_seconds, 0);
        assert_eq!(backup_info.timestamp, expected_timestamp);
        assert_eq!(
            backup_info
                .timestamp
                .to_zoned_datetime(jiff::tz::TimeZone::UTC)
                .year(),
            2025
        );
    }
}
