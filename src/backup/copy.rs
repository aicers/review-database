//! A consistent copy of the running store.

use std::{
    fs, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::RwLock,
};

use jiff::Timestamp;
use rocksdb::checkpoint::Checkpoint;
use tracing::info;

#[cfg(test)]
use super::output::hook;
use super::output::{
    Output, OutputError, OutputInfo, OutputKind, copy_file, create_dir, resolve, walk,
};
use crate::{DEFAULT_STATES, Store, classifier_fs::CLASSIFIERS_DIR};

/// The file of the database whose link shows, before the store is locked, that
/// the database can be linked into the destination. Every database has it.
const PROBED_FILE: &str = "CURRENT";
/// The name of that link, which is removed at once.
const PROBE_LINK: &str = "link-probe";

/// A copy of the store that is consistent already but lacks the pretrained
/// models and is not finished.
///
/// [`begin_copy`] returns it with the store unlocked again. Dropping it
/// removes the copy.
#[derive(Debug)]
#[must_use = "the copy is removed unless it is finished"]
pub struct PendingCopy {
    output: Output,
    pretrained: PathBuf,
    started_at: Timestamp,
}

/// Starts a copy of the running store in the new directory `destination`.
///
/// This is the part of a copy that needs the store to itself. It takes the
/// write lock of `store`, makes a RocksDB checkpoint of the database, links
/// the classifier files, and has released the lock when it returns.
/// [`PendingCopy::finish`] does the rest without the lock.
///
/// The files of the database and the classifier files are shared with the
/// running store, not copied: nothing may write to them, and they take up disk
/// space until the copy is deleted. `docs/store-copy-format.md` describes the
/// copy and how to put it into a new data directory.
///
/// # Errors
///
/// Returns an error, before the write lock is taken, if `destination` exists,
/// if it is inside a directory of the store, or if it is on another file system
/// than the database. Returns an error if the lock is poisoned, if the database
/// is closed, if `classifiers/` holds a symbolic link, a special file or a name
/// that is not UTF-8, or if the checkpoint or a file operation fails. What the
/// call created is removed then.
pub fn begin_copy(store: &RwLock<Store>, destination: &Path) -> Result<PendingCopy, OutputError> {
    let (database, classifiers, pretrained) = {
        let store = store.read().map_err(|_| OutputError::StorePoisoned)?;
        if store.states.open_db_handle().is_none() {
            return Err(OutputError::StoreClosed);
        }
        (
            store.states.path().to_path_buf(),
            store.classifier_fm.classifiers_dir(),
            store.pretrained.clone(),
        )
    };

    let (path, parent) = resolve(destination)?;
    check_file_system(&path, &parent, &database)?;
    let output = Output::create(path, &parent, &[&database, &classifiers, &pretrained])?;
    probe_link(output.path(), &database)?;

    let started_at = {
        // A writer uses the store through a read guard, from the first write of
        // a classifier file to the last removal after its commit. So none is
        // halfway while this guard is held.
        let store = store.write().map_err(|_| OutputError::StorePoisoned)?;
        let started_at = Timestamp::now();
        #[cfg(test)]
        hook::run(hook::Point::CopyLocked);
        let db = store
            .states
            .open_db_handle()
            .ok_or(OutputError::StoreClosed)?;
        Checkpoint::new(db)
            .and_then(|checkpoint| checkpoint.create_checkpoint(output.path().join(DEFAULT_STATES)))
            .map_err(|source| OutputError::Database {
                action: format!("make a checkpoint of {}", database.display()),
                source,
            })?;
        copy_tree(
            &classifiers,
            &output.path().join(CLASSIFIERS_DIR),
            link_or_copy,
        )?;
        started_at
    };

    Ok(PendingCopy {
        output,
        pretrained,
        started_at,
    })
}

impl PendingCopy {
    /// Copies the pretrained models and finishes the copy.
    ///
    /// The store stays usable meanwhile. The whole copy is read once, for the
    /// checksums its manifest lists.
    ///
    /// # Errors
    ///
    /// Returns an error, and removes the copy, if `pretrained/` holds a
    /// symbolic link, a special file or a name that is not UTF-8, or if a file
    /// operation fails.
    pub fn finish(self) -> Result<OutputInfo, OutputError> {
        copy_tree(
            &self.pretrained,
            &self.output.path().join(Store::DEFAULT_PRETRAINED),
            |source, destination| {
                #[cfg(test)]
                hook::run(hook::Point::CopyingPretrained);
                copy_file(source, destination)
            },
        )?;
        let path = self.output.path().to_path_buf();
        let info = self
            .output
            .finish(OutputKind::StoreCopy, self.started_at, None)?;
        info!("Copied the store to {}", path.display());
        Ok(info)
    }
}

/// Refuses a destination on another file system than `database` before
/// anything is created there.
fn check_file_system(path: &Path, parent: &Path, database: &Path) -> Result<(), OutputError> {
    let device = |path: &Path| {
        fs::metadata(path)
            .map(|metadata| metadata.dev())
            .map_err(OutputError::io("read", path))
    };
    if device(parent)? == device(database)? {
        Ok(())
    } else {
        Err(OutputError::OtherFileSystem {
            path: path.to_path_buf(),
            database: database.to_path_buf(),
        })
    }
}

/// Links a file of `database` into `output` and removes the link.
///
/// Two mounts of one file system have the same device number but allow no link
/// between them, and RocksDB would then copy the database instead.
fn probe_link(output: &Path, database: &Path) -> Result<(), OutputError> {
    let link = output.join(PROBE_LINK);
    match fs::hard_link(database.join(PROBED_FILE), &link) {
        Ok(()) => fs::remove_file(&link).map_err(OutputError::io("remove", &link)),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::CrossesDevices | io::ErrorKind::Unsupported
            ) =>
        {
            Err(OutputError::OtherFileSystem {
                path: output.to_path_buf(),
                database: database.to_path_buf(),
            })
        }
        Err(e) => Err(OutputError::io("create", &link)(e)),
    }
}

/// Recreates the directory `source` at `destination`, passing every file to
/// `transfer`. A missing `source` counts as an empty one: a store that never
/// had a model has no `classifiers/`.
fn copy_tree(
    source: &Path,
    destination: &Path,
    transfer: impl Fn(&Path, &Path) -> Result<(), OutputError>,
) -> Result<(), OutputError> {
    let create = |path: &Path| create_dir(path).map_err(OutputError::io("create", path));
    create(destination)?;
    if matches!(fs::symlink_metadata(source), Err(e) if e.kind() == io::ErrorKind::NotFound) {
        return Ok(());
    }
    let tree = walk(source)?;
    // Sorted, so a directory comes before those in it.
    for directory in &tree.directories {
        create(&destination.join(directory))?;
    }
    for file in &tree.files {
        transfer(&source.join(file), &destination.join(file))?;
    }
    Ok(())
}

/// Links `source` to `destination`, or copies it where it cannot be linked,
/// such as when `classifiers/` is a mount of its own.
///
/// A classifier file is on disk before it gets its name and is never written to
/// afterwards, so a link to it is as good as a copy.
fn link_or_copy(source: &Path, destination: &Path) -> Result<(), OutputError> {
    if fs::hard_link(source, destination).is_ok() {
        return Ok(());
    }
    copy_file(source, destination)
}
