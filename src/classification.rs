//! Device classification packs: the versions received, which of them is
//! applied, and the applied one's rules compiled in memory.
//!
//! A pack is a versioned archive of rule tables that tell a device's type,
//! operating system, vendor and roles from what was observed of it, and of
//! the dates operating systems stop getting security updates. Packs of format
//! 2 and 3 are taken. Format 3 added two files, `host_vendor.jsonl` and
//! `host_os.jsonl`, which translate the texts an endpoint reports of its host
//! into the pack's names; a pack of format 2 counts as having neither. The
//! caller verifies the archive's signature, unpacks it and checks its size and
//! file hashes; this module checks the parsed [`ClassificationPack`] and stores
//! it with the original archive.
//!
//! Two column families hold the versions, both keyed by version: `dai
//! classification packs` holds their records and `dai classification pack
//! archives` their archives and parsed packs, so reading records never
//! reads an archive. Both are installation-wide. Every time and the archive
//! digest are the caller's; no operation reads the clock.
//!
//! An apply also writes the one row of `dai classification recompute`, which
//! has every device computed again; the DAI tables keep its progress.
//!
//! Every operation that writes holds one lock throughout, so the operations
//! run one after another, and writes in one transaction, so one that fails
//! changes nothing. An apply compiles the pack before it writes and
//! replaces the in-memory tables after its transaction commits, still under
//! the lock, so the tables always end as those of the version applied last.
//!
//! [`infer`](self::infer) matches the inputs of a device against the tables;
//! the DAI tables read the inputs and store the result. What an endpoint
//! reports of its host goes before what the pack infers; [`host`](self::host)
//! makes the values of it. A transaction that
//! stores one takes the tables with [`Classification::tables_for`], which
//! keeps it from committing after an apply that replaced them.

mod device;
mod host;
mod infer;
pub(crate) use infer::{class_id_text, raised_ttl};
#[cfg(test)]
mod host_tests;
#[cfg(test)]
mod infer_tests;
mod pack;
mod tables;
#[cfg(test)]
pub(crate) mod tests;
mod vocabulary;

use std::{
    collections::BTreeMap,
    fmt,
    sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock},
};

use anyhow::{Context, Result};
use jiff::Timestamp;
use rocksdb::{ColumnFamily, IteratorMode, OptimisticTransactionDB, Transaction};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use self::{
    device::{
        DaiClassificationSummary, DaiConflictCandidate, DaiDeviceClassification,
        DaiInferenceEvidence, DaiInferredField, DaiInferredRole, DaiInferredSummary,
        DaiInferredValue, DaiOperatorClassification,
    },
    pack::{
        ClassificationPack, PackChanges, PackDhcpRule, PackEolRow, PackHostOsRule,
        PackHostVendorRule, PackManifest, PackMdnsRule, PackNormalizeKind, PackNormalizeRow,
        PackOuiRule, PackPatternRule, PackProductRow, PackProtocol, PackResult, PackRoleRule,
        PackRuleChanges, PackService, PackSource, PackSourceChange, PackSourceFile, PackSshRule,
        PackSynRule, PackUaField, PackUaMapRule,
    },
    tables::{
        ClassificationOsFamily, ClassificationOsName, ClassificationProduct, ClassificationTables,
    },
    vocabulary::{
        DaiConfidence, DaiDeviceRole, DaiDeviceType, DaiInferenceOrigin, DaiInputKind, DaiOsFamily,
        PackVersion, PackVersionError,
    },
};
pub(crate) use self::{
    host::SelfReport,
    infer::{DeviceInputs, Matcher},
};
use crate::{
    EXCLUSIVE, Store,
    signature::{Txn, deserialize, serialize},
    tables::{
        DAI_CLASSIFICATION_PACK_ARCHIVES, DAI_CLASSIFICATION_PACKS, DAI_CLASSIFICATION_RECOMPUTE,
        RECOMPUTE_KEY, RecomputeRow, StateDb,
    },
};

/// The most versions kept for rollback.
const MAX_KEPT: usize = 2;
/// A key of the record family that never holds a row. Every apply deletes
/// it, which conflicts like a write with each transaction that read it for
/// update; unlike the record of the applied version, it is there to read
/// when no version is applied.
const APPLY_GUARD: &[u8] = b"apply guard";

/// How a classification pack was received.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum ClassificationPackOrigin {
    /// Fetched from the publisher.
    Fetch,
    /// Uploaded by an operator.
    Upload,
    /// Delivered with the software.
    Bundled,
}

/// The state of a classification pack version.
///
/// [`Store::stage_classification_pack`] stores a version as `Staged`.
/// [`Store::apply_classification_pack`] makes a `Staged` or `Kept` version
/// `Applied` and the one applied before it `Kept`. A version becomes
/// `Discarded` when [`Store::discard_classification_pack`] discards it, when
/// a newer one is staged in its place, or when a third version becomes
/// `Kept` and it was kept the earliest. It never leaves that state.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum ClassificationPackState {
    /// Received and waiting to be applied; at most one version.
    Staged,
    /// In use: the in-memory tables are compiled from it; at most one
    /// version.
    Applied,
    /// Applied earlier and kept for rollback; at most two versions.
    Kept,
    /// No longer stored: only its record is left, without its archive and
    /// its content, and it cannot be staged again.
    Discarded,
}

/// How many devices a staged classification pack version would change.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ClassificationPackPreview {
    /// The number of devices whose classification the version would change,
    /// by customer id.
    pub changed_devices: BTreeMap<u32, u64>,
    /// Whether every customer is counted.
    pub finished: bool,
}

/// The record of a classification pack version, without its archive and
/// its content.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ClassificationPackRecord {
    /// The pack's manifest, which holds its version.
    pub manifest: PackManifest,
    /// When the pack was received.
    pub received_at: Timestamp,
    pub origin: ClassificationPackOrigin,
    /// The URL the pack was fetched from.
    pub fetched_url: Option<String>,
    /// The SHA-256 digest of the archive, as the caller gave it.
    pub archive_sha256: [u8; 32],
    pub state: ClassificationPackState,
    /// The preview of applying the version, computed while it was staged.
    pub preview: ClassificationPackPreview,
    /// The caller's time of the latest apply, or `None` before the first.
    pub applied_at: Option<Timestamp>,
    /// The time the version last became `Kept`: the caller's time of the
    /// apply that replaced it. `None` if it never was.
    pub kept_at: Option<Timestamp>,
}

impl ClassificationPackRecord {
    /// Returns the version of the pack.
    #[must_use]
    pub fn version(&self) -> PackVersion {
        self.manifest.version
    }
}

/// A classification pack to store with [`Store::stage_classification_pack`].
#[derive(Clone, Copy, Debug)]
pub struct NewClassificationPack<'a> {
    /// The content of the pack, parsed from the files of `archive`.
    pub pack: &'a ClassificationPack,
    /// The original archive.
    pub archive: &'a [u8],
    /// The SHA-256 digest of `archive`. It is stored and not compared.
    pub archive_sha256: [u8; 32],
    pub origin: ClassificationPackOrigin,
    /// The URL the pack was fetched from.
    pub fetched_url: Option<&'a str>,
    pub received_at: Timestamp,
}

/// The changes and the notice of a stored classification pack version.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct ClassificationPackNotes {
    /// The content of the pack's `changes.json`.
    pub changes: PackChanges,
    /// The text of the pack's `NOTICE`.
    pub notice: String,
}

/// A refusal of a classification pack operation.
///
/// A [`Store`] method returns it inside its `anyhow::Error`, so a caller can
/// `downcast_ref` it.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum ClassificationPackError {
    /// The pack is of a format this crate does not read.
    #[error("classification pack format {format} is not supported")]
    UnsupportedFormat { format: u32 },
    /// The pack fails a check of [`ClassificationPack::check`], or a file of
    /// it is missing or does not parse.
    #[error(
        "invalid classification pack: {file}: {}{reason}",
        subject.as_ref().map_or_else(String::new, |subject| format!("{subject}: "))
    )]
    InvalidPack {
        /// The path of the file in the pack.
        file: &'static str,
        /// The id of the row, or the value, that fails the check; `None` if
        /// the file as a whole does.
        subject: Option<String>,
        reason: String,
    },
    /// The version has a record already, in whatever state.
    #[error("classification pack {version} is already present")]
    AlreadyPresent { version: PackVersion },
    /// The version is not newer than both the applied and the staged
    /// version.
    #[error(
        "classification pack {version} is not newer than the applied version ({}) and the \
         staged version ({})",
        OrNone(*applied),
        OrNone(*staged)
    )]
    NotNewer {
        version: PackVersion,
        /// The applied version, if any.
        applied: Option<PackVersion>,
        /// The staged version, if any.
        staged: Option<PackVersion>,
    },
    /// The version has no record.
    #[error("classification pack {version} does not exist")]
    UnknownVersion { version: PackVersion },
    /// The version is in a state the operation does not take.
    #[error("classification pack {version} is {state:?}, which the operation does not take")]
    InvalidState {
        version: PackVersion,
        state: ClassificationPackState,
    },
    /// The preview was computed against a version that is not the applied
    /// one.
    #[error(
        "the preview of classification pack {version} was computed against applied version {}, \
         but the applied version is {}",
        OrNone(*computed_against),
        OrNone(*applied)
    )]
    StalePreview {
        version: PackVersion,
        /// The applied version the preview was computed against, if any.
        computed_against: Option<PackVersion>,
        /// The applied version, if any.
        applied: Option<PackVersion>,
    },
}

/// A version an error message names, or the lack of one.
struct OrNone(Option<PackVersion>);

impl fmt::Display for OrNone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(version) => version.fmt(f),
            None => f.write_str("none"),
        }
    }
}

/// The in-memory side of the classification packs of a [`Store`].
#[derive(Default)]
pub(crate) struct Classification {
    /// Held throughout by every operation that writes to the two families.
    /// Compiling a pack happens under it and not under `tables`.
    writer: Mutex<()>,
    /// The tables of the applied pack, locked to copy or replace the pointer
    /// and, by an apply, while it commits.
    tables: RwLock<Arc<ClassificationTables>>,
}

impl Classification {
    /// Loads the tables of the pack applied in `db`.
    pub(crate) fn load(db: &OptimisticTransactionDB) -> Result<Self> {
        Ok(Self {
            writer: Mutex::new(()),
            tables: RwLock::new(Arc::new(load_tables(db)?)),
        })
    }

    // Nothing panics while holding either lock with what it guards
    // half-changed: the first guards the database, which a transaction
    // changes as a whole, and the second a pointer.

    fn lock(&self) -> MutexGuard<'_, ()> {
        self.writer.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn tables(&self) -> Arc<ClassificationTables> {
        Arc::clone(&self.tables.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Returns the tables of the applied pack for a computation whose result
    /// `txn`, a transaction on `db`, writes.
    ///
    /// The transaction does not commit once an apply has replaced the
    /// tables. An apply that commits after the guard is read here conflicts
    /// with it, and one that committed before holds the lock of the tables
    /// until it has replaced them.
    pub(crate) fn tables_for(
        &self,
        db: &OptimisticTransactionDB,
        txn: &Transaction<'_, OptimisticTransactionDB>,
    ) -> Result<Arc<ClassificationTables>> {
        txn.get_for_update_cf(Families::open(db).packs, APPLY_GUARD, EXCLUSIVE)
            .context("cannot read the classification pack guard")?;
        Ok(self.tables())
    }

    /// Captures a database snapshot while the applied tables cannot change.
    pub(crate) fn snapshot_with_tables<'d>(
        &self,
        db: &'d OptimisticTransactionDB,
    ) -> (
        rocksdb::SnapshotWithThreadMode<'d, OptimisticTransactionDB>,
        Arc<ClassificationTables>,
    ) {
        let tables = self.tables.read().unwrap_or_else(PoisonError::into_inner);
        (db.snapshot(), Arc::clone(&tables))
    }

    /// Runs `commit` and, if it succeeds, replaces the tables, a reader of
    /// them waiting meanwhile.
    fn replace_after(
        &self,
        commit: impl FnOnce() -> Result<()>,
        tables: ClassificationTables,
    ) -> Result<()> {
        let tables = Arc::new(tables);
        let mut current = self.tables.write().unwrap_or_else(PoisonError::into_inner);
        commit()?;
        let replaced = std::mem::replace(&mut *current, tables);
        drop(current);
        // Dropped with the lock released: it may hold the last reference.
        drop(replaced);
        Ok(())
    }
}

/// The stored row of a version in the archive family.
#[derive(Deserialize, Serialize)]
struct ArchiveRow<'a> {
    #[serde(borrow, with = "serde_bytes")]
    archive: &'a [u8],
    /// The [`ClassificationPack`] as JSON, the form it is defined in, so
    /// that a part of it can be read alone and an optional column added to
    /// a row leaves the packs stored before it readable.
    #[serde(borrow, with = "serde_bytes")]
    pack: &'a [u8],
}

/// The column families of the classification packs.
struct Families<'d> {
    db: &'d OptimisticTransactionDB,
    packs: &'d ColumnFamily,
    archives: &'d ColumnFamily,
    recompute: &'d ColumnFamily,
}

impl<'d> Families<'d> {
    fn open(db: &'d OptimisticTransactionDB) -> Self {
        let cf = |name| {
            db.cf_handle(name)
                .expect("StateDb::open creates every family of MAP_NAMES")
        };
        Self {
            db,
            packs: cf(DAI_CLASSIFICATION_PACKS),
            archives: cf(DAI_CLASSIFICATION_PACK_ARCHIVES),
            recompute: cf(DAI_CLASSIFICATION_RECOMPUTE),
        }
    }

    /// Runs `body` in a transaction and commits it. An error `body` returns
    /// ends the operation with nothing written.
    ///
    /// The caller holds the writer lock, so no other operation writes to
    /// the families meanwhile; the commit is retried because it may still
    /// fail when the database no longer has in memory what it needs to rule
    /// a conflict out.
    fn run<T>(&self, what: &str, mut body: impl FnMut(&Txn<'d>) -> Result<T>) -> Result<T> {
        crate::util::retry_on_contention(|| {
            let txn = Txn::begin(self.db);
            let value = body(&txn)?;
            txn.commit().with_context(|| format!("failed to {what}"))?;
            Ok(value)
        })
    }

    /// Returns every record, newest version first.
    fn records(&self) -> Result<Vec<ClassificationPackRecord>> {
        self.db
            .iterator_cf(self.packs, IteratorMode::End)
            .map(|entry| {
                let (_, value) = entry.context("cannot read classification pack records")?;
                deserialize(&value).context("cannot decode a classification pack record")
            })
            .collect()
    }

    /// Returns the applied version, if any.
    fn applied(&self) -> Result<Option<PackVersion>> {
        Ok(version_in(
            &self.records()?,
            ClassificationPackState::Applied,
        ))
    }

    fn record(&self, version: PackVersion) -> Result<Option<ClassificationPackRecord>> {
        self.db
            .get_cf(self.packs, version.key())
            .with_context(|| format!("cannot read the record of classification pack {version}"))?
            .map(|value| deserialize(&value))
            .transpose()
            .with_context(|| format!("cannot decode the record of classification pack {version}"))
    }

    /// Returns the record of `version`, refusing an unknown version or a
    /// state not in `allowed`.
    fn record_in(
        &self,
        version: PackVersion,
        allowed: &[ClassificationPackState],
    ) -> Result<ClassificationPackRecord> {
        let record = self
            .record(version)?
            .ok_or(ClassificationPackError::UnknownVersion { version })?;
        if allowed.contains(&record.state) {
            Ok(record)
        } else {
            Err(ClassificationPackError::InvalidState {
                version,
                state: record.state,
            }
            .into())
        }
    }

    /// Reads `version`'s row of the archive family and returns what `read`
    /// makes of it, or `None` if there is no row.
    fn archive_row<T>(
        &self,
        version: PackVersion,
        read: impl FnOnce(&ArchiveRow<'_>) -> Result<T>,
    ) -> Result<Option<T>> {
        self.db
            .get_pinned_cf(self.archives, version.key())
            .map_err(anyhow::Error::from)
            .and_then(|row| row.map(|bytes| read(&deserialize(&bytes)?)).transpose())
            .with_context(|| format!("cannot read classification pack {version}"))
    }

    /// Reads and compiles the stored content of `version`.
    fn compile(&self, version: PackVersion) -> Result<ClassificationTables> {
        let pack: ClassificationPack = self
            .archive_row(version, |row| Ok(serde_json::from_slice(row.pack)?))?
            .with_context(|| format!("the content of classification pack {version} is missing"))?;
        ClassificationTables::compile(pack)
            .with_context(|| format!("cannot compile classification pack {version}"))
    }

    fn put_record(&self, txn: &Txn<'d>, record: &ClassificationPackRecord) -> Result<()> {
        let version = record.version();
        txn.put_cf(self.packs, version.key(), serialize(record)?)
            .with_context(|| format!("cannot write the record of classification pack {version}"))
    }

    /// Has every device computed again with `target`, applied at
    /// `applied_at`, the progress made for an earlier version being cleared.
    fn start_recompute(
        &self,
        txn: &Txn<'d>,
        target: PackVersion,
        applied_at: Timestamp,
    ) -> Result<()> {
        let previous: Option<RecomputeRow> = txn
            .get_for_update_cf(self.recompute, RECOMPUTE_KEY, EXCLUSIVE)
            .map_err(anyhow::Error::from)
            .and_then(|row| row.map(|value| deserialize(&value)).transpose())
            .context("cannot read the recompute of DAI devices")?;
        let row = RecomputeRow::start(previous.as_ref(), target, applied_at);
        txn.put_cf(self.recompute, RECOMPUTE_KEY, serialize(&row)?)
            .context("cannot write the recompute of DAI devices")
    }

    /// Makes `record` `Discarded`, deleting its row in the archive family.
    fn discard(&self, txn: &Txn<'d>, mut record: ClassificationPackRecord) -> Result<()> {
        let version = record.version();
        txn.delete_cf(self.archives, version.key())
            .with_context(|| format!("cannot delete classification pack {version}"))?;
        record.state = ClassificationPackState::Discarded;
        self.put_record(txn, &record)
    }
}

/// Returns the version in `state`, one at most one version is in.
fn version_in(
    records: &[ClassificationPackRecord],
    state: ClassificationPackState,
) -> Option<PackVersion> {
    records
        .iter()
        .find(|record| record.state == state)
        .map(ClassificationPackRecord::version)
}

/// Compiles the tables of the applied pack, or returns empty ones if no
/// pack is applied.
fn load_tables(db: &OptimisticTransactionDB) -> Result<ClassificationTables> {
    let f = Families::open(db);
    f.applied()?
        .map_or_else(|| Ok(ClassificationTables::default()), |v| f.compile(v))
        .context("cannot load the applied classification pack")
}

impl Store {
    fn classification_families(&self) -> Families<'_> {
        Families::open(self.states.db())
    }

    /// Runs `restore`, an online restore of the database, and replaces the
    /// in-memory classification tables with those of the restored database.
    /// Returns the error of `restore` or else the failure to load the
    /// tables.
    ///
    /// A restore can fail with the restored database already open, so the
    /// tables are replaced whenever the database was reopened. They are
    /// replaced even if the applied version is the same as before, since the
    /// restored database may hold other content, or none that can be read,
    /// for it. A restore that was refused leaves the database, and so the
    /// tables, as they were.
    pub(crate) fn restore_states(
        &mut self,
        restore: impl FnOnce(&mut StateDb) -> Result<()>,
    ) -> Result<()> {
        let reopens = self.states.reopens();
        let restored = restore(&mut self.states);
        if self.states.reopens() == reopens {
            return restored;
        }
        let loaded = self.reload_classification_tables();
        if restored.is_err()
            && let Err(error) = &loaded
        {
            tracing::warn!("{error:#}");
        }
        restored.and(loaded)
    }

    /// Replaces the in-memory classification tables with those of the pack
    /// applied in the database, or with empty ones if they cannot be loaded.
    fn reload_classification_tables(&self) -> Result<()> {
        let (tables, result) = match load_tables(self.states.db()) {
            Ok(tables) => (tables, Ok(())),
            Err(error) => (ClassificationTables::default(), Err(error)),
        };
        self.classification.replace_after(|| Ok(()), tables)?;
        result
    }

    /// Returns the in-memory tables of the applied classification pack:
    /// its version, its vocabulary, its end-of-support dates and its compiled
    /// rules. They are empty, and have no version, if no pack is applied.
    ///
    /// The tables are replaced, never changed, so a caller reads one
    /// consistent set of one version for as long as it holds it, whatever
    /// is applied meanwhile. They are replaced when the store is opened, by
    /// [`restore_from_backup`](Self::restore_from_backup) and
    /// [`restore_from_latest_backup`](Self::restore_from_latest_backup),
    /// and by every
    /// [`apply_classification_pack`](Self::apply_classification_pack), a
    /// rollback included, before it returns. This call never waits for a
    /// pack being compiled, only for the commit of an apply.
    #[must_use]
    pub fn classification_tables(&self) -> Arc<ClassificationTables> {
        self.classification.tables()
    }

    /// Stores a new classification pack version as `Staged`, with an empty,
    /// unfinished preview. The previously staged version, if any, becomes
    /// `Discarded`, losing its archive and content.
    ///
    /// The caller has verified the archive's signature, and its size and
    /// file hashes. The in-memory tables are left as they are.
    ///
    /// # Errors
    ///
    /// Returns an error, and stores nothing, if the database operation
    /// fails. Returns a [`ClassificationPackError`] inside the error, and
    /// stores nothing, checked in this order:
    ///
    /// - [`UnsupportedFormat`](ClassificationPackError::UnsupportedFormat)
    ///   or [`InvalidPack`](ClassificationPackError::InvalidPack) if the
    ///   pack fails [`ClassificationPack::check`];
    /// - [`AlreadyPresent`](ClassificationPackError::AlreadyPresent) if the
    ///   version has a record in any state, `Discarded` included;
    /// - [`NotNewer`](ClassificationPackError::NotNewer), naming both, if
    ///   the version is not newer than the applied version and the staged
    ///   version.
    pub fn stage_classification_pack(&self, new: &NewClassificationPack<'_>) -> Result<()> {
        new.pack.check()?;
        let version = new.pack.manifest.version;
        let record = ClassificationPackRecord {
            manifest: new.pack.manifest.clone(),
            received_at: new.received_at,
            origin: new.origin,
            fetched_url: new.fetched_url.map(ToOwned::to_owned),
            archive_sha256: new.archive_sha256,
            state: ClassificationPackState::Staged,
            preview: ClassificationPackPreview::default(),
            applied_at: None,
            kept_at: None,
        };
        let archive_row = serialize(&ArchiveRow {
            archive: new.archive,
            pack: &serde_json::to_vec(new.pack)
                .with_context(|| format!("cannot encode classification pack {version}"))?,
        })?;

        let _writer = self.classification.lock();
        let f = self.classification_families();
        let records = f.records()?;
        if records.iter().any(|record| record.version() == version) {
            return Err(ClassificationPackError::AlreadyPresent { version }.into());
        }
        let applied = version_in(&records, ClassificationPackState::Applied);
        let staged = version_in(&records, ClassificationPackState::Staged);
        if applied.max(staged).is_some_and(|newest| version <= newest) {
            return Err(ClassificationPackError::NotNewer {
                version,
                applied,
                staged,
            }
            .into());
        }
        f.run("stage a classification pack", |txn| {
            for previous in &records {
                if previous.state == ClassificationPackState::Staged {
                    f.discard(txn, previous.clone())?;
                }
            }
            f.put_record(txn, &record)?;
            txn.put_cf(f.archives, version.key(), &archive_row)
                .with_context(|| format!("cannot write classification pack {version}"))
        })
    }

    /// Applies a `Staged` or `Kept` classification pack version and replaces
    /// the in-memory tables with its own.
    ///
    /// The version becomes `Applied`, with `applied_at` as its latest apply
    /// time, and the previously applied one, if any, becomes `Kept` as of
    /// `applied_at`. If that makes three `Kept` versions, the one that
    /// became `Kept` the earliest, on equal times the older version, becomes
    /// `Discarded`, losing its archive and content.
    ///
    /// Applying a `Kept` version is a rollback: versions are not compared,
    /// and a staged version stays staged. The preview of a version that
    /// stays staged is reset to empty and unfinished, since it was computed
    /// against the version just replaced.
    ///
    /// The pack is compiled first, without blocking readers of the tables,
    /// which keep the previous ones until the apply is stored.
    ///
    /// No device is computed again here: each keeps its
    /// [`DaiDeviceClassification`] until one of its inputs changes or the
    /// recompute comes to it. The apply starts that recompute, to this
    /// version and as of `applied_at`, and clears the progress of an earlier
    /// one; [`recompute_dai_customer`](Self::recompute_dai_customer) carries
    /// it out. What an operator set on a device stays as it is. A computation
    /// the apply races runs again with the new tables, so none stores a
    /// result of the replaced version after the apply.
    ///
    /// The recompute raises the version of each device whose classification
    /// it changes, so after an apply a write that expects an older device
    /// version is refused.
    ///
    /// # Errors
    ///
    /// Returns an error, and changes neither the store nor the in-memory
    /// tables, if the version's content cannot be read or compiled or the
    /// database operation fails, or with a [`ClassificationPackError`]
    /// inside:
    /// [`UnknownVersion`](ClassificationPackError::UnknownVersion) if the
    /// version has no record, and
    /// [`InvalidState`](ClassificationPackError::InvalidState) if it is
    /// `Applied` or `Discarded`.
    pub fn apply_classification_pack(
        &self,
        version: PackVersion,
        applied_at: Timestamp,
    ) -> Result<()> {
        let _writer = self.classification.lock();
        let f = self.classification_families();
        f.record_in(
            version,
            &[
                ClassificationPackState::Staged,
                ClassificationPackState::Kept,
            ],
        )?;
        let tables = f.compile(version)?;

        let mut changed = Vec::new();
        let mut kept = Vec::new();
        for mut record in f.records()? {
            if record.version() == version {
                record.state = ClassificationPackState::Applied;
                record.applied_at = Some(applied_at);
                changed.push(record);
                continue;
            }
            match record.state {
                ClassificationPackState::Applied => {
                    record.state = ClassificationPackState::Kept;
                    record.kept_at = Some(applied_at);
                    changed.push(record.clone());
                    kept.push(record);
                }
                ClassificationPackState::Kept => kept.push(record),
                ClassificationPackState::Staged => {
                    record.preview = ClassificationPackPreview::default();
                    changed.push(record);
                }
                ClassificationPackState::Discarded => {}
            }
        }
        // Latest kept first, so the versions past the limit are the
        // earliest kept.
        kept.sort_unstable_by_key(|record| std::cmp::Reverse((record.kept_at, record.version())));
        let commit = || {
            f.run("apply a classification pack", |txn| {
                txn.delete_cf(f.packs, APPLY_GUARD)
                    .context("cannot write the classification pack guard")?;
                f.start_recompute(txn, version, applied_at)?;
                for record in &changed {
                    f.put_record(txn, record)?;
                }
                for record in kept.iter().skip(MAX_KEPT) {
                    f.discard(txn, record.clone())?;
                }
                Ok(())
            })
        };
        self.classification.replace_after(commit, tables)
    }

    /// Discards a `Staged` or `Kept` classification pack version: it becomes
    /// `Discarded` and loses its archive and content. Its record stays, so
    /// the version cannot be staged again. The in-memory tables are left as
    /// they are.
    ///
    /// # Errors
    ///
    /// Returns an error, and changes nothing, if the database operation
    /// fails, or with a [`ClassificationPackError`] inside:
    /// [`UnknownVersion`](ClassificationPackError::UnknownVersion) if the
    /// version has no record, and
    /// [`InvalidState`](ClassificationPackError::InvalidState) if it is
    /// `Applied` or already `Discarded`.
    pub fn discard_classification_pack(&self, version: PackVersion) -> Result<()> {
        let _writer = self.classification.lock();
        let f = self.classification_families();
        let record = f.record_in(
            version,
            &[
                ClassificationPackState::Staged,
                ClassificationPackState::Kept,
            ],
        )?;
        f.run("discard a classification pack", |txn| {
            f.discard(txn, record.clone())
        })
    }

    /// Replaces the preview of a `Staged` classification pack version.
    ///
    /// `computed_against` is the applied version the preview was computed
    /// against, or `None` if none was applied.
    ///
    /// # Errors
    ///
    /// Returns an error, and changes nothing, if the database operation
    /// fails, or with a [`ClassificationPackError`] inside:
    /// [`UnknownVersion`](ClassificationPackError::UnknownVersion) if the
    /// version has no record,
    /// [`InvalidState`](ClassificationPackError::InvalidState) if it is not
    /// `Staged`, and
    /// [`StalePreview`](ClassificationPackError::StalePreview) if
    /// `computed_against` is not the applied version.
    pub fn set_classification_pack_preview(
        &self,
        version: PackVersion,
        computed_against: Option<PackVersion>,
        preview: &ClassificationPackPreview,
    ) -> Result<()> {
        let _writer = self.classification.lock();
        let f = self.classification_families();
        let mut record = f.record_in(version, &[ClassificationPackState::Staged])?;
        let applied = f.applied()?;
        if computed_against != applied {
            return Err(ClassificationPackError::StalePreview {
                version,
                computed_against,
                applied,
            }
            .into());
        }
        record.preview = preview.clone();
        f.run("write a classification pack preview", |txn| {
            f.put_record(txn, &record)
        })
    }

    /// Returns how many of the customer's devices would have another value,
    /// grade or origin in any field of their [`DaiDeviceClassification`] if
    /// the `Staged` version `version` were applied now.
    ///
    /// Each device is classified with the staged pack and what an operator
    /// set on it, and compared with its stored classification, every field of
    /// a device never computed counting as empty. What its endpoints report of
    /// their hosts counts as it is usable at `now`. All devices are read from
    /// one database snapshot, and nothing is written: the caller stores the
    /// counts of the customers with
    /// [`set_classification_pack_preview`](Self::set_classification_pack_preview),
    /// naming the applied version it read before the first of them, which
    /// refuses them if another version was applied meanwhile.
    ///
    /// For a customer whose recompute to the applied version is finished, it
    /// is the number of devices the recompute to the staged version changes,
    /// if it runs at `now` and nothing else changes its devices in between. Before that the two
    /// can differ.
    ///
    /// `now` is in nanoseconds since the UNIX epoch.
    ///
    /// The staged pack is read and compiled in each call, without blocking
    /// the operations on packs.
    ///
    /// # Errors
    ///
    /// Returns an error if the version's content cannot be read or compiled
    /// or a database operation fails, or with a [`ClassificationPackError`]
    /// inside:
    /// [`UnknownVersion`](ClassificationPackError::UnknownVersion) if the
    /// version has no record, and
    /// [`InvalidState`](ClassificationPackError::InvalidState) if it is not
    /// `Staged`.
    pub fn preview_classification_pack(
        &self,
        version: PackVersion,
        customer_id: u32,
        now: i64,
    ) -> Result<u64> {
        let f = self.classification_families();
        f.record_in(version, &[ClassificationPackState::Staged])?;
        let tables = f.compile(version)?;
        self.dai()
            .count_changed_devices(customer_id, Arc::new(tables), now)
    }

    /// Returns the records of every classification pack version ever staged,
    /// in every state, newest version first. No archive is read.
    ///
    /// # Errors
    ///
    /// Returns an error if a record cannot be read or decoded.
    pub fn classification_packs(&self) -> Result<Vec<ClassificationPackRecord>> {
        self.classification_families().records()
    }

    /// Returns the record of a classification pack version, or `None` if it
    /// has none. No archive is read.
    ///
    /// # Errors
    ///
    /// Returns an error if the record cannot be read or decoded.
    pub fn classification_pack(
        &self,
        version: PackVersion,
    ) -> Result<Option<ClassificationPackRecord>> {
        self.classification_families().record(version)
    }

    /// Returns the `changes.json` and the `NOTICE` of a classification pack
    /// version, or `None` if it is `Discarded` or has no record.
    ///
    /// # Errors
    ///
    /// Returns an error if the version's content cannot be read or decoded.
    pub fn classification_pack_notes(
        &self,
        version: PackVersion,
    ) -> Result<Option<ClassificationPackNotes>> {
        self.classification_families()
            .archive_row(version, |row| Ok(serde_json::from_slice(row.pack)?))
    }

    /// Returns the original archive of a classification pack version, or
    /// `None` if it is `Discarded` or has no record.
    ///
    /// # Errors
    ///
    /// Returns an error if the archive cannot be read.
    pub fn classification_pack_archive(&self, version: PackVersion) -> Result<Option<Vec<u8>>> {
        self.classification_families()
            .archive_row(version, |row| Ok(row.archive.to_vec()))
    }
}
