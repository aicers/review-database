//! The check of a copy of the store or an export of the endpoint tables.

use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{self, BufReader, Read},
    path::{Path, PathBuf},
};

use aws_lc_rs::digest::{SHA256, digest};
use data_encoding::HEXLOWER;
use rocksdb::{DB, DBRecoveryMode, Options, ReadOptions};
use serde::Deserialize;

use super::output::{
    FORMAT_VERSION, MANIFEST_FILE, MARK_FILE, Manifest, OutputInfo, OutputKind, TableEntry, Tree,
    WalkError, hash_file, mark_line, walk,
};
use crate::DEFAULT_STATES;

/// How many files of a checked database are open at a time.
const MAX_OPEN_FILES: i32 = 256;
/// How much of a checked database is read at a time.
const READAHEAD_SIZE: usize = 2 * 1024 * 1024;

/// An error returned by [`check_output`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CheckError {
    /// The copy or export was never finished. It is worth nothing.
    #[error("{} is not finished", path.display())]
    NotFinished {
        /// The copy or export.
        path: PathBuf,
    },
    /// The format has a version this crate does not know, and nothing more was
    /// checked.
    #[error("{} has the unknown format version {found}", path.display())]
    UnknownVersion {
        /// The copy or export.
        path: PathBuf,
        /// The version found.
        found: u64,
    },
    /// It is neither a copy nor an export, but something this crate does not
    /// know, and nothing more was checked.
    #[error("{} has the unknown kind {found:?}", path.display())]
    UnknownKind {
        /// The copy or export.
        path: PathBuf,
        /// The kind found.
        found: String,
    },
    /// Content is damaged or missing, or was added.
    #[error("{} is damaged: {reason}", path.display())]
    Damaged {
        /// The damaged or missing file or directory.
        path: PathBuf,
        /// What is wrong with it.
        reason: String,
    },
    /// Something could not be read, which says nothing about its content.
    #[error("cannot read {}", path.display())]
    Io {
        /// The file or directory.
        path: PathBuf,
        /// The error the file system reported.
        #[source]
        source: io::Error,
    },
    /// RocksDB could not read the database, for a reason other than damage.
    #[error("cannot read the database {}", path.display())]
    Database {
        /// The database directory.
        path: PathBuf,
        /// The error RocksDB reported.
        #[source]
        source: rocksdb::Error,
    },
}

impl CheckError {
    fn damaged(path: &Path, reason: impl Into<String>) -> Self {
        Self::Damaged {
            path: path.to_path_buf(),
            reason: reason.into(),
        }
    }

    /// Returns the error for a failed read of a file that has to be there.
    fn read(path: &Path, source: io::Error) -> Self {
        if source.kind() == io::ErrorKind::NotFound {
            return Self::damaged(path, "it is missing");
        }
        Self::Io {
            path: path.to_path_buf(),
            source,
        }
    }

    fn database(path: &Path, source: rocksdb::Error) -> Self {
        if source.kind() == rocksdb::ErrorKind::Corruption {
            return Self::damaged(path, source.to_string());
        }
        Self::Database {
            path: path.to_path_buf(),
            source,
        }
    }
}

impl From<WalkError> for CheckError {
    fn from(error: WalkError) -> Self {
        match error {
            WalkError::UnsupportedFile(path) => {
                Self::damaged(&path, "it is neither a regular file nor a directory")
            }
            WalkError::UnsupportedName(path) => Self::damaged(&path, "its name is not UTF-8"),
            WalkError::Io(path, source) => Self::read(&path, source),
        }
    }
}

/// The part of the manifest that is the same in every version of the format.
#[derive(Deserialize)]
struct Header {
    format_version: u64,
    kind: String,
}

/// Checks the copy of a store or the export of the endpoint tables at `path`,
/// and returns what it states about itself.
///
/// All of it is read: every file is compared with the manifest, every row of
/// the database of a copy is read with the checksums RocksDB keeps, and the
/// rows of an export are counted. Nothing in it is changed. It needs no
/// [`Store`](crate::Store), and the database format of the content need not be
/// the one of this crate; the caller decides whether it can use that.
///
/// # Errors
///
/// Returns [`CheckError::NotFinished`], [`CheckError::UnknownVersion`],
/// [`CheckError::UnknownKind`] or [`CheckError::Damaged`] for what is wrong
/// with the copy or export, and [`CheckError::Io`] or [`CheckError::Database`]
/// if it could not be read, such as when there is nothing at `path`.
pub fn check_output(path: &Path) -> Result<OutputInfo, CheckError> {
    let (manifest, kind) = read_manifest(path)?;
    check_files(path, &manifest)?;
    match kind {
        OutputKind::StoreCopy => check_database(&path.join(DEFAULT_STATES))?,
        OutputKind::EndpointExport => {
            let tables = manifest.tables.as_deref().ok_or_else(|| {
                CheckError::damaged(&path.join(MANIFEST_FILE), "it lists no tables")
            })?;
            check_tables(path, &manifest, tables)?;
        }
    }
    Ok(OutputInfo {
        format_version: manifest.format_version,
        kind,
        database_format: manifest.database_format,
        started_at: manifest.started_at,
    })
}

fn read_manifest(path: &Path) -> Result<(Manifest, OutputKind), CheckError> {
    let mark = fs::read(path.join(MARK_FILE)).map_err(|source| match fs::metadata(path) {
        Ok(metadata) if metadata.is_dir() && source.kind() == io::ErrorKind::NotFound => {
            CheckError::NotFinished {
                path: path.to_path_buf(),
            }
        }
        _ => CheckError::Io {
            path: path.to_path_buf(),
            source,
        },
    })?;

    let manifest_path = path.join(MANIFEST_FILE);
    let content = fs::read(&manifest_path).map_err(|e| CheckError::read(&manifest_path, e))?;
    let sha256 = HEXLOWER.encode(digest(&SHA256, &content).as_ref());
    if mark != mark_line(&sha256).as_bytes() {
        return Err(CheckError::damaged(
            &manifest_path,
            format!("its SHA-256 is not the one in {MARK_FILE:?}"),
        ));
    }

    // The message of a syntax error could quote the file, so only the place is
    // reported.
    let invalid = |e: serde_json::Error| {
        CheckError::damaged(
            &manifest_path,
            format!("it is invalid at line {}, column {}", e.line(), e.column()),
        )
    };
    let header: Header = serde_json::from_slice(&content).map_err(invalid)?;
    if header.format_version != FORMAT_VERSION {
        return Err(CheckError::UnknownVersion {
            path: path.to_path_buf(),
            found: header.format_version,
        });
    }
    let Some(kind) = OutputKind::from_name(&header.kind) else {
        return Err(CheckError::UnknownKind {
            path: path.to_path_buf(),
            found: header.kind,
        });
    };
    let manifest = serde_json::from_slice(&content).map_err(invalid)?;
    Ok((manifest, kind))
}

/// Checks that exactly the directories and files the manifest lists are there,
/// the files with the listed content.
fn check_files(path: &Path, manifest: &Manifest) -> Result<(), CheckError> {
    let Tree { directories, files } = walk(path)?;
    compare(
        path,
        &manifest.directories.iter().map(String::as_str).collect(),
        &directories.iter().map(String::as_str).collect(),
    )?;
    let listed = manifest.files.iter().map(|file| file.path.as_str());
    compare(
        path,
        &listed.chain([MANIFEST_FILE, MARK_FILE]).collect(),
        &files.iter().map(String::as_str).collect(),
    )?;

    // The paths of the manifest were found below `path` without following a
    // link, so none leads out of it.
    for file in &manifest.files {
        let path = path.join(&file.path);
        let (size, sha256) = hash_file(&path).map_err(|e| CheckError::read(&path, e))?;
        if size != file.size {
            return Err(CheckError::damaged(
                &path,
                format!("it has {size} bytes instead of {}", file.size),
            ));
        }
        if sha256 != file.sha256 {
            return Err(CheckError::damaged(
                &path,
                "its SHA-256 is not the one in the manifest",
            ));
        }
    }
    Ok(())
}

fn compare(path: &Path, listed: &BTreeSet<&str>, found: &BTreeSet<&str>) -> Result<(), CheckError> {
    if let Some(missing) = listed.difference(found).next() {
        return Err(CheckError::damaged(&path.join(missing), "it is missing"));
    }
    if let Some(added) = found.difference(listed).next() {
        return Err(CheckError::damaged(
            &path.join(added),
            "it is not in the manifest",
        ));
    }
    Ok(())
}

/// Reads every row of the database at `path`.
///
/// This finds damage that is older than the copy, which its checksums cover as
/// if it were right. The database is opened for reading only, which takes no
/// lock and writes nothing, not even an info log.
fn check_database(path: &Path) -> Result<(), CheckError> {
    let error = |e| CheckError::database(path, e);
    let mut options = Options::default();
    options.set_max_open_files(MAX_OPEN_FILES);
    options.set_wal_recovery_mode(DBRecoveryMode::AbsoluteConsistency);
    let families = DB::list_cf(&options, path).map_err(error)?;
    let db = DB::open_cf_for_read_only(&options, path, &families, false).map_err(error)?;
    for name in &families {
        let family = db
            .cf_handle(name)
            .expect("the database was opened with every listed family");
        let mut options = ReadOptions::default();
        options.set_verify_checksums(true);
        options.fill_cache(false);
        options.set_readahead_size(READAHEAD_SIZE);
        let mut iter = db.raw_iterator_cf_opt(family, options);
        iter.seek_to_first();
        while iter.valid() {
            iter.next();
        }
        iter.status().map_err(error)?;
    }
    Ok(())
}

/// Checks that every table has its file with the stated number of rows.
fn check_tables(path: &Path, manifest: &Manifest, tables: &[TableEntry]) -> Result<(), CheckError> {
    let files: BTreeSet<&str> = manifest
        .files
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    for table in tables {
        if !files.contains(table.file.as_str()) {
            return Err(CheckError::damaged(
                &path.join(MANIFEST_FILE),
                format!("it does not list the file of table {:?}", table.name),
            ));
        }
        let path = path.join(&table.file);
        let rows = count_rows(&path).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                CheckError::damaged(&path, "it ends within a row")
            } else {
                CheckError::read(&path, e)
            }
        })?;
        if rows != table.rows {
            return Err(CheckError::damaged(
                &path,
                format!("it has {rows} rows instead of {}", table.rows),
            ));
        }
    }
    Ok(())
}

/// Counts the rows in the file at `path`.
///
/// # Errors
///
/// Returns an error of the kind `UnexpectedEof` if the file ends within a row.
fn count_rows(path: &Path) -> io::Result<u64> {
    let mut reader = BufReader::new(File::open(path)?);
    let mut rows = 0;
    while !io::BufRead::fill_buf(&mut reader)?.is_empty() {
        for _ in ["key", "value"] {
            let mut length = [0; 4];
            reader.read_exact(&mut length)?;
            let length = u64::from(u32::from_be_bytes(length));
            let read = io::copy(&mut reader.by_ref().take(length), &mut io::sink())?;
            if read != length {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
        rows += 1;
    }
    Ok(rows)
}
