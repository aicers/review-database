//! The on-disk format a copy of the store and an export of the endpoint
//! tables share, and the way both are written.
//!
//! `docs/store-copy-format.md` describes the format; it is the contract a
//! restoring program is written against. A change here that an older reader
//! would misread raises [`FORMAT_VERSION`].

use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use aws_lc_rs::digest::{Context, SHA256, digest};
use data_encoding::HEXLOWER;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::migration::DATABASE_FORMAT_VERSION;

/// The version of the format this crate writes, and the only one it reads.
pub(super) const FORMAT_VERSION: u64 = 1;
/// The file describing the content.
pub(super) const MANIFEST_FILE: &str = "manifest.json";
/// The mark of a finished output, holding the SHA-256 of [`MANIFEST_FILE`].
pub(super) const MARK_FILE: &str = "finished";
/// The file renamed to [`MARK_FILE`].
const MARK_TMP_FILE: &str = "finished.tmp";
/// The directory of an export that holds a file for each table.
pub(super) const TABLES_DIR: &str = "tables";

const DIR_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;
const BUFFER_SIZE: usize = 1024 * 1024;

/// What an output holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OutputKind {
    /// A copy of the whole store.
    StoreCopy,
    /// An export of the endpoint tables.
    EndpointExport,
}

impl OutputKind {
    const ALL: [Self; 2] = [Self::StoreCopy, Self::EndpointExport];

    /// Returns the name of the kind in the manifest.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StoreCopy => "store-copy",
            Self::EndpointExport => "endpoint-export",
        }
    }

    pub(super) fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == name)
    }
}

/// The facts a finished copy or export states about itself.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct OutputInfo {
    /// The version of the output's format.
    pub format_version: u64,
    /// Whether it is a copy or an export.
    pub kind: OutputKind,
    /// The database format of the content, as in a `VERSION` file.
    pub database_format: String,
    /// When it was started. Every change committed before is in it.
    pub started_at: Timestamp,
}

/// An error of making a copy or an export.
///
/// Whatever the call had created is removed again; a failure to do that is
/// logged.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum OutputError {
    /// Something is at the destination already. It is left as it was.
    #[error("destination {} already exists", path.display())]
    DestinationExists {
        /// The destination.
        path: PathBuf,
    },
    /// The destination is inside a directory the store keeps its data in.
    #[error("destination {} is inside {}", path.display(), directory.display())]
    DestinationInsideStore {
        /// The destination.
        path: PathBuf,
        /// The directory of the store.
        directory: PathBuf,
    },
    /// The files of the database cannot be linked into the destination,
    /// because it is on another file system.
    #[error(
        "destination {} is not on the file system of {}, whose files a copy links",
        path.display(),
        database.display()
    )]
    OtherFileSystem {
        /// The destination.
        path: PathBuf,
        /// The database directory.
        database: PathBuf,
    },
    /// A directory to copy holds a symbolic link or a special file.
    #[error("{} is neither a regular file nor a directory", path.display())]
    UnsupportedFile {
        /// The link or special file.
        path: PathBuf,
    },
    /// A directory to copy holds a file whose name is not UTF-8, which the
    /// format cannot name.
    #[error("the name of {} is not valid UTF-8", path.display())]
    UnsupportedName {
        /// The file.
        path: PathBuf,
    },
    /// The lock of the store is poisoned.
    #[error("the lock of the store is poisoned")]
    StorePoisoned,
    /// The database of the store is closed, as a failed restore leaves it.
    #[error("the database of the store is closed")]
    StoreClosed,
    /// A file operation failed.
    #[error("cannot {action} {}", path.display())]
    Io {
        /// What was attempted.
        action: &'static str,
        /// The file or directory.
        path: PathBuf,
        /// The error the file system reported.
        #[source]
        source: io::Error,
    },
    /// RocksDB failed.
    #[error("cannot {action}")]
    Database {
        /// What was attempted.
        action: String,
        /// The error RocksDB reported.
        #[source]
        source: rocksdb::Error,
    },
}

impl OutputError {
    /// Returns a function turning an I/O error of `action` on `path` into an
    /// [`OutputError`].
    pub(super) fn io(action: &'static str, path: &Path) -> impl FnOnce(io::Error) -> Self {
        move |source| Self::Io {
            action,
            path: path.to_path_buf(),
            source,
        }
    }
}

impl From<WalkError> for OutputError {
    fn from(error: WalkError) -> Self {
        match error {
            WalkError::UnsupportedFile(path) => Self::UnsupportedFile { path },
            WalkError::UnsupportedName(path) => Self::UnsupportedName { path },
            WalkError::Io(path, source) => Self::Io {
                action: "read",
                path,
                source,
            },
        }
    }
}

/// The content of [`MANIFEST_FILE`].
///
/// A reader ignores the fields it does not know.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct Manifest {
    pub(super) format_version: u64,
    pub(super) kind: String,
    pub(super) database_format: String,
    pub(super) started_at: Timestamp,
    /// Every directory below the output, sorted.
    pub(super) directories: Vec<String>,
    /// Every file below the output but the manifest and the mark, sorted.
    pub(super) files: Vec<FileEntry>,
    /// The exported tables; absent in a copy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) tables: Option<Vec<TableEntry>>,
}

/// A file of an output.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct FileEntry {
    /// The path relative to the output, its components separated by `/`.
    pub(super) path: String,
    pub(super) size: u64,
    /// The SHA-256 of the content, in lowercase hexadecimal digits.
    pub(super) sha256: String,
}

/// An exported table.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct TableEntry {
    pub(super) name: String,
    /// The path of the file holding the rows, as in [`FileEntry::path`].
    pub(super) file: String,
    pub(super) rows: u64,
}

/// Returns the content of [`MARK_FILE`] for a manifest with the hash
/// `sha256`: a line `sha256sum --check` reads.
pub(super) fn mark_line(sha256: &str) -> String {
    format!("{sha256}  {MANIFEST_FILE}\n")
}

/// The directories and regular files below a directory, as sorted relative
/// paths with `/` between their components.
#[derive(Debug, Default)]
pub(super) struct Tree {
    pub(super) directories: Vec<String>,
    pub(super) files: Vec<String>,
}

pub(super) enum WalkError {
    /// Neither a regular file nor a directory.
    UnsupportedFile(PathBuf),
    /// Not UTF-8.
    UnsupportedName(PathBuf),
    Io(PathBuf, io::Error),
}

/// Lists what is below the directory `root`, following no symbolic link, not
/// even `root` itself.
pub(super) fn walk(root: &Path) -> Result<Tree, WalkError> {
    let metadata = fs::symlink_metadata(root).map_err(|e| WalkError::Io(root.to_path_buf(), e))?;
    if !metadata.is_dir() {
        return Err(WalkError::UnsupportedFile(root.to_path_buf()));
    }

    let mut tree = Tree::default();
    let mut pending = vec![String::new()];
    while let Some(relative) = pending.pop() {
        let directory = root.join(&relative);
        let entries = fs::read_dir(&directory).map_err(|e| WalkError::Io(directory.clone(), e))?;
        for entry in entries {
            let entry = entry.map_err(|e| WalkError::Io(directory.clone(), e))?;
            let path = entry.path();
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| WalkError::UnsupportedName(path.clone()))?;
            let relative = if relative.is_empty() {
                name
            } else {
                format!("{relative}/{name}")
            };
            let file_type = entry
                .file_type()
                .map_err(|e| WalkError::Io(path.clone(), e))?;
            if file_type.is_dir() {
                tree.directories.push(relative.clone());
                pending.push(relative);
            } else if file_type.is_file() {
                tree.files.push(relative);
            } else {
                return Err(WalkError::UnsupportedFile(path));
            }
        }
    }
    tree.directories.sort_unstable();
    tree.files.sort_unstable();
    Ok(tree)
}

/// Returns the size and the SHA-256, in hexadecimal digits, of the file at
/// `path`.
pub(super) fn hash_file(path: &Path) -> io::Result<(u64, String)> {
    let mut file = File::open(path)?;
    let mut context = Context::new(&SHA256);
    let mut buffer = vec![0; BUFFER_SIZE];
    let mut size = 0;
    loop {
        let read = match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        context.update(buffer.get(..read).unwrap_or_default());
        size += u64::try_from(read).map_err(io::Error::other)?;
    }
    Ok((size, HEXLOWER.encode(context.finish().as_ref())))
}

pub(super) fn create_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().mode(DIR_MODE).create(path)
}

pub(super) fn create_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(FILE_MODE)
        .open(path)
}

/// Copies the regular file `source` to the new file `destination` and flushes
/// it to disk.
pub(super) fn copy_file(source: &Path, destination: &Path) -> Result<(), OutputError> {
    let listed = fs::symlink_metadata(source).map_err(OutputError::io("read", source))?;
    let unsupported = || OutputError::UnsupportedFile {
        path: source.to_path_buf(),
    };
    if !listed.is_file() {
        return Err(unsupported());
    }
    let mut from = File::open(source).map_err(OutputError::io("open", source))?;
    let opened = from.metadata().map_err(OutputError::io("read", source))?;
    // A link put in the file's place since it was listed would have been
    // followed by the open.
    if (listed.dev(), listed.ino()) != (opened.dev(), opened.ino()) {
        return Err(unsupported());
    }

    let mut to = create_file(destination).map_err(OutputError::io("create", destination))?;
    io::copy(&mut from, &mut to).map_err(OutputError::io("copy", source))?;
    to.sync_all().map_err(OutputError::io("flush", destination))
}

fn sync_dir(path: &Path) -> Result<(), OutputError> {
    File::open(path)
        .and_then(|dir| dir.sync_all())
        .map_err(OutputError::io("flush", path))
}

fn write_file(path: &Path, content: &[u8]) -> Result<(), OutputError> {
    let mut file = create_file(path).map_err(OutputError::io("create", path))?;
    file.write_all(content)
        .and_then(|()| file.sync_all())
        .map_err(OutputError::io("write", path))
}

/// Returns `destination` as an absolute path, and the directory it is to be
/// created in.
pub(super) fn resolve(destination: &Path) -> Result<(PathBuf, PathBuf), OutputError> {
    let path = std::path::absolute(destination).map_err(OutputError::io("resolve", destination))?;
    if fs::symlink_metadata(&path).is_ok() {
        return Err(OutputError::DestinationExists { path });
    }
    let parent = path.parent().unwrap_or(&path);
    let parent = parent
        .canonicalize()
        .map_err(OutputError::io("open", parent))?;
    Ok((path, parent))
}

/// The directory of an output being written, removed again when dropped unless
/// it was finished.
#[derive(Debug)]
pub(super) struct Output {
    path: PathBuf,
    finished: bool,
}

impl Output {
    /// Creates the directory `path`, whose canonical parent is `parent`.
    ///
    /// It is refused inside any of `sources`, the directories of the store.
    pub(super) fn create(
        path: PathBuf,
        parent: &Path,
        sources: &[&Path],
    ) -> Result<Self, OutputError> {
        for source in sources {
            // A directory that does not exist holds nothing.
            if let Ok(directory) = source.canonicalize()
                && parent.starts_with(&directory)
            {
                return Err(OutputError::DestinationInsideStore { path, directory });
            }
        }
        match create_dir(&path) {
            Ok(()) => Ok(Self {
                path,
                finished: false,
            }),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                Err(OutputError::DestinationExists { path })
            }
            Err(e) => Err(OutputError::io("create", &path)(e)),
        }
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    /// Writes the manifest of everything in the directory, and the mark once
    /// all of it is on disk.
    ///
    /// The files have been flushed by whoever wrote them; the directories are
    /// flushed here.
    pub(super) fn finish(
        mut self,
        kind: OutputKind,
        started_at: Timestamp,
        tables: Option<Vec<TableEntry>>,
    ) -> Result<OutputInfo, OutputError> {
        let tree = walk(&self.path)?;
        let mut files = Vec::with_capacity(tree.files.len());
        for file in tree.files {
            let path = self.path.join(&file);
            let (size, sha256) = hash_file(&path).map_err(OutputError::io("read", &path))?;
            files.push(FileEntry {
                path: file,
                size,
                sha256,
            });
        }
        for directory in &tree.directories {
            sync_dir(&self.path.join(directory))?;
        }

        let manifest = Manifest {
            format_version: FORMAT_VERSION,
            kind: kind.as_str().to_string(),
            database_format: DATABASE_FORMAT_VERSION.to_string(),
            started_at,
            directories: tree.directories,
            files,
            tables,
        };
        let path = self.path.join(MANIFEST_FILE);
        let mut content = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| OutputError::io("encode", &path)(e.into()))?;
        content.push(b'\n');
        write_file(&path, &content)?;
        sync_dir(&self.path)?;
        if let Some(parent) = self.path.parent() {
            sync_dir(parent)?;
        }

        #[cfg(test)]
        hook::run(hook::Point::BeforeMark);
        let sha256 = HEXLOWER.encode(digest(&SHA256, &content).as_ref());
        let temporary = self.path.join(MARK_TMP_FILE);
        let mark = self.path.join(MARK_FILE);
        write_file(&temporary, mark_line(&sha256).as_bytes())?;
        fs::rename(&temporary, &mark).map_err(OutputError::io("create", &mark))?;
        #[cfg(test)]
        hook::run(hook::Point::AfterMark);
        sync_dir(&self.path)?;

        self.finished = true;
        Ok(OutputInfo {
            format_version: manifest.format_version,
            kind,
            database_format: manifest.database_format,
            started_at,
        })
    }

    fn remove(&self) -> io::Result<()> {
        // The mark goes first, so that a removal that stops halfway does not
        // leave an output that looks finished.
        match fs::remove_file(self.path.join(MARK_FILE)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        fs::remove_dir_all(&self.path)
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        if !self.finished
            && let Err(e) = self.remove()
        {
            warn!("cannot remove unfinished {}: {e}", self.path.display());
        }
    }
}

/// What the tests run while an output is made.
#[cfg(test)]
pub(super) mod hook {
    use std::cell::RefCell;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(in crate::backup) enum Point {
        /// The store is locked for the copy, and nothing is copied yet.
        CopyLocked,
        /// A pretrained model is about to be copied.
        CopyingPretrained,
        /// The rows of a table are about to be exported.
        ExportingTable,
        /// Everything but the mark is on disk.
        BeforeMark,
        /// The mark has just become visible.
        AfterMark,
    }

    type Hook = Box<dyn FnMut(Point)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Has `hook` run at every point this thread reaches.
    pub(in crate::backup) fn set(hook: impl FnMut(Point) + 'static) {
        HOOK.set(Some(Box::new(hook)));
    }

    pub(in crate::backup) fn clear() {
        HOOK.set(None);
    }

    pub(in crate::backup) fn run(point: Point) {
        HOOK.with_borrow_mut(|hook| {
            if let Some(hook) = hook {
                hook(point);
            }
        });
    }
}
