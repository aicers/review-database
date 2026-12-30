//! The directories a copy takes files from, read without following symbolic
//! links.
//!
//! Everything below such a directory is opened by its name in the open
//! directory it is in, never by a path. So a directory that is replaced with a
//! link while it is copied is refused, or its old content is copied if it was
//! open already, but the link is never followed.

use std::{
    ffi::OsStr,
    fs::{self, File},
    io,
    os::{
        fd::{AsFd, BorrowedFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::Path,
};

use rustix::fs::{AtFlags, CWD, Dir, FileType, Mode, OFlags, linkat, openat, statat};

use super::output::{OutputError, create_dir, create_file};

/// A regular file to be copied.
pub(super) struct SourceFile<'a> {
    directory: BorrowedFd<'a>,
    name: &'a str,
    /// The path for errors.
    path: &'a Path,
    file: File,
}

/// Copies `file` to the new file `destination` and flushes it to disk.
pub(super) fn copy_file(file: &mut SourceFile<'_>, destination: &Path) -> Result<(), OutputError> {
    let mut to = create_file(destination).map_err(OutputError::io("create", destination))?;
    io::copy(&mut file.file, &mut to).map_err(OutputError::io("copy", file.path))?;
    to.sync_all().map_err(OutputError::io("flush", destination))
}

/// Links `file` to `destination`, or copies it where it cannot be linked, such
/// as when `classifiers/` is a mount of its own.
///
/// A classifier file is on disk before it gets its name and is never written to
/// afterwards, so a link to it is as good as a copy.
pub(super) fn link_or_copy(
    file: &mut SourceFile<'_>,
    destination: &Path,
) -> Result<(), OutputError> {
    let flags = AtFlags::empty();
    if linkat(file.directory, file.name, CWD, destination, flags).is_err() {
        return copy_file(file, destination);
    }
    let opened = file
        .file
        .metadata()
        .map_err(OutputError::io("read", file.path))?;
    let linked = fs::symlink_metadata(destination).map_err(OutputError::io("read", destination))?;
    // Something else, such as a link, may have taken the name since the file
    // was opened.
    if (opened.dev(), opened.ino()) == (linked.dev(), linked.ino()) {
        Ok(())
    } else {
        Err(unsupported(file.path))
    }
}

/// Recreates the directory `source` at `destination`, passing every file to
/// `transfer`. A missing `source` counts as an empty one: a store that never
/// had a model has no `classifiers/`.
///
/// Neither `source` itself nor anything below it may be a symbolic link or a
/// special file.
pub(super) fn copy_tree(
    source: &Path,
    destination: &Path,
    transfer: impl Fn(&mut SourceFile<'_>, &Path) -> Result<(), OutputError>,
) -> Result<(), OutputError> {
    if matches!(fs::symlink_metadata(source), Err(e) if e.kind() == io::ErrorKind::NotFound) {
        return create_dir(destination).map_err(OutputError::io("create", destination));
    }
    let directory = open(CWD, source.as_os_str(), source, FileType::Directory)?;
    copy_dir(&directory, source, destination, &transfer)
}

/// Recreates the open `directory`, which was found at `source`.
///
/// Its files come before its directories, both sorted by name.
fn copy_dir(
    directory: &File,
    source: &Path,
    destination: &Path,
    transfer: &impl Fn(&mut SourceFile<'_>, &Path) -> Result<(), OutputError>,
) -> Result<(), OutputError> {
    create_dir(destination).map_err(OutputError::io("create", destination))?;
    let (files, directories) = list(directory, source)?;
    for name in &files {
        let path = source.join(name);
        let file = open(
            directory.as_fd(),
            OsStr::new(name),
            &path,
            FileType::RegularFile,
        )?;
        let mut file = SourceFile {
            directory: directory.as_fd(),
            name,
            path: &path,
            file,
        };
        transfer(&mut file, &destination.join(name))?;
    }
    for name in &directories {
        let path = source.join(name);
        let child = open(
            directory.as_fd(),
            OsStr::new(name),
            &path,
            FileType::Directory,
        )?;
        copy_dir(&child, &path, &destination.join(name), transfer)?;
    }
    Ok(())
}

/// Returns the names of the files and of the directories in the open
/// `directory`, which was found at `source`.
fn list(directory: &File, source: &Path) -> Result<(Vec<String>, Vec<String>), OutputError> {
    let (mut files, mut directories) = (Vec::new(), Vec::new());
    let entries =
        Dir::read_from(directory).map_err(|e| OutputError::io("read", source)(e.into()))?;
    for entry in entries {
        let entry = entry.map_err(|e| OutputError::io("read", source)(e.into()))?;
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let path = source.join(OsStr::from_bytes(name.to_bytes()));
        let Ok(utf8) = name.to_str() else {
            return Err(OutputError::UnsupportedName { path });
        };
        let file_type = match entry.file_type() {
            // Not every file system tells the type along with the name.
            FileType::Unknown => file_type(directory.as_fd(), OsStr::new(utf8))
                .map_err(OutputError::io("read", &path))?,
            file_type => file_type,
        };
        match file_type {
            FileType::RegularFile => files.push(utf8.to_string()),
            FileType::Directory => directories.push(utf8.to_string()),
            _ => return Err(unsupported(&path)),
        }
    }
    files.sort_unstable();
    directories.sort_unstable();
    Ok((files, directories))
}

/// Opens `name` in `directory` for reading, and refuses it unless it is of the
/// type `expected`. `path` is where it was found.
fn open(
    directory: BorrowedFd<'_>,
    name: &OsStr,
    path: &Path,
    expected: FileType,
) -> Result<File, OutputError> {
    // Without `NONBLOCK`, opening a pipe would wait for a writer.
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = match openat(directory, name, flags, Mode::empty()) {
        Ok(file) => File::from(file),
        // The error for a link or a socket depends on the system.
        Err(e) => {
            return Err(match file_type(directory, name) {
                Ok(found) if found != expected => unsupported(path),
                _ => OutputError::io("open", path)(e.into()),
            });
        }
    };
    let metadata = file.metadata().map_err(OutputError::io("read", path))?;
    let as_expected = match expected {
        FileType::Directory => metadata.is_dir(),
        _ => metadata.is_file(),
    };
    if as_expected {
        Ok(file)
    } else {
        Err(unsupported(path))
    }
}

/// Returns the type of `name` in `directory`, that of a link being its own.
fn file_type(directory: BorrowedFd<'_>, name: &OsStr) -> io::Result<FileType> {
    let stat = statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)?;
    Ok(FileType::from_raw_mode(stat.st_mode))
}

fn unsupported(path: &Path) -> OutputError {
    OutputError::UnsupportedFile {
        path: path.to_path_buf(),
    }
}
