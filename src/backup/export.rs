//! An export of the endpoint tables.

use std::{
    fs::File,
    io::{self, BufWriter, Write},
    path::Path,
    sync::RwLock,
};

use jiff::Timestamp;
use rocksdb::{OptimisticTransactionDB, ReadOptions, SnapshotWithThreadMode};
use tracing::{debug, info};

#[cfg(test)]
use super::output::hook;
use super::output::{
    Output, OutputError, OutputInfo, OutputKind, TABLES_DIR, TableEntry, create_dir, create_file,
    resolve,
};
use crate::{
    Store,
    tables::{DetachedDb, ENDPOINT_TABLES, EndpointTableExport},
};

type Snapshot<'a> = SnapshotWithThreadMode<'a, OptimisticTransactionDB>;

/// Exports the tables `REview` uses to admit endpoints and to choose the
/// documents it sends them, into the new directory `destination`.
///
/// The rows are those of one moment, so what one transaction wrote is in the
/// export as a whole or not at all. A read guard of `store` is held only at the
/// start, not while the rows are read, so the export holds up neither writers
/// nor whoever wants the write lock. A restore of the store does not wait for
/// the export but makes it fail. `docs/store-copy-format.md` describes the
/// export.
///
/// # Errors
///
/// Returns an error if `destination` exists or is inside a directory of the
/// store, if the lock of `store` is poisoned, if the database is closed, if a
/// restore of the store interrupts the export, or if reading the tables or a
/// file operation fails. What the call created is removed then.
pub fn export_endpoint_tables(
    store: &RwLock<Store>,
    destination: &Path,
) -> Result<OutputInfo, OutputError> {
    let (path, parent) = resolve(destination)?;
    let mut entries = Vec::new();
    let mut files = Vec::new();

    let guard = store.read().map_err(|_| OutputError::StorePoisoned)?;
    let output = Output::create(
        path,
        &parent,
        &[
            guard.states.path(),
            &guard.classifier_fm.classifiers_dir(),
            &guard.pretrained,
        ],
    )?;
    let directory = output.path().join(TABLES_DIR);
    create_dir(&directory).map_err(OutputError::io("create", &directory))?;

    let db = guard.states.detach().ok_or(OutputError::StoreClosed)?;
    drop(guard);

    let started_at = Timestamp::now();
    let snapshot = db.snapshot();
    for (name, export) in ENDPOINT_TABLES {
        if let EndpointTableExport::Omitted(reason) = export {
            debug!("Table {name:?} is not exported: {reason}");
            continue;
        }
        #[cfg(test)]
        hook::run(hook::Point::ExportingTable);
        let file_name = file_name(name);
        let path = directory.join(&file_name);
        let (rows, file) = write_rows(&db, &snapshot, name, &path)?;
        entries.push(TableEntry {
            name: name.to_string(),
            file: format!("{TABLES_DIR}/{file_name}"),
            rows,
        });
        files.push((path, file));
    }
    // A restore may close the database from here on.
    drop(snapshot);
    drop(db);

    for (path, file) in files {
        file.sync_all().map_err(OutputError::io("flush", &path))?;
    }
    let rows: u64 = entries.iter().map(|entry| entry.rows).sum();
    let path = output.path().to_path_buf();
    let info = output.finish(OutputKind::EndpointExport, started_at, Some(entries))?;
    info!(
        "Exported {rows} rows of the endpoint tables to {}",
        path.display()
    );
    Ok(info)
}

/// Returns the name of the file holding the rows of `table`.
fn file_name(table: &str) -> String {
    format!("{}.rows", table.replace(' ', "-"))
}

/// Writes the rows `snapshot` has in `table` to the new file `path`, and
/// returns their number and the file, which is not flushed to disk yet.
fn write_rows(
    db: &DetachedDb,
    snapshot: &Snapshot<'_>,
    table: &str,
    path: &Path,
) -> Result<(u64, File), OutputError> {
    let family = db
        .cf_handle(table)
        .expect("StateDb::open creates every family, and those of ENDPOINT_TABLES are among them");
    let write_error = || OutputError::io("write", path);
    let mut writer = BufWriter::new(create_file(path).map_err(OutputError::io("create", path))?);

    let mut options = ReadOptions::default();
    options.fill_cache(false);
    let mut iter = snapshot.raw_iterator_cf_opt(family, options);
    iter.seek_to_first();
    let mut rows = 0;
    while let Some((key, value)) = iter.item() {
        if db.is_interrupted() {
            return Err(OutputError::Interrupted);
        }
        for bytes in [key, value] {
            write_bytes(&mut writer, bytes).map_err(write_error())?;
        }
        rows += 1;
        iter.next();
    }
    iter.status().map_err(|source| OutputError::Database {
        action: format!("read table {table:?}"),
        source,
    })?;

    let file = writer
        .into_inner()
        .map_err(|e| write_error()(e.into_error()))?;
    Ok((rows, file))
}

/// Writes the length of `bytes` as a big-endian `u32`, and `bytes`.
fn write_bytes(writer: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    let length = u32::try_from(bytes.len()).map_err(io::Error::other)?;
    writer.write_all(&length.to_be_bytes())?;
    writer.write_all(bytes)
}
