//! Opaque customer endpoint packs and the latest signed document pointers.
//!
//! All operations read a common guard before scanning and write it when they
//! mutate records. RocksDB does not track iterator ranges; the guard makes
//! concurrent inserts, marker
//! changes, removals and pruning conflict and retry from a fresh snapshot.
//! Marker existence checks and pack deletion therefore share one serial order.
//! Customer writes also read the deletion-job key for update, so a concurrent
//! deletion job prevents a write from committing after the job starts.

use anyhow::{Context, Result};
use aws_lc_rs::digest::{SHA256, digest};
use jiff::Timestamp;
use review_protocol::types::SignatureSource;
use rocksdb::{ColumnFamily, IteratorMode, OptimisticTransactionDB};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    EXCLUSIVE, Store,
    signature::{Txn, deserialize, serialize},
    tables,
};

const GUARD_KEY: &[u8] = b"guard";

/// The applied source version included in an endpoint pack.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EndpointPackSource {
    pub source: SignatureSource,
    pub source_version: String,
    pub converter_version: String,
    pub applied_at: Timestamp,
}

/// The metadata of an opaque customer pack, excluding its bytes.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EndpointPackMetadata {
    pub pack_sha256: [u8; 32],
    pub size: u64,
    pub rule_count: u64,
    pub sources: Vec<EndpointPackSource>,
    pub created_at: Timestamp,
}

/// The pack named by a group's latest signed document, or none for an empty document.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EndpointPackMarker {
    pub recovery_epoch: u64,
    pub version: u64,
    pub pack_sha256: Option<[u8; 32]>,
}

/// A refusal to change a customer endpoint pack or marker.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum EndpointPackError {
    /// The bytes do not have the supplied SHA-256.
    #[error("endpoint pack bytes do not match the supplied SHA-256")]
    HashMismatch,
    /// The customer has a deletion job, in any state.
    #[error("customer {customer_id} has a data deletion job")]
    CustomerDeleted { customer_id: u32 },
    /// The referenced pack does not belong to the customer.
    #[error("customer {customer_id} does not have the referenced endpoint pack")]
    PackNotFound { customer_id: u32 },
}

struct Families<'d> {
    db: &'d OptimisticTransactionDB,
    packs: &'d ColumnFamily,
    bytes: &'d ColumnFamily,
    markers: &'d ColumnFamily,
    guard: &'d ColumnFamily,
    jobs: &'d ColumnFamily,
}

fn customer_key(customer_id: u32, suffix: &[u8]) -> Vec<u8> {
    let mut key = customer_id.to_be_bytes().to_vec();
    key.extend_from_slice(suffix);
    key
}

impl<'d> Families<'d> {
    fn open(store: &'d Store) -> Self {
        let db = store.states.db();
        let cf = |name| {
            db.cf_handle(name)
                .expect("StateDb::open creates every MAP_NAMES family")
        };
        Self {
            db,
            packs: cf(tables::ENDPOINT_PACKS),
            bytes: cf(tables::ENDPOINT_PACK_BYTES),
            markers: cf(tables::ENDPOINT_PACK_MARKERS),
            guard: cf(tables::ENDPOINT_PACK_GUARD),
            jobs: cf(tables::CUSTOMER_DELETION_JOBS),
        }
    }

    fn run<T>(&self, mut body: impl FnMut(&Txn<'d>) -> Result<T>) -> Result<T> {
        crate::util::retry_on_contention(|| {
            let txn = Txn::begin(self.db);
            txn.get_for_update_cf(self.guard, GUARD_KEY, EXCLUSIVE)
                .context("cannot read endpoint pack guard")?;
            let result = body(&txn)?;
            #[cfg(test)]
            tests::before_commit();
            txn.commit()
                .context("cannot commit endpoint pack transaction")?;
            Ok(result)
        })
    }

    fn touch(&self, txn: &Txn<'_>) -> Result<()> {
        txn.put_cf(self.guard, GUARD_KEY, [])
            .context("cannot write endpoint pack guard")
    }

    fn check_customer(&self, txn: &Txn<'_>, customer_id: u32) -> Result<()> {
        if txn
            .get_for_update_cf(self.jobs, customer_id.to_be_bytes(), EXCLUSIVE)
            .context("cannot read endpoint pack customer's deletion job")?
            .is_some()
        {
            return Err(EndpointPackError::CustomerDeleted { customer_id }.into());
        }
        Ok(())
    }

    fn delete_pack(&self, txn: &Txn<'_>, key: &[u8]) -> Result<()> {
        txn.delete_cf(self.packs, key)
            .context("cannot delete endpoint pack metadata")?;
        txn.delete_cf(self.bytes, key)
            .context("cannot delete endpoint pack bytes")
    }
}

impl Store {
    /// Stores a verified pack, keeping existing metadata and the later creation time on a rewrite.
    ///
    /// # Errors
    /// Returns an error if the hash differs, the customer has a deletion job,
    /// or reading, encoding or committing the records fails.
    pub fn write_endpoint_pack(
        &self,
        customer_id: u32,
        pack_sha256: [u8; 32],
        bytes: &[u8],
        rule_count: u64,
        sources: &[EndpointPackSource],
        created_at: Timestamp,
    ) -> Result<()> {
        if digest(&SHA256, bytes).as_ref() != pack_sha256 {
            return Err(EndpointPackError::HashMismatch.into());
        }
        let f = Families::open(self);
        let key = customer_key(customer_id, &pack_sha256);
        f.run(|txn| {
            f.check_customer(txn, customer_id)?;
            let stored = txn
                .get_for_update_cf(f.packs, &key, EXCLUSIVE)
                .context("cannot read endpoint pack metadata")?;
            let metadata = if let Some(stored) = stored {
                let mut stored: EndpointPackMetadata = deserialize(&stored)?;
                stored.created_at = stored.created_at.max(created_at);
                stored
            } else {
                txn.put_cf(f.bytes, &key, bytes)
                    .context("cannot write endpoint pack bytes")?;
                EndpointPackMetadata {
                    pack_sha256,
                    size: u64::try_from(bytes.len()).context("endpoint pack size exceeds u64")?,
                    rule_count,
                    sources: sources.to_vec(),
                    created_at,
                }
            };
            f.touch(txn)?;
            txn.put_cf(f.packs, &key, serialize(&metadata)?)
                .context("cannot write endpoint pack metadata")
        })
    }

    /// Returns a customer's pack bytes, or none if it has no such pack.
    ///
    /// # Errors
    /// Returns an error if the database read fails.
    pub fn endpoint_pack(
        &self,
        customer_id: u32,
        pack_sha256: [u8; 32],
    ) -> Result<Option<Vec<u8>>> {
        let f = Families::open(self);
        f.db.get_cf(f.bytes, customer_key(customer_id, &pack_sha256))
            .context("cannot read endpoint pack bytes")
    }

    /// Returns a pack's metadata without reading its bytes.
    ///
    /// # Errors
    /// Returns an error if reading or decoding the metadata fails.
    pub fn endpoint_pack_metadata(
        &self,
        customer_id: u32,
        pack_sha256: [u8; 32],
    ) -> Result<Option<EndpointPackMetadata>> {
        let f = Families::open(self);
        f.db.get_cf(f.packs, customer_key(customer_id, &pack_sha256))
            .context("cannot read endpoint pack metadata")?
            .map(|bytes| deserialize(&bytes))
            .transpose()
    }

    /// Returns all of a customer's pack metadata, ordered by SHA-256.
    ///
    /// # Errors
    /// Returns an error if reading or decoding the metadata fails.
    pub fn endpoint_packs(&self, customer_id: u32) -> Result<Vec<EndpointPackMetadata>> {
        let f = Families::open(self);
        let prefix = customer_id.to_be_bytes();
        let mut result = Vec::new();
        for entry in f.db.iterator_cf(
            f.packs,
            IteratorMode::From(&prefix, rocksdb::Direction::Forward),
        ) {
            let (key, bytes) = entry.context("cannot list endpoint packs")?;
            if !key.starts_with(&prefix) {
                break;
            }
            result.push(deserialize(&bytes)?);
        }
        Ok(result)
    }

    /// Records a group's marker only if its epoch and version are newer than the stored pair.
    ///
    /// # Errors
    /// Returns an error if the customer has a deletion job, the pack is missing,
    /// or reading, encoding or committing the records fails.
    pub fn write_endpoint_pack_marker(
        &self,
        customer_id: u32,
        target: &str,
        marker: &EndpointPackMarker,
    ) -> Result<bool> {
        let f = Families::open(self);
        let key = customer_key(customer_id, target.as_bytes());
        f.run(|txn| {
            f.check_customer(txn, customer_id)?;
            if let Some(hash) = marker.pack_sha256 {
                let pack = txn
                    .get_for_update_cf(f.packs, customer_key(customer_id, &hash), EXCLUSIVE)
                    .context("cannot read marker's endpoint pack")?;
                if pack.is_none() {
                    return Err(EndpointPackError::PackNotFound { customer_id }.into());
                }
            }
            if let Some(bytes) = txn
                .get_for_update_cf(f.markers, &key, EXCLUSIVE)
                .context("cannot read endpoint pack marker")?
            {
                let stored: EndpointPackMarker = deserialize(&bytes)?;
                if (marker.recovery_epoch, marker.version)
                    <= (stored.recovery_epoch, stored.version)
                {
                    return Ok(false);
                }
            }
            f.touch(txn)?;
            txn.put_cf(f.markers, &key, serialize(marker)?)
                .context("cannot write endpoint pack marker")?;
            Ok(true)
        })
    }

    /// Returns a group's marker, or none if it has none.
    ///
    /// # Errors
    /// Returns an error if reading or decoding the marker fails.
    pub fn endpoint_pack_marker(
        &self,
        customer_id: u32,
        target: &str,
    ) -> Result<Option<EndpointPackMarker>> {
        let f = Families::open(self);
        f.db.get_cf(f.markers, customer_key(customer_id, target.as_bytes()))
            .context("cannot read endpoint pack marker")?
            .map(|bytes| deserialize(&bytes))
            .transpose()
    }

    /// Returns every target and marker of a customer, ordered by target bytes.
    ///
    /// # Errors
    /// Returns an error if reading or decoding a marker or target fails.
    pub fn endpoint_pack_markers(
        &self,
        customer_id: u32,
    ) -> Result<Vec<(String, EndpointPackMarker)>> {
        let f = Families::open(self);
        let prefix = customer_id.to_be_bytes();
        let mut result = Vec::new();
        for entry in f.db.iterator_cf(
            f.markers,
            IteratorMode::From(&prefix, rocksdb::Direction::Forward),
        ) {
            let (key, bytes) = entry.context("cannot list endpoint pack markers")?;
            let Some(target) = key.strip_prefix(prefix.as_slice()) else {
                break;
            };
            result.push((
                std::str::from_utf8(target)
                    .context("endpoint pack target is not UTF-8")?
                    .to_owned(),
                deserialize(&bytes)?,
            ));
        }
        Ok(result)
    }

    /// Removes a group's marker and returns whether it existed.
    ///
    /// # Errors
    /// Returns an error if the customer has a deletion job or a database operation fails.
    pub fn remove_endpoint_pack_marker(&self, customer_id: u32, target: &str) -> Result<bool> {
        let f = Families::open(self);
        let key = customer_key(customer_id, target.as_bytes());
        f.run(|txn| {
            f.check_customer(txn, customer_id)?;
            let exists = txn
                .get_for_update_cf(f.markers, &key, EXCLUSIVE)
                .context("cannot read endpoint pack marker")?
                .is_some();
            if !exists {
                return Ok(false);
            }
            f.touch(txn)?;
            txn.delete_cf(f.markers, &key)
                .context("cannot remove endpoint pack marker")?;
            Ok(exists)
        })
    }

    /// Deletes unmarked packs created strictly before the cutoff and returns their count.
    ///
    /// # Errors
    /// Returns an error if reading, decoding or deleting records fails.
    pub fn prune_endpoint_packs(&self, cutoff: Timestamp) -> Result<usize> {
        let f = Families::open(self);
        f.run(|txn| {
            let mut referenced = std::collections::BTreeSet::new();
            for entry in txn.iterator_cf(f.markers, IteratorMode::Start) {
                let (key, bytes) = entry.context("cannot scan endpoint pack markers")?;
                let marker: EndpointPackMarker = deserialize(&bytes)?;
                if let Some(hash) = marker.pack_sha256 {
                    let customer = key
                        .get(..4)
                        .context("endpoint pack marker key is too short")?;
                    let mut pack_key = customer.to_vec();
                    pack_key.extend_from_slice(&hash);
                    referenced.insert(pack_key);
                }
            }
            let mut deleted = 0;
            for entry in txn.iterator_cf(f.packs, IteratorMode::Start) {
                let (key, bytes) = entry.context("cannot scan endpoint packs")?;
                let metadata: EndpointPackMetadata = deserialize(&bytes)?;
                if metadata.created_at < cutoff && !referenced.contains(key.as_ref()) {
                    f.delete_pack(txn, &key)?;
                    deleted += 1;
                }
            }
            if deleted > 0 {
                f.touch(txn)?;
            }
            Ok(deleted)
        })
    }

    /// Removes all packs and markers of a customer, including one with a deletion job.
    ///
    /// Returns the numbers of removed packs and markers, respectively.
    ///
    /// # Errors
    /// Returns an error if reading or deleting records fails.
    pub fn remove_customer_endpoint_packs(&self, customer_id: u32) -> Result<(usize, usize)> {
        let f = Families::open(self);
        let prefix = customer_id.to_be_bytes();
        f.run(|txn| {
            let mut counts = [0, 0];
            for (index, cf) in [f.packs, f.markers].into_iter().enumerate() {
                let mut removed = 0;
                for entry in
                    txn.iterator_cf(cf, IteratorMode::From(&prefix, rocksdb::Direction::Forward))
                {
                    let (key, _) = entry.context("cannot scan customer endpoint packs")?;
                    if !key.starts_with(&prefix) {
                        break;
                    }
                    txn.delete_cf(cf, &key)
                        .context("cannot remove customer endpoint pack record")?;
                    if index == 0 {
                        txn.delete_cf(f.bytes, &key)
                            .context("cannot remove customer endpoint pack bytes")?;
                    }
                    removed += 1;
                }
                counts[index] = removed;
            }
            if counts.iter().any(|count| *count > 0) {
                f.touch(txn)?;
            }
            Ok((counts[0], counts[1]))
        })
    }
}

#[cfg(test)]
mod tests;
