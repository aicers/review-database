//! The `port_allocation` table.
//!
//! An instance binds one address per listener, and no two instances on a host
//! may bind the same one. This table is that allocator's state: one row per
//! allocated address, keyed `(host, transport, port)`, carrying the owner the
//! address belongs to, the address itself, and the idempotency key of the
//! attempt that took it.
//!
//! # The key is the uniqueness, and the value is where the address survives
//!
//! `(host, transport, port)` is the whole of the conflict model, and it is
//! deliberately address-blind: two listeners on one host and one transport
//! cannot share a port whatever addresses they name it with. The key
//! therefore drops the address, which makes the row the only place the
//! address survives — a retry rebuilding the request map it sent has nowhere
//! else to read it from — so the full [`SocketAddr`] is a value.
//!
//! The owner is a triple, `(component, instance, listener_key)`, because one
//! Giganto instance owns three listeners, two of them UDP: `(component,
//! instance)` alone cannot say which row is which listener's.
//!
//! # Existence means taken
//!
//! The row has no state column and no released marker, exactly as the
//! instance row of [`InstanceAllocation`](super::InstanceAllocation) has
//! none. `Released` is not a state; it is the absence of a row. A state
//! column would make a released row indistinguishable from a live one to any
//! reader that forgot to filter, and this crate is RocksDB, which has no
//! partial index and no way to say "unique among the rows that are not
//! released" — so a released row left behind would make its port permanently
//! unusable. Release is a delete.
//!
//! # Two secondary indexes, both with the discriminator in the key
//!
//! Nothing reads a row by the port it already knows, and one attempt and one
//! instance each own three of Giganto's rows, so an index keyed on the
//! attempt or the instance alone would have its entries overwrite one another
//! in a store with no multi-map. Each index therefore carries the listener key
//! as its last segment, and each lives in a column family of its own:
//!
//! | Column family | Key | Value |
//! | --- | --- | --- |
//! | [`PORT_ALLOCATIONS`](super::PORT_ALLOCATIONS) | `(host, transport, port)` | the owner, the address and the owning key |
//! | [`PORT_ALLOCATIONS_BY_ATTEMPT`](super::PORT_ALLOCATIONS_BY_ATTEMPT) | `(idempotency_key, listener_key)` | the primary key |
//! | [`PORT_ALLOCATIONS_BY_INSTANCE`](super::PORT_ALLOCATIONS_BY_INSTANCE) | `(host, component, instance, listener_key)` | the primary key |
//!
//! A re-driven attempt restores its own rows by prefix scan on
//! `idempotency_key`; a removal deletes an instance's rows, and a reader lists
//! them, both by prefix scan on `(host, component, instance)`.
//!
//! Every index entry is written and deleted in the **same transaction** as the
//! primary row. A half-updated index is not a safe pause; it is a row the only
//! two readers can no longer find.
//!
//! # Writing
//!
//! Nothing may write a row directly. Two concurrent installs write
//! **different** `operation_attempt` rows, so their transactions do not
//! conflict and "in the same transaction" does not stop both committing the
//! same port — the unique key does. A plain atomic write batch is not that
//! primitive either: two batches writing one key both succeed and the second
//! overwrites the first. Every key is therefore read with
//! `get_for_update_cf(..., EXCLUSIVE)` before it is written, which is what
//! [`Map::insert_with_transaction`](crate::Map::insert_with_transaction) does,
//! spelled out here so that the loser can name the winner rather than only
//! failing.
//!
//! What is written is what the install request asked for. The attempt row
//! keeps that request's digest and not its addresses, so these rows are the
//! only place a retry can read them back from, and nothing downstream could
//! tell rows taken for one request from rows taken for another. The addresses
//! are therefore checked against the request the attempt records before any
//! of them is taken, at the entry point below that sees both.
//!
//! As with the instance number, neither half of an address's life has a public
//! entry point here: an address is taken by the write that records the
//! operation taking it, and given back by the write that justifies giving it
//! back. Both live on the other side, in `Table<'_, OperationAttempt>`:
//! [`allocate_instance_and_addrs`](Table::allocate_instance_and_addrs) takes
//! the instance number, the addresses and the attempt that owns them in one
//! transaction, and every writer of an `operation_attempt` row releases what
//! the row it stores gives back, in that row's own transaction.
//!
//! That a row cannot be written or deleted directly is enforced by the
//! compiler rather than by convention: the generic write API on [`Table`] is
//! bounded by [`UniqueKey`](crate::UniqueKey) and [`Value`](super::Value), and
//! [`PortAllocation`] implements neither, so `put`, `insert`,
//! `update_with_transaction` and `delete_with_transaction` do not exist for
//! this table at all.
//!
//! Reading is limited to the three keyed reads: [`get`](Table::get) by
//! address, [`allocated_by`](Table::allocated_by) by the attempt that took the
//! rows and [`allocated_for`](Table::allocated_for) by the instance holding
//! them. The generic [`Iterable`](crate::Iterable) API is not implemented for
//! this record, so a caller of
//! [`Store::port_allocation_map`](crate::Store::port_allocation_map) outside
//! the crate cannot scan the table either.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;
use std::net::SocketAddr;

use anyhow::{Context, Result, anyhow, bail};
use rocksdb::{IteratorMode, OptimisticTransactionDB, ReadOptions, Transaction};
use serde::{Deserialize, Serialize};

use super::OperationAttempt;
use super::instance_allocation::{Release, release_of};
use super::key_segment::{push_segment, take_segment};
use crate::{EXCLUSIVE, Map, Table, types::FromKeyValue};

const KEY_SEGMENT_CONTEXT: &str = "port allocation key segment";

/// The key tag of [`Transport::Tcp`].
const TCP_TAG: u8 = 1;

/// The key tag of [`Transport::Udp`].
const UDP_TAG: u8 = 2;

/// The transport an address is bound on.
///
/// It is part of the allocation key rather than of the value: a TCP and a UDP
/// listener on one host may hold the same port number without conflicting,
/// which is exactly the case a Giganto instance presents.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[repr(u8)]
pub enum Transport {
    Tcp = TCP_TAG,
    Udp = UDP_TAG,
}

impl Transport {
    /// Returns the byte the key encodes this transport as.
    fn tag(self) -> u8 {
        match self {
            Self::Tcp => TCP_TAG,
            Self::Udp => UDP_TAG,
        }
    }

    /// Reads back the byte [`Transport::tag`] wrote.
    fn from_tag(tag: u8) -> Result<Self> {
        match tag {
            TCP_TAG => Ok(Self::Tcp),
            UDP_TAG => Ok(Self::Udp),
            _ => bail!("a port allocation key names no transport this build knows"),
        }
    }
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => f.write_str("TCP"),
            Self::Udp => f.write_str("UDP"),
        }
    }
}

/// One address an install asks its instance to bind.
///
/// The listener key is the caller's name for the listener, and it is what
/// tells one of an instance's rows from another: it is the last segment of
/// both index keys, so two bindings of one attempt may not share it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListenerBinding {
    /// The name the component knows the listener by. Never empty.
    pub listener_key: String,
    /// The transport the listener binds on.
    pub transport: Transport,
    /// The address the listener binds.
    pub addr: SocketAddr,
}

/// Who an allocated address belongs to.
///
/// `(component, instance)` alone cannot say which of an instance's rows this
/// is — one Giganto instance owns three listeners, two of them UDP — so the
/// listener key is part of the owner rather than a detail of the value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortOwner {
    /// The canonical package-id of the component the address belongs to.
    pub component: String,
    /// The instance number the address belongs to.
    pub instance: u32,
    /// The name the component knows the listener by.
    pub listener_key: String,
}

impl fmt::Display for PortOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "listener {} of instance {} of component {}",
            self.listener_key, self.instance, self.component
        )
    }
}

/// An address allocated to one listener of one instance on a host.
///
/// # Identity
///
/// The row is keyed by `(host, transport, port)`, and the key is the whole of
/// the uniqueness: a second row for an address already held cannot exist,
/// because it would be the same key. The key is address-blind on purpose, so
/// the value carries the full [`SocketAddr`] — the row is the only place it
/// survives.
///
/// # Writing
///
/// A row is written by the allocator alone. A record that implements
/// [`UniqueKey`](crate::UniqueKey) is admitted to the generic write API:
///
/// ```
/// fn generic_write_api<R: review_database::UniqueKey>() {}
/// generic_write_api::<review_database::TorExitNode>();
/// ```
///
/// A `PortAllocation` is not, which is what stops a caller from taking an
/// address without the conflict-detecting read that makes two concurrent
/// installs pick different ones, and from dropping a row while its index
/// entries stand:
///
/// ```compile_fail
/// fn generic_write_api<R: review_database::UniqueKey>() {}
/// generic_write_api::<review_database::PortAllocation>();
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortAllocation {
    /// The host the address is bound on.
    pub host: String,
    /// The transport the address is bound on.
    pub transport: Transport,
    /// The port the address is bound on, which is `addr`'s own.
    pub port: u16,
    /// The canonical package-id of the component the address belongs to.
    pub component: String,
    /// The instance number the address belongs to.
    pub instance: u32,
    /// The name the component knows the listener by. Never empty.
    pub listener_key: String,
    /// The full address, which the key drops.
    pub addr: SocketAddr,
    /// The idempotency key of the attempt that allocated the address.
    ///
    /// This is what lets a re-driven attempt find its own rows instead of
    /// taking a second set, and what ties the row to the record whose write
    /// releases it. Never empty.
    pub idempotency_key: String,
}

impl PortAllocation {
    /// Returns the triple the address belongs to.
    #[must_use]
    pub fn owner(&self) -> PortOwner {
        PortOwner {
            component: self.component.clone(),
            instance: self.instance,
            listener_key: self.listener_key.clone(),
        }
    }

    /// Returns the entry of the request map this row restores.
    ///
    /// A re-driven attempt rebuilds exactly what it sent from these, which is
    /// why the address is on the row rather than only in the key it was
    /// hashed into.
    #[must_use]
    pub fn binding(&self) -> ListenerBinding {
        ListenerBinding {
            listener_key: self.listener_key.clone(),
            transport: self.transport,
            addr: self.addr,
        }
    }

    /// Returns the record's serialized value.
    fn record_value(&self) -> Vec<u8> {
        let value = Value {
            component: Cow::Borrowed(&self.component),
            instance: self.instance,
            listener_key: Cow::Borrowed(&self.listener_key),
            addr: self.addr,
            idempotency_key: Cow::Borrowed(&self.idempotency_key),
        };
        super::serialize(&value).expect("serializable")
    }
}

/// The stored shape of a [`PortAllocation`]'s value.
///
/// The key carries `(host, transport, port)`, so nothing here repeats them.
#[derive(Deserialize, Serialize)]
struct Value<'a> {
    component: Cow<'a, str>,
    instance: u32,
    listener_key: Cow<'a, str>,
    addr: SocketAddr,
    idempotency_key: Cow<'a, str>,
}

impl FromKeyValue for PortAllocation {
    fn from_key_value(key: &[u8], value: &[u8]) -> Result<Self> {
        let (host, transport, port) = decode_row_key(key)?;
        let value: Value = super::deserialize(value)?;
        if value.idempotency_key.is_empty() {
            bail!("a port allocation must name the attempt that owns it");
        }
        if value.listener_key.is_empty() {
            bail!("a port allocation must name the listener it belongs to");
        }
        if value.addr.port() != port {
            bail!("a port allocation holds an address bound on another port");
        }

        Ok(Self {
            host,
            transport,
            port,
            component: value.component.into_owned(),
            instance: value.instance,
            listener_key: value.listener_key.into_owned(),
            addr: value.addr,
            idempotency_key: value.idempotency_key.into_owned(),
        })
    }
}

/// What went wrong while allocating an address.
#[derive(Debug, thiserror::Error)]
pub enum PortAllocationError {
    /// Another owner already holds `(host, transport, port)`.
    ///
    /// The refusal carries the winner's owner triple, which is why the loser
    /// of a commit race looks again rather than reporting the bare conflict:
    /// the transaction that failed knows only that it failed, and the row
    /// naming the winner is readable only on the pass after it committed.
    #[error("{transport} port {port} on host {host} is already allocated to {owner}")]
    PortAllocationConflict {
        /// The host the contended address is bound on.
        host: String,
        /// The transport the contended address is bound on.
        transport: Transport,
        /// The contended port.
        port: u16,
        /// Who holds it.
        owner: PortOwner,
    },
    /// The database read or write failed, or a stored row was invalid.
    #[error(transparent)]
    Database(#[from] anyhow::Error),
}

/// The key of one allocated address.
fn row_key(host: &str, transport: Transport, port: u16) -> Result<Vec<u8>> {
    let mut key = Vec::new();
    push_segment(&mut key, host, KEY_SEGMENT_CONTEXT)?;
    key.push(transport.tag());
    key.extend_from_slice(&port.to_be_bytes());
    Ok(key)
}

/// Decodes the `(host, transport, port)` triple [`row_key`] wrote.
fn decode_row_key(bytes: &[u8]) -> Result<(String, Transport, u16)> {
    let (host, rest) = take_segment(bytes, "a port allocation key")?;
    let (tag, rest) = rest
        .split_first()
        .context("a port allocation key is missing its transport")?;
    let transport = Transport::from_tag(*tag)?;
    let port = <[u8; 2]>::try_from(rest)
        .ok()
        .map(u16::from_be_bytes)
        .context("a port allocation key is missing its port")?;
    Ok((host, transport, port))
}

/// The attempt index's key space of one attempt.
fn attempt_prefix(idempotency_key: &str) -> Result<Vec<u8>> {
    let mut key = Vec::new();
    push_segment(&mut key, idempotency_key, KEY_SEGMENT_CONTEXT)?;
    Ok(key)
}

/// The attempt index's key of one listener of one attempt.
fn attempt_index_key(idempotency_key: &str, listener_key: &str) -> Result<Vec<u8>> {
    let mut key = attempt_prefix(idempotency_key)?;
    push_segment(&mut key, listener_key, KEY_SEGMENT_CONTEXT)?;
    Ok(key)
}

/// The instance index's key space of one instance.
fn instance_prefix(host: &str, component: &str, instance: u32) -> Result<Vec<u8>> {
    let mut key = Vec::new();
    push_segment(&mut key, host, KEY_SEGMENT_CONTEXT)?;
    push_segment(&mut key, component, KEY_SEGMENT_CONTEXT)?;
    key.extend_from_slice(&instance.to_be_bytes());
    Ok(key)
}

/// The instance index's key of one listener of one instance.
fn instance_index_key(
    host: &str,
    component: &str,
    instance: u32,
    listener_key: &str,
) -> Result<Vec<u8>> {
    let mut key = instance_prefix(host, component, instance)?;
    push_segment(&mut key, listener_key, KEY_SEGMENT_CONTEXT)?;
    Ok(key)
}

/// Reads every index entry under `prefix` as `(entry key, primary key)`.
fn index_entries(index: &Map<'_>, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    collect_entries(
        index
            .db
            .iterator_cf_opt(index.cf, prefix_range(prefix), IteratorMode::Start),
    )
}

/// [`index_entries`], reading through `txn` so that the entries this
/// transaction has written are seen alongside the committed ones.
fn index_entries_within(
    index: &Map<'_>,
    prefix: &[u8],
    txn: &Transaction<'_, OptimisticTransactionDB>,
) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    collect_entries(txn.iterator_cf_opt(index.cf, prefix_range(prefix), IteratorMode::Start))
}

/// The read options that bound a scan to `prefix`.
fn prefix_range(prefix: &[u8]) -> ReadOptions {
    let mut readopts = ReadOptions::default();
    readopts.set_iterate_range(rocksdb::PrefixRange(prefix));
    readopts
}

/// Drains an index iterator into owned `(entry key, primary key)` pairs.
fn collect_entries<I, K, V>(iter: I) -> Result<Vec<(Vec<u8>, Vec<u8>)>>
where
    I: Iterator<Item = Result<(K, V), rocksdb::Error>>,
    K: AsRef<[u8]>,
    V: AsRef<[u8]>,
{
    let mut entries = Vec::new();
    for entry in iter {
        let (key, value) = entry.context("cannot read the port allocation index")?;
        entries.push((key.as_ref().to_vec(), value.as_ref().to_vec()));
    }
    Ok(entries)
}

/// Functions for the `port_allocation` table.
impl<'d> Table<'d, PortAllocation> {
    /// Opens the `port_allocation` table in the database.
    ///
    /// Returns `None` unless all three column families are present. The three
    /// are one table and are opened as one — a primary without an index would
    /// let a row be written that neither reader can find.
    pub(super) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        let primary = Map::open(db, super::PORT_ALLOCATIONS)?;
        Map::open(db, super::PORT_ALLOCATIONS_BY_ATTEMPT)?;
        Map::open(db, super::PORT_ALLOCATIONS_BY_INSTANCE)?;
        Some(Table::new(primary))
    }

    /// Returns the row for `(host, transport, port)`, or `None` if the
    /// address is free.
    ///
    /// # Errors
    ///
    /// Returns an error if the stored row is invalid or the database operation
    /// fails.
    pub fn get(
        &self,
        host: &str,
        transport: Transport,
        port: u16,
    ) -> Result<Option<PortAllocation>> {
        let key = row_key(host, transport, port)?;
        let Some(value) = self.map.get(&key)? else {
            return Ok(None);
        };
        Ok(Some(PortAllocation::from_key_value(&key, value.as_ref())?))
    }

    /// Returns every address `idempotency_key` allocated, in the index's own
    /// key order — by the listener key's length, then its bytes, which is
    /// what a length-prefixed segment sorts as.
    ///
    /// This is the one prefix scan a re-driven attempt rebuilds its request
    /// map from: every row carries the full address, so the reconstruction is
    /// exactly what the attempt sent.
    ///
    /// # Errors
    ///
    /// Returns an error if the attempt index is not registered, if an entry
    /// names a row that does not exist, if a stored row is invalid, or if the
    /// database operation fails.
    pub fn allocated_by(&self, idempotency_key: &str) -> Result<Vec<PortAllocation>> {
        let index = self.by_attempt()?;
        self.rows_named_by(&index_entries(&index, &attempt_prefix(idempotency_key)?)?)
    }

    /// Returns every address allocated to `(host, component, instance)`, in
    /// the same order [`Table::allocated_by`] reads, whichever attempt took
    /// it.
    ///
    /// # Errors
    ///
    /// Returns an error if the instance index is not registered, if an entry
    /// names a row that does not exist, if a stored row is invalid, or if the
    /// database operation fails.
    pub fn allocated_for(
        &self,
        host: &str,
        component: &str,
        instance: u32,
    ) -> Result<Vec<PortAllocation>> {
        let index = self.by_instance()?;
        self.rows_named_by(&index_entries(
            &index,
            &instance_prefix(host, component, instance)?,
        )?)
    }

    /// Allocates every address in `bindings` to `(host, component, instance)`
    /// within `txn`, and returns the rows.
    ///
    /// Each key is read with `get_for_update` before it is written, which is
    /// the whole of what stops a double allocation: two concurrent installs
    /// write different `operation_attempt` rows, so their transactions do not
    /// conflict on that, and a plain write batch would let the second
    /// overwrite the first. Locking the key orders the writers, so one commits
    /// and the other's commit fails; the re-run then reads the winner's row
    /// and answers [`PortAllocationError::PortAllocationConflict`] naming it.
    ///
    /// A row this attempt already holds, unchanged, is left as it stands, so
    /// a re-drive of one transaction is idempotent rather than a conflict with
    /// itself.
    ///
    /// The primary row and both index entries are written together. A partial
    /// failure leaves none of them, because they are one transaction and the
    /// caller commits it once.
    ///
    /// Deliberately not public, and there is no self-committing allocation at
    /// all: an address taken by a transaction of its own is held by nothing if
    /// the process stops before the attempt is recorded, and nothing would
    /// ever give it back, because every release is justified by the record
    /// that in that case was never written. The addresses, the instance
    /// number keyed into their owner, and the attempt that owns them land
    /// together or not at all, which is what
    /// [`Table::allocate_instance_and_addrs`] does.
    ///
    /// # Errors
    ///
    /// Returns [`PortAllocationError::PortAllocationConflict`] if another
    /// owner already holds one of the addresses, or
    /// [`PortAllocationError::Database`] if `idempotency_key` is empty, if a
    /// listener key is empty or named twice, if an index is not registered,
    /// or if the database operation fails.
    pub(super) fn allocate_with_transaction(
        &self,
        host: &str,
        component: &str,
        instance: u32,
        idempotency_key: &str,
        bindings: &[ListenerBinding],
        txn: &Transaction<'_, OptimisticTransactionDB>,
    ) -> Result<Vec<PortAllocation>, PortAllocationError> {
        if idempotency_key.is_empty() {
            return Err(anyhow!("a port allocation must name the attempt that owns it").into());
        }
        // The listener key is the last segment of both index keys, so two
        // bindings sharing one would have the second entry overwrite the
        // first and leave a row neither reader could find. Refused rather
        // than written, because the row that vanishes from the indexes is
        // still holding its port.
        let mut listener_keys = BTreeSet::new();
        for binding in bindings {
            if binding.listener_key.is_empty() {
                return Err(anyhow!(
                    "operation attempt {idempotency_key} names an address with no listener key"
                )
                .into());
            }
            if !listener_keys.insert(binding.listener_key.as_str()) {
                return Err(anyhow!(
                    "operation attempt {idempotency_key} names listener {} twice, and one listener holds one address",
                    binding.listener_key
                )
                .into());
            }
        }

        let by_attempt = self.by_attempt()?;
        let by_instance = self.by_instance()?;
        let mut rows = Vec::with_capacity(bindings.len());
        for binding in bindings {
            let row = PortAllocation {
                host: host.to_string(),
                transport: binding.transport,
                port: binding.addr.port(),
                component: component.to_string(),
                instance,
                listener_key: binding.listener_key.clone(),
                addr: binding.addr,
                idempotency_key: idempotency_key.to_string(),
            };
            let key = row_key(host, row.transport, row.port)?;
            if let Some(stored) = txn
                .get_for_update_cf(self.map.cf, &key, EXCLUSIVE)
                .context("cannot read the port allocation")?
            {
                let stored = PortAllocation::from_key_value(&key, &stored)?;
                if stored != row {
                    let owner = stored.owner();
                    return Err(PortAllocationError::PortAllocationConflict {
                        host: stored.host,
                        transport: stored.transport,
                        port: stored.port,
                        owner,
                    });
                }
                rows.push(stored);
                continue;
            }
            self.map
                .put_with_transaction(&key, &row.record_value(), txn)?;
            by_attempt.put_with_transaction(
                &attempt_index_key(idempotency_key, &row.listener_key)?,
                &key,
                txn,
            )?;
            by_instance.put_with_transaction(
                &instance_index_key(host, component, instance, &row.listener_key)?,
                &key,
                txn,
            )?;
            rows.push(row);
        }
        Ok(rows)
    }

    /// Deletes the rows `attempt` releases, if it releases any.
    ///
    /// Three writes release an address, and each of them is terminal and owes
    /// no cleanup: the one recording an attempt that **did not succeed** —
    /// failed, cancelled, rolled back, or expired and finalized as failed by
    /// `Table<'_, OperationAttempt>::sweep_expired` — the `cleanup_state`
    /// **discharge**, and the **confirmed removal**. These are the same three
    /// occasions that release the instance number the owner is keyed on, and
    /// they are the same transaction, so the two can never disagree.
    ///
    /// A terminal **success** is deliberately not one of them, and releasing
    /// on success would be worse than never writing the row: a stopped
    /// service reports nothing, so its ports would read as free and collide
    /// the moment it starts again. Before success the row is subordinate to
    /// the attempt, whose durable `expires_at` and sweep already bound it;
    /// after success the instance owns it, and it outlives its attempt.
    ///
    /// The first two release **the rows the attempt itself allocated**, found
    /// through the attempt index, so an update that failed does not release
    /// the addresses of the instance it was updating. A confirmed removal
    /// releases the rows of the instance, found through the instance index,
    /// whichever attempt allocated them, because the instance they belong to
    /// is gone.
    ///
    /// The delete rides the write that justifies it because "the port stays
    /// held" is not a safe crash answer on its own: an attempt that is
    /// terminal and owes no cleanup has nothing left that would revisit it,
    /// so a lost delete is a permanent leak rather than a pause. Either the
    /// row, both its index entries and the record all land or none of them
    /// does.
    ///
    /// Releasing an address that is already free is not an error, so a
    /// re-driven terminal write need not check first.
    ///
    /// # Errors
    ///
    /// Returns an error if an index is not registered, if a stored row is
    /// invalid, or if the database operation fails.
    pub(super) fn release_for_attempt(
        &self,
        attempt: &OperationAttempt,
        txn: &Transaction<'_, OptimisticTransactionDB>,
    ) -> Result<()> {
        let (Some(instance), Some(release)) = (attempt.instance, release_of(attempt)) else {
            return Ok(());
        };
        let (index, prefix) = match release {
            Release::OwnedByTheAttempt => (
                self.by_attempt()?,
                attempt_prefix(&attempt.idempotency_key)?,
            ),
            Release::ConfirmedRemoval => (
                self.by_instance()?,
                instance_prefix(&attempt.host, &attempt.target, instance)?,
            ),
        };
        for (entry_key, primary_key) in index_entries_within(&index, &prefix, txn)? {
            // The row is read for update before it is believed, so this
            // delete is ordered against a write for the same address rather
            // than merely following the scan that found it.
            let Some(value) = txn
                .get_for_update_cf(self.map.cf, &primary_key, EXCLUSIVE)
                .context("cannot read the port allocation")?
            else {
                // A row and its entries go together, so an entry naming
                // nothing is left over from a repair rather than a state this
                // table writes. It goes with this delete rather than
                // outliving it.
                index.delete_with_transaction(&entry_key, txn)?;
                continue;
            };
            let row = PortAllocation::from_key_value(&primary_key, &value)?;
            if release == Release::OwnedByTheAttempt
                && row.idempotency_key != attempt.idempotency_key
            {
                continue;
            }
            self.remove_with_transaction(&row, txn)?;
        }
        Ok(())
    }

    /// Deletes a row and both index entries naming it, within `txn`.
    fn remove_with_transaction(
        &self,
        row: &PortAllocation,
        txn: &Transaction<'_, OptimisticTransactionDB>,
    ) -> Result<()> {
        self.by_attempt()?.delete_with_transaction(
            &attempt_index_key(&row.idempotency_key, &row.listener_key)?,
            txn,
        )?;
        self.by_instance()?.delete_with_transaction(
            &instance_index_key(&row.host, &row.component, row.instance, &row.listener_key)?,
            txn,
        )?;
        self.map
            .delete_with_transaction(&row_key(&row.host, row.transport, row.port)?, txn)
    }

    /// Returns the rows the given index entries name, in the order they were
    /// read.
    fn rows_named_by(&self, entries: &[(Vec<u8>, Vec<u8>)]) -> Result<Vec<PortAllocation>> {
        let mut rows = Vec::with_capacity(entries.len());
        for (_, primary_key) in entries {
            let value = self
                .map
                .get(primary_key)?
                .context("a port allocation index entry names a row that does not exist")?;
            rows.push(PortAllocation::from_key_value(primary_key, value.as_ref())?);
        }
        Ok(rows)
    }

    /// Opens the `(idempotency_key, listener_key)` index.
    fn by_attempt(&self) -> Result<Map<'_>> {
        Map::open(self.map.db, super::PORT_ALLOCATIONS_BY_ATTEMPT)
            .context("the port allocation attempt index is not registered")
    }

    /// Opens the `(host, component, instance, listener_key)` index.
    fn by_instance(&self) -> Result<Map<'_>> {
        Map::open(self.map.db, super::PORT_ALLOCATIONS_BY_INSTANCE)
            .context("the port allocation instance index is not registered")
    }
}

#[cfg(test)]
mod tests;
