//! The `channels` table.
//!
//! A channel names one or more capture points of a customer: combinations of a
//! sensor, an input port and a channel VLAN tag, as events carry them. Events
//! never store their channel, so a definition also applies to events stored
//! before it.
//!
//! All channels of a customer are one row, keyed by the customer ID. Two
//! writes for one customer therefore always conflict, and the retried one
//! checks the names and members again. The last assigned ID is kept apart
//! from the rows, in the `meta` table, so it outlives every channel.
//!
//! The IDs of the watched channels of a customer are one row of the `watched
//! channels` table, in ascending order; a customer without one has no row. A write
//! that turns the watching on reads the row of the channels for update, and one that
//! removes channels writes it and reads the row of the watched ones for update. So
//! of two such writes, the one that commits later is decided anew, and no channel
//! that does not exist is watched.

use std::collections::{BTreeSet, HashMap, HashSet};

use anyhow::{Context, Result, anyhow};
use rocksdb::{IteratorMode, OptimisticTransactionDB, SnapshotWithThreadMode, Transaction};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::alert_setting::{AlertSetting, AlertSettingRevision, Revisions, Unit};
use crate::{EXCLUSIVE, Map};

/// The lowest channel VLAN tag a member can have. Events record tag 0 as no
/// tag.
const MIN_CHANNEL_VLAN: u16 = 1;
/// The highest channel VLAN tag a member can have. Capture statistics use 4095
/// for channels counted together.
const MAX_CHANNEL_VLAN: u16 = 4094;

type Txn<'d> = Transaction<'d, OptimisticTransactionDB>;

/// A stored channel: a name for one or more capture points of a customer.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Channel {
    /// The number the table assigned. No other channel, of this or any other
    /// customer, is ever given the same one, even after this one is removed,
    /// unless a backup is restored: see [`ChannelTable::add`].
    pub id: u32,
    /// The name, unique within the customer.
    pub name: String,
    /// Whether the channel carries traffic before or after decryption.
    pub segment: ChannelSegment,
    /// The capture points the channel names, in the order they were given.
    pub members: Vec<ChannelMember>,
    /// Whether sensors store every packet of the channel. [`ChannelTable`]
    /// says what each value means for each role of a sensor.
    pub store_all: Option<bool>,
}

/// The editable fields of a channel, to add one or to change one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChannelFields {
    /// The name. It must not be empty, and must be unique within the customer,
    /// compared exactly.
    pub name: String,
    /// Whether the channel carries traffic before or after decryption.
    pub segment: ChannelSegment,
    /// The capture points the channel names; may be empty. See
    /// [`ChannelMember`] for the rules.
    pub members: Vec<ChannelMember>,
    /// Whether sensors store every packet of the channel. [`ChannelTable`]
    /// says what each value means for each role of a sensor.
    pub store_all: Option<bool>,
}

/// The side of decryption a channel is on.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum ChannelSegment {
    /// The traffic was captured before decryption.
    Encrypted,
    /// The traffic was captured after decryption.
    Decrypted,
    /// Nobody said which side it is.
    Unspecified,
}

/// A capture point: the member of a channel.
///
/// Two members are the same only if all three parts are equal. Within a
/// customer, a member belongs to one channel only, and appears in it once.
///
/// The table does not check that the sensor exists or belongs to the customer.
/// A caller that needs this must check it before the write. A member whose
/// sensor was removed or moved stays, because it still names past events.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct ChannelMember {
    /// The sensor name, as in an event's `sensor`.
    pub sensor: String,
    /// The device name of the sensor's input port, as in an event's
    /// `CaptureOrigin.input_port`. Empty for records that have no port.
    pub input_port: String,
    /// The VLAN tag that marks a channel on the port, as in an event's
    /// `CaptureOrigin.channel_vlan`: 1 to 4094, or `None` for traffic without
    /// a channel tag.
    ///
    /// `None` is a value of its own. It is not a wildcard for the port and
    /// does not equal any number.
    pub channel_vlan: Option<u16>,
}

impl ChannelMember {
    /// Returns whether `channel_vlan` is `None` or 1 to 4094.
    pub(super) fn has_valid_vlan(&self) -> bool {
        self.channel_vlan
            .is_none_or(|vlan| (MIN_CHANNEL_VLAN..=MAX_CHANNEL_VLAN).contains(&vlan))
    }
}

/// A refusal of a write to the `channels` table.
///
/// It is returned inside the `anyhow::Error` of the refusing method, so a
/// caller can `downcast_ref` it. If a write is refused for several reasons,
/// the first in the order of the variants is returned.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum ChannelError {
    /// The name is empty.
    #[error("a channel name must not be empty")]
    EmptyName,
    /// The `channel_vlan` of a member, the first in order, is not `None` or 1
    /// to 4094.
    #[error("the channel VLAN of {member:?} is not from 1 through 4094")]
    ChannelVlanOutOfRange { member: ChannelMember },
    /// A member is listed twice.
    #[error("{member:?} is listed twice")]
    DuplicateMember { member: ChannelMember },
    /// The customer has no channel of this ID.
    #[error("customer {customer_id} has no channel {id}")]
    NotFound { customer_id: u32, id: u32 },
    /// The stored channel differs from the one the change is based on.
    #[error("channel {id} has changed since it was read")]
    Changed { id: u32 },
    /// Another channel of the customer has the name.
    #[error("the channel name {name:?} is taken")]
    NameTaken { name: String },
    /// A member, the first in order, belongs to another channel of the
    /// customer.
    #[error("{member:?} belongs to channel {channel_id}, {channel_name:?}")]
    MemberTaken {
        member: ChannelMember,
        /// The ID of the channel that has the member.
        channel_id: u32,
        /// The name of the channel that has the member.
        channel_name: String,
    },
}

/// The `channels` table, holding the [`Channel`]s of each customer.
///
/// Every method but [`ChannelTable::iter`] and [`ChannelTable::all_watched`] works
/// on the channels of the one customer it is given, and neither returns nor changes
/// those of another. These two read the channels of all customers, so a caller
/// limited to some customers must not pass their results on. The rules for names
/// and members apply within a customer: two customers can each have a channel of
/// the same name and the same members.
///
/// # Members
///
/// * Two members are the same only if `sensor`, `input_port` and
///   `channel_vlan` are all equal. A `channel_vlan` of `None` is a value of its
///   own: not a wildcard for the port, and not equal to any number.
/// * A member belongs to one channel of the customer only, and appears in it
///   once.
/// * `channel_vlan` must be `None` or 1 to 4094.
/// * The table does not check that a sensor exists or belongs to the customer.
///   A caller that needs this must check it before the write.
///
/// # Packet storage
///
/// What [`Channel::store_all`] means for a sensor of the channel depends on
/// the sensor's role, which [`sensor_role`](crate::sensor_role) reads:
///
/// | Role | `Some(true)` | `Some(false)` | `None` |
/// | --- | --- | --- | --- |
/// | [`Integrated`] | Every packet of the channel is stored | A packet is stored or not according to the result of parsing it | As `Some(false)` |
/// | [`Storage`] | Every packet of the channel is stored | Nothing of the channel is stored | As `Some(true)` |
/// | [`Collector`] | No effect | No effect | No effect |
///
/// The table only keeps the value and does not interpret it.
///
/// [`Integrated`]: crate::SensorRole::Integrated
/// [`Storage`]: crate::SensorRole::Storage
/// [`Collector`]: crate::SensorRole::Collector
///
/// # Watched channels
///
/// A channel is watched or not, by default not. The caller opens an alert if a
/// watched channel has no traffic. [`set_watched`](ChannelTable::set_watched) turns
/// the watching on or off.
/// Changing a channel keeps it, and removing the channel ends it in the same
/// transaction, so a watched channel always exists.
///
/// The watched channels of a customer have one revision together, which
/// [`watched`](ChannelTable::watched) returns, also if none was ever watched.
/// **Turning the watching on or off states the revision it is based on**, and is
/// refused with [`AlertSettingChanged`](crate::AlertSettingChanged) if the watched
/// channels of the customer changed since. Every accepted write gives a new revision,
/// also one that changes nothing, and so does removing a watched channel. A revision
/// is never used again for the same customer.
///
/// # Refusals
///
/// Each write is one transaction, retried on a conflicting write, so of two
/// concurrent writes that claim the same name or member only one succeeds. A
/// refused write changes nothing and returns a [`ChannelError`].
#[derive(Clone)]
pub struct ChannelTable<'d> {
    map: Map<'d>,
    meta: Map<'d>,
    watched: Map<'d>,
    revisions: Revisions<'d>,
}

impl<'d> ChannelTable<'d> {
    /// Opens the `channels` table in the database.
    ///
    /// Returns `None` if it, the `meta` table or one of those of the watched
    /// channels does not exist.
    pub(super) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        Some(Self {
            map: Map::open(db, super::CHANNELS)?,
            meta: Map::open(db, super::META)?,
            watched: Map::open(db, super::WATCHED_CHANNELS)?,
            revisions: Revisions::open(db)?,
        })
    }

    /// Returns the channels of the customer `customer_id`, in ascending order
    /// of their IDs.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or the stored channels
    /// cannot be decoded.
    pub fn list(&self, customer_id: u32) -> Result<Vec<Channel>> {
        self.map
            .get(&customer_id.to_be_bytes())?
            .map_or_else(|| Ok(Vec::new()), |row| decode(customer_id, row.as_ref()))
    }

    /// Returns the channel `id` of the customer `customer_id`, or `None` if the
    /// customer has no such channel.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or the stored channels
    /// cannot be decoded.
    pub fn get(&self, customer_id: u32, id: u32) -> Result<Option<Channel>> {
        Ok(self
            .list(customer_id)?
            .into_iter()
            .find(|channel| channel.id == id))
    }

    /// Returns an iterator over the channels of all customers: each customer ID
    /// with the channels [`ChannelTable::list`] returns for it, in ascending
    /// order of the customer IDs.
    ///
    /// It goes over all customers, whoever asks. A caller limited to some
    /// customers must not pass its result on, and should use
    /// [`ChannelTable::list`] for each of them instead.
    ///
    /// A customer without channels is left out, whether or not a row is stored
    /// for it. The iterator shows the table as it was when this method was
    /// called; later writes do not appear in it.
    ///
    /// # Errors
    ///
    /// A row whose key is not a customer ID, or whose channels cannot be
    /// decoded, yields an error in its place, and the rows after it still
    /// follow. The error names the customer, or gives the key if that is not a
    /// customer ID.
    ///
    /// If the database itself fails to read on, the iterator yields that error
    /// and ends, so the rows after it are missing.
    pub fn iter(&self) -> impl Iterator<Item = Result<(u32, Vec<Channel>)>> + '_ {
        self.map
            .db
            .iterator_cf(self.map.cf, IteratorMode::Start)
            .map(|entry| {
                let (key, row) = entry.context("failed to read channels")?;
                let key = <[u8; 4]>::try_from(key.as_ref()).map_err(|_| {
                    anyhow!(
                        "invalid channels key {}",
                        data_encoding::HEXLOWER.encode(&key)
                    )
                })?;
                let customer_id = u32::from_be_bytes(key);
                Ok((customer_id, decode(customer_id, &row)?))
            })
            .filter(|row| !matches!(row, Ok((_, channels)) if channels.is_empty()))
    }

    /// Adds a channel to the customer `customer_id` and returns its ID.
    ///
    /// The ID was never assigned before, to a channel of any customer.
    /// Restoring a backup also restores the last assigned ID, so an ID
    /// assigned after the backup was taken can be assigned again.
    ///
    /// # Errors
    ///
    /// Returns a [`ChannelError`], and writes nothing, if the name is empty or
    /// taken, or if a member has a `channel_vlan` out of range, is listed
    /// twice or belongs to another channel.
    ///
    /// Returns an error if every ID has been assigned, the stored channels
    /// cannot be decoded, or the database operation fails.
    pub fn add(&self, customer_id: u32, fields: &ChannelFields) -> Result<u32> {
        check_fields(fields)?;
        self.write(customer_id, |txn, channels| {
            check_available(channels.iter(), fields)?;
            let id = self.allocate_id(txn)?;
            channels.push(channel(id, fields));
            Ok(id)
        })
    }

    /// Changes the name, segment, members and `store_all` of the channel `old`
    /// of the customer `customer_id` to `new`, keeping its ID.
    ///
    /// `old` is the channel as the caller last read it. If the stored one
    /// differs in anything, including the order of its members, nothing is
    /// written, so an edit cannot silently undo another one. `new` can keep the
    /// channel's own name and members.
    ///
    /// # Errors
    ///
    /// Returns a [`ChannelError`], and writes nothing, if the new name is empty
    /// or taken, if a new member has a `channel_vlan` out of range, is listed
    /// twice or belongs to another channel, if the customer has no channel of
    /// the ID of `old`, or if the stored channel differs from `old`.
    ///
    /// Returns an error if the stored channels cannot be decoded or the
    /// database operation fails.
    pub fn update(&self, customer_id: u32, old: &Channel, new: &ChannelFields) -> Result<()> {
        check_fields(new)?;
        self.write(customer_id, |_, channels| {
            let id = old.id;
            let stored = channels
                .iter()
                .find(|channel| channel.id == id)
                .ok_or(ChannelError::NotFound { customer_id, id })?;
            if stored != old {
                return Err(ChannelError::Changed { id }.into());
            }
            check_available(channels.iter().filter(|channel| channel.id != id), new)?;
            for stored in channels.iter_mut().filter(|channel| channel.id == id) {
                *stored = channel(id, new);
            }
            Ok(())
        })
    }

    /// Removes the channel `id` of the customer `customer_id` and returns it.
    ///
    /// Its name and members can then be used in another channel. Its ID is not
    /// assigned again, unless a backup is restored: see [`ChannelTable::add`].
    ///
    /// If the channel is watched, that ends with it, and the watched channels of
    /// the customer get a new revision.
    ///
    /// # Errors
    ///
    /// Returns [`ChannelError::NotFound`] if the customer has no channel `id`.
    ///
    /// Returns an error if the stored channels cannot be decoded or the
    /// database operation fails.
    pub fn remove(&self, customer_id: u32, id: u32) -> Result<Channel> {
        self.write(customer_id, |txn, channels| {
            let position = channels
                .iter()
                .position(|channel| channel.id == id)
                .ok_or(ChannelError::NotFound { customer_id, id })?;
            let mut watched = self.watched_for_update(txn, customer_id)?;
            if watched.remove(&id) {
                self.put_watched(txn, customer_id, &watched)?;
            }
            Ok(channels.remove(position))
        })
    }

    /// Removes every channel of the customer `customer_id`, for the deletion of
    /// that customer's data.
    ///
    /// It succeeds when there are none, so an interrupted deletion can run
    /// again. The IDs of the removed channels are not assigned again, unless a
    /// backup is restored: see [`ChannelTable::add`].
    ///
    /// No channel of the customer is watched then. If one was, the watched channels
    /// get a new revision.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn remove_all(&self, customer_id: u32) -> Result<()> {
        let key = customer_id.to_be_bytes();
        let context = || format!("failed to remove channels of customer {customer_id}");
        crate::util::retry_on_contention(|| {
            let txn = self.map.db.transaction();
            // The rows are not decoded, so those that cannot be are removed too.
            txn.delete_cf(self.map.cf, key).with_context(context)?;
            let watched = txn
                .get_for_update_cf(self.watched.cf, key, EXCLUSIVE)
                .with_context(context)?;
            if watched.is_some() {
                self.put_watched(&txn, customer_id, &BTreeSet::new())?;
            }
            txn.commit().with_context(context)
        })
    }

    /// Returns the watched channels of the customer `customer_id`, in ascending
    /// order of their IDs, with their revision, as of one moment.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or a stored row cannot be
    /// decoded.
    pub fn watched(&self, customer_id: u32) -> Result<AlertSetting<Vec<Channel>>> {
        let snapshot = self.map.db.snapshot();
        let row = snapshot
            .get_cf(self.watched.cf, customer_id.to_be_bytes())
            .with_context(|| {
                format!("failed to read the watched channels of customer {customer_id}")
            })?;
        self.watched_setting(&snapshot, customer_id, row.as_deref())
    }

    /// Returns the watched channels of every customer that has any, as
    /// [`ChannelTable::watched`] returns them, in ascending order of the customer
    /// IDs. All are read as of one moment.
    ///
    /// It goes over all customers, whoever asks. A caller limited to some customers
    /// must not pass its result on.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or a stored row cannot be
    /// decoded.
    pub fn all_watched(&self) -> Result<Vec<(u32, AlertSetting<Vec<Channel>>)>> {
        let snapshot = self.map.db.snapshot();
        snapshot
            .iterator_cf(self.watched.cf, IteratorMode::Start)
            .map(|entry| {
                let (key, row) = entry.context("failed to read the watched channels")?;
                let key = <[u8; 4]>::try_from(key.as_ref())
                    .context("a key of the watched channels is not a customer ID")?;
                let customer_id = u32::from_be_bytes(key);
                let watched = self.watched_setting(&snapshot, customer_id, Some(&row))?;
                Ok((customer_id, watched))
            })
            .collect()
    }

    /// Turns the watching of the channel `id` of the customer `customer_id` on or
    /// off, based on the revision `based_on` of the watched channels of the customer,
    /// and returns their new revision.
    ///
    /// It succeeds if the channel is watched, or not, as stated already.
    ///
    /// # Errors
    ///
    /// Returns [`AlertSettingChanged`](crate::AlertSettingChanged), and writes
    /// nothing, if the watched channels of the customer changed since that revision,
    /// or else [`ChannelError::NotFound`] if the customer has no channel `id`.
    ///
    /// Returns an error if a stored row cannot be decoded or the database operation
    /// fails.
    pub fn set_watched(
        &self,
        customer_id: u32,
        id: u32,
        watched: bool,
        based_on: AlertSettingRevision,
    ) -> Result<AlertSettingRevision> {
        super::txn::write(self.map.db, |txn| {
            self.revisions
                .check(txn, Unit::WatchedChannels(customer_id), based_on)?;
            let exists = super::txn::get_for_update(txn, &self.map, &customer_id.to_be_bytes())?
                .map_or_else(|| Ok(Vec::new()), |row| decode(customer_id, &row))?
                .iter()
                .any(|channel| channel.id == id);
            if !exists {
                return Err(ChannelError::NotFound { customer_id, id }.into());
            }
            let mut ids = self.watched_for_update(txn, customer_id)?;
            if watched {
                ids.insert(id);
            } else {
                ids.remove(&id);
            }
            self.put_watched(txn, customer_id, &ids)
        })
    }

    /// Returns the channels in `snapshot` of which `row`, the watched channels of the
    /// customer, holds the IDs, with their revision.
    fn watched_setting(
        &self,
        snapshot: &SnapshotWithThreadMode<'_, OptimisticTransactionDB>,
        customer_id: u32,
        row: Option<&[u8]>,
    ) -> Result<AlertSetting<Vec<Channel>>> {
        let ids = decode_watched(customer_id, row)?;
        let mut channels = snapshot
            .get_cf(self.map.cf, customer_id.to_be_bytes())
            .with_context(|| format!("failed to read channels of customer {customer_id}"))?
            .map_or_else(|| Ok(Vec::new()), |row| decode(customer_id, &row))?;
        channels.retain(|channel| ids.contains(&channel.id));
        Ok(AlertSetting {
            value: channels,
            revision: self
                .revisions
                .get(snapshot, Unit::WatchedChannels(customer_id))?,
        })
    }

    /// Reads, within `txn`, the IDs of the watched channels of the customer, so that
    /// `txn` conflicts with any other write of them.
    fn watched_for_update(&self, txn: &Txn<'_>, customer_id: u32) -> Result<BTreeSet<u32>> {
        let row = super::txn::get_for_update(txn, &self.watched, &customer_id.to_be_bytes())?;
        decode_watched(customer_id, row.as_deref())
    }

    /// Writes, within `txn`, `ids` as those of the watched channels of the customer and
    /// returns their new revision.
    fn put_watched(
        &self,
        txn: &Txn<'_>,
        customer_id: u32,
        ids: &BTreeSet<u32>,
    ) -> Result<AlertSettingRevision> {
        let key = customer_id.to_be_bytes();
        if ids.is_empty() {
            super::txn::delete(txn, &self.watched, &key)?;
        } else {
            super::txn::put(txn, &self.watched, &key, &super::serialize(ids)?)?;
        }
        self.revisions
            .renew(txn, Unit::WatchedChannels(customer_id))
    }

    /// Changes the channels of `customer_id` with `change` in a transaction,
    /// running both again while the commit conflicts with a concurrent write.
    /// An error `change` returns ends the operation with nothing written.
    fn write<T>(
        &self,
        customer_id: u32,
        mut change: impl FnMut(&Txn<'d>, &mut Vec<Channel>) -> Result<T>,
    ) -> Result<T> {
        let key = customer_id.to_be_bytes();
        crate::util::retry_on_contention(|| {
            let txn = self.map.db.transaction();
            let mut channels = txn
                .get_for_update_cf(self.map.cf, key, EXCLUSIVE)
                .with_context(|| format!("failed to read channels of customer {customer_id}"))?
                .map_or_else(|| Ok(Vec::new()), |row| decode(customer_id, &row))?;
            let value = change(&txn, &mut channels)?;
            if channels.is_empty() {
                txn.delete_cf(self.map.cf, key)
            } else {
                txn.put_cf(self.map.cf, key, super::serialize(&channels)?)
            }
            .with_context(|| format!("failed to write channels of customer {customer_id}"))?;
            txn.commit()
                .with_context(|| format!("failed to commit channels of customer {customer_id}"))?;
            Ok(value)
        })
    }

    /// Allocates the next channel ID within `txn`, writing it as the last one.
    fn allocate_id(&self, txn: &Txn<'d>) -> Result<u32> {
        let last = txn
            .get_for_update_cf(self.meta.cf, super::CHANNEL_ID_COUNTER, EXCLUSIVE)
            .context("failed to read the channel ID counter")?
            .map_or(Ok(0), |value| {
                <[u8; 4]>::try_from(value.as_slice())
                    .map(u32::from_be_bytes)
                    .map_err(|_| anyhow!("the channel ID counter is not 4 bytes"))
            })?;
        let id = last
            .checked_add(1)
            .context("every channel ID has been assigned")?;
        self.meta
            .put_with_transaction(super::CHANNEL_ID_COUNTER, &id.to_be_bytes(), txn)?;
        Ok(id)
    }
}

/// Returns the channel `id` with a copy of `fields`.
fn channel(id: u32, fields: &ChannelFields) -> Channel {
    Channel {
        id,
        name: fields.name.clone(),
        segment: fields.segment,
        members: fields.members.clone(),
        store_all: fields.store_all,
    }
}

/// Checks what `fields` must fulfil whatever other channels there are.
fn check_fields(fields: &ChannelFields) -> Result<(), ChannelError> {
    if fields.name.is_empty() {
        return Err(ChannelError::EmptyName);
    }
    if let Some(member) = fields
        .members
        .iter()
        .find(|member| !member.has_valid_vlan())
    {
        return Err(ChannelError::ChannelVlanOutOfRange {
            member: member.clone(),
        });
    }
    let mut seen = HashSet::with_capacity(fields.members.len());
    if let Some(member) = fields.members.iter().find(|member| !seen.insert(*member)) {
        return Err(ChannelError::DuplicateMember {
            member: member.clone(),
        });
    }
    Ok(())
}

/// Checks that none of the `others`, the other channels of the customer, has
/// the name or a member of `fields`.
fn check_available<'a>(
    others: impl Iterator<Item = &'a Channel> + Clone,
    fields: &ChannelFields,
) -> Result<(), ChannelError> {
    if others.clone().any(|other| other.name == fields.name) {
        return Err(ChannelError::NameTaken {
            name: fields.name.clone(),
        });
    }
    let holders: HashMap<&ChannelMember, &Channel> = others
        .flat_map(|other| other.members.iter().map(move |member| (member, other)))
        .collect();
    for member in &fields.members {
        if let Some(holder) = holders.get(member) {
            return Err(ChannelError::MemberTaken {
                member: member.clone(),
                channel_id: holder.id,
                channel_name: holder.name.clone(),
            });
        }
    }
    Ok(())
}

/// Decodes the stored channels of `customer_id`.
fn decode(customer_id: u32, row: &[u8]) -> Result<Vec<Channel>> {
    super::deserialize(row)
        .with_context(|| format!("failed to decode channels of customer {customer_id}"))
}

/// Decodes the stored IDs of the watched channels of `customer_id`.
fn decode_watched(customer_id: u32, row: Option<&[u8]>) -> Result<BTreeSet<u32>> {
    row.map_or_else(
        || Ok(BTreeSet::new()),
        |row| {
            super::deserialize(row).with_context(|| {
                format!("failed to decode the watched channels of customer {customer_id}")
            })
        },
    )
}

#[cfg(test)]
mod watched_tests;

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::Store;
    use crate::test::{DbGuard, acquire_db_permit};

    const PORT: &str = "0000:3b:00.0";

    struct TestStore {
        store: Store,
        _dirs: [tempfile::TempDir; 2],
        _permit: DbGuard<'static>,
    }

    fn setup_store() -> TestStore {
        let permit = acquire_db_permit();
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        TestStore {
            store: open(dirs[0].path(), dirs[1].path()),
            _dirs: dirs,
            _permit: permit,
        }
    }

    fn open(data: &Path, backup: &Path) -> Store {
        Store::new(data, backup, None).unwrap()
    }

    fn member(sensor: &str, input_port: &str, channel_vlan: Option<u16>) -> ChannelMember {
        ChannelMember {
            sensor: sensor.to_string(),
            input_port: input_port.to_string(),
            channel_vlan,
        }
    }

    fn fields(name: &str, members: &[ChannelMember]) -> ChannelFields {
        ChannelFields {
            name: name.to_string(),
            segment: ChannelSegment::Unspecified,
            members: members.to_vec(),
            store_all: None,
        }
    }

    fn refusal<T: std::fmt::Debug>(result: Result<T>) -> ChannelError {
        result
            .unwrap_err()
            .downcast_ref::<ChannelError>()
            .expect("the write is refused with a `ChannelError`")
            .clone()
    }

    /// Every stored byte of the table and its ID counter.
    fn raw(table: &ChannelTable) -> (Vec<[Vec<u8>; 2]>, Option<Vec<u8>>) {
        let rows = table
            .map
            .db
            .iterator_cf(table.map.cf, IteratorMode::Start)
            .map(|entry| {
                let (key, value) = entry.unwrap();
                [key.to_vec(), value.to_vec()]
            })
            .collect();
        let counter = table
            .meta
            .get(super::super::CHANNEL_ID_COUNTER)
            .unwrap()
            .map(|value| value.as_ref().to_vec());
        (rows, counter)
    }

    /// Asserts that `write` is refused with `expected` and changes nothing.
    fn assert_refused<T: std::fmt::Debug>(
        table: &ChannelTable,
        expected: &ChannelError,
        write: impl FnOnce() -> Result<T>,
    ) {
        let before = raw(table);
        assert_eq!(&refusal(write()), expected);
        assert_eq!(raw(table), before);
    }

    #[test]
    fn a_new_store_has_no_channels() {
        let test = setup_store();
        let table = test.store.channels_map();

        assert_eq!(table.list(1).unwrap(), Vec::new());
        assert_eq!(table.get(1, 1).unwrap(), None);
    }

    #[test]
    fn channels_read_back_as_stored_also_after_reopening() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let line = ChannelFields {
            name: "line".to_string(),
            segment: ChannelSegment::Encrypted,
            // Not in any sorted order, which must be kept.
            members: vec![
                member("sensor2", PORT, Some(210)),
                member("sensor1", PORT, None),
                member("sensor1", "", None),
                member("sensor1", PORT, Some(210)),
            ],
            store_all: Some(true),
        };
        let empty = ChannelFields {
            name: "empty".to_string(),
            segment: ChannelSegment::Decrypted,
            members: Vec::new(),
            store_all: Some(false),
        };
        let unset = fields("unset", &[]);

        let store = open(data.path(), backup.path());
        let table = store.channels_map();
        let line_id = table.add(1, &line).unwrap();
        let empty_id = table.add(1, &empty).unwrap();
        let unset_id = table.add(1, &unset).unwrap();
        let expected = vec![
            channel(line_id, &line),
            channel(empty_id, &empty),
            channel(unset_id, &unset),
        ];
        assert_eq!(
            expected.iter().map(|c| c.store_all).collect::<Vec<_>>(),
            [Some(true), Some(false), None]
        );
        assert_eq!(table.list(1).unwrap(), expected);
        drop(store);

        let store = open(data.path(), backup.path());
        let table = store.channels_map();
        assert_eq!(table.list(1).unwrap(), expected);
        for channel in expected {
            assert_eq!(table.get(1, channel.id).unwrap(), Some(channel));
        }
    }

    #[test]
    fn a_name_is_unique_within_a_customer_and_compared_exactly() {
        let test = setup_store();
        let table = test.store.channels_map();
        table.add(1, &fields("line", &[])).unwrap();
        table.add(1, &fields("Line", &[])).unwrap();
        let id = table.add(1, &fields("line ", &[])).unwrap();
        let old = table.get(1, id).unwrap().unwrap();

        let taken = ChannelError::NameTaken {
            name: "line".to_string(),
        };
        assert_refused(&table, &taken, || table.add(1, &fields("line", &[])));
        assert_refused(&table, &taken, || {
            table.update(1, &old, &fields("line", &[]))
        });
    }

    #[test]
    fn an_empty_name_is_refused() {
        let test = setup_store();
        let table = test.store.channels_map();
        let id = table.add(1, &fields("line", &[])).unwrap();
        let old = table.get(1, id).unwrap().unwrap();

        let empty = ChannelError::EmptyName;
        assert_refused(&table, &empty, || table.add(1, &fields("", &[])));
        assert_refused(&table, &empty, || table.update(1, &old, &fields("", &[])));
    }

    #[test]
    fn a_member_listed_twice_is_refused() {
        let test = setup_store();
        let table = test.store.channels_map();
        let id = table.add(1, &fields("line", &[])).unwrap();
        let old = table.get(1, id).unwrap().unwrap();

        for repeated in [member("s", PORT, None), member("s", PORT, Some(10))] {
            let twice = [repeated.clone(), member("t", PORT, None), repeated.clone()];
            let expected = ChannelError::DuplicateMember { member: repeated };
            assert_refused(&table, &expected, || table.add(1, &fields("new", &twice)));
            assert_refused(&table, &expected, || {
                table.update(1, &old, &fields("line", &twice))
            });
        }
    }

    #[test]
    fn a_member_of_another_channel_is_refused() {
        let test = setup_store();
        let table = test.store.channels_map();
        let taken = member("s", PORT, Some(10));
        let holder = table
            .add(
                1,
                &fields("holder", &[member("s", PORT, None), taken.clone()]),
            )
            .unwrap();
        let id = table.add(1, &fields("line", &[])).unwrap();
        let old = table.get(1, id).unwrap().unwrap();

        let claim = [member("t", PORT, None), taken.clone()];
        let expected = ChannelError::MemberTaken {
            member: taken,
            channel_id: holder,
            channel_name: "holder".to_string(),
        };
        assert_refused(&table, &expected, || table.add(1, &fields("new", &claim)));
        assert_refused(&table, &expected, || {
            table.update(1, &old, &fields("line", &claim))
        });
    }

    #[test]
    fn members_that_differ_in_one_part_are_different() {
        let test = setup_store();
        let table = test.store.channels_map();
        let members = [
            member("s", PORT, None),
            member("s", PORT, Some(10)),
            member("s", PORT, Some(20)),
            member("t", PORT, None),
            member("s", "", None),
        ];

        // In one channel each, and all in one channel of another customer.
        for (i, member) in members.iter().enumerate() {
            table
                .add(
                    1,
                    &fields(&format!("line {i}"), std::slice::from_ref(member)),
                )
                .unwrap();
        }
        table.add(2, &fields("line", &members)).unwrap();
        assert_eq!(table.list(1).unwrap().len(), members.len());
    }

    #[test]
    fn a_channel_vlan_is_from_1_through_4094() {
        let test = setup_store();
        let table = test.store.channels_map();
        let id = table.add(1, &fields("line", &[])).unwrap();
        let old = table.get(1, id).unwrap().unwrap();

        for vlan in [0, 4095, 4096, u16::MAX] {
            let bad = member("s", PORT, Some(vlan));
            let members = [member("s", PORT, None), bad.clone()];
            let expected = ChannelError::ChannelVlanOutOfRange { member: bad };
            assert_refused(&table, &expected, || table.add(1, &fields("new", &members)));
            assert_refused(&table, &expected, || {
                table.update(1, &old, &fields("line", &members))
            });
        }

        let members = [member("s", PORT, Some(1)), member("s", PORT, Some(4094))];
        table.add(1, &fields("new", &members)).unwrap();
        let others = [member("t", PORT, Some(1)), member("t", PORT, Some(4094))];
        table.update(1, &old, &fields("line", &others)).unwrap();
        assert_eq!(table.get(1, id).unwrap().unwrap().members, others);
    }

    #[test]
    fn a_change_keeps_the_id_and_can_keep_the_name_and_members() {
        let test = setup_store();
        let table = test.store.channels_map();
        let a = member("s", PORT, None);
        let b = member("s", PORT, Some(10));
        let id = table
            .add(1, &fields("line", &[a.clone(), b.clone()]))
            .unwrap();
        let other = table.add(1, &fields("other", &[])).unwrap();

        // Only the segment changes.
        let old = table.get(1, id).unwrap().unwrap();
        let decrypted = ChannelFields {
            segment: ChannelSegment::Decrypted,
            ..fields("line", &[a, b.clone()])
        };
        table.update(1, &old, &decrypted).unwrap();
        assert_eq!(table.get(1, id).unwrap(), Some(channel(id, &decrypted)));

        // All of them change, with one member kept.
        let old = table.get(1, id).unwrap().unwrap();
        let new = ChannelFields {
            segment: ChannelSegment::Encrypted,
            ..fields("renamed", &[member("t", PORT, None), b])
        };
        table.update(1, &old, &new).unwrap();
        assert_eq!(
            table.list(1).unwrap(),
            vec![channel(id, &new), channel(other, &fields("other", &[]))]
        );
    }

    #[test]
    fn a_change_can_alter_only_store_all() {
        const VALUES: [Option<bool>; 3] = [None, Some(true), Some(false)];

        let test = setup_store();
        let table = test.store.channels_map();
        let line = fields("line", &[member("s", PORT, None)]);
        for (from, to) in VALUES
            .iter()
            .flat_map(|from| VALUES.map(|to| (*from, to)))
            .filter(|(from, to)| from != to)
        {
            table.remove_all(1).unwrap();
            let with = |store_all| ChannelFields {
                store_all,
                ..line.clone()
            };
            let id = table.add(1, &with(from)).unwrap();
            let old = table.get(1, id).unwrap().unwrap();
            assert_eq!(old, channel(id, &with(from)));
            table.update(1, &old, &with(to)).unwrap();
            assert_eq!(table.list(1).unwrap(), [channel(id, &with(to))]);

            // The reading before the change is outdated by `store_all` alone.
            assert_refused(&table, &ChannelError::Changed { id }, || {
                table.update(1, &old, &fields("mine", &[]))
            });
        }
    }

    #[test]
    fn a_change_based_on_an_outdated_reading_is_refused() {
        let test = setup_store();
        let table = test.store.channels_map();
        let first = fields("line", &[member("s", PORT, None), member("t", PORT, None)]);
        let id = table.add(1, &first).unwrap();
        let stored = table.get(1, id).unwrap().unwrap();

        let outdated = [
            Channel {
                name: "before".to_string(),
                ..stored.clone()
            },
            Channel {
                segment: ChannelSegment::Encrypted,
                ..stored.clone()
            },
            Channel {
                members: vec![member("s", PORT, None)],
                ..stored.clone()
            },
            Channel {
                store_all: Some(false),
                ..stored.clone()
            },
            // The same members in another order.
            Channel {
                members: stored.members.iter().rev().cloned().collect(),
                ..stored.clone()
            },
        ];
        for old in outdated {
            assert_refused(&table, &ChannelError::Changed { id }, || {
                table.update(1, &old, &fields("mine", &[]))
            });
        }
        assert_eq!(table.get(1, id).unwrap(), Some(stored));
    }

    #[test]
    fn a_missing_channel_is_neither_changed_nor_removed() {
        let test = setup_store();
        let table = test.store.channels_map();
        let id = table.add(1, &fields("line", &[])).unwrap();
        let removed = table.remove(1, id).unwrap();
        assert_eq!(removed, channel(id, &fields("line", &[])));

        let expected = ChannelError::NotFound { customer_id: 1, id };
        assert_refused(&table, &expected, || {
            table.update(1, &removed, &fields("line", &[]))
        });
        assert_refused(&table, &expected, || table.remove(1, id));
    }

    /// Each write has every reason for a refusal that the later ones have, and
    /// one more, which is the one returned.
    #[test]
    fn the_first_of_several_refusals_is_returned() {
        let test = setup_store();
        let table = test.store.channels_map();
        let taken = member("s", PORT, None);
        let bad = member("s", PORT, Some(0));
        let holder = table
            .add(1, &fields("holder", std::slice::from_ref(&taken)))
            .unwrap();
        let id = table.add(1, &fields("line", &[])).unwrap();
        let stored = table.get(1, id).unwrap().unwrap();
        let outdated = channel(id, &fields("before", &[]));
        let missing = channel(id + 1, &fields("before", &[]));

        let once = std::slice::from_ref(&taken);
        let twice = [taken.clone(), taken.clone()];
        let all = [taken.clone(), taken.clone(), bad.clone()];
        for (old, new, expected) in [
            (&missing, fields("", &all), ChannelError::EmptyName),
            (
                &missing,
                fields("holder", &all),
                ChannelError::ChannelVlanOutOfRange { member: bad },
            ),
            (
                &missing,
                fields("holder", &twice),
                ChannelError::DuplicateMember {
                    member: taken.clone(),
                },
            ),
            (
                &missing,
                fields("holder", once),
                ChannelError::NotFound {
                    customer_id: 1,
                    id: missing.id,
                },
            ),
            (
                &outdated,
                fields("holder", once),
                ChannelError::Changed { id },
            ),
            (
                &stored,
                fields("holder", once),
                ChannelError::NameTaken {
                    name: "holder".to_string(),
                },
            ),
            (
                &stored,
                fields("line", once),
                ChannelError::MemberTaken {
                    member: taken.clone(),
                    channel_id: holder,
                    channel_name: "holder".to_string(),
                },
            ),
        ] {
            assert_refused(&table, &expected, || table.update(1, old, &new));
        }
    }

    #[test]
    fn a_member_moves_after_its_channel_gives_it_up() {
        let test = setup_store();
        let table = test.store.channels_map();
        let moving = [member("s", PORT, Some(10))];
        let from = table.add(1, &fields("from", &moving)).unwrap();
        let to = table.add(1, &fields("to", &[])).unwrap();
        let old_from = table.get(1, from).unwrap().unwrap();
        let old_to = table.get(1, to).unwrap().unwrap();

        assert!(matches!(
            refusal(table.update(1, &old_to, &fields("to", &moving))),
            ChannelError::MemberTaken { channel_id, .. } if channel_id == from
        ));
        table.update(1, &old_from, &fields("from", &[])).unwrap();
        table.update(1, &old_to, &fields("to", &moving)).unwrap();
        assert_eq!(table.get(1, to).unwrap().unwrap().members, moving);
    }

    #[test]
    fn a_removed_channel_frees_its_name_and_members_but_not_its_id() {
        let test = setup_store();
        let table = test.store.channels_map();
        let line = fields("line", &[member("s", PORT, None)]);
        let kept = table.add(1, &fields("kept", &[])).unwrap();
        let first = table.add(1, &line).unwrap();

        // The removed channel is the newest one.
        table.remove(1, first).unwrap();
        assert_eq!(table.get(1, first).unwrap(), None);
        let second = table.add(1, &line).unwrap();
        assert!(second > first);
        let ids: Vec<u32> = table.list(1).unwrap().iter().map(|c| c.id).collect();
        assert_eq!(ids, [kept, second]);
    }

    #[test]
    fn ids_are_not_assigned_again_after_removing_all_and_reopening() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();

        let store = open(data.path(), backup.path());
        let table = store.channels_map();
        table.add(1, &fields("a", &[])).unwrap();
        let newest = table.add(1, &fields("b", &[])).unwrap();
        table.remove_all(1).unwrap();
        let after_removal = table.add(1, &fields("a", &[])).unwrap();
        assert!(after_removal > newest);
        table.remove_all(1).unwrap();
        drop(store);

        let store = open(data.path(), backup.path());
        let table = store.channels_map();
        assert!(table.add(1, &fields("a", &[])).unwrap() > after_removal);
    }

    #[test]
    fn an_exhausted_id_counter_refuses_an_addition() {
        let test = setup_store();
        let table = test.store.channels_map();
        table
            .meta
            .put(
                super::super::CHANNEL_ID_COUNTER,
                &(u32::MAX - 1).to_be_bytes(),
            )
            .unwrap();

        assert_eq!(table.add(1, &fields("last", &[])).unwrap(), u32::MAX);
        let before = raw(&table);
        assert!(table.add(1, &fields("more", &[])).is_err());
        assert_eq!(raw(&table), before);
    }

    #[test]
    fn customers_do_not_see_or_change_the_channels_of_each_other() {
        let test = setup_store();
        let table = test.store.channels_map();
        let same = fields(
            "line",
            &[member("s", PORT, None), member("s", PORT, Some(10))],
        );
        let first = table.add(1, &same).unwrap();
        let second = table.add(2, &same).unwrap();
        assert_ne!(first, second);
        let of_first = channel(first, &same);
        assert_eq!(table.list(1).unwrap(), vec![of_first.clone()]);
        assert_eq!(table.list(2).unwrap(), vec![channel(second, &same)]);

        // Each operation, given customer 2 and the channel of customer 1.
        assert_eq!(table.get(2, first).unwrap(), None);
        let expected = ChannelError::NotFound {
            customer_id: 2,
            id: first,
        };
        assert_refused(&table, &expected, || {
            table.update(2, &of_first, &fields("new", &[]))
        });
        assert_refused(&table, &expected, || table.remove(2, first));

        // Changes of customer 2 leave customer 1 as it is.
        let old = table.get(2, second).unwrap().unwrap();
        table.update(2, &old, &fields("renamed", &[])).unwrap();
        table.remove(2, second).unwrap();
        assert_eq!(table.list(2).unwrap(), Vec::new());
        assert_eq!(table.list(1).unwrap(), vec![of_first]);
    }

    #[test]
    fn removing_all_channels_of_a_customer_leaves_those_of_others() {
        let test = setup_store();
        let table = test.store.channels_map();
        // Customers whose big-endian keys share all but one byte.
        for customer_id in [0, 1, 256, u32::MAX] {
            table.add(customer_id, &fields("a", &[])).unwrap();
            table.add(customer_id, &fields("b", &[])).unwrap();
        }

        for _ in 0..2 {
            table.remove_all(1).unwrap();
            assert_eq!(table.list(1).unwrap(), Vec::new());
            for customer_id in [0, 256, u32::MAX] {
                assert_eq!(table.list(customer_id).unwrap().len(), 2);
            }
        }
        // A customer that never had one.
        table.remove_all(7).unwrap();
        table.add(1, &fields("a", &[])).unwrap();
    }

    #[test]
    fn an_undecodable_row_is_reported_and_can_be_removed() {
        let test = setup_store();
        let table = test.store.channels_map();
        table.map.put(&1u32.to_be_bytes(), &[0xff; 3]).unwrap();

        assert!(table.list(1).is_err());
        assert!(table.get(1, 1).is_err());
        assert!(table.add(1, &fields("line", &[])).is_err());
        table.remove_all(1).unwrap();
        table.add(1, &fields("line", &[])).unwrap();
    }

    /// Returns what `iter` returns, none of it an error.
    fn all(table: &ChannelTable) -> Vec<(u32, Vec<Channel>)> {
        table.iter().collect::<Result<_>>().unwrap()
    }

    #[test]
    fn iter_returns_the_channels_of_all_customers_in_order() {
        let test = setup_store();
        let table = test.store.channels_map();
        assert_eq!(all(&table), Vec::new());

        // Added in no order of the customer IDs, and in turns, so that neither
        // the order of the writes nor that of the channel IDs is the expected
        // one.
        let mut expected: Vec<_> = [0, 1, 2, 256, u32::MAX].map(|id| (id, Vec::new())).into();
        for name in ["b", "a"] {
            for customer_id in [256, u32::MAX, 1, 0, 2] {
                let line = fields(name, &[member(name, PORT, Some(10))]);
                let id = table.add(customer_id, &line).unwrap();
                let (_, channels) = expected
                    .iter_mut()
                    .find(|(other, _)| *other == customer_id)
                    .unwrap();
                channels.push(channel(id, &line));
            }
        }

        let rows = all(&table);
        assert_eq!(rows, expected);
        for (customer_id, channels) in rows {
            assert!(channels.is_sorted_by(|a, b| a.id < b.id));
            assert_eq!(channels, table.list(customer_id).unwrap());
        }
    }

    #[test]
    fn iter_leaves_out_a_customer_without_channels() {
        let test = setup_store();
        let table = test.store.channels_map();
        let line = fields("line", &[]);
        let kept = table.add(2, &line).unwrap();
        let expected = vec![(2, vec![channel(kept, &line)])];

        table.add(1, &line).unwrap();
        table.remove_all(1).unwrap();
        assert_eq!(all(&table), expected);

        let id = table.add(1, &line).unwrap();
        table.remove(1, id).unwrap();
        assert_eq!(all(&table), expected);

        // A row without channels, which no method leaves behind.
        let row = super::super::serialize(&Vec::<Channel>::new()).unwrap();
        table.map.put(&1u32.to_be_bytes(), &row).unwrap();
        assert_eq!(table.list(1).unwrap(), Vec::new());
        assert_eq!(all(&table), expected);

        table.remove_all(2).unwrap();
        assert_eq!(all(&table), Vec::new());
    }

    #[test]
    fn iter_follows_a_channel_added_changed_and_removed() {
        let test = setup_store();
        let table = test.store.channels_map();
        let line = fields("line", &[member("s", PORT, None)]);
        let first = channel(table.add(1, &line).unwrap(), &line);
        assert_eq!(all(&table), [(1, vec![first.clone()])]);

        let second = channel(table.add(2, &line).unwrap(), &line);
        assert_eq!(
            all(&table),
            [(1, vec![first.clone()]), (2, vec![second.clone()])]
        );

        let renamed = fields("renamed", &[]);
        table.update(2, &second, &renamed).unwrap();
        assert_eq!(
            all(&table),
            [
                (1, vec![first.clone()]),
                (2, vec![channel(second.id, &renamed)])
            ]
        );

        // An iterator created before a write does not show it.
        let before = table.iter();
        table.remove(2, second.id).unwrap();
        assert_eq!(before.count(), 2);
        assert_eq!(all(&table), [(1, vec![first])]);
    }

    #[test]
    fn iter_gives_an_error_in_place_of_a_bad_row() {
        let test = setup_store();
        let table = test.store.channels_map();
        let line = fields("line", &[]);
        let first = channel(table.add(1, &line).unwrap(), &line);
        let last = channel(table.add(300, &line).unwrap(), &line);
        table.map.put(&256u32.to_be_bytes(), &[0xff; 3]).unwrap();
        // Sorts between the keys of customers 256 and 300.
        table.map.put(&[0, 0, 1, 1, 7], &[]).unwrap();

        let mut rows = table.iter();
        assert_eq!(rows.next().unwrap().unwrap(), (1, vec![first]));
        let error = rows.next().unwrap().unwrap_err();
        assert!(error.to_string().contains("customer 256"), "{error}");
        let error = rows.next().unwrap().unwrap_err();
        assert!(error.to_string().contains("0000010107"), "{error}");
        assert_eq!(rows.next().unwrap().unwrap(), (300, vec![last]));
        assert!(rows.next().is_none());
    }

    /// A write whose read is overtaken by another committed write, or by the
    /// removal of all channels, runs again on what was committed.
    #[test]
    fn an_overtaken_write_checks_again() {
        let test = setup_store();
        let table = test.store.channels_map();
        let line = fields("line", &[member("s", PORT, None)]);

        // Overtaken by an addition, on a row that did not exist.
        let mut runs = 0;
        let result = table.write(1, |_, channels| {
            runs += 1;
            if runs == 1 {
                table.add(1, &line)?;
            }
            check_available(channels.iter(), &line)?;
            channels.push(channel(1000, &line));
            Ok(())
        });
        assert_eq!(runs, 2);
        assert!(matches!(refusal(result), ChannelError::NameTaken { .. }));
        assert_eq!(table.list(1).unwrap().len(), 1);

        // Overtaken by the removal of all channels.
        let mut seen = Vec::new();
        table
            .write(1, |_, channels| {
                seen.push(channels.len());
                if seen.len() == 1 {
                    table.remove_all(1)?;
                }
                channels.push(channel(1001, &fields("new", &[])));
                Ok(())
            })
            .unwrap();
        assert_eq!(seen, [1, 0]);
        assert_eq!(table.list(1).unwrap().len(), 1);
    }

    /// Runs `writes` at the same time and returns their results.
    fn race<const N: usize>(
        writes: [Box<dyn FnOnce() -> Result<()> + Send + '_>; N],
    ) -> Vec<Result<()>> {
        let barrier = std::sync::Barrier::new(N);
        std::thread::scope(|scope| {
            let handles = writes.map(|write| {
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    write()
                })
            });
            handles.map(|handle| handle.join().unwrap()).into()
        })
    }

    /// Asserts that exactly one of `results` succeeded and returns the refusal
    /// of the other.
    fn one_succeeded(mut results: Vec<Result<()>>) -> ChannelError {
        assert_eq!(results.len(), 2);
        let refused = results.iter().position(Result::is_err).unwrap();
        let refused = refusal(results.remove(refused));
        assert!(results.iter().all(Result::is_ok));
        refused
    }

    #[test]
    fn only_one_of_two_concurrent_claims_succeeds() {
        const ROUNDS: u32 = 20;

        let test = setup_store();
        let store = &test.store;
        let table = store.channels_map();
        let claimed = [member("s", PORT, Some(10))];
        let add = |customer_id: u32, new: ChannelFields| {
            Box::new(move || store.channels_map().add(customer_id, &new).map(drop))
                as Box<dyn FnOnce() -> Result<()> + Send>
        };
        let update = |customer_id: u32, old: Channel, new: ChannelFields| {
            Box::new(move || store.channels_map().update(customer_id, &old, &new))
                as Box<dyn FnOnce() -> Result<()> + Send>
        };

        for customer_id in 0..ROUNDS {
            let table = &table;
            let reset = || {
                table.remove_all(customer_id).unwrap();
                ["a", "b"].map(|name| {
                    let id = table.add(customer_id, &fields(name, &[])).unwrap();
                    channel(id, &fields(name, &[]))
                })
            };

            // Two additions.
            table.remove_all(customer_id).unwrap();
            let name = race([
                add(customer_id, fields("x", &[])),
                add(customer_id, fields("x", &[])),
            ]);
            assert!(matches!(
                one_succeeded(name),
                ChannelError::NameTaken { .. }
            ));
            let members = race([
                add(customer_id, fields("y", &claimed)),
                add(customer_id, fields("z", &claimed)),
            ]);
            assert!(matches!(
                one_succeeded(members),
                ChannelError::MemberTaken { .. }
            ));

            // Two changes of different channels.
            let [a, b] = reset();
            let name = race([
                update(customer_id, a, fields("x", &[])),
                update(customer_id, b, fields("x", &[])),
            ]);
            assert!(matches!(
                one_succeeded(name),
                ChannelError::NameTaken { .. }
            ));
            let [a, b] = reset();
            let members = race([
                update(customer_id, a, fields("a", &claimed)),
                update(customer_id, b, fields("b", &claimed)),
            ]);
            assert!(matches!(
                one_succeeded(members),
                ChannelError::MemberTaken { .. }
            ));

            // An addition and a change.
            let [a, _] = reset();
            let name = race([
                add(customer_id, fields("x", &[])),
                update(customer_id, a, fields("x", &[])),
            ]);
            assert!(matches!(
                one_succeeded(name),
                ChannelError::NameTaken { .. }
            ));
            let [a, _] = reset();
            let members = race([
                add(customer_id, fields("x", &claimed)),
                update(customer_id, a, fields("a", &claimed)),
            ]);
            assert!(matches!(
                one_succeeded(members),
                ChannelError::MemberTaken { .. }
            ));

            // Two changes of one channel, from the same reading.
            let [a, _] = reset();
            let edits = race([
                update(customer_id, a.clone(), fields("x", &[])),
                update(customer_id, a.clone(), fields("y", &[])),
            ]);
            assert_eq!(one_succeeded(edits), ChannelError::Changed { id: a.id });
        }
    }

    #[test]
    fn concurrent_additions_get_different_ids() {
        let test = setup_store();
        let store = &test.store;
        let mut ids: Vec<u32> = std::thread::scope(|scope| {
            // Two customers, so that only the ID counter is contended.
            let handles = [1, 2].map(|customer_id| {
                scope.spawn(move || {
                    (0..20)
                        .map(|i| {
                            store
                                .channels_map()
                                .add(customer_id, &fields(&i.to_string(), &[]))
                                .unwrap()
                        })
                        .collect::<Vec<_>>()
                })
            });
            handles
                .into_iter()
                .flat_map(|handle| handle.join().unwrap())
                .collect()
        });
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 40);
    }
}
