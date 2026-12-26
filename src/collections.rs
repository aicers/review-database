mod entry_error;
mod indexed_map;
mod indexed_set;
mod map;

use std::{borrow::Cow, cmp::Ordering, convert::TryFrom, mem};

use anyhow::{Context, Result, anyhow, bail};
use bincode::Options;
use serde::{Deserialize, Serialize};

pub(crate) use self::map::OLD_VALUE_MISMATCH;
pub use self::{
    entry_error::EntryError, indexed_map::IndexedMap, indexed_set::IndexedSet, map::Map,
};
use super::types::FromKeyValue;
use crate::{EXCLUSIVE, util::conflict};

/// The text of a refusal of an ID that was handed out and that no entry has
/// now.
const NO_SUCH_ID: &str = "no such ID";
/// The text of a refusal of an ID that was never handed out.
const ID_OUT_OF_RANGE: &str = "index out of range";
/// The text of a refusal of a key to change to that another entry has.
pub(crate) const NEW_KEY_EXISTS: &str = "new key already exists";

#[derive(Deserialize, Serialize)]
enum KeyIndexEntry {
    Key(Vec<u8>),
    Index(u32),
    Inactive(Option<u32>),
}

#[derive(Default, Deserialize, Serialize)]
pub(crate) struct KeyIndex {
    keys: Vec<KeyIndexEntry>,
    available: u32,
    inactive: Option<u32>,
}

impl KeyIndex {
    /// Deserializes a `KeyIndex` from a byte slice.
    pub(crate) fn from_bytes(bytes: impl AsRef<[u8]>) -> Result<Self> {
        bincode::DefaultOptions::new()
            .deserialize_from(bytes.as_ref())
            .context("invalid serialized form")
    }

    /// Returns the number of entries containing `Key`.
    pub(crate) fn count(&self) -> usize {
        self.keys
            .iter()
            .filter(|entry| matches!(entry, KeyIndexEntry::Key(_)))
            .count()
    }

    /// Retrieves the key corresponding to the given index.
    pub(crate) fn get(&self, index: u32) -> Result<Option<&[u8]>> {
        let i = position(index)?;
        Ok(match self.keys.get(i) {
            Some(KeyIndexEntry::Inactive(_) | KeyIndexEntry::Index(_)) | None => None,
            Some(KeyIndexEntry::Key(key)) => Some(key),
        })
    }

    pub(crate) fn iter(&self) -> KeyIndexIterator<'_> {
        KeyIndexIterator {
            entries: &self.keys,
            i: 0,
        }
    }

    /// Deactivate the key at the given index.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::NotFound`] inside the error if no key has the
    /// index.
    fn deactivate(&mut self, id: u32) -> Result<Vec<u8>> {
        let i = position(id)?;
        let key = match self.keys.get_mut(i) {
            Some(KeyIndexEntry::Key(key)) => mem::take(key),
            Some(KeyIndexEntry::Inactive(_) | KeyIndexEntry::Index(_)) => {
                return Err(EntryError::NotFound.reading(NO_SUCH_ID));
            }
            None => return Err(EntryError::NotFound.reading(ID_OUT_OF_RANGE)),
        };
        self.keys[i] = KeyIndexEntry::Inactive(self.inactive);
        self.inactive = Some(id);
        Ok(key)
    }

    /// Makes deactivated indices available.
    fn clear_inactive(&mut self) -> Result<()> {
        while let Some(inactive) = self.inactive {
            let i = usize::try_from(inactive).context("invalid inactive list")?;
            self.inactive = match self.keys.get(i) {
                Some(KeyIndexEntry::Inactive(next)) => *next,
                _ => bail!("invalid inactive list"),
            };
            self.keys[i] = KeyIndexEntry::Index(self.available);
            self.available = inactive;
        }
        Ok(())
    }

    /// Retires every index on the free list, so that `insert` never hands one
    /// out again, and returns how many were retired.
    ///
    /// Each free index becomes inactive, linked onto the inactive list, and
    /// the next insert takes the first index never used.
    fn retire_available(&mut self) -> Result<usize> {
        let len = u32::try_from(self.keys.len()).context("corrupt index")?;
        let mut retired = 0;
        while self.available < len {
            // A visited entry is no longer `Index`, so a cycle ends in the
            // `bail!` below rather than looping.
            let id = self.available;
            let i = usize::try_from(id).context("invalid free list")?;
            self.available = match self.keys.get(i) {
                Some(KeyIndexEntry::Index(next)) => *next,
                _ => bail!("invalid free list"),
            };
            self.keys[i] = KeyIndexEntry::Inactive(self.inactive);
            self.inactive = Some(id);
            retired += 1;
        }
        if self.available != len {
            bail!("invalid free list");
        }
        Ok(retired)
    }

    /// Inserts a new key and returns its index.
    pub(crate) fn insert(&mut self, key: &[u8]) -> Result<u32> {
        let id = self.available;
        match u32::try_from(self.keys.len())
            .context("corrupt index")?
            .cmp(&id)
        {
            Ordering::Equal => {
                if id == u32::MAX {
                    bail!("index is full");
                }
                self.keys.push(KeyIndexEntry::Key(key.to_vec()));
                self.available += 1;
            }
            Ordering::Greater => {
                let i = usize::try_from(id).context("too many keys")?;
                self.available = match self.keys.get(i) {
                    Some(KeyIndexEntry::Index(i)) => *i,
                    _ => bail!("corrupt index"),
                };
                self.keys[i] = KeyIndexEntry::Key(key.to_vec());
            }
            Ordering::Less => {
                bail!("corrupt index");
            }
        }
        Ok(id)
    }

    /// Removes a key at the given index.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::NotFound`] inside the error if no key has the
    /// index.
    fn remove(&mut self, id: u32) -> Result<Vec<u8>> {
        let i = position(id)?;
        let key = match self.keys.get_mut(i) {
            Some(KeyIndexEntry::Key(key)) => mem::take(key),
            Some(KeyIndexEntry::Inactive(_) | KeyIndexEntry::Index(_)) => {
                return Err(EntryError::NotFound.reading(NO_SUCH_ID));
            }
            None => return Err(EntryError::NotFound.reading(ID_OUT_OF_RANGE)),
        };
        self.keys[i] = KeyIndexEntry::Index(self.available);
        self.available = id;
        Ok(key)
    }

    /// Updates a key for the given index to a new one.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::NotFound`] inside the error if no key has the
    /// index.
    pub(crate) fn update(&mut self, id: u32, key: &[u8]) -> Result<Vec<u8>> {
        let i = position(id)?;
        let key = match self.keys.get_mut(i) {
            Some(KeyIndexEntry::Key(old_key)) => mem::replace(old_key, key.to_vec()),
            Some(KeyIndexEntry::Inactive(_) | KeyIndexEntry::Index(_)) => {
                return Err(EntryError::NotFound.reading(NO_SUCH_ID));
            }
            None => return Err(EntryError::NotFound.reading(ID_OUT_OF_RANGE)),
        };
        Ok(key)
    }
}

/// Returns the position of the entry `id` in the index. An ID that is no
/// position is one never handed out.
fn position(id: u32) -> Result<usize> {
    usize::try_from(id).map_err(|_| EntryError::NotFound.reading(ID_OUT_OF_RANGE))
}

pub struct KeyIndexIterator<'a> {
    entries: &'a [KeyIndexEntry],
    i: usize,
}

impl<'a> Iterator for KeyIndexIterator<'a> {
    type Item = (u32, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let entry = self.entries.get(self.i)?;
            if let KeyIndexEntry::Key(key) = entry {
                let id = u32::try_from(self.i).expect("not exceeding u32::MAX");
                self.i += 1;
                return Some((id, key.as_slice()));
            }
            self.i += 1;
        }
    }
}

pub trait Indexable
where
    Self: Sized,
{
    fn key(&self) -> Cow<'_, [u8]>;
    fn index(&self) -> u32;
    fn indexed_key(&self) -> Cow<'_, [u8]> {
        Self::make_indexed_key(self.key(), self.index())
    }
    fn make_indexed_key(key: Cow<[u8]>, index: u32) -> Cow<[u8]>;
    fn value(&self) -> Vec<u8>;
    fn set_index(&mut self, index: u32);
}

pub trait Indexed {
    fn db(&self) -> &rocksdb::OptimisticTransactionDB;
    fn cf(&self) -> &rocksdb::ColumnFamily;

    /// Returns the index.
    ///
    /// # Errors
    ///
    /// Returns an error if the index is not found or the database operation fails.
    fn index(&self) -> Result<KeyIndex> {
        let Some(value) = self.db().get_cf(self.cf(), []).context("database error")? else {
            return Ok(KeyIndex::default());
        };
        KeyIndex::from_bytes(value).context("invalid index in database")
    }

    /// Returns the index in a transaction.
    ///
    /// # Errors
    ///
    /// Returns an error if the index is not found or the database operation fails.
    fn index_in_transaction(
        &self,
        txn: &rocksdb::Transaction<rocksdb::OptimisticTransactionDB>,
    ) -> Result<KeyIndex> {
        let Some(value) = txn
            .get_for_update_cf(self.cf(), [], EXCLUSIVE)
            .context("database error")?
        else {
            return Ok(KeyIndex::default());
        };
        KeyIndex::from_bytes(value).context("invalid index in database")
    }

    /// Returns the number of entries in the index.
    ///
    /// # Errors
    ///
    /// Returns an error if the index is not found or the database operation fails.
    fn count(&self) -> Result<usize> {
        Ok(self.index()?.count())
    }

    /// Deactivates a key-value pair with the given ID.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::NotFound`] inside the error if no entry has the
    /// ID. Returns an error if the database operation fails.
    fn deactivate(&self, id: u32) -> Result<Vec<u8>> {
        crate::util::retry_on_contention(|| {
            let txn = self.db().transaction();
            let key = self.deactivate_with_transaction(id, &txn)?;
            #[cfg(test)]
            crate::tables::run_hook(crate::tables::HookPoint::EntryCommit, self.db());
            txn.commit().context("failed to remove entry")?;
            Ok(key)
        })
    }

    /// Deactivates a key-value pair with the given ID within a transaction.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::NotFound`] inside the error if no entry has the
    /// ID. Returns an error if the database operation fails.
    fn deactivate_with_transaction(
        &self,
        id: u32,
        txn: &rocksdb::Transaction<rocksdb::OptimisticTransactionDB>,
    ) -> Result<Vec<u8>> {
        let mut index = self
            .index_in_transaction(txn)
            .context("cannot read index")?;
        let key = index.deactivate(id).context("cannot deactivate key")?;
        if key.is_empty() {
            bail!("corrupt index");
        }
        txn.put_cf(
            self.cf(),
            [],
            bincode::DefaultOptions::new()
                .serialize(&index)
                .context("failed to serialize index")?,
        )
        .context("failed to update database index")?;
        txn.delete_cf(self.cf(), &key)
            .context("failed to remove entry")?;
        Ok(key)
    }

    /// Makes deactivated indices available.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    #[allow(unused)] // TODO: Make sure this functions is called when appropriate
    fn clear_inactive(&self) -> Result<()> {
        crate::util::retry_on_contention(|| {
            let txn = self.db().transaction();
            let mut index = self
                .index_in_transaction(&txn)
                .context("cannot read index")?;
            index.clear_inactive()?;
            txn.put_cf(
                self.cf(),
                [],
                bincode::DefaultOptions::new()
                    .serialize(&index)
                    .context("failed to serialize index")?,
            )
            .context("failed to update database index")?;
            txn.commit().context("failed to remove entry")?;
            Ok(())
        })
    }

    /// Gets an entry corresponding to the given index.
    ///
    /// # Errors
    ///
    /// Returns an error if the index is invalid or cannot be read.
    fn get_by_id<T: Indexable + FromKeyValue>(&self, id: u32) -> Result<Option<T>> {
        let index = self.index()?;
        let Some(key) = index.get(id).context("invalid ID")? else {
            return Ok(None);
        };
        let key = T::make_indexed_key(Cow::Borrowed(key), id);
        self.db()
            .get_cf(self.cf(), &key)
            .context("cannot read entry")?
            .map(|value| T::from_key_value(&key, &value))
            .transpose()
    }

    /// Gets an entry corresponding to the given index within a transaction,
    /// acquiring an exclusive lock on the entry.
    ///
    /// # Errors
    ///
    /// Returns an error if the index is invalid or cannot be read.
    fn get_by_id_in_transaction<T: Indexable + FromKeyValue>(
        &self,
        id: u32,
        txn: &rocksdb::Transaction<rocksdb::OptimisticTransactionDB>,
    ) -> Result<Option<T>> {
        let index = self.index_in_transaction(txn)?;
        let Some(key) = index.get(id).context("invalid ID")? else {
            return Ok(None);
        };
        let key = T::make_indexed_key(Cow::Borrowed(key), id);
        txn.get_for_update_cf(self.cf(), &key, super::EXCLUSIVE)
            .context("cannot read entry")?
            .map(|value| T::from_key_value(&key, &value))
            .transpose()
    }

    /// Inserts a new key-value pair.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::Empty`] inside the error if the key is empty, and
    /// [`EntryError::Taken`] if an entry has it. Returns an error if the
    /// database operation fails.
    fn insert<T: Indexable>(&self, mut entry: T) -> Result<u32> {
        crate::util::retry_on_contention(|| {
            let txn = self.db().transaction();
            let id = self.insert_in_transaction(&mut entry, &txn, false)?;
            #[cfg(test)]
            crate::tables::run_hook(crate::tables::HookPoint::EntryCommit, self.db());
            txn.commit().context("failed to store new entry")?;
            Ok(id)
        })
    }

    /// Inserts a new key-value pair within a transaction.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::Empty`] inside the error if the key is empty, and
    /// [`EntryError::Taken`] if an entry has it. Returns an error if the
    /// database operation fails.
    fn insert_with_transaction<T: Indexable>(
        &self,
        mut entry: T,
        txn: &rocksdb::Transaction<rocksdb::OptimisticTransactionDB>,
    ) -> Result<u32> {
        self.insert_in_transaction(&mut entry, txn, false)
    }

    /// Inserts a new key-value pair within a transaction under an ID never
    /// handed out before.
    ///
    /// Every ID on the free list is retired first, as a deactivated one is,
    /// so neither it nor any ID freed earlier is given to this entry or to a
    /// later one.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::Empty`] inside the error if the key is empty, and
    /// [`EntryError::Taken`] if an entry has it. Returns an error if the free
    /// list is corrupt or the database operation fails.
    fn insert_fresh_with_transaction<T: Indexable>(
        &self,
        mut entry: T,
        txn: &rocksdb::Transaction<rocksdb::OptimisticTransactionDB>,
    ) -> Result<u32> {
        self.insert_in_transaction(&mut entry, txn, true)
    }

    /// Inserts a new key-value pair within a transaction, retiring the free
    /// list first if `retire_free` is set.
    fn insert_in_transaction<T: Indexable>(
        &self,
        entry: &mut T,
        txn: &rocksdb::Transaction<rocksdb::OptimisticTransactionDB>,
        retire_free: bool,
    ) -> Result<u32> {
        if entry.key().is_empty() {
            bail!(EntryError::Empty);
        }
        let mut index = self.index_in_transaction(txn)?;
        if retire_free {
            index.retire_available().context("cannot retire free IDs")?;
        }
        let i = index.insert(&entry.key()).context("cannot insert key")?;
        entry.set_index(i);
        if txn
            .get_for_update_cf(self.cf(), entry.indexed_key(), super::EXCLUSIVE)
            .context("cannot read from database")?
            .is_some()
        {
            bail!(EntryError::Taken);
        }
        txn.put_cf(
            self.cf(),
            [],
            bincode::DefaultOptions::new()
                .serialize(&index)
                .expect("serializable"),
        )
        .context("failed to update database index")?;
        txn.put_cf(self.cf(), entry.indexed_key(), entry.value())
            .context("failed to write new entry")?;
        Ok(i)
    }

    /// Removes a key-value pair with the given ID.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::NotFound`] inside the error if no entry has the
    /// ID. Returns an error if the database operation fails.
    fn remove<T: Indexable>(&self, id: u32) -> Result<Vec<u8>> {
        crate::util::retry_on_contention(|| {
            let txn = self.db().transaction();
            let key = self.remove_with_transaction::<T>(id, &txn)?;
            #[cfg(test)]
            crate::tables::run_hook(crate::tables::HookPoint::EntryCommit, self.db());
            txn.commit().context("failed to remove entry")?;
            Ok(key)
        })
    }

    /// Removes a key-value pair with the given ID within a transaction.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::NotFound`] inside the error if no entry has the
    /// ID. Returns an error if the database operation fails.
    fn remove_with_transaction<T: Indexable>(
        &self,
        id: u32,
        txn: &rocksdb::Transaction<rocksdb::OptimisticTransactionDB>,
    ) -> Result<Vec<u8>> {
        let mut index = self
            .index_in_transaction(txn)
            .context("cannot read index")?;
        let key = index.remove(id).context("cannot remove key")?;
        if key.is_empty() {
            bail!("corrupt index");
        }
        let indexed_key = T::make_indexed_key(Cow::Borrowed(&key), id);
        txn.put_cf(
            self.cf(),
            [],
            bincode::DefaultOptions::new()
                .serialize(&index)
                .context("failed to serialize index")?,
        )
        .context("failed to update database index")?;
        txn.delete_cf(self.cf(), indexed_key)
            .context("failed to remove entry")?;
        Ok(key)
    }

    /// Updates an old key-value pair to a new one.
    ///
    /// # Errors
    ///
    /// Returns an [`EntryError`] inside the error, and changes nothing,
    /// checked in this order: `Empty` if the new key is empty; `NotFound` if
    /// no entry has the ID; `Changed` if the stored entry is not `old`;
    /// `Taken` if another entry has the new key. Returns an error if the
    /// database operation fails.
    fn update<O, V>(&self, id: u32, old: &O, new: &V) -> Result<()>
    where
        O: IndexedMapUpdate,
        O::Entry: Indexable + FromKeyValue,
        V: IndexedMapUpdate,
        V::Entry: Indexable + From<O::Entry>,
    {
        crate::util::retry_on_contention(|| {
            let txn = self.db().transaction();
            self.update_with_transaction(id, old, new, &txn)?;
            #[cfg(test)]
            crate::tables::run_hook(crate::tables::HookPoint::EntryCommit, self.db());
            txn.commit().context("failed to update entry")?;
            Ok(())
        })
    }

    /// Updates an old key-value pair to a new one within a transaction.
    ///
    /// # Errors
    ///
    /// Returns an [`EntryError`] inside the error, and stages nothing, as
    /// [`update`](Self::update) does. Returns an error if somebody else
    /// changed the entry while it was read, which calls for a new transaction
    /// as a conflict at the commit does, or if the database operation fails.
    fn update_with_transaction<O, V>(
        &self,
        id: u32,
        old: &O,
        new: &V,
        txn: &rocksdb::Transaction<rocksdb::OptimisticTransactionDB>,
    ) -> Result<()>
    where
        O: IndexedMapUpdate,
        O::Entry: Indexable + FromKeyValue,
        V: IndexedMapUpdate,
        V::Entry: Indexable + From<O::Entry>,
    {
        let mut index = self
            .index_in_transaction(txn)
            .context("cannot read index")?;
        #[cfg(test)]
        crate::tables::run_hook(crate::tables::HookPoint::IndexedUpdate, self.db());
        // The key the index has for the entry before the update.
        let listed = if let Some(key) = new.key() {
            if key.is_empty() {
                bail!(EntryError::Empty);
            }
            index.update(id, &key).context("cannot update index")?
        } else if let Some(key) = index.get(id).context("invalid ID")? {
            key.to_vec()
        } else {
            return Err(EntryError::NotFound.reading(NO_SUCH_ID));
        };
        if listed.is_empty() {
            bail!("corrupt index");
        }
        let key = V::Entry::make_indexed_key(Cow::Borrowed(&listed), id);

        let Some(value) = txn
            .get_for_update_cf(self.cf(), &key, super::EXCLUSIVE)
            .context("cannot read entry")?
        else {
            return Err(self.missing_row(id, &listed, &key));
        };
        let entry = O::Entry::from_key_value(&key, &value).context("invalid entry in database")?;
        if !old.verify(&entry) {
            self.check_listed(txn, id, &listed)?;
            bail!(EntryError::Changed);
        }
        let new_key = if let Some(new_key) = new.key() {
            let new_key = V::Entry::make_indexed_key(new_key, id);

            if new_key != key {
                #[cfg(test)]
                crate::tables::run_hook(crate::tables::HookPoint::KeyChange, self.db());
                if txn
                    .get_for_update_cf(self.cf(), &new_key, super::EXCLUSIVE)
                    .context("cannot read from database")?
                    .is_some()
                {
                    self.check_listed(txn, id, &listed)?;
                    let now = txn.get_cf(self.cf(), &key).context("cannot read entry")?;
                    if now != Some(value) {
                        return Err(conflict("the entry changed while its new key was read"));
                    }
                    return Err(EntryError::Taken.reading(NEW_KEY_EXISTS));
                }
                txn.delete_cf(self.cf(), &key)
                    .context("failed to delete old entry")?;
            }
            new_key
        } else {
            key
        };

        let new_entry = new.apply(entry.into());
        txn.put_cf(
            self.cf(),
            new_key,
            new_entry.context("invalid update")?.value(),
        )
        .context("failed to write updated entry")?;
        txn.put_cf(
            self.cf(),
            [],
            bincode::DefaultOptions::new()
                .serialize(&index)
                .context("failed to serialize index")?,
        )
        .context("failed to update database index")?;
        Ok(())
    }

    /// Checks that the index, read again, still has the key `listed` for the
    /// entry `id`.
    ///
    /// The index and the entry's row are read one after the other. If the
    /// entry is renamed or removed in between, the row may be another
    /// entry's, and what an update finds in it is no refusal of either
    /// state. A commit would find the conflict; a refusal never gets there.
    fn check_listed(
        &self,
        txn: &rocksdb::Transaction<rocksdb::OptimisticTransactionDB>,
        id: u32,
        listed: &[u8],
    ) -> Result<()> {
        let index = self
            .index_in_transaction(txn)
            .context("cannot read index")?;
        if index.get(id)? != Some(listed) {
            return Err(conflict("the index changed while the entry was read"));
        }
        Ok(())
    }

    /// Returns the error for the entry `id`, which the index has with the key
    /// `listed` and whose row, under `key`, is missing: a conflict if somebody
    /// else renamed or removed the entry between the two reads, and otherwise
    /// a damaged index.
    fn missing_row(&self, id: u32, listed: &[u8], key: &[u8]) -> anyhow::Error {
        let damaged = || {
            let snapshot = self.db().snapshot();
            let Some(index) = snapshot.get_cf(self.cf(), []).context("database error")? else {
                return Ok(false);
            };
            let index = KeyIndex::from_bytes(index).context("invalid index in database")?;
            let row = snapshot
                .get_cf(self.cf(), key)
                .context("cannot read entry")?;
            anyhow::Ok(index.get(id)? == Some(listed) && row.is_none())
        };
        match damaged() {
            Ok(true) => anyhow!("corrupt index"),
            Ok(false) => conflict("the index changed while the entry was read"),
            Err(error) => error,
        }
    }

    /// Returns the error, which reads `text`, for an entry `id` that a read
    /// for update within `txn` did not find: [`EntryError::NotFound`] if the
    /// index does not have the ID, a conflict if somebody else renamed or
    /// removed the entry during that read, and otherwise a damaged index.
    fn absence<T: Indexable>(
        &self,
        txn: &rocksdb::Transaction<rocksdb::OptimisticTransactionDB>,
        id: u32,
        text: &'static str,
    ) -> anyhow::Error {
        let listed = self
            .index_in_transaction(txn)
            .and_then(|index| Ok(index.get(id)?.map(<[u8]>::to_vec)));
        match listed {
            Ok(None) => EntryError::NotFound.reading(text),
            Ok(Some(listed)) => {
                let key = T::make_indexed_key(Cow::Borrowed(&listed), id);
                self.missing_row(id, &listed, &key).context(text)
            }
            Err(error) => error,
        }
    }
}

pub trait IndexedMapUpdate {
    type Entry;

    /// Returns the key of itself.
    fn key(&self) -> Option<Cow<'_, [u8]>>;

    /// Applies the changes to the value.
    ///
    /// # Errors
    ///
    /// Returns an error if the changes are invalid or the database operation fails.
    fn apply(&self, value: Self::Entry) -> Result<Self::Entry>;

    /// Verifies that the values to change match with the current entry.
    fn verify(&self, value: &Self::Entry) -> bool;
}

#[cfg(test)]
mod tests {
    #[test]
    fn insert_rejects_inactive_available_entry() {
        let mut index = KeyIndex {
            keys: vec![KeyIndexEntry::Inactive(None)],
            available: 0,
            inactive: None,
        };
        assert!(index.insert(b"key").is_err());
    }

    use super::{KeyIndex, KeyIndexEntry};

    #[test]
    fn index_clear_inactive() {
        let mut index = KeyIndex::default();
        let id_a = index.insert(b"a").unwrap();
        assert_eq!(index.count(), 1);

        let key = index.deactivate(id_a).unwrap();
        assert_eq!(key, b"a");
        assert_eq!(index.count(), 0);

        index.clear_inactive().unwrap();
        assert_eq!(index.count(), 0);
    }

    /// Returns `true` if every entry of `index` is inactive.
    fn all_inactive(index: &KeyIndex) -> bool {
        index
            .keys
            .iter()
            .all(|entry| matches!(entry, KeyIndexEntry::Inactive(_)))
    }

    /// Walks the inactive list of `index` and returns the indices on it.
    fn inactive_list(index: &KeyIndex) -> Vec<u32> {
        let mut list = Vec::new();
        let mut next = index.inactive;
        while let Some(id) = next {
            list.push(id);
            next = match index.keys.get(usize::try_from(id).unwrap()) {
                Some(KeyIndexEntry::Inactive(next)) => *next,
                _ => panic!("inactive list reaches a non-inactive entry"),
            };
        }
        list
    }

    #[test]
    fn retire_available_on_empty_index() {
        let mut index = KeyIndex::default();
        assert_eq!(index.retire_available().unwrap(), 0);
        assert!(index.keys.is_empty());
        assert_eq!(index.available, 0);
        assert_eq!(index.inactive, None);
        assert_eq!(index.insert(b"a").unwrap(), 0);
    }

    #[test]
    fn retire_available_without_free_list() {
        let mut index = KeyIndex::default();
        index.insert(b"a").unwrap();
        index.insert(b"b").unwrap();
        assert_eq!(index.retire_available().unwrap(), 0);
        assert_eq!(index.count(), 2);
        assert_eq!(index.available, 2);
        assert_eq!(index.inactive, None);
        assert_eq!(index.get(0).unwrap(), Some(b"a".as_slice()));
        assert_eq!(index.get(1).unwrap(), Some(b"b".as_slice()));
        assert_eq!(index.insert(b"c").unwrap(), 2);
    }

    #[test]
    fn retire_available_with_chained_free_list() {
        let mut index = KeyIndex::default();
        for key in [b"a", b"b", b"c", b"d"] {
            index.insert(key).unwrap();
        }
        // Free list: 2 -> 0 -> 3 -> 4 (= len).
        index.remove(3).unwrap();
        index.remove(0).unwrap();
        index.remove(2).unwrap();
        assert_eq!(index.available, 2);

        assert_eq!(index.retire_available().unwrap(), 3);
        assert_eq!(index.available, 4);
        assert_eq!(index.count(), 1);
        assert_eq!(index.get(1).unwrap(), Some(b"b".as_slice()));
        for id in [0, 2, 3] {
            assert!(matches!(
                index.keys[usize::try_from(id).unwrap()],
                KeyIndexEntry::Inactive(_)
            ));
            assert_eq!(index.get(id).unwrap(), None);
        }
        let mut retired = inactive_list(&index);
        retired.sort_unstable();
        assert_eq!(retired, vec![0, 2, 3]);

        assert_eq!(index.insert(b"e").unwrap(), 4);
        assert_eq!(index.insert(b"f").unwrap(), 5);
    }

    #[test]
    fn retire_available_with_inactive_and_free_entries() {
        let mut index = KeyIndex::default();
        for key in [b"a", b"b", b"c", b"d", b"e"] {
            index.insert(key).unwrap();
        }
        index.deactivate(1).unwrap();
        index.remove(3).unwrap();
        index.deactivate(4).unwrap();
        index.remove(0).unwrap();

        assert_eq!(index.retire_available().unwrap(), 2);
        assert_eq!(index.available, 5);
        assert_eq!(index.count(), 1);
        assert_eq!(index.get(2).unwrap(), Some(b"c".as_slice()));
        let mut inactive = inactive_list(&index);
        inactive.sort_unstable();
        assert_eq!(inactive, vec![0, 1, 3, 4]);

        // A second call finds no free list and changes nothing.
        assert_eq!(index.retire_available().unwrap(), 0);
        assert_eq!(index.insert(b"f").unwrap(), 5);
    }

    #[test]
    fn retire_available_of_pre_migration_index() {
        let mut index = KeyIndex {
            keys: vec![
                KeyIndexEntry::Index(1),
                KeyIndexEntry::Index(2),
                KeyIndexEntry::Index(3),
            ],
            available: 0,
            inactive: None,
        };
        assert_eq!(index.retire_available().unwrap(), 3);
        assert!(all_inactive(&index));
        assert_eq!(index.available, 3);
        assert_eq!(index.count(), 0);
    }

    #[test]
    fn retire_available_rejects_corrupt_free_list() {
        let mut index = KeyIndex {
            keys: vec![KeyIndexEntry::Key(b"a".to_vec()), KeyIndexEntry::Index(0)],
            available: 1,
            inactive: None,
        };
        assert!(index.retire_available().is_err());

        let mut cyclic = KeyIndex {
            keys: vec![KeyIndexEntry::Index(1), KeyIndexEntry::Index(0)],
            available: 0,
            inactive: None,
        };
        assert!(cyclic.retire_available().is_err());
    }
}
