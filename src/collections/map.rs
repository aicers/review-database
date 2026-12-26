use anyhow::{Context, Result, bail};
use rocksdb::{IteratorMode, OptimisticTransactionOptions, ReadOptions, WriteOptions};

use super::{EntryError, NEW_KEY_EXISTS};
use crate::{EXCLUSIVE, util::conflict};

/// The text of a refusal of an update whose old value is not the stored one.
pub(crate) const OLD_VALUE_MISMATCH: &str = "old value mismatch";

#[derive(Clone)]
pub struct Map<'a> {
    pub(crate) db: &'a rocksdb::OptimisticTransactionDB,
    pub(crate) cf: &'a rocksdb::ColumnFamily,
}

impl<'a> Map<'a> {
    pub(crate) fn open(db: &'a rocksdb::OptimisticTransactionDB, name: &str) -> Option<Self> {
        db.cf_handle(name).map(|cf| Self { db, cf })
    }

    /// Deletes a key-value pair with the given key.
    ///
    /// # Errors
    ///
    /// Returns an error if the key does not exist or the database operation fails.
    pub fn delete(&self, key: &[u8]) -> Result<(), anyhow::Error> {
        self.db.delete_cf(self.cf, key).map_err(|e| {
            let message = format!("database error: {e}");
            anyhow::Error::new(e).context(message)
        })
    }

    /// Deletes a key-value pair with the given key within a transaction.
    ///
    /// # Errors
    ///
    /// Returns an error if the key does not exist or the database operation fails.
    pub fn delete_with_transaction(
        &self,
        key: &[u8],
        txn: &rocksdb::Transaction<rocksdb::OptimisticTransactionDB>,
    ) -> Result<()> {
        txn.delete_cf(self.cf, key).map_err(|e| {
            let message = format!("database error: {e}");
            anyhow::Error::new(e).context(message)
        })
    }

    /// Gets a value corresponding to the given key.
    ///
    /// # Errors
    ///
    /// Returns an error if the key does not exist or the database operation fails.
    pub fn get(&self, key: &[u8]) -> Result<Option<impl AsRef<[u8]>>> {
        self.db.get_cf(self.cf, key).map_err(|e| {
            let message = format!("database error: {e}");
            anyhow::Error::new(e).context(message)
        })
    }

    /// Puts a key-value pair, overwriting any existing value for the key.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn put(&self, key: &[u8], value: &[u8]) -> Result<()> {
        self.db.put_cf(self.cf, key, value).map_err(|e| {
            let message = format!("database error: {e}");
            anyhow::Error::new(e).context(message)
        })
    }

    /// Puts a key-value pair within a transaction, overwriting any existing value for the key.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn put_with_transaction(
        &self,
        key: &[u8],
        value: &[u8],
        txn: &rocksdb::Transaction<rocksdb::OptimisticTransactionDB>,
    ) -> Result<()> {
        txn.put_cf(self.cf, key, value)
            .context("failed to write entry")
    }

    /// Inserts a new key-value pair.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::Taken`] inside the error if an entry has the key.
    /// Returns an error if the database operation fails.
    pub fn insert(&self, key: &[u8], value: &[u8]) -> Result<()> {
        crate::util::retry_on_contention(|| {
            let txn = self.db.transaction();
            self.insert_with_transaction(key, value, &txn)?;
            #[cfg(test)]
            crate::tables::run_hook(crate::tables::HookPoint::EntryCommit, self.db);
            txn.commit().context("failed to insert entry")?;
            Ok(())
        })
    }

    /// Inserts a new key-value pair within a transaction.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::Taken`] inside the error if an entry has the key.
    /// Returns an error if the database operation fails.
    pub fn insert_with_transaction(
        &self,
        key: &[u8],
        value: &[u8],
        txn: &rocksdb::Transaction<rocksdb::OptimisticTransactionDB>,
    ) -> Result<()> {
        if txn
            .get_for_update_cf(self.cf, key, EXCLUSIVE)
            .context("database read error")?
            .is_some()
        {
            bail!(EntryError::Taken);
        }
        txn.put_cf(self.cf, key, value)
            .context("failed to write new entry")
    }

    /// Replaces the entire key-value pairs with new ones.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn replace_all(&self, new: &[(&[u8], &[u8])]) -> Result<()> {
        crate::util::retry_on_contention(|| {
            let txn = self.db.transaction();

            for entry in self.db.iterator_cf(self.cf, IteratorMode::Start) {
                let (old_key, _) = entry.context("failed to read entries for replacement")?;
                txn.delete_cf(self.cf, old_key)
                    .context("failed to delete entries")?;
            }

            for (key, value) in new {
                txn.put_cf(self.cf, key, value)
                    .context("failed to write new entry")?;
            }

            txn.commit().context("failed to replace entries")?;
            Ok(())
        })
    }

    /// Updates an old key-value pair to a new one.
    ///
    /// # Errors
    ///
    /// Returns an [`EntryError`] inside the error, and changes nothing, checked in this order:
    /// `NotFound` if no entry has the old key; `Changed` if the old value is not the stored one;
    /// `Taken` if the new key is not the old one and an entry has it. Returns an error if the
    /// database operation fails.
    pub fn update(&self, old: (&[u8], &[u8]), new: (&[u8], &[u8])) -> Result<()> {
        self.update_checked(old, new, |_| Ok(()))
    }

    /// Updates an old key-value pair to a new one as [`update`](Self::update) does, returning the
    /// error of `check` for a stored value that is not the old one and that `check` refuses.
    ///
    /// With a `check` that decodes the value, a stored value that is damaged is not reported as
    /// one that somebody changed.
    pub(crate) fn update_checked(
        &self,
        old: (&[u8], &[u8]),
        new: (&[u8], &[u8]),
        check: impl Fn(&[u8]) -> Result<()>,
    ) -> Result<()> {
        crate::util::retry_on_contention(|| {
            let txn = self.db.transaction();
            self.update_with_transaction(old, new, &txn, &check)?;
            #[cfg(test)]
            crate::tables::run_hook(crate::tables::HookPoint::EntryCommit, self.db);
            txn.commit().context("failed to update entry")?;
            Ok(())
        })
    }

    /// Updates an old key-value pair to a new one within a transaction, with a `check` as
    /// [`update_checked`](Self::update_checked) has.
    ///
    /// # Errors
    ///
    /// Returns an [`EntryError`] inside the error, and stages nothing, as
    /// [`update`](Self::update) does, or the error of `check`. Returns an error if somebody else
    /// changed the old entry while the new key was read, which calls for a new transaction as a
    /// conflict at the commit does, or if the database operation fails.
    pub(crate) fn update_with_transaction(
        &self,
        old: (&[u8], &[u8]),
        new: (&[u8], &[u8]),
        txn: &rocksdb::Transaction<rocksdb::OptimisticTransactionDB>,
        check: impl Fn(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let Some(old_value) = txn
            .get_for_update_cf(self.cf, old.0, EXCLUSIVE)
            .context("cannot read old entry")?
        else {
            bail!(EntryError::NotFound);
        };
        if old.1 != old_value.as_slice() {
            check(&old_value)?;
            return Err(EntryError::Changed.reading(OLD_VALUE_MISMATCH));
        }

        if old.0 != new.0 {
            #[cfg(test)]
            crate::tables::run_hook(crate::tables::HookPoint::KeyChange, self.db);
            if txn
                .get_for_update_cf(self.cf, new.0, EXCLUSIVE)
                .context("cannot read from database")?
                .is_some()
            {
                return Err(self.key_change_refusal(txn, old.0, &old_value));
            }
            txn.delete_cf(self.cf, old.0)
                .context("failed to delete old entry")?;
        }
        txn.put_cf(self.cf, new.0, new.1)
            .context("failed to write new entry")
    }

    /// Returns the error for a change of the key `old_key`, read with the value `old_value`, to a
    /// key that an entry has: a conflict if the old entry is no longer what was read, and
    /// otherwise [`EntryError::Taken`].
    ///
    /// The two keys are read one after the other. If somebody else changes the old entry in
    /// between, for one by the same change of its key, the refusal is that of the old entry. A
    /// commit would find the conflict; a refusal never gets there.
    pub(crate) fn key_change_refusal(
        &self,
        txn: &rocksdb::Transaction<rocksdb::OptimisticTransactionDB>,
        old_key: &[u8],
        old_value: &[u8],
    ) -> anyhow::Error {
        match txn
            .get_cf(self.cf, old_key)
            .context("cannot read old entry")
        {
            Ok(Some(now)) if now == old_value => EntryError::Taken.reading(NEW_KEY_EXISTS),
            Ok(_) => conflict("the old entry changed while the new key was read"),
            Err(error) => error,
        }
    }

    /// Updates multiple key-value pairs atomically with compare-and-swap semantics, with a `check`
    /// as [`update_checked`](Self::update_checked) has.
    ///
    /// # Errors
    ///
    /// Returns an [`EntryError`] inside the error, and changes nothing, for the first of `updates`
    /// that is refused: `NotFound` if no entry has the key; `Changed` if the old value is not the
    /// stored one and `check` does not refuse that. Returns the error of `check` if it does, or an
    /// error if the database operation fails.
    pub(crate) fn update_compare_multi(
        &self,
        updates: &[(&[u8], &[u8], &[u8])],
        check: impl Fn(&[u8]) -> Result<()>,
    ) -> Result<()> {
        // The entries are read from the transaction's snapshot, so that the
        // first refused one is the first in a single state of the database.
        let mut options = OptimisticTransactionOptions::default();
        options.set_snapshot(true);
        crate::util::retry_on_contention(|| {
            let txn = self.db.transaction_opt(&WriteOptions::default(), &options);
            {
                let snapshot = txn.snapshot();
                let mut read = ReadOptions::default();
                read.set_snapshot(&snapshot);

                for (key, old_val, new_val) in updates {
                    let Some(current_val) = txn
                        .get_for_update_cf_opt(self.cf, key, EXCLUSIVE, &read)
                        .context("cannot read old entry")?
                    else {
                        bail!(EntryError::NotFound);
                    };
                    if current_val.as_slice() != *old_val {
                        check(&current_val)?;
                        return Err(EntryError::Changed.reading(OLD_VALUE_MISMATCH));
                    }

                    txn.put_cf(self.cf, key, new_val)
                        .context("failed to write new entry")?;
                    #[cfg(test)]
                    crate::tables::run_hook(crate::tables::HookPoint::MultiUpdate, self.db);
                }
            }

            txn.commit().context("failed to update entries")?;
            Ok(())
        })
    }

    /// Inserts multiple key-value pairs atomically.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::Taken`] inside the error, and changes nothing, if an entry has any of
    /// the keys, or a key is given twice. The error does not say which. Returns an error if the
    /// database operation fails.
    pub fn insert_multi(&self, updates: &[(&[u8], &[u8])]) -> Result<()> {
        crate::util::retry_on_contention(|| {
            let txn = self.db.transaction();
            for (key, val) in updates {
                self.insert_with_transaction(key, val, &txn)?;
            }
            #[cfg(test)]
            crate::tables::run_hook(crate::tables::HookPoint::EntryCommit, self.db);
            txn.commit().context("failed to insert entries")?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use rocksdb::OptimisticTransactionDB;

    use super::Map;
    use crate::tables::{HookPoint, set_hook};

    #[test]
    fn insert_distinguishes_conflicts_from_duplicates() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let mut options = rocksdb::Options::default();
        options.create_if_missing(true);
        options.create_missing_column_families(true);
        let db = OptimisticTransactionDB::open_cf(&options, dir.path(), ["test"])?;
        let map = Map::open(&db, "test").expect("test column family exists");
        set_hook(HookPoint::EntryCommit, |db| {
            let cf = db.cf_handle("test").unwrap();
            db.put_cf(cf, b"key", b"other").unwrap();
            db.delete_cf(cf, b"key").unwrap();
        });
        map.insert(b"key", b"value")?;
        assert_eq!(
            map.get(b"key")?.map(|value| value.as_ref().to_vec()),
            Some(b"value".to_vec())
        );
        let error = map.insert(b"key", b"second").unwrap_err();
        assert_eq!(error.to_string(), "key already exists");
        Ok(())
    }
}
