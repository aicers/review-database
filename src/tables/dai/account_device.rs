//! The devices each account used (`dai account devices`), keyed by
//! (customer, account id, device).
//!
//! A row says that observations showed the account in use on the device, and
//! holds the first and last time they did. It exists so that an account's
//! first use of a device is known as such, and is not `dai device accounts`,
//! which holds the intervals of RADIUS sessions and is derived again
//! whenever one is recomputed. Only the observation being applied adds or
//! widens a row, never a replay; merges, splits and retention keep the rows
//! in step with the devices and accounts they name.
//!
//! # Concurrency
//!
//! A transaction adding a row, also by moving or copying one, writes the rows
//! of its account and its device too. A merge of either, a split of the
//! device and the expiry of the account read those for update before they
//! scan this table without tracking, so they conflict with an addition their
//! scan misses. The rows they find they read again for update, which a
//! transaction widening one conflicts with.

use std::collections::BTreeSet;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Dai, KeyReader, KeyWriter, Txn,
    account::{AccountKind, AccountRow, account_key},
    change_feed::{FeedChange, is_learning_since},
    cursor::date_of,
    customer_key,
    retention::HistoryStarts,
};

/// The key of a `dai account devices` row with its account and device.
type AccountDeviceKey = (Box<[u8]>, Uuid, Uuid);

/// A `dai account devices` row.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct AccountDeviceRow {
    /// The first time the account used the device.
    pub(super) first: i64,
    /// The last time it did, which an observation moves only to a later UTC
    /// date: up to a day before the latest one.
    pub(super) last: i64,
}

impl AccountDeviceRow {
    /// Widens the row by a use from `first` to `last`. The last time moves
    /// only to a later UTC date, so that an account at work all day does not
    /// have the row written by every observation.
    fn widen(&mut self, first: i64, last: i64) -> Result<()> {
        self.first = self.first.min(first);
        if date_of(last)? > date_of(self.last)? {
            self.last = last;
        }
        Ok(())
    }

    /// Returns the row that `self` and `other`, of what is now one account
    /// and one device, become.
    fn combined(self, other: Self) -> Self {
        Self {
            first: self.first.min(other.first),
            last: self.last.max(other.last),
        }
    }
}

pub(super) fn account_device_key(customer: u32, account: Uuid, device: Uuid) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .uuid(account)
        .uuid(device)
        .finish()
}

/// Decodes the key of a `dai account devices` row into its customer, account
/// and device.
pub(super) fn decode_account_device_key(key: &[u8]) -> Result<(u32, Uuid, Uuid)> {
    let mut reader = KeyReader::new(key);
    let customer = reader.u32()?;
    let account = reader.uuid()?;
    let device = reader.uuid()?;
    reader.finish()?;
    Ok((customer, account, device))
}

impl Dai<'_> {
    /// Records, within `txn`, that `account` used `device` from `first` to
    /// `last`, as an observation at `observed_at` shows, and returns the change it
    /// is that it had not before. That is none in the account's learning period.
    pub(super) fn use_account_device(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        (account, device): (Uuid, Uuid),
        (first, last): (i64, i64),
        observed_at: i64,
    ) -> Result<Option<FeedChange>> {
        let new = self.record_account_device(txn, customer, account, device, (first, last))?;
        Ok(new
            .filter(|row| !is_learning_since(row.first_seen, observed_at))
            .map(|row| {
                if row.privileged {
                    FeedChange::PrivilegedAccountFirstDevice { account, device }
                } else {
                    FeedChange::AccountFirstDevice { account, device }
                }
            }))
    }

    /// Records, within `txn`, that `account` used `device` from `first` to
    /// `last`, and returns the account's row if it had not before. A machine
    /// account is not recorded.
    pub(super) fn record_account_device(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        account: Uuid,
        device: Uuid,
        (first, last): (i64, i64),
    ) -> Result<Option<AccountRow>> {
        let account_row_key = account_key(customer, account);
        let Some(row) = Self::get_row::<AccountRow>(txn, &self.accounts, &account_row_key)? else {
            return Ok(None);
        };
        if row.kind == AccountKind::Machine {
            return Ok(None);
        }
        let key = account_device_key(customer, account, device);
        if let Some(stored) = Self::get_row::<AccountDeviceRow>(txn, &self.account_devices, &key)? {
            let mut widened = stored;
            widened.widen(first, last)?;
            if widened != stored {
                Self::put_row(txn, &self.account_devices, &key, &widened)?;
            }
            return Ok(None);
        }
        Self::put_row(
            txn,
            &self.account_devices,
            &key,
            &AccountDeviceRow { first, last },
        )?;
        Self::put_row(txn, &self.accounts, &account_row_key, &row)?;
        self.lock_device(txn, customer, device)?;
        Ok(Some(row))
    }

    /// Moves, within `txn`, the rows of each device of `absorbed` to
    /// `survivor`, a row of an account both have becoming one.
    ///
    /// The caller has read the devices' rows for update.
    pub(super) fn merge_account_devices(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        absorbed: &BTreeSet<Uuid>,
        survivor: Uuid,
    ) -> Result<()> {
        for (key, account, device) in self.account_device_keys(txn, &customer_key(customer))? {
            if absorbed.contains(&device) {
                let target = account_device_key(customer, account, survivor);
                self.move_account_device(txn, &key, &target)?;
                // An expiry or merge of the account that misses the new row
                // conflicts.
                self.touch_existing_account(txn, customer, account)?;
            }
        }
        Ok(())
    }

    /// Copies, within `txn`, the rows of `original` to `new`, the device
    /// split from it: either may be the one an account used.
    ///
    /// The caller has read the row of `original` for update.
    pub(super) fn split_account_devices(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        original: Uuid,
        new: Uuid,
    ) -> Result<()> {
        for (key, account, device) in self.account_device_keys(txn, &customer_key(customer))? {
            if device != original {
                continue;
            }
            let Some(row) = Self::get_row::<AccountDeviceRow>(txn, &self.account_devices, &key)?
            else {
                continue;
            };
            let target = account_device_key(customer, account, new);
            Self::put_row(txn, &self.account_devices, &target, &row)?;
            // As for a merge.
            self.touch_existing_account(txn, customer, account)?;
        }
        Ok(())
    }

    /// Moves, within `txn`, the rows of `account` to the account `survivor`
    /// it is merged into, a row of a device both used becoming one.
    ///
    /// The caller has read the accounts' rows for update and writes them.
    pub(super) fn repoint_account_devices(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        account: Uuid,
        survivor: Uuid,
    ) -> Result<()> {
        for (key, _, device) in self.account_device_keys(txn, &account_key(customer, account))? {
            let target = account_device_key(customer, survivor, device);
            self.move_account_device(txn, &key, &target)?;
            // A merge or split of the device that misses the new row
            // conflicts.
            self.lock_device(txn, customer, device)?;
        }
        Ok(())
    }

    /// Returns the keys under `prefix` with the account and device of each,
    /// as `txn` sees them. The scan is not tracked.
    fn account_device_keys(&self, txn: &Txn<'_>, prefix: &[u8]) -> Result<Vec<AccountDeviceKey>> {
        let rows = Self::scan(&self.account_devices, txn, prefix)?;
        #[cfg(test)]
        run_account_devices_scanned_hook(self.db);
        rows.into_iter()
            .map(|(key, _)| {
                let (_, account, device) = decode_account_device_key(&key)?;
                Ok((key, account, device))
            })
            .collect()
    }

    /// Moves, within `txn`, the row under `key`, if it is still there, into
    /// the one under `target`.
    fn move_account_device(&self, txn: &Txn<'_>, key: &[u8], target: &[u8]) -> Result<()> {
        let map = &self.account_devices;
        let Some(moved) = Self::get_row::<AccountDeviceRow>(txn, map, key)? else {
            return Ok(());
        };
        let row = match Self::get_row::<AccountDeviceRow>(txn, map, target)? {
            Some(kept) => kept.combined(moved),
            None => moved,
        };
        Self::put_row(txn, map, target, &row)?;
        Self::delete_row(txn, map, key)
    }

    /// Deletes the rows whose last time is before their customer's history in
    /// `starts`.
    pub(super) fn expire_account_devices(&self, starts: &HistoryStarts) -> Result<()> {
        self.delete_expired(&self.account_devices, starts, |value| {
            Ok(super::super::deserialize::<AccountDeviceRow>(value)?.last)
        })
    }
}

#[cfg(test)]
thread_local! {
    /// A hook the tests run once, in the thread that set it, in the next
    /// merge or split in that thread, right after it scans the devices
    /// accounts used and before it reads the rows found for update.
    static ACCOUNT_DEVICES_SCANNED: std::cell::RefCell<Option<super::TestHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Sets the hook the next merge or split in this thread runs after its scan
/// of the devices accounts used.
#[cfg(test)]
pub(super) fn set_account_devices_scanned_hook(hook: super::TestHook) {
    ACCOUNT_DEVICES_SCANNED.with(|cell| *cell.borrow_mut() = Some(hook));
}

/// Runs, and clears, the account-devices-scanned hook set in this thread, if
/// any.
#[cfg(test)]
fn run_account_devices_scanned_hook(db: &rocksdb::OptimisticTransactionDB) {
    if let Some(hook) = ACCOUNT_DEVICES_SCANNED.with(|cell| cell.borrow_mut().take()) {
        hook(db);
    }
}

#[cfg(test)]
mod tests {
    use super::{super::cursor::DAY, *};

    #[test]
    fn keys_round_trip_under_their_account() {
        let (account, device) = (Uuid::from_u128(7), Uuid::from_u128(8));
        let key = account_device_key(4, account, device);
        assert!(key.starts_with(&account_key(4, account)));
        assert_eq!(
            decode_account_device_key(&key).unwrap(),
            (4, account, device)
        );
    }

    #[test]
    fn an_observation_moves_the_last_time_only_to_a_later_date() {
        let mut row = AccountDeviceRow {
            first: 5 * DAY + 10,
            last: 5 * DAY + 20,
        };
        for ((first, last), expected) in [
            ((5 * DAY + 30, 5 * DAY + 30), (5 * DAY + 10, 5 * DAY + 20)),
            ((6 * DAY - 1, 6 * DAY - 1), (5 * DAY + 10, 5 * DAY + 20)),
            ((3 * DAY, 3 * DAY), (3 * DAY, 5 * DAY + 20)),
            ((2 * DAY, 6 * DAY), (2 * DAY, 6 * DAY)),
        ] {
            row.widen(first, last).unwrap();
            assert_eq!((row.first, row.last), expected);
        }
    }
}
