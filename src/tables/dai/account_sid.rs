//! The account of each SID, as the tickets of confirmed domain controllers name
//! it.
//!
//! `dai account sids` holds, by (customer, SID), the account and the time its
//! name was seen last ([`AccountSid`]). Only a ticket-granting ticket of a
//! confirmed domain controller writes it: the administrator of any other host
//! could forge records and claim the SID of someone else.
//!
//! A SID stays with an object of the directory while its name changes, so a
//! record with another name gives the SID to another account. The two accounts
//! are not merged.
//!
//! # Concurrency
//!
//! Whoever writes a row has written the row of its account in the same
//! transaction. A merge of accounts and the expiry of one read that for update
//! before they scan this table, which is not tracked, so a row added meanwhile
//! is seen by them or has them conflict. No row names an account that does not
//! exist.
//!
//! The account of a SID is in the groups that the SID is a current member of (see
//! `privileged_member`). Whoever changes the members of a group writes the key of the
//! member here too, whether or not it has a row, so whoever gives a SID an account
//! sees them or conflicts.
//!
//! No error message or log line here holds a SID.

use std::collections::{BTreeSet, HashMap};

use anyhow::{Context, Result};
use rocksdb::IteratorMode;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Dai, DaiRead, KeyReader, ROWS_PER_TRANSACTION, Txn,
    account::{AccountRow, account_key, name_key},
    account_change::{AccountChange, AccountEdits},
    cursor::DAY,
    customer_key,
    host::within,
    retention::HistoryStarts,
};

/// The least time by which a record of the same account moves the time of a row:
/// one day.
const SEEN_STEP: i64 = DAY;

/// The stored value of a `dai account sids` row.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct AccountSid {
    pub(super) account: Uuid,
    /// When the SID was last seen with the name of the account, up to a day
    /// earlier than it was.
    pub(super) seen: i64,
}

impl Dai<'_> {
    /// Returns the account of `sid` with the time its name was seen, read for
    /// update within `txn`, or `None` if the SID is not known.
    pub(super) fn account_of_sid(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        sid: &str,
    ) -> Result<Option<AccountSid>> {
        Self::get_row(txn, &self.account_sids, &name_key(customer, sid))
    }

    /// Returns the account of `sid`, if it has one, and writes its row within `txn` as
    /// it is, so that whoever read it for update conflicts: deleting it again where
    /// there is none, since a delete is a write too and leaves no row behind.
    pub(super) fn touch_account_sid(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        sid: &str,
    ) -> Result<Option<Uuid>> {
        let key = name_key(customer, sid);
        let stored = self.account_of_sid(txn, customer, sid)?;
        match &stored {
            Some(row) => Self::put_row(txn, &self.account_sids, &key, row)?,
            None => Self::delete_row(txn, &self.account_sids, &key)?,
        }
        Ok(stored.map(|row| row.account))
    }

    /// Records within `txn` that a confirmed domain controller last named
    /// `account` with `sid` at `seen`. The caller has written the row of the
    /// account.
    ///
    /// A record from before the stored time changes nothing, so that one that
    /// arrives late does not bring back an earlier name. If the SID gets another
    /// account, the groups the SID gives go with it, and both accounts get an entry
    /// that they are one of the directory. The members of the groups are read only if
    /// the account of the SID changes: domain controllers send very many records.
    pub(super) fn see_account_sid(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        sid: &str,
        account: Uuid,
        seen: i64,
        edits: &mut AccountEdits,
    ) -> Result<()> {
        let stored = self.account_of_sid(txn, customer, sid)?;
        let is_news = stored.is_none_or(|stored| {
            if stored.account == account {
                seen >= stored.seen.saturating_add(SEEN_STEP)
            } else {
                seen >= stored.seen
            }
        });
        if !is_news {
            return Ok(());
        }
        let row = AccountSid { account, seen };
        Self::put_row(txn, &self.account_sids, &name_key(customer, sid), &row)?;
        let before = stored.map(|stored| stored.account);
        if before == Some(account) {
            return Ok(());
        }
        if let Some(before) = before {
            for (renamed, other, is_new_name) in [(before, account, false), (account, before, true)]
            {
                let key = account_key(customer, renamed);
                let Some(mut row) = Self::get_row::<AccountRow>(txn, &self.accounts, &key)? else {
                    continue;
                };
                let change = AccountChange::RenamedInDirectory { other, is_new_name };
                edits.append(self, txn, (renamed, &mut row), change, Some(seen))?;
                Self::put_row(txn, &self.accounts, &key, &row)?;
            }
        }
        self.move_memberships(txn, customer, sid, (before, account), seen, edits)
    }

    /// Returns the keys of the customer's rows that name an account `named`
    /// selects, as `txn` sees them.
    fn sid_keys_of(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        named: impl Fn(&Uuid) -> bool,
    ) -> Result<Vec<Box<[u8]>>> {
        let mut keys = Vec::new();
        for entry in txn.iter_rows(
            &self.account_sids,
            within(&customer_key(customer)),
            IteratorMode::Start,
        ) {
            let (key, value) = entry.context("cannot read DAI account SIDs")?;
            if named(&super::super::deserialize::<AccountSid>(&value)?.account) {
                keys.push(key);
            }
        }
        Ok(keys)
    }

    /// Moves, within `txn`, the SIDs of each account `merged` maps to the account
    /// it was merged into. The caller has read the rows of the accounts merged
    /// away for update.
    pub(super) fn repoint_account_sids(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        merged: &HashMap<Uuid, Uuid>,
    ) -> Result<()> {
        for key in self.sid_keys_of(txn, customer, |account| merged.contains_key(account))? {
            let Some(mut row) = Self::get_row::<AccountSid>(txn, &self.account_sids, &key)? else {
                // Retention deleted it since the scan.
                continue;
            };
            if let Some(survivor) = merged.get(&row.account) {
                row.account = *survivor;
                Self::put_row(txn, &self.account_sids, &key, &row)?;
            }
        }
        Ok(())
    }

    /// Deletes, within `txn`, the SIDs of `accounts`, whose rows the caller has
    /// read for update and deletes.
    pub(super) fn delete_sids_of(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        accounts: &BTreeSet<Uuid>,
    ) -> Result<()> {
        for key in self.sid_keys_of(txn, customer, |account| accounts.contains(account))? {
            let row = Self::get_row::<AccountSid>(txn, &self.account_sids, &key)?;
            if row.is_some_and(|row| accounts.contains(&row.account)) {
                Self::delete_row(txn, &self.account_sids, &key)?;
            }
        }
        Ok(())
    }

    /// Deletes the SIDs last seen before their customer's history in `starts` that are
    /// no current member of a privileged group.
    ///
    /// A SID that becomes one meanwhile has its key written, which is read for update
    /// here before the members are looked at.
    pub(super) fn expire_account_sids(&self, starts: &HistoryStarts) -> Result<()> {
        let rows = self.scan_rows(&self.account_sids, &[], |key, value| {
            let row: AccountSid = super::super::deserialize(value)?;
            Ok(row.seen < starts.of_key(key)?)
        })?;
        for chunk in rows.chunks(ROWS_PER_TRANSACTION) {
            self.write(|txn| {
                for (key, _) in chunk {
                    let Some(row) = Self::get_row::<AccountSid>(txn, &self.account_sids, key)?
                    else {
                        continue;
                    };
                    let mut reader = KeyReader::new(key);
                    let customer = reader.u32()?;
                    let sid = reader.str()?;
                    reader.finish()?;
                    if row.seen < starts.of(customer)
                        && !self.is_privileged_sid(txn, customer, &sid)?
                    {
                        Self::delete_row(txn, &self.account_sids, key)?;
                    }
                }
                #[cfg(test)]
                super::run_before_commit_hook(self.db);
                Ok(())
            })?;
        }
        Ok(())
    }
}
