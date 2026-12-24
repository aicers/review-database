//! What decides whether an account is privileged, and the change history of the
//! accounts (`dai account changes`), keyed by (customer, account id, time, sequence
//! number).
//!
//! An account is privileged by an operator's value or, without one, by the groups it
//! is in ([`Privilege`]). Both are in its row. The groups are in it once per SID that
//! gives them ([`Membership`]), so that they can follow a SID to another account; who
//! changes them is `privileged_member`.
//!
//! One transaction can change the privilege of an account many times. It collects the
//! changes in an [`AccountEdits`], which writes one entry for each account at the
//! end, from the state before the first one to the state after the last.
//!
//! The time of an entry is when the change was made here. An entry is never put before
//! an earlier one of its account: the row of the account holds the place of the last
//! one ([`ChangeStamp`]), after which the next one comes even if the "now" of its
//! writer is earlier.
//!
//! # Concurrency
//!
//! Whoever writes an entry reads the row of the account for update and writes it. So
//! two writers of entries of one account conflict, as do one and the expiry of the
//! account, and no entry is written of an account without a row.
//!
//! No error message or log line here holds an account name or a SID.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result};
use rocksdb::IteratorMode;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Dai, DaiRead, KeyReader, KeyWriter, Txn,
    account::{AccountKind, AccountRow, account_key},
    account_read::DaiAccountKind,
    device_read::{DaiPage, DaiPageRequest, page},
    host::within,
    retention::HistoryStarts,
};

/// The most changes of an account one
/// [`Store::dai_account_changes`](crate::Store::dai_account_changes) call returns.
pub const DAI_ACCOUNT_CHANGE_MAX_ROWS: usize = 100;

// ---- Public types ----

/// What an operator says of the privilege of an account.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DaiOperatorPrivilege {
    /// Nothing: the groups of the account decide.
    #[default]
    NotSet,
    /// The account is privileged, whatever its groups are.
    Privileged,
    /// The account is not privileged, whatever its groups are.
    NotPrivileged,
}

impl DaiOperatorPrivilege {
    /// Returns the value as an account row holds it.
    pub(super) fn stored(self) -> Option<bool> {
        match self {
            Self::NotSet => None,
            Self::Privileged => Some(true),
            Self::NotPrivileged => Some(false),
        }
    }
}

impl From<Option<bool>> for DaiOperatorPrivilege {
    fn from(stored: Option<bool>) -> Self {
        match stored {
            None => Self::NotSet,
            Some(true) => Self::Privileged,
            Some(false) => Self::NotPrivileged,
        }
    }
}

/// A privileged group of a directory domain.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct DaiPrivilegedGroup {
    /// The SID of the domain.
    pub domain: String,
    /// The SID of the group.
    pub group: String,
}

/// The privilege of an account at one time.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DaiAccountPrivilege {
    /// The effective privilege: the operator value if set, else whether there is any
    /// group.
    pub privileged: bool,
    /// The operator value.
    pub operator: DaiOperatorPrivilege,
    /// The privileged groups the account is a member of, ordered by domain and group.
    pub groups: Vec<DaiPrivilegedGroup>,
}

/// What made a change of an account.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DaiAccountChangeOrigin {
    /// A group table, or a record of the log of a domain controller.
    Observation,
    /// An operator: an edit of the account, a denial of a domain controller, or a
    /// save of the settings.
    Operator,
    /// A `NetBIOS` realm mapping.
    Mapping,
}

/// What changed of an account.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DaiAccountChangeKind {
    /// The groups or the operator value.
    Privilege {
        before: DaiAccountPrivilege,
        after: DaiAccountPrivilege,
    },
    /// The kind.
    Kind {
        before: DaiAccountKind,
        after: DaiAccountKind,
    },
    /// The account of the directory has another name now, which is another account
    /// here. Both have this change.
    RenamedInDirectory {
        /// The other of the two accounts, as it was called then: a merge does not
        /// change it.
        other: Uuid,
        /// Whether the account that has the change is the one of the new name.
        is_new_name: bool,
    },
    /// A `NetBIOS` realm mapping changed the canonical name.
    RenamedByMapping { before: String, after: String },
    /// Another account was merged into this one.
    Merged {
        /// The account merged away.
        account: Uuid,
        /// Its canonical name.
        name: String,
        /// Its operator value, if this account had one of its own, which stayed.
        discarded: Option<DaiOperatorPrivilege>,
    },
}

/// The place of a change in the history of an account: a cursor, ordered by time
/// descending, then sequence number descending, then account ascending.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct DaiAccountChangeKey {
    /// When the change was made here, in nanoseconds since the UNIX epoch.
    pub time: i64,
    /// Tells the changes of one account at one time apart, in their order.
    pub number: u32,
    /// The account the change was recorded under, which may have been merged into
    /// another one since.
    pub account: Uuid,
}

impl Ord for DaiAccountChangeKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (other.time, other.number, self.account).cmp(&(self.time, self.number, other.account))
    }
}

impl PartialOrd for DaiAccountChangeKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// A change of an account.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiAccountChange {
    /// When it was made and the account it was recorded under.
    pub key: DaiAccountChangeKey,
    /// What made it.
    pub origin: DaiAccountChangeOrigin,
    /// For [`Observation`](DaiAccountChangeOrigin::Observation) the time of the event,
    /// the table or the record, the latest one of several; `None` for any other.
    pub observed_at: Option<i64>,
    /// What changed.
    pub change: DaiAccountChangeKind,
}

// ---- Rows ----

/// That the account with the SID `member` is in a privileged group of a domain.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub(super) struct Membership {
    /// The SID of the domain.
    pub(super) domain: String,
    /// The SID of the group.
    pub(super) group: String,
    /// The SID of the member.
    pub(super) member: String,
}

/// The place of an entry among those of its account.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct ChangeStamp {
    time: i64,
    number: u32,
}

impl ChangeStamp {
    /// Returns the place of an entry made at `now` after the one at `last`: at `now`,
    /// or right after `last` if that is not earlier.
    fn after(last: Option<Self>, now: i64) -> Result<Self> {
        match last {
            Some(last) if last.time >= now => Ok(Self {
                time: last.time,
                number: last
                    .number
                    .checked_add(1)
                    .context("a DAI account has no number left for a change")?,
            }),
            _ => Ok(Self {
                time: now,
                number: 0,
            }),
        }
    }
}

/// The two parts that decide whether an account is privileged.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Privilege {
    pub(super) operator: Option<bool>,
    /// The groups as (domain SID, group SID), however many SIDs of the account give
    /// each.
    pub(super) groups: BTreeSet<(String, String)>,
}

impl Privilege {
    pub(super) fn of(row: &AccountRow) -> Self {
        Self {
            operator: row.operator_privilege,
            groups: row
                .memberships
                .iter()
                .map(|of| (of.domain.clone(), of.group.clone()))
                .collect(),
        }
    }
}

impl From<Privilege> for DaiAccountPrivilege {
    fn from(stored: Privilege) -> Self {
        Self {
            privileged: stored.operator.unwrap_or(!stored.groups.is_empty()),
            operator: stored.operator.into(),
            groups: stored
                .groups
                .into_iter()
                .map(|(domain, group)| DaiPrivilegedGroup { domain, group })
                .collect(),
        }
    }
}

/// The stored origin of an entry.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) enum ChangeOrigin {
    Observation,
    Operator,
    Mapping,
}

/// The stored change of an entry.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) enum AccountChange {
    Privilege {
        before: Privilege,
        after: Privilege,
    },
    Kind {
        before: AccountKind,
        after: AccountKind,
    },
    RenamedInDirectory {
        other: Uuid,
        is_new_name: bool,
    },
    RenamedByMapping {
        before: String,
        after: String,
    },
    Merged {
        account: Uuid,
        name: String,
        discarded: Option<bool>,
    },
}

/// The stored value of a `dai account changes` row.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct AccountChangeRow {
    pub(super) origin: ChangeOrigin,
    pub(super) observed_at: Option<i64>,
    pub(super) change: AccountChange,
}

impl AccountChangeRow {
    fn into_public(self, key: DaiAccountChangeKey) -> DaiAccountChange {
        DaiAccountChange {
            key,
            origin: match self.origin {
                ChangeOrigin::Observation => DaiAccountChangeOrigin::Observation,
                ChangeOrigin::Operator => DaiAccountChangeOrigin::Operator,
                ChangeOrigin::Mapping => DaiAccountChangeOrigin::Mapping,
            },
            observed_at: self.observed_at,
            change: match self.change {
                AccountChange::Privilege { before, after } => DaiAccountChangeKind::Privilege {
                    before: before.into(),
                    after: after.into(),
                },
                AccountChange::Kind { before, after } => DaiAccountChangeKind::Kind {
                    before: before.into(),
                    after: after.into(),
                },
                AccountChange::RenamedInDirectory { other, is_new_name } => {
                    DaiAccountChangeKind::RenamedInDirectory { other, is_new_name }
                }
                AccountChange::RenamedByMapping { before, after } => {
                    DaiAccountChangeKind::RenamedByMapping { before, after }
                }
                AccountChange::Merged {
                    account,
                    name,
                    discarded,
                } => DaiAccountChangeKind::Merged {
                    account,
                    name,
                    discarded: discarded.map(|value| Some(value).into()),
                },
            },
        }
    }
}

// ---- Keys ----

fn account_change_key(customer: u32, account: Uuid, stamp: ChangeStamp) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .uuid(account)
        .i64(stamp.time)
        .u32(stamp.number)
        .finish()
}

/// Decodes a `dai account changes` key into its customer and the place of the entry.
pub(super) fn decode_account_change_key(key: &[u8]) -> Result<(u32, DaiAccountChangeKey)> {
    let mut reader = KeyReader::new(key);
    let customer = reader.u32()?;
    let account = reader.uuid()?;
    let time = reader.i64()?;
    let number = reader.u32()?;
    reader.finish()?;
    Ok((
        customer,
        DaiAccountChangeKey {
            time,
            number,
            account,
        },
    ))
}

// ---- Collecting ----

/// The privilege of an account before a transaction changed it.
struct Pending {
    before: Privilege,
    /// The revision of the account then.
    revision: u64,
    /// The latest time of what changed the account.
    observed_at: Option<i64>,
}

/// The changes of accounts within one transaction, all of one origin.
///
/// [`finish`](Self::finish) must be called before the transaction commits.
pub(super) struct AccountEdits {
    customer: u32,
    now: i64,
    origin: ChangeOrigin,
    pending: BTreeMap<Uuid, Pending>,
}

impl AccountEdits {
    /// Returns an empty collection of changes that are made at `now`.
    pub(super) fn new(customer: u32, now: i64, origin: ChangeOrigin) -> Self {
        Self {
            customer,
            now,
            origin,
            pending: BTreeMap::new(),
        }
    }

    /// Notes that something seen at `observed_at` is about to change the privilege of
    /// `account`, whose row is `row`.
    pub(super) fn note(&mut self, account: Uuid, row: &AccountRow, observed_at: Option<i64>) {
        let pending = self.pending.entry(account).or_insert_with(|| Pending {
            before: Privilege::of(row),
            revision: row.revision,
            observed_at: None,
        });
        pending.observed_at = pending.observed_at.max(observed_at);
    }

    /// Changes, within `txn`, the memberships of `account` as `change` says, because
    /// of something seen at `observed_at`. An account that does not exist is left.
    pub(super) fn change_memberships(
        &mut self,
        dai: &Dai<'_>,
        txn: &Txn<'_>,
        account: Uuid,
        observed_at: Option<i64>,
        change: impl FnOnce(&mut BTreeSet<Membership>),
    ) -> Result<()> {
        let key = account_key(self.customer, account);
        let Some(mut row) = Dai::get_row::<AccountRow>(txn, &dai.accounts, &key)? else {
            return Ok(());
        };
        let mut memberships = row.memberships.clone();
        change(&mut memberships);
        if memberships == row.memberships {
            return Ok(());
        }
        self.note(account, &row, observed_at);
        row.memberships = memberships;
        Dai::put_row(txn, &dai.accounts, &key, &row)
    }

    /// Writes, within `txn`, the entry `change` of `account`, seen at `observed_at`,
    /// with its place in `row`, the row of the account, which the caller has read for
    /// update and writes.
    pub(super) fn append(
        &self,
        dai: &Dai<'_>,
        txn: &Txn<'_>,
        (account, row): (Uuid, &mut AccountRow),
        change: AccountChange,
        observed_at: Option<i64>,
    ) -> Result<()> {
        let stamp = ChangeStamp::after(row.last_change, self.now)?;
        row.last_change = Some(stamp);
        let key = account_change_key(self.customer, account, stamp);
        let entry = AccountChangeRow {
            origin: self.origin,
            observed_at,
            change,
        };
        Dai::put_row(txn, &dai.account_changes, &key, &entry)
    }

    /// Writes, within `txn`, one entry for each account whose privilege is not what it
    /// was before the transaction, and raises its revision unless the transaction did.
    pub(super) fn finish(self, dai: &Dai<'_>, txn: &Txn<'_>) -> Result<()> {
        for (&account, pending) in &self.pending {
            let key = account_key(self.customer, account);
            let Some(mut row) = Dai::get_row::<AccountRow>(txn, &dai.accounts, &key)? else {
                continue;
            };
            let after = Privilege::of(&row);
            if after == pending.before {
                continue;
            }
            if row.revision == pending.revision {
                row.revision = row.revision.wrapping_add(1);
            }
            let change = AccountChange::Privilege {
                before: pending.before.clone(),
                after,
            };
            self.append(dai, txn, (account, &mut row), change, pending.observed_at)?;
            Dai::put_row(txn, &dai.accounts, &key, &row)?;
        }
        Ok(())
    }
}

impl Dai<'_> {
    /// Returns the page `request` selects of the changes of the account `id` names, as
    /// [`Store::dai_account_changes`](crate::Store::dai_account_changes) describes.
    pub(crate) fn account_changes_of(
        &self,
        customer: u32,
        id: Uuid,
        request: &DaiPageRequest<DaiAccountChangeKey>,
    ) -> Result<Option<DaiPage<DaiAccountChange>>> {
        let snapshot = self.db.snapshot();
        let Some(account) = self.current_account_in(&snapshot, customer, id)? else {
            return Ok(None);
        };
        let aliases = self.aliases_of(&snapshot, customer, account)?;
        let mut changes = Vec::new();
        for id in aliases.into_iter().chain([account]) {
            for (key, value) in
                Self::scan(&self.account_changes, &snapshot, &account_key(customer, id))?
            {
                let (_, key) = decode_account_change_key(&key)?;
                let row: AccountChangeRow = super::super::deserialize(&value)?;
                changes.push((key, row.into_public(key)));
            }
        }
        changes.sort_unstable_by_key(|(key, _)| *key);
        let request = DaiPageRequest {
            limit: request.limit.min(DAI_ACCOUNT_CHANGE_MAX_ROWS),
            ..request.clone()
        };
        Ok(Some(page(changes, &request)))
    }

    /// Deletes, within `txn`, the changes of `account`, whose row the caller has read
    /// for update and deletes.
    pub(super) fn delete_account_changes(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        account: Uuid,
    ) -> Result<()> {
        let prefix = account_key(customer, account);
        let keys = txn
            .iter_rows(&self.account_changes, within(&prefix), IteratorMode::Start)
            .map(|entry| entry.map(|(key, _)| key))
            .collect::<Result<Vec<_>, _>>()
            .context("cannot read DAI account changes")?;
        for key in keys {
            Self::delete_row(txn, &self.account_changes, &key)?;
        }
        Ok(())
    }

    /// Deletes the changes made before their customer's history in `starts`.
    pub(super) fn expire_account_changes(&self, starts: &HistoryStarts) -> Result<()> {
        self.delete_where(&self.account_changes, |key, _| {
            let (customer, change) = decode_account_change_key(key)?;
            Ok(change.time < starts.of(customer))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_place_follows_the_last_one_whatever_now_is() {
        let stamp = |time, number| ChangeStamp { time, number };
        for (last, now, next) in [
            (None, 5, stamp(5, 0)),
            (Some(stamp(4, 7)), 5, stamp(5, 0)),
            (Some(stamp(5, 7)), 5, stamp(5, 8)),
            (Some(stamp(6, 0)), 5, stamp(6, 1)),
        ] {
            assert_eq!(ChangeStamp::after(last, now).unwrap(), next);
        }
        assert!(ChangeStamp::after(Some(stamp(5, u32::MAX)), 5).is_err());
    }

    #[test]
    fn changes_are_ordered_newest_first_and_their_keys_round_trip() {
        let key = |time, number, account| DaiAccountChangeKey {
            time,
            number,
            account: Uuid::from_u128(account),
        };
        let ordered = [
            key(9, 0, 5),
            key(8, 2, 1),
            key(8, 1, 1),
            key(8, 1, 2),
            key(-1, 0, 1),
        ];
        assert!(ordered.is_sorted());
        for key in ordered {
            let stamp = ChangeStamp {
                time: key.time,
                number: key.number,
            };
            let stored = account_change_key(4, key.account, stamp);
            assert_eq!(decode_account_change_key(&stored).unwrap(), (4, key));
        }
    }

    #[test]
    fn the_operator_value_comes_before_the_groups() {
        let groups = BTreeSet::from([("d".to_string(), "g".to_string())]);
        for (operator, groups, privileged) in [
            (None, BTreeSet::new(), false),
            (None, groups.clone(), true),
            (Some(true), BTreeSet::new(), true),
            (Some(false), groups, false),
        ] {
            let public = DaiAccountPrivilege::from(Privilege { operator, groups });
            assert_eq!(public.privileged, privileged);
            assert_eq!(public.operator.stored(), operator);
        }
    }
}
