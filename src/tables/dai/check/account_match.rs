//! The matches of `privileged_group_added`: the members that were added to a
//! privileged group of a directory domain within the last days (`dai check account
//! matches`).
//!
//! No device matches this check, so its matches have a table, a part of the evaluation
//! and a read of their own. A row is keyed by (customer, check, domain SID, group SID,
//! member SID), so a member added to two groups has two rows, which come and go apart.
//! Settings, baselines and the state of the check are those of the parent module.
//!
//! A row of `dai privileged members` (see `privileged_member`) matches while it is
//! current and its time of addition is recent. If that time is later than the one of
//! the stored match, the member was removed and added again, whether or not an
//! evaluation saw it gone: the match starts anew. Any other difference is written
//! without a change in the feed.
//!
//! # Concurrency
//!
//! The snapshot of an evaluation only tells which members to look at. The transaction
//! that writes a match decides it from the row of the member and the key of its SID in
//! `dai account sids`, both read for update also without a row: whoever changes the
//! member, gives its SID another account or merges the account writes one of the two.
//!
//! In the other direction, a merge of accounts and the expiry of one read the rows of
//! the accounts for update before they scan the matches, which is not tracked. So a
//! transaction that writes a match also writes the row of its account, as it is. No
//! match names an account that does not exist.
//!
//! No error message here holds a SID or a name.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, HashMap},
};

use anyhow::Result;
use review_protocol::types::HostAccountName;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[cfg(test)]
use super::{CheckPoint, run_check_hook};
use super::{DEVICES_PER_TRANSACTION, Run, StateRow, Step, check_key};
use crate::tables::dai::{
    Dai, DaiDeviceCheck, DaiFeedAccount, DaiPage, DaiPageRequest, DaiRead, KeyReader, KeyWriter,
    Snapshot, Txn, account::name_key, account_change::Membership, account_sid::AccountSid,
    change_feed::FeedChange, cursor::DAY, customer_key, device_read::page, hash::member_hash,
    privileged_member::MemberRow, privileged_read::is_group_member,
};

/// The check whose matches this module holds.
const CHECK: DaiDeviceCheck = DaiDeviceCheck::PrivilegedGroupAdded;

/// The place of a match in the list of the matches of
/// [`DaiDeviceCheck::PrivilegedGroupAdded`]: that of the latest first match time first,
/// then by domain, group and the hash of the member.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiAccountMatchKey {
    pub first_matched_at: i64,
    /// The SID of the domain.
    pub domain: String,
    /// The SID of the group.
    pub group: String,
    /// A hash of the SID of the member.
    pub member_hash: [u8; 16],
}

/// A member of a privileged group that matches
/// [`DaiDeviceCheck::PrivilegedGroupAdded`]. Times are in nanoseconds since the UNIX
/// epoch.
///
/// It never holds the SID of the member, also if its account is not known.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiAccountMatch {
    /// Its place in the list, which also has the first match time, the domain and the
    /// group.
    pub key: DaiAccountMatchKey,
    /// The account as [`Store::dai_change_feed`](crate::Store::dai_change_feed) gives
    /// it; `None` if it is not known.
    pub account: Option<DaiFeedAccount>,
    /// The name a group table of a domain controller gives the group, that of the one
    /// confirmed last; `None` if none gives one.
    pub group_name: Option<String>,
    /// When the member was added.
    pub added: i64,
    /// Who added it, as the event tells; `None` if none did. Its `sid` is left out if
    /// it is that of the member.
    pub actor: Option<HostAccountName>,
    /// Whether the member is known to be a group, whose own members are not told.
    pub is_group: bool,
}

/// The stored value of a `dai check account matches` row.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(in crate::tables::dai) struct AccountMatchRow {
    pub(in crate::tables::dai) first_matched_at: i64,
    /// The time of addition of the member.
    pub(in crate::tables::dai) added: i64,
    /// Who added it, as the row of the member has it.
    pub(in crate::tables::dai) actor: Option<HostAccountName>,
    /// The account that `dai account sids` has for the SID of the member.
    pub(in crate::tables::dai) account: Option<Uuid>,
}

/// Returns the match at `now` of the member of the row `member`, whose SID leads to
/// `account` and whose stored match is `stored`, or `None` if it does not match: it is
/// no current member, or was not added at or after `from`.
fn next_match(
    member: Option<&MemberRow>,
    account: Option<Uuid>,
    stored: Option<&AccountMatchRow>,
    (from, now): (i64, i64),
) -> Option<AccountMatchRow> {
    let member = member.filter(|member| member.is_current())?;
    let added = member.added.filter(|added| *added >= from)?;
    Some(AccountMatchRow {
        first_matched_at: stored
            .filter(|stored| !is_added_again(stored, added))
            .map_or(now, |stored| stored.first_matched_at),
        added,
        actor: member.actor.clone(),
        account,
    })
}

/// Returns whether a member that was added at `added` has been removed since its match
/// `stored` was written.
fn is_added_again(stored: &AccountMatchRow, added: i64) -> bool {
    added > stored.added
}

pub(in crate::tables::dai) fn account_match_key(customer: u32, of: &Membership) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .byte(CHECK.number())
        .str(&of.domain)
        .str(&of.group)
        .str(&of.member)
        .finish()
}

/// Decodes the key of a `dai check account matches` row into its member.
fn decode_account_match_key(key: &[u8]) -> Result<Membership> {
    let mut reader = KeyReader::new(key);
    reader.u32()?;
    reader.byte()?;
    let of = Membership {
        domain: reader.str()?,
        group: reader.str()?,
        member: reader.str()?,
    };
    reader.finish()?;
    Ok(of)
}

impl Run {
    /// Returns the earliest time of addition that matches.
    fn added_from(&self) -> i64 {
        let days = self.settings.checks.privileged_group_added.days;
        self.now.saturating_sub(i64::from(days) * DAY)
    }
}

impl Dai<'_> {
    // ---- Evaluation ----

    /// Evaluates the check, which is on and has a source: writes the matches that
    /// differ from what `snapshot` tells of the members, then the state.
    pub(super) fn evaluate_members(&self, run: &Run, snapshot: &Snapshot<'_>) -> Result<Step> {
        let customer = run.customer;
        let state: Option<StateRow> =
            Self::value_in(snapshot, &self.check_state, &check_key(customer, CHECK))?;
        let baseline = run.is_baseline(CHECK, state.as_ref());
        // The marks this evaluation makes up for if it is a baseline.
        let seen = state.unwrap_or_default().unfinished;

        let times = (run.added_from(), run.now);
        let mut stored = self.account_matches_in(snapshot, customer)?;
        let mut pending = Vec::new();
        for (of, member) in self.privileged_members_in(snapshot, customer)? {
            let stored = stored.remove(&of);
            let mut next = next_match(Some(&member), None, stored.as_ref(), times);
            if let Some(next) = &mut next {
                let key = name_key(customer, &of.member);
                let sid: Option<AccountSid> = Self::value_in(snapshot, &self.account_sids, &key)?;
                next.account = sid.map(|sid| sid.account);
            }
            if next != stored {
                pending.push(of);
            }
        }
        // Those of members of which no row is left.
        pending.extend(stored.into_keys());

        for members in pending.chunks(DEVICES_PER_TRANSACTION) {
            let step = self.write_account_matches(run, baseline, members)?;
            if step != Step::Continue {
                return Ok(step);
            }
            #[cfg(test)]
            run_check_hook(CheckPoint::Written, self.db)?;
        }
        self.finish_check(run, CHECK, baseline, &seen, &BTreeMap::new())
    }

    /// Writes, in one transaction, the matches of `members`, each decided from what the
    /// transaction reads.
    ///
    /// Each new match is appended to the change feed unless the evaluation is a
    /// `baseline`, which counts the transaction in its mark instead.
    fn write_account_matches(
        &self,
        run: &Run,
        baseline: bool,
        members: &[Membership],
    ) -> Result<Step> {
        let customer = run.customer;
        self.write_if(|txn| {
            let (step, mut state) = self.step_of_check(txn, run, CHECK, baseline)?;
            if step != Step::Continue {
                return Ok((step, false));
            }
            let mut added = Vec::new();
            for of in members {
                let key = account_match_key(customer, of);
                let stored: Option<AccountMatchRow> =
                    Self::get_row(txn, &self.check_account_matches, &key)?;
                let member = self.member_in(txn, customer, of)?;
                let account = self
                    .account_of_sid(txn, customer, &of.member)?
                    .map(|sid| sid.account);
                let times = (run.added_from(), run.now);
                let next = next_match(member.as_ref(), account, stored.as_ref(), times);
                if next == stored {
                    continue;
                }
                let Some(next) = next else {
                    Self::delete_row(txn, &self.check_account_matches, &key)?;
                    continue;
                };
                if let Some(account) = next.account {
                    self.touch_account(txn, customer, account)?;
                }
                Self::put_row(txn, &self.check_account_matches, &key, &next)?;
                if stored.is_none_or(|stored| is_added_again(&stored, next.added)) {
                    added.push(FeedChange::AccountCheckMatched {
                        check: CHECK,
                        group: of.group.clone(),
                        account: next.account,
                    });
                }
            }
            if baseline {
                let written = state.unfinished.entry(run.id).or_default();
                *written = written.wrapping_add(1);
                Self::put_row(txn, &self.check_state, &check_key(customer, CHECK), &state)?;
            } else {
                self.append_changes(txn, customer, run.now, run.now, added)?;
            }
            #[cfg(test)]
            run_check_hook(CheckPoint::Committing, self.db)?;
            Ok((Step::Continue, true))
        })
    }

    /// Returns the number of distinct members that match, as `txn` sees them.
    pub(super) fn count_matching_members(&self, txn: &Txn<'_>, customer: u32) -> Result<usize> {
        let matches = self.account_matches_in(txn, customer)?;
        let members: BTreeSet<&str> = matches.keys().map(|of| of.member.as_str()).collect();
        Ok(members.len())
    }

    // ---- Accounts ----

    /// Has, within `txn`, the matches that name an account `merged` maps name the account
    /// it was merged into. The caller has read the rows of the accounts merged away for
    /// update.
    pub(in crate::tables::dai) fn repoint_account_matches(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        merged: &HashMap<Uuid, Uuid>,
    ) -> Result<()> {
        for (of, row) in self.account_matches_in(txn, customer)? {
            if row
                .account
                .is_none_or(|account| !merged.contains_key(&account))
            {
                continue;
            }
            let key = account_match_key(customer, &of);
            let Some(mut row) =
                Self::get_row::<AccountMatchRow>(txn, &self.check_account_matches, &key)?
            else {
                // An evaluation deleted it since the scan.
                continue;
            };
            if let Some(survivor) = row.account.and_then(|account| merged.get(&account)) {
                row.account = Some(*survivor);
                Self::put_row(txn, &self.check_account_matches, &key, &row)?;
            }
        }
        Ok(())
    }

    /// Returns the accounts the customer's matches name, as `txn` sees them.
    pub(in crate::tables::dai) fn matching_accounts_in(
        &self,
        txn: &Txn<'_>,
        customer: u32,
    ) -> Result<BTreeSet<Uuid>> {
        Ok(self
            .account_matches_in(txn, customer)?
            .into_values()
            .filter_map(|row| row.account)
            .collect())
    }

    // ---- Reads ----

    /// Returns the stored matches, whether or not the check is on, as `reader` sees
    /// them.
    pub(in crate::tables::dai) fn account_matches_in(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
    ) -> Result<BTreeMap<Membership, AccountMatchRow>> {
        Self::scan(&self.check_account_matches, reader, &customer_key(customer))?
            .into_iter()
            .map(|(key, value)| {
                Ok((
                    decode_account_match_key(&key)?,
                    crate::tables::deserialize(&value)?,
                ))
            })
            .collect()
    }

    /// Returns the page `request` selects of the matches, as
    /// [`Store::dai_account_check_matches`](crate::Store::dai_account_check_matches)
    /// describes.
    pub(crate) fn account_match_list(
        &self,
        customer: u32,
        request: &DaiPageRequest<DaiAccountMatchKey>,
    ) -> Result<DaiPage<DaiAccountMatch>> {
        let snapshot = self.db.snapshot();
        let order = |key: &DaiAccountMatchKey| {
            (
                Reverse(key.first_matched_at),
                key.domain.clone(),
                key.group.clone(),
                key.member_hash,
            )
        };
        let mut rows = Vec::new();
        if self
            .check_settings_in(&snapshot, customer)?
            .checks
            .is_enabled(CHECK)
        {
            for (of, row) in self.account_matches_in(&snapshot, customer)? {
                let key = DaiAccountMatchKey {
                    first_matched_at: row.first_matched_at,
                    member_hash: member_hash(&of.member)?,
                    domain: of.domain,
                    group: of.group,
                };
                rows.push((order(&key), (key, of.member, row)));
            }
            rows.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
        }
        let selected = page(
            rows,
            &DaiPageRequest {
                from: request.from.as_ref().map(order),
                direction: request.direction,
                limit: request.limit,
            },
        );
        let mut listed = Vec::with_capacity(selected.rows.len());
        if !selected.rows.is_empty() {
            let tables = self.dc_group_tables(&snapshot, customer)?;
            let known = tables.group_sids();
            for (key, member, row) in selected.rows {
                let mut actor = row.actor;
                if let Some(actor) = &mut actor {
                    actor.sid.take_if(|sid| sid.eq_ignore_ascii_case(&member));
                }
                listed.push(DaiAccountMatch {
                    account: row
                        .account
                        .map(|account| self.feed_account(&snapshot, customer, account))
                        .transpose()?,
                    group_name: tables
                        .group_name(&key.domain, &key.group)
                        .map(str::to_string),
                    added: row.added,
                    actor,
                    is_group: is_group_member(self, &snapshot, customer, &member, &known)?,
                    key,
                });
            }
        }
        Ok(DaiPage {
            rows: listed,
            has_more: selected.has_more,
            total: selected.total,
        })
    }
}
