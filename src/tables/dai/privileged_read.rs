//! Reads of the privileged groups: those of an account, and the domains of a customer
//! with the numbers of their members.
//!
//! No error message here holds a SID.

use std::{
    cell::OnceCell,
    collections::{BTreeMap, BTreeSet},
};

use anyhow::Result;

use super::{
    Dai, DaiRead,
    account::{AccountRow, name_key},
    account_change::Membership,
    account_sid::AccountSid,
    domain_controller::{DOMAIN_SID_START, DomainRow},
    privileged_member::{DcGroupTables, MemberRow, privileged_groups},
};

/// What the SIDs of the groups built into every Windows host start with.
const BUILTIN_SID_START: &str = "S-1-5-32-";
/// The other SIDs that every domain uses for a group: Everyone, Enterprise Domain
/// Controllers and Authenticated Users.
const WELL_KNOWN_GROUPS: [&str; 3] = ["S-1-1-0", "S-1-5-9", "S-1-5-11"];

// ---- Public types ----

/// A privileged group an account is a current member of. Times are in nanoseconds
/// since the UNIX epoch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiAccountGroup {
    /// The SID of the domain.
    pub domain: String,
    /// The SID of the group.
    pub group: String,
    /// The name a group table of a domain controller of the domain gives the group, that
    /// of the one confirmed last; `None` if none gives one.
    pub name: Option<String>,
    /// When the account was added; `None` if it was a member before the domain was
    /// first seen.
    pub added: Option<i64>,
    /// When it was first seen as a member, which stands for `added` where that is
    /// `None`.
    pub first_seen: i64,
    /// When a group table that has the member was last confirmed, of the present and
    /// past domain controllers of the domain that are not denied; `None` if none has it.
    pub last_confirmed: Option<i64>,
}

/// A directory domain whose privileged groups are known.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiPrivilegedDomain {
    /// The SID of the domain.
    pub sid: String,
    /// Its DNS name, in upper case; `None` if it is not known.
    pub name: Option<String>,
    /// The time of the first recent group table of the domain since `HostState` and
    /// device identification were last turned on, in nanoseconds since the UNIX epoch;
    /// `None` before one is there.
    pub baseline: Option<i64>,
    /// The number of current members of its privileged groups, each counted once, but
    /// none of the privileged groups themselves.
    pub members: usize,
    /// How many of `members` are known to be groups, whose own members are not told.
    pub group_members: usize,
}

/// Returns whether every domain uses the SID `sid` for a group.
fn is_well_known_group(sid: &str) -> bool {
    if sid.starts_with(BUILTIN_SID_START) || WELL_KNOWN_GROUPS.contains(&sid) {
        return true;
    }
    sid.starts_with(DOMAIN_SID_START)
        && sid
            .rsplit_once('-')
            .and_then(|(_, last)| last.parse().ok())
            .is_some_and(|last: u32| {
                matches!(last, 498 | 512..=522 | 525 | 526 | 527 | 553 | 571 | 572)
            })
}

/// Returns whether the member `sid` is a group, given the SIDs `known` of the groups in
/// the tables of domain controllers: it is that of a group, and leads to no account.
pub(super) fn is_group_member(
    dai: &Dai<'_>,
    reader: &(impl DaiRead + ?Sized),
    customer: u32,
    sid: &str,
    known: &BTreeSet<&str>,
) -> Result<bool> {
    if !is_well_known_group(sid) && !known.contains(sid) {
        return Ok(false);
    }
    let account: Option<AccountSid> =
        Dai::value_in(reader, &dai.account_sids, &name_key(customer, sid))?;
    Ok(account.is_none())
}

/// The groups of the accounts one read returns. It reads the group tables of the domain
/// controllers once, and only if an account is in a group.
pub(super) struct GroupReads<'r, R: ?Sized> {
    dai: &'r Dai<'r>,
    reader: &'r R,
    customer: u32,
    tables: OnceCell<DcGroupTables>,
}

impl<'r, R: DaiRead + ?Sized> GroupReads<'r, R> {
    pub(super) fn new(dai: &'r Dai<'r>, reader: &'r R, customer: u32) -> Self {
        Self {
            dai,
            reader,
            customer,
            tables: OnceCell::new(),
        }
    }

    fn tables(&self) -> Result<&DcGroupTables> {
        if let Some(tables) = self.tables.get() {
            return Ok(tables);
        }
        let tables = self.dai.dc_group_tables(self.reader, self.customer)?;
        Ok(self.tables.get_or_init(|| tables))
    }

    /// Returns the privileged groups of the account of the row `row`, by domain and
    /// group. A group that several SIDs of the account are in has the times of the one
    /// that has been in it for longest.
    pub(super) fn of(&self, row: &AccountRow) -> Result<Vec<DaiAccountGroup>> {
        let mut groups: BTreeMap<(&str, &str), (MemberRow, Option<i64>)> = BTreeMap::new();
        for of in &row.memberships {
            let Some(member) = self.dai.member_seen_by(self.reader, self.customer, of)? else {
                continue;
            };
            let confirmed = self.tables()?.last_confirmed(of);
            groups
                .entry((&of.domain, &of.group))
                .and_modify(|(first, last)| {
                    if member.since() < first.since() {
                        first.clone_from(&member);
                    }
                    *last = confirmed.max(*last);
                })
                .or_insert((member, confirmed));
        }
        groups
            .into_iter()
            .map(|((domain, group), (member, last_confirmed))| {
                Ok(DaiAccountGroup {
                    domain: domain.to_string(),
                    group: group.to_string(),
                    name: self.tables()?.group_name(domain, group).map(str::to_string),
                    added: member.added,
                    first_seen: member.first_seen,
                    last_confirmed,
                })
            })
            .collect()
    }
}

impl Dai<'_> {
    /// Returns the domains whose privileged groups are known, as
    /// [`Store::dai_privileged_domains`](crate::Store::dai_privileged_domains)
    /// describes.
    pub(crate) fn privileged_domains(&self, customer: u32) -> Result<Vec<DaiPrivilegedDomain>> {
        let snapshot = self.db.snapshot();
        let baselines = self.baselines_in(&snapshot, customer)?;
        let mut members: BTreeMap<String, BTreeSet<String>> = baselines
            .keys()
            .map(|domain| (domain.clone(), BTreeSet::new()))
            .collect();
        for (Membership { domain, member, .. }, row) in
            self.privileged_members_in(&snapshot, customer)?
        {
            let is_counted = row.is_current() && !privileged_groups(&domain).contains(&member);
            let of_domain = members.entry(domain).or_default();
            if is_counted {
                of_domain.insert(member);
            }
        }
        if members.is_empty() {
            return Ok(Vec::new());
        }
        let tables = self.dc_group_tables(&snapshot, customer)?;
        let known = tables.group_sids();
        members
            .into_iter()
            .map(|(sid, members)| {
                let mut group_members = 0;
                for member in &members {
                    if is_group_member(self, &snapshot, customer, member, &known)? {
                        group_members += 1;
                    }
                }
                let row: Option<DomainRow> =
                    Self::value_in(&snapshot, &self.domains, &name_key(customer, &sid))?;
                Ok(DaiPrivilegedDomain {
                    name: row.map(|row| row.name),
                    baseline: baselines.get(&sid).copied(),
                    members: members.len(),
                    group_members,
                    sid,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn well_known_groups_are_told_by_their_sid() {
        for (sid, is_group) in [
            ("S-1-5-32-544", true),
            ("S-1-5-32-1", true),
            ("S-1-1-0", true),
            ("S-1-5-9", true),
            ("S-1-5-11", true),
            ("S-1-5-18", false),
            ("S-1-5-21-1-2-3-498", true),
            ("S-1-5-21-1-2-3-500", false),
            ("S-1-5-21-1-2-3-511", false),
            ("S-1-5-21-1-2-3-512", true),
            ("S-1-5-21-1-2-3-522", true),
            ("S-1-5-21-1-2-3-523", false),
            ("S-1-5-21-1-2-3-524", false),
            ("S-1-5-21-1-2-3-525", true),
            ("S-1-5-21-1-2-3-527", true),
            ("S-1-5-21-1-2-3-553", true),
            ("S-1-5-21-1-2-3-571", true),
            ("S-1-5-21-1-2-3-572", true),
            ("S-1-5-21-1-2-3-1104", false),
            ("S-1-12-1-2-3-512", false),
            ("", false),
        ] {
            assert_eq!(is_well_known_group(sid), is_group, "{sid}");
        }
    }
}
