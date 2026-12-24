//! The members of the privileged groups of the directory domains, as the group tables
//! and the logs of confirmed domain controllers (DCs) tell them, and the accounts that
//! are privileged because of them.
//!
//! The privileged groups of a domain ([`privileged_groups`]) are three groups of its
//! own and two of its DCs. Two tables hold what is known of them:
//!
//! - `dai privileged members`, keyed by (customer, domain SID, group SID, member SID):
//!   when a member was first seen, added and removed, and by what ([`MemberRow`]). A
//!   member without a removal is *current*;
//! - `dai privileged baselines`, keyed by (customer, domain SID): the time of the
//!   first recent table of the domain. The members that it brings in were there
//!   before, so they have no time of addition.
//!
//! # Tables
//!
//! [`Dai::evaluate_domains`] goes by the *fresh* tables of the confirmed DCs of a
//! domain (see [`Dai::fresh_dc_tables`]): the complete ones, called recent, and the
//! partial ones. [`evaluate_group`] has the rules. It decides from what is stored, not
//! from what changed, and writes nothing if that is right already.
//!
//! # Events
//!
//! An event of the log of a DC is a [`MemberEvent`]. An addition counts at once. A
//! removal counts only while no recent table tells the members of the group, or forged
//! records could keep a privileged account hidden.
//!
//! # Accounts
//!
//! The row of an account holds the groups it is in, one [`Membership`] for each SID
//! that gives one. They are kept right by both sides: whoever makes a member current
//! or removes it looks up the account of the SID ([`Dai::set_membership`]), and whoever
//! gives a SID an account looks up what the SID is a member of
//! ([`Dai::move_memberships`]).
//!
//! # Concurrency
//!
//! - The scan of the members is not tracked, so of two transactions, one that makes a
//!   SID a member and one that gives it an account, neither might see the other. The
//!   first therefore also writes the key of the SID in `dai account sids`, even without
//!   a row, which the second reads for update before it looks up the members.
//! - The key of a domain in `dai privileged baselines` is its lock, whether or not it
//!   has a row. Whoever decides from the members of the domain, or from which DCs it
//!   has, reads it for update first, and whoever changes either writes it
//!   ([`Dai::touch_domain`]). The key of no domain ([`ANY_DOMAIN`]) is that of all of
//!   them for whoever looks for the domain controllers of any.
//! - The settings are read with the customer's guard, so a settings save conflicts.
//!
//! No error message or log line here holds a SID.

use std::collections::{BTreeMap, BTreeSet, HashMap, hash_map::Entry};

use anyhow::{Context, Result};
use review_protocol::types::{
    DaiHostGroupRow, DaiHostObservationBody, DaiHostTable, DaiHostTableId, DaiObservationKind,
    HostAccountName,
};
use rocksdb::{Direction, IteratorMode};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Dai, DaiRead, DaiSettings, KeyReader, KeyWriter, ROWS_PER_TRANSACTION, Txn,
    account::name_key,
    account_change::{AccountEdits, ChangeOrigin, Membership},
    cursor::DAY,
    customer_key,
    domain_controller::{DOMAIN_SID_START, DomainTable, RECENT_AGE},
    endpoint::{EndpointRow, decode_endpoint_key},
    host::{ObservationRow, after_prefix, within},
    host_state::collects_host_state,
};

/// What the SIDs of the privileged groups of a domain itself end in: Domain Admins,
/// Schema Admins and Enterprise Admins.
const DOMAIN_GROUP_ENDS: [&str; 3] = ["-512", "-518", "-519"];
/// The privileged groups of the domain controllers of any domain: Administrators and
/// Backup Operators.
const CONTROLLER_GROUPS: [&str; 2] = ["S-1-5-32-544", "S-1-5-32-551"];
/// How much later than a removal a table must be confirmed to bring the member back: 3
/// hours, in which another DC may not have heard of the removal.
const LAG: i64 = RECENT_AGE;
/// The time after its removal a member is kept: 30 days.
const REMOVED_AGE: i64 = 30 * DAY;

/// What stands for the SID of a domain in the key that is written when any domain gets
/// another domain controller. It never has a row.
const ANY_DOMAIN: &str = "";

// ---- Groups ----

/// Returns the SIDs of the privileged groups of the domain with the SID `domain`.
pub(super) fn privileged_groups(domain: &str) -> Vec<String> {
    DOMAIN_GROUP_ENDS
        .iter()
        .map(|end| format!("{domain}{end}"))
        .chain(CONTROLLER_GROUPS.map(str::to_string))
        .collect()
}

/// Returns the SID of the domain that `group`, the SID of a group, is a privileged
/// group of by itself, or `None` if it is none.
pub(super) fn domain_of_privileged_group(group: &str) -> Option<&str> {
    DOMAIN_GROUP_ENDS
        .iter()
        .find_map(|end| group.strip_suffix(end))
        .filter(|domain| domain.starts_with(DOMAIN_SID_START))
}

/// Returns whether `group` is the SID of a privileged group of whatever domain.
pub(super) fn is_privileged_group(group: &str) -> bool {
    CONTROLLER_GROUPS.contains(&group) || domain_of_privileged_group(group).is_some()
}

// ---- Rows ----

/// What told of a member.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) enum Teller {
    Event,
    Table,
}

/// The end of a membership.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Removal {
    pub(super) time: i64,
    pub(super) by: Teller,
}

/// The stored value of a `dai privileged members` row.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct MemberRow {
    /// The earliest time an event or a table told of it, that of its removal
    /// included.
    pub(super) first_seen: i64,
    /// When it was added; `None` if it was a member before anything told of the
    /// domain, or was only ever told to be removed.
    pub(super) added: Option<i64>,
    /// Who added it, as the event tells; `None` if none did.
    pub(super) actor: Option<HostAccountName>,
    /// Its removal; `None` while it is current.
    pub(super) removed: Option<Removal>,
    /// What brought it in last; `None` if nothing did, as for a removal alone.
    pub(super) brought_by: Option<Teller>,
}

impl MemberRow {
    /// Returns a current member that a table confirmed at `seen` brings in.
    fn from_table(seen: i64, added: Option<i64>) -> Self {
        Self {
            first_seen: seen,
            added,
            actor: None,
            removed: None,
            brought_by: Some(Teller::Table),
        }
    }

    pub(super) fn is_current(&self) -> bool {
        self.removed.is_none()
    }

    /// Returns when it became a member, or, if that is not known, was first seen.
    pub(super) fn since(&self) -> i64 {
        self.added.unwrap_or(self.first_seen)
    }
}

/// Returns `stored` after `actor` added the member at `time`, or `None` if that
/// changes nothing: something later is stored, or this addition is.
fn with_addition(
    stored: Option<&MemberRow>,
    time: i64,
    actor: &HostAccountName,
) -> Option<MemberRow> {
    let Some(stored) = stored else {
        return Some(MemberRow {
            first_seen: time,
            added: Some(time),
            actor: Some(actor.clone()),
            removed: None,
            brought_by: Some(Teller::Event),
        });
    };
    let is_earlier = stored.added.is_some_and(|added| time < added)
        || stored.removed.is_some_and(|removal| time < removal.time);
    if is_earlier {
        return None;
    }
    // Of two additions at one time the actor stored first stays.
    let actor = match &stored.actor {
        Some(first) if stored.added == Some(time) => first,
        _ => actor,
    };
    let row = MemberRow {
        first_seen: stored.first_seen.min(time),
        added: Some(time),
        actor: Some(actor.clone()),
        removed: None,
        brought_by: Some(Teller::Event),
    };
    (row != *stored).then_some(row)
}

/// Returns `stored` after the member was removed at `time`, or `None` if that changes
/// nothing: an addition at that time or something later is stored.
fn with_removal(stored: Option<&MemberRow>, time: i64) -> Option<MemberRow> {
    let removed = Some(Removal {
        time,
        by: Teller::Event,
    });
    let Some(stored) = stored else {
        // Kept, so that an earlier addition that is applied later has no effect.
        return Some(MemberRow {
            first_seen: time,
            added: None,
            actor: None,
            removed,
            brought_by: None,
        });
    };
    let is_earlier = stored.added.is_some_and(|added| time <= added)
        || stored.removed.is_some_and(|removal| time <= removal.time);
    (!is_earlier).then(|| MemberRow {
        first_seen: stored.first_seen.min(time),
        removed,
        ..stored.clone()
    })
}

// ---- Tables ----

/// What a group table says of the members of one group.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Report<'t> {
    confirmed_at: i64,
    members: BTreeSet<&'t str>,
    /// Whether whoever is not among the members is none: not if the endpoint did not
    /// report them.
    is_told: bool,
}

impl<'t> Report<'t> {
    fn of(table: &'t DomainTable, group: &str) -> Self {
        let mut report = Self {
            confirmed_at: table.confirmed_at,
            members: BTreeSet::new(),
            // A complete table without the group has a group without members.
            is_told: !table.partial,
        };
        for row in rows_of_group(&table.groups, group) {
            match &row.members {
                Some(members) => report.members.extend(member_sids(members)),
                None => report.is_told = false,
            }
        }
        report
    }
}

fn rows_of_group<'t>(
    groups: &'t [DaiHostGroupRow],
    group: &str,
) -> impl Iterator<Item = &'t DaiHostGroupRow> {
    groups
        .iter()
        .filter(move |row| row.sid.as_deref() == Some(group))
}

/// Returns the members of a row that have a SID.
fn member_sids(members: &[String]) -> impl Iterator<Item = &str> {
    members
        .iter()
        .map(String::as_str)
        .filter(|member| !member.is_empty())
}

/// A member whose row an evaluation changes, with the time of the table that made it.
type Evaluated = (String, MemberRow, i64);

/// Returns the members of one group of a domain that change by what the recent tables
/// `recent` and then the partial ones `partial` say of it, given the members `stored`.
/// If the evaluation `sets_baseline`, members that the recent tables bring in have no
/// time of addition.
fn evaluate_group(
    stored: &BTreeMap<String, MemberRow>,
    recent: &[Report<'_>],
    partial: &[Report<'_>],
    sets_baseline: bool,
) -> Vec<Evaluated> {
    /// Returns the members in any of `reports`, each with the times of those that have
    /// it, the earliest first.
    fn listed<'r>(reports: &[Report<'r>]) -> BTreeMap<&'r str, BTreeSet<i64>> {
        let mut listed: BTreeMap<&str, BTreeSet<i64>> = BTreeMap::new();
        for report in reports {
            for &member in &report.members {
                listed
                    .entry(member)
                    .or_default()
                    .insert(report.confirmed_at);
            }
        }
        listed
    }

    let mut rows = stored.clone();
    let mut times: BTreeMap<String, i64> = BTreeMap::new();
    let in_recent = listed(recent);
    let added = |time: i64| (!sets_baseline).then_some(time);
    for (&member, confirmed) in &in_recent {
        let time = match rows.get_mut(member) {
            None => {
                let first = confirmed.first().copied();
                if let Some(time) = first {
                    rows.insert(member.to_string(), MemberRow::from_table(time, added(time)));
                }
                first
            }
            Some(row) => match row.removed {
                None => None,
                Some(removal) => {
                    let time = confirmed
                        .iter()
                        .copied()
                        .find(|time| *time > removal.time.saturating_add(LAG));
                    if let Some(time) = time {
                        row.removed = None;
                        row.brought_by = Some(Teller::Table);
                        // After an event that the tables contradict, it was a member
                        // all along.
                        if removal.by == Teller::Table {
                            row.added = added(time);
                            row.actor = None;
                        }
                    }
                    time
                }
            },
        };
        if let Some(time) = time {
            times.insert(member.to_string(), time);
        }
    }
    for (member, confirmed) in listed(partial) {
        if let Some(&time) = confirmed.first()
            && !rows.contains_key(member)
        {
            rows.insert(member.to_string(), MemberRow::from_table(time, Some(time)));
            times.insert(member.to_string(), time);
        }
    }
    // Last, so that it also decides on what a partial table just brought in. Otherwise the
    // next evaluation of the same tables would remove a member that this one leaves.
    let told = || {
        recent
            .iter()
            .filter(|report| report.is_told)
            .map(|report| report.confirmed_at)
    };
    if let (Some(first), Some(last)) = (told().min(), told().max()) {
        for (member, row) in &mut rows {
            if row.is_current() && row.since() < first && !in_recent.contains_key(member.as_str()) {
                row.removed = Some(Removal {
                    time: last,
                    by: Teller::Table,
                });
                times.insert(member.clone(), last);
            }
        }
    }
    times
        .into_iter()
        .filter_map(|(member, time)| {
            let row = rows.remove(&member)?;
            (stored.get(&member) != Some(&row)).then_some((member, row, time))
        })
        .collect()
}

/// Returns whether one of the recent ones among `tables`, the fresh tables of the
/// customer, tells who is in the group `group` of `domain`.
pub(super) fn is_told_by_recent(tables: &[DomainTable], domain: &str, group: &str) -> bool {
    tables
        .iter()
        .filter(|table| !table.partial && table.domain == domain)
        .any(|table| Report::of(table, group).is_told)
}

// ---- Events ----

/// A change of the members of a privileged group in the log of a domain controller.
pub(super) struct MemberEvent<'e> {
    group: &'e str,
    member: &'e str,
    is_added: bool,
    actor: &'e HostAccountName,
    time: i64,
}

impl<'e> MemberEvent<'e> {
    /// Returns the change of the observation `row`, or `None` if it is none of a
    /// privileged group or names no member.
    pub(super) fn of(row: &'e ObservationRow) -> Option<Self> {
        let DaiHostObservationBody::DcGroupMember {
            group_sid,
            member_sid,
            added,
            actor,
            time,
        } = &row.body
        else {
            return None;
        };
        (!member_sid.is_empty() && is_privileged_group(group_sid)).then(|| Self {
            group: group_sid,
            member: member_sid,
            is_added: *added,
            actor,
            time: time.unwrap_or(row.last_seen),
        })
    }

    pub(super) fn group(&self) -> &'e str {
        self.group
    }

    /// Returns the SID of the domain the group names; `None` if it is one that every
    /// domain has.
    pub(super) fn domain(&self) -> Option<&'e str> {
        domain_of_privileged_group(self.group)
    }

    pub(super) fn is_removal(&self) -> bool {
        !self.is_added
    }
}

/// Returns whether the observation `row` names no domain, so that at a confirmed
/// domain controller it waits for a group table that gives one.
pub(super) fn needs_group_table(row: &ObservationRow) -> bool {
    MemberEvent::of(row).is_some_and(|event| event.domain().is_none())
}

// ---- Keys ----

fn member_key(customer: u32, of: &Membership) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .str(&of.domain)
        .str(&of.group)
        .str(&of.member)
        .finish()
}

/// Decodes the key of a `dai privileged members` row.
pub(super) fn decode_member_key(key: &[u8]) -> Result<(u32, Membership)> {
    let mut reader = KeyReader::new(key);
    let customer = reader.u32()?;
    let of = Membership {
        domain: reader.str()?,
        group: reader.str()?,
        member: reader.str()?,
    };
    reader.finish()?;
    Ok((customer, of))
}

/// Returns the key of the `dai privileged baselines` row of `domain`, which is also
/// the prefix of the keys of its members.
fn domain_key(customer: u32, domain: &str) -> Vec<u8> {
    name_key(customer, domain)
}

/// Decodes the key of a `dai privileged baselines` row.
pub(super) fn decode_baseline_key(key: &[u8]) -> Result<(u32, String)> {
    let mut reader = KeyReader::new(key);
    let customer = reader.u32()?;
    let domain = reader.str()?;
    reader.finish()?;
    Ok((customer, domain))
}

// ---- The tables of present and past domain controllers ----

/// The stored group tables of the endpoints of a customer that are or once were a
/// confirmed domain controller and are not denied, each read once.
#[derive(Default)]
pub(super) struct DcGroupTables(Vec<(EndpointRow, DomainTable)>);

impl DcGroupTables {
    /// Returns those of `domain`.
    fn of_domain<'t>(
        &'t self,
        domain: &str,
    ) -> impl Iterator<Item = &'t (EndpointRow, DomainTable)> {
        self.0
            .iter()
            .filter(move |(_, table)| table.domain == domain)
    }

    /// Returns when a table that has the member `of` was last confirmed.
    pub(super) fn last_confirmed(&self, of: &Membership) -> Option<i64> {
        self.of_domain(&of.domain)
            .filter(|(_, table)| lists(table, of))
            .map(|(_, table)| table.confirmed_at)
            .max()
    }

    /// Returns the name that the table confirmed last of those that have one gives the
    /// group `group` of `domain`.
    pub(super) fn group_name(&self, domain: &str, group: &str) -> Option<&str> {
        self.of_domain(domain)
            .filter_map(|(_, table)| {
                let name = rows_of_group(&table.groups, group).find_map(|row| row.name.as_deref());
                Some((table.confirmed_at, name?))
            })
            .max_by_key(|(confirmed_at, _)| *confirmed_at)
            .map(|(_, name)| name)
    }

    /// Returns the SIDs of all groups in the tables.
    pub(super) fn group_sids(&self) -> BTreeSet<&str> {
        self.0
            .iter()
            .flat_map(|(_, table)| table.groups.iter())
            .filter_map(|row| row.sid.as_deref())
            .collect()
    }

    /// Returns whether a table that is usable at `now` has the member `of`.
    fn usable_lists(&self, of: &Membership, now: i64) -> bool {
        self.of_domain(&of.domain)
            .any(|(row, table)| row.is_usable(table.confirmed_at, now) && lists(table, of))
    }
}

fn lists(table: &DomainTable, of: &Membership) -> bool {
    rows_of_group(&table.groups, &of.group)
        .flat_map(|row| row.members.iter().flatten())
        .any(|member| *member == of.member)
}

impl Dai<'_> {
    // ---- Domains ----

    /// Returns the baseline of `domain`, read for update within `txn`, which locks the
    /// domain against whoever changes its members or domain controllers.
    fn lock_domain(&self, txn: &Txn<'_>, customer: u32, domain: &str) -> Result<Option<i64>> {
        Self::get_row(
            txn,
            &self.privileged_baselines,
            &domain_key(customer, domain),
        )
    }

    /// Writes, within `txn`, the baseline of `domain` as it is, so that whoever read it
    /// for update conflicts: deleting it again where there is none, since a delete is a
    /// write too and leaves no row behind.
    fn touch_domain(&self, txn: &Txn<'_>, customer: u32, domain: &str) -> Result<()> {
        let key = domain_key(customer, domain);
        match self.lock_domain(txn, customer, domain)? {
            Some(baseline) => Self::put_row(txn, &self.privileged_baselines, &key, &baseline),
            None => Self::delete_row(txn, &self.privileged_baselines, &key),
        }
    }

    /// Records, within `txn`, that a table or an event of `endpoint` was used for
    /// `domain`, as the last one of its domains.
    fn record_dc_domain(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
        domain: &str,
    ) -> Result<()> {
        let mut is_new = false;
        self.change_endpoint(txn, customer, endpoint, |row| {
            is_new = !row.dc_domains.iter().any(|stored| stored == domain);
            if row.dc_domains.last().is_none_or(|last| last != domain) {
                row.dc_domains.retain(|stored| stored != domain);
                row.dc_domains.push(domain.to_string());
            }
        })?;
        if is_new {
            // Whoever looked for the domain controllers of the domain missed this one.
            self.touch_domain(txn, customer, domain)?;
            self.touch_domain(txn, customer, ANY_DOMAIN)?;
        }
        Ok(())
    }

    /// Has `txn` conflict with whoever makes an endpoint a domain controller of a domain
    /// it was not one of before, also after an untracked scan of the endpoints that
    /// follows this.
    pub(super) fn lock_dc_domains(&self, txn: &Txn<'_>, customer: u32) -> Result<()> {
        self.lock_domain(txn, customer, ANY_DOMAIN).map(|_| ())
    }

    // ---- Members ----

    /// Returns the members of the groups of `domain`, by group and member, as `reader`
    /// sees them.
    fn members_of_domain(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        domain: &str,
    ) -> Result<BTreeMap<String, BTreeMap<String, MemberRow>>> {
        let mut members: BTreeMap<String, BTreeMap<String, MemberRow>> = BTreeMap::new();
        for (key, value) in Self::scan(
            &self.privileged_members,
            reader,
            &domain_key(customer, domain),
        )? {
            let (_, of) = decode_member_key(&key)?;
            members
                .entry(of.group)
                .or_default()
                .insert(of.member, super::super::deserialize(&value)?);
        }
        Ok(members)
    }

    /// Returns the row of the member `of` as `reader` sees it.
    pub(super) fn member_seen_by(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        of: &Membership,
    ) -> Result<Option<MemberRow>> {
        Self::value_in(reader, &self.privileged_members, &member_key(customer, of))
    }

    /// Returns the row of the member `of`, read for update within `txn`.
    pub(super) fn member_in(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        of: &Membership,
    ) -> Result<Option<MemberRow>> {
        Self::get_row(txn, &self.privileged_members, &member_key(customer, of))
    }

    /// Returns the customer's members as `reader` sees them.
    pub(super) fn privileged_members_in(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
    ) -> Result<Vec<(Membership, MemberRow)>> {
        Self::scan(&self.privileged_members, reader, &customer_key(customer))?
            .into_iter()
            .map(|(key, value)| {
                Ok((
                    decode_member_key(&key)?.1,
                    super::super::deserialize(&value)?,
                ))
            })
            .collect()
    }

    /// Returns the customer's baselines by domain SID as `reader` sees them.
    pub(super) fn baselines_in(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
    ) -> Result<BTreeMap<String, i64>> {
        Self::scan(&self.privileged_baselines, reader, &customer_key(customer))?
            .into_iter()
            .map(|(key, value)| {
                Ok((
                    decode_baseline_key(&key)?.1,
                    super::super::deserialize(&value)?,
                ))
            })
            .collect()
    }

    /// Returns the groups that `sid` is a current member of, as `txn` sees them.
    ///
    /// It reads one key per domain and five rows of each, not all members. They are not
    /// tracked: the caller has read the key of `sid` in `dai account sids` for update.
    fn memberships_of(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        sid: &str,
    ) -> Result<BTreeSet<Membership>> {
        let prefix = customer_key(customer);
        let mut found = BTreeSet::new();
        let mut from = Some(prefix.clone());
        while let Some(start) = from {
            let Some(entry) = txn
                .iter_rows(
                    &self.privileged_members,
                    within(&prefix),
                    IteratorMode::From(&start, Direction::Forward),
                )
                .next()
            else {
                break;
            };
            let (key, _) = entry.context("cannot read DAI privileged members")?;
            let (_, Membership { domain, .. }) = decode_member_key(&key)?;
            for group in privileged_groups(&domain) {
                let of = Membership {
                    domain: domain.clone(),
                    group,
                    member: sid.to_string(),
                };
                if self
                    .member_seen_by(txn, customer, &of)?
                    .is_some_and(|row| row.is_current())
                {
                    found.insert(of);
                }
            }
            from = after_prefix(domain_key(customer, &domain));
        }
        Ok(found)
    }

    /// Stores, within `txn`, `row` as the member `of`, which was `before`, because of
    /// something seen at `time`, and has its account follow. The caller has locked the
    /// domain.
    fn put_member(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        of: &Membership,
        (before, row): (Option<&MemberRow>, &MemberRow),
        time: i64,
        edits: &mut AccountEdits,
    ) -> Result<()> {
        let key = member_key(customer, of);
        Self::put_row(txn, &self.privileged_members, &key, row)?;
        if before.is_some_and(MemberRow::is_current) == row.is_current() {
            return Ok(());
        }
        self.set_membership(txn, customer, of, row.is_current(), Some(time), edits)
    }

    /// Has, within `txn`, the account of the SID of `of` be in the group, or no longer
    /// if not `is_current`, because of something seen at `time`.
    fn set_membership(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        of: &Membership,
        is_current: bool,
        time: Option<i64>,
        edits: &mut AccountEdits,
    ) -> Result<()> {
        let Some(account) = self.touch_account_sid(txn, customer, &of.member)? else {
            return Ok(());
        };
        edits.change_memberships(self, txn, account, time, |memberships| {
            if is_current {
                memberships.insert(of.clone());
            } else {
                memberships.remove(of);
            }
        })
    }

    /// Moves, within `txn`, what `sid` is a member of from the account `from`, if it had
    /// one, to the account `to`, as a record seen at `time` shows. The caller has read
    /// the key of the SID for update.
    pub(super) fn move_memberships(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        sid: &str,
        (from, to): (Option<Uuid>, Uuid),
        time: i64,
        edits: &mut AccountEdits,
    ) -> Result<()> {
        if let Some(from) = from {
            edits.change_memberships(self, txn, from, Some(time), |memberships| {
                memberships.retain(|of| of.member != sid);
            })?;
        }
        let found = self.memberships_of(txn, customer, sid)?;
        edits.change_memberships(self, txn, to, Some(time), |memberships| {
            memberships.extend(found);
        })
    }

    /// Returns whether `sid` is a current member of a privileged group, as `txn` sees
    /// it. The caller has read the key of the SID for update.
    pub(super) fn is_privileged_sid(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        sid: &str,
    ) -> Result<bool> {
        Ok(!self.memberships_of(txn, customer, sid)?.is_empty())
    }

    // ---- Tables ----

    /// Goes, within `txn` at `now`, by the fresh tables of the confirmed domain
    /// controllers of each of `domains`, unless device identification or `HostState` is
    /// off in `settings`. An account can be in groups of several of them, and gets one
    /// entry for all.
    pub(super) fn evaluate_domains(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        domains: &BTreeSet<String>,
        settings: &DaiSettings,
        now: i64,
    ) -> Result<()> {
        if !collects_host_state(settings) {
            return Ok(());
        }
        let mut edits = AccountEdits::new(customer, now, ChangeOrigin::Observation);
        for domain in domains {
            self.evaluate_domain(txn, (customer, domain), settings, now, &mut edits)?;
        }
        edits.finish(self, txn)
    }

    /// Goes, within `txn` at `now`, by the fresh tables of the confirmed domain
    /// controllers of `domain`, as [`evaluate_domains`](Self::evaluate_domains) does.
    fn evaluate_domain(
        &self,
        txn: &Txn<'_>,
        (customer, domain): (u32, &str),
        settings: &DaiSettings,
        now: i64,
        edits: &mut AccountEdits,
    ) -> Result<()> {
        // Before the domain controllers are looked for and the members are read.
        let baseline = self.lock_domain(txn, customer, domain)?;
        let mut tables = self.fresh_dc_tables(txn, customer, settings, now)?;
        tables.retain(|table| table.domain == domain);
        let (partial, recent): (Vec<&DomainTable>, Vec<&DomainTable>) =
            tables.iter().partition(|table| table.partial);
        for table in &tables {
            self.record_dc_domain(txn, customer, table.endpoint, domain)?;
        }
        let first = recent.iter().map(|table| table.confirmed_at).min();
        let new_baseline = first.filter(|_| baseline.is_none());
        let stored = self.members_of_domain(txn, customer, domain)?;
        let mut is_changed = false;
        for group in privileged_groups(domain) {
            let recent: Vec<_> = recent
                .iter()
                .map(|table| Report::of(table, &group))
                .collect();
            let partial: Vec<_> = partial
                .iter()
                .map(|table| Report::of(table, &group))
                .collect();
            let none = BTreeMap::new();
            let stored = stored.get(&group).unwrap_or(&none);
            for (member, row, time) in
                evaluate_group(stored, &recent, &partial, new_baseline.is_some())
            {
                let before = stored.get(&member);
                let of = Membership {
                    domain: domain.to_string(),
                    group: group.clone(),
                    member,
                };
                self.put_member(txn, customer, &of, (before, &row), time, edits)?;
                is_changed = true;
            }
        }
        if let Some(baseline) = new_baseline {
            let key = domain_key(customer, domain);
            Self::put_row(txn, &self.privileged_baselines, &key, &baseline)?;
        } else if is_changed {
            self.touch_domain(txn, customer, domain)?;
        }
        Ok(())
    }

    // ---- Events ----

    /// Applies, within `txn`, `event` of the log of `endpoint`, a confirmed domain
    /// controller, to `domain`. `is_told` says whether a recent table tells the members
    /// of the group, and is asked for a removal only, which has no effect then.
    pub(super) fn apply_member_event(
        &self,
        txn: &Txn<'_>,
        (customer, endpoint): (u32, Uuid),
        domain: &str,
        event: &MemberEvent<'_>,
        is_told: impl FnOnce() -> Result<bool>,
        edits: &mut AccountEdits,
    ) -> Result<()> {
        self.lock_domain(txn, customer, domain)?;
        self.record_dc_domain(txn, customer, endpoint, domain)?;
        if event.is_removal() && is_told()? {
            return Ok(());
        }
        let of = Membership {
            domain: domain.to_string(),
            group: event.group.to_string(),
            member: event.member.to_string(),
        };
        let key = member_key(customer, &of);
        let stored: Option<MemberRow> = Self::get_row(txn, &self.privileged_members, &key)?;
        let changed = if event.is_added {
            with_addition(stored.as_ref(), event.time, event.actor)
        } else {
            with_removal(stored.as_ref(), event.time)
        };
        let Some(row) = changed else {
            return Ok(());
        };
        let rows = (stored.as_ref(), &row);
        self.put_member(txn, customer, &of, rows, event.time, edits)?;
        self.touch_domain(txn, customer, domain)
    }

    // ---- Switching off and denying ----

    /// Deletes, within `txn` at `now`, what the customer's settings, which the caller
    /// sets to `settings`, leave nothing of: the baselines if device identification or
    /// `HostState` is off, so that the first recent table after both are on again sets new
    /// ones, and the members if `HostState` and `DcLog` are.
    pub(super) fn forget_switched_off(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        settings: &DaiSettings,
        now: i64,
    ) -> Result<()> {
        if !collects_host_state(settings) {
            for domain in self.baselines_in(txn, customer)?.keys() {
                let key = domain_key(customer, domain);
                Self::delete_row(txn, &self.privileged_baselines, &key)?;
            }
        }
        if [DaiObservationKind::HostState, DaiObservationKind::DcLog]
            .into_iter()
            .any(|kind| settings.is_kind_enabled(kind))
        {
            return Ok(());
        }
        let members = self.privileged_members_in(txn, customer)?;
        let mut edits = AccountEdits::new(customer, now, ChangeOrigin::Operator);
        self.delete_members(txn, customer, members, &mut edits)?;
        edits.finish(self, txn)
    }

    /// Deletes, within `txn`, `members`, and has their accounts follow. The caller has
    /// locked what they are chosen by.
    fn delete_members(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        members: Vec<(Membership, MemberRow)>,
        edits: &mut AccountEdits,
    ) -> Result<()> {
        for (of, row) in members {
            let key = member_key(customer, &of);
            Self::delete_row(txn, &self.privileged_members, &key)?;
            if row.is_current() {
                self.set_membership(txn, customer, &of, false, None, edits)?;
            }
        }
        Ok(())
    }

    /// Deletes, within `txn` at `now`, the members and the baseline of each of
    /// `domains`, those recorded for an endpoint that was denied, all of whose domain
    /// controllers are denied now. Returns whether there were any.
    pub(super) fn forget_denied_domains(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        domains: &[String],
        now: i64,
    ) -> Result<bool> {
        let mut edits = AccountEdits::new(customer, now, ChangeOrigin::Operator);
        let mut is_changed = false;
        for domain in domains {
            // Before the scan: an endpoint that is recorded for the domain meanwhile
            // writes it.
            let baseline = self.lock_domain(txn, customer, domain)?;
            if self.has_undenied_controller(txn, customer, domain)? {
                continue;
            }
            let members: Vec<_> = self
                .members_of_domain(txn, customer, domain)?
                .into_iter()
                .flat_map(|(group, members)| {
                    members.into_iter().map(move |(member, row)| {
                        let of = Membership {
                            domain: domain.clone(),
                            group: group.clone(),
                            member,
                        };
                        (of, row)
                    })
                })
                .collect();
            if baseline.is_none() && members.is_empty() {
                continue;
            }
            self.delete_members(txn, customer, members, &mut edits)?;
            let key = domain_key(customer, domain);
            Self::delete_row(txn, &self.privileged_baselines, &key)?;
            is_changed = true;
        }
        edits.finish(self, txn)?;
        Ok(is_changed)
    }

    /// Returns whether an endpoint that is recorded for `domain` is not denied, reading
    /// each such endpoint for update within `txn`, so that two denials at the same time
    /// conflict.
    fn has_undenied_controller(&self, txn: &Txn<'_>, customer: u32, domain: &str) -> Result<bool> {
        let is_of = |row: &EndpointRow| row.dc_domains.iter().any(|stored| stored == domain);
        for (key, value) in Self::scan(&self.endpoints, txn, &customer_key(customer))? {
            if !is_of(&super::super::deserialize(&value)?) {
                continue;
            }
            let (_, endpoint) = decode_endpoint_key(&key)?;
            let row = self.endpoint_in(txn, customer, endpoint)?;
            if is_of(&row) && !row.dc_denied {
                return Ok(true);
            }
        }
        Ok(false)
    }

    // ---- Reading ----

    /// Returns the group tables of the customer's present and past domain controllers
    /// that are not denied, as `reader` sees them.
    pub(super) fn dc_group_tables(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
    ) -> Result<DcGroupTables> {
        let mut tables = Vec::new();
        for (key, value) in Self::scan(&self.endpoints, reader, &customer_key(customer))? {
            let row: EndpointRow = super::super::deserialize(&value)?;
            if row.dc_denied || row.dc_domains.is_empty() {
                continue;
            }
            let (_, endpoint) = decode_endpoint_key(&key)?;
            if let Some(table) = self.domain_table(reader, (customer, endpoint))?
                && row.dc_domains.contains(&table.domain)
            {
                tables.push((row, table));
            }
        }
        Ok(DcGroupTables(tables))
    }

    // ---- Retention ----

    /// Deletes the members removed more than 30 days before `now`, but none that a
    /// usable group table of a present or past domain controller of the domain, not
    /// denied, still has: a partial one would bring it back as a new member.
    pub(super) fn expire_privileged_members(&self, now: i64) -> Result<()> {
        let oldest = now.saturating_sub(REMOVED_AGE);
        let is_old = |row: &MemberRow| row.removed.is_some_and(|removal| removal.time < oldest);
        let rows = self.scan_rows(&self.privileged_members, &[], |_, value| {
            Ok(is_old(&super::super::deserialize(value)?))
        })?;
        for chunk in rows.chunks(ROWS_PER_TRANSACTION) {
            self.write(|txn| {
                let mut tables: HashMap<u32, DcGroupTables> = HashMap::new();
                for (key, _) in chunk {
                    let (customer, of) = decode_member_key(key)?;
                    self.lock_domain(txn, customer, &of.domain)?;
                    if !Self::get_row::<MemberRow>(txn, &self.privileged_members, key)?
                        .is_some_and(|row| is_old(&row))
                    {
                        continue;
                    }
                    let tables = match tables.entry(customer) {
                        Entry::Occupied(entry) => entry.into_mut(),
                        Entry::Vacant(entry) => {
                            entry.insert(self.dc_group_tables_in(txn, customer)?)
                        }
                    };
                    if tables.usable_lists(&of, now) {
                        continue;
                    }
                    Self::delete_row(txn, &self.privileged_members, key)?;
                    // An evaluation that has seen the row must not go by it.
                    self.touch_domain(txn, customer, &of.domain)?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Returns what [`dc_group_tables`](Self::dc_group_tables) does, with the endpoints
    /// and the heads of their tables read for update within `txn`.
    fn dc_group_tables_in(&self, txn: &Txn<'_>, customer: u32) -> Result<DcGroupTables> {
        for (key, value) in Self::scan(&self.endpoints, txn, &customer_key(customer))? {
            let row: EndpointRow = super::super::deserialize(&value)?;
            if row.dc_domains.is_empty() {
                continue;
            }
            let (_, endpoint) = decode_endpoint_key(&key)?;
            self.endpoint_in(txn, customer, endpoint)?;
            let table = DaiHostTable::Group;
            self.host_table_head_in(txn, customer, DaiHostTableId { endpoint, table })?;
        }
        self.dc_group_tables(txn, customer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: i64 = DAY / 24;

    fn actor(name: &str) -> HostAccountName {
        HostAccountName {
            name: name.to_string(),
            domain: None,
            sid: None,
        }
    }

    fn report<'t>(confirmed_at: i64, members: &[&'t str]) -> Report<'t> {
        Report {
            confirmed_at,
            members: members.iter().copied().collect(),
            is_told: true,
        }
    }

    /// Returns `stored` as `evaluate_group` leaves it.
    fn evaluated(
        stored: &BTreeMap<String, MemberRow>,
        recent: &[Report<'_>],
        partial: &[Report<'_>],
        sets_baseline: bool,
    ) -> BTreeMap<String, MemberRow> {
        let mut rows = stored.clone();
        for (member, row, _) in evaluate_group(stored, recent, partial, sets_baseline) {
            assert_ne!(rows.insert(member, row.clone()), Some(row));
        }
        let again = evaluate_group(&rows, recent, partial, false);
        assert_eq!(again, [], "a second evaluation finds no difference");
        rows
    }

    fn of(member: &str, row: MemberRow) -> BTreeMap<String, MemberRow> {
        BTreeMap::from([(member.to_string(), row)])
    }

    fn removed(row: MemberRow, time: i64, by: Teller) -> MemberRow {
        MemberRow {
            removed: Some(Removal { time, by }),
            ..row
        }
    }

    #[test]
    fn the_privileged_groups_are_told_by_their_sid() {
        const DOMAIN: &str = "S-1-5-21-1-2-3";
        let groups = privileged_groups(DOMAIN);
        assert_eq!(groups.len(), 5);
        assert!(groups.iter().all(|group| is_privileged_group(group)));
        for (group, domain) in [
            ("S-1-5-21-1-2-3-512", Some(DOMAIN)),
            ("S-1-5-21-1-2-3-518", Some(DOMAIN)),
            ("S-1-5-21-1-2-3-519", Some(DOMAIN)),
            ("S-1-5-32-544", None),
        ] {
            assert!(is_privileged_group(group));
            assert_eq!(domain_of_privileged_group(group), domain);
        }
        for other in [
            "S-1-5-21-1-2-3-513",
            "S-1-5-21-1-2-3-1512",
            "S-1-5-21-512",
            "S-1-5-32-512",
            "S-1-5-32-545",
            "S-1-5-32-5440",
            "",
        ] {
            assert!(!is_privileged_group(other), "{other}");
        }
    }

    #[test]
    fn the_latest_event_decides_in_every_order() {
        // Additions and removals at these times; of 5, the addition counts.
        let events = [
            (1, true),
            (2, false),
            (3, true),
            (4, false),
            (5, true),
            (5, false),
        ];
        for count in 1..=events.len() {
            let events = &events[..count];
            let mut states = BTreeSet::new();
            permute(events, &mut Vec::new(), &mut |order| {
                let mut row: Option<MemberRow> = None;
                for &(time, is_added) in order {
                    let changed = if is_added {
                        with_addition(row.as_ref(), time, &actor(&time.to_string()))
                    } else {
                        with_removal(row.as_ref(), time)
                    };
                    row = changed.or(row);
                }
                let row = row.unwrap();
                let shown = row
                    .is_current()
                    .then(|| (row.added, row.actor.map(|actor| actor.name)));
                states.insert(shown);
            });
            let latest = events.iter().max().unwrap();
            let expected = latest
                .1
                .then(|| (Some(latest.0), Some(latest.0.to_string())));
            assert_eq!(states, BTreeSet::from([expected]), "{count}");
        }
    }

    fn permute<T: Copy + PartialEq>(left: &[T], order: &mut Vec<T>, visit: &mut impl FnMut(&[T])) {
        if left.is_empty() {
            visit(order);
        }
        for (index, item) in left.iter().enumerate() {
            let mut rest = left.to_vec();
            rest.remove(index);
            order.push(*item);
            permute(&rest, order, visit);
            order.pop();
        }
    }

    #[test]
    fn the_actor_stored_first_stays_and_one_is_added_to_a_table() {
        let first = with_addition(None, 5, &actor("a")).unwrap();
        assert_eq!(with_addition(Some(&first), 5, &actor("b")), None);
        let later = with_addition(Some(&first), 6, &actor("b")).unwrap();
        assert_eq!((later.added, later.actor), (Some(6), Some(actor("b"))));
        // A table told of it before: with the time, and as one that was there before.
        for added in [Some(5), None] {
            let table = MemberRow::from_table(5, added);
            let row = with_addition(Some(&table), 5, &actor("a")).unwrap();
            assert_eq!((row.added, row.actor), (Some(5), Some(actor("a"))));
        }
        let table = MemberRow::from_table(5, Some(5));
        assert_eq!(with_addition(Some(&table), 4, &actor("a")), None);
        assert_eq!(with_removal(Some(&table), 5), None);
        assert!(!with_removal(Some(&table), 6).unwrap().is_current());
    }

    #[test]
    fn recent_tables_add_with_the_earliest_time_unless_they_set_the_baseline() {
        let none = BTreeMap::new();
        let recent = [report(9, &["x", "y"]), report(7, &["x"])];
        for (sets_baseline, x, y) in [(true, None, None), (false, Some(7), Some(9))] {
            let rows = evaluated(&none, &recent, &[], sets_baseline);
            assert_eq!(rows["x"], MemberRow::from_table(7, x));
            assert_eq!(rows["y"], MemberRow::from_table(9, y));
        }
    }

    #[test]
    fn partial_tables_only_add_and_always_with_a_time() {
        let none = BTreeMap::new();
        for sets_baseline in [true, false] {
            // At the time of the complete table, which lacks `y`.
            let recent = [report(9, &["x"])];
            let partial = [
                report(9, &["x", "y"]),
                report(8, &["z"]),
                report(10, &["y"]),
            ];
            let rows = evaluated(&none, &recent, &partial, sets_baseline);
            let x = (!sets_baseline).then_some(9);
            assert_eq!(rows["x"], MemberRow::from_table(9, x));
            assert_eq!(rows["y"], MemberRow::from_table(9, Some(9)));
            // The complete table was confirmed after this one, and lacks the member.
            let z = MemberRow::from_table(8, Some(8));
            assert_eq!(rows["z"], removed(z, 9, Teller::Table));
        }
        let gone = of(
            "x",
            removed(MemberRow::from_table(1, None), 2, Teller::Table),
        );
        let late = [report(100 * HOUR, &["x"])];
        assert_eq!(evaluated(&gone, &[], &late, false), gone);
        let there = of("x", MemberRow::from_table(1, None));
        assert_eq!(evaluated(&there, &[], &[report(9, &[])], false), there);
    }

    #[test]
    fn a_partial_and_a_complete_table_decide_alike_together_and_in_turn() {
        let none = BTreeMap::new();
        let partial = [report(8, &["x"])];
        let added = MemberRow::from_table(8, Some(8));
        // Only a complete table confirmed after the partial one removes the member.
        for (time, expected) in [
            (7, added.clone()),
            (8, added.clone()),
            (9, removed(added.clone(), 9, Teller::Table)),
        ] {
            let recent = [report(time, &[])];
            for sets_baseline in [true, false] {
                let together = evaluated(&none, &recent, &partial, sets_baseline);
                assert_eq!(together["x"], expected, "{time}");
                let first = evaluated(&none, &[], &partial, false);
                assert_eq!(first["x"], added);
                let in_turn = evaluated(&first, &recent, &partial, sets_baseline);
                assert_eq!(in_turn, together, "{time}");
            }
        }
    }

    #[test]
    fn a_member_is_removed_once_no_recent_table_has_it() {
        for (added, tables, removal) in [
            // The time of the latest table.
            (Some(5), vec![report(6, &[]), report(8, &[])], Some(8)),
            (None, vec![report(6, &[])], Some(6)),
            // One has it, or was confirmed no later than it was added.
            (Some(5), vec![report(6, &[]), report(8, &["x"])], None),
            (Some(5), vec![report(5, &[]), report(8, &[])], None),
            (Some(5), vec![report(4, &[])], None),
            (Some(5), vec![], None),
        ] {
            let row = MemberRow::from_table(1, added);
            let rows = evaluated(&of("x", row.clone()), &tables, &[], false);
            let expected = match removal {
                Some(time) => removed(row, time, Teller::Table),
                None => row,
            };
            assert_eq!(rows["x"], expected, "{added:?} {tables:?}");
        }
        // First seen at 5 without a time of addition.
        let row = of("x", MemberRow::from_table(5, None));
        assert_eq!(evaluated(&row, &[report(5, &[])], &[], false), row);
    }

    #[test]
    fn a_table_that_does_not_tell_the_members_removes_none() {
        let silent = |time| Report {
            is_told: false,
            ..report(time, &[])
        };
        let row = of("x", MemberRow::from_table(1, None));
        assert_eq!(evaluated(&row, &[silent(9)], &[], false), row);
        // Another one tells, and decides alone.
        let rows = evaluated(&row, &[silent(9), report(7, &[])], &[], false);
        let removal = Removal {
            time: 7,
            by: Teller::Table,
        };
        assert_eq!(rows["x"].removed, Some(removal));
    }

    #[test]
    fn a_table_brings_back_only_what_it_has_long_after_the_removal() {
        let event = with_addition(None, 1, &actor("a")).unwrap();
        let before = MemberRow::from_table(1, None);
        for (row, by, added, added_by_baseline) in [
            (&event, Teller::Event, Some(1), Some(1)),
            (&before, Teller::Event, None, None),
            (&event, Teller::Table, Some(10 + LAG + 1), None),
            (&before, Teller::Table, Some(10 + LAG + 1), None),
        ] {
            let gone = of("x", removed(row.clone(), 10, by));
            assert_eq!(
                evaluated(&gone, &[report(10 + LAG, &["x"])], &[], false),
                gone
            );
            for (sets_baseline, added) in [(false, added), (true, added_by_baseline)] {
                let recent = [report(10 + LAG, &["x"]), report(10 + LAG + 1, &["x"])];
                let rows = evaluated(&gone, &recent, &[], sets_baseline);
                assert!(rows["x"].is_current());
                assert_eq!(rows["x"].added, added, "{by:?}");
                let actor = row.actor.clone().filter(|_| by == Teller::Event);
                assert_eq!(rows["x"].actor, actor);
            }
        }
    }

    #[test]
    fn a_report_tells_apart_no_members_and_none_reported() {
        let group = |sid: &str, members: Option<&[&str]>| DaiHostGroupRow {
            name: None,
            sid: Some(sid.to_string()),
            gid: None,
            privileged: None,
            members: members.map(|members| members.iter().map(ToString::to_string).collect()),
            member_names: None,
        };
        let table = |partial| DomainTable {
            endpoint: Uuid::nil(),
            domain: "d".to_string(),
            confirmed_at: 1,
            partial,
            groups: vec![
                group("g", Some(&["x", ""])),
                group("g", Some(&["y"])),
                group("h", None),
                group("i", Some(&[])),
            ],
        };
        for (sid, members, is_told) in [
            ("g", &["x", "y"][..], true),
            ("h", &[], false),
            ("i", &[], true),
            ("none", &[], true),
        ] {
            let table = table(false);
            let report = Report::of(&table, sid);
            assert_eq!(report.members, members.iter().copied().collect(), "{sid}");
            assert_eq!(report.is_told, is_told, "{sid}");
        }
        assert!(!Report::of(&table(true), "g").is_told);
    }

    #[test]
    fn member_keys_round_trip_under_their_domain() {
        let of = Membership {
            domain: "S-1-5-21-1".to_string(),
            group: "S-1-5-32-544".to_string(),
            member: "S-1-5-21-1-500".to_string(),
        };
        let key = member_key(4, &of);
        assert!(key.starts_with(&domain_key(4, &of.domain)));
        assert!(!key.starts_with(&domain_key(4, "S-1-5-21")));
        assert_eq!(decode_member_key(&key).unwrap(), (4, of));
        let key = domain_key(4, "d");
        assert_eq!(decode_baseline_key(&key).unwrap(), (4, "d".to_string()));
    }
}
