//! Tests of the members of the privileged groups: what the tables and the events of
//! domain controllers do, the baseline, the switches and the denial.

use super::super::super::super::{
    account_change::Membership,
    clear_prefix_hook,
    domain_controller::DC_TABLE_SCANS,
    privileged_member::{MemberRow, Teller, decode_baseline_key, decode_member_key},
};
use super::*;
use crate::{
    DaiAccountChange, DaiAccountChangeKey, DaiAccountChangeKind, DaiAccountChangeOrigin,
    DaiAccountFilter, DaiAccountListRow, DaiAccountPrivilege, DaiHostState, DaiOperatorPrivilege,
    DaiPageDirection, DaiPageRequest, DaiPrivilegedGroup,
    tables::{DAI_ACCOUNT_CHANGES, DAI_PRIVILEGED_BASELINES, DAI_PRIVILEGED_MEMBERS},
};

mod added_tests;
mod administrator_tests;
mod member_account_tests;
mod member_retention_tests;

/// The SID of another domain.
const SID2: &str = "S-1-5-21-7-8-9";
/// The number of an account of the domain.
const RID: u32 = 1104;
/// Another one.
const RID2: u32 = 1105;
/// The privileged groups by the last part of their SIDs.
const GROUPS: [u32; 5] = [512, 518, 519, 544, 551];

// ---- Helpers ----
//
// A test drops one fixture before it makes the next: each holds one of the few permits
// for a database, and tests that wait for a second one could block each other for ever.

/// Returns the time `hours` hours after [`NOON`].
fn h(hours: i64) -> i64 {
    NOON + hours * HOUR
}

/// The groups of a table by the last part of their SIDs, each with the last parts of the
/// SIDs of its members, or `None` if they were not reported.
type Groups<'g> = &'g [(u32, Option<&'g [u32]>)];

/// Returns the SID of a group: one every domain has, or one of `domain`.
fn group_in(domain: &str, group: u32) -> String {
    match group {
        544 | 545 | 551 => format!("S-1-5-32-{group}"),
        _ => format!("{domain}-{group}"),
    }
}

fn group(number: u32) -> String {
    group_in(SID, number)
}

/// Returns a group table of `domain` with `groups` and, if they do not have it, the
/// group Domain Admins without members.
fn rows_in(domain: &str, groups: Groups<'_>) -> DaiHostRows {
    let admins = [(512, Some(&[][..]))];
    let missing = !groups.iter().any(|(number, _)| *number == 512);
    let rows = groups
        .iter()
        .chain(admins.iter().filter(|_| missing))
        .map(|(number, members)| DaiHostGroupRow {
            name: Some(format!("group {number}")),
            sid: Some(group_in(domain, *number)),
            gid: None,
            privileged: Some(true),
            members: members.map(|members| {
                members
                    .iter()
                    .map(|rid| format!("{domain}-{rid}"))
                    .collect()
            }),
            member_names: None,
        });
    DaiHostRows::Group(rows.collect())
}

fn event(n: u128, group_sid: &str, member_sid: &str, added: bool, time: i64) -> DaiHostObservation {
    DaiHostObservation {
        endpoint: id(n),
        first_seen: time,
        last_seen: time,
        count: 1,
        body: DaiHostObservationBody::DcGroupMember {
            group_sid: group_sid.to_string(),
            member_sid: member_sid.to_string(),
            added,
            actor: HostAccountName {
                name: "admin".to_string(),
                domain: Some("CORP".to_string()),
                sid: Some(sid(500)),
            },
            time: Some(time),
        },
    }
}

fn send_events_in(dai: &Dai<'_>, observations: &[DaiHostObservation], now: i64) {
    static SEND: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    for observation in observations {
        let send = SEND.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let slot = slot_floor(observation.first_seen).unwrap();
        let batch = batch(Kind::DcLog, slot, send, vec![observation.clone()]);
        assert_eq!(dai.store_host_observations(&batch, now).unwrap(), 0);
    }
}

fn all_changes() -> DaiPageRequest<DaiAccountChangeKey> {
    DaiPageRequest {
        from: None,
        direction: DaiPageDirection::Forward,
        limit: 100,
    }
}

impl Fixture {
    /// Stores the group table of endpoint `n` with `groups`, taken and received at
    /// `time`.
    fn groups_at(&self, n: u128, groups: Groups<'_>, time: i64, partial: bool) {
        store_table_in(
            &self.dai(),
            &table_of(n, rows_in(SID, groups), time, partial),
        );
    }

    /// Has endpoint `n` say at `time` that it is a domain controller, without a group
    /// table.
    fn dc_role(&self, n: u128, time: i64) {
        self.put_os(n, CONTROLLER, Some(DNS), time);
    }

    /// Stores and applies `observations` at `now`, each in the slot of its time.
    fn events_at(&self, observations: &[DaiHostObservation], now: i64) {
        send_events_in(&self.dai(), observations, now);
        self.apply_dc_log(now);
    }

    /// Has the log of endpoint `n` tell at `time` that `rid` was added to `number`, or
    /// removed.
    fn event(&self, n: u128, number: u32, rid: u32, added: bool, time: i64) {
        self.events_at(&[event(n, &group(number), &sid(rid), added, time)], time);
    }

    fn members(&self) -> BTreeMap<Membership, MemberRow> {
        self.rows_of(DAI_PRIVILEGED_MEMBERS, CUSTOMER)
            .into_iter()
            .map(|(key, value)| {
                (
                    decode_member_key(&key).unwrap().1,
                    deserialize(&value).unwrap(),
                )
            })
            .collect()
    }

    /// Returns the member `rid` of the group `number` of the domain.
    fn member(&self, number: u32, rid: u32) -> Option<MemberRow> {
        self.members().remove(&Membership {
            domain: SID.to_string(),
            group: group(number),
            member: sid(rid),
        })
    }

    /// Returns when the member `rid` of Domain Admins was added, if it is current.
    #[allow(clippy::option_option)] // No member, one without a time, and one with it.
    fn since(&self, rid: u32) -> Option<Option<i64>> {
        self.member(512, rid)
            .filter(MemberRow::is_current)
            .map(|row| row.added)
    }

    /// Returns when and by what the member `rid` of Domain Admins was removed, if it is
    /// not current.
    fn removed(&self, rid: u32) -> Option<(i64, Teller)> {
        let removal = self.member(512, rid)?.removed?;
        Some((removal.time, removal.by))
    }

    fn baselines(&self) -> BTreeMap<String, i64> {
        self.rows_of(DAI_PRIVILEGED_BASELINES, CUSTOMER)
            .into_iter()
            .map(|(key, value)| {
                (
                    decode_baseline_key(&key).unwrap().1,
                    deserialize(&value).unwrap(),
                )
            })
            .collect()
    }

    fn baseline(&self) -> Option<i64> {
        self.baselines().remove(SID)
    }

    /// Writes the settings at `now` with device identification `on` and the host kinds
    /// `kinds`.
    fn switch(&self, on: bool, kinds: &[Kind], now: i64) {
        let stored = self.dai().settings(CUSTOMER).unwrap();
        let update = DaiSettingsUpdate {
            device_account_identification: on,
            observation_kinds: stored.enabled_observation_kinds(),
            inactivity_multiplier: stored.inactivity_multiplier,
            no_lease_inactivity_secs: stored.no_lease_inactivity_secs,
            evidence_aging_secs: stored.evidence_aging_secs,
            kerberos_preauth_realms: stored.kerberos_preauth_realms,
            coverage_alert_percent: None,
            history_retention_days: None,
            host_kinds: Some(kinds.to_vec()),
        };
        self.dai()
            .set_settings(CUSTOMER, stored.revision, &update, &now)
            .unwrap();
    }

    fn deny_at(&self, n: u128, denied: bool, now: i64) {
        self.store
            .set_dai_domain_controller_denied(CUSTOMER, id(n), denied, now)
            .unwrap();
    }

    /// Has the account `name` get the SID with the last part `rid` by a ticket at `time`.
    fn sid_named(&self, name: &'static str, rid: u32, time: i64) -> Uuid {
        let ticket = Tk {
            name,
            rid: Some(rid),
            ..ALICE.at(time)
        };
        self.tickets_at(&[ticket], time);
        self.sid_account(rid)
    }

    fn sid_account(&self, rid: u32) -> Uuid {
        self.by_sid::<AccountSid>(DAI_ACCOUNT_SIDS)[&sid(rid)].account
    }

    fn list_row_of(&self, account: Uuid) -> DaiAccountListRow {
        let rows = self
            .store
            .dai_accounts_by_id(CUSTOMER, &[account], NOON)
            .unwrap();
        rows.into_iter().next().unwrap().1.unwrap()
    }

    /// Returns the groups of `account`: the last part of the SID of each, with the time of
    /// addition.
    fn groups_of(&self, account: Uuid) -> Vec<(u32, Option<i64>)> {
        let row = self.list_row_of(account);
        assert_eq!(
            row.privileged,
            match row.operator_privilege {
                DaiOperatorPrivilege::NotSet => !row.groups.is_empty(),
                DaiOperatorPrivilege::Privileged => true,
                DaiOperatorPrivilege::NotPrivileged => false,
            }
        );
        row.groups
            .iter()
            .map(|group| {
                let number = group.group.rsplit('-').next().unwrap().parse().unwrap();
                (number, group.added)
            })
            .collect()
    }

    fn account_changes(&self, account: Uuid) -> Vec<DaiAccountChange> {
        let page = self
            .store
            .dai_account_changes(CUSTOMER, account, &all_changes())
            .unwrap()
            .unwrap();
        assert!(!page.has_more);
        page.rows
    }

    /// Returns the changes of the privilege of `account` in the order they were made:
    /// whether it was privileged before and after, with the origin and the observed time.
    /// Each must start from the state the one before ended with, and the last must end
    /// with the present one.
    fn privilege_changes(
        &self,
        account: Uuid,
    ) -> Vec<(bool, bool, DaiAccountChangeOrigin, Option<i64>)> {
        let mut state = DaiAccountPrivilege::default();
        let mut found = Vec::new();
        for change in self.account_changes(account).into_iter().rev() {
            if change.key.account != account {
                continue;
            }
            if let DaiAccountChangeKind::Privilege { before, after } = change.change {
                assert_eq!(before, state);
                assert_ne!(before, after);
                found.push((
                    before.privileged,
                    after.privileged,
                    change.origin,
                    change.observed_at,
                ));
                state = after;
            }
        }
        let row = self.list_row_of(account);
        let groups = row.groups.into_iter().map(|group| DaiPrivilegedGroup {
            domain: group.domain,
            group: group.group,
        });
        let present = DaiAccountPrivilege {
            privileged: row.privileged,
            operator: row.operator_privilege,
            groups: groups.collect(),
        };
        assert_eq!(present, state);
        found
    }

    /// Returns the rows of the three tables, for comparison.
    fn privileged_rows(&self) -> [Vec<RawRow>; 3] {
        [
            DAI_PRIVILEGED_MEMBERS,
            DAI_PRIVILEGED_BASELINES,
            DAI_ACCOUNT_CHANGES,
        ]
        .map(|family| self.rows(family))
    }

    fn stored_table(&self, n: u128) -> DaiHostState {
        self.store
            .dai_host_state(CUSTOMER, id(n), DaiHostTable::Group)
            .unwrap()
            .unwrap()
    }
}

// ---- Tables ----

#[test]
fn a_complete_first_table_sets_the_baseline_and_later_ones_tell_the_changes() {
    let f = directory();
    f.dc_role(DC, NOON);
    let groups: Vec<_> = GROUPS.map(|number| (number, Some(&[RID][..]))).into();
    // A group that is not privileged is left out.
    let first = [&groups[..], &[(513, Some(&[RID][..]))]].concat();
    f.groups_at(DC, &first, NOON, false);
    assert_eq!(f.baselines(), BTreeMap::from([(SID.to_string(), NOON)]));
    assert_eq!(f.members().len(), GROUPS.len());
    for number in GROUPS {
        let row = f.member(number, RID).unwrap();
        assert_eq!((row.first_seen, row.added), (NOON, None));
        assert_eq!((row.actor, row.removed), (None, None));
        assert_eq!(row.brought_by, Some(Teller::Table));
    }
    // One joins, and one leaves every group, by a table without rows of them.
    f.groups_at(DC, &[(512, Some(&[RID, RID2]))], h(1), false);
    assert_eq!(f.since(RID), Some(None));
    assert_eq!(f.since(RID2), Some(Some(h(1))));
    for number in [518, 519, 544, 551] {
        let removal = f.member(number, RID).unwrap().removed.unwrap();
        assert_eq!((removal.time, removal.by), (h(1), Teller::Table));
    }
    f.groups_at(DC, &[(512, Some(&[]))], h(2), false);
    assert_eq!(f.removed(RID), Some((h(2), Teller::Table)));
    assert_eq!(f.baseline(), Some(NOON));
}

#[test]
fn confirming_an_unchanged_table_or_silence_changes_nothing() {
    let f = directory();
    f.dc_role(DC, NOON);
    f.groups_at(DC, &[(512, Some(&[RID]))], NOON, false);
    f.groups_at(DC, &[(512, Some(&[RID, RID2]))], h(1), false);
    f.sid_named("alice", RID, h(1));
    let before = f.privileged_rows();
    let accounts = f.accounts();
    for day in 1..=5 {
        for table in [DaiHostTable::Os, DaiHostTable::Group] {
            f.confirm(DC, table, h(24 * day));
        }
        f.process_dc(&[DC], h(24 * day));
    }
    assert_eq!(f.stored_table(DC).confirmed_at, h(120));
    // Nothing for months.
    f.retention(h(24 * 170));
    f.process_dc(&[DC], h(24 * 170));
    assert_eq!(f.privileged_rows(), before);
    assert_eq!(f.accounts(), accounts);
}

#[test]
fn one_of_two_controllers_that_has_a_member_keeps_it() {
    let f = directory();
    for n in [DC, DC2] {
        f.dc_role(n, NOON);
        f.groups_at(n, &[(512, Some(&[RID]))], NOON, false);
    }
    // One lags behind.
    f.groups_at(DC, &[(512, Some(&[RID2]))], h(1), false);
    assert_eq!(
        (f.since(RID), f.since(RID2)),
        (Some(None), Some(Some(h(1))))
    );
    // The new member is not in the table from before it either.
    f.confirm(DC, DaiHostTable::Group, m(121));
    assert_eq!(f.since(RID2), Some(Some(h(1))));
    f.groups_at(DC2, &[(512, Some(&[RID2]))], h(2), false);
    // At the time of the latest table.
    assert_eq!(f.removed(RID), Some((m(121), Teller::Table)));
    assert_eq!(f.since(RID2), Some(Some(h(1))));
}

impl Fixture {
    /// Confirms the group tables of `endpoints` at `time` in one message, in their order.
    fn confirm_groups_of(&self, endpoints: &[u128], time: i64) {
        let snapshots = endpoints
            .iter()
            .map(|&n| DaiHostSnapshotDigest {
                endpoint: id(n),
                table: DaiHostTable::Group,
                taken_at: time,
                content_hash: self.stored_table(n).content_hash,
            })
            .collect();
        let confirmation = DaiHostConfirmation {
            customer_id: CUSTOMER,
            snapshots,
        };
        let missing = self.store.confirm_dai_host_snapshots(&confirmation, time);
        assert_eq!(missing.unwrap(), []);
    }
}

#[test]
fn tables_confirmed_together_decide_together() {
    for order in [[DC, DC2], [DC2, DC]] {
        let f = directory();
        for (n, members) in [(DC, &[][..]), (DC2, &[RID])] {
            f.dc_role(n, NOON);
            f.groups_at(n, &[(512, Some(members))], NOON, false);
        }
        let before = f.privileged_rows();
        // By then neither is recent, and the first one alone would remove the member.
        f.confirm_groups_of(&order, h(5));
        assert_eq!(f.privileged_rows(), before);
        assert_eq!(f.since(RID), Some(Some(NOON)));
    }
}

#[test]
fn a_table_counts_for_3_hours() {
    for (late, stays) in [(0, true), (1, false)] {
        let f = directory();
        for n in [DC, DC2] {
            f.dc_role(n, NOON);
            f.groups_at(n, &[(512, Some(&[RID]))], NOON, false);
        }
        // The table of the other one is 3 hours old, or a little older.
        f.groups_at(DC, &[(512, Some(&[]))], h(3) + late, false);
        assert_eq!(f.since(RID).is_some(), stays, "{late}");
    }
    // One that is received later than that brings nothing in.
    for (late, count) in [(0, 1), (1, 0)] {
        let f = directory();
        f.dc_role(DC, NOON);
        let table = table_of(DC, rows_in(SID, &[(512, Some(&[RID]))]), NOON, false);
        f.dai().store_host_snapshot(&table, h(3) + late).unwrap();
        assert_eq!((f.members().len(), f.baselines().len()), (count, count));
    }
}

#[test]
fn a_removed_member_comes_back_3_hours_after_the_removal() {
    for by_event in [true, false] {
        for (late, is_back) in [(0, false), (1, true)] {
            let f = directory();
            f.dc_role(DC, NOON);
            f.groups_at(DC, &[(512, Some(&[RID]))], NOON, false);
            let removed = if by_event {
                // No table is recent then.
                f.event(DC, 512, RID, false, h(4));
                h(4)
            } else {
                f.groups_at(DC, &[(512, Some(&[]))], h(1), false);
                h(1)
            };
            // A partial one never brings it back.
            f.groups_at(
                DC,
                &[(512, Some(&[RID]))],
                removed + 4 * HOUR - 2 * MINUTE,
                true,
            );
            assert_eq!(f.since(RID), None);
            drop(f);
            let f = directory();
            f.dc_role(DC, NOON);
            f.groups_at(DC, &[(512, Some(&[RID]))], NOON, false);
            if by_event {
                f.event(DC, 512, RID, false, h(4));
            } else {
                f.groups_at(DC, &[(512, Some(&[]))], h(1), false);
            }
            f.groups_at(DC, &[(512, Some(&[RID]))], removed + 3 * HOUR + late, false);
            // It was a member all along if only an event told of the removal.
            let added = (!by_event).then_some(removed + 3 * HOUR + late);
            assert_eq!(f.since(RID), is_back.then_some(added), "{by_event} {late}");
        }
    }
}

#[test]
fn a_group_without_reported_members_neither_has_nor_lacks_anybody() {
    let f = directory();
    f.dc_role(DC, NOON);
    let both = |members| [(512, members), (544, Some(&[RID][..]))];
    f.groups_at(DC, &both(Some(&[RID])), NOON, false);
    f.groups_at(DC, &both(None), h(1), false);
    assert_eq!(f.since(RID), Some(None));
    // An event can remove a member that no table tells of.
    f.event(DC, 544, RID, false, h(2));
    assert!(f.member(544, RID).unwrap().is_current());
    f.event(DC, 512, RID, false, h(2));
    assert_eq!(f.removed(RID), Some((h(2), Teller::Event)));
}

#[test]
fn the_group_table_alone_tells_the_domain() {
    let admins = |domains: &[&str]| {
        let rows =
            domains
                .iter()
                .flat_map(|domain| match rows_in(domain, &[(512, Some(&[RID]))]) {
                    DaiHostRows::Group(rows) => rows,
                    _ => unreachable!(),
                });
        DaiHostRows::Group(rows.collect())
    };
    for name in [None, Some("CORP")] {
        let f = directory();
        f.put_os(DC, CONTROLLER, name, NOON);
        f.groups_at(DC, &[(512, Some(&[RID]))], NOON, false);
        assert_eq!(f.since(RID), Some(None), "{name:?}");
        assert_eq!(f.stated(), None);
    }
    // Two domains, and none.
    for rows in [admins(&[SID, SID2]), group_rows(&["S-1-5-32-544"])] {
        let f = directory();
        f.dc_role(DC, NOON);
        store_table_in(&f.dai(), &table_of(DC, rows, NOON, false));
        assert_eq!((f.members().len(), f.baselines().len()), (0, 0));
    }
}

#[test]
fn a_partial_first_table_gives_times_and_no_baseline() {
    let f = directory();
    f.dc_role(DC, NOON);
    f.groups_at(DC, &[(512, Some(&[RID]))], NOON, true);
    assert_eq!((f.baseline(), f.since(RID)), (None, Some(Some(NOON))));
    // Nothing after it for a long time.
    f.process_dc(&[DC], h(100));
    assert_eq!((f.baseline(), f.since(RID)), (None, Some(Some(NOON))));
    // A complete one has it and others, which were there before.
    f.groups_at(DC, &[(512, Some(&[RID, RID2]))], h(101), false);
    assert_eq!(f.baseline(), Some(h(101)));
    assert_eq!(
        (f.since(RID), f.since(RID2)),
        (Some(Some(NOON)), Some(None))
    );
    // A partial one that lacks a member removes nobody, and adds with its time.
    f.groups_at(DC, &[(512, Some(&[1106]))], h(102), true);
    assert_eq!(
        (f.since(RID), f.since(1106)),
        (Some(Some(NOON)), Some(Some(h(102))))
    );
}

#[test]
fn a_partial_and_a_complete_table_at_once_differ_in_the_time_they_give() {
    let f = directory();
    f.dc_role(DC2, NOON);
    f.dc_role(DC, NOON);
    // Both are there before either counts.
    for n in [DC, DC2] {
        f.deny_at(n, true, NOON);
    }
    f.groups_at(DC, &[(512, Some(&[RID, 1106]))], NOON, false);
    f.groups_at(DC2, &[(512, Some(&[RID, RID2]))], NOON, true);
    assert_eq!(f.members().len(), 0);
    // Taking both back in one evaluation is not possible, so the partial one is first.
    f.deny_at(DC2, false, m(1));
    assert_eq!((f.baseline(), f.since(RID2)), (None, Some(Some(NOON))));
    f.deny_at(DC, false, m(1));
    assert_eq!(f.baseline(), Some(NOON));
    assert_eq!(f.since(1106), Some(None));
    assert_eq!(
        (f.since(RID), f.since(RID2)),
        (Some(Some(NOON)), Some(Some(NOON)))
    );
    drop(f);

    // Two complete ones at once: the earlier time is that of the baseline.
    let f = directory();
    f.dc_role(DC, NOON);
    f.dc_role(DC2, NOON);
    f.deny_at(DC, true, NOON);
    f.groups_at(DC, &[(512, Some(&[RID]))], NOON, false);
    f.groups_at(DC2, &[(512, Some(&[RID, RID2]))], m(10), false);
    assert_eq!(f.baseline(), Some(m(10)));
    f.deny_at(DC, false, m(11));
    assert_eq!(f.baseline(), Some(m(10)));
    assert_eq!((f.since(RID), f.since(RID2)), (Some(None), Some(None)));
}

#[test]
fn an_unusable_table_counts_for_nothing() {
    // Of a time when the key of the endpoint counted as duplicated, until NOON.
    for (late, count) in [(0, 0), (1, 1)] {
        let f = directory();
        f.store
            .record_dai_duplicate_key(id(DC), NOON - DAY, NOON - HOUR)
            .unwrap();
        f.dc_role(DC, NOON + 1);
        f.groups_at(DC, &[(512, Some(&[RID]))], NOON + late, false);
        assert_eq!(f.members().len(), count);
    }
    // The os table is usable for 30 days.
    for (late, added) in [(0, true), (1, false)] {
        let f = directory();
        f.dc_role(DC, NOON);
        f.groups_at(DC, &[(512, Some(&[RID]))], NOON + 30 * DAY + late, false);
        assert_eq!(f.members().len() == 1, added);
        // Then the endpoint is a controller again, which brings the table in.
        f.confirm(DC, DaiHostTable::Os, NOON + 30 * DAY + 2);
        assert_eq!(f.since(RID), Some(None));
    }
}

#[test]
fn only_confirmed_domain_controllers_change_members() {
    for role in [Some("member_server"), Some("workstation"), None] {
        let f = directory();
        f.put_os(DC, role, Some(DNS), NOON);
        f.groups_at(DC, &[(512, Some(&[RID])), (544, Some(&[RID]))], NOON, false);
        for number in [512, 544] {
            f.event(DC, number, RID2, true, m(1));
        }
        assert_eq!((f.members().len(), f.baselines().len()), (0, 0));
        assert_eq!(f.records_in(State::Applied), 2);
    }
    // Without an os table nothing tells yet, but what does nothing anyway does not wait.
    let f = directory();
    f.groups_at(DC, &[(512, Some(&[RID]))], NOON, false);
    f.event(DC, 512, RID, true, m(1));
    f.event(DC, 513, RID, true, m(1));
    assert_eq!(f.members().len(), 0);
    assert_eq!(
        (f.records_in(State::Waiting), f.records_in(State::Applied)),
        (1, 1)
    );
    f.dc_role(DC, m(2));
    assert_eq!(f.since(RID), Some(None));
}

// ---- Events ----

#[test]
fn an_event_of_each_privileged_group_counts_and_of_no_other() {
    let f = directory();
    f.dc_role(DC, NOON);
    f.groups_at(DC, &[], NOON, false);
    for number in [512, 518, 519, 544, 551, 513, 545] {
        f.event(DC, number, RID, true, m(5));
    }
    let foreign = event(DC, &group_in(SID2, 512), &sid(RID), true, m(5));
    let nobody = event(DC, &group(512), "", true, m(5));
    f.events_at(&[foreign, nobody], m(5));
    assert_eq!(f.members().len(), GROUPS.len());
    assert_eq!(f.records_in(State::Applied), 9);
    for number in GROUPS {
        let row = f.member(number, RID).unwrap();
        assert_eq!((row.first_seen, row.added), (m(5), Some(m(5))));
        assert_eq!(row.actor.unwrap().sid, Some(sid(500)));
        assert_eq!(row.brought_by, Some(Teller::Event));
    }
    // No account is made of a member or an actor.
    assert_eq!(f.account_list(), Vec::<String>::new());
}

#[test]
fn without_tables_the_latest_event_decides_in_and_across_slots() {
    // Within one slot, and in two of them.
    for apart in [0, 10] {
        for added_last in [true, false] {
            let events = [(m(5), !added_last), (m(6 + apart), added_last)]
                .map(|(time, added)| event(DC, &group(512), &sid(RID), added, time));
            for reversed in [false, true] {
                let f = directory();
                f.dc_role(DC, NOON);
                let mut order = events.to_vec();
                if reversed {
                    order.reverse();
                }
                for observation in &order {
                    f.events_at(std::slice::from_ref(observation), m(30));
                }
                let row = f.member(512, RID).unwrap();
                assert_eq!(row.is_current(), added_last);
                if added_last {
                    assert_eq!(row.added, Some(m(6 + apart)));
                }
                // Sent again, they change nothing.
                let before = f.privileged_rows();
                f.events_at(&events, m(31));
                assert_eq!(f.privileged_rows(), before);
            }
        }
    }
    // At one time the addition counts.
    for added_first in [true, false] {
        let f = directory();
        f.dc_role(DC, NOON);
        for added in [added_first, !added_first] {
            f.event(DC, 512, RID, added, m(5));
        }
        assert_eq!(f.since(RID), Some(Some(m(5))));
    }
}

#[test]
fn a_removal_counts_only_without_a_recent_table() {
    let f = directory();
    f.dc_role(DC, NOON);
    f.groups_at(DC, &[(512, Some(&[RID]))], NOON, false);
    let before = f.members();
    // Neither of a member nor of a SID without a row, which a forged one would hide.
    f.event(DC, 512, RID, false, h(3));
    f.event(DC, 512, RID2, false, h(3));
    assert_eq!(f.members(), before);
    f.groups_at(DC, &[(512, Some(&[RID, RID2]))], m(181), false);
    assert_eq!(f.since(RID2), Some(Some(m(181))));
    drop(f);

    // The table is too old then, or a partial one.
    let f = directory();
    f.dc_role(DC, NOON);
    f.groups_at(DC, &[(512, Some(&[RID]))], NOON, false);
    f.event(DC, 512, RID, false, m(181));
    f.event(DC, 512, RID2, false, m(181));
    assert_eq!(f.removed(RID), Some((m(181), Teller::Event)));
    // An earlier addition that arrives later does not bring it in.
    f.event(DC, 512, RID2, true, m(180));
    assert_eq!(f.removed(RID2), Some((m(181), Teller::Event)));
    f.groups_at(DC, &[(512, Some(&[1106]))], m(182), true);
    f.event(DC, 512, 1106, false, m(183));
    assert_eq!(f.removed(1106), Some((m(183), Teller::Event)));
}

#[test]
fn an_event_without_a_time_has_that_of_its_observation() {
    let f = directory();
    f.dc_role(DC, NOON);
    let mut observation = event(DC, &group(512), &sid(RID), true, m(5));
    observation.last_seen = m(6);
    if let DaiHostObservationBody::DcGroupMember { time, .. } = &mut observation.body {
        *time = None;
    }
    f.events_at(&[observation], m(7));
    assert_eq!(f.since(RID), Some(Some(m(6))));
}

#[test]
fn an_addition_gives_a_current_member_its_time_and_actor() {
    let f = directory();
    f.dc_role(DC, NOON);
    // Before the first table of either kind.
    f.event(DC, 512, RID, true, m(5));
    f.groups_at(DC, &[(512, Some(&[RID]))], m(10), true);
    f.groups_at(DC, &[(512, Some(&[RID, RID2]))], m(20), false);
    let row = f.member(512, RID).unwrap();
    assert_eq!((row.added, row.actor.is_some()), (Some(m(5)), true));
    // One that was there before gets the time of an event, also an earlier one.
    assert_eq!(f.since(RID2), Some(None));
    f.event(DC, 512, RID2, true, m(1));
    let row = f.member(512, RID2).unwrap();
    assert_eq!((row.added, row.actor.is_some()), (Some(m(1)), true));
    assert_eq!(row.first_seen, m(1));
    // If a table shows it first, the time is that of the table and the actor unknown.
    f.groups_at(DC, &[(512, Some(&[RID, RID2, 1106]))], m(90), false);
    f.event(DC, 512, 1106, true, m(80));
    let row = f.member(512, 1106).unwrap();
    assert_eq!((row.added, row.actor), (Some(m(90)), None));
}

#[test]
fn a_controller_without_a_group_table_is_of_one_domain() {
    let f = directory();
    f.dc_role(DC, NOON);
    let of = |domain: &str, rid| event(DC, &group_in(domain, 512), &sid(rid), true, m(5));
    f.events_at(&[of(SID, RID)], m(5));
    // The first event told its domain, which no other one changes.
    f.events_at(&[of(SID2, RID)], m(5));
    assert_eq!(f.members().len(), 1);
    assert_eq!(f.endpoint(DC).dc_domains, [SID]);
    // Its table does.
    let table = table_of(DC, rows_in(SID2, &[]), m(10), false);
    store_table_in(&f.dai(), &table);
    f.events_at(&[of(SID2, RID), of(SID, RID2)], m(11));
    assert_eq!(f.members().len(), 2);
    assert_eq!(f.endpoint(DC).dc_domains, [SID, SID2]);
    assert_eq!(f.member(512, RID2), None);
    // Without a usable one it is of the last domain again.
    f.dc_role(DC, NOON + 40 * DAY);
    let late = NOON + 40 * DAY;
    for (domain, count) in [(SID, 2), (SID2, 3)] {
        let event = event(DC, &group_in(domain, 512), &sid(RID2), true, late);
        f.events_at(&[event], late);
        assert_eq!(f.members().len(), count);
    }
}

impl Fixture {
    fn endpoint(&self, n: u128) -> super::super::super::super::endpoint::EndpointRow {
        self.dai().endpoint_row(CUSTOMER, id(n)).unwrap().unwrap()
    }
}

#[test]
fn an_event_that_names_no_domain_waits_for_the_group_table() {
    let f = directory();
    f.dc_role(DC, NOON);
    // Its domain is known by then, but the table has to give it.
    f.event(DC, 512, RID, true, m(1));
    for number in [544, 551] {
        f.event(DC, number, RID, true, m(1));
    }
    assert_eq!((f.records_in(State::Waiting), f.members().len()), (2, 1));
    let before = f.rows(DAI_HOST_OBSERVATIONS);
    // A table that gives no domain, and a denial, release nothing.
    store_table_in(
        &f.dai(),
        &table_of(DC, group_rows(&["S-1-5-32-544"]), m(2), false),
    );
    for minute in 3..6 {
        f.deny_at(DC, minute % 2 == 0, m(minute));
        f.process_dc(&[DC], m(minute));
        assert!(!f.apply_once(m(minute)));
        assert_eq!(f.rows(DAI_HOST_OBSERVATIONS), before);
    }
    f.groups_at(DC, &[(544, Some(&[RID]))], m(10), true);
    f.process_dc(&[DC], m(11));
    assert_eq!(f.records_in(State::Unapplied), 2);
    f.apply_dc_log(m(11));
    assert_eq!(f.records_in(State::Applied), 3);
    assert_eq!(f.member(551, RID).unwrap().added, Some(m(1)));
    // The table told of this one first.
    assert_eq!(f.member(544, RID).unwrap().added, Some(m(10)));
}

impl Fixture {
    /// Applies host observations once at `now`, and returns whether any were left.
    fn apply_once(&self, now: i64) -> bool {
        self.store
            .apply_dai_host_observations(CUSTOMER, 500, now)
            .unwrap()
    }
}

#[test]
fn a_waiting_event_ends_with_the_role_or_the_switch() {
    for by_role in [true, false] {
        let f = directory();
        f.dc_role(DC, NOON);
        f.event(DC, 544, RID, true, m(1));
        assert_eq!(f.records_in(State::Waiting), 1);
        if by_role {
            f.put_os(DC, Some("member_server"), None, m(2));
        } else {
            f.switch(true, &[Kind::DcLog], m(2));
        }
        f.process_dc(&[DC], m(3));
        f.apply_dc_log(m(3));
        assert_eq!(f.records_in(State::Applied), 1);
        assert_eq!(f.members().len(), 0);
    }
    // Like any observation it goes after 7 days.
    let f = directory();
    f.dc_role(DC, NOON);
    f.event(DC, 544, RID, true, m(1));
    f.retention(m(1) + 7 * DAY);
    assert_eq!(f.records_in(State::Waiting), 1);
    f.retention(m(1) + 7 * DAY + 1);
    assert_eq!(f.records_in(State::Waiting), 0);
}

#[test]
fn many_waiting_events_do_not_hold_up_the_tickets_behind_them() {
    let f = directory();
    let count = ROWS_PER_TRANSACTION + 5;
    // All wait for the os table, the tickets in the slots behind the events.
    let events = (0..count)
        .map(|n| {
            event(
                DC,
                "S-1-5-32-544",
                &sid(u32::try_from(n).unwrap()),
                true,
                NOON,
            )
        })
        .collect();
    f.dai()
        .store_host_observations(&batch(Kind::DcLog, NOON, 1, events), NOON)
        .unwrap();
    let tickets = [RID, RID2].map(|rid| Tk {
        rid: Some(rid),
        ..ALICE.at(m(5))
    });
    send_in(&f.dai(), &tickets, 2, m(5));
    f.apply_dc_log(m(6));
    assert_eq!(f.records_in(State::Waiting), count + 2);
    f.dc_role(DC, m(7));
    f.process_dc(&[DC], m(7));
    assert_eq!(f.records_in(State::Unapplied), 2);
    f.apply_dc_log(m(7));
    // And again, with nothing but them.
    f.process_dc(&[DC], m(8));
    assert_eq!(
        (f.records_in(State::Waiting), f.records_in(State::Applied)),
        (count, 2)
    );
    f.groups_at(DC, &[], m(9), false);
    f.process_dc(&[DC], m(9));
    assert_eq!(f.records_in(State::Unapplied), count);
}

#[test]
fn one_application_looks_for_the_tables_once() {
    let f = directory();
    f.dc_role(DC, NOON);
    f.groups_at(DC, &[(512, Some(&[RID]))], NOON, false);
    let events: Vec<_> = (0..20)
        .map(|n| event(DC, &group(GROUPS[n % 5]), &sid(RID), n % 2 == 0, m(5)))
        .collect();
    send_events_in(&f.dai(), &events, m(6));
    DC_TABLE_SCANS.with(|count| count.set(0));
    f.apply_dc_log(m(6));
    assert_eq!(DC_TABLE_SCANS.with(Cell::get), 1);
}

// ---- Switches ----

#[test]
fn turning_off_and_on_sets_a_new_baseline_and_keeps_the_members() {
    let all = [
        Kind::DcLog,
        Kind::WindowsLogon,
        Kind::LinuxLogon,
        Kind::HostState,
    ];
    // Which switch, and for how long: for minutes, or for longer than a table is recent.
    for by_kind in [true, false] {
        for off in [MINUTE, 5 * HOUR] {
            let switched_off = || {
                let f = directory();
                f.dc_role(DC, NOON);
                // One each that was there before, that a table and that an event added.
                f.groups_at(DC, &[(512, Some(&[1, 9]))], NOON, false);
                f.groups_at(DC, &[(512, Some(&[1, 2, 9]))], h(1), false);
                f.event(DC, 512, 3, true, m(61));
                f.groups_at(DC, &[(512, Some(&[1, 2, 3, 9]))], h(2), false);
                let before = f.members();
                if by_kind {
                    f.switch(true, &all[..3], h(2) + 1);
                } else {
                    f.switch(false, &all, h(2) + 1);
                }
                assert_eq!((f.baseline(), f.members()), (None, before));
                f
            };
            // Taking a denial back evaluates nothing meanwhile.
            let f = switched_off();
            f.deny_at(DC, true, h(2) + 2);
            f.deny_at(DC, false, h(2) + 3);
            assert_eq!((f.members().len(), f.baseline()), (0, None));
            drop(f);

            let f = switched_off();
            let before = f.members();
            let on = h(2) + 1 + off;
            f.switch(true, &all, on);
            // A table from before does not count, whatever has it looked at.
            f.dc_role(DC, on + 1);
            let late = table_of(
                DC,
                rows_in(SID, &[(512, Some(&[1, 2, 3, 4]))]),
                on - 1,
                false,
            );
            f.dai().store_host_snapshot(&late, on + 1).unwrap();
            assert_eq!((f.baseline(), f.members()), (None, before));
            // The first one after it does: 4 was added, and 9 removed, meanwhile.
            let time = on + 2 * MINUTE;
            f.groups_at(DC, &[(512, Some(&[1, 2, 3, 4]))], time, false);
            assert_eq!(f.baseline(), Some(time));
            let added = [1, 2, 3, 4].map(|rid| f.since(rid).unwrap());
            assert_eq!(added, [None, Some(h(1)), Some(m(61)), None]);
            assert_eq!(f.removed(9), Some((time, Teller::Table)));
        }
    }
}

#[test]
fn members_go_only_with_both_kinds_off() {
    for (kinds, stays) in [
        (&[Kind::DcLog][..], true),
        (&[Kind::HostState], true),
        (&[Kind::WindowsLogon], false),
        (&[], false),
    ] {
        let f = directory();
        f.dc_role(DC, NOON);
        f.groups_at(DC, &[(512, Some(&[RID, RID2]))], NOON, false);
        let account = f.sid_named("alice", RID, m(1));
        let bob = f.sid_named("bob", RID2, m(1));
        f.edit_account(bob, None, Some(DaiOperatorPrivilege::Privileged))
            .unwrap();
        f.switch(true, kinds, m(2));
        assert_eq!(f.members().len(), if stays { 2 } else { 0 }, "{kinds:?}");
        assert_eq!(f.groups_of(account).len(), usize::from(stays));
        assert_eq!(f.groups_of(bob).len(), usize::from(stays));
        assert!(f.list_row_of(bob).privileged);
        assert_eq!(f.baseline().is_some(), kinds.contains(&Kind::HostState));
        let changes = f.privilege_changes(account);
        if stays {
            assert_eq!(changes.len(), 1);
        } else {
            let last = (true, false, DaiAccountChangeOrigin::Operator, None);
            assert_eq!(changes.last(), Some(&last));
        }
    }
}

impl Fixture {
    /// Edits `account` at its present revision.
    fn edit_account(
        &self,
        account: Uuid,
        kind: Option<crate::DaiAccountKind>,
        privilege: Option<DaiOperatorPrivilege>,
    ) -> anyhow::Result<DaiAccountListRow> {
        let revision = self.list_row_of(account).revision;
        self.store
            .update_dai_account(CUSTOMER, account, revision, kind, privilege)
    }

    /// Edits the operator value of `account` at the time `now`.
    fn edit_at(&self, account: Uuid, privilege: DaiOperatorPrivilege, now: i64) {
        let revision = self.list_row_of(account).revision;
        self.dai()
            .update_account(CUSTOMER, account, revision, None, Some(privilege), &now)
            .unwrap();
    }
}

// ---- Denial ----

#[test]
fn denying_the_only_controller_forgets_the_domain() {
    // By a table, or by events alone.
    for by_table in [true, false] {
        let f = directory();
        f.dc_role(DC, NOON);
        if by_table {
            f.groups_at(DC, &[(512, Some(&[RID]))], NOON, false);
        } else {
            f.event(DC, 512, RID, true, m(1));
        }
        let account = f.sid_named("alice", RID, m(1));
        assert_eq!(f.groups_of(account).len(), 1);
        f.deny_at(DC, true, m(2));
        assert_eq!((f.members().len(), f.baselines().len()), (0, 0));
        assert_eq!(f.groups_of(account), []);
        let changes = f.privilege_changes(account);
        let last = (true, false, DaiAccountChangeOrigin::Operator, None);
        assert_eq!(changes.last(), Some(&last));
        // Nothing of it counts any more, nor does denying it again.
        let before = f.privileged_rows();
        f.groups_at(DC, &[(512, Some(&[RID]))], m(3), false);
        f.event(DC, 512, RID, true, m(3));
        f.deny_at(DC, true, m(4));
        assert_eq!(f.privileged_rows(), before);
        // Taking it back counts the table at once, as a first one.
        f.deny_at(DC, false, m(5));
        assert_eq!((f.baseline(), f.since(RID)), (Some(m(3)), Some(None)));
        assert_eq!(f.groups_of(account).len(), 1);
    }
}

#[test]
fn denying_one_of_two_leaves_the_domain_to_the_other() {
    let f = directory();
    for (n, members) in [(DC, &[RID, RID2][..]), (DC2, &[RID])] {
        f.dc_role(n, NOON);
        f.groups_at(n, &[(512, Some(members))], NOON, false);
    }
    f.deny_at(DC, true, m(1));
    assert_eq!((f.since(RID), f.since(RID2)), (Some(None), Some(None)));
    assert_eq!(f.baseline(), Some(NOON));
    f.confirm(DC2, DaiHostTable::Group, m(61));
    assert_eq!(f.since(RID), Some(None));
    assert_eq!(f.removed(RID2), Some((m(61), Teller::Table)));
    drop(f);

    // Both are cut off, one has only sent events: the members stay until both are
    // denied.
    let f = directory();
    f.dc_role(DC, NOON);
    f.groups_at(DC, &[(512, Some(&[RID]))], NOON, false);
    f.dc_role(DC2, NOON);
    f.event(DC2, 519, RID, true, m(1));
    f.deny_at(DC, true, NOON + 60 * DAY);
    assert_eq!(f.members().len(), 2);
    f.deny_at(DC2, true, NOON + 60 * DAY);
    assert_eq!((f.members().len(), f.baselines().len()), (0, 0));
}

#[test]
fn a_denial_finds_the_domains_a_controller_had_before() {
    let f = directory();
    f.dc_role(DC, NOON);
    f.groups_at(DC, &[(512, Some(&[RID]))], NOON, false);
    let table = table_of(DC, rows_in(SID2, &[(512, Some(&[RID]))]), m(1), false);
    store_table_in(&f.dai(), &table);
    assert_eq!(f.baselines().len(), 2);
    // The other endpoint keeps one of them.
    f.dc_role(DC2, NOON);
    f.groups_at(DC2, &[(512, Some(&[RID]))], m(1), false);
    f.deny_at(DC, true, m(2));
    assert_eq!(f.baselines().into_keys().collect::<Vec<_>>(), [SID]);
    assert_eq!(f.members().len(), 1);
    f.deny_at(DC2, true, m(2));
    assert_eq!((f.members().len(), f.baselines().len()), (0, 0));
}

#[test]
fn two_denials_at_the_same_time_leave_no_member() {
    let f = directory();
    for n in [DC, DC2] {
        f.dc_role(n, NOON);
        f.groups_at(n, &[(512, Some(&[RID]))], NOON, false);
    }
    set_before_commit_hook(Box::new(|db| {
        open_dai(db)
            .set_dc_denied(CUSTOMER, id(DC2), true, m(1))
            .unwrap();
    }));
    f.deny_at(DC, true, m(1));
    assert_eq!((f.members().len(), f.baselines().len()), (0, 0));
}

#[test]
fn a_controller_that_joins_while_the_domain_is_decided_is_not_missed() {
    let without = |f: &Fixture| {
        f.dc_role(DC, NOON);
        f.groups_at(DC, &[(512, Some(&[RID]))], NOON, false);
        f.dc_role(DC2, NOON);
    };
    // The other endpoint has the member when the table that lacks it is stored.
    let f = directory();
    without(&f);
    set_before_commit_hook(Box::new(|db| {
        let table = table_of(DC2, rows_in(SID, &[(512, Some(&[RID]))]), h(1), false);
        store_table_in(&open_dai(db), &table);
    }));
    f.groups_at(DC, &[(512, Some(&[]))], h(1), false);
    assert_eq!(f.since(RID), Some(None));
    drop(f);
    // It joins while the only one before it is denied.
    let f = directory();
    without(&f);
    set_before_commit_hook(Box::new(|db| {
        let table = table_of(DC2, rows_in(SID, &[(512, Some(&[RID]))]), h(1), false);
        store_table_in(&open_dai(db), &table);
    }));
    f.deny_at(DC, true, h(1));
    assert_eq!(f.members().len(), 1);
    assert_eq!(f.baseline(), Some(NOON));
}

#[test]
fn a_removal_that_races_the_first_table_of_another_controller_has_no_effect() {
    let f = directory();
    f.dc_role(DC, NOON);
    f.groups_at(DC, &[(512, Some(&[RID]))], NOON, false);
    // No table is recent when the removal is applied, and one is before it commits. That
    // one changes no member and no baseline.
    let removal = event(DC, &group(512), &sid(RID), false, h(5));
    send_events_in(&f.dai(), &[removal], h(5));
    set_before_commit_hook(Box::new(|db| {
        let dai = open_dai(db);
        let os = os_rows(CONTROLLER, Some(DNS));
        store_table_in(&dai, &table_of(DC2, os, h(5), false));
        let groups = rows_in(SID, &[(512, Some(&[RID]))]);
        store_table_in(&dai, &table_of(DC2, groups, h(5), false));
    }));
    f.apply_dc_log(h(5));
    assert_eq!(f.since(RID), Some(None));
}
