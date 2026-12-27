//! Tests of the check `privileged_group_added`: which members match, its source, its
//! baselines, failures and races, what it reports, and its reads, retention and
//! deletion.

use std::sync::mpsc;

use anyhow::bail;

use super::super::super::super::super::{
    account::{name_key, set_accounts_scanned_hook},
    check::{CheckPoint, check_key, set_check_hook},
    device::device_key,
    netbios::set_netbios_replaced_hook,
};
use super::*;
use crate::{
    DaiAccountMatch, DaiAccountMatchKey, DaiCheckError, DaiCheckStatus, DaiChecks, DaiCriticality,
    DaiDeviceCheck as Check, DaiDeviceFilter, DaiFeedAccount, DaiFeedChange, DaiFeedChangeKind,
    DaiFeedEntry, DaiFeedOrder, DaiFeedRequest, DaiNetbiosRealm, DaiPage, DaiResolveItem,
    DaiResolveOptions, DaiResolveWhen,
    tables::{DAI_CHANGE_FEED, DAI_CHANGE_FEED_HEADS, DAI_CHECK_ACCOUNT_MATCHES, DAI_CHECK_STATE},
};

const ADDED: Check = Check::PrivilegedGroupAdded;
const ALL_KINDS: [Kind; 4] = [
    Kind::DcLog,
    Kind::WindowsLogon,
    Kind::LinuxLogon,
    Kind::HostState,
];
/// The learning period: 7 days.
const LEARNING: i64 = 7 * DAY;
const NONE: [(u32, u32, i64, i64); 0] = [];
const SILENT: [(u32, Option<Uuid>); 0] = [];

/// Returns [`directory`] whose learning period ended long ago and whose endpoint [`DC`]
/// is a domain controller by its os table.
fn learned() -> Fixture {
    let f = directory();
    enable_at(&f, NOON - 60 * DAY);
    f.dc_role(DC, NOON);
    f
}

/// Returns [`learned`] with the baseline of the domain, no member and one finished
/// evaluation at [`NOON`], the baseline of the check.
fn watched() -> Fixture {
    let f = learned();
    f.groups_at(DC, &[(512, Some(&[]))], NOON, false);
    f.evaluate_at(NOON);
    f
}

/// Has the next evaluation call `act` with the store at `point`.
fn at(f: &Fixture, point: CheckPoint, act: impl FnOnce(&Dai<'_>) + 'static) {
    let store = Rc::clone(&f.store);
    set_check_hook(
        point,
        Box::new(move |_| {
            act(&store.dai());
            Ok(())
        }),
    );
}

/// Has the next evaluation fail at `point`.
fn fail_at(point: CheckPoint) {
    set_check_hook(point, Box::new(|_| bail!("stopped")));
}

fn last_part(sid: &str) -> u32 {
    sid.rsplit('-').next().unwrap().parse().unwrap()
}

/// Stores and applies that `rid` was added to Domain Admins, or removed, at `time`.
fn event_in(dai: &Dai<'_>, rid: u32, added: bool, time: i64) {
    send_events_in(dai, &[event(DC, &group(512), &sid(rid), added, time)], time);
    while dai.apply_host_observations(CUSTOMER, 500, time).unwrap() {}
}

fn map_corp(dai: &Dai<'_>, now: i64) {
    let revision = dai.netbios_realms(CUSTOMER).unwrap().revision;
    let entry = DaiNetbiosRealm {
        domain: "CORP".to_string(),
        realm: DNS.to_string(),
    };
    dai.replace_netbios_realms(CUSTOMER, revision, &[entry], now)
        .unwrap();
}

fn configure_in(dai: &Dai<'_>, edit: impl FnOnce(&mut DaiChecks)) -> anyhow::Result<()> {
    let stored = dai.customer_checks(CUSTOMER, NOON).unwrap().settings;
    let mut checks = stored.checks;
    edit(&mut checks);
    dai.set_check_settings(CUSTOMER, stored.revision, &checks, &NOON)
        .map(|_| ())
}

fn set_enabled(dai: &Dai<'_>, on: bool) {
    configure_in(dai, |checks| checks.privileged_group_added.enabled = on).unwrap();
}

fn switch_in(dai: &Dai<'_>, on: bool, now: i64) {
    let stored = dai.settings(CUSTOMER).unwrap();
    let update = DaiSettingsUpdate {
        device_account_identification: on,
        observation_kinds: stored.enabled_observation_kinds(),
        inactivity_multiplier: stored.inactivity_multiplier,
        no_lease_inactivity_secs: stored.no_lease_inactivity_secs,
        evidence_aging_secs: stored.evidence_aging_secs,
        kerberos_preauth_realms: stored.kerberos_preauth_realms,
        coverage_alert_percent: None,
        history_retention_days: None,
        host_kinds: None,
    };
    dai.set_settings(CUSTOMER, stored.revision, &update, &now)
        .unwrap();
}

fn matches_page(
    from: Option<DaiAccountMatchKey>,
    direction: DaiPageDirection,
    limit: usize,
) -> DaiPageRequest<DaiAccountMatchKey> {
    DaiPageRequest {
        from,
        direction,
        limit,
    }
}

impl Fixture {
    fn evaluate_at(&self, now: i64) {
        self.store.evaluate_dai_checks(CUSTOMER, now).unwrap();
    }

    fn fail_evaluation(&self, now: i64) {
        self.store.evaluate_dai_checks(CUSTOMER, now).unwrap_err();
    }

    /// Returns the stored matches: the last parts of the SIDs of the group and the
    /// member, the first match time and the time of addition.
    fn matched(&self) -> Vec<(u32, u32, i64, i64)> {
        self.dai()
            .account_matches_in(&self.db().snapshot(), CUSTOMER)
            .unwrap()
            .into_iter()
            .map(|(of, row)| {
                (
                    last_part(&of.group),
                    last_part(&of.member),
                    row.first_matched_at,
                    row.added,
                )
            })
            .collect()
    }

    /// Returns the account the only stored match names.
    fn matched_account(&self) -> Option<Uuid> {
        let matches = self
            .dai()
            .account_matches_in(&self.db().snapshot(), CUSTOMER)
            .unwrap();
        assert_eq!(matches.len(), 1);
        matches.into_values().next().unwrap().account
    }

    fn feed_by(&self, kinds: Option<Vec<DaiFeedChangeKind>>) -> Vec<DaiFeedEntry> {
        let request = DaiFeedRequest {
            order: DaiFeedOrder::OldestFirst,
            from: None,
            limit: 500,
            kinds,
            recorded: None,
        };
        self.store
            .dai_change_feed(CUSTOMER, &request, NOON)
            .unwrap()
            .changes
    }

    /// Returns the changes of the check in the feed, in order: the last part of the SID
    /// of the group and the account.
    fn announced(&self) -> Vec<(u32, Option<Uuid>)> {
        self.feed_by(Some(vec![DaiFeedChangeKind::CheckMatched]))
            .into_iter()
            .map(|entry| match entry.change {
                DaiFeedChange::AccountCheckMatched {
                    check: ADDED,
                    group,
                    account,
                } => (last_part(&group), account.map(|account| account.account)),
                other => panic!("not of the check: {other:?}"),
            })
            .collect()
    }

    fn status(&self, now: i64) -> DaiCheckStatus {
        self.status_of(CUSTOMER, now)
    }

    fn status_of(&self, customer: u32, now: i64) -> DaiCheckStatus {
        let checks = self.store.dai_checks(customer, now).unwrap();
        let mut statuses = checks.statuses.into_iter();
        statuses.find(|status| status.check == ADDED).unwrap()
    }

    fn has_source(&self, now: i64) -> bool {
        self.status(now).has_source
    }

    /// Returns the number of matching members the last finished evaluation counted.
    fn counted_members(&self) -> Option<usize> {
        let evaluation = self.status(NOON).last_evaluation?;
        assert_eq!(evaluation.not_judged, BTreeMap::new());
        Some(evaluation.matches)
    }

    fn entry_page(&self, request: &DaiPageRequest<DaiAccountMatchKey>) -> DaiPage<DaiAccountMatch> {
        self.store
            .dai_account_check_matches(CUSTOMER, request)
            .unwrap()
    }

    fn entries(&self) -> Vec<DaiAccountMatch> {
        self.entry_page(&matches_page(None, DaiPageDirection::Forward, 1_000))
            .rows
    }

    /// Confirms the os and group tables of [`DC`] at `time`.
    fn confirm_both(&self, time: i64) {
        for table in [DaiHostTable::Os, DaiHostTable::Group] {
            self.confirm(DC, table, time);
        }
    }
}

// ---- What matches ----

#[test]
fn an_addition_matches_for_the_days_set() {
    for days in [1, 7, 30] {
        let f = watched();
        configure_in(&f.dai(), |c| c.privileged_group_added.days = days).unwrap();
        f.evaluate_at(NOON);
        f.groups_at(DC, &[(512, Some(&[RID]))], h(1), false);
        f.evaluate_at(h(1));
        assert_eq!(f.matched(), [(512, RID, h(1), h(1))]);
        assert_eq!(f.announced(), [(512, None)]);
        let last = h(1) + i64::from(days) * DAY;
        f.confirm_both(last);
        f.evaluate_at(last);
        assert_eq!(f.matched(), [(512, RID, h(1), h(1))], "{days}");
        f.evaluate_at(last + 1);
        assert_eq!(f.matched(), NONE, "{days}");
        // An end is not reported.
        assert_eq!(f.announced().len(), 1);
        assert_eq!(f.counted_members(), Some(0));
    }
}

#[test]
fn members_from_the_baseline_of_the_domain_never_match() {
    let f = learned();
    f.groups_at(DC, &[], NOON, true);
    f.evaluate_at(NOON);
    // An event and a partial table are there before the first complete table.
    f.event(DC, 512, RID, true, m(1));
    f.groups_at(DC, &[(518, Some(&[RID]))], m(2), true);
    assert_eq!(f.baseline(), None);
    f.evaluate_at(m(3));
    let early = [(512, RID, m(3), m(1)), (518, RID, m(3), m(2))];
    assert_eq!(f.matched(), early);
    assert_eq!(f.announced(), [(512, None), (518, None)]);
    let groups: Groups<'_> = &[(512, Some(&[RID, RID2])), (518, Some(&[RID]))];
    f.groups_at(DC, groups, h(1), false);
    assert_eq!(f.baseline(), Some(h(1)));
    f.evaluate_at(h(1));
    assert_eq!(f.matched(), early, "one the baseline brought in is none");

    // Nor do those of a new baseline, after `HostState` was off.
    f.switch(true, &ALL_KINDS[..3], h(1) + 1);
    f.switch(true, &ALL_KINDS, h(1) + 1);
    assert_eq!(f.baselines(), BTreeMap::new());
    f.dc_role(DC, h(2));
    let groups: Groups<'_> = &[(512, Some(&[RID, RID2, 1106])), (518, Some(&[RID]))];
    f.groups_at(DC, groups, h(2), false);
    assert_eq!(f.baseline(), Some(h(2)));
    f.evaluate_at(h(2));
    let since: Vec<_> = f.matched().into_iter().map(|row| (row.0, row.1)).collect();
    assert_eq!(since, [(512, RID), (518, RID)]);
    // One a later table brings in is reported.
    let groups: Groups<'_> = &[(512, Some(&[RID, RID2, 1106, 1107])), (518, Some(&[RID]))];
    f.groups_at(DC, groups, h(3), false);
    f.evaluate_at(h(3));
    assert!(f.matched().contains(&(512, 1107, h(3), h(3))));
    assert_eq!(f.announced().len(), 3);
}

#[test]
fn a_group_a_machine_and_an_account_kept_unprivileged_match_too() {
    let f = watched();
    let alice = f.sid_named("alice", RID, m(1));
    let machine = f.sid_named("pc01$", RID2, m(1));
    f.event(DC, 512, RID, true, m(2));
    let revision = f.list_row_of(alice).revision;
    let unprivileged = Some(DaiOperatorPrivilege::NotPrivileged);
    f.store
        .update_dai_account(CUSTOMER, alice, revision, None, unprivileged)
        .unwrap();
    assert!(!f.list_row_of(alice).privileged);
    // Domain Users.
    f.event(DC, 512, 513, true, m(3));
    f.event(DC, 512, RID2, true, m(3));
    f.evaluate_at(m(4));
    let matched: Vec<_> = f.matched().into_iter().map(|row| row.1).collect();
    assert_eq!(matched, [RID, RID2, 513]);
    let groups: Vec<_> = f
        .entries()
        .into_iter()
        .map(|entry| (entry.account.map(|account| account.account), entry.is_group))
        .collect();
    assert_eq!(groups.len(), 3);
    for expected in [(Some(alice), false), (Some(machine), false), (None, true)] {
        assert!(groups.contains(&expected), "{expected:?}");
    }
}

#[test]
fn a_member_that_is_added_again_is_reported_again() {
    for evaluated_between in [true, false] {
        // Removed and added by events, while no recent table tells.
        let f = watched();
        f.event(DC, 512, RID, true, h(4));
        f.evaluate_at(h(4));
        f.event(DC, 512, RID, false, h(5));
        if evaluated_between {
            f.evaluate_at(h(5));
            assert_eq!(f.matched(), NONE);
        }
        f.event(DC, 512, RID, true, h(6));
        f.evaluate_at(h(7));
        assert_eq!(f.matched(), [(512, RID, h(7), h(6))]);
        assert_eq!(f.announced().len(), 2, "{evaluated_between}");
        drop(f);

        // Removed and brought back by tables.
        let f = watched();
        f.groups_at(DC, &[(512, Some(&[RID]))], h(1), false);
        f.evaluate_at(h(1));
        f.groups_at(DC, &[(512, Some(&[]))], h(2), false);
        if evaluated_between {
            f.evaluate_at(h(2));
            assert_eq!(f.matched(), NONE);
        }
        f.groups_at(DC, &[(512, Some(&[RID]))], h(6), false);
        f.evaluate_at(h(6));
        assert_eq!(f.matched(), [(512, RID, h(6), h(6))]);
        assert_eq!(f.announced().len(), 2, "{evaluated_between}");
        drop(f);

        // A table contradicts a removal event: the member was there all along.
        let f = watched();
        f.event(DC, 512, RID, true, h(4));
        f.evaluate_at(h(4));
        f.event(DC, 512, RID, false, h(5));
        if evaluated_between {
            f.evaluate_at(h(5));
        }
        f.groups_at(DC, &[(512, Some(&[RID]))], h(9), false);
        f.evaluate_at(h(9));
        let (first, reported) = if evaluated_between {
            (h(9), 2)
        } else {
            (h(4), 1)
        };
        assert_eq!(f.matched(), [(512, RID, first, h(4))]);
        assert_eq!(f.announced().len(), reported);
    }
}

#[test]
fn a_member_of_two_groups_has_two_matches_and_counts_once() {
    let f = watched();
    let alice = f.sid_named("alice", RID, m(1));
    f.event(DC, 512, RID, true, h(4));
    f.event(DC, 544, RID, true, h(4));
    f.evaluate_at(h(4));
    let both = [(512, RID, h(4), h(4)), (544, RID, h(4), h(4))];
    assert_eq!(f.matched(), both);
    assert_eq!(f.announced(), [(512, Some(alice)), (544, Some(alice))]);
    assert_eq!(f.counted_members(), Some(1));
    let page = f.entry_page(&matches_page(None, DaiPageDirection::Forward, 10));
    assert_eq!((page.rows.len(), page.total), (2, 2));
    f.event(DC, 512, RID, false, h(5));
    f.evaluate_at(h(5));
    assert_eq!(f.matched(), both[1..]);
    assert_eq!(f.announced().len(), 2);
    assert_eq!(f.counted_members(), Some(1));
}

#[test]
fn an_account_that_becomes_known_later_is_no_new_match() {
    let f = watched();
    f.event(DC, 512, RID, true, m(1));
    f.evaluate_at(m(2));
    assert_eq!(f.matched_account(), None);
    let alice = f.sid_named("alice", RID, m(3));
    f.evaluate_at(m(4));
    assert_eq!(f.matched_account(), Some(alice));
    assert_eq!(f.matched(), [(512, RID, m(2), m(1))]);
    // The change stays as it was reported.
    assert_eq!(f.announced(), [(512, None)]);
    // The directory renames the account: the SID leads to another one.
    let alicia = f.sid_named("alicia", RID, m(5));
    assert_ne!(alicia, alice);
    f.evaluate_at(m(6));
    assert_eq!(f.matched_account(), Some(alicia));
    assert_eq!(f.announced().len(), 1);
}

#[test]
fn an_earlier_addition_or_another_actor_is_no_new_match() {
    let f = watched();
    // A table tells of the member, and then the event does, seen a minute before.
    f.groups_at(DC, &[(512, Some(&[RID]))], h(1), false);
    f.evaluate_at(h(1));
    assert_eq!(f.entries()[0].actor, None);
    f.event(DC, 512, RID, true, h(1));
    f.evaluate_at(h(2));
    let actor = f.entries()[0].actor.clone().unwrap();
    assert_eq!((actor.name.as_str(), actor.sid), ("admin", Some(sid(500))));
    assert_eq!(f.matched(), [(512, RID, h(1), h(1))]);
    // An earlier time of addition, as if the row had been corrected.
    let of = Membership {
        domain: SID.to_string(),
        group: group(512),
        member: sid(RID),
    };
    let mut row = f.member(512, RID).unwrap();
    row.added = Some(m(30));
    let mut keys = f.rows(DAI_PRIVILEGED_MEMBERS);
    let (key, _) = keys.remove(0);
    assert_eq!(decode_member_key(&key).unwrap().1, of);
    let dai = f.dai();
    dai.write(|txn| Dai::put_row(txn, &dai.privileged_members, &key, &row))
        .unwrap();
    f.evaluate_at(h(3));
    assert_eq!(f.matched(), [(512, RID, h(1), m(30))]);
    assert_eq!(f.announced().len(), 1);
}

// ---- The source ----

#[test]
fn only_a_confirmed_controller_that_tells_of_groups_is_a_source() {
    const MONTH: i64 = 30 * DAY;
    let f = directory();
    assert_eq!(
        (f.status(NOON).enabled, f.has_source(NOON)),
        (true, false),
        "on without a source"
    );
    // The os table alone tells nothing of a group.
    f.dc_role(DC, NOON);
    assert!(!f.has_source(NOON));
    f.groups_at(DC, &[(512, Some(&[]))], NOON, true);
    assert!(f.has_source(NOON));
    f.confirm(DC, DaiHostTable::Os, h(1));
    assert!(f.has_source(NOON + MONTH));
    assert!(
        !f.has_source(NOON + MONTH + 1),
        "the group table is too old"
    );
    f.deny_at(DC, true, h(1));
    assert!(!f.has_source(h(1)));
    f.deny_at(DC, false, h(1));
    assert!(f.has_source(h(1)));
    f.host_state(false);
    assert!(!f.has_source(h(1)));
    f.host_state(true);
    assert!(f.has_source(h(1)));
    drop(f);

    // Only a record of the log.
    let f = directory();
    f.dc_role(DC, NOON);
    f.event(DC, 512, RID, true, NOON);
    f.confirm(DC, DaiHostTable::Os, h(1));
    assert!(f.has_source(NOON + MONTH));
    assert!(!f.has_source(NOON + MONTH + 1));
    // Another customer has none.
    assert!(!f.status_of(OTHER, NOON).has_source);
}

#[test]
fn a_table_from_while_the_key_was_duplicated_is_no_source() {
    let f = directory();
    f.dc_role(DC, h(1));
    f.groups_at(DC, &[(512, Some(&[]))], NOON, false);
    let dai = f.dai();
    let until = |time| {
        dai.write(|txn| {
            dai.change_endpoint(txn, CUSTOMER, id(DC), |row| {
                row.key_duplicated_until = Some(time);
            })
        })
        .unwrap();
    };
    until(NOON - 1);
    assert!(f.has_source(h(1)));
    until(NOON);
    assert!(!f.has_source(h(1)));
}

#[test]
fn a_check_that_loses_its_source_starts_with_a_baseline() {
    let f = watched();
    f.event(DC, 512, RID, true, m(1));
    f.evaluate_at(m(2));
    assert_eq!(f.announced().len(), 1);
    f.deny_at(DC2, true, m(3));
    // `HostState` off leaves the members, and no confirmed controller.
    f.host_state(false);
    f.evaluate_at(m(4));
    assert_eq!((f.matched(), f.counted_members()), (NONE.to_vec(), None));
    let key = check_key(CUSTOMER, ADDED);
    assert!(f.rows(DAI_CHECK_STATE).iter().all(|(k, _)| **k != *key));
    assert_eq!(f.since(RID), Some(Some(m(1))));
    f.host_state(true);
    f.evaluate_at(m(5));
    assert_eq!(f.matched(), [(512, RID, m(5), m(1))]);
    assert_eq!(f.announced().len(), 1);
    f.event(DC, 512, RID2, true, m(6));
    f.evaluate_at(m(6));
    assert_eq!(f.announced().len(), 2);
}

#[test]
fn a_source_that_appears_gives_a_baseline() {
    let f = directory();
    enable_at(&f, NOON - 60 * DAY);
    f.evaluate_at(NOON);
    assert_eq!(f.counted_members(), None);
    f.dc_role(DC, m(1));
    f.event(DC, 512, RID, true, m(1));
    f.evaluate_at(m(2));
    assert_eq!((f.matched().len(), f.announced()), (1, SILENT.to_vec()));
    f.event(DC, 512, RID2, true, m(3));
    f.evaluate_at(m(4));
    assert_eq!(f.announced(), [(512, None)]);
}

// ---- Settings and baselines ----

#[test]
fn the_check_is_turned_on_only_with_a_source() {
    let f = directory();
    // It is on already, and may stay on.
    configure_in(&f.dai(), |_| {}).unwrap();
    set_enabled(&f.dai(), false);
    let refused = configure_in(&f.dai(), |c| c.privileged_group_added.enabled = true);
    assert_eq!(
        refused.unwrap_err().downcast::<DaiCheckError>().unwrap(),
        DaiCheckError::NoSource { check: ADDED }
    );
    f.dc_role(DC, NOON);
    f.groups_at(DC, &[], NOON, false);
    set_enabled(&f.dai(), true);
    assert!(f.status(NOON).enabled);
}

#[test]
fn the_first_evaluation_and_that_after_a_save_are_baselines() {
    let f = learned();
    f.event(DC, 512, RID, true, m(1));
    f.evaluate_at(m(2));
    assert_eq!((f.matched().len(), f.announced()), (1, SILENT.to_vec()));
    // A save of the days, and one that turns the check off and on.
    let saves: [fn(&Dai<'_>); 2] = [
        |dai| configure_in(dai, |c| c.privileged_group_added.days = 8).unwrap(),
        |dai| {
            set_enabled(dai, false);
            set_enabled(dai, true);
        },
    ];
    for (index, save) in (0..).zip(saves) {
        let [quiet, new] = [2000 + index, 3000 + index];
        save(&f.dai());
        let time = m(10 * (i64::from(index) + 1));
        f.event(DC, 512, quiet, true, time);
        f.evaluate_at(time);
        assert_eq!(f.announced().len(), usize::try_from(index).unwrap());
        f.event(DC, 512, new, true, time + MINUTE);
        f.evaluate_at(time + MINUTE);
        assert_eq!(f.announced().len(), usize::try_from(index).unwrap() + 1);
    }
    assert_eq!(f.matched()[0], (512, RID, m(2), m(1)), "the time stays");
}

#[test]
fn a_changed_check_makes_no_baseline_of_another() {
    let f = watched();
    configure_in(&f.dai(), |c| c.critical_without_owner.enabled = false).unwrap();
    f.event(DC, 512, RID, true, m(1));
    f.evaluate_at(m(1));
    assert_eq!(f.announced().len(), 1);
}

#[test]
fn every_evaluation_of_the_learning_period_is_a_baseline() {
    let f = watched();
    enable_at(&f, NOON);
    let end = NOON + LEARNING;
    f.event(DC, 512, RID, true, end - 1);
    f.evaluate_at(end - 1);
    assert_eq!((f.matched().len(), f.announced()), (1, SILENT.to_vec()));
    f.event(DC, 512, RID2, true, end);
    f.evaluate_at(end);
    assert_eq!((f.matched().len(), f.announced().len()), (2, 1));
}

#[test]
fn a_check_turned_off_is_in_no_read_and_keeps_its_times_until_the_next_evaluation() {
    for evaluated_while_off in [false, true] {
        let f = watched();
        f.event(DC, 512, RID, true, m(1));
        f.evaluate_at(m(2));
        assert_eq!((f.entries().len(), f.counted_members()), (1, Some(1)));
        set_enabled(&f.dai(), false);
        assert_eq!((f.entries().len(), f.counted_members()), (0, None));
        assert_eq!(f.matched().len(), 1);
        if evaluated_while_off {
            f.evaluate_at(m(3));
            assert_eq!(f.matched(), NONE);
        }
        set_enabled(&f.dai(), true);
        f.evaluate_at(m(4));
        let first = if evaluated_while_off { m(4) } else { m(2) };
        assert_eq!(f.matched(), [(512, RID, first, m(1))]);
        assert_eq!(f.announced().len(), 1);
    }
}

#[test]
fn nothing_happens_with_device_identification_off() {
    let f = watched();
    f.event(DC, 512, RID, true, m(1));
    switch_in(&f.dai(), false, m(2));
    f.evaluate_at(m(3));
    assert_eq!(
        (f.matched(), f.announced()),
        (NONE.to_vec(), SILENT.to_vec())
    );
}

// ---- Failures ----

/// The numbers of 150 accounts.
fn many() -> Vec<u32> {
    (2000..2150).collect()
}

#[test]
fn more_than_100_matches_are_completed_after_a_failure() {
    let f = watched();
    f.groups_at(DC, &[(512, Some(&many()))], h(1), false);
    fail_at(CheckPoint::Written);
    f.fail_evaluation(h(1));
    assert_eq!((f.matched().len(), f.announced().len()), (100, 100));
    assert_eq!(f.counted_members(), Some(0), "that of the finished one");
    f.evaluate_at(h(1) + 1);
    assert_eq!((f.matched().len(), f.announced().len()), (150, 150));
    assert_eq!(f.counted_members(), Some(150));
    // So many also end at once.
    f.groups_at(DC, &[(512, Some(&[]))], h(2), false);
    f.evaluate_at(h(2));
    assert_eq!((f.matched(), f.announced().len()), (NONE.to_vec(), 150));
    // And are cleared.
    f.groups_at(DC, &[(512, Some(&many()))], h(6), false);
    f.evaluate_at(h(6));
    set_enabled(&f.dai(), false);
    f.evaluate_at(h(6));
    assert_eq!(f.matched(), NONE);
}

#[test]
fn a_baseline_that_stopped_halfway_is_one_again() {
    // One of the learning period, completed after it.
    let f = watched();
    let end = NOON + LEARNING;
    enable_at(&f, NOON);
    f.confirm_both(end - 2);
    f.groups_at(DC, &[(512, Some(&many()))], end - 1, false);
    fail_at(CheckPoint::Written);
    f.fail_evaluation(end - 1);
    assert_eq!(f.matched().len(), 100);
    f.evaluate_at(end);
    assert_eq!((f.matched().len(), f.announced()), (150, SILENT.to_vec()));
    f.event(DC, 512, RID, true, end + 1);
    f.evaluate_at(end + 1);
    assert_eq!(f.announced().len(), 1);
}

#[test]
fn a_failed_baseline_is_one_again_after_another_evaluation_finished() {
    let f = watched();
    let end = NOON + LEARNING;
    enable_at(&f, NOON);
    f.confirm_both(end - 5);
    // The first evaluation has its snapshot before the members are there, and finishes
    // after the second has failed.
    at(&f, CheckPoint::Begun, move |dai| {
        let table = table_of(DC, rows_in(SID, &[(512, Some(&many()))]), end - 4, false);
        store_table_in(dai, &table);
        fail_at(CheckPoint::Written);
        dai.evaluate_checks(CUSTOMER, end - 1).unwrap_err();
    });
    f.evaluate_at(end - 2);
    assert_eq!(f.matched().len(), 100);
    f.evaluate_at(end);
    assert_eq!((f.matched().len(), f.announced()), (150, SILENT.to_vec()));
}

// ---- Races ----

#[test]
fn a_member_removed_during_an_evaluation_is_not_reported() {
    for point in [CheckPoint::Begun, CheckPoint::Committing] {
        let f = watched();
        f.event(DC, 512, RID, true, h(4));
        at(&f, point, |dai| event_in(dai, RID, false, h(5)));
        f.evaluate_at(h(5));
        assert_eq!(
            (f.matched(), f.announced()),
            (NONE.to_vec(), SILENT.to_vec())
        );
        f.evaluate_at(h(6));
        assert_eq!(f.announced(), SILENT);
    }
}

#[test]
fn a_member_added_again_during_an_evaluation_is_reported_once_with_the_new_time() {
    for point in [CheckPoint::Begun, CheckPoint::Committing] {
        let f = watched();
        f.event(DC, 512, RID, true, h(4));
        at(&f, point, |dai| {
            event_in(dai, RID, false, h(5));
            event_in(dai, RID, true, h(6));
        });
        f.evaluate_at(h(6));
        assert_eq!(f.matched(), [(512, RID, h(6), h(6))]);
        f.evaluate_at(h(7));
        assert_eq!(f.announced().len(), 1);
    }
}

/// Returns [`watched`] with a member whose account `CORP\ALICE` a mapping would merge
/// into another one, the two accounts included.
fn before_a_merge() -> (Fixture, Uuid, Uuid) {
    // The controller names no domain, or the ticket would name the other account.
    let f = directory();
    enable_at(&f, NOON - 60 * DAY);
    f.put_os(DC, CONTROLLER, None, NOON);
    f.groups_at(DC, &[(512, Some(&[]))], NOON, false);
    f.evaluate_at(NOON);
    let merged = f.sid_named("alice", RID, m(1));
    f.ticket(&Tk {
        domain: Some(DNS),
        rid: Some(RID2),
        ..ALICE.at(m(1))
    });
    let survivor = f.sid_account(RID2);
    assert_ne!(merged, survivor);
    f.event(DC, 512, RID, true, m(2));
    (f, merged, survivor)
}

#[test]
fn a_merge_has_the_matches_name_the_survivor_without_a_report() {
    let (f, merged, survivor) = before_a_merge();
    f.event(DC, 544, RID, true, m(2));
    f.evaluate_at(m(3));
    assert_eq!(f.announced(), [(512, Some(merged)), (544, Some(merged))]);
    let before = f.rows(DAI_CHANGE_FEED);
    map_corp(&f.dai(), m(4));
    let named = |f: &Fixture| {
        let matches = f
            .dai()
            .account_matches_in(&f.db().snapshot(), CUSTOMER)
            .unwrap();
        matches
            .into_values()
            .map(|row| row.account)
            .collect::<Vec<_>>()
    };
    assert_eq!(named(&f), [Some(survivor); 2]);
    assert_eq!(f.rows(DAI_CHANGE_FEED), before);
    // The changes and the entries give the account as it is now.
    assert_eq!(
        f.announced(),
        [(512, Some(survivor)), (544, Some(survivor))]
    );
    let account = DaiFeedAccount {
        account: survivor,
        name: Some(format!("ALICE@{DNS}")),
    };
    let entries = f.entries();
    assert!(entries.iter().all(|e| e.account.as_ref() == Some(&account)));
    f.evaluate_at(m(5));
    assert_eq!(named(&f), [Some(survivor); 2]);
    assert_eq!(f.announced().len(), 2);
}

#[test]
fn a_merge_that_races_an_evaluation_leaves_the_survivor() {
    for point in [
        CheckPoint::Begun,
        CheckPoint::Committing,
        CheckPoint::Written,
    ] {
        let (f, _, survivor) = before_a_merge();
        at(&f, point, |dai| map_corp(dai, m(3)));
        f.evaluate_at(m(3));
        assert_eq!(f.matched_account(), Some(survivor), "{point:?}");
        assert_eq!(f.announced(), [(512, Some(survivor))]);
        drop(f);
    }
    // The evaluation commits while the merge is about to.
    let (f, _, survivor) = before_a_merge();
    set_netbios_replaced_hook(Box::new(|db| {
        open_dai(db).evaluate_checks(CUSTOMER, m(3)).unwrap();
    }));
    map_corp(&f.dai(), m(3));
    assert_eq!(f.matched_account(), Some(survivor));
}

#[test]
fn settings_saved_during_an_evaluation_take_effect_in_it() {
    // Longer days make it a baseline.
    for point in [CheckPoint::Begun, CheckPoint::Written] {
        let f = watched();
        f.groups_at(DC, &[(512, Some(&many()))], h(1), false);
        at(&f, point, |dai| {
            configure_in(dai, |c| c.privileged_group_added.days = 8).unwrap();
        });
        f.evaluate_at(h(1));
        let reported = if point == CheckPoint::Written { 100 } else { 0 };
        assert_eq!(f.matched().len(), 150);
        assert_eq!(f.announced().len(), reported, "{point:?}");
        drop(f);

        // The check is turned off, or device identification is off and on again.
        let f = watched();
        f.groups_at(DC, &[(512, Some(&many()))], h(1), false);
        at(&f, point, |dai| set_enabled(dai, false));
        f.evaluate_at(h(1));
        assert_eq!((f.matched(), f.counted_members()), (NONE.to_vec(), None));
        drop(f);

        let f = watched();
        f.groups_at(DC, &[(512, Some(&many()))], h(1), false);
        at(&f, point, |dai| {
            switch_in(dai, false, h(1));
            switch_in(dai, true, h(1));
        });
        f.evaluate_at(h(1));
        assert_eq!(f.announced().len(), reported, "{point:?}");
        drop(f);

        // It stops once device identification is off.
        let f = watched();
        f.groups_at(DC, &[(512, Some(&many()))], h(1), false);
        at(&f, point, |dai| switch_in(dai, false, h(1)));
        f.evaluate_at(h(1));
        assert_eq!(
            (f.matched().len(), f.announced().len()),
            (reported, reported)
        );
    }
}

#[test]
fn a_deletion_of_the_customer_leaves_no_row() {
    for point in [
        CheckPoint::Begun,
        CheckPoint::Marked,
        CheckPoint::Committing,
        CheckPoint::Written,
    ] {
        let f = watched();
        f.groups_at(DC, &[(512, Some(&many()))], h(1), false);
        // The same row of another customer.
        let key = [&customer_key(OTHER)[..], b"theirs"].concat();
        let db = f.db();
        db.put_cf(db.cf_handle(DAI_CHECK_ACCOUNT_MATCHES).unwrap(), key, b"")
            .unwrap();
        at(&f, point, |dai| dai.delete_customer(CUSTOMER, &[]).unwrap());
        f.evaluate_at(h(1));
        for family in [
            DAI_CHECK_ACCOUNT_MATCHES,
            DAI_CHECK_STATE,
            DAI_CHANGE_FEED,
            DAI_CHANGE_FEED_HEADS,
        ] {
            assert_eq!(f.rows_of(family, CUSTOMER), [], "{point:?} {family}");
        }
        assert_eq!(f.rows_of(DAI_CHECK_ACCOUNT_MATCHES, OTHER).len(), 1);
    }
}

#[test]
fn an_evaluation_during_the_deletion_of_the_settings_leaves_no_change() {
    // The customer has no change yet, so no row of the feed is there to conflict on.
    let f = watched();
    f.event(DC, 512, RID, true, m(1));
    let (sender, receiver) = mpsc::channel();
    set_before_commit_hook(Box::new(move |db| {
        // Not in the settings any more once this transaction commits.
        let dai = open_dai(db);
        dai.evaluate_checks(CUSTOMER, m(2)).unwrap();
        sender
            .send(dai.scan_keys(&dai.change_feed, &[]).unwrap().len())
            .unwrap();
    }));
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert_eq!(receiver.try_recv(), Ok(1), "it reported the match");
    for family in [
        DAI_CHECK_ACCOUNT_MATCHES,
        DAI_CHANGE_FEED,
        DAI_CHANGE_FEED_HEADS,
    ] {
        assert_eq!(f.rows_of(family, CUSTOMER), [], "{family}");
    }
}

// ---- The feed ----

#[test]
fn a_change_of_a_member_is_told_from_one_of_a_device_and_holds_no_other_sid() {
    let f = watched();
    let alice = f.sid_named("alice", RID, m(1));
    f.event(DC, 512, RID, true, m(1));
    f.event(DC, 512, RID2, true, m(1));
    f.evaluate_at(m(2));
    let dai = f.dai();
    let device = FeedChange::CheckMatched {
        check: Check::EolOs,
        device: id(77),
    };
    dai.write(|txn| dai.append_changes(txn, CUSTOMER, m(3), m(3), vec![device.clone()]))
        .unwrap();
    let changes = f.feed_by(Some(vec![DaiFeedChangeKind::CheckMatched]));
    assert_eq!(changes.len(), 3);
    assert_eq!(
        (changes[0].recorded_at, changes[0].observed_at),
        (m(2), m(2))
    );
    let of = |account| DaiFeedChange::AccountCheckMatched {
        check: ADDED,
        group: group(512),
        account,
    };
    let known = DaiFeedAccount {
        account: alice,
        name: Some(f.list_row_of(alice).name),
    };
    assert_eq!(changes[0].change, of(Some(known)));
    assert_eq!(changes[1].change, of(None));
    assert!(matches!(
        changes[2].change,
        DaiFeedChange::CheckMatched { .. }
    ));
    // Neither the stored rows nor what is read has the SID or the name of anybody.
    let stored: Vec<String> = f
        .rows(DAI_CHANGE_FEED)
        .iter()
        .map(|(_, value)| String::from_utf8_lossy(value).into_owned())
        .collect();
    for text in stored.iter().chain([&format!("{:?}", changes[1])]) {
        for hidden in [&sid(RID), &sid(RID2), &sid(500)] {
            assert!(!text.contains(hidden.as_str()));
        }
        assert!(!text.to_lowercase().contains("alice") && !text.contains("admin"));
    }
    // An account of which nothing is left.
    dai.write(|txn| {
        let row = f.accounts().remove(&f.list_row_of(alice).name).unwrap().1;
        dai.delete_account(txn, CUSTOMER, alice, &row)
    })
    .unwrap();
    let gone = DaiFeedAccount {
        account: alice,
        name: None,
    };
    let changes = f.feed_by(None);
    assert_eq!(changes[0].change, of(Some(gone)));
}

// ---- The list ----

#[test]
fn an_entry_and_its_key_tell_everything_but_the_sid_of_the_member() {
    let f = watched();
    // The member adds itself.
    let mut own = event(DC, &group(512), &sid(RID), true, m(1));
    if let DaiHostObservationBody::DcGroupMember { actor, .. } = &mut own.body {
        actor.sid = Some(sid(RID));
    }
    f.events_at(&[own], m(1));
    f.event(DC, 551, 3000, true, m(1));
    f.evaluate_at(m(2));
    let entries = f.entries();
    let [admins, operators] = &entries[..] else {
        panic!("{entries:?}");
    };
    assert_eq!(admins.key.domain, SID);
    assert_eq!(admins.key.group, group(512));
    assert_eq!(admins.group_name.as_deref(), Some("group 512"));
    assert_eq!((admins.added, admins.key.first_matched_at), (m(1), m(2)));
    assert_eq!((&admins.account, admins.is_group), (&None, false));
    let actor = admins.actor.as_ref().unwrap();
    assert_eq!((actor.name.as_str(), &actor.sid), ("admin", &None));
    // No table has the group.
    assert_eq!(operators.group_name, None);
    let actor = operators.actor.as_ref().unwrap();
    assert_eq!(actor.sid, Some(sid(500)));
    for entry in &entries {
        let text = format!("{entry:?}");
        assert!(!text.contains(&sid(RID)) && !text.contains(&sid(3000)));
    }
}

#[test]
fn a_member_is_a_group_by_the_rule_of_the_domains() {
    let f = watched();
    // A group of the table of a controller, a well-known one, and an unknown SID.
    let groups: Groups<'_> = &[(512, Some(&[1200, 519, 1300])), (1200, Some(&[]))];
    f.groups_at(DC, groups, h(1), false);
    f.evaluate_at(h(1));
    assert_eq!(f.matched().len(), 3);
    let groups = |f: &Fixture| f.entries().iter().filter(|e| e.is_group).count();
    assert_eq!(groups(&f), 2);
    // One that leads to an account is none.
    f.sid_named("alice", 1200, h(2));
    assert_eq!(groups(&f), 1);
    let domains = f.store.dai_privileged_domains(CUSTOMER).unwrap();
    // It leaves out the privileged groups themselves.
    assert_eq!((domains[0].members, domains[0].group_members), (2, 0));
}

#[test]
fn paging_returns_each_entry_once_also_with_equal_times() {
    let f = watched();
    // Two unknown members at one time, and earlier and later ones.
    f.event(DC, 512, 3000, true, m(1));
    f.evaluate_at(m(1));
    f.events_at(
        &[
            event(DC, &group(512), &sid(RID), true, m(2)),
            event(DC, &group(512), &sid(RID2), true, m(2)),
        ],
        m(2),
    );
    f.event(DC, 544, RID, true, m(2));
    f.evaluate_at(m(3));
    let all = f.entries();
    assert_eq!(all.len(), 4);
    let order: Vec<_> = all
        .iter()
        .map(|e| (e.key.first_matched_at, last_part(&e.key.group)))
        .collect();
    assert_eq!(order, [(m(3), 512), (m(3), 512), (m(3), 544), (m(1), 512)]);
    assert!(all[0].key.member_hash < all[1].key.member_hash);
    assert_eq!(all[2].key.member_hash, {
        let own = all[..2].iter().map(|e| e.key.member_hash);
        own.into_iter()
            .find(|h| *h == all[2].key.member_hash)
            .unwrap()
    });
    for limit in 1..=4 {
        let mut read = Vec::new();
        let mut from = None;
        loop {
            let page = f.entry_page(&matches_page(from, DaiPageDirection::Forward, limit));
            assert_eq!(page.total, 4);
            read.extend(page.rows);
            from = read.last().map(|entry: &DaiAccountMatch| entry.key.clone());
            if !page.has_more {
                break;
            }
        }
        assert_eq!(read, all, "{limit}");
    }
    let last = Some(all[3].key.clone());
    let page = f.entry_page(&matches_page(last, DaiPageDirection::Backward, 2));
    assert_eq!((&page.rows[..], page.has_more), (&all[1..3], true));
}

#[test]
fn no_read_of_a_device_has_the_check() {
    for critical in [false, true] {
        let f = watched();
        let device = f.host_on(DC2, 7, "10.0.0.1", m(1));
        if critical {
            // So that the device matches another check.
            let mut row = f.device(device);
            row.criticality = Some(DaiCriticality::Critical);
            f.put(
                crate::tables::DAI_DEVICES,
                &device_key(CUSTOMER, device),
                &row,
            );
        }
        // The account uses the device.
        let alice = f.sid_named("alice", RID, m(2));
        f.event(DC, 512, RID, true, m(2));
        let read = || {
            let list = |checks: Option<Vec<Check>>| {
                let filter = DaiDeviceFilter {
                    checks,
                    ..DaiDeviceFilter::default()
                };
                let page = DaiPageRequest {
                    from: None,
                    direction: DaiPageDirection::Forward,
                    limit: 100,
                };
                let page = f.store.dai_devices(CUSTOMER, &filter, &page, m(5));
                page.unwrap().rows
            };
            assert_eq!(list(Some(vec![ADDED])), []);
            let critical = list(Some(vec![ADDED, Check::CriticalWithoutOwner]));
            let item = DaiResolveItem {
                ip: ip("10.0.0.1"),
                sensors: vec![A.to_string()],
                channels: Vec::new(),
                site: None,
                when: DaiResolveWhen::At(m(4)),
            };
            let options = DaiResolveOptions::default();
            let resolved = f.store.dai_resolve(CUSTOMER, &[item], options, m(5));
            let ids = [device];
            (
                list(None),
                critical,
                f.store.dai_device(CUSTOMER, device, m(5)).unwrap(),
                f.store.dai_devices_by_id(CUSTOMER, &ids, m(5)).unwrap(),
                resolved.unwrap(),
            )
        };
        // The match of the other check is there before this one is evaluated.
        set_enabled(&f.dai(), false);
        f.evaluate_at(m(3));
        assert_eq!(f.matched(), NONE);
        let before = read();
        assert_eq!(before.0.len(), 1);
        assert_eq!(before.0[0].checks.len(), usize::from(critical));
        assert_eq!(before.1.len(), usize::from(critical));
        set_enabled(&f.dai(), true);
        f.evaluate_at(m(4));
        assert_eq!(f.matched_account(), Some(alice));
        assert_eq!(read(), before);
        let page = DaiPageRequest {
            from: None,
            direction: DaiPageDirection::Forward,
            limit: 100,
        };
        let page = f.store.dai_check_matches(CUSTOMER, ADDED, &page, m(5));
        let page = page.unwrap();
        assert_eq!((page.rows, page.has_more, page.total), (vec![], false, 0));
    }
}

// ---- Retention ----

#[test]
fn an_account_that_only_a_match_names_is_kept() {
    for has_match in [true, false] {
        let f = watched();
        let alice = f.sid_named("alice", RID, m(1));
        f.event(DC, 512, RID, true, m(1));
        f.evaluate_at(m(2));
        // The member is gone, and no evaluation has seen that.
        f.event(DC, 512, RID, false, h(4));
        let late = NOON + 400 * DAY;
        if !has_match {
            f.evaluate_at(h(4));
        }
        f.retention(late);
        let kept = f.accounts().into_values().any(|(id, _)| id == alice);
        assert_eq!(kept, has_match);
        if has_match {
            assert_eq!(f.matched_account(), Some(alice));
            // Once the match has ended, it goes.
            f.evaluate_at(late);
            f.retention(late);
            assert_eq!(f.accounts().len(), 0);
        }
    }
}

#[test]
fn an_account_that_a_match_names_meanwhile_is_kept() {
    let f = watched();
    let alice = f.sid_named("alice", RID, m(1));
    f.sid_named("bob", RID2, m(1));
    let late = NOON + 400 * DAY;
    f.dc_role(DC, late);
    // The SID has expired by the time the hook runs, and is seen again without the
    // account being.
    set_accounts_scanned_hook(Box::new(move |db| {
        let dai = open_dai(db);
        let row = AccountSid {
            account: alice,
            seen: late,
        };
        let key = name_key(CUSTOMER, &sid(RID));
        dai.write(|txn| Dai::put_row(txn, &dai.account_sids, &key, &row))
            .unwrap();
        event_in(&dai, RID, true, late);
        dai.evaluate_checks(CUSTOMER, late).unwrap();
        event_in(&dai, RID, false, late + 1);
    }));
    f.retention(late);
    let left: Vec<Uuid> = f.accounts().into_values().map(|(id, _)| id).collect();
    assert_eq!(left, [alice]);
    assert_eq!(f.matched_account(), Some(alice));
}
