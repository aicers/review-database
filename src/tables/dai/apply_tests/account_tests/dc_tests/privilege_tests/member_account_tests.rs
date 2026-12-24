//! Tests of the accounts that are in privileged groups: their groups in every order and
//! at the same time, renames and merges, edits, the readers of the privilege, and the
//! change history.

use super::super::super::super::super::{
    account::{account_key, decode_account_key},
    account_change::AccountChange,
    netbios::{AccountAliasRow, account_alias_key},
};
use super::super::super::public_reads::seed;
use super::*;
use crate::{DaiAccountKind, DaiNetbiosRealm, DaiPrivilegedDomain, tables::DAI_ACCOUNT_ALIASES};

const OBSERVED: DaiAccountChangeOrigin = DaiAccountChangeOrigin::Observation;
const OPERATOR: DaiAccountChangeOrigin = DaiAccountChangeOrigin::Operator;
const MAPPING: DaiAccountChangeOrigin = DaiAccountChangeOrigin::Mapping;

/// Something that happens to a fixture.
type Step<'s> = &'s dyn Fn(&Fixture);

/// Returns [`directory`] whose endpoint [`DC`] is a domain controller by its os table.
fn controlled() -> Fixture {
    let f = directory();
    f.dc_role(DC, NOON);
    f
}

fn map_corp_in(dai: &Dai<'_>, now: i64) {
    let revision = dai.netbios_realms(CUSTOMER).unwrap().revision;
    let entry = DaiNetbiosRealm {
        domain: "CORP".to_string(),
        realm: DNS.to_string(),
    };
    dai.replace_netbios_realms(CUSTOMER, revision, &[entry], now)
        .unwrap();
}

// ---- Orders ----

#[test]
fn an_account_is_in_its_groups_whichever_comes_first() {
    // The account by a ticket without a SID, its SID by one with it, the member by an
    // event or a table.
    let account = |f: &Fixture| {
        f.ticket(&Tk {
            rid: None,
            ..ALICE.at(m(1))
        });
    };
    let with_sid = |f: &Fixture| f.ticket(&ALICE.at(m(5)));
    let by_event = |f: &Fixture| f.event(DC, 512, RID, true, m(3));
    let by_table = |f: &Fixture| f.groups_at(DC, &[(512, Some(&[RID]))], m(3), true);
    let members: [Step<'_>; 2] = [&by_event, &by_table];
    for member in members {
        let orders: [[Step<'_>; 3]; 5] = [
            [&account, &with_sid, member],
            [&account, member, &with_sid],
            [member, &account, &with_sid],
            [&with_sid, member, &account],
            [member, &with_sid, &account],
        ];
        for (index, order) in orders.into_iter().enumerate() {
            let f = controlled();
            // The names agree with and without a SID.
            f.dai()
                .write(|txn| {
                    let row = DomainRow {
                        name: DNS.to_string(),
                        stated: NOON,
                    };
                    let key = super::super::super::super::super::account::name_key(CUSTOMER, SID);
                    Dai::put_row(txn, &f.dai().domains, &key, &row)
                })
                .unwrap();
            map_corp_in(&f.dai(), NOON);
            for step in order {
                step(&f);
            }
            assert_eq!(f.account_list(), ["ALICE@CORP.EXAMPLE.COM"], "{index}");
            let alice = f.sid_account(RID);
            assert_eq!(f.groups_of(alice), [(512, Some(m(3)))], "{index}");
            let [(false, true, OBSERVED, Some(time))] = f.privilege_changes(alice)[..] else {
                panic!("{index}");
            };
            assert!([m(3), m(5)].contains(&time));
            assert_eq!(f.list_row_of(alice).revision, 1);
        }
    }
}

#[test]
fn a_member_and_a_sid_that_commit_at_the_same_time_find_each_other() {
    // The two are of different controllers, both known, with a baseline, so nothing but
    // the SID makes them conflict.
    let known = |members: &[u32]| {
        let f = controlled();
        f.dc_role(DC2, NOON);
        for n in [DC, DC2] {
            f.groups_at(n, &[(512, Some(members))], NOON, false);
        }
        f.groups_at(DC2, &[(512, Some(&[]))], m(1), true);
        f
    };
    let store = |db: &rocksdb::OptimisticTransactionDB, members: &[u32]| {
        for n in [DC, DC2] {
            let table = table_of(n, rows_in(SID, &[(512, Some(members))]), m(65), false);
            store_table_in(&open_dai(db), &table);
        }
    };
    let ticket = Tk {
        endpoint: 3,
        ..ALICE.at(m(65))
    };
    for (before, after, groups) in [
        (&[][..], &[RID][..], vec![(512, Some(m(65)))]),
        (&[RID], &[], Vec::new()),
    ] {
        // The tables commit while the ticket is applied.
        let f = known(before);
        f.dc_role(3, NOON);
        send_in(&f.dai(), &[ticket], 1, m(65));
        set_before_commit_hook(Box::new(move |db| store(db, after)));
        f.apply_dc_log(m(65));
        assert_eq!(f.groups_of(f.sid_account(RID)), groups);
        drop(f);

        // The ticket is applied while a table is stored.
        let f = known(before);
        f.dc_role(3, NOON);
        f.groups_at(DC, &[(512, Some(after))], m(64), false);
        send_in(&f.dai(), &[ticket], 1, m(65));
        set_before_commit_hook(Box::new(|db| {
            let dai = open_dai(db);
            assert!(!dai.apply_host_observations(CUSTOMER, 500, m(65)).unwrap());
        }));
        f.groups_at(DC2, &[(512, Some(after))], m(65), false);
        assert_eq!(f.groups_of(f.sid_account(RID)).len(), groups.len());
        f.privilege_changes(f.sid_account(RID));
    }
}

#[test]
fn a_known_sid_reads_no_member_rows() {
    let f = controlled();
    f.groups_at(DC, &[(512, Some(&[RID]))], NOON, false);
    let alice = f.sid_named("alice", RID, m(1));
    // A row that cannot be read shows who reads it.
    let of = Membership {
        domain: SID.to_string(),
        group: group(512),
        member: sid(RID),
    };
    let key = KeyWriter::default()
        .u32(CUSTOMER)
        .str(&of.domain)
        .str(&of.group)
        .str(&of.member)
        .finish();
    let cf = f.db().cf_handle(DAI_PRIVILEGED_MEMBERS).unwrap();
    f.db().put_cf(cf, &key, [0xff]).unwrap();
    f.ticket(&ALICE.at(m(2)));
    f.ticket(&ALICE.at(NOON + 2 * DAY));
    assert_eq!(f.sid_account(RID), alice);
    send_in(
        &f.dai(),
        &[Tk {
            name: "eve",
            ..ALICE.at(NOON + 3 * DAY)
        }],
        1,
        h(72),
    );
    assert!(
        f.store
            .apply_dai_host_observations(CUSTOMER, 500, h(72))
            .is_err()
    );
}

// ---- SIDs ----

#[test]
fn a_renamed_sid_takes_its_groups_along_and_leaves_the_others() {
    let f = controlled();
    let table: Groups<'_> = &[(512, Some(&[RID, RID2])), (518, Some(&[RID]))];
    f.groups_at(DC, table, NOON, false);
    let old = f.sid_named("alice", RID, m(1));
    assert_eq!(f.sid_named("alice", RID2, m(1)), old);
    f.edit_at(old, DaiOperatorPrivilege::NotPrivileged, m(2));
    assert_eq!(f.groups_of(old), [(512, None), (518, None)]);

    let new = f.sid_named("alice.new", RID, m(10));
    assert_eq!(f.groups_of(new), [(512, None), (518, None)]);
    // The other SID still gives this one, and the operator values stay.
    assert_eq!(f.groups_of(old), [(512, None)]);
    let value = |account| f.list_row_of(account).operator_privilege;
    assert_eq!(
        (value(old), value(new)),
        (
            DaiOperatorPrivilege::NotPrivileged,
            DaiOperatorPrivilege::NotSet
        )
    );
    for (account, other, is_new_name) in [(old, new, false), (new, old, true)] {
        let renamed: Vec<_> = f
            .account_changes(account)
            .into_iter()
            .filter(|change| {
                change.change == DaiAccountChangeKind::RenamedInDirectory { other, is_new_name }
            })
            .map(|change| (change.origin, change.observed_at))
            .collect();
        assert_eq!(renamed, [(OBSERVED, Some(m(10)))]);
    }
    assert_eq!(
        f.privilege_changes(old).last(),
        Some(&(false, false, OBSERVED, Some(m(10))))
    );
    assert_eq!(
        f.privilege_changes(new),
        [(false, true, OBSERVED, Some(m(10)))]
    );
    // An older record under the old name moves nothing back.
    let before = f.privileged_rows();
    f.ticket(&ALICE.at(m(5)));
    assert_eq!(f.sid_account(RID), new);
    assert_eq!(f.privileged_rows(), before);
}

#[test]
fn an_account_is_in_a_group_as_long_as_one_sid_is() {
    let f = controlled();
    f.groups_at(DC, &[(512, Some(&[RID, RID2]))], NOON, false);
    let alice = f.sid_named("alice", RID, m(1));
    f.sid_named("alice", RID2, m(1));
    let changes = f.account_changes(alice);
    let revision = f.list_row_of(alice).revision;
    // One of the two is removed: neither a change nor a new revision.
    f.groups_at(DC, &[(512, Some(&[RID2]))], h(1), false);
    assert_eq!(f.groups_of(alice), [(512, None)]);
    assert_eq!(f.account_changes(alice), changes);
    assert_eq!(f.list_row_of(alice).revision, revision);
    f.groups_at(DC, &[(512, Some(&[]))], h(2), false);
    assert_eq!(f.groups_of(alice), []);
    assert_eq!(f.list_row_of(alice).revision, revision + 1);
    assert_eq!(
        f.privilege_changes(alice).last(),
        Some(&(true, false, OBSERVED, Some(h(2))))
    );
}

#[test]
fn a_group_of_two_domains_counts_once_in_each() {
    let f = controlled();
    f.dc_role(DC2, NOON);
    let member = sid(RID);
    let both = |time| {
        let mut rows = rows_in(SID2, &[(544, Some(&[]))]);
        if let DaiHostRows::Group(rows) = &mut rows {
            rows[0].members = Some(vec![member.clone()]);
        }
        table_of(DC2, rows, time, false)
    };
    store_table_in(&f.dai(), &both(NOON));
    f.groups_at(DC, &[(544, Some(&[RID]))], NOON, false);
    let alice = f.sid_named("alice", RID, m(1));
    assert_eq!(f.groups_of(alice), [(544, None), (544, None)]);
    f.groups_at(DC, &[(544, Some(&[]))], h(1), false);
    let groups = f.list_row_of(alice).groups;
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].domain, SID2);
}

#[test]
fn a_confirmation_for_two_domains_writes_one_entry() {
    let f = controlled();
    f.dc_role(DC2, NOON);
    let alice = f.sid_named("alice", RID, m(1));
    let mut other = rows_in(SID2, &[(512, Some(&[]))]);
    if let DaiHostRows::Group(rows) = &mut other {
        rows[0].members = Some(vec![sid(RID)]);
    }
    // Received too late to count, until they are confirmed.
    for table in [
        table_of(DC, rows_in(SID, &[(512, Some(&[RID]))]), m(1), false),
        table_of(DC2, other, m(1), false),
    ] {
        f.dai().store_host_snapshot(&table, h(4)).unwrap();
    }
    assert_eq!(f.groups_of(alice), []);
    f.confirm_groups_of(&[DC, DC2], h(5));
    assert_eq!(f.groups_of(alice), [(512, None), (512, None)]);
    assert_eq!(
        f.privilege_changes(alice),
        [(false, true, OBSERVED, Some(h(5)))]
    );
}

#[test]
fn a_machine_account_can_be_in_a_group() {
    let f = controlled();
    f.groups_at(DC, &[(551, Some(&[RID]))], NOON, false);
    let machine = f.sid_named("srv01$", RID, m(1));
    let row = f.list_row_of(machine);
    assert_eq!((row.kind, row.privileged), (DaiAccountKind::Machine, true));
}

// ---- Merges ----

#[test]
fn a_merge_joins_the_groups_and_settles_the_operator_value() {
    use DaiOperatorPrivilege::{NotPrivileged, NotSet, Privileged};
    for survivor_value in [NotSet, Privileged, NotPrivileged] {
        for merged_value in [NotSet, Privileged, NotPrivileged] {
            let f = controlled();
            // No domain is known, so the SIDs name `CORP\ALICE` and an UPN.
            f.put_os(DC, CONTROLLER, None, m(1));
            f.groups_at(
                DC,
                &[(512, Some(&[RID])), (518, Some(&[RID2]))],
                m(1),
                false,
            );
            let merged = f.sid_named("alice", RID, m(1));
            let ticket = Tk {
                domain: Some(DNS),
                rid: Some(RID2),
                ..ALICE.at(m(1))
            };
            f.ticket(&ticket);
            let survivor = f.sid_account(RID2);
            assert_ne!(merged, survivor);
            for (account, value) in [(survivor, survivor_value), (merged, merged_value)] {
                f.edit_at(account, value, m(2));
            }
            let recorded = f.account_changes(merged).len();

            map_corp_in(&f.dai(), m(3));
            assert_eq!(f.groups_of(survivor), [(512, None), (518, None)]);
            assert_eq!(f.sid_account(RID), survivor);
            let value = f.list_row_of(survivor).operator_privilege;
            let (kept, discarded) = match (survivor_value, merged_value) {
                (NotSet, other) => (other, None),
                (own, NotSet) => (own, None),
                (own, other) => (own, Some(other)),
            };
            assert_eq!(value, kept);
            let changes = f.account_changes(merged);
            assert_eq!(
                changes,
                f.account_changes(survivor),
                "an old id leads to the account"
            );
            let of_merged = changes.iter().filter(|change| change.key.account == merged);
            assert_eq!(of_merged.count(), recorded);
            let merge = changes
                .iter()
                .find(|change| matches!(change.change, DaiAccountChangeKind::Merged { .. }))
                .unwrap();
            assert_eq!(
                (merge.key.time, merge.origin, merge.observed_at),
                (m(3), MAPPING, None)
            );
            assert_eq!(
                merge.change,
                DaiAccountChangeKind::Merged {
                    account: merged,
                    name: "CORP\\ALICE".to_string(),
                    discarded,
                }
            );
            let last = *f.privilege_changes(survivor).last().unwrap();
            assert_eq!((last.2, last.3), (MAPPING, None));
            // The group it now has goes on being followed.
            f.groups_at(DC, &[(518, Some(&[RID2]))], h(1), false);
            assert_eq!(f.groups_of(survivor), [(518, None)]);
        }
    }
}

#[test]
fn a_merge_that_races_an_application_or_a_table_loses_no_group() {
    for by_table in [true, false] {
        let f = controlled();
        f.put_os(DC, CONTROLLER, None, m(1));
        let merged = f.sid_named("alice", RID, m(1));
        f.ticket(&Tk {
            domain: Some(DNS),
            rid: Some(RID2),
            ..ALICE.at(m(1))
        });
        let survivor = f.sid_account(RID2);
        let hook: super::super::super::super::super::TestHook =
            Box::new(|db| map_corp_in(&open_dai(db), m(3)));
        if by_table {
            set_before_commit_hook(hook);
            f.groups_at(DC, &[(512, Some(&[RID]))], m(3), false);
        } else {
            send_events_in(
                &f.dai(),
                &[event(DC, &group(512), &sid(RID), true, m(3))],
                m(3),
            );
            set_before_commit_hook(hook);
            f.apply_dc_log(m(3));
        }
        assert_eq!(f.sid_account(RID), survivor);
        assert_eq!(f.groups_of(survivor).len(), 1);
        assert_eq!(f.account_changes(survivor), f.account_changes(merged));
        f.privilege_changes(survivor);
    }
}

#[test]
fn a_mapping_that_renames_is_in_the_history_and_so_are_merges_of_several_into_one() {
    let f = controlled();
    let [renamed, lab] = ["corp\\alice", "lab\\alice"].map(|name| seed(&f, name));
    map_corp_in(&f.dai(), m(1));
    let change = &f.account_changes(renamed)[0];
    assert_eq!(
        (&change.change, change.origin),
        (
            &DaiAccountChangeKind::RenamedByMapping {
                before: "CORP\\ALICE".to_string(),
                after: "ALICE@CORP.EXAMPLE.COM".to_string(),
            },
            MAPPING
        )
    );
    // `LAB\ALICE` and `X\ALICE`, of two more domains of the realm, are both merged into
    // the renamed account, which is the one survivor and is not merged itself.
    let other = seed(&f, "x\\alice");
    let entries = ["CORP", "LAB", "X"].map(|domain| DaiNetbiosRealm {
        domain: domain.to_string(),
        realm: DNS.to_string(),
    });
    let revision = f.dai().netbios_realms(CUSTOMER).unwrap().revision;
    f.dai()
        .replace_netbios_realms(CUSTOMER, revision, &entries, m(2))
        .unwrap();
    for old in [lab, other] {
        assert_eq!(f.account_changes(old), f.account_changes(renamed));
    }
    let keys: Vec<_> = f
        .account_changes(renamed)
        .iter()
        .map(|change| change.key)
        .collect();
    assert_eq!(keys.len(), 3);
    // Two at one time, the one made later first.
    assert_eq!((keys[0].time, keys[0].number), (m(2), 1));
    assert_eq!((keys[1].time, keys[1].number), (m(2), 0));
}

/// Merges `account` into `survivor` at `now` as an earlier mapping did: the row of the
/// account, its alias and the entry of the survivor. Both have operator values.
fn merged_before(f: &Fixture, account: Uuid, survivor: Uuid, now: i64) {
    let dai = f.dai();
    dai.write(|txn| {
        let row_of = |id| Dai::get_row(txn, &dai.accounts, &account_key(CUSTOMER, id));
        let row: AccountRow = row_of(account)?.unwrap();
        let mut kept: AccountRow = row_of(survivor)?.unwrap();
        assert!(kept.operator_privilege.is_some());
        let change = AccountChange::Merged {
            account,
            name: row.name.clone(),
            discarded: row.operator_privilege,
        };
        AccountEdits::new(CUSTOMER, now, ChangeOrigin::Mapping).append(
            &dai,
            txn,
            (survivor, &mut kept),
            change,
            None,
        )?;
        Dai::put_row(txn, &dai.accounts, &account_key(CUSTOMER, survivor), &kept)?;
        dai.delete_account(txn, CUSTOMER, account, &row)?;
        let alias = AccountAliasRow {
            current: survivor,
            changed: now,
        };
        let key = account_alias_key(CUSTOMER, account);
        Dai::put_row(txn, &dai.account_aliases, &key, &alias)
    })
    .unwrap();
}

/// Returns the changes of `account` read in pages of `limit` in `direction`, in order.
fn paged_changes(
    f: &Fixture,
    account: Uuid,
    direction: DaiPageDirection,
    limit: usize,
    total: usize,
) -> Vec<DaiAccountChange> {
    let mut request = DaiPageRequest {
        from: None,
        direction,
        limit,
    };
    let mut pages = Vec::new();
    loop {
        let page = f
            .store
            .dai_account_changes(CUSTOMER, account, &request)
            .unwrap()
            .unwrap();
        assert_eq!(page.total, total);
        assert!((1..=limit).contains(&page.rows.len()));
        let last = match direction {
            DaiPageDirection::Forward => page.rows.last(),
            DaiPageDirection::Backward => page.rows.first(),
        };
        request.from = last.map(|change| change.key);
        pages.push(page.rows);
        if !page.has_more {
            break;
        }
    }
    if direction == DaiPageDirection::Backward {
        pages.reverse();
    }
    pages.concat()
}

#[test]
#[allow(clippy::too_many_lines)] // One history, checked through every id and page.
fn a_survivor_that_is_merged_itself_takes_the_histories_it_has_along() {
    use DaiOperatorPrivilege::{NotPrivileged, Privileged};
    let f = controlled();
    // No domain is known, so the SID names `CORP\ALICE`.
    f.put_os(DC, CONTROLLER, None, NOON);
    let a = seed(&f, "lab\\alice");
    let b = f.sid_named("alice", RID, NOON);
    let c = seed(&f, "alice@corp.example.com");
    assert_eq!(BTreeSet::from([a, b, c]).len(), 3);
    // Changes of all three at one time, two of them with a second one, and later ones of
    // an observation and an operator at one time.
    for (account, value, time) in [
        (a, Privileged, m(1)),
        (a, NotPrivileged, m(1)),
        (b, Privileged, m(1)),
        (c, NotPrivileged, m(1)),
        (c, Privileged, m(1)),
        (c, NotPrivileged, m(2)),
    ] {
        f.edit_at(account, value, time);
    }
    f.event(DC, 512, RID, true, m(2));
    let [of_a, of_b, of_c] = [a, b, c].map(|account| f.account_changes(account));
    assert_eq!([of_a.len(), of_b.len(), of_c.len()], [2, 2, 3]);
    assert_eq!(
        (of_b[0].origin, of_b[0].observed_at),
        (OBSERVED, Some(m(2)))
    );

    merged_before(&f, a, b, m(3));
    let earlier_merge = DaiAccountChange {
        key: DaiAccountChangeKey {
            time: m(3),
            number: 0,
            account: b,
        },
        origin: MAPPING,
        observed_at: None,
        change: DaiAccountChangeKind::Merged {
            account: a,
            name: "LAB\\ALICE".to_string(),
            discarded: Some(NotPrivileged),
        },
    };
    assert_eq!(f.account_changes(a), f.account_changes(b));
    assert_eq!(f.account_changes(b).len(), 5);

    map_corp_in(&f.dai(), m(4));

    // Both aliases lead to the last survivor at once.
    let aliases: BTreeMap<_, _> = f
        .rows_of(DAI_ACCOUNT_ALIASES, CUSTOMER)
        .into_iter()
        .map(|(key, value)| {
            let alias: AccountAliasRow = deserialize(&value).unwrap();
            let id = decode_account_key(&key).unwrap().1;
            (id, (alias.current, alias.changed))
        })
        .collect();
    assert_eq!(aliases, BTreeMap::from([(a, (c, m(3))), (b, (c, m(4)))]));
    for old in [a, b] {
        let detail = f.store.dai_account(CUSTOMER, old, m(5)).unwrap().unwrap();
        assert_eq!((detail.account, detail.alias_followed), (c, true));
    }

    let changes = f.account_changes(c);
    // The merge made two entries: itself, and the group the account got by it.
    let (made, before): (Vec<_>, Vec<_>) = changes
        .iter()
        .cloned()
        .partition(|change| change.key.time == m(4));
    let [groups, merge] = &made[..] else {
        panic!("{made:?}");
    };
    for (change, number) in [(merge, 0), (groups, 1)] {
        let key = DaiAccountChangeKey {
            time: m(4),
            number,
            account: c,
        };
        assert_eq!(
            (change.key, change.origin, change.observed_at),
            (key, MAPPING, None)
        );
    }
    assert_eq!(
        merge.change,
        DaiAccountChangeKind::Merged {
            account: b,
            name: "CORP\\ALICE".to_string(),
            discarded: Some(Privileged),
        }
    );
    let DaiAccountChangeKind::Privilege { before: old, after } = &groups.change else {
        panic!("{groups:?}");
    };
    assert_eq!((old.groups.len(), after.groups.len()), (0, 1));

    // Every earlier entry is there once, as it was, in the order of time and number, both
    // descending, and account.
    let mut expected = [of_a, of_b, of_c, vec![earlier_merge]].concat();
    expected.sort_unstable_by_key(|change| {
        let key = change.key;
        (std::cmp::Reverse((key.time, key.number)), key.account)
    });
    assert_eq!(before, expected);
    let mut all = [a, b, c];
    all.sort_unstable();
    let at = |time, number| -> Vec<_> {
        changes
            .iter()
            .filter(|change| (change.key.time, change.key.number) == (time, number))
            .map(|change| change.key.account)
            .collect()
    };
    assert_eq!(at(m(1), 0), all, "one time and number");

    for account in [a, b, c] {
        assert_eq!(f.account_changes(account), changes);
        for direction in [DaiPageDirection::Forward, DaiPageDirection::Backward] {
            // Pages that end between entries of one time and number too.
            for limit in 1..=changes.len() {
                assert_eq!(
                    paged_changes(&f, account, direction, limit, changes.len()),
                    changes,
                    "{direction:?} {limit}"
                );
            }
        }
    }
}

// ---- Edits ----

#[test]
fn an_operator_overrules_the_groups_until_the_value_is_taken_back() {
    use DaiOperatorPrivilege::{NotPrivileged, NotSet, Privileged};
    for in_group in [true, false] {
        let f = controlled();
        let members = if in_group { &[RID][..] } else { &[] };
        f.groups_at(DC, &[(512, Some(members))], NOON, false);
        let alice = f.sid_named("alice", RID, m(1));
        for (value, privileged) in [
            (Privileged, true),
            (NotPrivileged, false),
            (NotSet, in_group),
        ] {
            let before = f.list_row_of(alice);
            let row = f.edit_account(alice, None, Some(value)).unwrap();
            assert_eq!(
                (row.operator_privilege, row.privileged),
                (value, privileged)
            );
            assert_eq!(row.revision, before.revision + 1);
            assert_eq!(row, f.list_row_of(alice));
            // An equal edit writes nothing.
            let rows = f.privileged_rows();
            assert_eq!(f.edit_account(alice, None, Some(value)).unwrap(), row);
            assert_eq!(f.edit_account(alice, None, None).unwrap(), row);
            assert_eq!(f.privileged_rows(), rows);
            let filter = |privileged| DaiAccountFilter {
                privileged: Some(privileged),
                ..Default::default()
            };
            let page = DaiPageRequest {
                from: None,
                direction: DaiPageDirection::Forward,
                limit: 10,
            };
            let listed = |wanted| {
                f.store
                    .dai_accounts(CUSTOMER, &filter(wanted), &page, NOON)
                    .unwrap()
                    .total
            };
            assert_eq!(
                (listed(true), listed(false)),
                if privileged { (1, 0) } else { (0, 1) }
            );
            // The kind alone changes neither.
            let kind = match row.kind {
                DaiAccountKind::User => DaiAccountKind::Service,
                _ => DaiAccountKind::User,
            };
            let edited = f.edit_account(alice, Some(kind), None).unwrap();
            assert_eq!((edited.kind, edited.operator_privilege), (kind, value));
            let change = &f.account_changes(alice)[0];
            assert_eq!((change.origin, change.observed_at), (OPERATOR, None));
            assert_eq!(
                change.change,
                DaiAccountChangeKind::Kind {
                    before: row.kind,
                    after: kind
                }
            );
        }
        assert_eq!(f.privilege_changes(alice).len(), 3 + usize::from(in_group));
        // Both at once: one entry each, and one revision.
        let before = f.list_row_of(alice);
        let count = f.account_changes(alice).len();
        f.edit_account(alice, Some(DaiAccountKind::User), Some(Privileged))
            .unwrap();
        assert_eq!(f.list_row_of(alice).revision, before.revision + 1);
        assert_eq!(f.account_changes(alice).len(), count + 2);
    }
}

#[test]
fn an_automatic_change_makes_a_revision_stale() {
    let f = controlled();
    let alice = f.sid_named("alice", RID, m(1));
    let revision = f.list_row_of(alice).revision;
    f.event(DC, 512, RID, true, m(2));
    let value = Some(DaiOperatorPrivilege::NotPrivileged);
    let refused = f
        .store
        .update_dai_account(CUSTOMER, alice, revision, None, value)
        .unwrap_err();
    assert_eq!(
        refused.downcast_ref(),
        Some(&crate::DaiAccountError::StaleRevision {
            stored: revision + 1
        })
    );
}

#[test]
fn a_local_account_is_privileged_by_an_operator_only() {
    let f = controlled();
    f.put_os(DC2, Some("workstation"), Some(DNS), NOON);
    f.groups_at(DC2, &[(544, Some(&[RID]))], NOON, false);
    let local = f
        .dai()
        .write(|txn| {
            let name = ("ROOT".to_string(), "root");
            f.dai()
                .create_local_account(txn, CUSTOMER, id(DC2), name, (NOON, NOON))
        })
        .unwrap();
    assert!(!f.list_row_of(local).privileged);
    let row = f
        .edit_account(local, None, Some(DaiOperatorPrivilege::Privileged))
        .unwrap();
    assert!(row.privileged && row.local.is_some());
    assert_eq!(f.members().len(), 0);
}

// ---- Readers ----

#[test]
fn resolve_and_the_first_use_go_by_the_effective_privilege() {
    use DaiOperatorPrivilege::{NotPrivileged, NotSet, Privileged};
    for in_group in [true, false] {
        for (value, privileged) in [
            (NotSet, in_group),
            (Privileged, true),
            (NotPrivileged, false),
        ] {
            let f = controlled();
            let members = if in_group { &[RID][..] } else { &[] };
            f.groups_at(DC, &[(512, Some(members))], NOON, false);
            let alice = f.sid_named("alice", RID, m(1));
            f.edit_account(alice, None, Some(value)).unwrap();
            let item = crate::DaiResolveItem {
                site: None,
                sensors: Vec::new(),
                ip: ip("10.0.0.1"),
                when: crate::DaiResolveWhen::At(m(1)),
            };
            let options = crate::DaiResolveOptions {
                with_accounts: true,
                ..Default::default()
            };
            let answers = f
                .store
                .dai_resolve(CUSTOMER, &[item], options, m(2))
                .unwrap();
            let accounts = answers[0].as_ref().unwrap().accounts.as_ref().unwrap();
            assert_eq!(accounts.len(), 1);
            assert_eq!(
                (accounts[0].account, accounts[0].privileged),
                (alice, privileged)
            );
            let dai = f.dai();
            let change = dai
                .read(|txn| {
                    let key =
                        super::super::super::super::super::account::account_key(CUSTOMER, alice);
                    let row: AccountRow = Dai::get_row(txn, &dai.accounts, &key)?.unwrap();
                    Ok(FeedChange::first_use(&row, alice, id(5)))
                })
                .unwrap();
            assert_eq!(
                matches!(change, FeedChange::PrivilegedAccountFirstDevice { .. }),
                privileged
            );
        }
    }
}

#[test]
fn a_group_is_shown_with_its_name_and_when_it_was_last_confirmed() {
    let f = controlled();
    f.groups_at(DC, &[(512, Some(&[RID]))], NOON, false);
    f.groups_at(DC, &[(512, Some(&[RID])), (518, Some(&[RID]))], h(1), false);
    let alice = f.sid_named("alice", RID, h(1));
    f.confirm(DC, DaiHostTable::Group, h(3));
    // No table has it yet.
    f.event(DC, 519, RID, true, m(181));
    let groups = f.list_row_of(alice).groups;
    let shown: Vec<_> = groups
        .iter()
        .map(|group| {
            (
                group.name.as_deref(),
                group.added,
                group.first_seen,
                group.last_confirmed,
            )
        })
        .collect();
    assert_eq!(
        shown,
        [
            (Some("group 512"), None, NOON, Some(h(3))),
            (Some("group 518"), Some(h(1)), h(1), Some(h(3))),
            (None, Some(m(181)), m(181), None),
        ]
    );
    assert!(groups.iter().all(|group| group.domain == SID));
    let detail = f.store.dai_account(CUSTOMER, alice, h(3)).unwrap().unwrap();
    assert_eq!(detail.row.groups, groups);
    // A past controller still counts, one that is denied does not.
    f.put_os(DC, Some("member_server"), None, h(4));
    assert_eq!(f.list_row_of(alice).groups, groups);
    f.dc_role(DC2, h(4));
    f.event(DC2, 519, RID2, true, h(4));
    f.deny_at(DC, true, h(5));
    let groups = f.list_row_of(alice).groups;
    assert_eq!(groups.len(), 3);
    assert!(
        groups
            .iter()
            .all(|group| group.name.is_none() && group.last_confirmed.is_none())
    );
}

#[test]
fn the_domains_are_shown_with_the_numbers_of_their_members() {
    let f = controlled();
    assert_eq!(f.store.dai_privileged_domains(CUSTOMER).unwrap(), []);
    // Two users, one known; a group by its number, one by the table, and one that has
    // the SID of an account; and a privileged group in another.
    let table: Groups<'_> = &[
        (512, Some(&[RID, RID2, 513, 2000, 520])),
        (544, Some(&[RID, 512, 519])),
        (2000, Some(&[])),
    ];
    f.groups_at(DC, table, NOON, false);
    f.sid_named("alice", RID, m(1));
    f.sid_named("strange", 520, m(1));
    f.dc_role(DC2, NOON);
    let other = event(DC2, &group_in(SID2, 512), &sid(RID), true, m(1));
    f.events_at(&[other], m(1));
    let domains = f.store.dai_privileged_domains(CUSTOMER).unwrap();
    let domain =
        |sid: &str, name: Option<&str>, baseline, (members, group_members)| DaiPrivilegedDomain {
            sid: sid.to_string(),
            name: name.map(str::to_string),
            baseline,
            members,
            group_members,
        };
    assert_eq!(
        domains,
        [
            domain(SID, Some(DNS), Some(NOON), (5, 2)),
            domain(SID2, None, None, (1, 0)),
        ]
    );
    assert_eq!(f.store.dai_privileged_domains(OTHER).unwrap(), []);
}

// ---- History ----

#[test]
fn one_application_writes_one_entry_with_the_latest_time() {
    let f = controlled();
    let alice = f.sid_named("alice", RID, m(1));
    let events = [
        event(DC, &group(512), &sid(RID), true, m(5)),
        event(DC, &group(518), &sid(RID), true, m(20)),
        event(DC, &group(512), &sid(RID), false, m(10)),
    ];
    f.events_at(&events, m(21));
    assert_eq!(
        f.privilege_changes(alice),
        [(false, true, OBSERVED, Some(m(20)))]
    );
    assert_eq!(f.list_row_of(alice).revision, 1);
    // One that ends as it began writes none.
    let changes = f.account_changes(alice);
    let back = [
        event(DC, &group(519), &sid(RID), true, m(30)),
        event(DC, &group(519), &sid(RID), false, m(40)),
    ];
    f.events_at(&back, m(41));
    assert_eq!(f.account_changes(alice), changes);
    assert_eq!(f.list_row_of(alice).revision, 1);
}

#[test]
fn an_entry_never_goes_before_an_earlier_one() {
    let f = controlled();
    let alice = f.sid_named("alice", RID, m(1));
    f.edit_at(alice, DaiOperatorPrivilege::Privileged, h(9));
    // The callers of these are behind.
    f.event(DC, 512, RID, true, h(1));
    f.edit_at(alice, DaiOperatorPrivilege::NotPrivileged, h(2));
    f.edit_at(alice, DaiOperatorPrivilege::NotSet, h(10));
    let places: Vec<_> = f
        .account_changes(alice)
        .iter()
        .map(|change| (change.key.time, change.key.number))
        .collect();
    assert_eq!(places, [(h(10), 0), (h(9), 2), (h(9), 1), (h(9), 0)]);
    assert_eq!(f.privilege_changes(alice).len(), 4);
}

#[test]
fn the_history_is_read_in_pages() {
    let f = controlled();
    let alice = f.sid_named("alice", RID, m(1));
    for n in 0..105 {
        let value = if n % 2 == 0 {
            DaiOperatorPrivilege::Privileged
        } else {
            DaiOperatorPrivilege::NotSet
        };
        // Three at each time.
        f.edit_at(alice, value, m(10 + n / 3));
    }
    let read = |request: &DaiPageRequest<DaiAccountChangeKey>| {
        f.store
            .dai_account_changes(CUSTOMER, alice, request)
            .unwrap()
            .unwrap()
    };
    let mut request = DaiPageRequest {
        limit: 1_000,
        ..all_changes()
    };
    let first = read(&request);
    assert_eq!(
        (first.rows.len(), first.has_more, first.total),
        (100, true, 105)
    );
    request.from = Some(first.rows[99].key);
    let second = read(&request);
    assert_eq!((second.rows.len(), second.has_more), (5, false));
    let keys: Vec<_> = first
        .rows
        .iter()
        .chain(&second.rows)
        .map(|change| change.key)
        .collect();
    assert!(keys.is_sorted_by(|a, b| a < b));
    assert!(keys.is_sorted_by_key(|key| std::cmp::Reverse((key.time, key.number))));
    request = DaiPageRequest {
        from: Some(second.rows[0].key),
        direction: DaiPageDirection::Backward,
        limit: 2,
    };
    assert_eq!(read(&request).rows, first.rows[98..]);
    let unknown = f
        .store
        .dai_account_changes(CUSTOMER, id(77), &all_changes());
    assert_eq!(unknown.unwrap(), None);
}
