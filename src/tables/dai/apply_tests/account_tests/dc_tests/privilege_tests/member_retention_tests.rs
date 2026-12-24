//! Tests of the retention and the deletion of the members of privileged groups and of
//! the changes of accounts.

use super::*;

/// The families of the members and the changes.
const FAMILIES: [&str; 3] = [
    DAI_PRIVILEGED_MEMBERS,
    DAI_PRIVILEGED_BASELINES,
    DAI_ACCOUNT_CHANGES,
];

#[test]
fn a_current_member_keeps_its_account_and_sid_however_old() {
    let f = directory();
    f.dc_role(DC, NOON);
    f.groups_at(DC, &[(512, Some(&[RID]))], NOON, false);
    let alice = f.sid_named("alice", RID, m(1));
    f.sid_named("bob", RID2, m(1));
    let late = NOON + 400 * DAY;
    f.retention(late);
    assert_eq!(f.account_list(), ["ALICE@CORP.EXAMPLE.COM"]);
    assert_eq!(f.sids().into_keys().collect::<Vec<_>>(), [RID.to_string()]);
    assert_eq!(f.groups_of(alice), [(512, None)]);
    // Its changes from before the history period are gone all the same.
    assert_eq!(f.account_changes(alice), []);
    // Once it is removed, both expire as usual.
    f.event(DC, 512, RID, false, late);
    assert_eq!(f.since(RID), Some(None), "the os table is too old");
    f.dc_role(DC, late);
    f.process_dc(&[DC], late);
    f.apply_dc_log(late);
    assert_eq!(f.removed(RID), Some((late, Teller::Event)));
    assert_eq!(f.account_changes(alice).len(), 1);
    f.retention(late);
    assert_eq!(f.account_list(), Vec::<String>::new());
    assert_eq!(f.sids().len(), 0);
    // The changes go with the account, though they are new.
    assert_eq!(f.rows(DAI_ACCOUNT_CHANGES), []);
    assert_eq!(f.members().len(), 1);
}

#[test]
fn a_member_that_is_added_while_its_sid_expires_keeps_it() {
    let f = directory();
    f.dc_role(DC, NOON);
    f.sid_named("alice", RID, m(1));
    let late = NOON + 181 * DAY;
    // The account is seen by a sensor still, its SID is not.
    let alice = f.sid_account(RID);
    f.dai()
        .write(|txn| {
            f.dai()
                .widen_account(txn, CUSTOMER, alice, "alice", late, late)
        })
        .unwrap();
    f.dc_role(DC, late);
    set_before_commit_hook(Box::new(move |db| {
        let table = table_of(DC, rows_in(SID, &[(512, Some(&[RID]))]), late, false);
        store_table_in(&open_dai(db), &table);
    }));
    f.retention(late);
    assert_eq!(f.sid_account(RID), alice);
    assert_eq!(f.groups_of(alice), [(512, None)]);
}

#[test]
fn a_removed_member_is_deleted_after_30_days() {
    for (late, left) in [(0, 1), (1, 0)] {
        let f = directory();
        f.dc_role(DC, NOON);
        f.event(DC, 512, RID, false, m(1));
        f.event(DC, 512, RID2, true, m(1));
        f.retention(m(1) + 30 * DAY + late);
        assert_eq!(f.members().len(), 1 + left);
        assert!(f.since(RID2).is_some());
    }
}

#[test]
fn a_removed_member_that_a_usable_table_lists_stays() {
    let f = directory();
    f.dc_role(DC, NOON);
    f.event(DC, 512, RID, false, m(1));
    // A partial table that still has it, confirmed again and again.
    f.groups_at(DC, &[(512, Some(&[RID]))], m(2), true);
    let late = NOON + 31 * DAY;
    for table in [DaiHostTable::Os, DaiHostTable::Group] {
        f.confirm(DC, table, late);
    }
    f.retention(late);
    assert_eq!(f.removed(RID), Some((m(1), Teller::Event)));
    // Also while the endpoint is a controller no more.
    f.put_os(DC, Some("member_server"), None, late + 1);
    f.retention(late + 1);
    assert_eq!(f.members().len(), 1);
    // Not once the table is unusable.
    f.retention(late + 30 * DAY + 1);
    assert_eq!(f.members().len(), 0);
    drop(f);

    // Nor that of a denied one.
    let f = directory();
    for n in [DC, DC2] {
        f.dc_role(n, NOON);
    }
    f.event(DC2, 512, RID, false, m(1));
    f.groups_at(DC, &[(512, Some(&[RID]))], m(2), true);
    f.confirm(DC, DaiHostTable::Group, late);
    f.deny_at(DC, true, late);
    assert_eq!(f.members().len(), 1);
    f.retention(late);
    assert_eq!(f.members().len(), 0);
}

#[test]
fn changes_are_kept_for_the_history_period_of_their_customer() {
    let f = directory();
    f.dc_role(DC, NOON);
    let alice = f.sid_named("alice", RID, m(1));
    f.edit_at(alice, DaiOperatorPrivilege::Privileged, m(5));
    // The other customer has the default period of 180 days.
    let rows = f.rows(DAI_ACCOUNT_CHANGES);
    assert_eq!(rows.len(), 1);
    let theirs = [&OTHER.to_be_bytes()[..], &rows[0].0[4..]].concat();
    let cf = f.db().cf_handle(DAI_ACCOUNT_CHANGES).unwrap();
    f.db().put_cf(cf, &theirs, &rows[0].1).unwrap();
    f.update_settings(|update| update.history_retention_days = Some(90));
    f.dai()
        .write(|txn| {
            let late = NOON + 300 * DAY;
            f.dai()
                .widen_account(txn, CUSTOMER, alice, "alice", late, late)
        })
        .unwrap();
    for (now, own, other) in [
        (m(5) + 90 * DAY, 1, 1),
        (m(5) + 90 * DAY + 1, 0, 1),
        (m(5) + 180 * DAY, 0, 1),
        (m(5) + 180 * DAY + 1, 0, 0),
    ] {
        f.retention(now);
        assert_eq!(f.rows_of(DAI_ACCOUNT_CHANGES, CUSTOMER).len(), own);
        assert_eq!(f.rows_of(DAI_ACCOUNT_CHANGES, OTHER).len(), other);
    }
    // The next entry goes on from the state of the deleted one.
    assert!(f.list_row_of(alice).privileged);
}

#[test]
fn deleting_a_customer_leaves_none_of_its_rows() {
    let f = directory();
    f.dc_role(DC, NOON);
    f.groups_at(DC, &[(512, Some(&[RID]))], NOON, false);
    let alice = f.sid_named("alice", RID, m(1));
    f.edit_at(alice, DaiOperatorPrivilege::Privileged, m(5));
    // The same rows of another customer.
    let theirs = |family: &str| -> Vec<RawRow> {
        f.rows_of(family, CUSTOMER)
            .into_iter()
            .map(|(key, value)| ([&OTHER.to_be_bytes()[..], &key[4..]].concat().into(), value))
            .collect()
    };
    let kept = FAMILIES.map(theirs);
    for (family, rows) in FAMILIES.into_iter().zip(&kept) {
        assert!(!rows.is_empty(), "{family}");
        let cf = f.db().cf_handle(family).unwrap();
        for (key, value) in rows {
            f.db().put_cf(cf, key, value).unwrap();
        }
    }
    // An application before the settings are gone, and an edit of the account at every
    // step until that is gone.
    f.groups_at(DC, &[(512, Some(&[RID, RID2]))], m(70), false);
    let events = [event(DC, &group(518), &sid(RID), true, m(71))];
    send_events_in(&f.dai(), &events, m(71));
    let edits = Rc::new(Cell::new(0));
    let made = Rc::clone(&edits);
    set_prefix_hook(Box::new(move |db, _, _| {
        let dai = open_dai(db);
        dai.apply_host_observations(CUSTOMER, 500, m(71)).unwrap();
        let Some(row) = dai
            .accounts_by_id(CUSTOMER, &[alice], NOON)
            .unwrap()
            .remove(0)
            .1
        else {
            return true;
        };
        let value = match row.operator_privilege {
            DaiOperatorPrivilege::Privileged => DaiOperatorPrivilege::NotPrivileged,
            _ => DaiOperatorPrivilege::Privileged,
        };
        dai.update_account(CUSTOMER, alice, row.revision, None, Some(value), &m(72))
            .unwrap();
        made.set(made.get() + 1);
        false
    }));
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert!(!clear_prefix_hook(), "the account was gone at last");
    assert!(edits.get() > 10);
    for (family, rows) in FAMILIES.into_iter().zip(kept) {
        assert_eq!(f.rows_of(family, CUSTOMER), [], "{family}");
        assert_eq!(f.rows_of(family, OTHER), rows, "{family}");
    }
    assert_eq!(f.account_list(), Vec::<String>::new());
}
