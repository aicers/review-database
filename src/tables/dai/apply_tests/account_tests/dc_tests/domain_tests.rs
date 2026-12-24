//! Tests of the domains confirmed domain controllers state.

use super::*;

const NEW: &str = "NEW.EXAMPLE.COM";

fn differs(f: &Fixture, n: u128, now: i64) -> bool {
    f.shown(n, now).unwrap().domain.unwrap().differs
}

#[test]
fn a_domain_is_known_once_both_tables_state_it() {
    for os_first in [true, false] {
        let f = directory();
        let os = |f: &Fixture| f.put_os(DC, CONTROLLER, Some(" corp.Example.com "), NOON);
        let groups = |f: &Fixture| f.groups(DC, &[&sid(512)], NOON, true);
        if os_first {
            os(&f);
            assert_eq!(f.stated(), None);
            groups(&f);
        } else {
            groups(&f);
            assert_eq!(f.stated(), None);
            os(&f);
        }
        assert_eq!(f.stated(), Some((DNS.to_string(), NOON)));
    }
}

#[test]
fn a_controller_can_state_nothing() {
    let admins = sid(512);
    let two = [admins.as_str(), "S-1-5-21-7-7-7-512"];
    for (role, name, sids) in [
        (CONTROLLER, Some("CORP"), &[admins.as_str()][..]),
        (CONTROLLER, None, &[admins.as_str()]),
        (CONTROLLER, Some(DNS), &["S-1-5-32-544"]),
        (CONTROLLER, Some(DNS), &["S-1-5-32-512"]),
        (CONTROLLER, Some(DNS), &two),
        (Some("member_server"), Some(DNS), &[admins.as_str()]),
    ] {
        let f = directory();
        f.put_os(DC, role, name, NOON);
        f.groups(DC, sids, NOON, false);
        assert_eq!(f.stated(), None, "{role:?} {name:?} {sids:?}");
        if role == CONTROLLER {
            assert_eq!(f.shown(DC, NOON).unwrap().domain, None);
        }
    }
    // A denied one.
    let f = directory();
    f.deny(DC, true);
    f.controller(DC, DNS, NOON);
    assert_eq!(f.stated(), None);
}

#[test]
fn the_time_of_a_statement_moves_once_a_day() {
    let f = domain();
    f.confirm(DC, DaiHostTable::Os, NOON + DAY - 1);
    assert_eq!(f.stated(), Some((DNS.to_string(), NOON)));
    f.confirm(DC, DaiHostTable::Group, NOON + DAY);
    assert_eq!(f.stated(), Some((DNS.to_string(), NOON + DAY)));
}

#[test]
fn a_name_stays_while_another_controller_with_a_recent_group_table_states_it() {
    // How old the group table of the other is when the new name is stated, and
    // whether it is partial.
    for (age, partial, replaced) in [
        (3 * HOUR, false, false),
        (3 * HOUR + 1, false, true),
        (0, true, true),
    ] {
        let f = directory();
        f.put_os(DC, CONTROLLER, Some(DNS), NOON);
        f.groups(DC, &[&sid(512)], NOON, partial);
        f.controller(DC2, NEW, NOON + age);
        let name = if replaced { NEW } else { DNS };
        assert_eq!(f.stated().unwrap().0, name, "{age} {partial}");
        let now = NOON + age;
        let expected = [replaced, !replaced];
        assert_eq!([DC, DC2].map(|n| differs(&f, n, now)), expected);
    }
}

#[test]
fn a_controller_not_recorded_as_confirmed_yet_keeps_the_name_too() {
    let f = directory();
    f.controller(DC2, DNS, NOON);
    f.deny(DC, true);
    f.controller(DC, DNS, NOON);
    // Confirmed by turning HostState on, which records nothing of an endpoint.
    f.host_state(false);
    f.deny(DC, false);
    f.host_state(true);
    assert_eq!(f.shown(DC, m(1)), None);
    f.controller(DC2, NEW, m(1));
    assert_eq!(f.stated(), Some((DNS.to_string(), NOON)));
    assert!(differs(&f, DC2, m(1)));
}

#[test]
fn controllers_that_agree_replace_nothing_and_the_only_one_can_rename() {
    let f = domain();
    f.controller(DC2, DNS, m(1));
    assert_eq!(f.stated(), Some((DNS.to_string(), NOON)));
    assert!(!differs(&f, DC2, m(1)));

    let f = domain();
    f.ticket(&ALICE);
    f.put_os(DC, CONTROLLER, Some(NEW), m(5));
    assert_eq!(f.stated(), Some((NEW.to_string(), m(5))));
    // The accounts that exist keep their names, and the next one gets the new one.
    assert_eq!(f.account_list(), ["ALICE@CORP.EXAMPLE.COM"]);
    f.ticket(&ALICE.at(m(10)));
    assert_eq!(
        f.account_list(),
        ["ALICE@CORP.EXAMPLE.COM", "ALICE@NEW.EXAMPLE.COM"]
    );
}

#[test]
fn a_denial_lets_the_next_table_replace_the_name() {
    let f = domain();
    f.controller(DC2, NEW, m(1));
    f.deny(DC, true);
    assert_eq!(
        f.stated().unwrap().0,
        DNS,
        "a denial itself changes nothing"
    );
    f.confirm(DC2, DaiHostTable::Group, m(62));
    assert_eq!(f.stated(), Some((NEW.to_string(), m(62))));

    // Denying the one that states another name instead.
    let f = domain();
    f.controller(DC2, NEW, m(1));
    f.deny(DC2, true);
    f.confirm(DC2, DaiHostTable::Group, m(62));
    f.confirm(DC2, DaiHostTable::Os, m(62));
    assert_eq!(f.stated(), Some((DNS.to_string(), NOON)));
}

#[test]
fn a_statement_racing_that_of_another_controller_sees_it() {
    // The group table of the first controller is too old when the second one states
    // another name, but is confirmed before that commits.
    let f = domain();
    let late = NOON + 5 * HOUR;
    f.put_os(DC2, CONTROLLER, Some(NEW), late);
    let hash = f
        .store
        .dai_host_state(CUSTOMER, id(DC), DaiHostTable::Group)
        .unwrap()
        .unwrap()
        .content_hash;
    set_before_commit_hook(Box::new(move |db| {
        let confirmation = DaiHostConfirmation {
            customer_id: CUSTOMER,
            snapshots: vec![DaiHostSnapshotDigest {
                endpoint: id(DC),
                table: DaiHostTable::Group,
                taken_at: late,
                content_hash: hash,
            }],
        };
        open_dai(db)
            .confirm_host_snapshots(&confirmation, late)
            .unwrap();
    }));
    f.groups(DC2, &[&sid(512)], late, false);
    assert_eq!(f.stated().unwrap().0, DNS);
    assert!(differs(&f, DC2, late));
}

#[test]
fn the_recent_group_tables_of_a_domain_are_returned_with_their_rows() {
    let f = domain();
    f.controller(DC2, NEW, m(1));
    // A partial one, one of another domain, and one of no domain controller.
    f.put_os(3, CONTROLLER, Some(DNS), m(1));
    f.groups(3, &["S-1-5-21-7-7-7-512"], m(1), false);
    f.put_os(4, CONTROLLER, Some(DNS), m(1));
    f.groups(4, &[&sid(512)], m(1), true);
    let dai = f.dai();
    let tables = |now| {
        dai.read(|txn| {
            let settings = dai.host_settings(txn, CUSTOMER)?;
            dai.recent_dc_groups(txn, CUSTOMER, SID, &settings, now)
        })
        .unwrap()
        .into_iter()
        .map(|(endpoint, name, groups)| (endpoint.as_u128(), name, groups.len()))
        .collect::<Vec<_>>()
    };
    let (one, two) = ((DC, DNS.to_string(), 2), (DC2, NEW.to_string(), 2));
    assert_eq!(tables(NOON + 3 * HOUR), [one, two.clone()]);
    assert_eq!(tables(NOON + 3 * HOUR + 1), [two]);
    assert_eq!(tables(m(1) + 3 * HOUR + 1), []);
}

#[test]
fn a_racing_table_gives_the_accounts_of_an_application_its_domain() {
    let f = directory();
    f.put_os(DC, CONTROLLER, Some(DNS), NOON);
    send_in(&f.dai(), &[ALICE], 1, NOON);
    set_before_commit_hook(Box::new(|db| {
        store_table_in(
            &open_dai(db),
            &table_of(DC, group_rows(&[&sid(512)]), NOON, false),
        );
    }));
    f.apply_dc_log(NOON);
    assert_eq!(f.account_list(), ["ALICE@CORP.EXAMPLE.COM"]);
}
