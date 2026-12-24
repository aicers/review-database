//! Tests of the administrators of hosts and of the mark of logon sessions.

use review_protocol::types::{DaiHostMemberName, DaiHostUserRow};

use super::*;
use crate::{DaiHostAdministrators, DaiTimeRange};

/// The SID of the machine whose local accounts these are.
const MACHINE: &str = "S-1-5-21-4-4-4";

fn user(name: &str, sid: Option<&str>, uid: Option<u32>, privileged: bool) -> DaiHostUserRow {
    DaiHostUserRow {
        name: name.to_string(),
        sid: sid.map(str::to_string),
        uid,
        enabled: Some(true),
        privileged: Some(privileged),
    }
}

fn windows_group(
    group: &str,
    privileged: bool,
    members: Option<&[(&str, Option<&str>)]>,
) -> DaiHostGroupRow {
    DaiHostGroupRow {
        name: None,
        sid: Some(group.to_string()),
        gid: None,
        privileged: Some(privileged),
        members: members.map(|all| all.iter().map(|(sid, _)| (*sid).to_string()).collect()),
        member_names: members.map(|all| {
            all.iter()
                .filter_map(|(sid, name)| {
                    Some(DaiHostMemberName {
                        sid: (*sid).to_string(),
                        name: (*name)?.to_string(),
                    })
                })
                .collect()
        }),
    }
}

fn linux_group(name: &str, gid: u32, privileged: bool, members: &[&str]) -> DaiHostGroupRow {
    DaiHostGroupRow {
        name: Some(name.to_string()),
        sid: None,
        gid: Some(gid),
        privileged: Some(privileged),
        members: Some(members.iter().map(ToString::to_string).collect()),
        member_names: None,
    }
}

impl Fixture {
    fn rows_at(&self, n: u128, rows: DaiHostRows, time: i64, partial: bool) {
        store_table_in(&self.dai(), &table_of(n, rows, time, partial));
    }

    fn local(&self, n: u128, name: &'static str) -> Uuid {
        let dai = self.dai();
        dai.write(|txn| {
            let named = (name.to_ascii_uppercase(), name);
            dai.create_local_account(txn, CUSTOMER, id(n), named, (NOON, NOON))
        })
        .unwrap()
    }

    /// Returns the administrators of the only host of `device`: name, SID or uid, account
    /// and the last part of the group they are one through.
    fn administrators(&self, device: Uuid, now: i64) -> Vec<Shown> {
        let mut hosts = self
            .store
            .dai_device_administrators(CUSTOMER, device, now)
            .unwrap()
            .unwrap();
        assert_eq!(hosts.len(), 1);
        shown(&hosts.remove(0))
    }
}

type Shown = (Option<String>, Option<String>, Option<Uuid>, Option<String>);

fn shown(host: &DaiHostAdministrators) -> Vec<Shown> {
    host.administrators
        .iter()
        .map(|found| {
            let id = found
                .sid
                .clone()
                .or_else(|| found.uid.map(|uid| uid.to_string()));
            (found.name.clone(), id, found.account, found.through.clone())
        })
        .collect()
}

/// Returns the entry of one that the tables list.
fn listed(name: Option<&str>, id: &str, account: Option<Uuid>) -> Shown {
    (
        name.map(str::to_string),
        Some(id.to_string()),
        account,
        None,
    )
}

#[test]
fn a_windows_host_has_local_and_domain_administrators() {
    let f = directory();
    f.dc_role(DC, NOON);
    f.groups_at(DC, &[(512, Some(&[RID]))], NOON, false);
    let boss = f.sid_named("boss", RID, m(1));
    let carol = f.sid_named("carol", RID2, m(1));
    // A domain account whose SID is not known, and one local to the host.
    f.ticket(&Tk {
        name: "dave",
        rid: None,
        domain: Some(DNS),
        ..ALICE.at(m(1))
    });
    let dave = f.account("DAVE@CORP.EXAMPLE.COM").0;
    let device = f.host_on(DC2, 1, "10.0.0.7", NOON);
    f.put_os(DC2, Some("workstation"), Some(DNS), NOON);
    let local = f.local(DC2, "Administrator");
    let bob = f.local(DC2, "bob");
    let admin = format!("{MACHINE}-500");
    let bob_sid = format!("{MACHINE}-1001");
    let users = vec![
        user("Administrator", Some(&admin), None, true),
        user("bob", Some(&bob_sid), None, false),
    ];
    f.rows_at(DC2, DaiHostRows::User(users), NOON, false);
    let unknown = format!("{SID2}-1106");
    let (carol_sid, dave_sid, admins) = (sid(RID2), sid(1107), sid(512));
    let groups = |extra: &[DaiHostGroupRow]| {
        let members = [
            (admin.as_str(), None),
            // Its name comes with that of the host.
            (bob_sid.as_str(), Some("CORP\\bob")),
            (carol_sid.as_str(), Some("somebody")),
            (dave_sid.as_str(), Some("dave")),
            (admins.as_str(), Some("Domain Admins")),
            // Of a domain that is not known, with the name of a local account.
            (unknown.as_str(), Some("Administrator")),
        ];
        let mut rows = vec![
            windows_group("S-1-5-32-544", true, Some(&members)),
            windows_group("S-1-5-32-545", false, Some(&[("S-1-5-11", None)])),
        ];
        rows.extend_from_slice(extra);
        DaiHostRows::Group(rows)
    };
    f.rows_at(DC2, groups(&[]), m(5), false);
    let expected = [
        listed(Some("carol?"), &carol_sid, Some(carol)),
        listed(Some("dave"), &dave_sid, Some(dave)),
        listed(Some("Domain Admins"), &admins, None),
        listed(Some("Administrator"), &admin, Some(local)),
        listed(Some("bob"), &bob_sid, Some(bob)),
        listed(Some("Administrator"), &unknown, None),
        (
            Some("BOSS@CORP.EXAMPLE.COM".to_string()),
            Some(sid(RID)),
            Some(boss),
            Some(admins.clone()),
        ),
    ];
    let mut found = f.administrators(device, m(6));
    // The names the tables give, and the SID decides about the account.
    for (name, sid, ..) in &mut found {
        if sid.as_ref() == Some(&carol_sid) {
            assert_eq!(name.as_deref(), Some("somebody"));
            *name = Some("carol?".to_string());
        } else if sid.as_ref() == Some(&bob_sid) {
            assert_eq!(name.as_deref(), Some("CORP\\bob"));
            *name = Some("bob".to_string());
        }
    }
    let by_id = |rows: &[Shown]| {
        rows.iter()
            .cloned()
            .map(|row| (row.1.clone(), row))
            .collect::<BTreeMap<_, _>>()
    };
    assert_eq!(by_id(&found), by_id(&expected));
    assert_eq!(found.last(), expected.last());
    // None of them is privileged for that.
    for account in [local, bob, carol, dave] {
        assert!(!f.list_row_of(account).privileged);
    }

    // The sources, and none after 30 days.
    let read = |now| {
        f.store
            .dai_device_administrators(CUSTOMER, device, now)
            .unwrap()
            .unwrap()
            .remove(0)
    };
    let host = read(m(6));
    assert_eq!(host.endpoint, id(DC2));
    let groups_source = host.groups.unwrap();
    assert_eq!(
        (groups_source.confirmed_at, groups_source.partial),
        (m(5), false)
    );
    assert_eq!(host.users.unwrap().confirmed_at, NOON);
    let old = read(m(5) + 30 * DAY + 1);
    assert_eq!(
        (old.users, old.groups, old.administrators),
        (None, None, Vec::new())
    );
    let none = f.store.dai_device_administrators(CUSTOMER, id(77), m(6));
    assert_eq!(none.unwrap(), None);
}

#[test]
fn an_administrator_through_a_group_has_the_sid_that_is_in_that_group() {
    const RID3: u32 = 1106;
    let f = directory();
    f.dc_role(DC, NOON);
    // One account with two SIDs, each in groups of its own and both in one, and another
    // account.
    let members = [
        (512, Some(&[RID][..])),
        (518, Some(&[RID2, RID3])),
        (519, Some(&[RID, RID2])),
    ];
    f.groups_at(DC, &members, NOON, false);
    let boss = f.sid_named("boss", RID, m(1));
    assert_eq!(f.sid_named("boss", RID2, m(2)), boss);
    let carol = f.sid_named("carol", RID3, m(2));
    let device = f.host_on(DC2, 1, "10.0.0.7", NOON);
    f.put_os(DC2, Some("workstation"), Some(DNS), NOON);
    let through = |name: &str, rid, account, number| {
        (
            Some(format!("{name}@{DNS}")),
            Some(sid(rid)),
            Some(account),
            Some(sid(number)),
        )
    };
    // The groups of the domain that are administrators of the host, and the accounts that
    // are through them.
    let mut both = vec![
        through("BOSS", RID2, boss, 518),
        through("CAROL", RID3, carol, 518),
    ];
    both.sort_unstable_by_key(|row| row.2);
    let cases = [
        (&[512][..], vec![through("BOSS", RID, boss, 512)]),
        (&[518], both),
        (&[519], vec![through("BOSS", RID, boss, 519)]),
        // By the first group, once, and the groups in order.
        (
            &[519, 518, 512],
            vec![
                through("BOSS", RID, boss, 512),
                through("CAROL", RID3, carol, 518),
            ],
        ),
    ];
    let mut time = m(3);
    let mut administrators = |rids: &[u32]| {
        let sids: Vec<_> = rids.iter().map(|rid| sid(*rid)).collect();
        let listed: Vec<_> = sids.iter().map(|sid| (sid.as_str(), None)).collect();
        let group = windows_group("S-1-5-32-544", true, Some(&listed));
        time += MINUTE;
        f.rows_at(DC2, DaiHostRows::Group(vec![group]), time, false);
        f.administrators(device, time)
    };
    for (numbers, expected) in cases {
        let found = administrators(numbers);
        let (listed, through) = found.split_at(numbers.len());
        assert!(listed.iter().all(|row| row.3.is_none()), "{numbers:?}");
        assert_eq!(through, expected, "{numbers:?}");
    }
    // One the table lists itself, by either SID, is not listed again.
    assert_eq!(
        administrators(&[512, RID2]),
        [
            (None, Some(sid(RID2)), Some(boss), None),
            (None, Some(sid(512)), None, None),
        ]
    );
}

#[test]
fn a_linux_host_has_administrators_by_name() {
    let f = directory();
    f.ticket(&ALICE);
    let device = f.host_on(DC2, 1, "10.0.0.7", NOON);
    let users = vec![
        user("root", None, Some(0), true),
        user("ann", None, Some(1000), false),
        user("ben", None, Some(1001), false),
    ];
    let groups = vec![
        linux_group("root", 0, true, &["root"]),
        linux_group("sudo", 27, true, &["ann", "zoe", "carl@corp.example.com"]),
        linux_group("users", 100, false, &["ben"]),
    ];
    f.rows_at(DC2, DaiHostRows::User(users), NOON, false);
    f.rows_at(DC2, DaiHostRows::Group(groups), NOON, false);
    let root = f.local(DC2, "root");
    let ann = f.local(DC2, "ann");
    f.dc_role(DC, NOON);
    f.ticket(&Tk {
        name: "zoe",
        rid: None,
        domain: Some("CORP"),
        ..ALICE.at(m(1))
    });
    // No user of the host, so the only domain account with the name.
    let zoe = f.account("CORP\\ZOE").0;
    assert_eq!(
        f.administrators(device, m(1)),
        [
            listed(Some("ann"), "1000", Some(ann)),
            (Some("carl@corp.example.com".to_string()), None, None, None),
            listed(Some("root"), "0", Some(root)),
            (Some("zoe".to_string()), None, Some(zoe), None),
        ]
    );
}

#[test]
fn the_accounts_of_a_domain_controller_are_of_its_domain() {
    let f = directory();
    f.dc_role(DC, NOON);
    let device = f.host_on(DC, 1, "10.0.0.250", NOON);
    f.groups_at(
        DC,
        &[(512, Some(&[RID])), (544, Some(&[500, 512]))],
        NOON,
        false,
    );
    let admin = sid(500);
    let users = vec![user("Administrator", Some(&admin), None, true)];
    f.rows_at(DC, DaiHostRows::User(users), NOON, false);
    let boss = f.sid_named("boss", RID, m(1));
    f.ticket(&Tk {
        name: "Administrator",
        rid: None,
        domain: Some(DNS),
        ..ALICE.at(m(1))
    });
    let account = f.account("ADMINISTRATOR@CORP.EXAMPLE.COM").0;
    let found = f.administrators(device, m(2));
    assert!(found.contains(&listed(Some("Administrator"), &admin, Some(account))));
    // The table lists this one itself, in the group.
    assert!(found.contains(&(None, Some(sid(RID)), Some(boss), None)));
}

// ---- Sessions ----

/// Logs `name` with the last part `rid` of its SID on to endpoint `n` at `time`.
fn log_on(f: &Fixture, n: u128, name: &str, domain: Option<&str>, rid: Option<u32>, time: i64) {
    let observation = DaiHostObservation {
        endpoint: id(n),
        first_seen: time,
        last_seen: time,
        count: 1,
        body: DaiHostObservationBody::Logon {
            os: DaiHostOsFamily::Windows,
            way: DaiHostLogonWay::Console,
            phase: DaiHostLogonPhase::Start,
            account: HostAccountName {
                name: name.to_string(),
                domain: domain.map(str::to_string),
                sid: rid.map(sid),
            },
            session: Some(DaiHostSession::Windows {
                logon_id: u64::try_from(time / MINUTE).unwrap(),
            }),
            linked_session: None,
            remote_ip: None,
            time: Some(time),
        },
    };
    let slot = slot_floor(time).unwrap();
    let batch = batch(Kind::WindowsLogon, slot, 1, vec![observation]);
    assert_eq!(
        f.store.store_dai_host_observations(&batch, time).unwrap(),
        0
    );
    f.apply_dc_log(time);
}

/// Returns whether each session of `device`, the latest first, is an administrator's.
fn marks(f: &Fixture, device: Uuid, now: i64) -> Vec<Option<bool>> {
    let page = DaiPageRequest {
        from: None,
        direction: DaiPageDirection::Forward,
        limit: 100,
    };
    let range = DaiTimeRange {
        from: NOON,
        to: now,
    };
    f.store
        .dai_device_sessions(CUSTOMER, device, range, &page, now)
        .unwrap()
        .unwrap()
        .rows
        .into_iter()
        .map(|session| session.is_administrator)
        .collect()
}

#[test]
fn a_session_is_marked_by_the_present_tables() {
    let f = directory();
    f.dc_role(DC, NOON);
    f.groups_at(DC, &[(512, Some(&[RID]))], NOON, false);
    f.sid_named("boss", RID, m(1));
    let device = f.host_on(DC2, 1, "10.0.0.7", NOON);
    f.put_os(DC2, Some("workstation"), Some(DNS), NOON);
    // A domain administrator, another domain account and a local one, the latest first.
    log_on(&f, DC2, "bob", None, None, m(1));
    log_on(&f, DC2, "carol", Some("CORP2"), Some(RID2), m(2));
    log_on(&f, DC2, "boss", Some("CORP2"), Some(RID), m(3));
    let local = |members| {
        DaiHostRows::Group(vec![
            windows_group("S-1-5-32-544", true, members),
            windows_group("S-1-5-32-545", false, None),
        ])
    };
    let (admins, bob) = (sid(512), format!("{MACHINE}-1001"));
    let both = [(admins.as_str(), None), (bob.as_str(), Some("bob"))];
    // No table yet.
    assert_eq!(marks(&f, device, m(5)), [None, None, None]);
    for (rows, partial, expected) in [
        (
            local(Some(&both)),
            false,
            [Some(true), Some(false), Some(true)],
        ),
        (local(Some(&both)), true, [Some(true), None, Some(true)]),
        (local(Some(&[])), false, [Some(false); 3]),
        // The members of the group were not reported.
        (local(None), false, [None; 3]),
    ] {
        let time = f
            .store
            .dai_host_state(CUSTOMER, id(DC2), DaiHostTable::Group)
            .unwrap()
            .map_or(m(5), |table| table.taken_at + MINUTE);
        f.rows_at(DC2, rows, time, partial);
        assert_eq!(marks(&f, device, time), expected);
    }
    // One that is not usable any more tells nothing.
    f.rows_at(DC2, local(Some(&both)), m(20), false);
    assert_eq!(
        marks(&f, device, m(21)),
        [Some(true), Some(false), Some(true)]
    );
    assert_eq!(marks(&f, device, m(20) + 30 * DAY + 1), [None; 3]);
    // Out of the group of the domain, no administrator of the host.
    f.groups_at(DC, &[(512, Some(&[]))], h(1), false);
    assert_eq!(
        marks(&f, device, h(1)),
        [Some(false), Some(false), Some(true)]
    );
}
