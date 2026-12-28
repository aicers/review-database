//! Tests of the accounts in resolve answers: who was logged on to a device, by the
//! sessions of its endpoints, and what follows them.

use DaiResolveWhen::{At, Window};

use super::super::super::observation::{GapRow, gap_key};
use super::{
    super::super::{
        account::{AccountEvidenceSource, account_evidence_key, account_key},
        logon_session_read::take_present_reads,
        netbios::AccountAliasRow,
        radius::{RadiusAccountRow, device_account_key},
    },
    *,
};
use crate::{
    DaiAccountEvidenceSource as Source, DaiEndpointResolveItem, DaiLocalAccount,
    DaiOperatorPrivilege, DaiResolveAnswer, DaiResolveItem, DaiResolveOptions, DaiResolveWhen,
    DaiResolvedAccount, DaiSharedIpEntry, DaiSubjectKind,
    tables::{
        DAI_ACCOUNT_ALIASES, DAI_ACCOUNT_BINDINGS, DAI_ACCOUNT_EVIDENCE, DAI_DEVICE_ACCOUNTS,
        DAI_FIXED_IPS, DAI_SENSOR_GAPS,
    },
};

/// The address of the device of [`desk`].
const ADDR: &str = "10.0.0.9";
const ACCOUNTS: DaiResolveOptions = DaiResolveOptions {
    with_explanation: false,
    with_accounts: true,
    with_past_ips: false,
};
const NAMES: [&str; 17] = [
    "u01", "u02", "u03", "u04", "u05", "u06", "u07", "u08", "u09", "u10", "u11", "u12", "u13",
    "u14", "u15", "u16", "u17",
];

/// Returns [`hosts`] with endpoint 1 on a device that has [`ADDR`] from 40 days
/// before to 40 days after [`NOON`], and the device.
fn desk() -> (Fixture, Uuid) {
    let f = hosts();
    let device = f.leased_device(9, ADDR);
    f.joins(1, device);
    (f, device)
}

fn long_ago() -> i64 {
    NOON - 40 * DAY
}

fn over(from: i64, to: i64) -> DaiResolveWhen {
    Window { from, to }
}

fn names(accounts: &[DaiResolvedAccount]) -> Vec<&str> {
    accounts
        .iter()
        .map(|account| account.name.trim_start_matches("CORP\\"))
        .collect()
}

impl Fixture {
    fn leased_device(&self, mac: u8, addr: &'static str) -> Uuid {
        let lease = Lease {
            secs: Some(40 * 86_400),
            ..Lease::ack(long_ago(), addr, mac)
        };
        self.applied(A, &lease);
        self.owner(mac)
    }

    /// Puts endpoint `n` on `device`.
    fn joins(&self, n: u128, device: Uuid) {
        let dai = self.dai();
        dai.write(|txn| {
            let mut edits = DeviceEdits::default();
            let time = long_ago();
            dai.put_endpoint_on(txn, CUSTOMER, id(n), device, time, &mut edits)?;
            let classifier = super::super::super::classify::Classifier::new(time);
            let source = ChangeSource::Operator;
            edits.flush(&dai, txn, CUSTOMER, source, time, &classifier)
        })
        .unwrap();
    }

    /// Moves endpoint `n` from `device` to a new one at `time`.
    fn detaches(&self, n: u128, device: Uuid, time: i64) -> Uuid {
        let dai = self.dai();
        dai.write(|txn| dai.detach_endpoint(txn, CUSTOMER, device, id(n), time))
            .unwrap()
    }

    /// Stores and applies `recs`, a month after [`NOON`].
    fn records(&self, recs: &[Rec]) {
        for rec in recs {
            self.at_now(NOON + 30 * DAY, rec);
        }
    }

    fn address_answer(&self, addr: &str, when: DaiResolveWhen) -> DaiResolveAnswer {
        let item = DaiResolveItem {
            site: None,
            sensors: Vec::new(),
            channels: Vec::new(),
            ip: ip(addr),
            when,
        };
        self.store
            .dai_resolve(CUSTOMER, &[item], ACCOUNTS, NOON)
            .unwrap()
            .remove(0)
            .unwrap()
    }

    fn at_address(&self, when: DaiResolveWhen) -> Vec<DaiResolvedAccount> {
        self.address_answer(ADDR, when).accounts.unwrap()
    }

    fn on_endpoint(&self, n: u128, when: DaiResolveWhen) -> Vec<DaiResolvedAccount> {
        let item = DaiEndpointResolveItem {
            endpoint: id(n),
            when,
        };
        let answer = self
            .store
            .dai_resolve_endpoints(CUSTOMER, &[item], true, NOON)
            .unwrap()
            .remove(0)
            .unwrap();
        assert!(answer.device.is_some());
        answer.accounts.unwrap()
    }

    /// Returns the accounts in the answer for [`ADDR`], which are those in the one
    /// for endpoint 1.
    fn present(&self, when: DaiResolveWhen) -> Vec<DaiResolvedAccount> {
        let accounts = self.at_address(when);
        assert_eq!(self.on_endpoint(1, when), accounts, "{when:?}");
        accounts
    }

    /// Stores a RADIUS session of `account` from `start` to `end`: one of `device`, or
    /// one that only names [`ADDR`].
    fn radius(&self, device: Option<Uuid>, account: Uuid, start: i64, end: i64) {
        let row = RadiusAccountRow {
            end: Some(end),
            account,
            end_estimated: false,
            session: Vec::new(),
            last: end,
            inactivity: HOUR,
            device,
            mac: None,
            endpoint: None,
            nas_id: String::new(),
            nas_port: 0,
            nas_port_id: String::new(),
        };
        if let Some(device) = device {
            let key = device_account_key(CUSTOMER, device, start, account);
            self.put(DAI_DEVICE_ACCOUNTS, &key, &row);
        } else {
            let site = self.store.ensure_default_site(CUSTOMER).unwrap();
            let key = binding_key(CUSTOMER, &site, ip(ADDR), start);
            self.put(DAI_ACCOUNT_BINDINGS, &key, &row);
        }
    }

    /// Stores evidence of `account` at [`ADDR`].
    fn account_seen(&self, account: Uuid, source: AccountEvidenceSource, time: i64) {
        let site = self.store.ensure_default_site(CUSTOMER).unwrap();
        let key = account_evidence_key(CUSTOMER, (&site, ip(ADDR)), time, account, source);
        self.put(DAI_ACCOUNT_EVIDENCE, &key, &());
    }

    /// Creates the accounts `names` by sessions on endpoint 4, which has no device.
    fn accounts_named(&self, names: &[&'static str]) -> Vec<Uuid> {
        for (nth, name) in (100..).zip(names) {
            self.records(&[start(nth, NOON - 20 * DAY).on(4).by(name)]);
        }
        names
            .iter()
            .map(|name| self.id_of_account(&format!("CORP\\{}", name.to_uppercase())))
            .collect()
    }
}

// ---- When a session counts ----

#[test]
fn a_session_counts_from_its_start_to_its_logoff_or_for_ten_hours() {
    let ten = 10 * HOUR;
    let reused = |after| start(X, NOON + after).by("bob");
    let rebooted = |after| ssh(2, 6, NOON + after).by("bob");
    // What is known besides the start, and how long the session counts.
    let cases: [(&str, Rec, Option<Rec>, i64); 7] = [
        ("none", start(X, NOON), None, ten),
        (
            "logoff",
            start(X, NOON),
            Some(end(X, NOON + 3 * HOUR)),
            3 * HOUR,
        ),
        (
            "late logoff",
            start(X, NOON),
            Some(end(X, NOON + 20 * HOUR)),
            20 * HOUR,
        ),
        ("reused", start(X, NOON), Some(reused(2 * HOUR)), 2 * HOUR),
        ("reused late", start(X, NOON), Some(reused(ten + 1)), ten),
        (
            "reboot",
            ssh(1, 5, NOON),
            Some(rebooted(4 * HOUR)),
            4 * HOUR,
        ),
        ("reboot late", ssh(1, 5, NOON), Some(rebooted(DAY)), ten),
    ];
    for (case, first, then, length) in cases {
        let (f, _) = desk();
        f.records(&[first]);
        f.records(then.as_slice());
        let counts = |when| names(&f.present(when)).contains(&"ALICE");
        let end = NOON + length;
        for (time, expected) in [
            (NOON - 1, false),
            (NOON, true),
            (end - 1, true),
            (end, false),
            (NOON + 29 * DAY, false),
        ] {
            assert_eq!(counts(At(time)), expected, "{case} {}", time - NOON);
            assert_eq!(counts(over(time, time)), expected, "{case}");
        }
        // Windows that touch it at an edge, lie in it and go past it.
        for (from, to, expected) in [
            (NOON - HOUR, NOON - 1, false),
            (NOON - HOUR, NOON, true),
            (NOON + 1, NOON + 2, true),
            (NOON - 1, end + 1, true),
            (end - 1, end + DAY, true),
            (end, end + DAY, false),
        ] {
            assert_eq!(counts(over(from, to)), expected, "{case} {from} {to}");
        }
    }
}

#[test]
fn a_session_that_expired_counts_for_ten_hours() {
    let (f, device) = desk();
    f.records(&[start(X, NOON)]);
    // Nothing ended it within 30 days, which only a later "now" tells.
    let now = NOON + 31 * DAY;
    let range = DaiTimeRange {
        from: NOON,
        to: now,
    };
    let sessions = f.device_sessions(device, range, now);
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].end_reason, Some(Expired));
    for (time, expected) in [
        (NOON, true),
        (NOON + 10 * HOUR - 1, true),
        (NOON + 10 * HOUR, false),
        (NOON + 29 * DAY, false),
    ] {
        let item = DaiEndpointResolveItem {
            endpoint: id(1),
            when: At(time),
        };
        let answer = f
            .store
            .dai_resolve_endpoints(CUSTOMER, &[item], true, now)
            .unwrap()
            .remove(0)
            .unwrap();
        let accounts = answer.accounts.unwrap();
        assert_eq!(names(&accounts).contains(&"ALICE"), expected, "{time}");
    }
}

#[test]
fn an_estimated_end_that_becomes_known_later_adds_no_account() {
    let times: Vec<i64> = (0..32).map(|hour| NOON + hour * HOUR).collect();
    for hours in [1, 9, 10, 11, 30] {
        let (f, _) = desk();
        f.records(&[ssh(1, 5, NOON)]);
        let logged_on = |f: &Fixture| -> Vec<bool> {
            let of = |time: &i64| names(&f.present(At(*time))).contains(&"ALICE");
            times.iter().map(of).collect()
        };
        let before = logged_on(&f);
        f.records(&[ssh(2, 6, NOON + hours * HOUR).by("bob")]);
        for (before, after) in before.into_iter().zip(logged_on(&f)) {
            assert!(before || !after, "{hours}");
        }
    }
}

#[test]
fn a_session_of_weeks_that_ended_by_logoff_counts_for_all_of_them() {
    let (f, _) = desk();
    let first = NOON - 29 * DAY;
    f.records(&[start(X, first), end(X, NOON + HOUR)]);
    // The earliest one read is that of 30 days before.
    f.records(&[
        start(Y, NOON - 30 * DAY).by("bob"),
        end(Y, NOON).by("bob"),
        start(9, NOON - 31 * DAY).by("carol"),
    ]);
    for time in [first, first + 11 * HOUR, NOON - DAY, NOON + HOUR - 1] {
        assert!(names(&f.present(At(time))).contains(&"ALICE"), "{time}");
    }
    assert_eq!(names(&f.present(At(NOON - 1))), ["ALICE", "BOB"]);
    assert_eq!(names(&f.present(At(NOON))), ["ALICE"]);
    assert_eq!(names(&f.present(At(NOON + HOUR))), [""; 0]);
}

// ---- The list ----

#[test]
fn accounts_of_sessions_come_first_by_their_latest_start() {
    let (f, device) = desk();
    assert_eq!(f.present(At(NOON)), []);
    let [u1, u2, u3, u4] = f.accounts_named(&NAMES[..4])[..] else {
        panic!("four accounts");
    };
    f.records(&[
        start(1, NOON - 5 * HOUR).by("u01"),
        start(2, NOON - 3 * HOUR).by("u02"),
        // Later than that of the second, but over.
        start(3, NOON - 2 * HOUR).by("u01"),
        end(3, NOON - HOUR),
    ]);
    // Both have later evidence, and the third no session at all.
    f.radius(Some(device), u3, NOON - HOUR, NOON + HOUR);
    f.radius(Some(device), u1, NOON - HOUR, NOON + HOUR);
    f.radius(Some(device), u4, NOON - 2 * HOUR, NOON + 1);
    let found = f.present(At(NOON));
    let ids: Vec<_> = found.iter().map(|account| account.account).collect();
    let mut others = [u3, u4];
    others.sort_unstable();
    assert_eq!(ids, [u2, u1, others[0], others[1]]);
    assert_eq!(found[0].evidence_sources, [Source::LogonSession]);
    assert_eq!(
        found[1].evidence_sources,
        [Source::RadiusSession, Source::LogonSession]
    );
    assert_eq!(found[2].evidence_sources, [Source::RadiusSession]);
    // While the later session was open, and in a window that has both.
    for when in [At(NOON - HOUR - 1), over(NOON - 4 * HOUR, NOON)] {
        assert_eq!(names(&f.present(when))[..2], ["U01", "U02"], "{when:?}");
    }
}

#[test]
fn accounts_of_equal_starts_are_in_the_order_of_their_ids() {
    let (f, device) = desk();
    f.joins(2, device);
    let mut ids = f.accounts_named(&NAMES[..5]);
    for (nth, name) in (0..).zip(&NAMES[..5]) {
        let on = 1 + u128::from(nth % 2);
        f.records(&[start(nth, NOON).on(on).by(name)]);
    }
    // Evidence of other kinds does not change the order.
    f.radius(Some(device), ids[4], NOON, NOON + HOUR);
    ids.sort_unstable();
    let found = f.present(At(NOON + 1));
    let found: Vec<_> = found.iter().map(|account| account.account).collect();
    assert_eq!(found, ids);
}

#[test]
fn at_most_sixteen_accounts_are_listed_those_of_sessions_first() {
    let (f, device) = desk();
    let other = f.accounts_named(&["other"])[0];
    f.radius(Some(device), other, NOON, NOON + DAY);
    for (nth, name) in (0..).zip(NAMES) {
        let time = NOON + i64::try_from(nth).unwrap() * MINUTE;
        f.records(&[start(nth, time).by(name)]);
    }
    let latest_first = |count: usize| -> Vec<String> {
        let names = NAMES[..count].iter().rev();
        names.map(|name| name.to_uppercase()).collect()
    };
    let at = |minute| f.present(At(m(minute)));
    let fifteen = at(14);
    assert_eq!(names(&fifteen)[..15], latest_first(15));
    assert_eq!(names(&fifteen)[15..], ["OTHER"]);
    assert_eq!(names(&at(15)), latest_first(16));
    assert_eq!(names(&at(16)), latest_first(17)[..16]);
}

#[test]
fn an_account_is_listed_once_with_all_its_sources() {
    let (f, device) = desk();
    f.records(&[start(X, NOON - HOUR)]);
    let alice = f.id_of_account("CORP\\ALICE");
    f.radius(None, alice, NOON - HOUR, NOON + HOUR);
    f.account_seen(alice, AccountEvidenceSource::Kerberos, NOON - 3 * MINUTE);
    f.account_seen(alice, AccountEvidenceSource::Ntlm, NOON - 2 * MINUTE);
    f.account_seen(alice, AccountEvidenceSource::DcKerberos, NOON - MINUTE);
    let bob = f.accounts_named(&["bob"])[0];
    f.account_seen(bob, AccountEvidenceSource::Kerberos, NOON);
    let found = f.at_address(At(NOON));
    assert_eq!(names(&found), ["ALICE", "BOB"]);
    assert_eq!(
        found[0].evidence_sources,
        [
            Source::RadiusSession,
            Source::Kerberos,
            Source::Ntlm,
            Source::DcKerberos,
            Source::LogonSession
        ]
    );
    // What only names the address does not count for the endpoint.
    let found = f.on_endpoint(1, At(NOON));
    assert_eq!(names(&found), ["ALICE"]);
    assert_eq!(found[0].evidence_sources, [Source::LogonSession]);
    f.radius(Some(device), bob, NOON - HOUR, NOON + HOUR);
    let found = f.on_endpoint(1, At(NOON));
    assert_eq!(names(&found), ["ALICE", "BOB"]);
    assert_eq!(found[1].evidence_sources, [Source::RadiusSession]);
}

#[test]
fn each_other_source_is_shown_with_a_session() {
    for (stored, source) in [
        (AccountEvidenceSource::Kerberos, Source::Kerberos),
        (AccountEvidenceSource::Ntlm, Source::Ntlm),
        (AccountEvidenceSource::DcKerberos, Source::DcKerberos),
    ] {
        let (f, _) = desk();
        f.records(&[start(X, NOON - HOUR)]);
        let alice = f.id_of_account("CORP\\ALICE");
        f.account_seen(alice, stored, NOON - 10 * HOUR);
        let sources = |time| f.at_address(At(time)).remove(0).evidence_sources;
        assert_eq!(sources(NOON), [source, Source::LogonSession]);
        // Beyond the 10 hours it is not read.
        assert_eq!(sources(NOON + 1), [Source::LogonSession]);
    }
}

#[test]
fn a_source_after_that_of_sixteen_other_accounts_is_not_shown() {
    for (count, sources) in [
        (15, vec![Source::Kerberos, Source::LogonSession]),
        (16, vec![Source::LogonSession]),
    ] {
        let (f, _) = desk();
        f.records(&[start(X, NOON - HOUR)]);
        let alice = f.id_of_account("CORP\\ALICE");
        f.account_seen(alice, AccountEvidenceSource::Kerberos, NOON - HOUR);
        for account in f.accounts_named(&NAMES[..count]) {
            f.account_seen(account, AccountEvidenceSource::Ntlm, NOON);
        }
        let found = f.at_address(At(NOON));
        assert_eq!((found.len(), found[0].account), (16, alice));
        assert_eq!(found[0].evidence_sources, sources, "{count}");
    }
}

#[test]
fn a_session_names_the_current_account_of_its_own_start() {
    let (f, _) = desk();
    f.records(&[
        Rec {
            domain: None,
            name: "alice@corp.example",
            ..start(1, NOON - DAY).on(2)
        },
        start(X, NOON),
    ]);
    let merged = f.id_of_account("CORP\\ALICE");
    f.map_corp_realm();
    let survivor = f.id_of_account("ALICE@CORP.EXAMPLE");
    assert_ne!(merged, survivor);
    let found = f.present(At(NOON));
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].account, survivor);
    // Also by a row that still names the old id, together with one that does not.
    let (key, value) = f.rows_of(DAI_LOGON_SESSIONS, CUSTOMER).remove(0);
    assert_eq!(decode_session_key(&key).unwrap().1, id(1));
    let mut row: SessionRow = deserialize(&value).unwrap();
    row.account = id(77);
    f.put(DAI_LOGON_SESSIONS, &key, &row);
    let missing = f.present(At(NOON));
    assert_eq!(missing, [], "an account that is gone");
    let alias = AccountAliasRow {
        current: survivor,
        changed: NOON,
    };
    f.put(DAI_ACCOUNT_ALIASES, &account_key(CUSTOMER, id(77)), &alias);
    f.records(&[start(Y, NOON - HOUR)]);
    assert_eq!(f.present(At(NOON)), found);
    drop(f);

    // The account of a second start does not count.
    let (f, _) = desk();
    f.records(&[
        start(X, NOON).linked(Y),
        start(Y, NOON + NS).linked(X).by("bob"),
    ]);
    assert_eq!(f.session_rows().len(), 1);
    assert_eq!(names(&f.present(At(NOON + MINUTE))), ["ALICE"]);
}

#[test]
fn a_local_account_is_shown_with_its_endpoint_and_current_device() {
    let (f, device) = desk();
    f.joins(2, device);
    f.records(&[
        start(X, NOON).local().by("admin"),
        start(X, NOON - 1).local().by("admin").on(2),
        start(Y, NOON - 2).by("admin"),
    ]);
    let found = f.present(At(NOON));
    let shown: Vec<_> = found
        .iter()
        .map(|account| (account.name.as_str(), account.local))
        .collect();
    let on = |n, device| {
        Some(DaiLocalAccount {
            endpoint: id(n),
            device,
        })
    };
    assert_eq!(shown.len(), 3);
    assert_eq!(shown[0].0, shown[1].0);
    assert!(!shown[0].0.contains(&id(1).to_string()), "{shown:?}");
    assert_eq!(shown[0].1, on(1, Some(device)));
    assert_eq!(shown[1].1, on(2, Some(device)));
    assert_eq!(shown[2], ("CORP\\ADMIN", None));

    // The device is the present one, as in the account list.
    let new = f.detaches(1, device, NOON + HOUR);
    let found = f.on_endpoint(1, At(NOON));
    assert_eq!(found[0].local, on(1, Some(new)));
    let key = identifier_key(CUSTOMER, &Identifier::endpoint(id(1)));
    let dai = f.dai();
    let mut held = f.identifier(&Identifier::endpoint(id(1))).unwrap();
    held.release(NOON + 2 * HOUR);
    dai.write(|txn| Dai::put_row(txn, &dai.identifiers, &key, &held))
        .unwrap();
    assert_eq!(f.on_endpoint(1, At(NOON))[0].local, on(1, None));
    // Evidence of other kinds tells it too.
    let local = found[0].account;
    f.account_seen(local, AccountEvidenceSource::Ntlm, NOON);
    let mut row = f.at_address(At(NOON)).into_iter();
    let row = row.find(|account| account.account == local);
    assert_eq!(row.unwrap().local, on(1, None));
}

#[test]
fn the_privilege_is_the_effective_one() {
    let (f, _) = desk();
    f.records(&[start(X, NOON)]);
    let account = f.id_of_account("CORP\\ALICE");
    assert!(!f.present(At(NOON))[0].privileged);
    let revision = f.account_rows()["CORP\\ALICE"].1.revision;
    let privileged = Some(DaiOperatorPrivilege::Privileged);
    f.dai()
        .update_account(CUSTOMER, account, revision, None, privileged, &NOON)
        .unwrap();
    assert!(f.present(At(NOON))[0].privileged);
}

// ---- The endpoints ----

#[test]
fn the_sessions_are_those_of_the_endpoints_the_device_has_now() {
    let (f, device) = desk();
    f.joins(2, device);
    f.records(&[
        start(X, NOON),
        start(X, NOON + 1).on(2).by("bob"),
        start(X, NOON + 2).on(3).by("carol"),
    ]);
    let when = At(NOON + HOUR);
    assert_eq!(names(&f.present(when)), ["BOB", "ALICE"]);
    assert_eq!(names(&f.on_endpoint(2, when)), ["BOB", "ALICE"]);

    // Endpoint 2 leaves. Its sessions are missing for the old device, and are added
    // where it is asked about itself.
    let new = f.detaches(2, device, NOON + 2 * HOUR);
    assert_ne!(new, device);
    assert_eq!(names(&f.present(when)), ["ALICE"]);
    assert_eq!(names(&f.on_endpoint(2, when)), ["BOB", "ALICE"]);
    assert_eq!(names(&f.on_endpoint(2, At(NOON + 3 * HOUR))), ["BOB"]);
}

#[test]
fn only_a_device_subject_has_accounts_of_sessions() {
    let (f, device) = desk();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    f.records(&[start(X, NOON)]);
    let when = At(NOON + HOUR);
    let accounts = |addr, when| f.address_answer(addr, when).accounts.unwrap();

    // Another address of the device, one an operator fixed, and an evidence gap.
    let fixed = "10.0.0.20";
    f.put(
        DAI_FIXED_IPS,
        &address_key(CUSTOMER, &site, ip(fixed)),
        &device,
    );
    assert_eq!(names(&accounts(fixed, when)), ["ALICE"]);
    let gap = gap_key(CUSTOMER, A, Kind::DhcpLease, NOON + HOUR);
    f.put(DAI_SENSOR_GAPS, &gap, &GapRow::everywhere(NOON + 2 * HOUR));
    let answer = f.address_answer(ADDR, when);
    assert_eq!(answer.kind, DaiSubjectKind::EvidenceGap);
    assert_eq!(names(&answer.accounts.unwrap()), ["ALICE"]);

    // An address of no device, one of two devices, and a shared one.
    assert_eq!(accounts("10.0.0.21", when), []);
    let other = Lease {
        secs: Some(86_400),
        ..Lease::ack(NOON + 30 * MINUTE, ADDR, 8)
    };
    f.applied(A, &other);
    let answer = f.address_answer(ADDR, over(NOON, NOON + 40 * MINUTE));
    assert_eq!(answer.kind, DaiSubjectKind::Ambiguous);
    assert_eq!(answer.accounts.unwrap(), []);
    // The other device has no endpoint.
    assert_eq!(accounts(ADDR, At(NOON + 40 * MINUTE)), []);
    assert_eq!(names(&accounts(ADDR, At(NOON))), ["ALICE"]);
    let entry = DaiSharedIpEntry {
        site,
        ip: ip(ADDR),
        owner_device: Some(device),
        memo: String::new(),
    };
    f.store
        .replace_dai_shared_ips(CUSTOMER, 0, &[entry], NOON)
        .unwrap();
    assert_eq!(accounts(ADDR, At(NOON)), []);
    assert_eq!(names(&f.on_endpoint(1, At(NOON))), ["ALICE"]);
}

// ---- What is read ----

#[test]
fn without_the_request_for_accounts_no_session_or_account_is_read() {
    let (f, device) = desk();
    f.records(&[start(X, NOON)]);
    let account = f.id_of_account("CORP\\ALICE");
    f.radius(Some(device), account, NOON, NOON + HOUR);
    // Rows that cannot be read.
    for (family, key) in [
        (
            DAI_LOGON_SESSIONS,
            session_key(CUSTOMER, id(1), NOON, &[0; 16]),
        ),
        (
            DAI_DEVICE_ACCOUNTS,
            device_account_key(CUSTOMER, device, NOON, id(0)),
        ),
        (DAI_ACCOUNTS, account_key(CUSTOMER, account)),
    ] {
        let (f, value) = (&f, vec![0xff_u8; 3]);
        let cf = f.db().cf_handle(family).unwrap();
        let stored = f.db().get_cf(cf, &key).unwrap();
        f.db().put_cf(cf, &key, value).unwrap();
        let item = DaiEndpointResolveItem {
            endpoint: id(1),
            when: At(NOON),
        };
        let resolve = |wanted| {
            f.store
                .dai_resolve_endpoints(CUSTOMER, &[item], wanted, NOON)
        };
        assert!(resolve(true).is_err(), "{family}");
        let answer = resolve(false).unwrap().remove(0).unwrap();
        assert_eq!(answer.accounts, None);
        assert_eq!(answer.device.unwrap().device, device);
        let item = DaiResolveItem {
            site: None,
            sensors: Vec::new(),
            channels: Vec::new(),
            ip: ip(ADDR),
            when: At(NOON),
        };
        let resolve = |options| {
            f.store
                .dai_resolve(CUSTOMER, std::slice::from_ref(&item), options, NOON)
        };
        assert!(resolve(ACCOUNTS).is_err(), "{family}");
        let answer = resolve(DaiResolveOptions::default()).unwrap().remove(0);
        assert_eq!(answer.unwrap().accounts, None);
        match stored {
            Some(stored) => f.db().put_cf(cf, &key, stored).unwrap(),
            None => f.db().delete_cf(cf, &key).unwrap(),
        }
    }
}

#[test]
fn the_sessions_of_an_endpoint_are_read_once_for_a_time_from_thirty_days_before() {
    let (f, device) = desk();
    f.joins(2, device);
    let second = "10.0.0.10";
    assert_eq!(f.leased_device(9, second), device);
    f.records(&[start(X, NOON)]);
    // One that is too old to count is not read.
    let old = session_key(CUSTOMER, id(1), NOON - 30 * DAY - MINUTE - 1, &[0; 16]);
    let cf = f.db().cf_handle(DAI_LOGON_SESSIONS).unwrap();
    f.db().put_cf(cf, old, [0xff]).unwrap();
    // Nor one that started later.
    let later = session_key(CUSTOMER, id(1), NOON + 1, &[0; 16]);
    f.db().put_cf(cf, later, [0xff]).unwrap();

    let of = |n, when| DaiEndpointResolveItem {
        endpoint: id(n),
        when,
    };
    let items = [
        of(1, At(NOON)),
        of(2, At(NOON)),
        of(1, over(NOON, NOON)),
        of(1, At(NOON)),
    ];
    take_present_reads();
    let answers = f
        .store
        .dai_resolve_endpoints(CUSTOMER, &items, true, NOON)
        .unwrap();
    assert_eq!(take_present_reads(), 2, "one for each endpoint");
    for answer in answers {
        assert_eq!(names(&answer.unwrap().accounts.unwrap()), ["ALICE"]);
    }
    let items = [ADDR, second, ADDR].map(|addr| DaiResolveItem {
        site: None,
        sensors: Vec::new(),
        channels: Vec::new(),
        ip: ip(addr),
        when: At(NOON),
    });
    let answers = f
        .store
        .dai_resolve(CUSTOMER, &items, ACCOUNTS, NOON)
        .unwrap();
    assert_eq!(take_present_reads(), 2);
    for answer in answers {
        assert_eq!(names(&answer.unwrap().accounts.unwrap()), ["ALICE"]);
    }
}
