//! Tests of the accounts the logons of host observations name: which account it
//! is, its creation under the cap of its endpoint, and its reads, retention and
//! deletion.

use std::{
    cell::RefCell,
    collections::BTreeSet,
    sync::atomic::{AtomicU64, Ordering},
};

use DaiHostLogonPhase::{End, Start};
use DaiHostLogonWay::{Console, Network, Remote, Ssh};
use DaiHostOsFamily::{Linux, Windows};
use review_protocol::types::{
    DaiAcctStatus, DaiHostLogonPhase, DaiHostLogonWay, DaiHostObservation, DaiHostObservationBatch,
    DaiHostObservationBody, DaiHostOsFamily, DaiHostOsRow, DaiHostRows, DaiHostSnapshot,
    DaiHostUserRow, HostAccountName,
};

use super::super::super::{
    classify::Classifier,
    device::DeviceEdits,
    host::ObservationRow,
    host_account::HostAccounts,
    netbios::set_netbios_replaced_hook,
    observation::{CounterSubject, decode_counter_key},
    set_before_commit_hook,
};
use super::super::radius_tests::radius;
use super::*;
use crate::{
    DaiAccountFilter, DaiAccountKind, DaiAccountListRow, DaiAuditPolicyState, DaiDeviceContextEdit,
    DaiEndpointDailyCount, DaiEndpointHardware, DaiEndpointReport, DaiEndpointReportTimes,
    DaiHostSnapshotOutcome, DaiLocalAccount, DaiNetbiosRealm, DaiSearchTarget, SentaEndpoint,
};

/// The tables an application of host observations adds accounts and counts to.
const DELETED_FAMILIES: [&str; 4] = [
    super::super::super::super::DAI_ACCOUNTS,
    super::super::super::super::DAI_ACCOUNT_NAMES,
    super::super::super::super::DAI_ACCOUNT_BARE_NAMES,
    super::super::super::super::DAI_COUNTERS,
];
/// The first time the cap applies: 7 days after the settings were first
/// enabled.
const CAPPED: i64 = NOON - HOUR + 7 * DAY;
/// The host name the endpoints enroll with unless a test gives another.
const HOST: &str = "pc01";

// ---- Helpers ----

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn put_endpoint(f: &Fixture, n: u128, customer_id: u32, host_name: &str) {
    let txn = f.db().transaction();
    f.store
        .senta_endpoint_map()
        .write_row(
            &txn,
            &SentaEndpoint {
                endpoint_id: id(n),
                customer_id,
                customer_endpoint_id: Uuid::nil(),
                spki_hash: [0; 32],
                standing: "active".to_string(),
                host_name: host_name.to_string(),
                os: "os".to_string(),
                senta_version: "1.0.0".to_string(),
                bundle: "bundle".to_string(),
                enrolled_at: i64::try_from(n).unwrap(),
                last_connected_at: 1,
                connected: true,
            },
        )
        .unwrap();
    txn.commit().unwrap();
}

/// Returns [`setup`] with a default site and the endpoints 1 to 4 of
/// [`CUSTOMER`], all of the host name [`HOST`].
fn hosts() -> Fixture {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    for n in 1..=4 {
        put_endpoint(&f, n, CUSTOMER, HOST);
    }
    f
}

/// A logon an endpoint reports.
#[derive(Clone, Copy, Debug)]
struct Logon<'a> {
    endpoint: u128,
    os: DaiHostOsFamily,
    way: DaiHostLogonWay,
    phase: DaiHostLogonPhase,
    domain: Option<&'a str>,
    name: &'a str,
    first: i64,
    last: i64,
}

/// A logon at the console of the Windows endpoint `endpoint`.
fn win<'a>(endpoint: u128, domain: Option<&'a str>, name: &'a str) -> Logon<'a> {
    Logon {
        endpoint,
        os: Windows,
        way: Console,
        phase: Start,
        domain,
        name,
        first: NOON,
        last: NOON,
    }
}

/// A logon over SSH to the Linux endpoint `endpoint`.
fn lin(endpoint: u128, name: &str) -> Logon<'_> {
    Logon {
        os: Linux,
        way: Ssh,
        ..win(endpoint, None, name)
    }
}

impl Logon<'_> {
    fn observation(&self) -> DaiHostObservation {
        DaiHostObservation {
            endpoint: id(self.endpoint),
            first_seen: self.first,
            last_seen: self.last,
            count: 1,
            body: DaiHostObservationBody::Logon {
                os: self.os,
                way: self.way,
                phase: self.phase,
                account: HostAccountName {
                    name: self.name.to_string(),
                    domain: self.domain.map(str::to_string),
                    sid: None,
                },
                session: None,
                linked_session: None,
                remote_ip: None,
                time: None,
            },
        }
    }

    fn kind(&self) -> Kind {
        match self.os {
            Windows => Kind::WindowsLogon,
            Linux => Kind::LinuxLogon,
        }
    }
}

fn os_table(domain_role: Option<&str>) -> DaiHostRows {
    DaiHostRows::Os(vec![DaiHostOsRow {
        name: None,
        version: None,
        build: None,
        last_boot: None,
        kernel_release: None,
        edition: None,
        install_time: None,
        domain: None,
        domain_role: domain_role.map(str::to_string),
    }])
}

fn user_table(names: &[&str]) -> DaiHostRows {
    let user = |name: &&str| DaiHostUserRow {
        name: (*name).to_string(),
        sid: None,
        uid: None,
        enabled: None,
        privileged: None,
    };
    DaiHostRows::User(names.iter().map(user).collect())
}

/// Returns the label of an account: `NAME` of endpoint `n` as `n:NAME`, and a
/// domain account by its canonical name.
fn label(row: &AccountRow) -> String {
    match row.scope {
        AccountScope::Domain => row.name.clone(),
        AccountScope::Local { endpoint } => format!("{}:{}", endpoint.as_u128(), row.name),
    }
}

fn mapping(domain: &str, realm: &str) -> DaiNetbiosRealm {
    DaiNetbiosRealm {
        domain: domain.to_string(),
        realm: realm.to_string(),
    }
}

/// Creates the domain account `name` of each of `domains`, an empty domain giving
/// a bare `NAME`, each with a logon by an O5.
fn with_domain_accounts(f: &Fixture, name: &str, domains: &[&str]) {
    for domain in domains {
        f.create_account_of(domain, name, NOON);
        f.observed(A, &o5("10.0.0.9", domain, name, true, KDC), NOON, NOON);
    }
}

impl Fixture {
    /// Stores `logons`, all of one operating system and slot, as one batch.
    fn store_logons(&self, logons: &[Logon<'_>]) {
        static SEND: AtomicU64 = AtomicU64::new(1);
        let first = logons.first().expect("a batch has a logon");
        let batch = DaiHostObservationBatch {
            customer_id: CUSTOMER,
            kind: first.kind(),
            slot_start: slot_floor(first.first).unwrap(),
            send_id: SEND.fetch_add(1, Ordering::Relaxed),
            part: 0,
            part_count: 1,
            observations: logons.iter().map(Logon::observation).collect(),
        };
        let refused = self
            .store
            .store_dai_host_observations(&batch, first.first)
            .unwrap();
        assert_eq!(refused, 0);
    }

    fn apply_hosts(&self, now: i64) {
        assert!(
            !self
                .store
                .apply_dai_host_observations(CUSTOMER, 500, now)
                .unwrap()
        );
    }

    /// Stores and applies `logon` at `now`.
    fn logon_at(&self, logon: &Logon<'_>, now: i64) {
        self.store_logons(&[*logon]);
        self.apply_hosts(now);
    }

    fn logon(&self, logon: &Logon<'_>) {
        self.logon_at(logon, NOON);
    }

    /// Returns the accounts of [`CUSTOMER`] by [`label`].
    fn labeled(&self) -> BTreeMap<String, (Uuid, AccountRow)> {
        let rows = self.rows_of(super::super::super::super::DAI_ACCOUNTS, CUSTOMER);
        let count = rows.len();
        let labeled: BTreeMap<_, _> = rows
            .into_iter()
            .map(|(key, value)| {
                let row: AccountRow = super::super::super::super::deserialize(&value).unwrap();
                (label(&row), (decode_account_key(&key).unwrap().1, row))
            })
            .collect();
        assert_eq!(labeled.len(), count, "no two accounts have one name");
        labeled
    }

    fn labels(&self) -> Vec<String> {
        self.labeled().into_keys().collect()
    }

    fn labeled_id(&self, label: &str) -> Uuid {
        self.labeled()
            .remove(label)
            .unwrap_or_else(|| panic!("no account {label}"))
            .0
    }

    /// Applies `logon` at `now` and returns the label of the account it named,
    /// told by a form that only it gives, or `None` if it named none.
    fn named_at(&self, logon: &Logon<'_>, now: i64) -> Option<String> {
        let before = self.labeled();
        // Later than any seen before, so that the account it names changes.
        let latest = before.values().map(|(_, row)| row.last_seen).max();
        let last = latest.map_or(NOON, |latest| latest + 1);
        self.logon_at(&Logon { last, ..*logon }, now);
        let after = self.labeled();
        let mut changed: Vec<String> = after
            .into_iter()
            .filter(|(label, row)| before.get(label) != Some(row))
            .map(|(label, _)| label)
            .collect();
        assert!(changed.len() <= 1, "{changed:?}");
        changed.pop()
    }

    fn host_named(&self, logon: &Logon<'_>) -> Option<String> {
        self.named_at(logon, NOON)
    }

    /// Stores a whole table of endpoint `n` taken at `taken_at`.
    fn put_table(&self, n: u128, rows: DaiHostRows, taken_at: i64, host_name: &str, partial: bool) {
        let snapshot = DaiHostSnapshot {
            customer_id: CUSTOMER,
            endpoint: id(n),
            taken_at,
            host_name: host_name.to_string(),
            content_hash: taken_at.to_string(),
            partial,
            part: 0,
            part_count: 1,
            rows,
        };
        assert_eq!(
            self.store
                .store_dai_host_snapshot(&snapshot, taken_at)
                .unwrap(),
            DaiHostSnapshotOutcome::Stored
        );
    }

    fn map_domains(&self, entries: &[DaiNetbiosRealm]) {
        let revision = self.store.dai_netbios_realms(CUSTOMER).unwrap().revision;
        self.store
            .replace_dai_netbios_realms(CUSTOMER, revision, entries, NOON)
            .unwrap();
    }

    fn index(&self) -> Vec<(String, Uuid)> {
        self.name_index(super::super::super::super::DAI_ACCOUNT_NAMES)
    }

    fn bare_index(&self) -> Vec<(String, Vec<Uuid>)> {
        self.name_index(super::super::super::super::DAI_ACCOUNT_BARE_NAMES)
    }

    /// Returns the refused creations as (date, endpoint, count).
    fn refused_creations(&self, now: i64) -> Vec<(i32, u128, u64)> {
        self.store
            .dai_host_collection_status(CUSTOMER, now)
            .unwrap()
            .account_cap_exceeded
            .into_iter()
            .map(
                |DaiEndpointDailyCount {
                     date,
                     endpoint,
                     count,
                 }| (date, endpoint.as_u128(), count),
            )
            .collect()
    }

    /// Returns the tallies of created accounts of endpoints as (date, endpoint,
    /// count).
    fn tallies(&self) -> Vec<(i32, u128, u64)> {
        self.rows_of(super::super::super::super::DAI_COUNTERS, CUSTOMER)
            .into_iter()
            .filter_map(|(key, value)| {
                let (_, counter, date, subject) = decode_counter_key(&key).unwrap();
                match subject {
                    CounterSubject::Endpoint(endpoint)
                        if counter == DaiCounterKind::HostAccountsCreated.number() =>
                    {
                        let count = super::super::super::super::deserialize(&value).unwrap();
                        Some((date, endpoint.as_u128(), count))
                    }
                    _ => None,
                }
            })
            .collect()
    }

    fn list_row(&self, account: Uuid) -> DaiAccountListRow {
        let mut rows = self
            .store
            .dai_accounts_by_id(CUSTOMER, &[account], NOON)
            .unwrap();
        rows.remove(0).1.expect("the account exists")
    }

    /// Returns the label and the device of each account that is local.
    fn local_devices(&self) -> Vec<(Uuid, Option<Uuid>)> {
        let all = DaiPageRequest {
            from: None,
            direction: DaiPageDirection::Forward,
            limit: usize::MAX,
        };
        let page = self
            .store
            .dai_accounts(CUSTOMER, &DaiAccountFilter::default(), &all, NOON)
            .unwrap();
        page.rows
            .into_iter()
            .filter_map(|row| Some((row.account, row.local?.device)))
            .collect()
    }

    fn found(&self, text: &str) -> BTreeSet<Uuid> {
        self.store
            .dai_search(CUSTOMER, text, true, NOON)
            .unwrap()
            .matches
            .into_iter()
            .filter_map(|found| match found.target {
                DaiSearchTarget::Account(account) => Some(account),
                _ => None,
            })
            .collect()
    }

    fn put_on(&self, n: u128, device: Uuid) {
        let dai = self.dai();
        dai.write(|txn| {
            let mut edits = DeviceEdits::default();
            dai.put_endpoint_on(txn, CUSTOMER, id(n), device, NOON, &mut edits)?;
            let source = ChangeSource::Observation(23);
            edits.flush(&dai, txn, CUSTOMER, source, NOON, &Classifier::new(NOON))
        })
        .unwrap();
    }

    fn deleted_rows(&self, customer: u32) -> Vec<Vec<RawRow>> {
        DELETED_FAMILIES
            .iter()
            .map(|family| self.rows_of(family, customer))
            .collect()
    }
}

// ---- Which account ----

#[test]
fn each_endpoint_has_its_own_local_accounts() {
    let f = hosts();
    for n in [1, 2] {
        f.logon(&lin(n, "root"));
        f.logon(&win(n + 2, None, "Administrator"));
    }
    f.logon(&lin(1, " Root"));
    f.logon(&win(3, Some("PC01"), "ADMINISTRATOR"));
    let accounts = f.labeled();
    assert_eq!(
        accounts.keys().map(String::as_str).collect::<Vec<_>>(),
        ["1:ROOT", "2:ROOT", "3:ADMINISTRATOR", "4:ADMINISTRATOR"]
    );
    let (root, row) = &accounts["1:ROOT"];
    assert_eq!(
        *row,
        AccountRow {
            name: "ROOT".to_string(),
            name_part: "ROOT".to_string(),
            realm_form: false,
            forms: vec!["root".to_string(), "Root".to_string()],
            kind: AccountKind::User,
            kind_source: KindSource::Name,
            operator_privilege: None,
            memberships: BTreeSet::new(),
            last_change: None,
            machine_device: None,
            first_seen: NOON,
            last_seen: NOON,
            revision: 0,
            scope: AccountScope::Local { endpoint: id(1) },
        }
    );
    assert_eq!(f.index().len(), 4);
    assert!(f.index().contains(&(format!("\\\\{}\\ROOT", id(1)), *root)));
    assert_eq!(f.bare_index(), []);
}

#[test]
fn windows_rules_apply_in_their_order() {
    let f = hosts();
    // 1 has no table. 2 is a domain controller. 3 is a member.
    f.put_table(2, os_table(Some("domain_controller")), NOON, HOST, false);
    f.put_table(3, os_table(Some("member")), NOON, HOST, true);
    // The host name of endpoint 4 is that of a service.
    put_endpoint(&f, 4, CUSTOMER, "AzureAD");
    for (endpoint, domain, name, expected) in [
        // 1: a service, also on a domain controller and as the host name.
        (1, Some("AzureAD"), "a1@corp.com", "AZUREAD\\A1@CORP.COM"),
        (1, Some("azuread"), "a2", "AZUREAD\\A2"),
        (
            1,
            Some("microsoftaccount"),
            "a\\3",
            "MICROSOFTACCOUNT\\A\\3",
        ),
        (2, Some("AzureAD"), "a4@corp.com", "AZUREAD\\A4@CORP.COM"),
        (4, Some("AZUREAD"), "a5", "AZUREAD\\A5"),
        // 2: a domain controller has no local account.
        (2, None, "b1", "B1"),
        (2, Some(""), "b2", "B2"),
        (2, Some("-"), "b3", "B3"),
        (2, Some(HOST), "b4", "PC01\\B4"),
        (2, Some("corp"), "b5", "CORP\\B5"),
        // 3: no domain.
        (1, None, "c1", "1:C1"),
        (1, Some(""), "c2", "1:C2"),
        (3, Some("-"), "c3", "3:C3"),
        (1, None, "cn=c4", "1:CN=C4"),
        (1, None, "c5$", "1:C5$"),
        // 4: the host name; the name is never split.
        (1, Some("PC01"), "d1", "1:D1"),
        (1, Some("pc01"), "x\\d2@y", "1:X\\D2@Y"),
        (3, Some(HOST), "d3$", "3:D3$"),
        // 5: any other, a name with a separator and no domain included.
        (1, Some("corp"), "e1", "CORP\\E1"),
        (1, None, "corp\\e2", "CORP\\E2"),
        (1, None, "e3@corp.example", "E3@CORP.EXAMPLE"),
        (1, Some("-"), "e4@", "E4"),
        (1, Some("corp"), "other\\e5", "OTHER\\E5"),
        (3, Some("pc02"), "e6", "PC02\\E6"),
    ] {
        let logon = win(endpoint, domain, name);
        assert_eq!(f.host_named(&logon).as_deref(), Some(expected), "{logon:?}");
        // The form is the name without the domain.
        assert_eq!(f.labeled()[expected].1.forms, [name], "{logon:?}");
    }
    for (domain, name) in [
        (None, ""),
        (Some("AzureAD"), " "),
        (Some(HOST), ""),
        (None, "corp\\"),
        (None, "@"),
        (Some("-"), "@corp"),
    ] {
        let logon = win(1, domain, name);
        assert_eq!(f.host_named(&logon), None, "{logon:?}");
    }
}

#[test]
fn a_host_name_is_taken_from_the_endpoint_and_from_its_latest_usable_table() {
    let f = hosts();
    let local = |n: u128, domain: &str| {
        let label = f.host_named(&win(n, Some(domain), "u")).unwrap();
        assert!(label == format!("{n}:U") || label == format!("{domain}\\U"));
        label.contains(':')
    };
    put_endpoint(&f, 1, CUSTOMER, "Lower.corp.example");
    assert!(local(1, "LOWER"));
    assert!(!local(1, "CORP"));
    // 15 characters count, of 15 and of 16.
    put_endpoint(&f, 1, CUSTOMER, "abcdefghijklmno");
    assert!(local(1, "ABCDEFGHIJKLMNO"));
    put_endpoint(&f, 1, CUSTOMER, "abcdefghijklmnop");
    assert!(local(1, "ABCDEFGHIJKLMNO"));
    assert!(!local(1, "ABCDEFGHIJKLMNOP"));

    // From a table alone, that of an endpoint enrolled without a name.
    put_endpoint(&f, 2, CUSTOMER, "");
    assert!(!local(2, "TAB"));
    f.put_table(2, user_table(&[]), NOON, "tab.corp.example", true);
    assert!(local(2, "TAB"));
    // Different in the two: both count, but of the tables only the latest.
    assert!(local(3, "PC01"));
    f.put_table(3, user_table(&[]), NOON - 1, "OLD", false);
    f.put_table(3, os_table(None), NOON, "NEW", false);
    assert!(local(3, "PC01"));
    assert!(local(3, "NEW"));
    assert!(!local(3, "OLD"));
    // The latest table of all is not usable, so the one before counts.
    f.put_table(4, os_table(None), NOON - 1, "OLD", false);
    f.put_table(4, user_table(&[]), NOON, "NEW", false);
    let later = NOON - 1 + 30 * DAY;
    let label = f.named_at(&win(4, Some("OLD"), "v"), later + 1);
    assert_eq!(label.as_deref(), Some("OLD\\V"));
    let label = f.named_at(&win(4, Some("NEW"), "v"), later + 1);
    assert_eq!(label.as_deref(), Some("4:V"));
}

#[test]
fn a_table_is_usable_for_30_days_and_after_a_duplicated_key() {
    let f = hosts();
    f.put_table(1, os_table(Some("domain_controller")), NOON, HOST, false);
    let last = NOON + 30 * DAY;
    assert_eq!(f.named_at(&win(1, None, "a"), last).as_deref(), Some("A"));
    assert_eq!(
        f.named_at(&win(1, None, "b"), last + 1).as_deref(),
        Some("1:B")
    );

    // The key counts as duplicated until 24 hours after the event.
    f.store
        .record_dai_duplicate_key(id(2), NOON - DAY, NOON - 1)
        .unwrap();
    f.put_table(2, os_table(Some("domain_controller")), NOON, HOST, false);
    assert_eq!(f.host_named(&win(2, None, "c")).as_deref(), Some("2:C"));
    f.put_table(
        2,
        os_table(Some("domain_controller")),
        NOON + 1,
        HOST,
        false,
    );
    assert_eq!(f.host_named(&win(2, None, "d")).as_deref(), Some("D"));
    // Again duplicated, now beyond the present.
    f.store.record_dai_duplicate_key(id(2), NOON, NOON).unwrap();
    assert_eq!(f.host_named(&win(2, None, "e")).as_deref(), Some("2:E"));
}

/// The states a user table of a Linux endpoint can be in.
const TABLES: [&str; 4] = ["complete", "partial", "missing", "empty"];

/// Gives the endpoints 1 to 4 the user tables [`TABLES`] in this order.
fn put_user_tables(f: &Fixture, users: &[&str]) {
    f.put_table(1, user_table(users), NOON, HOST, false);
    f.put_table(2, user_table(users), NOON, HOST, true);
    f.put_table(4, user_table(&[]), NOON, HOST, false);
}

#[test]
fn a_linux_name_with_a_separator_or_a_domain_is_of_a_domain() {
    let f = hosts();
    put_user_tables(&f, &["alice@", "corp\\alice", "alice"]);
    for (n, table) in (1..).zip(TABLES) {
        for (domain, name, expected) in [
            (None, "alice@", Some("ALICE")),
            (None, "\\alice", Some("ALICE")),
            (None, "alice@corp", Some("ALICE@CORP")),
            (None, "corp\\alice", Some("CORP\\ALICE")),
            (Some("corp"), "alice", Some("CORP\\ALICE")),
            (Some(HOST), "alice", Some("PC01\\ALICE")),
            // Only for Windows does this stand for no domain.
            (Some("-"), "alice", Some("-\\ALICE")),
            (Some("corp"), "alice@x", Some("ALICE@X")),
            (None, "@", None),
            (None, "\\", None),
            (None, "@corp", None),
            (None, "corp\\", None),
            (None, "", None),
            (Some("corp"), "", None),
        ] {
            let logon = Logon {
                domain,
                ..lin(n, name)
            };
            assert_eq!(
                f.host_named(&logon).as_deref(),
                expected,
                "{table} {logon:?}"
            );
        }
    }
}

#[test]
fn a_linux_name_missing_from_a_complete_table_is_what_an_o6_counts_on() {
    let f = hosts();
    put_user_tables(&f, &["Listed", " padded "]);
    // No domain account of the name part, one, several, and several with a
    // bare one, which an O6 takes first.
    with_domain_accounts(&f, "one", &["corp"]);
    with_domain_accounts(&f, "two", &["corp", "lab"]);
    with_domain_accounts(&f, "three", &["corp", "lab", ""]);
    with_domain_accounts(&f, "listed", &["corp"]);
    with_domain_accounts(&f, "padded", &["corp"]);
    for (name, domain_account) in [
        ("none", None),
        ("One", Some("CORP\\ONE")),
        ("two", None),
        ("three", Some("THREE")),
        ("cn=x", None),
    ] {
        for (n, table) in (1..).zip(TABLES) {
            let complete = table == "complete" || table == "empty";
            let expected = match domain_account {
                Some(account) if complete => account.to_string(),
                _ => format!("{n}:{}", name.to_ascii_uppercase()),
            };
            assert_eq!(
                f.host_named(&lin(n, name)),
                Some(expected),
                "{table} {name}"
            );
        }
    }
    // A name in the table is local, whatever its case.
    assert_eq!(f.host_named(&lin(1, "LISTED")).as_deref(), Some("1:LISTED"));
    assert_eq!(f.host_named(&lin(1, "padded")).as_deref(), Some("1:PADDED"));
    assert_eq!(
        f.host_named(&lin(4, "listed")).as_deref(),
        Some("CORP\\LISTED")
    );
    // A table no longer usable tells nothing.
    let later = NOON + 30 * DAY;
    let one = lin(1, "one");
    assert_eq!(f.named_at(&one, later).as_deref(), Some("CORP\\ONE"));
    assert_eq!(f.named_at(&one, later + 1).as_deref(), Some("1:ONE"));
}

#[test]
fn a_later_table_does_not_change_the_account() {
    let f = hosts();
    with_domain_accounts(&f, "alice", &["corp"]);
    f.logon(&lin(1, "alice"));
    let before = f.labeled();
    f.put_table(1, user_table(&["root"]), NOON, HOST, false);
    assert_eq!(f.labeled(), before);
    assert_eq!(
        f.host_named(&lin(1, "alice")).as_deref(),
        Some("CORP\\ALICE")
    );
    assert_eq!(f.labels(), ["1:ALICE", "CORP\\ALICE"]);
}

#[test]
fn one_call_reads_an_endpoint_once() {
    let f = hosts();
    f.put_table(1, os_table(Some("domain_controller")), NOON, HOST, false);
    f.put_table(2, user_table(&["a", "b"]), NOON, HOST, false);
    with_domain_accounts(&f, "b", &["corp"]);
    let row = |logon: &Logon<'_>| {
        let observation = logon.observation();
        ObservationRow {
            body: observation.body,
            first_seen: observation.first_seen,
            last_seen: observation.last_seen,
            count: observation.count,
            received_at: NOON,
            waiting_since: None,
        }
    };
    let dai = f.dai();
    dai.write(|txn| {
        let mut accounts = HostAccounts::new(&dai, txn, CUSTOMER, NOON)?.unwrap();
        accounts.apply(id(1), &row(&win(1, None, "a")))?;
        accounts.apply(id(2), &row(&lin(2, "a")))?;
        // Replaced meanwhile, the tables would now say otherwise.
        f.put_table(1, os_table(None), NOON + 1, HOST, false);
        f.put_table(2, user_table(&[]), NOON + 1, HOST, false);
        accounts.apply(id(1), &row(&win(1, None, "b")))?;
        accounts.apply(id(2), &row(&lin(2, "b")))
    })
    .unwrap();
    assert_eq!(f.labels(), ["2:A", "2:B", "A", "B", "CORP\\B"]);
}

// ---- Isolation ----

#[test]
fn no_sensor_observation_finds_a_local_account() {
    let f = hosts();
    // The id of endpoint 1 has no letter, so uppercasing leaves its key as is.
    f.logon(&lin(1, "root"));
    f.logon(&lin(1, "svc$"));
    f.logon(&win(1, Some(HOST), "pc$@CORP.EXAMPLE"));
    f.logon(&win(1, Some(HOST), "a\\b"));
    let local = f.labeled();
    let index = f.index();
    let key = format!("\\\\{}", id(1));
    let rooted = format!("{key}\\root");
    let texts = [
        "root",
        "ROOT",
        "svc$",
        "pc$",
        "pc$@corp.example",
        "a\\b",
        &rooted,
        &rooted.to_ascii_uppercase(),
        &format!("{key}\\svc$"),
        &format!("{key}\\pc$"),
        &format!("{key}\\pc$@corp.example"),
        &format!("corp\\{rooted}"),
        &format!("{key}\\a\\b"),
        &format!("host/{key}\\svc"),
        &format!("host/{key}\\pc.corp.example"),
    ];
    let check = |body: &DaiObservationBody, minute: i64| {
        f.observed(A, body, m(minute), m(minute));
        let now = f.labeled();
        for (label, row) in &local {
            assert_eq!(now.get(label), Some(row), "{body:?}");
        }
        for entry in &index {
            assert!(f.index().contains(entry), "{body:?}");
        }
    };
    for (minute, text) in (0..).zip(texts) {
        check(&o4("10.0.0.1", text, O4::Accepted), minute);
        check(&verified("10.0.0.1", text), minute);
        check(&o6("10.0.0.1", DaiAccountSource::Http, text, None), minute);
        for domain in ["", "corp", &key, &format!("{key}\\a"), &rooted] {
            check(&o5("10.0.0.1", domain, text, true, KDC), minute);
        }
        let mut body = radius(m(minute), DaiAcctStatus::Start, None);
        if let DaiObservationBody::RadiusSession { user, .. } = &mut body {
            *user = text.to_string();
        }
        check(&body, minute);
    }
    // Nor does a mapping name a domain account like one.
    let realm = mapping("CORP", "CORP.EXAMPLE");
    f.map_domains(&[realm]);
    for (label, row) in &local {
        assert_eq!(f.labeled().get(label), Some(row));
    }
    // No logon was counted on one.
    for (account, _) in local.values() {
        assert_eq!(f.logons_of(*account), []);
    }
}

#[test]
fn a_local_account_does_not_hide_a_domain_account_from_an_o6() {
    let f = hosts();
    let admin = |minute: i64| {
        let body = o6("10.0.0.1", DaiAccountSource::Ldap, "admin", Some(true));
        f.observed(A, &body, m(minute), m(minute));
    };
    for n in 1..=3 {
        f.logon(&win(n, None, "admin"));
    }
    admin(1);
    assert_eq!(f.logons(), []);
    with_domain_accounts(&f, "ADMIN", &["corp"]);
    admin(2);
    let account = f.labeled_id("CORP\\ADMIN");
    assert_eq!(f.logons_of(account).len(), 2);
    assert_eq!(f.logons().len(), 2);
}

// ---- The NetBIOS realm table ----

#[test]
fn a_mapping_names_domain_accounts_and_leaves_local_ones() {
    let f = hosts();
    f.logon(&win(1, None, "root"));
    f.logon(&win(1, Some(HOST), "corp\\x"));
    f.logon(&win(1, Some("corp"), "before"));
    f.logon(&win(2, Some("PC01"), "local"));
    // A domain of the name of a PC, and one with a local account's prefix.
    let host = win(3, Some("PC09"), "of-domain");
    f.logon(&host);
    let locals = |f: &Fixture| -> Vec<(String, (Uuid, AccountRow))> {
        f.labeled()
            .into_iter()
            .filter(|(label, _)| label.contains(':'))
            .collect()
    };
    let before = locals(&f);
    f.map_domains(&[
        mapping("corp", "corp.example"),
        mapping("pc01", "pc.example"),
        mapping("pc09", "pc.example"),
        mapping("azuread", "aad.example"),
    ]);
    assert_eq!(locals(&f), before);
    for (logon, expected) in [
        (win(1, None, "root"), "1:ROOT"),
        (win(1, Some(HOST), "corp\\x"), "1:CORP\\X"),
        (win(2, Some("PC01"), "local"), "2:LOCAL"),
        (host, "OF-DOMAIN@PC.EXAMPLE"),
        (win(1, Some("corp"), "before"), "BEFORE@CORP.EXAMPLE"),
        (win(1, Some("corp"), "after"), "AFTER@CORP.EXAMPLE"),
        (win(1, None, "corp\\after2"), "AFTER2@CORP.EXAMPLE"),
        (lin(1, "corp\\after3"), "AFTER3@CORP.EXAMPLE"),
        (win(1, Some("AzureAD"), "a@b"), "A@B@AAD.EXAMPLE"),
    ] {
        assert_eq!(f.host_named(&logon).as_deref(), Some(expected), "{logon:?}");
    }
    assert!(!f.labels().iter().any(|label| label.starts_with("CORP\\")));
    // Nothing was learned.
    let realms = f.store.dai_netbios_realms(CUSTOMER).unwrap();
    assert_eq!(realms.learned, []);
}

#[test]
fn a_mapping_saved_while_observations_are_applied_leaves_no_unmapped_account() {
    // Saved before the application commits, which is then done again.
    let f = hosts();
    f.store_logons(&[win(1, Some("corp"), "alice")]);
    set_before_commit_hook(Box::new(|db| {
        open_dai(db)
            .replace_netbios_realms(CUSTOMER, 0, &[mapping("corp", "corp.example")], NOON)
            .unwrap();
    }));
    f.apply_hosts(NOON);
    assert_eq!(f.labels(), ["ALICE@CORP.EXAMPLE"]);

    drop(f);

    // Applied before the mapping commits, which is then done again.
    for existing in [false, true] {
        let f = hosts();
        if existing {
            f.logon(&win(1, Some("corp"), "alice"));
        }
        let late = Logon {
            last: NOON + 5,
            ..win(1, Some("corp"), "alice")
        };
        f.store_logons(&[late, win(1, None, "alice")]);
        set_netbios_replaced_hook(Box::new(|db| {
            open_dai(db)
                .apply_host_observations(CUSTOMER, 500, NOON)
                .unwrap();
        }));
        f.map_domains(&[mapping("corp", "corp.example")]);
        let accounts = f.labeled();
        assert_eq!(
            accounts.keys().map(String::as_str).collect::<Vec<_>>(),
            ["1:ALICE", "ALICE@CORP.EXAMPLE"]
        );
        assert_eq!(accounts["ALICE@CORP.EXAMPLE"].1.last_seen, NOON + 5);
    }
}

// ---- Creation ----

#[test]
fn only_a_start_or_a_network_logon_creates_and_changes_an_account() {
    let f = hosts();
    let ends = |f: &Fixture| {
        for way in [Console, Remote, Ssh] {
            let end = Logon {
                way,
                phase: End,
                last: NOON + 9,
                ..lin(1, "ssh")
            };
            f.logon(&end);
        }
        let sudo = DaiHostObservationBatch {
            customer_id: CUSTOMER,
            kind: Kind::LinuxLogon,
            slot_start: NOON,
            send_id: 0,
            part: 0,
            part_count: 1,
            observations: vec![DaiHostObservation {
                body: DaiHostObservationBody::Sudo {
                    account: HostAccountName {
                        name: "ssh".to_string(),
                        domain: None,
                        sid: None,
                    },
                    target: "root".to_string(),
                },
                ..lin(1, "").observation()
            }],
        };
        f.store.store_dai_host_observations(&sudo, NOON).unwrap();
        f.apply_hosts(NOON);
    };
    ends(&f);
    assert_eq!(f.labels(), Vec::<String>::new());
    for (way, name) in [
        (Console, "console"),
        (Remote, "remote"),
        (Ssh, "ssh"),
        (Network, "network"),
    ] {
        f.logon(&Logon {
            way,
            ..lin(1, name)
        });
    }
    f.logon(&Logon {
        way: Network,
        phase: End,
        ..lin(1, "network-end")
    });
    let accounts = f.labeled();
    assert_eq!(
        accounts.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            "1:CONSOLE",
            "1:NETWORK",
            "1:NETWORK-END",
            "1:REMOTE",
            "1:SSH"
        ]
    );
    ends(&f);
    assert_eq!(f.labeled(), accounts);
}

#[test]
fn logons_widen_the_account_and_add_forms() {
    let f = hosts();
    let seen = |name, first, last| Logon {
        first,
        last,
        ..win(1, Some("corp"), name)
    };
    f.logon(&seen("alice", m(10), m(11)));
    f.logon(&seen("Alice", m(12), m(13)));
    // An older one.
    f.logon(&seen("ALICE@corp", m(5), m(6)));
    f.logon(&seen("ALICE", m(5), m(6)));
    let accounts = f.labeled();
    let (_, row) = &accounts["CORP\\ALICE"];
    assert_eq!(row.forms, ["alice", "Alice", "ALICE"]);
    assert_eq!((row.first_seen, row.last_seen), (m(5), m(13)));
    assert_eq!(accounts["ALICE@CORP"].1.forms, ["ALICE@corp"]);
    // A host logon finds the account an O5 made, and an O5 that of a host.
    f.observed(A, &o5("10.0.0.1", "CORP", "alice", true, KDC), m(20), m(20));
    assert_eq!(f.labeled()["CORP\\ALICE"].1.last_seen, m(20));
    assert_eq!(f.labels().len(), 2);
    // Applying counts no logon and records no device.
    assert_eq!(f.logons().len(), 1);
    assert_eq!(f.account_evidence().len(), 1);
}

#[test]
fn two_applications_create_one_account() {
    // One of the host observations and one of a sensor's.
    let f = hosts();
    f.propose_realm(CUSTOMER, "CORP");
    f.enqueue(A, &o5("10.0.0.1", "corp", "alice", true, KDC), NOON, NOON);
    f.store_logons(&[win(1, Some("corp"), "Alice")]);
    set_before_commit_hook(Box::new(|db| {
        open_dai(db)
            .apply_slot(A, NOON, DAI_APPLY_DEFAULT_MAX_COUNT, NOON)
            .unwrap();
    }));
    f.apply_hosts(NOON);
    let accounts = f.labeled();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts["CORP\\ALICE"].1.forms, ["alice", "Alice"]);

    // Two of host observations.
    f.store_logons(&[lin(1, "root")]);
    f.store_logons(&[lin(1, "Root")]);
    set_before_commit_hook(Box::new(|db| {
        assert!(
            open_dai(db)
                .apply_host_observations(CUSTOMER, 1, NOON)
                .unwrap()
        );
    }));
    f.apply_hosts(NOON);
    let accounts = f.labeled();
    assert_eq!(accounts.len(), 2);
    assert_eq!(accounts["1:ROOT"].1.forms.len(), 2);
}

// ---- The daily cap ----

/// Stores logons of the users `users` at endpoint `n`, every second one a
/// domain account.
fn store_users(f: &Fixture, n: u128, users: std::ops::Range<u64>) {
    let names: Vec<String> = users.clone().map(|user| format!("u{user}")).collect();
    let logons: Vec<Logon<'_>> = names
        .iter()
        .zip(users)
        .map(|(name, user)| win(n, (user % 2 == 0).then_some("corp"), name))
        .collect();
    f.store_logons(&logons);
}

#[test]
fn an_endpoint_creates_at_most_200_accounts_a_day() {
    let f = hosts();
    f.propose_realm(CUSTOMER, "CORP");
    let today = date_of(CAPPED).unwrap();
    store_users(&f, 1, 0..ACCOUNT_CAP - 1);
    f.apply_hosts(CAPPED);
    assert_eq!(f.tallies(), [(today, 1, ACCOUNT_CAP - 1)]);
    f.logon_at(&win(1, None, "last"), CAPPED);
    assert_eq!(f.labels().len(), 200);
    assert_eq!(f.refused_creations(CAPPED), []);

    // The 201st is refused, local or of a domain, and existing ones are found.
    assert_eq!(f.named_at(&win(1, None, "x"), CAPPED), None);
    assert_eq!(f.named_at(&win(1, Some("corp"), "x"), CAPPED), None);
    assert_eq!(f.refused_creations(CAPPED), [(today, 1, 2)]);
    assert_eq!(
        f.named_at(&win(1, None, "u1"), CAPPED).as_deref(),
        Some("1:U1")
    );
    assert_eq!(
        f.named_at(&win(1, Some("corp"), "u0"), CAPPED).as_deref(),
        Some("CORP\\U0")
    );
    assert_eq!(f.refused_creations(CAPPED), [(today, 1, 2)]);
    assert_eq!(f.index().len(), 200);

    // Another endpoint and a responding server have counts of their own, and
    // so has the next day in UTC.
    assert!(f.named_at(&win(2, None, "x"), CAPPED).is_some());
    f.enqueue(A, &o5("10.0.0.1", "CORP", "srv", true, KDC), NOON, NOON);
    f.apply_at(A, NOON, CAPPED);
    assert_eq!(
        f.server_counter(DaiCounterKind::AccountsCreated, today, KDC),
        1
    );
    assert_eq!(
        f.store
            .dai_collection_status(CUSTOMER, CAPPED)
            .unwrap()
            .account_cap_exceeded,
        []
    );
    assert_eq!(f.tallies(), [(today, 1, ACCOUNT_CAP), (today, 2, 1)]);
    let midnight = (i64::from(today) + 1) * DAY;
    assert_eq!(f.named_at(&win(1, None, "y"), midnight - 1), None);
    assert_eq!(
        f.named_at(&win(1, None, "y"), midnight).as_deref(),
        Some("1:Y")
    );
    assert_eq!(f.refused_creations(midnight), [(today, 1, 3)]);

    // A tally lasts its day, a refused count 30.
    f.retention(midnight);
    assert_eq!(f.tallies(), [(today + 1, 1, 1)]);
    f.retention(midnight + 29 * DAY);
    assert_eq!(f.refused_creations(midnight), [(today, 1, 3)]);
    f.retention(midnight + 30 * DAY);
    assert_eq!(f.refused_creations(midnight), []);
    assert_eq!(f.tallies(), []);
}

#[test]
fn an_endpoint_has_no_cap_within_7_days_of_the_first_enable_time() {
    let f = hosts();
    store_users(&f, 1, 0..ACCOUNT_CAP + 1);
    f.apply_hosts(CAPPED - 1);
    assert_eq!(f.labels().len(), 201);
    assert_eq!((f.tallies(), f.refused_creations(CAPPED)), (vec![], vec![]));
}

// ---- Reads and edits ----

#[test]
fn reads_give_the_name_the_endpoint_and_its_device() {
    let f = hosts();
    f.applied(A, &Lease::ack(NOON, "10.0.0.1", 1));
    f.put_on(1, f.owner(1));
    f.logon(&lin(1, "Root"));
    f.logon(&lin(2, "root"));
    f.logon(&win(1, Some("corp"), "root"));
    let (first, second) = (f.labeled_id("1:ROOT"), f.labeled_id("2:ROOT"));
    let of_domain = f.labeled_id("CORP\\ROOT");

    for (account, name, local) in [
        (
            first,
            "ROOT",
            Some(DaiLocalAccount {
                endpoint: id(1),
                device: Some(f.owner(1)),
            }),
        ),
        (
            second,
            "ROOT",
            Some(DaiLocalAccount {
                endpoint: id(2),
                device: None,
            }),
        ),
        (of_domain, "CORP\\ROOT", None),
    ] {
        let row = f.list_row(account);
        assert_eq!((row.name.as_str(), row.local), (name, local));
        assert_eq!((row.kind, row.machine_device), (DaiAccountKind::User, None));
        let detail = f.store.dai_account(CUSTOMER, account, NOON).unwrap();
        assert_eq!(detail.unwrap().row, row);
        let names = f.store.dai_names_by_id(CUSTOMER, &[], &[account]).unwrap();
        assert_eq!(names.accounts[0].name.as_deref(), Some(name));
    }
    assert_eq!(f.local_devices().len(), 2);

    // An edit of one changes no other.
    let others = [f.list_row(second), f.list_row(of_domain)];
    let edited = f
        .store
        .update_dai_account(
            CUSTOMER,
            first,
            0,
            Some(DaiAccountKind::Service),
            Some(DaiOperatorPrivilege::Privileged),
        )
        .unwrap();
    assert_eq!(edited, f.list_row(first));
    assert_eq!(
        (edited.kind, edited.privileged, edited.revision),
        (DaiAccountKind::Service, true, 1)
    );
    assert_eq!(edited.local.unwrap().device, Some(f.owner(1)));
    assert_eq!([f.list_row(second), f.list_row(of_domain)], others);

    // By NAME and forms, never by the endpoint id.
    let all = BTreeSet::from([first, second, of_domain]);
    assert_eq!(f.found("root"), all);
    assert_eq!(f.found("Roo"), all);
    let key = format!("\\\\{}\\ROOT", id(1));
    for text in [&id(1).to_string(), &key, "0000", "-0000-"] {
        assert_eq!(f.found(text), BTreeSet::new(), "{text}");
    }
}

#[test]
fn a_local_account_ending_in_a_dollar_sign_is_a_user() {
    let f = hosts();
    f.applied(A, &Lease::ack(NOON, "10.0.0.1", 1));
    f.logon(&lin(1, "svc$"));
    f.logon(&win(1, Some(HOST), "pc$@CORP.EXAMPLE"));
    // A device holds the machine account of that name.
    f.observed(A, &verified("10.0.0.1", "pc$"), m(1), m(1));
    let of_domain = f.labeled_id("PC$@CORP.EXAMPLE");
    assert_eq!(f.list_row(of_domain).machine_device, Some(f.owner(1)));
    for label in ["1:SVC$", "1:PC$@CORP.EXAMPLE"] {
        let account = f.labeled_id(label);
        let row = f.list_row(account);
        assert_eq!((row.kind, row.machine_device), (DaiAccountKind::User, None));
        // Its kind can be edited, unlike that of a machine account.
        f.store
            .update_dai_account(CUSTOMER, account, 0, Some(DaiAccountKind::Service), None)
            .unwrap();
    }
}

#[test]
fn a_local_account_follows_its_endpoint_to_another_device() {
    let f = hosts();
    let hardware = || DaiEndpointHardware {
        machine_id_hash: [7; 32],
        smbios_uuid: None,
        smbios_serial: None,
    };
    for (n, addr) in [(1, "10.0.0.1"), (2, "10.0.0.2")] {
        f.applied(A, &Lease::ack(NOON, addr, n));
        f.logon(&win(u128::from(n), None, "admin"));
    }
    let (one, two) = (f.labeled_id("1:ADMIN"), f.labeled_id("2:ADMIN"));
    let accounts = f.labeled();
    let shown = |account| f.list_row(account).local.unwrap().device;
    f.put_on(1, f.owner(1));
    assert_eq!((shown(one), shown(two)), (Some(f.owner(1)), None));

    // A merge.
    let (old, survivor) = (f.owner(1), f.owner(2));
    f.dai()
        .merge_devices(
            CUSTOMER,
            survivor,
            &[old],
            &DaiDeviceContextEdit::default(),
            &NOON,
        )
        .unwrap();
    assert_eq!((shown(one), shown(two)), (Some(survivor), None));
    // A split.
    let split = f
        .dai()
        .split_device(
            CUSTOMER,
            survivor,
            &[(&Identifier::endpoint(id(1))).into()],
            &NOON,
        )
        .unwrap();
    assert_ne!(split, survivor);
    assert_eq!((shown(one), shown(two)), (Some(split), None));

    // A detachment: 3 and 4 were cloned, so the later one leaves the device.
    f.logon(&win(3, None, "admin"));
    f.logon(&win(4, None, "admin"));
    let (three, four) = (f.labeled_id("3:ADMIN"), f.labeled_id("4:ADMIN"));
    let mut times = DaiEndpointReportTimes::default();
    let mut report = |n: u128, minute: i64| {
        let report = DaiEndpointReport {
            endpoint: id(n),
            received_at: m(minute),
            hardware: hardware(),
            audit_policy: DaiAuditPolicyState::Applied,
            os_family: Windows,
            addresses: Vec::new(),
        };
        f.store.store_dai_endpoint_report(&report).unwrap();
        f.store
            .process_dai_endpoints(CUSTOMER, &[id(n)], &mut times, m(minute))
            .unwrap();
    };
    let dai = f.dai();
    for n in [3, 4] {
        dai.write(|txn| dai.set_endpoint_vdi(txn, CUSTOMER, id(n), false))
            .unwrap();
    }
    report(3, 1);
    f.applied(A, &Lease::ack(NOON, "10.0.0.3", 3));
    let cloned = f.owner(3);
    f.put_on(3, cloned);
    report(4, 2);
    assert_eq!((shown(three), shown(four)), (Some(cloned), Some(cloned)));
    report(3, 3);
    report(4, 4);
    let detached = shown(four).unwrap();
    assert_eq!(shown(three), Some(cloned));
    assert_ne!(detached, cloned);

    // The accounts of 1 and 2 are the rows they were.
    for (label, account) in accounts {
        assert_eq!(f.labeled()[&label], account);
    }
    assert_eq!(f.labeled_id("4:ADMIN"), four);
}

#[test]
fn an_unenrolled_or_foreign_endpoint_gives_no_host_name() {
    let f = hosts();
    f.store_logons(&[win(1, Some(HOST), "a")]);
    // It belongs to another customer by the time its logon is applied.
    put_endpoint(&f, 1, OTHER, HOST);
    f.apply_hosts(NOON);
    assert_eq!(f.labels(), ["PC01\\A"]);
}

// ---- Retention and deletion ----

#[test]
fn an_expired_local_account_is_created_anew() {
    let f = hosts();
    f.logon(&lin(1, "root"));
    f.logon(&lin(1, "svc$"));
    f.logon(&lin(2, "root"));
    f.logon(&win(1, Some("corp"), "root"));
    let account = f.labeled_id("1:ROOT");
    f.store
        .update_dai_account(CUSTOMER, account, 0, Some(DaiAccountKind::Service), None)
        .unwrap();
    // The history period is 180 days.
    f.retention(NOON + 180 * DAY);
    assert_eq!((f.labels().len(), f.index().len()), (4, 4));
    f.retention(NOON + 180 * DAY + 1);
    assert_eq!((f.labels(), f.index()), (vec![], vec![]));
    assert_eq!(f.bare_index(), []);
    f.logon(&lin(1, "root"));
    assert_ne!(f.labeled_id("1:ROOT"), account);
}

#[test]
fn a_deleted_customer_keeps_no_account_and_no_count() {
    let f = hosts();
    put_endpoint(&f, 9, OTHER, HOST);
    let other = f.dai();
    let update = {
        let stored = other.settings(CUSTOMER).unwrap();
        DaiSettingsUpdate {
            device_account_identification: true,
            observation_kinds: stored.enabled_observation_kinds(),
            inactivity_multiplier: stored.inactivity_multiplier,
            no_lease_inactivity_secs: stored.no_lease_inactivity_secs,
            evidence_aging_secs: stored.evidence_aging_secs,
            kerberos_preauth_realms: Vec::new(),
            coverage_alert_percent: None,
            history_retention_days: None,
            host_kinds: None,
        }
    };
    other
        .set_settings(OTHER, 0, &update, &(NOON - HOUR))
        .unwrap();
    let theirs = DaiHostObservationBatch {
        customer_id: OTHER,
        kind: Kind::LinuxLogon,
        slot_start: NOON,
        send_id: 0,
        part: 0,
        part_count: 1,
        observations: vec![lin(9, "root").observation()],
    };
    f.store.store_dai_host_observations(&theirs, NOON).unwrap();
    f.store
        .apply_dai_host_observations(OTHER, 1, CAPPED)
        .unwrap();
    let before = f.deleted_rows(OTHER);
    assert!(before[0].len() == 1 && before[1].len() == 1 && before[3].len() == 1);

    // Refused creations too.
    store_users(&f, 1, 0..ACCOUNT_CAP + 1);
    f.apply_hosts(CAPPED);
    assert_eq!(f.refused_creations(CAPPED).len(), 1);
    // More are applied right before the settings are deleted.
    f.store_logons(&[lin(2, "root"), lin(2, "corp\\root")]);
    let applied = Rc::new(RefCell::new(0));
    let in_hook = Rc::clone(&applied);
    set_before_commit_hook(Box::new(move |db| {
        let dai = open_dai(db);
        dai.apply_host_observations(CUSTOMER, 1, CAPPED).unwrap();
        let scanned = Dai::scan(&dai.accounts, &dai.db.snapshot(), &customer_key(CUSTOMER));
        *in_hook.borrow_mut() = scanned.unwrap().len();
    }));
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert!(*applied.borrow() > 0, "one was created during the deletion");
    for rows in f.deleted_rows(CUSTOMER) {
        assert_eq!(rows, Vec::<RawRow>::new());
    }
    assert_eq!(f.deleted_rows(OTHER), before);
}

#[test]
fn an_application_racing_the_deletion_of_the_customer_creates_nothing() {
    let f = hosts();
    f.store_logons(&[lin(1, "root"), lin(1, "corp\\root")]);
    set_before_commit_hook(Box::new(|db| {
        open_dai(db).delete_customer_rows(CUSTOMER).unwrap();
    }));
    f.apply_hosts(CAPPED);
    // The settings are gone, and the observations wait for their deletion.
    for rows in f.deleted_rows(CUSTOMER) {
        assert_eq!(rows, Vec::<RawRow>::new());
    }
}

#[test]
fn no_name_is_logged() {
    let f = hosts();
    store_users(&f, 1, 0..ACCOUNT_CAP);
    f.put_table(1, os_table(None), CAPPED, "secrethost", false);
    f.store_logons(&[win(1, Some("secretdomain"), "secret")]);
    let ((), warnings) = crate::test::capture_warnings(|| f.apply_hosts(CAPPED));
    assert_eq!(f.refused_creations(CAPPED).len(), 1);
    assert_eq!(warnings, Vec::<String>::new());
}
