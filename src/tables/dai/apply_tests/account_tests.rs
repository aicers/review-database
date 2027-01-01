//! Tests of the accounts and logons slot application derives from O4, O5
//! and O6, their machine account devices, the per-server daily cap, their
//! retention and their part of a customer's deletion.

use review_protocol::types::DaiAccountSource;

use super::super::account::{
    ACCOUNT_CAP, AccountEvidenceSource, AccountKind, AccountRow, AccountScope, KindSource,
    LogonKey, LogonProtocol, LogonRow, MAX_FORMS, decode_account_evidence_key, decode_account_key,
    decode_logon_key, logon_key,
};
use super::super::observation::server_counter_key;
use super::*;
use crate::DaiServerDailyCount;

/// The realm the O4s of these tests name.
const O4_REALM: &str = "corp.example";
/// The server of the O4s, O5s and O6s of these tests.
const KDC: &str = "10.0.0.250";
/// The account families.
const ACCOUNT_FAMILIES: [&str; 5] = [
    super::super::super::DAI_ACCOUNTS,
    super::super::super::DAI_ACCOUNT_NAMES,
    super::super::super::DAI_ACCOUNT_BARE_NAMES,
    super::super::super::DAI_ACCOUNT_EVIDENCE,
    super::super::super::DAI_LOGONS,
];

/// Returns an O4 of `cname` from `client` to [`KDC`]: an accepted AS-REP,
/// or a failure with an error code, or a request with neither.
fn o4(client: &str, cname: &str, outcome: O4) -> DaiObservationBody {
    DaiObservationBody::Kerberos {
        client_ip: ip(client),
        realm: O4_REALM.to_string(),
        cname: vec![cname.to_string()],
        sname: vec!["krbtgt".to_string()],
        msg_type: match outcome {
            O4::Accepted => 11,
            O4::Failed => 30,
            O4::Request => 10,
        },
        accepted: outcome == O4::Accepted,
        preauth: 0,
        error_code: (outcome == O4::Failed).then_some(24),
        server_ip: ip(KDC),
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum O4 {
    Accepted,
    Failed,
    Request,
}

/// Returns an O5 of `domain` and `user` from `client` to `server`.
fn o5(client: &str, domain: &str, user: &str, success: bool, server: &str) -> DaiObservationBody {
    DaiObservationBody::Ntlm {
        ip: ip(client),
        workstation: "WS".to_string(),
        user: user.to_string(),
        domain: domain.to_string(),
        success,
        server_ip: ip(server),
    }
}

/// Returns an O6 of `account` from `client` to [`KDC`].
fn o6(
    client: &str,
    source: DaiAccountSource,
    account: &str,
    success: Option<bool>,
) -> DaiObservationBody {
    DaiObservationBody::AccountString {
        client_ip: ip(client),
        server_ip: ip(KDC),
        source,
        account: account.to_string(),
        success,
    }
}

impl Fixture {
    /// Returns [`CUSTOMER`]'s accounts by canonical name, with their ids.
    fn accounts(&self) -> BTreeMap<String, (Uuid, AccountRow)> {
        self.rows_of(super::super::super::DAI_ACCOUNTS, CUSTOMER)
            .into_iter()
            .map(|(key, value)| {
                let (_, id) = decode_account_key(&key).unwrap();
                let row: AccountRow = super::super::super::deserialize(&value).unwrap();
                (row.name.clone(), (id, row))
            })
            .collect()
    }

    /// Returns the account named `name`.
    fn account(&self, name: &str) -> (Uuid, AccountRow) {
        self.accounts().remove(name).expect("the account exists")
    }

    /// Returns the entries of the name index `family` of [`CUSTOMER`].
    fn name_index<T: serde::de::DeserializeOwned>(&self, family: &str) -> Vec<(String, T)> {
        self.rows_of(family, CUSTOMER)
            .into_iter()
            .map(|(key, value)| {
                let mut reader = KeyReader::new(&key);
                reader.u32().unwrap();
                (
                    reader.str().unwrap(),
                    super::super::super::deserialize(&value).unwrap(),
                )
            })
            .collect()
    }

    /// Returns [`CUSTOMER`]'s logon rows, in key order.
    fn logons(&self) -> Vec<(LogonKey, LogonRow)> {
        self.rows_of(super::super::super::DAI_LOGONS, CUSTOMER)
            .into_iter()
            .map(|(key, value)| {
                (
                    decode_logon_key(&key).unwrap().1,
                    super::super::super::deserialize(&value).unwrap(),
                )
            })
            .collect()
    }

    /// Returns the logon rows of `account`.
    fn logons_of(&self, account: Uuid) -> Vec<(LogonKey, LogonRow)> {
        self.logons()
            .into_iter()
            .filter(|(key, _)| key.account == account)
            .collect()
    }

    /// Returns [`CUSTOMER`]'s account evidence rows: (site, IP, time,
    /// account) and source.
    fn account_evidence(&self) -> Vec<((String, IpAddr, i64, Uuid), AccountEvidenceSource)> {
        self.rows_of(super::super::super::DAI_ACCOUNT_EVIDENCE, CUSTOMER)
            .into_iter()
            .map(|(key, value)| {
                assert_eq!(super::super::super::deserialize::<()>(&value).unwrap(), ());
                let row = decode_account_evidence_key(&key).unwrap();
                ((row.site, row.ip, row.time, row.account), row.source)
            })
            .collect()
    }

    /// Returns the count of the per-server counter `kind` of [`CUSTOMER`]
    /// for `date` and `server`, 0 if it has none.
    fn server_counter(&self, kind: DaiCounterKind, date: i32, server: &str) -> u64 {
        let key = server_counter_key(CUSTOMER, kind, date, ip(server));
        let dai = self.dai();
        dai.read(|txn| Ok(Dai::get_row::<u64>(txn, &dai.counters, &key)?.unwrap_or_default()))
            .unwrap()
    }

    /// Applies every pending row of `sensor`'s slot starting at `slot` at the
    /// time `now`.
    fn apply_at(&self, sensor: &str, slot: i64, now: i64) {
        self.store
            .apply_dai_slot(sensor, slot, DAI_APPLY_DEFAULT_MAX_COUNT, now)
            .unwrap();
    }
}

/// Returns the logon key of `account` on [`NOON`]'s date.
fn key(account: Uuid, source: &str, target: &str, protocol: LogonProtocol) -> LogonKey {
    LogonKey {
        account,
        date: date_of(NOON).unwrap(),
        source: source.to_string(),
        target: target.to_string(),
        protocol: protocol.number(),
    }
}

fn counts(success: u64, failure: u64, unknown: u64, first: i64, last: i64) -> LogonRow {
    LogonRow {
        success,
        failure,
        unknown,
        first_seen: first,
        last_seen: last,
    }
}

// ---- Creation ----

#[test]
fn accepted_o4_and_successful_o5_create_accounts() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.propose_realm(CUSTOMER, "CORP");
    f.observed(A, &o4("10.0.0.1", "alice", O4::Accepted), m(1), m(2));
    f.observed(A, &o5("10.0.0.2", "corp", "Bob", true, KDC), m(3), m(4));
    f.observed(A, &o5("10.0.0.3", "CORP", "PC01$", true, KDC), m(5), m(5));
    // An O5 without a domain counts on an account that exists.
    f.create_account_of("", "PC01$", m(6));
    f.observed(A, &o5("10.0.0.4", "", "PC01$", true, KDC), m(6), m(6));

    let accounts = f.accounts();
    assert_eq!(
        accounts.keys().map(String::as_str).collect::<Vec<_>>(),
        ["ALICE@CORP.EXAMPLE", "CORP\\BOB", "CORP\\PC01$", "PC01$"]
    );
    let (alice, row) = &accounts["ALICE@CORP.EXAMPLE"];
    assert_eq!(alice.get_version_num(), 4);
    assert_eq!(
        row,
        &AccountRow {
            name: "ALICE@CORP.EXAMPLE".to_string(),
            name_part: "ALICE".to_string(),
            realm_form: true,
            forms: vec!["alice".to_string()],
            kind: AccountKind::User,
            kind_source: KindSource::Name,
            operator_privilege: None,
            memberships: BTreeSet::new(),
            last_change: None,
            machine_device: None,
            first_seen: m(1),
            last_seen: m(2),
            revision: 0,
            scope: AccountScope::Domain,
        }
    );
    let (bob, row) = &accounts["CORP\\BOB"];
    assert_eq!(row.forms, ["Bob"]);
    assert_eq!(row.kind, AccountKind::User);
    for name in ["CORP\\PC01$", "PC01$"] {
        assert_eq!(accounts[name].1.kind, AccountKind::Machine, "{name}");
    }
    let names: Vec<(String, Uuid)> = f.name_index(super::super::super::DAI_ACCOUNT_NAMES);
    assert_eq!(
        names,
        accounts
            .iter()
            .map(|(name, (id, _))| (name.clone(), *id))
            .collect::<Vec<_>>()
    );
    // The bare-name index lists non-machine accounts only.
    let bare: Vec<(String, Vec<Uuid>)> = f.name_index(super::super::super::DAI_ACCOUNT_BARE_NAMES);
    assert_eq!(
        bare,
        [
            ("ALICE".to_string(), vec![*alice]),
            ("BOB".to_string(), vec![*bob])
        ]
    );
    assert_eq!(f.logons().len(), 4);
}

#[test]
fn ntlm_and_realm_less_machine_names_link_to_no_device() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.propose_realm(CUSTOMER, "CORP");
    f.applied(A, &Lease::ack(m(0), "10.0.0.1", 1));
    let device = f.owner(1);
    // The device holds `PC01$@CORP.EXAMPLE`.
    f.observed(A, &verified("10.0.0.1", "pc01$"), m(1), m(1));
    let held = Identifier {
        kind: IdentifierKind::MachineAccount,
        value: "PC01$@CORP.EXAMPLE".to_string(),
    };
    assert_eq!(f.identifier(&held).unwrap().device, Some(device));
    assert_eq!(
        f.account("PC01$@CORP.EXAMPLE").1.machine_device,
        Some(device)
    );

    f.observed(A, &o5("10.0.0.1", "CORP", "PC01$", true, KDC), m(2), m(2));
    f.create_account_of("", "PC01$", m(3));
    f.observed(A, &o5("10.0.0.1", "", "PC01$", true, KDC), m(3), m(3));
    for name in ["CORP\\PC01$", "PC01$"] {
        let (_, row) = f.account(name);
        assert_eq!(row.kind, AccountKind::Machine, "{name}");
        assert_eq!(row.machine_device, None, "{name}");
    }
}

#[test]
fn other_evidence_counts_only_on_existing_accounts() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.propose_realm(CUSTOMER, "CORP");
    // With no account, nothing is recorded.
    f.observed(A, &o4("10.0.0.1", "alice", O4::Failed), m(1), m(1));
    f.observed(A, &o4("10.0.0.1", "alice", O4::Request), m(2), m(2));
    f.observed(A, &o5("10.0.0.1", "CORP", "carol", false, KDC), m(3), m(3));
    f.observed(
        A,
        &o6("10.0.0.1", DaiAccountSource::Rdp, "corp\\carol", None),
        m(4),
        m(4),
    );
    for family in ACCOUNT_FAMILIES {
        assert_eq!(f.rows_of(family, CUSTOMER), [], "{family}");
    }
    // The unmatched O6 wrote no evidence.
    assert!(
        f.evidence()
            .iter()
            .all(|(_, kind, _)| *kind != Kind::AccountString)
    );

    f.observed(A, &o4("10.0.0.1", "alice", O4::Accepted), m(5), m(5));
    f.observed(A, &o5("10.0.0.1", "CORP", "carol", true, KDC), m(6), m(6));
    let (alice, _) = f.account("ALICE@CORP.EXAMPLE");
    let (carol, _) = f.account("CORP\\CAROL");
    f.observed(A, &o4("10.0.0.1", "alice", O4::Failed), m(7), m(7));
    f.observed(A, &o4("10.0.0.1", "ALICE", O4::Request), m(8), m(8));
    f.observed(A, &o5("10.0.0.1", "corp", "Carol", false, KDC), m(9), m(9));
    f.observed(
        A,
        &o6("10.0.0.1", DaiAccountSource::Rdp, "corp\\carol", None),
        m(10),
        m(10),
    );
    assert_eq!(f.accounts().len(), 2);
    let client = "ip:10.0.0.1";
    let server = "ip:10.0.0.250";
    assert_eq!(
        f.logons_of(alice),
        [(
            key(alice, client, "", LogonProtocol::Kerberos),
            counts(1, 1, 1, m(5), m(8))
        )]
    );
    let mut carol_logons = f.logons_of(carol);
    carol_logons.sort_unstable_by_key(|(key, _)| key.protocol);
    assert_eq!(
        carol_logons,
        [
            (
                key(carol, client, server, LogonProtocol::Ntlm),
                counts(1, 1, 0, m(6), m(9))
            ),
            (
                key(carol, client, server, LogonProtocol::Rdp),
                counts(0, 0, 1, m(10), m(10))
            ),
        ]
    );
    let (_, row) = f.account("CORP\\CAROL");
    // The O5 forms are the `user` texts as received, without the domain the
    // canonical name takes, so the bare texts stay apart from the O6's
    // qualified one.
    assert_eq!(row.forms, ["carol", "Carol", "corp\\carol"]);
    assert_eq!((row.first_seen, row.last_seen), (m(6), m(10)));
}

#[test]
fn o6_matches_the_only_account_of_a_bare_name() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.propose_realm(CUSTOMER, "CORP");
    let rdp = |account: &str, minute| {
        f.observed(
            A,
            &o6("10.0.0.1", DaiAccountSource::Rdp, account, None),
            m(minute),
            m(minute),
        );
    };
    f.observed(A, &o5("10.0.0.1", "CORP", "alice", true, KDC), m(1), m(1));
    f.observed(A, &o5("10.0.0.1", "CORP", "pc01$", true, KDC), m(1), m(1));
    let (corp_alice, _) = f.account("CORP\\ALICE");
    let (pc01, _) = f.account("CORP\\PC01$");
    let o6_count = |account: Uuid| -> u64 {
        f.logons_of(account)
            .iter()
            .filter(|(key, _)| key.protocol == LogonProtocol::Rdp.number())
            .map(|(_, row)| row.unknown)
            .sum()
    };
    // Exactly one: counted.
    rdp("alice", 2);
    assert_eq!(o6_count(corp_alice), 1);
    // None: a machine account is not in the bare-name index, and no account
    // is named `BOB`.
    rdp("pc01$", 3);
    rdp("bob", 4);
    assert_eq!(o6_count(pc01), 0);

    // Several: not counted, and no evidence written.
    f.observed(A, &o4("10.0.0.1", "alice", O4::Accepted), m(5), m(5));
    let evidence = f.evidence().len();
    rdp("ALICE", 6);
    assert_eq!(o6_count(corp_alice), 1);
    assert_eq!(f.evidence().len(), evidence);
    // An exact name still matches.
    rdp("corp\\alice", 7);
    assert_eq!(o6_count(corp_alice), 2);
    assert_eq!(f.evidence().len(), evidence + 1);
}

// ---- Logons ----

#[test]
fn logon_rows_carry_subjects_protocols_and_outcomes() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.propose_realm(CUSTOMER, "CORP");
    f.applied(A, &Lease::ack(m(0), "10.0.0.1", 1));
    let device = f.owner(1);
    let bound = format!("dev:{device}");
    // From a bound client to an unbound server, and the other way round.
    f.observed(A, &o5("10.0.0.1", "CORP", "alice", true, KDC), m(1), m(1));
    f.observed(
        A,
        &o5("10.0.0.9", "CORP", "alice", false, "10.0.0.1"),
        m(2),
        m(2),
    );
    f.observed(A, &o4("10.0.0.1", "alice", O4::Accepted), m(3), m(3));
    let (ntlm, _) = f.account("CORP\\ALICE");
    let (krb, _) = f.account("ALICE@CORP.EXAMPLE");
    let mut logons = f.logons_of(ntlm);
    logons.sort_unstable_by(|a, b| a.0.source.cmp(&b.0.source));
    assert_eq!(
        logons,
        [
            (
                key(ntlm, &bound, "ip:10.0.0.250", LogonProtocol::Ntlm),
                counts(1, 0, 0, m(1), m(1))
            ),
            (
                key(ntlm, "ip:10.0.0.9", &bound, LogonProtocol::Ntlm),
                counts(0, 1, 0, m(2), m(2))
            ),
        ]
    );
    assert_eq!(
        f.logons_of(krb),
        [(
            key(krb, &bound, "", LogonProtocol::Kerberos),
            counts(1, 0, 0, m(3), m(3))
        )]
    );

    // O6: `Ldap` by `success`, the others unknown whatever it holds.
    let cases = [
        (DaiAccountSource::Ldap, Some(true)),
        (DaiAccountSource::Ldap, Some(false)),
        (DaiAccountSource::Ldap, None),
        (DaiAccountSource::Rdp, Some(true)),
        (DaiAccountSource::Http, Some(true)),
        (DaiAccountSource::Ftp, Some(false)),
    ];
    // Within the binding's 10 minutes of inactivity.
    for (n, (source, success)) in cases.into_iter().enumerate() {
        let when = m(5) + i64::try_from(n).unwrap() * NS;
        f.observed(
            A,
            &o6("10.0.0.1", source, "corp\\alice", success),
            when,
            when,
        );
    }
    let first = m(5);
    let at = |n: i64| first + n * NS;
    for (protocol, row) in [
        (LogonProtocol::Ldap, counts(1, 1, 1, at(0), at(2))),
        (LogonProtocol::Rdp, counts(0, 0, 1, at(3), at(3))),
        (LogonProtocol::Http, counts(0, 0, 1, at(4), at(4))),
        (LogonProtocol::Ftp, counts(0, 0, 1, at(5), at(5))),
    ] {
        let found = f
            .logons_of(ntlm)
            .into_iter()
            .find(|(key, _)| key.protocol == protocol.number());
        assert_eq!(
            found,
            Some((key(ntlm, &bound, "ip:10.0.0.250", protocol), row)),
            "{protocol:?}"
        );
    }
}

#[test]
fn unbound_subjects_carry_the_site_for_internal_ips_of_a_multi_site_customer() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.propose_realm(CUSTOMER, "CORP");
    f.store
        .customer_networks_map()
        .replace(
            CUSTOMER,
            1,
            vec![crate::OwnedNetwork {
                name: "intranet".to_string(),
                network_type: crate::event::NetworkType::Intranet,
                group: crate::HostNetworkGroup::new(
                    Vec::new(),
                    vec!["10.0.0.0/8".parse().unwrap()],
                    Vec::new(),
                ),
            }],
        )
        .unwrap();
    let east = f
        .dai()
        .create_site(CUSTOMER, "east", &[B.to_string()], &[], &(NOON - HOUR))
        .unwrap();
    // An internal client and an external server, at B's site.
    f.observed(
        B,
        &o5("10.0.0.9", "CORP", "alice", true, "192.168.0.1"),
        m(1),
        m(1),
    );
    let (alice, _) = f.account("CORP\\ALICE");
    assert_eq!(
        f.logons_of(alice),
        [(
            key(
                alice,
                &format!("ip:{east}/10.0.0.9"),
                "ip:192.168.0.1",
                LogonProtocol::Ntlm
            ),
            counts(1, 0, 0, m(1), m(1))
        )]
    );
    assert_eq!(
        f.account_evidence(),
        [(
            (east, ip("10.0.0.9"), m(1), alice),
            AccountEvidenceSource::Ntlm
        )]
    );

    // With device identification off they do not, unlike the subjects of a resolve.
    f.update_settings(|update| update.device_account_identification = false);
    f.observed(B, &o5("10.0.0.8", "CORP", "bob", true, KDC), m(2), m(2));
    let (bob, _) = f.account("CORP\\BOB");
    let sources: Vec<_> = f
        .logons_of(bob)
        .into_iter()
        .map(|(key, _)| key.source)
        .collect();
    assert_eq!(sources, ["ip:10.0.0.8"]);
}

#[test]
fn an_observation_counts_once_across_repeats_and_sensors() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.propose_realm(CUSTOMER, "CORP");
    let kerberos = o4("10.0.0.1", "alice", O4::Accepted);
    let ntlm = o5("10.0.0.1", "CORP", "bob", true, KDC);
    for body in [&kerberos, &ntlm] {
        f.observed(A, body, m(1), m(2));
        f.observed(A, body, m(1), m(3));
        f.observed(B, body, m(0), m(2));
    }
    let o6 = o6("10.0.0.1", DaiAccountSource::Ldap, "corp\\bob", Some(true));
    f.observed(A, &o6, m(1), m(1));
    f.observed(A, &o6, m(1), m(4));
    f.observed(B, &o6, m(1), m(1));
    let (alice, row) = f.account("ALICE@CORP.EXAMPLE");
    // The account was created by the first application only.
    assert_eq!((row.first_seen, row.last_seen), (m(1), m(2)));
    assert_eq!(
        f.logons_of(alice)
            .into_iter()
            .map(|(_, row)| row)
            .collect::<Vec<_>>(),
        [counts(1, 0, 0, m(0), m(3))]
    );
    let (bob, _) = f.account("CORP\\BOB");
    // The NTLM row, then the LDAP one.
    let rows: Vec<LogonRow> = f.logons_of(bob).into_iter().map(|(_, row)| row).collect();
    assert_eq!(
        rows,
        [counts(1, 0, 0, m(0), m(3)), counts(1, 0, 0, m(1), m(4))]
    );
    let o6_evidence = f
        .evidence()
        .into_iter()
        .filter(|(_, kind, _)| *kind == Kind::AccountString)
        .count();
    assert_eq!(o6_evidence, 1);
    assert_eq!(f.account_evidence().len(), 2);
}

#[test]
fn a_repeat_widens_the_logon_row_it_first_counted_on() {
    const KDC_SUBJECT: &str = "ip:10.0.0.250";
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.propose_realm(CUSTOMER, "CORP");
    f.applied(A, &Lease::ack(m(0), "10.0.0.1", 1));
    f.applied(A, &Lease::ack(m(0), "10.0.0.2", 2));
    let (one, two) = (f.owner(1), f.owner(2));
    let ntlm = o5("10.0.0.1", "CORP", "alice", true, KDC);
    f.observed(A, &ntlm, m(1), m(1));
    let (alice, _) = f.account("CORP\\ALICE");
    let from_one = key(
        alice,
        &format!("dev:{one}"),
        KDC_SUBJECT,
        LogonProtocol::Ntlm,
    );
    assert_eq!(
        f.logons_of(alice),
        [(from_one.clone(), counts(1, 0, 0, m(1), m(1)))]
    );

    // After the merge, the client's binding names the survivor, and another
    // observation counts on a row of its subject.
    f.store
        .merge_dai_devices(
            CUSTOMER,
            two,
            &[one],
            &crate::DaiDeviceContextEdit::default(),
        )
        .unwrap();
    f.observed(A, &o5("10.0.0.1", "CORP", "alice", false, KDC), m(2), m(2));
    let from_two = key(
        alice,
        &format!("dev:{two}"),
        KDC_SUBJECT,
        LogonProtocol::Ntlm,
    );
    // The first observation applied again, from another sensor, widens the
    // row it counted on, not the one its subjects key now.
    f.observed(B, &ntlm, m(1), m(3));
    let mut logons = f.logons_of(alice);
    logons.sort_unstable_by_key(|(key, _)| key.source == from_two.source);
    assert_eq!(
        logons,
        [
            (from_one, counts(1, 0, 0, m(1), m(3))),
            (from_two, counts(0, 1, 0, m(2), m(2))),
        ]
    );

    // An O6 counted through the bare-name index, applied again once the
    // NAME lists several accounts, widens the row it counted on.
    f.observed(A, &o5("10.0.0.3", "CORP", "carol", true, KDC), m(1), m(1));
    let (carol, _) = f.account("CORP\\CAROL");
    let rdp = o6("10.0.0.3", DaiAccountSource::Rdp, "carol", None);
    f.observed(A, &rdp, m(4), m(4));
    f.observed(A, &o4("10.0.0.4", "carol", O4::Accepted), m(4), m(4));
    f.observed(B, &rdp, m(4), m(5));
    let rdp_rows: Vec<LogonRow> = f
        .logons_of(carol)
        .into_iter()
        .filter(|(key, _)| key.protocol == LogonProtocol::Rdp.number())
        .map(|(_, row)| row)
        .collect();
    assert_eq!(rdp_rows, [counts(0, 0, 1, m(4), m(5))]);
    let o6_evidence = f
        .evidence()
        .into_iter()
        .filter(|(_, kind, _)| *kind == Kind::AccountString)
        .count();
    assert_eq!(o6_evidence, 1);
}

#[test]
fn account_evidence_is_written_for_authenticated_user_accounts_only() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    f.propose_realm(CUSTOMER, "CORP");
    f.observed(A, &o4("10.0.0.1", "alice", O4::Accepted), m(1), m(2));
    f.observed(A, &o5("10.0.0.2", "CORP", "bob", true, KDC), m(3), m(4));
    f.observed(A, &o4("10.0.0.3", "pc01$", O4::Accepted), m(5), m(5));
    f.observed(A, &o5("10.0.0.3", "CORP", "pc02$", true, KDC), m(5), m(5));
    // Other outcomes on existing accounts write none.
    f.observed(A, &o4("10.0.0.1", "alice", O4::Failed), m(6), m(6));
    f.observed(A, &o5("10.0.0.2", "CORP", "bob", false, KDC), m(7), m(7));
    f.observed(
        A,
        &o6("10.0.0.2", DaiAccountSource::Ldap, "corp\\bob", Some(true)),
        m(8),
        m(8),
    );
    let (alice, _) = f.account("ALICE@CORP.EXAMPLE");
    let (bob, _) = f.account("CORP\\BOB");
    assert_eq!(
        f.account_evidence(),
        [
            (
                (site.clone(), ip("10.0.0.1"), m(2), alice),
                AccountEvidenceSource::Kerberos
            ),
            (
                (site, ip("10.0.0.2"), m(4), bob),
                AccountEvidenceSource::Ntlm
            ),
        ]
    );
}

#[test]
fn forms_keep_the_first_sixteen_texts() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.create_account_of("", "alice@corp", m(0));
    f.observed(A, &o5("10.0.0.1", "", "alice@corp", true, KDC), m(0), m(0));
    // Each case variant of `alice@corp` is a distinct text.
    let variants: Vec<String> = (0..20_u32)
        .map(|bits| {
            "alice@corp"
                .chars()
                .enumerate()
                .map(|(i, c)| {
                    if i < 5 && bits & (1 << i) != 0 {
                        c.to_ascii_uppercase()
                    } else {
                        c
                    }
                })
                .collect()
        })
        .collect();
    for (n, text) in variants.iter().enumerate() {
        let when = m(1) + i64::try_from(n).unwrap() * NS;
        f.observed(
            A,
            &o6("10.0.0.1", DaiAccountSource::Rdp, text, None),
            when,
            when,
        );
    }
    let (_, row) = f.account("ALICE@CORP");
    assert_eq!(row.forms.len(), MAX_FORMS);
    assert_eq!(row.forms, variants[..MAX_FORMS]);
    assert_eq!(row.last_seen, m(1) + 19 * NS);
}

// ---- The daily cap ----

/// Queues one successful O5 of user `u<n>` to `server` for each `n` in
/// `users`, each its own observation in the slot at [`NOON`], with a realm
/// proposed for their domain.
fn queue_users(f: &Fixture, users: std::ops::Range<i64>, server: &str) {
    f.propose_realm(CUSTOMER, "CORP");
    for n in users {
        f.enqueue(
            A,
            &o5("10.0.0.1", "CORP", &format!("u{n}"), true, server),
            t(n),
            t(n),
        );
    }
}

#[test]
fn a_server_creates_at_most_200_accounts_a_day() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    // Past the 7 days after the first enable time.
    let now = NOON - HOUR + 7 * DAY;
    let today = date_of(now).unwrap();
    let server = "10.0.0.251";
    let cap = i64::try_from(ACCOUNT_CAP).unwrap();
    queue_users(&f, 0..cap + 1, server);
    f.apply_at(A, NOON, now);
    assert_eq!(f.accounts().len(), 200);
    assert!(!f.accounts().contains_key(&format!("CORP\\U{cap}")));
    assert_eq!(
        f.server_counter(DaiCounterKind::AccountCapExceeded, today, server),
        1
    );
    assert_eq!(
        f.server_counter(DaiCounterKind::AccountsCreated, today, server),
        ACCOUNT_CAP
    );
    // The refused observation wrote its evidence but no logon or account
    // evidence.
    assert_eq!(f.logons().len(), 200);
    assert_eq!(f.account_evidence().len(), 200);
    assert_eq!(
        f.evidence()
            .iter()
            .filter(|(_, kind, _)| *kind == Kind::Ntlm)
            .count(),
        201
    );

    // Applied again it adds no refused creation.
    queue_users(&f, cap..cap + 1, server);
    f.apply_at(A, NOON, now);
    assert_eq!(
        f.server_counter(DaiCounterKind::AccountCapExceeded, today, server),
        1
    );
    // Existing accounts of the server still count, and another server
    // still creates.
    f.enqueue(
        A,
        &o5("10.0.0.2", "CORP", "u0", false, server),
        m(10),
        m(10),
    );
    f.enqueue(A, &o5("10.0.0.2", "CORP", "v0", true, KDC), m(10), m(10));
    f.apply_at(A, m(10), now);
    let (u0, _) = f.account("CORP\\U0");
    assert_eq!(f.logons_of(u0).len(), 2);
    assert!(f.accounts().contains_key("CORP\\V0"));

    let status = f.store.dai_collection_status(CUSTOMER, now).unwrap();
    assert_eq!(
        status.account_cap_exceeded,
        [DaiServerDailyCount {
            date: today,
            server_ip: ip(server),
            count: 1
        }]
    );
    // In date and then server IP order.
    for (date, server, count) in [
        (today + 1, "10.0.0.9", 4_u64),
        (today, "fd00::1", 3),
        (today, "10.0.0.3", 2),
    ] {
        f.put(
            super::super::super::DAI_COUNTERS,
            &server_counter_key(
                CUSTOMER,
                DaiCounterKind::AccountCapExceeded,
                date,
                ip(server),
            ),
            &count,
        );
    }
    let listed: Vec<(i32, IpAddr, u64)> = f
        .store
        .dai_collection_status(CUSTOMER, now)
        .unwrap()
        .account_cap_exceeded
        .into_iter()
        .map(|count| (count.date, count.server_ip, count.count))
        .collect();
    assert_eq!(
        listed,
        [
            (today, ip("10.0.0.3"), 2),
            (today, ip(server), 1),
            (today, ip("fd00::1"), 3),
            (today + 1, ip("10.0.0.9"), 4),
        ]
    );

    // The creation tally lasts its day; the refused counts the recent days.
    f.retention(now + DAY);
    assert_eq!(
        f.server_counter(DaiCounterKind::AccountsCreated, today, server),
        0
    );
    assert_eq!(
        f.server_counter(DaiCounterKind::AccountCapExceeded, today, server),
        1
    );
    f.retention(now + 31 * DAY);
    assert_eq!(
        f.server_counter(DaiCounterKind::AccountCapExceeded, today, server),
        0
    );
}

#[test]
fn no_cap_applies_within_7_days_of_the_first_enable_time() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    let server = "10.0.0.251";
    let cap = i64::try_from(ACCOUNT_CAP).unwrap();
    // The settings were first enabled an hour before NOON.
    let now = NOON - HOUR + 7 * DAY - 1;
    queue_users(&f, 0..cap + 1, server);
    f.apply_at(A, NOON, now);
    assert_eq!(f.accounts().len(), 201);
    let date = date_of(now).unwrap();
    for kind in [
        DaiCounterKind::AccountsCreated,
        DaiCounterKind::AccountCapExceeded,
    ] {
        assert_eq!(f.server_counter(kind, date, server), 0);
    }
}

// ---- Machine accounts and devices ----

/// Stores a binding of `device` at (`site`, `addr`) from [`NOON`] on whose
/// evidence is of `kind`, as an application of it would.
fn seed_binding(f: &Fixture, site: &str, addr: &str, device: Uuid, kind: Kind) {
    let row = BindingRow {
        end: None,
        device,
        evidence_kind: kind_number(kind),
        evidence_identifier: mac_id(9),
        server_id: None,
        last_strong: NOON,
        inactivity: HOUR,
        end_estimated: false,
        exclusion_close: false,
        tentative: false,
        device_by_ndp: false,
        lease_end: None,
        dhcpv6_client: (kind == Kind::Dhcpv6Lease).then(|| (vec![1, 2, 3], 42)),
        endpoint: None,
        shared_mac: false,
    };
    f.put(
        super::super::super::DAI_BINDINGS,
        &binding_key(CUSTOMER, site, ip(addr), NOON),
        &row,
    );
    f.put(
        super::super::super::DAI_DEVICE_BINDINGS,
        &device_binding_key(CUSTOMER, device, site, ip(addr), NOON),
        &(),
    );
}

#[test]
fn machine_accounts_attach_to_dhcp_radius_and_dhcpv6_bindings_only() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    for (n, acked, addr, kind, attaches) in [
        (1, "10.0.1.1", "10.0.0.1", Kind::RadiusSession, true),
        (2, "10.0.1.2", "fd00::2", Kind::Dhcpv6Lease, true),
        (3, "10.0.1.3", "10.0.0.3", Kind::ArpPair, false),
    ] {
        // A device to bind, created by an ACK at another address.
        f.applied(A, &Lease::ack(m(0), acked, n));
        let device = f.owner(n);
        seed_binding(&f, &site, addr, device, kind);
        let cname = format!("host{n}$");
        f.observed(A, &verified(addr, &cname), m(5), m(6));
        let id = Identifier {
            kind: IdentifierKind::MachineAccount,
            value: format!("HOST{n}$@CORP.EXAMPLE"),
        };
        let binding = f.binding(addr, NOON);
        assert_eq!(
            binding.dhcpv6_client,
            (kind == Kind::Dhcpv6Lease).then(|| (vec![1, 2, 3], 42))
        );
        if attaches {
            assert_eq!(f.identifier(&id).unwrap().device, Some(device), "{kind:?}");
            assert_eq!(binding.last_strong, m(6), "{kind:?}");
            assert_eq!(
                f.account(&id.value).1.machine_device,
                Some(device),
                "{kind:?}"
            );
        } else {
            assert!(f.identifier(&id).is_none());
            assert_eq!(binding.last_strong, NOON);
            assert_eq!(f.account(&id.value).1.machine_device, None);
            // The covered device is still confirmed.
            assert_eq!(f.device(device).last_seen, Some(m(6)));
        }
    }
}

#[test]
fn machine_account_devices_follow_attachment_merge_and_split() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &Lease::ack(m(0), "10.0.0.1", 1));
    f.applied(A, &Lease::ack(m(0), "10.0.0.2", 2));
    let (one, two) = (f.owner(1), f.owner(2));
    // HOST1$'s account is created by the O4 that attaches it.
    f.observed(A, &verified("10.0.0.1", "host1$"), m(1), m(1));
    assert_eq!(f.account("HOST1$@CORP.EXAMPLE").1.machine_device, Some(one));
    // HOST2$'s account exists before its identifier is attached.
    f.observed(A, &o4("10.0.0.9", "host2$", O4::Accepted), m(1), m(1));
    assert_eq!(f.account("HOST2$@CORP.EXAMPLE").1.machine_device, None);
    let versions = (f.device(one).version, f.device(two).version);
    f.observed(A, &verified("10.0.0.2", "host2$"), m(2), m(2));
    assert_eq!(f.account("HOST2$@CORP.EXAMPLE").1.machine_device, Some(two));
    // Attaching the identifier changed the device, not the account.
    assert_eq!(f.device(two).version, versions.1 + 1);

    f.store
        .merge_dai_devices(
            CUSTOMER,
            one,
            &[two],
            &crate::DaiDeviceContextEdit::default(),
        )
        .unwrap();
    for name in ["HOST1$@CORP.EXAMPLE", "HOST2$@CORP.EXAMPLE"] {
        assert_eq!(f.account(name).1.machine_device, Some(one), "{name}");
    }
    let host2 = Identifier {
        kind: IdentifierKind::MachineAccount,
        value: "HOST2$@CORP.EXAMPLE".to_string(),
    };
    let new = f
        .store
        .split_dai_device(CUSTOMER, one, &[DaiIdentifier::from(&host2)])
        .unwrap();
    assert_eq!(f.account("HOST1$@CORP.EXAMPLE").1.machine_device, Some(one));
    assert_eq!(f.account("HOST2$@CORP.EXAMPLE").1.machine_device, Some(new));
    // Logon rows are not rewritten.
    let (host2_account, _) = f.account("HOST2$@CORP.EXAMPLE");
    assert!(
        f.logons_of(host2_account)
            .iter()
            .any(|(key, _)| key.source == format!("dev:{two}"))
    );
}

#[test]
fn account_changes_leave_devices_and_their_history_alone() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.propose_realm(CUSTOMER, "CORP");
    f.applied(A, &Lease::ack(m(0), "10.0.0.1", 1));
    f.observed(A, &o5("10.0.0.1", "CORP", "alice", true, KDC), m(1), m(1));
    let devices = f.rows(super::super::super::DAI_DEVICES);
    let changes = f.rows(super::super::super::DAI_DEVICE_CHANGES);
    // O6s and O5s counting on the account, from an address the device
    // covers over the same times.
    f.observed(
        A,
        &o6(
            "10.0.0.1",
            DaiAccountSource::Ldap,
            "corp\\alice",
            Some(true),
        ),
        m(1),
        m(1),
    );
    f.observed(A, &o5("10.0.0.1", "CORP", "alice", false, KDC), m(1), m(1));
    f.observed(A, &o5("10.0.0.9", "CORP", "bob", true, KDC), m(1), m(1));
    assert_eq!(f.rows(super::super::super::DAI_DEVICES), devices);
    assert_eq!(f.rows(super::super::super::DAI_DEVICE_CHANGES), changes);
    assert_eq!(f.accounts().len(), 2);
}

// ---- Retention, deletion and restore ----

#[test]
fn retention_expires_logons_evidence_and_unreferenced_accounts() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    f.propose_realm(CUSTOMER, "CORP");
    // NOON is 22:15 UTC.
    f.observed(A, &o4("10.0.0.1", "alice", O4::Accepted), NOON, NOON);
    f.observed(A, &o5("10.0.0.1", "CORP", "alice", true, KDC), NOON, NOON);
    f.create_account_of("", "pc01$", NOON);
    f.observed(A, &o5("10.0.0.1", "", "pc01$", true, KDC), NOON, NOON);
    f.observed(A, &o5("10.0.0.1", "CORP", "carol", true, KDC), NOON, NOON);
    let (carol, _) = f.account("CORP\\CAROL");
    // Carol's only referring row is an account evidence row, written later.
    for (key, _) in f.rows(super::super::super::DAI_LOGONS) {
        if decode_logon_key(&key).unwrap().1.account == carol {
            let db = f.db();
            db.delete_cf(db.cf_handle(super::super::super::DAI_LOGONS).unwrap(), key)
                .unwrap();
        }
    }
    let later = NOON + 10 * DAY;
    f.put(
        super::super::super::DAI_ACCOUNT_EVIDENCE,
        &super::super::account::account_evidence_key(
            CUSTOMER,
            (&site, ip("10.0.0.1")),
            later,
            carol,
            AccountEvidenceSource::Ntlm,
        ),
        &(),
    );
    assert_eq!(f.logons().len(), 3);
    assert_eq!(f.account_evidence().len(), 4);

    // Past 180 days after their last seen time the accounts are old, but
    // their logons, dated on NOON's date, still refer to them.
    f.retention(NOON + 180 * DAY + HOUR);
    assert_eq!(f.logons().len(), 3);
    assert_eq!(f.account_evidence().len(), 1);
    assert_eq!(f.accounts().len(), 4);

    // A day later the logons go, and with them every account but Carol's.
    f.retention(NOON + 181 * DAY);
    assert_eq!(f.logons(), []);
    assert_eq!(
        f.accounts().into_keys().collect::<Vec<_>>(),
        ["CORP\\CAROL"]
    );
    let names: Vec<(String, Uuid)> = f.name_index(super::super::super::DAI_ACCOUNT_NAMES);
    assert_eq!(names, [("CORP\\CAROL".to_string(), carol)]);
    let bare: Vec<(String, Vec<Uuid>)> = f.name_index(super::super::super::DAI_ACCOUNT_BARE_NAMES);
    assert_eq!(bare, [("CAROL".to_string(), vec![carol])]);

    f.retention(later + 180 * DAY + 1);
    for family in ACCOUNT_FAMILIES {
        assert_eq!(f.rows_of(family, CUSTOMER), [], "{family}");
    }
}

#[test]
fn a_bare_name_entry_keeps_the_accounts_left() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.propose_realm(CUSTOMER, "CORP");
    f.observed(A, &o5("10.0.0.1", "CORP", "alice", true, KDC), m(1), m(1));
    f.observed(A, &o4("10.0.0.1", "alice", O4::Accepted), m(1), m(1));
    let (kept, _) = f.account("ALICE@CORP.EXAMPLE");
    // A logon on a later date keeps the Kerberos account.
    f.observed(
        A,
        &o4("10.0.0.1", "alice", O4::Failed),
        m(1) + DAY,
        m(1) + DAY,
    );
    f.retention(m(1) + 181 * DAY);
    assert_eq!(
        f.accounts().into_keys().collect::<Vec<_>>(),
        ["ALICE@CORP.EXAMPLE"]
    );
    let bare: Vec<(String, Vec<Uuid>)> = f.name_index(super::super::super::DAI_ACCOUNT_BARE_NAMES);
    assert_eq!(bare, [("ALICE".to_string(), vec![kept])]);
}

#[test]
fn customer_deletion_erases_accounts_and_cap_counts() {
    let f = setup();
    f.store.ensure_default_site(OTHER).unwrap();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    for customer in [CUSTOMER, OTHER] {
        f.propose_realm(customer, "CORP");
    }
    for sensor in [A, D] {
        f.observed(sensor, &o4("10.0.0.1", "alice", O4::Accepted), m(1), m(1));
        f.observed(
            sensor,
            &o5("10.0.0.1", "CORP", "pc01$", true, KDC),
            m(1),
            m(1),
        );
    }
    f.put(
        super::super::super::DAI_COUNTERS,
        &server_counter_key(CUSTOMER, DaiCounterKind::AccountCapExceeded, 1, ip(KDC)),
        &1_u64,
    );
    let other_rows = |f: &Fixture| -> Vec<Vec<RawRow>> {
        ACCOUNT_FAMILIES
            .iter()
            .map(|family| f.rows_of(family, OTHER))
            .collect()
    };
    let before = other_rows(&f);
    for (family, rows) in ACCOUNT_FAMILIES.iter().zip(&before) {
        assert!(!rows.is_empty(), "{family}");
    }
    for family in ACCOUNT_FAMILIES {
        assert!(!f.rows_of(family, CUSTOMER).is_empty(), "{family}");
    }

    f.store
        .delete_dai_customer(CUSTOMER, &[A.to_string(), B.to_string()])
        .unwrap();
    for family in ACCOUNT_FAMILIES
        .into_iter()
        .chain([super::super::super::DAI_COUNTERS])
    {
        assert_eq!(f.rows_of(family, CUSTOMER), [], "{family}");
    }
    assert_eq!(other_rows(&f), before);
}

#[test]
fn backup_online_restore_keeps_account_rows() {
    let mut f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.propose_realm(CUSTOMER, "CORP");
    f.observed(A, &o4("10.0.0.1", "alice", O4::Accepted), m(1), m(1));
    f.observed(A, &o5("10.0.0.1", "CORP", "bob", true, KDC), m(2), m(2));
    let before = ACCOUNT_FAMILIES.map(|family| f.rows(family));
    for rows in &before {
        assert_ne!(rows.as_slice(), []);
    }
    Rc::get_mut(&mut f.store).unwrap().backup(true, 1).unwrap();
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert!(f.accounts().is_empty());
    let store = Rc::get_mut(&mut f.store).unwrap();
    store.restore_from_latest_backup().unwrap();
    assert_eq!(ACCOUNT_FAMILIES.map(|family| f.rows(family)), before);
}

#[test]
fn logon_keys_order_by_account_then_date() {
    let account = Uuid::from_u128(1);
    let earlier = logon_key(
        CUSTOMER,
        &key(account, "ip:10.0.0.1", "", LogonProtocol::Kerberos),
    );
    let later = logon_key(
        CUSTOMER,
        &LogonKey {
            date: date_of(NOON).unwrap() + 1,
            ..key(account, "", "", LogonProtocol::Kerberos)
        },
    );
    assert!(earlier < later);
    assert!(earlier.starts_with(&account_key_prefix(account)));
}

fn account_key_prefix(account: Uuid) -> Vec<u8> {
    super::super::account::account_key(CUSTOMER, account)
}

mod dc_tests;
mod host_account_tests;
mod name_tests;
mod netbios_tests;

mod public_reads;
