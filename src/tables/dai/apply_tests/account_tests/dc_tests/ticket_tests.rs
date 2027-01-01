//! Tests of what tickets do to accounts: their names, SIDs, counts, evidence and
//! the daily caps.

use super::super::super::super::netbios::set_netbios_replaced_hook;
use super::*;
use crate::{
    DaiAccountEvidenceSource, DaiNetbiosRealm, DaiNetworkSite, DaiResolveItem, DaiResolveOptions,
    DaiResolveWhen, DaiResolvedAccount,
};

const SERVICE: DaiHostTicket = DaiHostTicket::Service;

fn logon(name: &str, domain: Option<&str>, rid: Option<u32>, time: i64) -> DaiHostObservation {
    DaiHostObservation {
        endpoint: id(3),
        first_seen: time,
        last_seen: time,
        count: 1,
        body: DaiHostObservationBody::Logon {
            os: DaiHostOsFamily::Windows,
            way: DaiHostLogonWay::Network,
            phase: DaiHostLogonPhase::Start,
            account: HostAccountName {
                name: name.to_string(),
                domain: domain.map(str::to_string),
                sid: rid.map(sid),
            },
            session: None,
            linked_session: None,
            remote_ip: None,
            time: None,
        },
    }
}

impl Fixture {
    fn logon_of(&self, observation: DaiHostObservation, send_id: u64) {
        let slot = slot_floor(observation.first_seen).unwrap();
        let batch = batch(Kind::WindowsLogon, slot, send_id, vec![observation]);
        self.store
            .store_dai_host_observations(&batch, NOON)
            .unwrap();
        self.apply_dc_log(NOON);
    }

    fn map_corp_to(&self, realm: &str) {
        let revision = self.store.dai_netbios_realms(CUSTOMER).unwrap().revision;
        let entry = DaiNetbiosRealm {
            domain: "corp".to_string(),
            realm: realm.to_string(),
        };
        self.store
            .replace_dai_netbios_realms(CUSTOMER, revision, &[entry], NOON)
            .unwrap();
    }

    /// Returns the accounts resolve gives for `addr` at `time`.
    fn resolved_accounts(&self, addr: &str, time: i64) -> Vec<DaiResolvedAccount> {
        let item = DaiResolveItem {
            site: None,
            sensors: vec![A.to_string()],
            channels: Vec::new(),
            ip: ip(addr),
            when: DaiResolveWhen::At(time),
        };
        let options = DaiResolveOptions {
            with_accounts: true,
            ..DaiResolveOptions::default()
        };
        let answers = self.store.dai_resolve(CUSTOMER, &[item], options, time);
        let mut answers = answers.unwrap();
        answers.remove(0).unwrap().accounts.unwrap()
    }
}

// ---- Names ----

#[test]
fn a_ticket_names_its_account_by_the_first_rule() {
    let corp = Some("CORP");
    let realm = Some("corp.example.com");
    for (name, domain, rid, kind, known, account) in [
        // A known domain, whatever the record says of it.
        (
            "Alice",
            corp,
            Some(1104),
            TGT,
            true,
            Some("ALICE@CORP.EXAMPLE.COM"),
        ),
        (
            "alice",
            None,
            Some(1104),
            TGT,
            true,
            Some("ALICE@CORP.EXAMPLE.COM"),
        ),
        (
            "alice@x.org",
            realm,
            Some(1104),
            SERVICE,
            true,
            Some("ALICE@CORP.EXAMPLE.COM"),
        ),
        (
            "other\\alice",
            corp,
            Some(1104),
            TGT,
            true,
            Some("ALICE@CORP.EXAMPLE.COM"),
        ),
        ("", corp, Some(1104), TGT, true, None),
        // Without a SID, or one of no known domain, the domain decides.
        ("alice", corp, None, TGT, true, Some("CORP\\ALICE")),
        ("alice", corp, Some(1104), TGT, false, Some("CORP\\ALICE")),
        (
            "alice",
            realm,
            None,
            TGT,
            false,
            Some("ALICE@CORP.EXAMPLE.COM"),
        ),
        ("alice", corp, None, SERVICE, false, Some("ALICE@CORP")),
        (
            "alice@corp.example.com",
            realm,
            None,
            SERVICE,
            false,
            Some("ALICE@CORP.EXAMPLE.COM"),
        ),
        ("alice@a.b", corp, None, TGT, false, Some("ALICE@A.B")),
        ("other\\alice", corp, None, TGT, false, Some("OTHER\\ALICE")),
        ("alice", None, None, TGT, false, Some("ALICE")),
        ("alice", Some("-"), None, TGT, false, Some("ALICE")),
        ("alice", Some("-"), None, SERVICE, false, Some("ALICE")),
        ("@", corp, None, TGT, false, None),
    ] {
        let f = directory();
        if known {
            f.controller(DC, DNS, NOON);
        } else {
            f.put_os(DC, CONTROLLER, Some(DNS), NOON);
        }
        f.ticket(&Tk {
            name,
            domain,
            rid,
            kind,
            ..ALICE
        });
        let names = f.account_list();
        assert_eq!(
            names.first().map(String::as_str),
            account,
            "{name:?} {domain:?} {rid:?} {kind:?} {known}"
        );
        assert_eq!(names.len(), usize::from(account.is_some()));
    }
}

#[test]
fn a_ticket_never_names_a_local_account() {
    // The host name of the endpoint is `corp`.
    let f = directory();
    f.host_state(false);
    f.ticket(&ALICE);
    let (_, row) = f.account("CORP\\ALICE");
    assert_eq!(row.scope, AccountScope::Domain);
}

#[test]
fn a_mapped_netbios_domain_applies_unless_the_domain_is_known() {
    let f = directory();
    f.put_os(DC, CONTROLLER, Some(DNS), NOON);
    f.map_corp_to("mapped.example");
    f.ticket(&ALICE);
    assert_eq!(f.account_list(), ["ALICE@MAPPED.EXAMPLE"]);
    f.groups(DC, &[&sid(512)], NOON, false);
    f.ticket(&ALICE.at(m(5)));
    assert_eq!(
        f.account_list(),
        ["ALICE@CORP.EXAMPLE.COM", "ALICE@MAPPED.EXAMPLE"]
    );
}

#[test]
fn tickets_and_a_windows_logon_of_a_user_are_one_account() {
    let f = domain();
    f.ticket(&ALICE);
    f.ticket(&Tk {
        name: "alice@CORP.EXAMPLE.COM",
        domain: Some("CORP.EXAMPLE.COM"),
        kind: SERVICE,
        ..ALICE.at(m(1))
    });
    f.logon_of(logon("Alice", Some("CORP"), Some(1104), m(2)), 1);
    let (_, row) = f.account("ALICE@CORP.EXAMPLE.COM");
    assert_eq!(f.account_list().len(), 1);
    assert_eq!((row.first_seen, row.last_seen), (NOON, m(2)));
    assert_eq!(row.forms, ["alice", "alice@CORP.EXAMPLE.COM", "Alice"]);
}

#[test]
fn a_windows_logon_with_a_known_sid_is_of_the_domain_whatever_it_says() {
    // `corp` is the host name of the endpoint, and no domain is a local account.
    for said in [Some("CORP"), None, Some("AzureAD"), Some("other")] {
        let f = domain();
        f.logon_of(logon("alice", said, Some(1104), NOON), 1);
        assert_eq!(f.account_list(), ["ALICE@CORP.EXAMPLE.COM"], "{said:?}");
        // One of a machine's own SID stays local.
        let mut local = logon("alice", Some("CORP"), None, m(1));
        if let DaiHostObservationBody::Logon { account, .. } = &mut local.body {
            account.sid = Some("S-1-5-21-8-8-8-1001".to_string());
        }
        f.logon_of(local, 2);
        assert_eq!(f.account_list(), ["ALICE", "ALICE@CORP.EXAMPLE.COM"]);
    }
}

#[test]
fn a_linux_logon_with_a_known_sid_is_of_the_domain() {
    for (rid, account) in [(Some(1104), "ALICE@CORP.EXAMPLE.COM"), (None, "ALICE")] {
        let f = domain();
        let mut observation = logon("alice", None, rid, NOON);
        if let DaiHostObservationBody::Logon {
            os, way, session, ..
        } = &mut observation.body
        {
            *os = DaiHostOsFamily::Linux;
            *way = DaiHostLogonWay::Ssh;
            *session = Some(DaiHostSession::Linux {
                boot_id: id(70),
                pid: 7,
            });
        }
        let sent = batch(Kind::LinuxLogon, NOON, 1, vec![observation]);
        assert_eq!(f.store.store_dai_host_observations(&sent, NOON).unwrap(), 0);
        f.apply_dc_log(NOON);
        assert_eq!(f.account_list(), [account], "{rid:?}");
    }
}

// ---- Logon counts ----

#[test]
fn a_ticket_counts_its_logons_from_the_client_on_the_device_of_the_controller() {
    let f = domain();
    let dc = f.host_on(DC, 1, "10.0.0.250", NOON);
    let long = Lease {
        secs: Some(86_400),
        ..Lease::ack(NOON, "10.0.0.1", 2)
    };
    f.applied(A, &long);
    let client = f.owner(2);
    let ticket = Tk {
        count: 3,
        last: m(2),
        ..ALICE
    };
    // Two sends of one observation are two.
    f.ticket(&ticket);
    f.ticket(&ticket);
    f.ticket(&Tk {
        kind: SERVICE,
        client: "10.0.0.77",
        ..ALICE
    });
    f.ticket(&Tk {
        client: "192.0.2.1",
        ..ALICE
    });
    let alice = "ALICE@CORP.EXAMPLE.COM".to_string();
    let target = format!("dev:{dc}");
    let mut expected = [
        (format!("dev:{client}"), 6),
        ("ip:10.0.0.77".to_string(), 1),
        ("ip:192.0.2.1".to_string(), 1),
    ]
    .map(|(source, logons)| (alice.clone(), source, target.clone(), logons));
    expected.sort_unstable();
    let mut counts = f.ticket_counts();
    counts.sort_unstable();
    assert_eq!(counts, expected);
    // No use of a device is recorded.
    assert_eq!(
        f.count(super::super::super::super::super::DAI_ACCOUNT_DEVICES),
        0
    );
}

#[test]
fn a_binding_that_changes_within_the_observation_gives_no_device() {
    let f = domain();
    f.host_on(DC, 1, "10.0.0.250", NOON);
    f.applied(A, &Lease::ack(m(-5), "10.0.0.1", 2));
    f.applied(A, &Lease::ack(m(1), "10.0.0.1", 3));
    f.ticket(&Tk {
        last: m(2),
        ..ALICE
    });
    assert_eq!(f.ticket_counts()[0].1, "ip:10.0.0.1");
}

#[test]
fn a_controller_without_a_device_counts_as_left_out_until_it_has_one() {
    let f = domain();
    f.ticket(&Tk { count: 4, ..ALICE });
    let left = |f: &Fixture| {
        let status = f.store.dai_host_collection_status(CUSTOMER, NOON).unwrap();
        status
            .logons_without_device
            .iter()
            .map(|c| c.count)
            .sum::<u64>()
    };
    assert_eq!((f.ticket_counts().len(), left(&f)), (0, 4));
    assert_eq!(f.account_evidence().len(), 1);
    f.host_on(DC, 1, "10.0.0.250", m(1));
    f.ticket(&ALICE.at(m(5)));
    assert_eq!((f.ticket_counts().len(), left(&f)), (1, 4));
}

#[test]
fn a_client_whose_site_is_unknown_counts_and_leads_to_nothing_else() {
    let f = domain();
    let dc = f.host_on(DC, 1, "10.0.0.250", NOON);
    let other = f
        .dai()
        .create_site(CUSTOMER, "branch", &[B.to_string()], &[], &(NOON - HOUR))
        .unwrap();
    let machine = Tk {
        name: "PC1$",
        rid: Some(1200),
        ..ALICE
    };
    f.tickets_at(&[ALICE, machine], NOON);
    assert_eq!(
        f.ticket_counts()
            .into_iter()
            .map(|(name, source, target, logons)| {
                assert_eq!((source.as_str(), logons), ("ip:10.0.0.1", 1));
                assert_eq!(target, format!("dev:{dc}"));
                name
            })
            .collect::<BTreeSet<_>>()
            .len(),
        2
    );
    assert_eq!(f.account_evidence(), []);
    assert_eq!(f.count(DAI_HOST_EVIDENCE), 0);
    let status = f.store.dai_host_collection_status(CUSTOMER, NOON).unwrap();
    assert_eq!(status.unknown_site_record_networks.len(), 1);

    // With a row of the table it has a site, and a scoped subject.
    let row = DaiNetworkSite {
        network: "10.0.0.0/24".parse().unwrap(),
        server: Some(id(DC)),
        site: other.clone(),
    };
    f.store
        .replace_dai_network_sites(CUSTOMER, 0, &[row])
        .unwrap();
    f.ticket(&ALICE.at(m(5)));
    let evidence = f.account_evidence();
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0].0.0, other);
    let scoped = format!("ip:{other}/10.0.0.1");
    assert!(
        f.ticket_counts()
            .iter()
            .any(|(_, source, ..)| *source == scoped)
    );
}

// ---- Account evidence ----

#[test]
fn a_ticket_of_a_user_is_evidence_of_the_account_at_the_address() {
    let f = domain();
    let machine = Tk {
        name: "PC1$",
        ..ALICE
    };
    f.tickets_at(
        &[
            Tk {
                last: m(2),
                ..ALICE
            },
            machine,
        ],
        m(2),
    );
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let (alice, _) = f.account("ALICE@CORP.EXAMPLE.COM");
    assert_eq!(
        f.account_evidence(),
        [(
            (site, ip("10.0.0.1"), m(2), alice),
            AccountEvidenceSource::DcKerberos
        )]
    );
    let sources = |time| -> Vec<Vec<DaiAccountEvidenceSource>> {
        f.resolved_accounts("10.0.0.1", time)
            .into_iter()
            .map(|row| {
                assert_eq!(row.account, alice);
                row.evidence_sources
            })
            .collect()
    };
    // No sensor saw it. Both ends of the 10 hours are included.
    let none: Vec<Vec<DaiAccountEvidenceSource>> = Vec::new();
    assert_eq!(sources(m(2)), [[DaiAccountEvidenceSource::DcKerberos]]);
    assert_eq!(sources(m(2) - 1), none);
    assert_eq!(
        sources(m(2) + 10 * HOUR),
        [[DaiAccountEvidenceSource::DcKerberos]]
    );
    assert_eq!(sources(m(2) + 10 * HOUR + 1), none);
}

#[test]
fn a_sensor_and_a_controller_at_one_time_are_two_sources() {
    let f = domain();
    let o4 = krb("10.0.0.1", "corp.example.com", "alice", 11, 0);
    f.observed(A, &o4, NOON, NOON);
    f.ticket(&ALICE);
    assert_eq!(f.account_evidence().len(), 2);
    let accounts = f.resolved_accounts("10.0.0.1", NOON);
    assert_eq!(accounts.len(), 1);
    assert_eq!(
        accounts[0].evidence_sources,
        [
            DaiAccountEvidenceSource::Kerberos,
            DaiAccountEvidenceSource::DcKerberos
        ]
    );
    // Retention goes by the time of each.
    f.retention(NOON + 180 * DAY);
    assert_eq!(f.account_evidence().len(), 2);
    f.retention(NOON + 180 * DAY + 1);
    assert_eq!(f.account_evidence().len(), 0);
}

#[test]
fn the_sources_of_the_last_account_listed_are_all_given() {
    let f = domain();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let names = [
        "u01", "u02", "u03", "u04", "u05", "u06", "u07", "u08", "u09", "u10", "u11", "u12", "u13",
        "u14", "u15", "u16", "u17",
    ];
    for (nth, name) in (0..).zip(names) {
        f.ticket(&Tk {
            name,
            rid: None,
            ..ALICE.at(NOON - nth * NS)
        });
        let (account, _) = f.account(&format!("CORP\\{}", name.to_uppercase()));
        let key = super::super::super::super::account::account_evidence_key(
            CUSTOMER,
            (&site, ip("10.0.0.1")),
            NOON - nth * NS,
            account,
            AccountEvidenceSource::Ntlm,
        );
        f.put(
            super::super::super::super::super::DAI_ACCOUNT_EVIDENCE,
            &key,
            &(),
        );
    }
    let accounts = f.resolved_accounts("10.0.0.1", NOON);
    assert_eq!(accounts.len(), 16);
    for account in accounts {
        assert_eq!(account.evidence_sources.len(), 2, "{}", account.name);
    }
}

// ---- SIDs ----

#[test]
fn the_sid_of_an_account_follows_its_latest_name() {
    let f = domain();
    let seen =
        |name: &str, time| BTreeMap::from([("1104".to_string(), (format!("{name}@{DNS}"), time))]);
    f.ticket(&ALICE);
    assert_eq!(f.sids(), seen("ALICE", NOON));
    // The time moves once a day.
    f.ticket(&ALICE.at(NOON + DAY - 1));
    assert_eq!(f.sids(), seen("ALICE", NOON));
    f.ticket(&ALICE.at(NOON + DAY));
    assert_eq!(f.sids(), seen("ALICE", NOON + DAY));
    // Another name replaces it at once, unless it is older, and nothing is merged.
    let renamed = Tk {
        name: "alicia",
        ..ALICE.at(NOON + DAY - 1)
    };
    f.ticket(&renamed);
    assert_eq!(f.sids(), seen("ALICE", NOON + DAY));
    f.ticket(&renamed.at(NOON + DAY + 1));
    assert_eq!(f.sids(), seen("ALICIA", NOON + DAY + 1));
    f.ticket(&ALICE.at(NOON + DAY));
    assert_eq!(f.sids(), seen("ALICIA", NOON + DAY + 1));
    assert_eq!(f.account_list().len(), 2);
}

#[test]
fn only_a_ticket_granting_ticket_of_a_confirmed_controller_with_a_sid_names_one() {
    let f = domain();
    for ticket in [
        Tk {
            kind: SERVICE,
            ..ALICE
        },
        Tk { rid: None, ..ALICE },
        Tk {
            endpoint: DC2,
            ..ALICE
        },
    ] {
        f.ticket(&ticket);
        assert_eq!(f.sids(), BTreeMap::new(), "{ticket:?}");
    }
    // An empty text is no SID.
    let mut empty = Tk { rid: None, ..ALICE }.observation();
    if let DaiHostObservationBody::DcKerberos { account, .. } = &mut empty.body {
        account.sid = Some(String::new());
    }
    let sent = batch(Kind::DcLog, NOON, 1, vec![empty]);
    f.store.store_dai_host_observations(&sent, NOON).unwrap();
    f.apply_dc_log(NOON);
    assert_eq!(f.records_in(State::Unapplied), 0);
    assert_eq!(f.sids(), BTreeMap::new());
    f.logon_of(logon("alice", Some("CORP"), Some(1104), NOON), 1);
    assert_eq!(f.sids(), BTreeMap::new());
    f.host_state(false);
    f.ticket(&ALICE);
    assert_eq!(f.sids(), BTreeMap::new());
    f.host_state(true);
    // Whether or not it was pre-authenticated, and also of a machine.
    let machine = Tk {
        name: "PC1$",
        rid: Some(1200),
        ..ALICE
    };
    let kind = DaiHostTicket::Tgt { preauth_type: None };
    f.tickets_at(&[Tk { kind, ..ALICE }, machine], NOON);
    assert_eq!(f.sids().len(), 2);
}

#[test]
fn the_sids_of_a_merged_account_move_to_the_survivor() {
    let f = directory();
    f.put_os(DC, CONTROLLER, Some(DNS), NOON);
    f.ticket(&ALICE);
    let o4 = krb("10.0.0.1", "corp.example.com", "alice", 11, 0);
    f.observed(A, &o4, NOON, NOON);
    f.ticket(&Tk {
        domain: Some("corp.example.com"),
        rid: None,
        ..ALICE
    });
    assert_eq!(f.account_evidence().len(), 3);
    // An application of the account that is merged away races the merge.
    set_netbios_replaced_hook(Box::new(|db| {
        let dai = open_dai(db);
        send_in(
            &dai,
            &[Tk {
                rid: Some(1105),
                ..ALICE.at(m(5))
            }],
            9,
            m(5),
        );
        dai.apply_host_observations(CUSTOMER, 500, m(5)).unwrap();
    }));
    f.map_corp_to("corp.example.com");
    let alice = "ALICE@CORP.EXAMPLE.COM".to_string();
    assert_eq!(f.account_list(), std::slice::from_ref(&alice));
    assert_eq!(
        f.sids(),
        BTreeMap::from([
            ("1104".to_string(), (alice.clone(), NOON)),
            ("1105".to_string(), (alice, m(5))),
        ])
    );
    // The two rows of one source at one time are one, and that of the sensor stays.
    let sources: Vec<_> = f
        .account_evidence()
        .into_iter()
        .map(|((_, _, time, _), source)| (time, source))
        .collect();
    assert_eq!(
        sources,
        [
            (NOON, AccountEvidenceSource::Kerberos),
            (NOON, AccountEvidenceSource::DcKerberos),
            (m(5), AccountEvidenceSource::DcKerberos),
        ]
    );
}

#[test]
fn an_expired_account_leaves_no_sid() {
    let f = domain();
    f.ticket(&ALICE);
    // The SID was last seen later than the account, as no application leaves it.
    let bob = Tk {
        name: "bob",
        rid: Some(1105),
        ..ALICE
    };
    f.ticket(&bob);
    let account = f.account("ALICE@CORP.EXAMPLE.COM").0;
    let row = AccountSid {
        account,
        seen: NOON + 100 * DAY,
    };
    let key = super::super::super::super::account::name_key(CUSTOMER, &sid(1104));
    f.put(DAI_ACCOUNT_SIDS, &key, &row);
    // Bob is seen again while the accounts expire.
    let late = NOON + 181 * DAY + 13 * HOUR;
    super::super::super::super::account::set_accounts_scanned_hook(Box::new(move |db| {
        let dai = open_dai(db);
        dai.write(|txn| {
            let account = dai
                .account_named(txn, CUSTOMER, "BOB@CORP.EXAMPLE.COM")?
                .unwrap();
            dai.widen_account(txn, CUSTOMER, account, "bob", late, late)?;
            let mut edits = AccountEdits::new(CUSTOMER, late, ChangeOrigin::Observation);
            dai.see_account_sid(txn, CUSTOMER, &sid(1105), account, late, &mut edits)?;
            edits.finish(&dai, txn)
        })
        .unwrap();
    }));
    f.retention(late);
    assert_eq!(f.account_list(), ["BOB@CORP.EXAMPLE.COM"]);
    assert_eq!(f.sids().into_keys().collect::<Vec<_>>(), ["1105"]);
}

// ---- Daily caps ----

impl Fixture {
    /// Sets the number of accounts endpoint `n` created at the date of `now`.
    fn created(&self, n: u128, now: i64, count: u64) {
        let date = date_of(now).unwrap();
        let key = endpoint_counter_key(CUSTOMER, DaiCounterKind::HostAccountsCreated, date, id(n));
        self.put(
            super::super::super::super::super::DAI_COUNTERS,
            &key,
            &count,
        );
    }

    fn server_created(&self, now: i64, count: u64) {
        let date = date_of(now).unwrap();
        let key = server_counter_key(CUSTOMER, DaiCounterKind::AccountsCreated, date, ip(KDC));
        self.put(
            super::super::super::super::super::DAI_COUNTERS,
            &key,
            &count,
        );
    }

    fn refusals_at(&self, now: i64) -> u64 {
        let status = self
            .store
            .dai_host_collection_status(CUSTOMER, now)
            .unwrap();
        status.account_cap_exceeded.iter().map(|c| c.count).sum()
    }
}

const BOB: Tk = Tk {
    name: "bob",
    rid: Some(1105),
    ..ALICE
};

#[test]
fn a_confirmed_controller_creates_ten_thousand_accounts_a_day() {
    for (host_state, cap) in [(true, DC_ACCOUNT_CAP), (false, ACCOUNT_CAP)] {
        let f = domain();
        f.host_state(host_state);
        f.created(DC, CAPPED, cap - 1);
        f.tickets_at(&[ALICE], CAPPED);
        f.tickets_at(&[BOB], CAPPED);
        assert_eq!(f.account_list(), ["ALICE@CORP.EXAMPLE.COM"], "{host_state}");
        assert_eq!(f.refusals_at(CAPPED), 1);
        // The refused one has no SID, and an account that exists is still found.
        assert_eq!(f.sids().len(), usize::from(host_state));
        f.tickets_at(&[ALICE.at(m(5))], CAPPED);
        assert_eq!(f.account("ALICE@CORP.EXAMPLE.COM").1.last_seen, m(5));
    }
    // Before the 7 days are over nothing is counted.
    let f = domain();
    f.created(DC, CAPPED - 1, DC_ACCOUNT_CAP);
    f.tickets_at(&[ALICE], CAPPED - 1);
    assert_eq!((f.account_list().len(), f.refusals_at(CAPPED - 1)), (1, 0));
}

#[test]
fn the_cap_of_a_controller_is_of_its_observations_of_every_kind() {
    let f = domain();
    f.created(DC, CAPPED, ACCOUNT_CAP);
    let mut observation = logon("carol", Some("CORP"), Some(1106), NOON);
    observation.endpoint = id(DC);
    let batch = batch(Kind::WindowsLogon, NOON, 1, vec![observation]);
    f.store.store_dai_host_observations(&batch, NOON).unwrap();
    f.apply_dc_log(CAPPED);
    assert_eq!(f.account_list(), ["CAROL@CORP.EXAMPLE.COM"]);
    f.created(DC, CAPPED, DC_ACCOUNT_CAP - 1);
    f.tickets_at(&[ALICE], CAPPED);
    f.tickets_at(&[BOB], CAPPED);
    assert_eq!(f.account_list().len(), 2);
}

#[test]
fn a_responding_server_gets_the_cap_of_a_controller_while_bound_to_one() {
    #[derive(Clone, Copy, Debug)]
    enum Bound {
        Controller,
        Denied,
        Member,
        Other,
        None,
    }
    for (bound, higher) in [
        (Bound::Controller, true),
        (Bound::Denied, false),
        (Bound::Member, false),
        (Bound::Other, false),
        (Bound::None, false),
    ] {
        for (o4, name) in [(true, "ALICE@CORP.EXAMPLE"), (false, "CORP\\ALICE")] {
            let f = directory();
            f.propose_realm(CUSTOMER, "CORP");
            let role = match bound {
                Bound::Member => Some("member_server"),
                _ => CONTROLLER,
            };
            f.put_os(DC, role, Some(DNS), NOON);
            match bound {
                Bound::None => {}
                Bound::Other => {
                    f.host_on(DC2, 1, KDC, NOON);
                }
                _ => {
                    f.host_on(DC, 1, KDC, NOON);
                }
            }
            if matches!(bound, Bound::Denied) {
                f.deny(DC, true);
            }
            let body = if o4 {
                super::super::o4("10.0.0.1", "alice", O4::Accepted)
            } else {
                o5("10.0.0.1", "corp", "alice", true, KDC)
            };
            f.server_created(CAPPED, ACCOUNT_CAP);
            f.enqueue(A, &body, m(5), m(5));
            f.apply_at(A, m(5), CAPPED);
            let names = if higher { vec![name] } else { Vec::new() };
            assert_eq!(f.account_list(), names, "{bound:?} {o4}");
        }
    }
    // Its own limit.
    let f = directory();
    f.propose_realm(CUSTOMER, "CORP");
    f.put_os(DC, CONTROLLER, Some(DNS), NOON);
    f.host_on(DC, 1, KDC, NOON);
    f.server_created(CAPPED, DC_ACCOUNT_CAP - 1);
    for (minute, user) in [(5, "alice"), (10, "bob")] {
        f.enqueue(
            A,
            &o5("10.0.0.1", "corp", user, true, KDC),
            m(minute),
            m(minute),
        );
        f.apply_at(A, m(minute), CAPPED);
    }
    assert_eq!(f.account_list(), ["CORP\\ALICE"]);
}
