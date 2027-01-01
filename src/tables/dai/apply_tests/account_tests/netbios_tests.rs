//! Tests of `NetBIOS` domain learning, the `NetBIOS` realm table, the renames
//! and merges of accounts a mapping makes, account aliases, and their
//! retention, deletion and restore.

use review_protocol::types::DaiAcctStatus;

use super::super::super::account::set_accounts_scanned_hook;
use super::super::super::netbios::{
    AccountAliasRow, PendingKind, PendingLogon, decode_pending_key, set_netbios_replaced_hook,
};
use super::super::radius_tests::radius;
use super::*;
use crate::{DaiNetbiosLearned, DaiNetbiosRealm, DaiNetbiosRealms};

/// The realm the Kerberos logons of these tests name.
const LOCAL: &str = "CORP.LOCAL";
/// The address of the bound client of these tests.
const CLIENT: &str = "10.0.0.1";
/// A pending `NetBIOS` row as a test compares it: its slot start, its kind
/// and the (name, user) of each of its logons.
type Pended = (i64, PendingKind, Vec<(String, String)>);

/// The `NetBIOS` families.
const NETBIOS_FAMILIES: [&str; 3] = [
    super::super::super::super::DAI_NETBIOS_PENDING,
    super::super::super::super::DAI_NETBIOS_REALMS,
    super::super::super::super::DAI_ACCOUNT_ALIASES,
];

/// Returns an O4 of `cname` in `realm` from `client` to [`KDC`], accepted
/// or not.
fn krb_in(client: &str, realm: &str, cname: &str, accepted: bool) -> DaiObservationBody {
    DaiObservationBody::Kerberos {
        client_ip: ip(client),
        realm: realm.to_string(),
        cname: vec![cname.to_string()],
        sname: vec!["krbtgt".to_string()],
        msg_type: if accepted { 11 } else { 30 },
        accepted,
        preauth: 0,
        error_code: (!accepted).then_some(24),
        server_ip: ip(KDC),
    }
}

/// Returns an accepted O4 of `cname` in [`LOCAL`] from [`CLIENT`].
fn krb_local(cname: &str) -> DaiObservationBody {
    krb_in(CLIENT, &LOCAL.to_ascii_lowercase(), cname, true)
}

/// Returns a successful O5 of `user` in `CORP` from [`CLIENT`].
fn ntlm_corp(user: &str) -> DaiObservationBody {
    o5(CLIENT, "CORP", user, true, KDC)
}

/// Returns the start at `time` of a RADIUS session of `name`, at an address of its
/// own.
fn radius_of(name: &str, time: i64) -> DaiObservationBody {
    let mut body = radius(time, DaiAcctStatus::Start, Some("10.0.0.19"));
    if let DaiObservationBody::RadiusSession { user, .. } = &mut body {
        *user = name.to_string();
    }
    body
}

/// Returns an ACK of MAC `n` for `addr` at `time` with a day-long lease,
/// so its binding covers every observation of these tests.
fn day_ack(time: i64, addr: &'static str, n: u8) -> Lease {
    Lease {
        secs: Some(86_400),
        ..Lease::ack(time, addr, n)
    }
}

fn mapping(domain: &str, realm: &str) -> DaiNetbiosRealm {
    DaiNetbiosRealm {
        domain: domain.to_string(),
        realm: realm.to_string(),
    }
}

impl Fixture {
    /// Returns [`CUSTOMER`]'s `NetBIOS` realm table.
    fn netbios(&self) -> DaiNetbiosRealms {
        self.store.dai_netbios_realms(CUSTOMER).unwrap()
    }

    /// Returns the learned (domain, realm, users, proposed) of
    /// [`CUSTOMER`].
    fn learned(&self) -> Vec<(String, String, u32, bool)> {
        self.netbios()
            .learned
            .into_iter()
            .map(|learned| {
                (
                    learned.domain,
                    learned.realm,
                    learned.users,
                    learned.proposed,
                )
            })
            .collect()
    }

    /// Returns [`CUSTOMER`]'s pending `NetBIOS` logons: slot start, kind and
    /// (name, user) of each.
    fn pending_logons(&self) -> Vec<Pended> {
        self.rows_of(super::super::super::super::DAI_NETBIOS_PENDING, CUSTOMER)
            .into_iter()
            .map(|(key, value)| {
                let (slot, kind) = decode_pending_key(&key).unwrap();
                let logons: Vec<PendingLogon> =
                    super::super::super::super::deserialize(&value).unwrap();
                (
                    slot,
                    kind,
                    logons
                        .into_iter()
                        .map(|logon| (logon.name, logon.user))
                        .collect(),
                )
            })
            .collect()
    }

    /// Returns [`CUSTOMER`]'s account aliases: old id and row.
    fn account_aliases(&self) -> Vec<(Uuid, AccountAliasRow)> {
        self.rows_of(super::super::super::super::DAI_ACCOUNT_ALIASES, CUSTOMER)
            .into_iter()
            .map(|(key, value)| {
                (
                    decode_account_key(&key).unwrap().1,
                    super::super::super::super::deserialize(&value).unwrap(),
                )
            })
            .collect()
    }

    /// Replaces [`CUSTOMER`]'s `NetBIOS` realm table with `entries` at the
    /// time `now`, given its current revision.
    fn map(&self, entries: &[DaiNetbiosRealm], now: i64) {
        let revision = self.netbios().revision;
        self.store
            .replace_dai_netbios_realms(CUSTOMER, revision, entries, now)
            .unwrap();
    }

    /// Returns the bare-name index of [`CUSTOMER`].
    fn bare_names(&self) -> Vec<(String, Vec<Uuid>)> {
        self.name_index(super::super::super::super::DAI_ACCOUNT_BARE_NAMES)
    }

    /// Returns the canonical name index of [`CUSTOMER`].
    fn names(&self) -> Vec<(String, Uuid)> {
        self.name_index(super::super::super::super::DAI_ACCOUNT_NAMES)
    }

    /// Writes the account row `row` of `account`, as stored.
    fn put_account(&self, account: Uuid, row: &AccountRow) {
        self.put(
            super::super::super::super::DAI_ACCOUNTS,
            &super::super::super::account::account_key(CUSTOMER, account),
            row,
        );
    }
}

/// Binds MAC 1 to [`CLIENT`] at [`NOON`] for a day, with the default site.
fn bound() -> Fixture {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &day_ack(NOON, CLIENT, 1));
    f
}

// ---- Learning ----

#[test]
fn logons_of_one_binding_pair_within_10_minutes() {
    let f = bound();
    f.observed(A, &ntlm_corp("alice"), m(1), m(1));
    f.observed(A, &krb_local("alice"), m(11), m(11));
    let learned = f.netbios().learned;
    assert_eq!(
        learned,
        [DaiNetbiosLearned {
            domain: "CORP".to_string(),
            realm: LOCAL.to_string(),
            users: 1,
            proposed: false,
            first_seen: NOON,
            last_seen: m(10),
        }]
    );
    drop(f);

    // 15 minutes apart: nothing.
    let f = bound();
    f.observed(A, &ntlm_corp("alice"), m(1), m(1));
    f.observed(A, &krb_local("alice"), m(16), m(16));
    assert_eq!(f.learned(), []);
    // The two pending logons are there all the same.
    assert_eq!(f.pending_logons().len(), 2);
    drop(f);

    // Another user: nothing.
    let f = bound();
    f.observed(A, &ntlm_corp("alice"), m(1), m(1));
    f.observed(A, &krb_local("bob"), m(1), m(1));
    assert_eq!(f.learned(), []);
}

#[test]
fn logons_of_two_bindings_or_devices_do_not_pair() {
    // One device, two bindings: a release and a new ACK in between.
    let f = bound();
    f.observed(A, &ntlm_corp("alice"), m(1), m(1));
    f.applied(A, &Lease::release(m(5), CLIENT, 1));
    f.applied(A, &day_ack(m(6), CLIENT, 1));
    f.observed(A, &krb_local("alice"), m(7), m(7));
    assert_eq!(f.spans(CLIENT).len(), 2);
    assert_eq!(f.learned(), []);
    drop(f);

    // Two devices.
    let f = bound();
    f.observed(A, &ntlm_corp("alice"), m(1), m(1));
    f.applied(A, &day_ack(m(6), CLIENT, 2));
    f.observed(A, &krb_local("alice"), m(7), m(7));
    assert_ne!(f.owner(1), f.owner(2));
    assert_eq!(f.learned(), []);
}

#[test]
fn logons_pair_whichever_comes_first_and_in_one_slot() {
    let f = bound();
    // Kerberos first, then NTLM in an earlier slot.
    f.observed(A, &krb_local("alice"), m(6), m(6));
    f.observed(A, &ntlm_corp("alice"), m(1), m(1));
    // Both in one application.
    f.enqueue(A, &ntlm_corp("bob"), m(2), m(2));
    f.enqueue(A, &krb_local("bob"), m(3), m(3));
    f.apply(A, NOON);
    assert_eq!(
        f.learned(),
        [("CORP".to_string(), LOCAL.to_string(), 2, true)]
    );
}

#[test]
fn only_authenticated_domain_and_realm_names_with_a_binding_are_pending() {
    let f = bound();
    for body in [
        o5(CLIENT, "CORP", "alice", false, KDC),
        krb_in(CLIENT, "corp.local", "alice", false),
        // No domain: `ALICE`.
        o5(CLIENT, "", "alice", true, KDC),
        // `ALICE@CORP.LOCAL` from NTLM.
        o5(CLIENT, "CORP", "alice@corp.local", true, KDC),
        // No realm: `ALICE`.
        krb_in(CLIENT, "", "alice", true),
        // `CORP\ALICE` from Kerberos.
        krb_in(CLIENT, "corp.local", "corp\\alice", true),
        // A DN.
        o5(CLIENT, "CORP", "cn=alice,dc=corp", true, KDC),
        // No binding covers it.
        o5("10.0.0.9", "CORP", "alice", true, KDC),
        krb_in("10.0.0.9", "corp.local", "alice", true),
    ] {
        f.observed(A, &body, m(1), m(1));
    }
    assert_eq!(f.pending_logons(), []);

    f.observed(A, &o5(CLIENT, "", "CORP\\alice", true, KDC), m(1), m(1));
    f.observed(
        A,
        &o5(CLIENT, "", "CORP\\alice@corp.local", true, KDC),
        m(1),
        m(1),
    );
    f.observed(A, &krb_in(CLIENT, "", "alice@CORP.LOCAL", true), m(1), m(1));
    let pair = |name: &str, user: &str| (name.to_string(), user.to_string());
    assert_eq!(
        f.pending_logons(),
        [
            (
                NOON,
                PendingKind::Ntlm,
                vec![pair("CORP", "ALICE"), pair("CORP", "ALICE@CORP.LOCAL")]
            ),
            (NOON, PendingKind::Kerberos, vec![pair(LOCAL, "ALICE")]),
        ]
    );
    // The NTLM `ALICE` and the Kerberos `ALICE` pair.
    assert_eq!(
        f.learned(),
        [("CORP".to_string(), LOCAL.to_string(), 1, false)]
    );
}

#[test]
fn late_evidence_learns_nothing_and_pending_logons_expire() {
    let f = bound();
    f.enqueue(A, &ntlm_corp("alice"), m(1), m(1));
    f.enqueue(A, &ntlm_corp("bob"), m(2), m(2));
    f.apply_at(A, NOON, NOON + 59 * MINUTE);
    // An hour after its slot start, alice's Kerberos logon pairs by slot
    // start, 5 minutes away.
    f.enqueue(A, &krb_local("alice"), m(6), m(6));
    f.apply_at(A, m(5), m(5) + HOUR);
    assert_eq!(
        f.learned(),
        [("CORP".to_string(), LOCAL.to_string(), 1, false)]
    );
    // More than an hour late, bob's records nothing and pairs with nothing.
    let before = f.pending_logons();
    f.enqueue(A, &krb_local("bob"), m(3), m(3));
    f.apply_at(A, NOON, NOON + HOUR + 1);
    assert_eq!(f.pending_logons(), before);
    assert_eq!(f.learned()[0].2, 1);
    // An NTLM logon more than an hour late records nothing either.
    f.enqueue(A, &ntlm_corp("carol"), m(10), m(10));
    f.apply_at(A, m(10), m(10) + HOUR + 1);
    assert_eq!(f.pending_logons(), before);

    // Kept until 1 hour 10 minutes after their slot start.
    f.retention(NOON + HOUR + 9 * MINUTE);
    assert_eq!(f.pending_logons().len(), 2);
    f.retention(NOON + HOUR + 11 * MINUTE);
    assert_eq!(
        f.pending_logons()
            .into_iter()
            .map(|(slot, kind, _)| (slot, kind))
            .collect::<Vec<_>>(),
        [(m(5), PendingKind::Kerberos)]
    );
    f.retention(m(5) + HOUR + 11 * MINUTE);
    assert_eq!(f.pending_logons(), []);
}

#[test]
fn a_realm_is_proposed_by_its_distinct_users() {
    let f = bound();
    // One user, twice: one user, not proposed.
    for minute in [1, 2] {
        f.observed(A, &ntlm_corp("alice"), m(minute), m(minute));
        f.observed(A, &krb_local("alice"), m(minute), m(minute));
    }
    assert_eq!(
        f.learned(),
        [("CORP".to_string(), LOCAL.to_string(), 1, false)]
    );
    // Two users: proposed.
    f.observed(A, &ntlm_corp("bob"), m(3), m(3));
    f.observed(A, &krb_local("bob"), m(3), m(3));
    assert_eq!(
        f.learned(),
        [("CORP".to_string(), LOCAL.to_string(), 2, true)]
    );
    // A competing realm with as many users: neither.
    for user in ["carol", "dave"] {
        f.observed(A, &ntlm_corp(user), m(4), m(4));
        f.observed(A, &krb_in(CLIENT, "other.local", user, true), m(4), m(4));
    }
    assert_eq!(
        f.learned(),
        [
            ("CORP".to_string(), LOCAL.to_string(), 2, false),
            ("CORP".to_string(), "OTHER.LOCAL".to_string(), 2, false),
        ]
    );
    // With more: the competitor.
    f.observed(A, &ntlm_corp("erin"), m(5), m(5));
    f.observed(A, &krb_in(CLIENT, "other.local", "erin", true), m(5), m(5));
    assert_eq!(
        f.learned(),
        [
            ("CORP".to_string(), LOCAL.to_string(), 2, false),
            ("CORP".to_string(), "OTHER.LOCAL".to_string(), 3, true),
        ]
    );
    // Only the NTLM logons while a realm was proposed made an account: not those
    // of alice and bob before, nor that of erin while two realms were level.
    let of_corp = f.accounts().into_keys().filter(|name| name.contains('\\'));
    assert_eq!(of_corp.collect::<Vec<_>>(), ["CORP\\CAROL", "CORP\\DAVE"]);
    // A proposal changed no account, name index, logon or alias.
    assert_eq!(f.netbios().entries, []);
    assert!(f.accounts().contains_key("CAROL@OTHER.LOCAL"));
    let (carol, _) = f.account("CORP\\CAROL");
    assert_eq!(f.logons_of(carol).len(), 1);
    let carol_ids = f
        .bare_names()
        .into_iter()
        .find(|(name, _)| name == "CAROL")
        .unwrap()
        .1;
    assert_eq!(carol_ids.len(), 2);
    assert_eq!(f.account_aliases(), []);
}

#[test]
fn a_learned_realm_counts_at_most_64_users() {
    let f = bound();
    // In two slots, so no pending row is full.
    for n in 0..70_i64 {
        let when = if n < 40 { t(n) } else { m(5) + n * NS };
        let user = format!("u{n}");
        f.enqueue(A, &ntlm_corp(&user), when, when);
        f.enqueue(A, &krb_local(&user), when, when);
    }
    f.apply(A, NOON);
    f.apply(A, m(5));
    assert_eq!(
        f.learned(),
        [("CORP".to_string(), LOCAL.to_string(), 64, true)]
    );
}

#[test]
fn a_logon_past_the_pending_limit_pairs_but_is_not_recorded() {
    let f = bound();
    // A Kerberos logon of the 65th user, recorded before the NTLM slot fills.
    f.observed(A, &krb_local("u64"), m(5), m(5));
    // 64 NTLM logons fill their slot's row; the 65th and the 66th are past
    // the limit, applied one at a time so the order is fixed.
    for n in 0..66_i64 {
        f.observed(A, &ntlm_corp(&format!("u{n}")), t(n), t(n));
    }
    let ntlm: Vec<Pended> = f
        .pending_logons()
        .into_iter()
        .filter(|(_, kind, _)| *kind == PendingKind::Ntlm)
        .collect();
    let users: Vec<String> = (0..64).map(|n| format!("U{n}")).collect();
    assert_eq!(ntlm.len(), 1);
    assert_eq!(
        ntlm[0].2.iter().map(|(_, user)| user).collect::<Vec<_>>(),
        users.iter().collect::<Vec<_>>()
    );
    // The 65th paired with the Kerberos logon recorded before it.
    assert_eq!(
        f.learned(),
        [("CORP".to_string(), LOCAL.to_string(), 1, false)]
    );
    // A later Kerberos logon of the 66th finds no NTLM logon to pair with;
    // one of a recorded user does.
    f.observed(A, &krb_local("u65"), m(6), m(6));
    assert_eq!(
        f.learned(),
        [("CORP".to_string(), LOCAL.to_string(), 1, false)]
    );
    f.observed(A, &krb_local("u0"), m(6), m(6));
    assert_eq!(
        f.learned(),
        [("CORP".to_string(), LOCAL.to_string(), 2, true)]
    );
}

// ---- The operator's table ----

#[test]
fn a_replacement_checks_its_revision_and_entries() {
    let f = bound();
    f.observed(A, &ntlm_corp("alice"), m(1), m(1));
    f.observed(A, &krb_local("alice"), m(1), m(1));
    f.store.replace_dai_relay_sites(CUSTOMER, 0, &[]).unwrap();
    let settings = f.store.dai_settings(CUSTOMER).unwrap();
    let epochs = [A, B].map(|sensor| f.store.dai_sensor_config_epoch(sensor).unwrap());
    let snapshot = |f: &Fixture| {
        (
            NETBIOS_FAMILIES.map(|family| f.rows(family)),
            f.store.dai_settings(CUSTOMER).unwrap(),
            f.accounts(),
        )
    };
    let before = snapshot(&f);
    let refused = |expected: u64, entries: &[DaiNetbiosRealm]| -> DaiConfigError {
        f.store
            .replace_dai_netbios_realms(CUSTOMER, expected, entries, NOON)
            .unwrap_err()
            .downcast_ref::<DaiConfigError>()
            .cloned()
            .expect("a configuration refusal")
    };
    assert_eq!(
        refused(1, &[mapping("CORP", LOCAL)]),
        DaiConfigError::StaleRevision { stored: 0 }
    );
    for (domain, realm) in [(" ", LOCAL), ("CORP", ""), ("C\\D", LOCAL), ("CORP", "A@B")] {
        assert_eq!(
            refused(0, &[mapping(domain, realm)]),
            DaiConfigError::InvalidNetbiosRealm {
                domain: domain.to_string(),
                realm: realm.to_string()
            }
        );
    }
    assert_eq!(
        refused(0, &[mapping("corp", LOCAL), mapping("CORP ", "X")]),
        DaiConfigError::DuplicateNetbiosDomain {
            domain: "CORP".to_string()
        }
    );
    assert_eq!(snapshot(&f), before);

    assert_eq!(
        f.store
            .replace_dai_netbios_realms(
                CUSTOMER,
                0,
                &[
                    mapping(" lab ", " lab.local "),
                    mapping("corp", "corp.local")
                ],
                NOON
            )
            .unwrap(),
        1
    );
    let after = f.store.dai_settings(CUSTOMER).unwrap();
    assert_eq!(after.netbios_revision, 1);
    assert_eq!(
        (after.revision, after.relay_revision),
        (settings.revision, settings.relay_revision)
    );
    assert_eq!(
        [A, B].map(|sensor| f.store.dai_sensor_config_epoch(sensor).unwrap()),
        epochs
    );
    let table = f.netbios();
    assert_eq!(
        table.entries,
        [mapping("CORP", LOCAL), mapping("LAB", "LAB.LOCAL")]
    );
    assert_eq!(table.revision, 1);
    assert_eq!(table.learned.len(), 1);

    // Another replacement clears what it does not list and keeps what was
    // learned; the settings and relay writes keep the NetBIOS revision.
    f.map(&[mapping("lab", "lab.local")], NOON);
    let table = f.netbios();
    assert_eq!(table.entries, [mapping("LAB", "LAB.LOCAL")]);
    assert_eq!(table.revision, 2);
    assert_eq!(
        f.learned(),
        [("CORP".to_string(), LOCAL.to_string(), 1, false)]
    );
    f.update_settings(|_| {});
    f.store
        .replace_dai_relay_sites(CUSTOMER, settings.relay_revision, &[])
        .unwrap();
    assert_eq!(f.store.dai_settings(CUSTOMER).unwrap().netbios_revision, 2);
    f.map(&[], NOON);
    assert_eq!(f.netbios().entries, []);
    assert_eq!(f.learned().len(), 1);
    // Another customer's table is its own.
    assert_eq!(
        f.store.dai_netbios_realms(OTHER).unwrap(),
        DaiNetbiosRealms::default()
    );
}

// ---- Applying a mapping ----

#[test]
fn a_mapping_renames_an_account_keeping_its_id() {
    let f = bound();
    f.propose_realm(CUSTOMER, "CORP");
    f.observed(A, &ntlm_corp("alice"), m(1), m(1));
    let (alice, before) = f.account("CORP\\ALICE");
    let devices = f.rows(super::super::super::super::DAI_DEVICES);
    let changes = f.rows(super::super::super::super::DAI_DEVICE_CHANGES);
    f.map(&[mapping("corp", "corp.local")], NOON);

    assert_eq!(
        f.accounts().into_keys().collect::<Vec<_>>(),
        ["ALICE@CORP.LOCAL"]
    );
    let (id, row) = f.account("ALICE@CORP.LOCAL");
    assert_eq!(id, alice);
    assert_eq!(
        row,
        AccountRow {
            name: "ALICE@CORP.LOCAL".to_string(),
            realm_form: true,
            revision: 1,
            last_change: row.last_change,
            ..before
        }
    );
    assert_eq!(f.names(), [("ALICE@CORP.LOCAL".to_string(), alice)]);
    assert_eq!(f.bare_names(), [("ALICE".to_string(), vec![alice])]);
    assert_eq!(f.account_aliases(), []);
    assert_eq!(f.logons_of(alice).len(), 1);
    // No device changed.
    assert_eq!(f.rows(super::super::super::super::DAI_DEVICES), devices);
    assert_eq!(
        f.rows(super::super::super::super::DAI_DEVICE_CHANGES),
        changes
    );
}

#[test]
fn two_domains_of_one_realm_rename_one_account_and_merge_the_other() {
    let f = bound();
    f.propose_realm(CUSTOMER, "CORP");
    f.propose_realm(CUSTOMER, "LAB");
    f.observed(A, &ntlm_corp("alice"), m(1), m(1));
    f.observed(A, &o5(CLIENT, "LAB", "alice", true, KDC), m(2), m(2));
    let (corp, _) = f.account("CORP\\ALICE");
    let (lab, _) = f.account("LAB\\ALICE");
    f.map(&[mapping("CORP", LOCAL), mapping("LAB", LOCAL)], NOON);

    // `CORP\ALICE` comes first, so it is renamed, and `LAB\ALICE` is
    // merged into it in the same replacement.
    assert_eq!(
        f.accounts().into_keys().collect::<Vec<_>>(),
        ["ALICE@CORP.LOCAL"]
    );
    let (survivor, row) = f.account("ALICE@CORP.LOCAL");
    assert_eq!(survivor, corp);
    assert_eq!(row.first_seen, m(1));
    assert_eq!(row.last_seen, m(2));
    assert_eq!(f.names(), [("ALICE@CORP.LOCAL".to_string(), corp)]);
    assert_eq!(f.bare_names(), [("ALICE".to_string(), vec![corp])]);
    assert_eq!(
        f.account_aliases(),
        [(
            lab,
            AccountAliasRow {
                current: corp,
                changed: NOON
            }
        )]
    );
    // Both NTLM logons have one key, so the survivor's row counts both.
    assert_eq!(f.logons_of(lab).len(), 0);
    let logons = f.logons_of(corp);
    assert_eq!(logons.len(), 1);
    assert_eq!(logons[0].1.success, 2);
}

#[test]
#[allow(clippy::too_many_lines)] // One merge, checked across every table it moves.
fn a_mapping_merges_an_account_into_the_realm_one() {
    let f = bound();
    f.propose_realm(CUSTOMER, "CORP");
    let site = f.store.dai_sites(CUSTOMER).unwrap()[0].token.clone();
    // Each account has a logon row of the same key, from RDP, and an
    // account evidence row of the same key, both logons at m(2).
    f.observed(A, &ntlm_corp("alice"), m(2), m(2));
    f.observed(A, &krb_local("Alice"), m(2), m(2));
    let rdp = |text: &str, minute| {
        f.observed(
            A,
            &o6(CLIENT, DaiAccountSource::Rdp, text, None),
            m(minute),
            m(minute),
        );
    };
    rdp("corp\\alice", 4);
    rdp("alice@corp.local", 5);
    rdp("ALICE@CORP.LOCAL", 6);
    let (merged, merged_row) = f.account("CORP\\ALICE");
    let (survivor, survivor_row) = f.account("ALICE@CORP.LOCAL");
    // The merged account is privileged and has 3 forms the survivor lacks,
    // which has 14 forms, so only 2 of them fit.
    let mut row = merged_row.clone();
    row.operator_privilege = Some(true);
    row.forms = vec![
        "alice".to_string(),
        "corp\\alice".to_string(),
        "x".to_string(),
    ];
    f.put_account(merged, &row);
    let mut kept = survivor_row.clone();
    kept.forms.extend((0..11).map(|n| format!("form{n}")));
    assert_eq!(kept.forms.len(), 14);
    f.put_account(survivor, &kept);
    // An earlier alias points at the merged account.
    let earlier = Uuid::from_u128(77);
    f.put(
        super::super::super::super::DAI_ACCOUNT_ALIASES,
        &super::super::super::netbios::account_alias_key(CUSTOMER, earlier),
        &AccountAliasRow {
            current: merged,
            changed: NOON,
        },
    );
    let devices = f.rows(super::super::super::super::DAI_DEVICES);
    let changes = f.rows(super::super::super::super::DAI_DEVICE_CHANGES);
    let bound_subject = format!("dev:{}", f.owner(1));

    f.map(&[mapping("CORP", LOCAL)], m(30));

    assert_eq!(
        f.accounts().into_keys().collect::<Vec<_>>(),
        ["ALICE@CORP.LOCAL"]
    );
    let (id, row) = f.account("ALICE@CORP.LOCAL");
    assert_eq!(id, survivor);
    let mut forms = kept.forms.clone();
    forms.extend(["alice".to_string(), "corp\\alice".to_string()]);
    assert_eq!(row.forms, forms);
    assert_eq!(row.forms.len(), MAX_FORMS);
    assert!(row.is_privileged());
    assert_eq!((row.first_seen, row.last_seen), (m(2), m(6)));
    assert_eq!(row.revision, survivor_row.revision + 1);
    assert_eq!(row.kind, AccountKind::User);
    let detail = f
        .store
        .dai_account(CUSTOMER, merged, m(30))
        .unwrap()
        .unwrap();
    assert!(detail.alias_followed);
    assert_eq!(detail.account, survivor);
    assert_eq!(detail.row.alias_ids, [earlier, merged]);

    let server = "ip:10.0.0.250";
    let mut logons = f.logons();
    logons.sort_unstable_by_key(|(key, _)| key.protocol);
    assert_eq!(
        logons,
        [
            (
                key(survivor, &bound_subject, "", LogonProtocol::Kerberos),
                counts(1, 0, 0, m(2), m(2))
            ),
            (
                key(survivor, &bound_subject, server, LogonProtocol::Ntlm),
                counts(1, 0, 0, m(2), m(2))
            ),
            (
                key(survivor, &bound_subject, server, LogonProtocol::Rdp),
                counts(0, 0, 3, m(4), m(6))
            ),
        ]
    );
    // The two account evidence rows are of one time and account now, and both
    // sources stay.
    let at = (site, ip(CLIENT), m(2), survivor);
    assert_eq!(
        f.account_evidence(),
        [
            (at.clone(), AccountEvidenceSource::Kerberos),
            (at, AccountEvidenceSource::Ntlm)
        ]
    );
    assert_eq!(f.names(), [("ALICE@CORP.LOCAL".to_string(), survivor)]);
    assert_eq!(f.bare_names(), [("ALICE".to_string(), vec![survivor])]);
    assert_eq!(
        f.account_aliases(),
        [
            (
                earlier,
                AccountAliasRow {
                    current: survivor,
                    changed: NOON
                }
            ),
            (
                merged,
                AccountAliasRow {
                    current: survivor,
                    changed: m(30)
                }
            ),
        ]
        .into_iter()
        .collect::<BTreeMap<_, _>>()
        .into_iter()
        .collect::<Vec<_>>()
    );
    // Every evidence row that counted on the merged account names the
    // survivor's row.
    assert!(
        f.evidence()
            .iter()
            .filter_map(|(_, _, row)| row.logon.as_ref())
            .all(|logon| logon.account == survivor)
    );
    // No device changed.
    assert_eq!(f.rows(super::super::super::super::DAI_DEVICES), devices);
    assert_eq!(
        f.rows(super::super::super::super::DAI_DEVICE_CHANGES),
        changes
    );

    // A bare O6 now finds one account: the survivor.
    rdp("alice", 7);
    assert_eq!(
        f.logons_of(survivor)
            .into_iter()
            .find(|(key, _)| key.protocol == LogonProtocol::Rdp.number())
            .unwrap()
            .1,
        counts(0, 0, 4, m(4), m(7))
    );
}

#[test]
fn a_repeat_after_a_merge_widens_the_survivor_row() {
    let f = bound();
    f.propose_realm(CUSTOMER, "CORP");
    let ntlm = ntlm_corp("alice");
    f.observed(A, &ntlm, m(1), m(1));
    f.observed(A, &krb_local("alice"), m(1), m(1));
    let (survivor, _) = f.account("ALICE@CORP.LOCAL");
    f.map(&[mapping("CORP", LOCAL)], NOON);
    let ntlm_row = |f: &Fixture| {
        f.logons_of(survivor)
            .into_iter()
            .find(|(key, _)| key.protocol == LogonProtocol::Ntlm.number())
            .unwrap()
            .1
    };
    assert_eq!(ntlm_row(&f), counts(1, 0, 0, m(1), m(1)));
    // The same O5 applied again, from another sensor, with a later last
    // seen time.
    f.observed(B, &ntlm, m(1), m(3));
    assert_eq!(ntlm_row(&f), counts(1, 0, 0, m(1), m(3)));
    assert_eq!(f.accounts().len(), 1);
}

#[test]
fn renamed_and_merged_machine_accounts_get_their_device() {
    let f = bound();
    f.propose_realm(CUSTOMER, "CORP");
    f.applied(A, &day_ack(NOON, "10.0.0.2", 2));
    let (one, two) = (f.owner(1), f.owner(2));
    // PC01$: a verified O4 makes the realm account, which holds device one;
    // an O5 makes the NTLM one.
    f.observed(A, &verified(CLIENT, "pc01$"), m(1), m(1));
    f.observed(A, &o5(CLIENT, "CORP", "PC01$", true, KDC), m(1), m(1));
    // PC02$: only the NTLM account, while device two holds the identifier.
    f.observed(A, &o5("10.0.0.2", "CORP", "pc02$", true, KDC), m(1), m(1));
    let held = Identifier {
        kind: IdentifierKind::MachineAccount,
        value: "PC02$@CORP.EXAMPLE".to_string(),
    };
    let dai = f.dai();
    dai.write(|txn| {
        dai.put_identifier(
            txn,
            CUSTOMER,
            &held,
            &IdentifierRow {
                device: Some(two),
                last_confirmed: m(1),
                earlier_owners: Vec::new(),
            },
        )
    })
    .unwrap();
    let (pc02, _) = f.account("CORP\\PC02$");
    assert_eq!(f.account("CORP\\PC02$").1.machine_device, None);

    f.map(&[mapping("CORP", REALM)], NOON);
    assert_eq!(
        f.accounts().into_keys().collect::<Vec<_>>(),
        ["PC01$@CORP.EXAMPLE", "PC02$@CORP.EXAMPLE"]
    );
    let (_, row) = f.account("PC01$@CORP.EXAMPLE");
    assert_eq!(
        (row.kind, row.machine_device),
        (AccountKind::Machine, Some(one))
    );
    let (id, row) = f.account("PC02$@CORP.EXAMPLE");
    assert_eq!(id, pc02);
    assert_eq!(
        (row.kind, row.machine_device),
        (AccountKind::Machine, Some(two))
    );
    // Machine accounts are not in the bare-name index.
    assert_eq!(f.bare_names(), []);
}

#[test]
fn later_evidence_is_named_by_the_current_mapping() {
    let f = bound();
    f.propose_realm(CUSTOMER, "CORP");
    f.observed(A, &ntlm_corp("alice"), m(1), m(1));
    f.map(&[mapping("CORP", LOCAL)], NOON);
    let (alice, _) = f.account("ALICE@CORP.LOCAL");
    // A new O5 of the domain creates the realm account, and an O6 naming
    // `corp\alice` counts on it.
    f.observed(A, &ntlm_corp("bob"), m(2), m(2));
    f.observed(
        A,
        &o6(CLIENT, DaiAccountSource::Rdp, "corp\\alice", None),
        m(3),
        m(3),
    );
    assert_eq!(
        f.accounts().into_keys().collect::<Vec<_>>(),
        ["ALICE@CORP.LOCAL", "BOB@CORP.LOCAL"]
    );
    assert!(
        f.logons_of(alice)
            .iter()
            .any(|(key, _)| key.protocol == LogonProtocol::Rdp.number())
    );
    let (_, bob) = f.account("BOB@CORP.LOCAL");
    assert_eq!(bob.forms, ["bob"]);

    // Another realm: nothing is undone, and later O5s take it.
    f.map(&[mapping("CORP", "other.local")], NOON);
    f.observed(A, &ntlm_corp("carol"), m(4), m(4));
    // Removed: nothing is undone, and later O5s are `CORP\U` again, and
    // still create accounts, as a realm is proposed.
    f.map(&[], NOON);
    f.observed(A, &ntlm_corp("dave"), m(5), m(5));
    assert_eq!(
        f.accounts().into_keys().collect::<Vec<_>>(),
        [
            "ALICE@CORP.LOCAL",
            "BOB@CORP.LOCAL",
            "CAROL@OTHER.LOCAL",
            "CORP\\DAVE"
        ]
    );
    assert_eq!(f.account("ALICE@CORP.LOCAL").0, alice);
}

#[test]
fn an_account_created_before_a_replacement_commits_is_renamed() {
    // By an O5, which a proposal lets create it, and by an O27, with no realms row
    // of CORP yet.
    for is_ntlm in [true, false] {
        let f = bound();
        let body = if is_ntlm {
            f.propose_realm(CUSTOMER, "CORP");
            ntlm_corp("bob")
        } else {
            assert_eq!(
                f.rows_of(super::super::super::super::DAI_NETBIOS_REALMS, CUSTOMER),
                []
            );
            radius_of("corp\\bob", m(1))
        };
        f.enqueue(A, &body, m(1), m(1));
        set_netbios_replaced_hook(Box::new(|db| {
            open_dai(db)
                .apply_slot(A, NOON, DAI_APPLY_DEFAULT_MAX_COUNT, NOON)
                .unwrap();
        }));
        f.map(&[mapping("CORP", LOCAL)], NOON);
        assert_eq!(
            f.accounts().into_keys().collect::<Vec<_>>(),
            ["BOB@CORP.LOCAL"]
        );
        assert_eq!(f.netbios().revision, 1);
    }
}

#[test]
fn an_ntlm_logon_applied_across_a_replacement_is_named_by_it() {
    let f = bound();
    f.enqueue(A, &ntlm_corp("bob"), m(1), m(1));
    set_before_apply_commit_hook(Box::new(|db| {
        open_dai(db)
            .replace_netbios_realms(CUSTOMER, 0, &[mapping("CORP", LOCAL)], NOON)
            .unwrap();
    }));
    f.apply(A, NOON);
    assert_eq!(
        f.accounts().into_keys().collect::<Vec<_>>(),
        ["BOB@CORP.LOCAL"]
    );
    assert_eq!(f.logons().len(), 1);
}

#[test]
fn a_repeat_applied_before_a_merge_commits_is_moved_by_it() {
    let f = bound();
    f.propose_realm(CUSTOMER, "CORP");
    let ntlm = ntlm_corp("alice");
    f.observed(A, &ntlm, m(1), m(1));
    f.observed(A, &krb_local("alice"), m(1), m(1));
    let (survivor, _) = f.account("ALICE@CORP.LOCAL");
    // The repeat moves its evidence row to a later key and widens the
    // merged account's logon row after the merge read them.
    f.enqueue(B, &ntlm, m(1), m(3));
    set_netbios_replaced_hook(Box::new(|db| {
        open_dai(db)
            .apply_slot(B, NOON, DAI_APPLY_DEFAULT_MAX_COUNT, NOON)
            .unwrap();
    }));
    f.map(&[mapping("CORP", LOCAL)], NOON);
    assert_eq!(f.accounts().len(), 1);
    assert!(f.logons().iter().all(|(key, _)| key.account == survivor));
    assert!(
        f.evidence()
            .iter()
            .filter_map(|(_, _, row)| row.logon.as_ref())
            .all(|logon| logon.account == survivor)
    );
    let ntlm_row = f
        .logons_of(survivor)
        .into_iter()
        .find(|(key, _)| key.protocol == LogonProtocol::Ntlm.number())
        .unwrap()
        .1;
    assert_eq!(ntlm_row, counts(1, 0, 0, m(1), m(3)));
}

// ---- Retention, deletion and restore ----

#[test]
fn learned_realms_expire_and_mappings_stay() {
    let f = bound();
    f.observed(A, &ntlm_corp("alice"), m(1), m(1));
    f.observed(A, &krb_local("alice"), m(1), m(1));
    f.observed(A, &o5(CLIENT, "LAB", "bob", true, KDC), m(1), m(1));
    f.observed(A, &krb_in(CLIENT, "lab.local", "bob", true), m(1), m(1));
    f.map(&[mapping("CORP", LOCAL)], NOON);
    f.retention(NOON + 180 * DAY);
    assert_eq!(f.learned().len(), 2);
    f.retention(NOON + 180 * DAY + 1);
    assert_eq!(f.learned(), []);
    assert_eq!(f.netbios().entries, [mapping("CORP", LOCAL)]);
    // LAB's row, with no mapping left, is gone.
    let domains: Vec<String> = f
        .name_index::<super::super::super::netbios::RealmsRow>(
            super::super::super::super::DAI_NETBIOS_REALMS,
        )
        .into_iter()
        .map(|(domain, _)| domain)
        .collect();
    assert_eq!(domains, ["CORP"]);
}

/// Makes `CORP\ALICE`, last seen at `seen`, and merges it into
/// `ALICE@CORP.LOCAL`, last seen at `seen` too, at the time `merged`, and
/// returns the merged id and the survivor's.
fn merge_alice(f: &Fixture, seen: i64, merged: i64) -> (Uuid, Uuid) {
    f.propose_realm(CUSTOMER, "CORP");
    f.observed(A, &o5("10.0.0.9", "CORP", "alice", true, KDC), seen, seen);
    f.observed(
        A,
        &krb_in("10.0.0.9", "corp.local", "alice", true),
        seen,
        seen,
    );
    let (old, _) = f.account("CORP\\ALICE");
    let (survivor, _) = f.account("ALICE@CORP.LOCAL");
    f.map(&[mapping("CORP", LOCAL)], merged);
    assert_eq!(f.account_aliases().len(), 1);
    (old, survivor)
}

#[test]
fn an_alias_lasts_while_its_account_is_seen() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    let (old, survivor) = merge_alice(&f, NOON, NOON);
    // Evidence 100 days later keeps the survivor seen.
    let later = NOON + 100 * DAY;
    f.observed(
        A,
        &krb_in("10.0.0.9", "corp.local", "alice", false),
        later,
        later,
    );
    assert_eq!(f.account("ALICE@CORP.LOCAL").1.last_seen, later);
    f.retention(NOON + 181 * DAY);
    assert_eq!(f.account_aliases().len(), 1);
    f.retention(later + 180 * DAY);
    assert_eq!(f.account_aliases().len(), 1);
    f.retention(later + 180 * DAY + 1);
    assert_eq!(f.account_aliases(), []);
    assert_ne!(old, survivor);
}

#[test]
fn a_recent_alias_keeps_its_account_until_both_expire() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    let changed = NOON + 100 * DAY;
    let (_, survivor) = merge_alice(&f, NOON, changed);
    // Its logons and account evidence are gone, and it was last seen more
    // than 180 days ago, but the alias is recent.
    f.retention(NOON + 182 * DAY);
    assert_eq!(f.logons(), []);
    assert_eq!(f.account_evidence(), []);
    assert_eq!(f.account_aliases().len(), 1);
    assert_eq!(f.account("ALICE@CORP.LOCAL").0, survivor);
    f.retention(changed + 180 * DAY);
    assert_eq!(f.account_aliases().len(), 1);
    assert_eq!(f.accounts().len(), 1);
    // Both expired: the alias goes, and the account with it.
    f.retention(changed + 180 * DAY + 1);
    assert_eq!(f.account_aliases(), []);
    assert_eq!(f.accounts(), BTreeMap::new());
    assert_eq!(f.names(), []);
    assert_eq!(f.bare_names(), []);
}

#[test]
fn a_merge_after_the_account_scan_keeps_its_survivor() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.propose_realm(CUSTOMER, "CORP");
    f.observed(A, &o5("10.0.0.9", "CORP", "alice", true, KDC), NOON, NOON);
    f.observed(
        A,
        &krb_in("10.0.0.9", "corp.local", "alice", true),
        NOON,
        NOON,
    );
    let (old, _) = f.account("CORP\\ALICE");
    let (survivor, _) = f.account("ALICE@CORP.LOCAL");
    let now = NOON + 182 * DAY;
    // Both accounts are old and unreferenced when retention scans them; the
    // merge commits before the transaction that would delete them.
    set_accounts_scanned_hook(Box::new(move |db| {
        open_dai(db)
            .replace_netbios_realms(CUSTOMER, 0, &[mapping("CORP", LOCAL)], now)
            .unwrap();
    }));
    f.retention(now);
    assert_eq!(f.account("ALICE@CORP.LOCAL").0, survivor);
    assert_eq!(f.accounts().len(), 1);
    let aliases = f.account_aliases();
    assert_eq!(aliases.len(), 1);
    assert_eq!(aliases[0].0, old);
    assert_eq!(aliases[0].1.current, survivor);
    assert_eq!(f.names(), [("ALICE@CORP.LOCAL".to_string(), survivor)]);
    // The alias, changed at `now`, keeps it until both expire.
    f.retention(now + 180 * DAY);
    assert_eq!(f.accounts().len(), 1);
    f.retention(now + 180 * DAY + 1);
    assert_eq!(f.accounts(), BTreeMap::new());
    assert_eq!(f.account_aliases(), []);
}

#[test]
fn customer_deletion_erases_the_netbios_rows() {
    let f = bound();
    f.store.ensure_default_site(OTHER).unwrap();
    f.applied(D, &day_ack(NOON, CLIENT, 1));
    for customer in [CUSTOMER, OTHER] {
        f.propose_realm(customer, "CORP");
    }
    for sensor in [A, D] {
        f.observed(sensor, &o5(CLIENT, "CORP", "alice", true, KDC), m(1), m(1));
        f.observed(sensor, &krb_local("alice"), m(1), m(1));
    }
    f.map(&[mapping("CORP", LOCAL)], NOON);
    let other_revision = f.store.dai_netbios_realms(OTHER).unwrap().revision;
    f.store
        .replace_dai_netbios_realms(OTHER, other_revision, &[mapping("CORP", LOCAL)], NOON)
        .unwrap();
    let other_rows = |f: &Fixture| -> Vec<Vec<RawRow>> {
        NETBIOS_FAMILIES
            .iter()
            .map(|family| f.rows_of(family, OTHER))
            .collect()
    };
    let before = other_rows(&f);
    for (family, rows) in NETBIOS_FAMILIES.iter().zip(&before) {
        assert!(!rows.is_empty(), "{family}");
    }
    for family in NETBIOS_FAMILIES {
        assert!(!f.rows_of(family, CUSTOMER).is_empty(), "{family}");
    }
    f.store
        .delete_dai_customer(CUSTOMER, &[A.to_string(), B.to_string()])
        .unwrap();
    for family in NETBIOS_FAMILIES {
        assert_eq!(f.rows_of(family, CUSTOMER), [], "{family}");
    }
    assert_eq!(other_rows(&f), before);
}

#[test]
fn backup_online_restore_keeps_the_netbios_rows() {
    let mut f = bound();
    f.propose_realm(CUSTOMER, "CORP");
    f.observed(A, &ntlm_corp("alice"), m(1), m(1));
    f.observed(A, &krb_local("alice"), m(1), m(1));
    f.map(&[mapping("CORP", LOCAL)], NOON);
    let before = NETBIOS_FAMILIES.map(|family| f.rows(family));
    for rows in &before {
        assert_ne!(rows.as_slice(), []);
    }
    Rc::get_mut(&mut f.store).unwrap().backup(true, 1).unwrap();
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert_eq!(f.netbios().entries, []);
    let store = Rc::get_mut(&mut f.store).unwrap();
    store.restore_from_latest_backup().unwrap();
    assert_eq!(NETBIOS_FAMILIES.map(|family| f.rows(family)), before);
}

/// Captures every family an account edit could affect, as well as the merge's
/// indexes and references, to check refusals and device history stay unchanged.
fn account_edit_state(db: &rocksdb::OptimisticTransactionDB) -> Vec<Vec<RawRow>> {
    ACCOUNT_FAMILIES
        .iter()
        .chain(NETBIOS_FAMILIES.iter())
        .chain(DEVICE_FAMILIES.iter())
        .map(|family| {
            let cf = db.cf_handle(family).unwrap();
            db.iterator_cf(cf, rocksdb::IteratorMode::Start)
                .map(Result::unwrap)
                .collect()
        })
        .collect()
}

#[test]
fn account_edit_retries_a_merge_between_alias_and_account_reads() {
    use std::{cell::RefCell, rc::Rc};

    use super::super::super::account_read::set_update_alias_read_hook;
    use crate::{DaiAccountError, DaiAccountKind, DaiAccountKindSource};

    for expected in [1, 0] {
        let f = setup();
        f.store.ensure_default_site(CUSTOMER).unwrap();
        f.propose_realm(CUSTOMER, "CORP");
        f.observed(A, &ntlm_corp("alice"), NOON, NOON);
        f.observed(A, &krb_local("alice"), NOON, NOON);
        let (old, old_row) = f.account("CORP\\ALICE");
        let (survivor, survivor_row) = f.account("ALICE@CORP.LOCAL");
        assert_eq!(old_row.revision, 0);
        assert_eq!(survivor_row.revision, 0);
        let after_merge = Rc::new(RefCell::new(None));
        let captured = Rc::clone(&after_merge);
        // The alias is absent when the edit reads it. Commit the real merge
        // before the edit checks whether the old account still exists.
        set_update_alias_read_hook(Box::new(move |db| {
            open_dai(db)
                .replace_netbios_realms(CUSTOMER, 0, &[mapping("CORP", LOCAL)], NOON)
                .unwrap();
            *captured.borrow_mut() = Some(account_edit_state(db));
        }));
        let result = f.store.update_dai_account(
            CUSTOMER,
            old,
            expected,
            Some(DaiAccountKind::Service),
            Some(DaiOperatorPrivilege::Privileged),
        );
        let merged_state = after_merge.borrow_mut().take().expect("merge hook ran");
        assert_eq!(f.account_aliases()[0].1.current, survivor);
        if expected == 1 {
            let edited = result.unwrap();
            assert_eq!(edited.account, survivor);
            assert_eq!(edited.revision, 2);
            assert_eq!(edited.kind, DaiAccountKind::Service);
            assert_eq!(edited.kind_source, DaiAccountKindSource::Operator);
            assert!(edited.privileged);
            assert!(edited.alias_ids.contains(&old));
            for ((family, before), after) in ACCOUNT_FAMILIES
                .iter()
                .chain(NETBIOS_FAMILIES.iter())
                .chain(DEVICE_FAMILIES.iter())
                .zip(&merged_state)
                .zip(account_edit_state(f.db()))
            {
                if *family != super::super::super::super::DAI_ACCOUNTS {
                    assert_eq!(*before, after, "{family}");
                }
            }
        } else {
            assert_eq!(
                result.unwrap_err().downcast::<DaiAccountError>().unwrap(),
                DaiAccountError::StaleRevision { stored: 1 }
            );
            assert_eq!(account_edit_state(f.db()), merged_state);
        }
        let before_unknown = account_edit_state(f.db());
        assert_eq!(
            f.store
                .update_dai_account(
                    CUSTOMER,
                    Uuid::nil(),
                    0,
                    None,
                    Some(DaiOperatorPrivilege::Privileged)
                )
                .unwrap_err()
                .downcast::<DaiAccountError>()
                .unwrap(),
            DaiAccountError::UnknownAccount {
                account: Uuid::nil()
            }
        );
        assert_eq!(account_edit_state(f.db()), before_unknown);
    }
}

#[test]
fn account_edit_revalidates_an_existing_alias_when_a_merge_commits() {
    use std::{cell::RefCell, rc::Rc};

    use super::super::super::{account::account_key, operator::set_before_operation_commit_hook};
    use crate::DaiAccountError;

    for expected in [0, 1] {
        let f = setup();
        f.store.ensure_default_site(CUSTOMER).unwrap();
        f.propose_realm(CUSTOMER, "CORP");
        f.observed(A, &ntlm_corp("alice"), NOON, NOON);
        f.observed(A, &krb_local("alice"), NOON, NOON);
        let (old, _) = f.account("CORP\\ALICE");
        let (survivor, _) = f.account("ALICE@CORP.LOCAL");
        let alias = Uuid::from_u128(7);
        f.put(
            super::super::super::super::DAI_ACCOUNT_ALIASES,
            &account_key(CUSTOMER, alias),
            &AccountAliasRow {
                current: old,
                changed: NOON,
            },
        );
        let after_merge = Rc::new(RefCell::new(None));
        let captured = Rc::clone(&after_merge);
        // Both the alias and terminal row have been read. The merge must
        // invalidate either a pending edit or a stale-revision refusal.
        set_before_operation_commit_hook(Box::new(move |db| {
            open_dai(db)
                .replace_netbios_realms(CUSTOMER, 0, &[mapping("CORP", LOCAL)], NOON)
                .unwrap();
            *captured.borrow_mut() = Some(account_edit_state(db));
        }));
        let result = f.store.update_dai_account(
            CUSTOMER,
            alias,
            expected,
            None,
            Some(DaiOperatorPrivilege::Privileged),
        );
        let merged_state = after_merge.borrow_mut().take().expect("merge hook ran");
        if expected == 0 {
            assert_eq!(
                result.unwrap_err().downcast::<DaiAccountError>().unwrap(),
                DaiAccountError::StaleRevision { stored: 1 }
            );
            assert_eq!(account_edit_state(f.db()), merged_state);
        } else {
            let edited = result.unwrap();
            assert_eq!(edited.account, survivor);
            assert_eq!(edited.revision, 2);
            assert!(edited.privileged);
            assert!(edited.alias_ids.contains(&alias));
            assert!(edited.alias_ids.contains(&old));
        }
    }
}

mod known_domain_tests;
