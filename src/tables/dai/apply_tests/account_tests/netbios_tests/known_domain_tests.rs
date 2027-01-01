//! Tests of which successful O5s create an account: those of a domain with an
//! operator mapping or a proposed realm.

use super::super::super::super::{
    account::name_key,
    netbios::{LearnedRealm, RealmsRow},
};
use super::*;

/// The first time the daily cap applies: 7 days after the first enable time.
const CAPPED: i64 = NOON - HOUR + 7 * DAY;
/// Another realm than [`LOCAL`].
const OTHER_REALM: &str = "OTHER.LOCAL";

/// Stores that `domain` was paired with each of `realms`, each with the number of
/// its users.
fn put_learned(f: &Fixture, domain: &str, realms: &[(&str, u8)]) {
    let learned = realms.iter().map(|(realm, users)| {
        let learned = LearnedRealm {
            users: (0..*users).map(|user| [user; 16]).collect(),
            first_seen: NOON,
            last_seen: NOON,
        };
        ((*realm).to_string(), learned)
    });
    f.put(
        super::super::super::super::super::DAI_NETBIOS_REALMS,
        &name_key(CUSTOMER, domain),
        &RealmsRow {
            mapping: None,
            learned: learned.collect(),
        },
    );
}

fn account_names(f: &Fixture) -> Vec<String> {
    f.accounts().into_keys().collect()
}

/// Returns the successes and failures NTLM logons count on the account `name`.
fn ntlm_logons(f: &Fixture, name: &str) -> (u64, u64) {
    f.logons_of(f.account(name).0)
        .iter()
        .filter(|(key, _)| key.protocol == LogonProtocol::Ntlm.number())
        .fold((0, 0), |(success, failure), (_, row)| {
            (success + row.success, failure + row.failure)
        })
}

/// How the creations of a server stand when the O5s are applied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Cap {
    /// Within the first 7 days.
    NotYet,
    Free,
    Reached,
}

#[test]
fn a_successful_o5_creates_an_account_of_a_known_domain_only() {
    for cap in [Cap::NotYet, Cap::Free, Cap::Reached] {
        let f = bound();
        f.map(&[mapping("MAPPED", LOCAL), mapping(".", LOCAL)], NOON);
        put_learned(&f, "PROPOSED", &[(LOCAL, 3), (OTHER_REALM, 2)]);
        put_learned(&f, "ONE", &[(LOCAL, 1)]);
        put_learned(&f, "LEVEL", &[(LOCAL, 2), (OTHER_REALM, 2)]);
        let now = if cap == Cap::NotYet {
            CAPPED - 1
        } else {
            CAPPED
        };
        let today = date_of(now).unwrap();
        let before = if cap == Cap::Reached { ACCOUNT_CAP } else { 0 };
        if before > 0 {
            f.put(
                super::super::super::super::super::DAI_COUNTERS,
                &server_counter_key(CUSTOMER, DaiCounterKind::AccountsCreated, today, ip(KDC)),
                &before,
            );
        }
        let counted = || {
            [
                DaiCounterKind::AccountsCreated,
                DaiCounterKind::AccountCapExceeded,
            ]
            .map(|kind| f.server_counter(kind, today, KDC))
        };
        let observe = |bodies: &[(&str, &str)]| {
            for (domain, user) in bodies {
                f.enqueue(A, &o5(CLIENT, domain, user, true, KDC), m(1), m(1));
            }
            f.apply_at(A, NOON, now);
        };

        let unknown = [
            ("ONE", "alice"),
            ("LEVEL", "alice"),
            ("PC01", "alice"),
            ("", "alice"),
            (" ", "alice"),
            (".", "alice"),
            ("MAPPED", ".\\alice"),
            ("MAPPED", "alice@corp.local"),
            ("MAPPED", "cn=alice,dc=corp"),
            ("PC01", "pc01$"),
        ];
        observe(&unknown);
        for family in ACCOUNT_FAMILIES {
            assert_eq!(f.rows_of(family, CUSTOMER), [], "{cap:?} {family}");
        }
        assert_eq!(counted(), [before, 0], "{cap:?}");
        // Each is evidence all the same.
        let evidence = f.evidence();
        let of_ntlm = evidence.iter().filter(|(_, kind, _)| *kind == Kind::Ntlm);
        assert_eq!(of_ntlm.count(), unknown.len());

        observe(&[
            ("mapped", "alice"),
            ("proposed", "alice"),
            ("PC01", "PROPOSED\\bob"),
        ]);
        let (names, counts): (&[&str], _) = match cap {
            Cap::NotYet => (
                &["ALICE@CORP.LOCAL", "PROPOSED\\ALICE", "PROPOSED\\BOB"],
                [0, 0],
            ),
            Cap::Free => (
                &["ALICE@CORP.LOCAL", "PROPOSED\\ALICE", "PROPOSED\\BOB"],
                [3, 0],
            ),
            Cap::Reached => (&[], [ACCOUNT_CAP, 3]),
        };
        assert_eq!(account_names(&f), names, "{cap:?}");
        assert_eq!(counted(), counts, "{cap:?}");
        for name in names {
            assert_eq!(ntlm_logons(&f, name), (1, 0), "{cap:?} {name}");
        }
        assert_eq!(f.account_evidence().len(), names.len(), "{cap:?}");
    }
}

#[test]
fn the_o5_that_completes_a_proposal_creates_its_account() {
    let f = bound();
    f.observed(A, &ntlm_corp("alice"), m(1), m(1));
    f.observed(A, &krb_local("alice"), m(1), m(1));
    f.observed(A, &krb_local("bob"), m(2), m(2));
    let of_realm = ["ALICE@CORP.LOCAL", "BOB@CORP.LOCAL"];
    assert_eq!(account_names(&f), of_realm);
    f.observed(A, &ntlm_corp("bob"), m(3), m(3));
    assert!(f.learned()[0].3);
    // Nothing is made up for alice's logon before.
    assert_eq!(
        account_names(&f),
        [of_realm[0], of_realm[1], "CORP\\BOB"],
        "bob's only"
    );
    assert_eq!(ntlm_logons(&f, "CORP\\BOB"), (1, 0));
    // Nor by the same observation again, but by alice's next one.
    f.observed(B, &ntlm_corp("alice"), m(1), m(2));
    assert_eq!(f.accounts().len(), 3);
    f.observed(A, &ntlm_corp("alice"), m(6), m(6));
    assert_eq!(ntlm_logons(&f, "CORP\\ALICE"), (1, 0));
}

#[test]
fn an_o4_that_completes_a_proposal_lets_the_next_o5_create_an_account() {
    let f = bound();
    for user in ["alice", "bob"] {
        f.observed(A, &ntlm_corp(user), m(1), m(1));
        f.observed(A, &krb_local(user), m(2), m(2));
    }
    assert!(f.learned()[0].3);
    let of_realm = ["ALICE@CORP.LOCAL", "BOB@CORP.LOCAL"];
    assert_eq!(account_names(&f), of_realm);
    f.observed(A, &ntlm_corp("bob"), m(6), m(6));
    assert_eq!(account_names(&f), [of_realm[0], of_realm[1], "CORP\\BOB"]);
    assert_eq!(ntlm_logons(&f, "CORP\\BOB"), (1, 0));
}

#[test]
fn an_o5_of_an_unknown_domain_counts_on_an_account_that_exists() {
    let f = bound();
    let device = f.owner(1);
    f.observed(A, &radius_of("PC01\\alice", m(1)), m(1), m(1));
    f.observed(A, &radius_of("alice", m(2)), m(2), m(2));
    assert_eq!(account_names(&f), ["ALICE", "PC01\\ALICE"]);
    let today = date_of(CAPPED).unwrap();
    for (domain, name) in [("PC01", "PC01\\ALICE"), ("", "ALICE")] {
        f.enqueue(A, &o5(CLIENT, domain, "alice", true, KDC), m(3), m(3));
        f.enqueue(A, &o5(CLIENT, domain, "alice", false, KDC), m(4), m(4));
        f.apply_at(A, NOON, CAPPED);
        assert_eq!(ntlm_logons(&f, name), (1, 1), "{name}");
        let (account, _) = f.account(name);
        let evidence = f.account_evidence();
        let mut of_account = evidence.iter().filter(|((.., id), _)| *id == account);
        assert_eq!(
            of_account
                .next()
                .map(|((_, ip, time, _), source)| (*ip, *time, *source)),
            Some((ip(CLIENT), m(3), AccountEvidenceSource::Ntlm))
        );
        assert_eq!(of_account.next(), None);
        let uses = super::super::super::super::super::DAI_ACCOUNT_DEVICES;
        let key = super::super::super::super::account_device::account_device_key(
            CUSTOMER, account, device,
        );
        assert!(f.rows(uses).iter().any(|(stored, _)| **stored == *key));
    }
    // Neither another name of the domain nor the bare name of another is its own.
    f.enqueue(A, &o5(CLIENT, "PC02", "alice", true, KDC), m(4), m(4));
    f.apply_at(A, NOON, CAPPED);
    assert_eq!(account_names(&f), ["ALICE", "PC01\\ALICE"]);
    assert_eq!(f.account_evidence().len(), 2);
    assert_eq!(
        f.server_counter(DaiCounterKind::AccountsCreated, today, KDC),
        0
    );
}

#[test]
fn the_domain_of_this_computer_is_never_learned_known_or_mapped() {
    let f = bound();
    let of_this = |user: &str, success| o5(CLIENT, ".", user, success, KDC);
    for user in ["alice", "bob"] {
        f.observed(A, &of_this(user, true), m(1), m(1));
        f.observed(A, &krb_local(user), m(1), m(1));
        f.observed(
            A,
            &o5(CLIENT, "CORP", &format!(".\\{user}"), true, KDC),
            m(2),
            m(2),
        );
    }
    assert_eq!(f.learned(), []);
    let pending = f.pending_logons();
    assert!(
        pending
            .iter()
            .all(|(_, kind, _)| *kind == PendingKind::Kerberos)
    );
    let of_realm = ["ALICE@CORP.LOCAL", "BOB@CORP.LOCAL"];
    assert_eq!(account_names(&f), of_realm);

    // The mapping is stored, and applies to an O6 but not to an O5.
    f.map(&[mapping(".", LOCAL)], NOON);
    assert_eq!(f.netbios().entries, [mapping(".", LOCAL)]);
    for success in [true, false] {
        f.observed(A, &of_this("alice", success), m(6), m(6));
    }
    assert_eq!(account_names(&f), of_realm);
    assert_eq!(ntlm_logons(&f, of_realm[0]), (0, 0));
    let rdp = o6(CLIENT, DaiAccountSource::Rdp, ".\\alice", None);
    f.observed(A, &rdp, m(7), m(7));
    let logons = f.logons_of(f.account(of_realm[0]).0);
    assert!(
        logons
            .iter()
            .any(|(key, _)| key.protocol == LogonProtocol::Rdp.number())
    );
}
