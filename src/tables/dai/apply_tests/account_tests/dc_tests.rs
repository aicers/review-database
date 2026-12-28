//! Tests of the records of domain controller logs: which endpoints are believed,
//! what waits, the accounts, SIDs, counts and evidence of the tickets, and their
//! reads, retention and deletion.

use std::collections::BTreeSet;

use review_protocol::types::{
    DaiHostConfirmation, DaiHostGroupRow, DaiHostLogonPhase, DaiHostLogonWay, DaiHostObservation,
    DaiHostObservationBatch, DaiHostObservationBody, DaiHostOsFamily, DaiHostOsRow, DaiHostRows,
    DaiHostSession, DaiHostSnapshot, DaiHostSnapshotDigest, DaiHostTable, DaiHostTicket,
    HostAccountName,
};

use super::super::super::{
    account::DC_ACCOUNT_CAP,
    account_change::{AccountEdits, ChangeOrigin},
    account_sid::AccountSid,
    classify::Classifier,
    device::DeviceEdits,
    domain_controller::{DomainRow, Released},
    host::{ObservationId, ObservationRow, State},
    observation::endpoint_counter_key,
    set_before_commit_hook,
};
use super::*;
use crate::{
    DaiAuditPolicyState, DaiConfigError, DaiDomainController, DaiEndpointHardware,
    DaiEndpointReport, DaiEndpointReportTimes, DaiHostSnapshotOutcome, DaiStatedDomain,
    HostNetworkGroup, OwnedNetwork, SentaEndpoint,
    event::NetworkType,
    tables::{
        DAI_ACCOUNT_SIDS, DAI_DOMAINS, DAI_HOST_EVIDENCE, DAI_HOST_OBSERVATIONS, deserialize,
    },
};

mod domain_tests;
mod machine_tests;
mod privilege_tests;
mod ticket_tests;

/// The SID of the domain of these tests, and its DNS name.
const SID: &str = "S-1-5-21-1-2-3";
const DNS: &str = "CORP.EXAMPLE.COM";
/// The endpoint most tests are about, another one, and one of [`OTHER`].
const DC: u128 = 1;
const DC2: u128 = 2;
const THEIRS: u128 = 9;
const CONTROLLER: Option<&str> = Some("domain_controller");
/// The first time the daily caps apply.
const CAPPED: i64 = NOON - HOUR + 7 * DAY;
const TGT: DaiHostTicket = DaiHostTicket::Tgt {
    preauth_type: Some(2),
};

// ---- Helpers ----

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

/// Returns the SID of the account with the last part `rid` in the domain.
fn sid(rid: u32) -> String {
    format!("{SID}-{rid}")
}

fn put_endpoint(f: &Fixture, n: u128, customer_id: u32) {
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
                host_name: "corp".to_string(),
                os: "os".to_string(),
                senta_version: "1.0.0".to_string(),
                bundle: "bundle".to_string(),
                enrolled_at: 1,
                last_connected_at: 1,
                connected: true,
            },
        )
        .unwrap();
    txn.commit().unwrap();
}

/// Returns [`setup`] with a default site, `10.0.0.0/8` as the internal network and
/// the endpoints 1 to 4 of [`CUSTOMER`], all with the host name `corp`, and
/// [`THEIRS`].
fn directory() -> Fixture {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    let group = HostNetworkGroup::new(Vec::new(), vec!["10.0.0.0/8".parse().unwrap()], Vec::new());
    let network = OwnedNetwork {
        name: "intranet".to_string(),
        network_type: NetworkType::Intranet,
        group,
    };
    f.store
        .customer_networks_map()
        .replace(CUSTOMER, 1, vec![network])
        .unwrap();
    for n in 1..=4 {
        put_endpoint(&f, n, CUSTOMER);
    }
    put_endpoint(&f, THEIRS, OTHER);
    f
}

/// Returns [`directory`] whose endpoint [`DC`] is a confirmed domain controller
/// that states the domain since [`NOON`].
fn domain() -> Fixture {
    let f = directory();
    f.controller(DC, DNS, NOON);
    f
}

fn os_rows(role: Option<&str>, domain: Option<&str>) -> DaiHostRows {
    DaiHostRows::Os(vec![DaiHostOsRow {
        name: None,
        version: None,
        build: None,
        last_boot: None,
        kernel_release: None,
        edition: None,
        install_time: None,
        domain: domain.map(str::to_string),
        domain_role: role.map(str::to_string),
    }])
}

fn group_rows(sids: &[&str]) -> DaiHostRows {
    let group = |sid: &&str| DaiHostGroupRow {
        name: None,
        sid: Some((*sid).to_string()),
        gid: None,
        privileged: None,
        members: None,
        member_names: None,
    };
    DaiHostRows::Group(sids.iter().map(group).collect())
}

fn table_of(n: u128, rows: DaiHostRows, taken_at: i64, partial: bool) -> DaiHostSnapshot {
    DaiHostSnapshot {
        customer_id: CUSTOMER,
        endpoint: id(n),
        taken_at,
        host_name: "corp".to_string(),
        content_hash: format!("{rows:?}"),
        partial,
        part: 0,
        part_count: 1,
        rows,
    }
}

fn store_table_in(dai: &Dai<'_>, table: &DaiHostSnapshot) {
    let outcome = dai.store_host_snapshot(table, table.taken_at).unwrap();
    assert_eq!(outcome, DaiHostSnapshotOutcome::Stored);
}

/// A ticket, by default a ticket-granting one of `CORP\alice` from `10.0.0.1` in
/// the log of [`DC`], seen once at [`NOON`].
#[derive(Clone, Copy, Debug)]
struct Tk {
    endpoint: u128,
    name: &'static str,
    domain: Option<&'static str>,
    rid: Option<u32>,
    client: &'static str,
    kind: DaiHostTicket,
    first: i64,
    last: i64,
    count: u32,
}

const ALICE: Tk = Tk {
    endpoint: DC,
    name: "alice",
    domain: Some("CORP"),
    rid: Some(1104),
    client: "10.0.0.1",
    kind: TGT,
    first: NOON,
    last: NOON,
    count: 1,
};

impl Tk {
    fn at(self, time: i64) -> Self {
        Self {
            first: time,
            last: time,
            ..self
        }
    }

    fn observation(&self) -> DaiHostObservation {
        DaiHostObservation {
            endpoint: id(self.endpoint),
            first_seen: self.first,
            last_seen: self.last,
            count: self.count,
            body: DaiHostObservationBody::DcKerberos {
                account: HostAccountName {
                    name: self.name.to_string(),
                    domain: self.domain.map(str::to_string),
                    sid: self.rid.map(sid),
                },
                client_ip: ip(self.client),
                ticket: self.kind,
            },
        }
    }
}

fn batch(
    kind: Kind,
    slot_start: i64,
    send_id: u64,
    observations: Vec<DaiHostObservation>,
) -> DaiHostObservationBatch {
    DaiHostObservationBatch {
        customer_id: CUSTOMER,
        kind,
        slot_start,
        send_id,
        part: 0,
        part_count: 1,
        observations,
    }
}

fn send_in(dai: &Dai<'_>, tickets: &[Tk], send_id: u64, now: i64) {
    let slot = slot_floor(tickets[0].first).unwrap();
    let observations = tickets.iter().map(Tk::observation).collect();
    let batch = batch(Kind::DcLog, slot, send_id, observations);
    assert_eq!(dai.store_host_observations(&batch, now).unwrap(), 0);
}

fn process_in(dai: &Dai<'_>, endpoints: &[u128], now: i64) {
    let endpoints: Vec<Uuid> = endpoints.iter().copied().map(id).collect();
    let mut times = DaiEndpointReportTimes::default();
    dai.process_endpoints(CUSTOMER, &endpoints, &mut times, now)
        .unwrap();
}

impl Fixture {
    fn put_os(&self, n: u128, role: Option<&str>, domain: Option<&str>, taken_at: i64) {
        let table = table_of(n, os_rows(role, domain), taken_at, false);
        store_table_in(&self.dai(), &table);
    }

    fn groups(&self, n: u128, sids: &[&str], taken_at: i64, partial: bool) {
        let table = table_of(n, group_rows(sids), taken_at, partial);
        store_table_in(&self.dai(), &table);
    }

    /// Makes endpoint `n` a confirmed domain controller that states `name` for the
    /// domain, by tables taken and received at `time`.
    fn controller(&self, n: u128, name: &str, time: i64) {
        self.put_os(n, CONTROLLER, Some(name), time);
        self.groups(n, &["S-1-5-32-544", &sid(512)], time, false);
    }

    /// Has endpoint `n` confirm its stored `table` at `time`.
    fn confirm(&self, n: u128, table: DaiHostTable, time: i64) {
        let stored = self.store.dai_host_state(CUSTOMER, id(n), table).unwrap();
        let confirmation = DaiHostConfirmation {
            customer_id: CUSTOMER,
            snapshots: vec![DaiHostSnapshotDigest {
                endpoint: id(n),
                table,
                taken_at: time,
                content_hash: stored.unwrap().content_hash,
            }],
        };
        let missing = self.store.confirm_dai_host_snapshots(&confirmation, time);
        assert_eq!(missing.unwrap(), []);
    }

    /// Turns `HostState` on or off.
    fn host_state(&self, on: bool) {
        let mut kinds = vec![Kind::DcLog, Kind::WindowsLogon, Kind::LinuxLogon];
        if on {
            kinds.push(Kind::HostState);
        }
        self.update_settings(|update| update.host_kinds = Some(kinds));
    }

    fn deny(&self, n: u128, denied: bool) {
        self.store
            .set_dai_domain_controller_denied(CUSTOMER, id(n), denied, NOON)
            .unwrap();
    }

    fn apply_dc_log(&self, now: i64) {
        while self
            .store
            .apply_dai_host_observations(CUSTOMER, 500, now)
            .unwrap()
        {}
    }

    fn process_dc(&self, endpoints: &[u128], now: i64) {
        process_in(&self.dai(), endpoints, now);
    }

    /// Stores and applies `tickets`, all of one slot, at `now`.
    fn tickets_at(&self, tickets: &[Tk], now: i64) {
        static SEND: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(100);
        let send_id = SEND.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        send_in(&self.dai(), tickets, send_id, now);
        self.apply_dc_log(now);
    }

    fn ticket(&self, ticket: &Tk) {
        self.tickets_at(&[*ticket], ticket.last);
    }

    /// Returns the number of records of domain controller logs in `state`.
    fn records_in(&self, state: State) -> usize {
        self.rows_of(DAI_HOST_OBSERVATIONS, CUSTOMER)
            .into_iter()
            .map(|(key, _)| ObservationId::decode(&key).unwrap())
            .filter(|(id, stored)| id.kind == Kind::DcLog && *stored == state)
            .count()
    }

    fn account_list(&self) -> Vec<String> {
        self.accounts().into_keys().collect()
    }

    /// Returns the rows of a table keyed by customer and a text.
    fn by_sid<T: serde::de::DeserializeOwned>(&self, family: &str) -> BTreeMap<String, T> {
        self.name_index(family).into_iter().collect()
    }

    /// Returns the name of the account of each SID, by the last part of that, and
    /// when it was seen.
    fn sids(&self) -> BTreeMap<String, (String, i64)> {
        let names: BTreeMap<Uuid, String> = self
            .accounts()
            .into_iter()
            .map(|(name, (id, _))| (id, name))
            .collect();
        self.by_sid::<AccountSid>(DAI_ACCOUNT_SIDS)
            .into_iter()
            .map(|(sid, row)| {
                let rid = sid.rsplit('-').next().unwrap().to_string();
                (rid, (names[&row.account].clone(), row.seen))
            })
            .collect()
    }

    /// Returns the name and the time of the domain, if it is known.
    fn stated(&self) -> Option<(String, i64)> {
        let mut domains = self.by_sid::<DomainRow>(DAI_DOMAINS);
        let row = domains.remove(SID);
        assert_eq!(domains, BTreeMap::new());
        row.map(|row| (row.name, row.stated))
    }

    /// Returns what the status shows of endpoint `n` at `now`.
    fn shown(&self, n: u128, now: i64) -> Option<DaiDomainController> {
        self.store
            .dai_host_collection_status(CUSTOMER, now)
            .unwrap()
            .domain_controllers
            .into_iter()
            .find(|shown| shown.endpoint == id(n))
    }

    /// Creates a device with the MAC `mac` at `addr` at `time` and puts endpoint `n`
    /// on it.
    fn host_on(&self, n: u128, mac: u8, addr: &'static str, time: i64) -> Uuid {
        let secs = Some(30 * 86_400);
        let lease = Lease {
            secs,
            ..Lease::ack(time, addr, mac)
        };
        self.applied(A, &lease);
        let device = self.owner(mac);
        let dai = self.dai();
        dai.write(|txn| {
            let mut edits = DeviceEdits::default();
            dai.put_endpoint_on(txn, CUSTOMER, id(n), device, time, &mut edits)?;
            let source = ChangeSource::Observation(23);
            edits.flush(&dai, txn, CUSTOMER, source, time, &Classifier::new(time))
        })
        .unwrap();
        device
    }

    /// Returns the logon counts of the tickets: account, source, target, successes.
    fn ticket_counts(&self) -> Vec<(String, String, String, u64)> {
        let names: BTreeMap<Uuid, String> = self
            .accounts()
            .into_iter()
            .map(|(name, (id, _))| (id, name))
            .collect();
        self.logons()
            .into_iter()
            .filter(|(key, _)| key.protocol == 12)
            .map(|(key, row)| {
                assert_eq!((row.failure, row.unknown), (0, 0));
                (
                    names[&key.account].clone(),
                    key.source,
                    key.target,
                    row.success,
                )
            })
            .collect()
    }
}

// ---- Which endpoints are believed ----

/// What the ticket of a user did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Effect {
    None,
    /// All but the SID.
    NoSid,
    All,
    Waits,
}

fn effect_of(f: &Fixture) -> Effect {
    let sids = f.sids().len();
    match (f.account_list().len(), f.records_in(State::Waiting)) {
        (0, 0) => {
            assert_eq!(
                (sids, f.account_evidence().len(), f.logons().len()),
                (0, 0, 0)
            );
            assert_eq!(f.records_in(State::Applied), 1);
            Effect::None
        }
        (0, 1) => Effect::Waits,
        (1, 0) if sids == 1 => Effect::All,
        (1, 0) => Effect::NoSid,
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_first_rule_that_matches_decides() {
    use Effect::{All, NoSid, None as Nothing, Waits};
    let other = Some("member_server");
    // Denied, the role of the usable os table if there is one, whether HostState is
    // on.
    for (denied, os, on, effect) in [
        (true, None, true, Nothing),
        (true, None, false, Nothing),
        (true, Some(CONTROLLER), true, Nothing),
        (true, Some(CONTROLLER), false, Nothing),
        (true, Some(other), true, Nothing),
        (false, Some(other), true, Nothing),
        (false, Some(other), false, Nothing),
        (false, Some(None), true, Nothing),
        (false, Some(None), false, Nothing),
        (false, Some(CONTROLLER), true, All),
        (false, Some(CONTROLLER), false, NoSid),
        (false, None, false, NoSid),
        (false, None, true, Waits),
    ] {
        let f = directory();
        if let Some(role) = os {
            f.put_os(DC, role, Some(DNS), NOON);
        }
        f.host_state(on);
        if denied {
            f.deny(DC, true);
        }
        f.ticket(&ALICE);
        assert_eq!(effect_of(&f), effect, "{denied} {os:?} {on}");
    }
}

#[test]
fn an_os_table_counts_for_30_days_and_not_while_the_key_is_duplicated() {
    for (role, inside, after) in [
        (CONTROLLER, Effect::All, Effect::Waits),
        (Some("workstation"), Effect::None, Effect::Waits),
    ] {
        for (late, effect) in [(0, inside), (1, after)] {
            let f = directory();
            f.put_os(DC, role, Some(DNS), NOON);
            f.tickets_at(&[ALICE], NOON + 30 * DAY + late);
            assert_eq!(effect_of(&f), effect, "{role:?} {late}");
        }
        // The key counts as duplicated until NOON.
        for (late, effect) in [(0, after), (1, inside)] {
            let f = directory();
            f.store
                .record_dai_duplicate_key(id(DC), NOON - DAY, NOON - HOUR)
                .unwrap();
            f.put_os(DC, role, Some(DNS), NOON + late);
            f.tickets_at(&[ALICE], NOON + HOUR);
            assert_eq!(effect_of(&f), effect, "{role:?} {late}");
        }
    }
}

#[test]
fn a_change_of_group_members_follows_the_rules_and_does_nothing() {
    for (os, state) in [
        (None, State::Waiting),
        (Some(CONTROLLER), State::Applied),
        (Some(None), State::Applied),
    ] {
        let f = directory();
        if let Some(role) = os {
            f.put_os(DC, role, Some(DNS), NOON);
        }
        let before = f.rows(super::super::super::super::DAI_LOGONS).len();
        let change = DaiHostObservation {
            body: DaiHostObservationBody::DcGroupMember {
                group_sid: sid(512),
                member_sid: sid(1104),
                added: true,
                actor: HostAccountName {
                    name: "admin".to_string(),
                    domain: Some("CORP".to_string()),
                    sid: Some(sid(500)),
                },
                time: Some(NOON),
            },
            ..ALICE.observation()
        };
        let batch = batch(Kind::DcLog, NOON, 1, vec![change]);
        f.store.store_dai_host_observations(&batch, NOON).unwrap();
        f.apply_dc_log(NOON);
        assert_eq!(f.records_in(state), 1, "{os:?}");
        assert_eq!(f.account_list(), Vec::<String>::new());
        assert_eq!(f.logons().len(), before);
    }
}

// ---- Denying ----

#[test]
fn a_denial_stops_new_records_only_and_can_be_taken_back() {
    let f = domain();
    f.ticket(&ALICE);
    let (accounts, sids, stated) = (f.accounts(), f.sids(), f.stated());
    f.deny(DC, true);
    let bob = Tk {
        name: "bob",
        rid: Some(1105),
        ..ALICE.at(m(5))
    };
    f.ticket(&bob);
    f.ticket(&ALICE.at(m(5)));
    assert_eq!(
        (f.accounts(), f.sids(), f.stated()),
        (accounts, sids, stated)
    );
    assert_eq!(f.records_in(State::Applied), 3);
    let shown = f.shown(DC, m(5)).unwrap();
    assert_eq!(
        (shown.confirmed, shown.denied, shown.domain),
        (false, true, None)
    );

    f.deny(DC, false);
    f.apply_dc_log(m(6));
    assert_eq!(
        f.account_list().len(),
        1,
        "what was applied is not looked at again"
    );
    f.ticket(&bob.at(m(10)));
    assert_eq!(
        f.account_list(),
        ["ALICE@CORP.EXAMPLE.COM", "BOB@CORP.EXAMPLE.COM"]
    );
}

#[test]
fn only_an_endpoint_of_the_customer_can_be_denied() {
    let f = directory();
    for n in [THEIRS, 77] {
        for denied in [true, false] {
            let refused = f
                .store
                .set_dai_domain_controller_denied(CUSTOMER, id(n), denied, NOON)
                .unwrap_err();
            assert_eq!(
                refused.downcast_ref(),
                Some(&DaiConfigError::UnknownEndpoint { endpoint: id(n) })
            );
        }
    }
    let none = f.rows(super::super::super::super::DAI_ENDPOINTS);
    assert_eq!(none, []);
    // Taking back a mark that is not there writes nothing.
    f.deny(DC, false);
    assert_eq!(f.rows(super::super::super::super::DAI_ENDPOINTS), []);
}

// ---- Waiting ----

#[test]
fn records_wait_for_the_os_table_and_are_applied_once() {
    for (role, names, successes) in [
        (CONTROLLER, vec!["CORP\\ALICE".to_string()], 1),
        (Some("workstation"), Vec::new(), 0),
        (None, Vec::new(), 0),
    ] {
        let f = directory();
        f.host_on(DC, 1, "10.0.0.250", NOON);
        f.ticket(&ALICE);
        assert_eq!(f.records_in(State::Waiting), 1);
        // Nothing tells yet.
        f.process_dc(&[DC], m(1));
        assert_eq!(f.records_in(State::Waiting), 1);
        f.put_os(DC, role, Some(DNS), m(2));
        f.process_dc(&[DC], m(2));
        assert_eq!(f.records_in(State::Unapplied), 1);
        for minute in 3..5 {
            f.apply_dc_log(m(minute));
            f.process_dc(&[DC], m(minute));
        }
        assert_eq!(f.records_in(State::Applied), 1);
        assert_eq!(f.account_list(), names, "{role:?}");
        let counted: u64 = f.ticket_counts().iter().map(|(.., logons)| logons).sum();
        assert_eq!(counted, successes);
    }
}

#[test]
fn a_confirmation_that_makes_an_old_table_usable_releases_the_records() {
    let f = directory();
    f.put_os(DC, CONTROLLER, Some(DNS), NOON - 40 * DAY);
    f.ticket(&ALICE);
    f.process_dc(&[DC], m(1));
    assert_eq!(f.records_in(State::Waiting), 1);
    f.confirm(DC, DaiHostTable::Os, m(2));
    f.process_dc(&[DC], m(2));
    f.apply_dc_log(m(3));
    assert_eq!(f.account_list(), ["CORP\\ALICE"]);
}

#[test]
fn turning_host_state_off_releases_the_records_of_the_endpoints_processed() {
    let f = directory();
    f.ticket(&ALICE);
    f.ticket(&Tk {
        endpoint: DC2,
        name: "bob",
        ..ALICE
    });
    f.host_state(false);
    f.process_dc(&[DC], m(1));
    let states = [State::Waiting, State::Unapplied].map(|state| f.records_in(state));
    assert_eq!(states, [1, 1]);
    f.apply_dc_log(m(1));
    f.process_dc(&[DC2], m(2));
    f.apply_dc_log(m(2));
    assert_eq!(f.account_list(), ["CORP\\ALICE", "CORP\\BOB"]);
    assert_eq!(f.sids(), BTreeMap::new());
}

#[test]
fn more_records_than_a_transaction_releases_are_all_released_at_once() {
    let f = directory();
    let count = ROWS_PER_TRANSACTION * 2 + 1;
    let tickets: Vec<Tk> = (0..count)
        .map(|n| Tk {
            rid: Some(u32::try_from(n).unwrap()),
            ..ALICE
        })
        .collect();
    send_in(&f.dai(), &tickets, 1, NOON);
    f.apply_dc_log(NOON);
    assert_eq!(f.records_in(State::Waiting), count);
    let commits = Rc::new(Cell::new(0));
    f.put_os(DC, Some("workstation"), None, m(1));
    // A denial does not keep them.
    f.deny(DC, true);
    let seen = Rc::clone(&commits);
    set_before_commit_hook(Box::new(move |_| seen.set(seen.get() + 1)));
    f.process_dc(&[DC], m(1));
    assert_eq!(commits.get(), 1);
    assert_eq!(f.records_in(State::Waiting), 0);
    assert_eq!(f.records_in(State::Unapplied), count);
}

#[test]
fn a_release_is_bounded_and_goes_on_after_an_interruption() {
    let f = directory();
    let tickets = [1, 2, 3, 4, 5].map(|rid| Tk {
        rid: Some(rid),
        ..ALICE
    });
    f.tickets_at(&tickets, NOON);
    f.put_os(DC, CONTROLLER, Some(DNS), m(1));
    let dai = f.dai();
    let release = |released: Released| {
        let (count, next) = dai
            .write(|txn| {
                let endpoint = (CUSTOMER, id(DC));
                dai.release_dc_records(txn, endpoint, None, 2, || Ok(released))
            })
            .unwrap();
        (count, next.is_some())
    };
    assert_eq!(release(Released::None), (0, false));
    assert_eq!(f.records_in(State::Waiting), 5);
    assert_eq!(release(Released::All), (2, true));
    assert_eq!(f.records_in(State::Waiting), 3);
    // The next processing releases the rest without another table.
    f.process_dc(&[DC], m(2));
    assert_eq!(f.records_in(State::Waiting), 0);
    assert_eq!(f.records_in(State::Unapplied), 5);
}

#[test]
fn records_wait_longer_than_a_day_beside_the_ends_of_logons() {
    let f = directory();
    f.ticket(&ALICE);
    let end = |time: i64| {
        let observation = DaiHostObservation {
            endpoint: id(DC),
            first_seen: time,
            last_seen: time,
            count: 1,
            body: DaiHostObservationBody::Logon {
                os: DaiHostOsFamily::Windows,
                way: DaiHostLogonWay::Console,
                phase: DaiHostLogonPhase::End,
                account: HostAccountName {
                    name: String::new(),
                    domain: None,
                    sid: None,
                },
                session: Some(DaiHostSession::Windows { logon_id: 7 }),
                linked_session: None,
                remote_ip: None,
                time: Some(time),
            },
        };
        batch(
            Kind::WindowsLogon,
            slot_floor(time).unwrap(),
            1,
            vec![observation],
        )
    };
    for (days, now) in [(0, NOON), (2, NOON + 2 * DAY), (4, NOON + 4 * DAY)] {
        f.store.store_dai_host_observations(&end(now), now).unwrap();
        f.apply_dc_log(now);
        f.process_dc(&[DC], now);
        assert_eq!(f.records_in(State::Waiting), 1, "after {days} days");
    }
    // Its row still has the time it began to wait.
    let since: Vec<Option<i64>> = f
        .rows_of(DAI_HOST_OBSERVATIONS, CUSTOMER)
        .into_iter()
        .filter(|(key, _)| ObservationId::decode(key).unwrap().0.kind == Kind::DcLog)
        .map(|(_, value)| deserialize::<ObservationRow>(&value).unwrap().waiting_since)
        .collect();
    assert_eq!(since, [Some(NOON)]);
    f.put_os(DC, CONTROLLER, Some(DNS), NOON + 4 * DAY);
    f.process_dc(&[DC], NOON + 4 * DAY);
    f.apply_dc_log(NOON + 4 * DAY);
    assert_eq!(f.account_list(), ["CORP\\ALICE"]);
}

#[test]
fn a_denial_releases_nothing_and_counts_when_a_record_is_applied() {
    let f = directory();
    f.ticket(&ALICE);
    f.deny(DC, true);
    f.process_dc(&[DC], m(1));
    assert_eq!(f.records_in(State::Waiting), 1);
    f.put_os(DC, CONTROLLER, Some(DNS), m(2));
    f.process_dc(&[DC], m(2));
    f.apply_dc_log(m(2));
    assert_eq!(effect_of(&f), Effect::None);
}

#[test]
fn a_waiting_record_is_deleted_7_days_after_its_receipt() {
    let f = directory();
    send_in(&f.dai(), &[ALICE], 1, NOON);
    f.apply_dc_log(NOON + 7 * DAY);
    assert_eq!(f.records_in(State::Waiting), 1);
    f.retention(NOON + 7 * DAY);
    assert_eq!(f.records_in(State::Waiting), 1);
    f.retention(NOON + 7 * DAY + 1);
    assert_eq!(f.count(DAI_HOST_OBSERVATIONS), 0);
}

#[test]
fn records_are_released_with_device_identification_off_too() {
    let off = |f: &Fixture| {
        f.update_settings(|update| update.device_account_identification = false);
    };
    // By HostState turned off, more than one transaction releases.
    let f = directory();
    let count = ROWS_PER_TRANSACTION + 1;
    let tickets: Vec<Tk> = (0..count)
        .map(|n| Tk {
            rid: Some(u32::try_from(n).unwrap()),
            ..ALICE
        })
        .collect();
    f.tickets_at(&tickets, NOON);
    off(&f);
    f.process_dc(&[DC], m(1));
    assert_eq!(f.records_in(State::Waiting), count, "nothing tells yet");
    f.update_settings(|update| {
        update.device_account_identification = false;
        update.host_kinds = Some(vec![Kind::DcLog]);
    });
    f.process_dc(&[DC], m(2));
    let states = [State::Waiting, State::Unapplied].map(|state| f.records_in(state));
    assert_eq!(states, [0, count]);
    f.apply_dc_log(m(2));
    assert_eq!(f.account_list(), ["CORP\\ALICE"]);
    drop(f);

    // By an os table, and nothing else is written.
    let f = directory();
    f.ticket(&ALICE);
    f.put_os(DC, CONTROLLER, Some(DNS), m(1));
    off(&f);
    let endpoints = f.rows(super::super::super::super::DAI_ENDPOINTS);
    f.process_dc(&[DC], m(2));
    assert_eq!(f.records_in(State::Unapplied), 1);
    assert_eq!(f.rows(super::super::super::super::DAI_ENDPOINTS), endpoints);
    f.apply_dc_log(m(2));
    assert_eq!(effect_of(&f), Effect::All);
}

// ---- At the same time ----

#[test]
fn an_application_conflicts_with_a_table_a_denial_and_the_settings() {
    // What commits right before the application does, whether the record waits then,
    // and the accounts there are once the endpoint was processed.
    type Racer = fn(&Dai<'_>);
    let os: Racer = |dai| {
        store_table_in(
            dai,
            &table_of(DC, os_rows(CONTROLLER, Some(DNS)), NOON, false),
        );
    };
    let member: Racer = |dai| {
        store_table_in(dai, &table_of(DC, os_rows(None, None), NOON, false));
    };
    let deny: Racer = |dai| dai.set_dc_denied(CUSTOMER, id(DC), true, NOON).unwrap();
    let off: Racer = |dai| {
        let stored = dai.settings(CUSTOMER).unwrap();
        let update = DaiSettingsUpdate {
            device_account_identification: true,
            observation_kinds: stored.enabled_observation_kinds(),
            inactivity_multiplier: stored.inactivity_multiplier,
            no_lease_inactivity_secs: stored.no_lease_inactivity_secs,
            evidence_aging_secs: stored.evidence_aging_secs,
            kerberos_preauth_realms: stored.kerberos_preauth_realms.clone(),
            coverage_alert_percent: None,
            history_retention_days: None,
            host_kinds: Some(vec![Kind::DcLog]),
        };
        dai.set_settings(CUSTOMER, stored.revision, &update, &NOON)
            .unwrap();
    };
    for (name, racer, accounts) in [
        ("a table", os, 1),
        ("another role", member, 0),
        ("a denial", deny, 0),
        ("HostState off", off, 1),
    ] {
        let f = directory();
        send_in(&f.dai(), &[ALICE], 1, NOON);
        set_before_commit_hook(Box::new(move |db| racer(&open_dai(db))));
        f.apply_dc_log(NOON);
        assert_eq!(f.records_in(State::Waiting), 0, "{name}");
        assert_eq!(f.account_list().len(), accounts, "{name}");
    }
}

#[test]
fn a_release_racing_an_application_or_retention_leaves_every_record_in_one_state() {
    let f = directory();
    f.ticket(&ALICE);
    f.put_os(DC, CONTROLLER, Some(DNS), m(1));
    // Another record arrives and is applied while the first is released.
    set_before_commit_hook(Box::new(|db| {
        let dai = open_dai(db);
        send_in(&dai, &[ALICE.at(m(5))], 2, m(5));
        dai.apply_host_observations(CUSTOMER, 500, m(5)).unwrap();
    }));
    let dai = f.dai();
    dai.release_dc_log(CUSTOMER, &[id(DC)], m(5)).unwrap();
    let states = [State::Waiting, State::Unapplied, State::Applied].map(|s| f.records_in(s));
    assert_eq!(states, [0, 1, 1]);
    drop(f);

    let f = directory();
    f.ticket(&ALICE);
    f.host_state(false);
    let late = NOON + 7 * DAY + 1;
    set_before_commit_hook(Box::new(move |db| {
        open_dai(db).apply_whole_retention(late).unwrap();
    }));
    f.dai().release_dc_log(CUSTOMER, &[id(DC)], late).unwrap();
    assert_eq!(f.count(DAI_HOST_OBSERVATIONS), 0);
}

// ---- Status ----

#[test]
fn the_status_shows_the_domain_controllers() {
    let f = domain();
    // One that is not to be shown.
    f.put_os(3, Some("workstation"), Some(DNS), NOON);
    assert_eq!(f.shown(3, NOON), None);
    let expected = DaiDomainController {
        endpoint: id(DC),
        confirmed: true,
        denied: false,
        first_confirmed: Some(NOON),
        last_seen: None,
        audit_policy: None,
        domain: Some(DaiStatedDomain {
            sid: SID.to_string(),
            name: DNS.to_string(),
            differs: false,
        }),
    };
    assert_eq!(f.shown(DC, NOON), Some(expected.clone()));

    for policy in [
        DaiAuditPolicyState::Applied,
        DaiAuditPolicyState::ManagedByGpo,
        DaiAuditPolicyState::Off,
        DaiAuditPolicyState::Other,
    ] {
        let report = DaiEndpointReport {
            endpoint: id(DC),
            received_at: m(1),
            hardware: DaiEndpointHardware {
                machine_id_hash: [1; 32],
                smbios_uuid: None,
                smbios_serial: None,
            },
            audit_policy: policy,
            os_family: DaiHostOsFamily::Windows,
            addresses: Vec::new(),
        };
        f.store.store_dai_endpoint_report(&report).unwrap();
        let shown = f.shown(DC, m(1)).unwrap();
        assert_eq!(shown.audit_policy, Some(policy));
    }

    // Once its tables are too old it is none any more, but still shown, and a later
    // confirmation does not change when it was first one.
    let late = NOON + 31 * DAY;
    let shown = f.shown(DC, late).unwrap();
    assert_eq!((shown.confirmed, shown.domain), (false, None));
    assert_eq!(shown.first_confirmed, Some(NOON));
    f.confirm(DC, DaiHostTable::Os, late);
    let shown = f.shown(DC, late).unwrap();
    assert_eq!((shown.confirmed, shown.first_confirmed), (true, Some(NOON)));
}

#[test]
fn the_status_shows_the_latest_record_at_most_an_hour_late() {
    let f = domain();
    f.ticket(&ALICE);
    let seen = |time| f.shown(DC, time).unwrap().last_seen;
    assert_eq!(seen(NOON), Some(NOON));
    // One left to apply counts at once.
    send_in(&f.dai(), &[ALICE.at(m(60))], 7, m(60));
    assert_eq!(seen(m(60)), Some(m(60)));
    f.apply_dc_log(m(60));
    assert_eq!(seen(m(60)), Some(NOON), "an hour is not written");
    f.ticket(&ALICE.at(m(65)));
    assert_eq!(seen(m(65)), Some(m(65)));
    f.ticket(&ALICE.at(m(5)));
    assert_eq!(seen(m(65)), Some(m(65)));
}

#[test]
fn an_endpoint_used_while_host_state_was_off_or_denied_is_shown() {
    let f = directory();
    f.host_state(false);
    f.ticket(&ALICE);
    f.deny(DC2, true);
    let shown: Vec<_> = f
        .store
        .dai_host_collection_status(CUSTOMER, NOON)
        .unwrap()
        .domain_controllers
        .into_iter()
        .map(|dc| {
            (
                dc.endpoint,
                dc.confirmed,
                dc.denied,
                dc.first_confirmed,
                dc.last_seen,
            )
        })
        .collect();
    assert_eq!(
        shown,
        [
            (id(DC), false, false, None, Some(NOON)),
            (id(DC2), false, true, None, None)
        ]
    );
}

/// The time [`Fixture::update_settings`] saves at.
const SAVED: i64 = NOON - HOUR;

/// Returns [`directory`] with `HostState` off and three endpoints whose os tables
/// were stored while they were denied: [`DC`], a controller whose denial was taken
/// back, [`DC2`], one still denied, and 3, no controller, whose denial was taken back.
fn unrecorded() -> Fixture {
    let f = directory();
    for (n, role) in [
        (DC, CONTROLLER),
        (DC2, CONTROLLER),
        (3, Some("workstation")),
    ] {
        f.deny(n, true);
        f.put_os(n, role, Some(DNS), NOON);
    }
    f.host_state(false);
    f.deny(DC, false);
    f.deny(3, false);
    f
}

#[test]
fn turning_host_state_on_records_a_first_confirmation() {
    let f = unrecorded();
    assert_eq!(f.shown(DC, NOON), None);
    f.host_state(true);
    let shown = f.shown(DC, NOON).unwrap();
    assert_eq!(
        (shown.confirmed, shown.first_confirmed),
        (true, Some(SAVED))
    );
    let shown = f.shown(DC2, NOON).unwrap();
    assert_eq!((shown.confirmed, shown.first_confirmed), (false, None));
    assert_eq!(f.shown(3, NOON), None);
    // What is recorded and what is believed agree at once.
    f.ticket(&ALICE);
    assert_eq!(f.sids().len(), 1);

    // Neither the processing nor another save moves the time.
    let endpoints = f.rows(super::super::super::super::DAI_ENDPOINTS);
    f.process_dc(&[DC, DC2, 3], m(3));
    f.host_state(false);
    f.host_state(true);
    assert_eq!(f.rows(super::super::super::super::DAI_ENDPOINTS), endpoints);
}

#[test]
fn turning_host_state_on_confirms_no_controller_by_an_old_table() {
    let f = directory();
    f.deny(DC, true);
    f.put_os(DC, CONTROLLER, Some(DNS), SAVED - 30 * DAY - 1);
    f.host_state(false);
    f.deny(DC, false);
    f.host_state(true);
    assert_eq!(f.shown(DC, SAVED), None);
    f.confirm(DC, DaiHostTable::Os, NOON);
    assert_eq!(f.shown(DC, NOON).unwrap().first_confirmed, Some(NOON));
}

#[test]
fn taking_a_denial_back_records_a_first_confirmation() {
    let f = directory();
    f.deny(DC, true);
    f.put_os(DC, CONTROLLER, Some(DNS), NOON);
    assert_eq!(f.shown(DC, NOON).unwrap().first_confirmed, None);
    f.deny(DC, false);
    assert_eq!(f.shown(DC, NOON).unwrap().first_confirmed, Some(NOON));
}

#[test]
fn a_denial_taken_back_while_host_state_is_turned_on_records_the_confirmation() {
    // Whichever of the two commits first, the other sees it.
    let undeny = |dai: &Dai<'_>| dai.set_dc_denied(CUSTOMER, id(DC2), false, NOON).unwrap();
    let f = unrecorded();
    set_before_commit_hook(Box::new(move |db| {
        undeny(&open_dai(db));
    }));
    f.host_state(true);
    assert_eq!(f.shown(DC2, NOON).unwrap().first_confirmed, Some(SAVED));
    drop(f);

    let f = unrecorded();
    let stored = f.dai().settings(CUSTOMER).unwrap();
    let update = DaiSettingsUpdate {
        device_account_identification: true,
        observation_kinds: stored.enabled_observation_kinds(),
        inactivity_multiplier: stored.inactivity_multiplier,
        no_lease_inactivity_secs: stored.no_lease_inactivity_secs,
        evidence_aging_secs: stored.evidence_aging_secs,
        kerberos_preauth_realms: stored.kerberos_preauth_realms.clone(),
        coverage_alert_percent: None,
        history_retention_days: None,
        host_kinds: Some(vec![Kind::DcLog, Kind::HostState]),
    };
    set_before_commit_hook(Box::new(move |db| {
        open_dai(db)
            .set_settings(CUSTOMER, stored.revision, &update, &SAVED)
            .unwrap();
    }));
    undeny(&f.dai());
    assert_eq!(f.shown(DC2, NOON).unwrap().first_confirmed, Some(NOON));
}

// ---- Retention and deletion ----

#[test]
fn domains_and_sids_follow_the_history_period_of_their_customer() {
    let f = domain();
    f.store
        .dai()
        .set_settings(
            OTHER,
            0,
            &DaiSettingsUpdate {
                device_account_identification: true,
                observation_kinds: DaiSettings::default().enabled_observation_kinds(),
                inactivity_multiplier: 2,
                no_lease_inactivity_secs: 3600,
                evidence_aging_secs: 86_400,
                kerberos_preauth_realms: Vec::new(),
                coverage_alert_percent: None,
                history_retention_days: Some(90),
                host_kinds: None,
            },
            &NOON,
        )
        .unwrap();
    for customer in [CUSTOMER, OTHER] {
        for (nth, time) in [(1, NOON), (2, NOON + 1)] {
            let key = super::super::super::account::name_key(customer, &format!("S-{nth}"));
            let row = DomainRow {
                name: DNS.to_string(),
                stated: time,
            };
            f.put(DAI_DOMAINS, &key, &row);
            let row = AccountSid {
                account: id(70),
                seen: time,
            };
            f.put(DAI_ACCOUNT_SIDS, &key, &row);
        }
    }
    let left =
        |customer| [DAI_DOMAINS, DAI_ACCOUNT_SIDS].map(|family| f.rows_of(family, customer).len());
    // That of `domain` is one more.
    assert_eq!((left(CUSTOMER), left(OTHER)), ([3, 2], [2, 2]));
    f.retention(NOON + 90 * DAY);
    assert_eq!((left(CUSTOMER), left(OTHER)), ([3, 2], [2, 2]));
    f.retention(NOON + 90 * DAY + 1);
    assert_eq!((left(CUSTOMER), left(OTHER)), ([3, 2], [1, 1]));
    f.retention(NOON + 180 * DAY + 1);
    assert_eq!((left(CUSTOMER), left(OTHER)), ([1, 1], [0, 0]));
}

#[test]
fn a_deletion_racing_an_application_leaves_no_row_of_the_customer() {
    let f = domain();
    f.ticket(&ALICE);
    let key = super::super::super::account::name_key(OTHER, SID);
    let row = DomainRow {
        name: DNS.to_string(),
        stated: NOON,
    };
    f.put(DAI_DOMAINS, &key, &row);
    let row = AccountSid {
        account: id(70),
        seen: NOON,
    };
    f.put(DAI_ACCOUNT_SIDS, &key, &row);
    let bob = Tk {
        name: "bob",
        rid: Some(1105),
        ..ALICE
    };
    send_in(&f.dai(), &[bob], 5, NOON);
    // The hook runs before the transaction that deletes the settings commits.
    let applied = Rc::new(Cell::new(false));
    let ran = Rc::clone(&applied);
    set_before_commit_hook(Box::new(move |db| {
        ran.set(true);
        open_dai(db)
            .apply_host_observations(CUSTOMER, 500, NOON)
            .unwrap();
    }));
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert!(applied.get());
    f.apply_dc_log(NOON);
    for family in [
        DAI_DOMAINS,
        DAI_ACCOUNT_SIDS,
        DAI_HOST_EVIDENCE,
        super::super::super::super::DAI_ACCOUNTS,
        super::super::super::super::DAI_ENDPOINTS,
    ] {
        assert_eq!(f.rows_of(family, CUSTOMER), [], "{family}");
    }
    assert_eq!((f.count(DAI_DOMAINS), f.count(DAI_ACCOUNT_SIDS)), (1, 1));
}
