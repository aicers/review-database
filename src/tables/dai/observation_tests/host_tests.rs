//! Tests of the host evidence: storing and applying the observations of
//! endpoints, the extractor's status and the gaps, and their retention and
//! deletion.

use std::collections::BTreeMap;

use review_protocol::types::{
    DaiHostLogonPhase, DaiHostLogonWay, DaiHostObservation, DaiHostObservationBatch,
    DaiHostObservationBody as Body, DaiHostOsFamily, DaiHostRecordTime, DaiHostSession,
    DaiHostSnapshot, DaiHostStatus, DaiHostTable, DaiHostTicket, DaiHostTimeRange, HostAccountName,
};
use uuid::Uuid;

use super::super::host::{ObservationId, ObservationRow as HostRow, State, set_host_scanned_hook};
use super::*;
use crate::{
    DAI_HOST_APPLY_DEFAULT_MAX_COUNT, DaiHostBacklog, DaiHostExtractor, DaiHostGap,
    DaiHostGapCause, DaiTimeRange, SentaEndpoint,
};

mod state_tests;
use state_tests::{confirm, snapshot, software, split};

/// The endpoints of [`CUSTOMER`].
const E1: Uuid = Uuid::from_u128(1);
const E2: Uuid = Uuid::from_u128(2);
/// The endpoint of [`OTHER`].
const E3: Uuid = Uuid::from_u128(3);
/// An endpoint without a row.
const UNKNOWN: Uuid = Uuid::from_u128(9);
/// A text longer than a body may hold.
const TOO_LONG: usize = 513;
const HOST_FAMILIES: [&str; 6] = [
    super::super::super::DAI_HOST_OBSERVATIONS,
    super::super::super::DAI_HOST_STATUS,
    super::super::super::DAI_HOST_GAPS,
    super::super::super::DAI_HOST_STATE,
    super::super::super::DAI_HOST_SNAPSHOTS,
    super::super::super::DAI_HOST_SNAPSHOT_PARTS,
];
const BATCH_KINDS: [Kind; 3] = [Kind::DcLog, Kind::WindowsLogon, Kind::LinuxLogon];

// ---- Helpers ----

/// Returns [`setup`] with the endpoints [`E1`] and [`E2`] of [`CUSTOMER`] and
/// [`E3`] of [`OTHER`], and device identification of both on.
fn host_setup() -> Fixture {
    let f = setup();
    f.set_enabled(OTHER, true, at(-60));
    for (endpoint, customer) in [(E1, CUSTOMER), (E2, CUSTOMER), (E3, OTHER)] {
        put_endpoint(&f, endpoint, customer);
        // So that its domain controller log is applied without an os table, and
        // without an effect.
        f.store
            .set_dai_domain_controller_denied(customer, endpoint, true, at(-60))
            .unwrap();
    }
    f
}

fn put_endpoint(f: &Fixture, endpoint_id: Uuid, customer_id: u32) {
    let endpoints = f.store.senta_endpoint_map();
    let txn = f.store.states.db().transaction();
    endpoints
        .write_row(
            &txn,
            &SentaEndpoint {
                endpoint_id,
                customer_id,
                customer_endpoint_id: Uuid::nil(),
                spki_hash: [0; 32],
                standing: "active".to_string(),
                host_name: "host".to_string(),
                os: "linux".to_string(),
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

/// Saves `customer`'s settings with identification `enabled` and the host
/// kinds `kinds` on, or those stored for `None`.
fn save_host(dai: &Dai<'_>, customer: u32, enabled: bool, kinds: Option<&[Kind]>, now: i64) {
    let revision = dai.settings(customer).unwrap().revision;
    let update = DaiSettingsUpdate {
        host_kinds: kinds.map(<[_]>::to_vec),
        ..settings_update(enabled)
    };
    dai.set_settings(customer, revision, &update, &now).unwrap();
}

fn account(name: &str) -> HostAccountName {
    HostAccountName {
        name: name.to_string(),
        domain: None,
        sid: None,
    }
}

fn dc_kerberos(name: &str) -> Body {
    Body::DcKerberos {
        account: account(name),
        client_ip: ip("10.0.0.1"),
        ticket: DaiHostTicket::Tgt {
            preauth_type: Some(2),
        },
    }
}

fn group_member(time: Option<i64>) -> Body {
    Body::DcGroupMember {
        group_sid: "S-1-5-32-544".to_string(),
        member_sid: "S-1-5-21-1".to_string(),
        added: true,
        actor: account("admin"),
        time,
    }
}

fn logon(os: DaiHostOsFamily, name: &str, time: Option<i64>) -> Body {
    Body::Logon {
        os,
        way: DaiHostLogonWay::Console,
        phase: DaiHostLogonPhase::Start,
        account: account(name),
        session: Some(DaiHostSession::Windows { logon_id: 7 }),
        linked_session: None,
        remote_ip: None,
        time,
    }
}

fn sudo(name: &str, target: &str) -> Body {
    Body::Sudo {
        account: account(name),
        target: target.to_string(),
    }
}

/// Returns a body of `kind` telling `name`.
fn body_of(kind: Kind, name: &str) -> Body {
    match kind {
        Kind::DcLog => dc_kerberos(name),
        Kind::WindowsLogon => logon(DaiHostOsFamily::Windows, name, None),
        Kind::LinuxLogon => sudo(name, "root"),
        other => panic!("{other:?} is not sent in batches"),
    }
}

fn seen(endpoint: Uuid, body: Body, first_seen: i64, last_seen: i64) -> DaiHostObservation {
    DaiHostObservation {
        endpoint,
        first_seen,
        last_seen,
        count: 3,
        body,
    }
}

/// Returns a one-part batch of [`CUSTOMER`].
fn host_batch(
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

/// Returns a one-part batch of one observation of `endpoint` telling `name`.
fn one(kind: Kind, slot: i64, send_id: u64, endpoint: Uuid, name: &str) -> DaiHostObservationBatch {
    let observation = seen(endpoint, body_of(kind, name), slot, slot + NS);
    host_batch(kind, slot, send_id, vec![observation])
}

fn status(
    extracting_since: Option<i64>,
    stored_until: i64,
    dropped: &[(i64, i64)],
) -> DaiHostStatus {
    DaiHostStatus {
        customer_id: CUSTOMER,
        extracting_since,
        last_record_time: Vec::new(),
        stored_until,
        dropped: dropped
            .iter()
            .map(|&(start, end)| DaiHostTimeRange { start, end })
            .collect(),
    }
}

fn gap(start: i64, end: i64, cause: DaiHostGapCause) -> DaiHostGap {
    DaiHostGap { start, end, cause }
}

fn interrupted(start: i64, end: i64) -> DaiHostGap {
    gap(start, end, DaiHostGapCause::Interrupted)
}

fn dropped(start: i64, end: i64) -> DaiHostGap {
    gap(start, end, DaiHostGapCause::Dropped)
}

const EVER: DaiTimeRange = DaiTimeRange {
    from: i64::MIN,
    to: i64::MAX,
};

impl Fixture {
    fn store_host(&self, batch: &DaiHostObservationBatch, now: i64) -> u32 {
        self.store.store_dai_host_observations(batch, now).unwrap()
    }

    /// Returns every stored host observation, in key order.
    fn host_rows(&self) -> Vec<(ObservationId, State, HostRow)> {
        self.rows(super::super::super::DAI_HOST_OBSERVATIONS)
            .into_iter()
            .map(|(key, value)| {
                let (id, state) = ObservationId::decode(&key).unwrap();
                (id, state, super::super::super::deserialize(&value).unwrap())
            })
            .collect()
    }

    /// Returns the account names of the observations in `state`, in key
    /// order.
    fn names_in(&self, state: State) -> Vec<String> {
        self.host_rows()
            .into_iter()
            .filter(|(_, held, _)| *held == state)
            .map(|(_, _, row)| match row.body {
                Body::DcKerberos { account, .. }
                | Body::Logon { account, .. }
                | Body::Sudo { account, .. } => account.name,
                Body::DcGroupMember { actor, .. } => actor.name,
            })
            .collect()
    }

    fn host_id(&self, name: &str) -> ObservationId {
        self.host_rows()
            .into_iter()
            .find(|(_, _, row)| {
                matches!(
                    &row.body,
                    Body::DcKerberos { account, .. }
                    | Body::Logon { account, .. }
                    | Body::Sudo { account, .. } if account.name == name
                )
            })
            .map(|(id, _, _)| id)
            .expect("the observation is stored")
    }

    fn wait_host(&self, name: &str, now: i64) -> bool {
        let id = self.host_id(name);
        let dai = self.dai();
        dai.write(|txn| dai.wait_host_observation(txn, &id, now))
            .unwrap()
    }

    /// Marks the waiting observation of `name` as applied.
    fn mark_host(&self, name: &str) {
        let id = self.host_id(name);
        let mut rows = self.host_rows().into_iter();
        let row = rows.find(|(held, _, _)| *held == id).unwrap().2;
        let dai = self.dai();
        dai.write(|txn| dai.mark_host_observation(txn, &id, State::Waiting, row.clone()))
            .unwrap();
    }

    fn apply_host(&self, max_count: usize) -> bool {
        self.store
            .apply_dai_host_observations(CUSTOMER, max_count, NOON)
            .unwrap()
    }

    /// Returns the backlog as (customer, slot start) pairs.
    fn backlog(&self) -> Vec<(u32, i64)> {
        self.store
            .dai_host_backlog()
            .unwrap()
            .into_iter()
            .map(
                |DaiHostBacklog {
                     customer_id,
                     slot_start,
                 }| (customer_id, slot_start),
            )
            .collect()
    }

    fn store_status(&self, agent: &str, status: &DaiHostStatus, now: i64) {
        self.store
            .store_dai_host_status(agent, status, now)
            .unwrap();
    }

    fn host_gaps(&self) -> Vec<DaiHostGap> {
        self.store.dai_host_gaps(CUSTOMER, EVER).unwrap()
    }

    fn extractor(&self) -> Option<DaiHostExtractor> {
        self.store
            .dai_host_collection_status(CUSTOMER, NOON)
            .unwrap()
            .extractor
    }

    /// Returns the numbers of endpoints of O13 to O16 at `now`.
    fn endpoint_counts(&self, now: i64) -> Vec<usize> {
        let status = self
            .store
            .dai_host_collection_status(CUSTOMER, now)
            .unwrap();
        assert_eq!(
            status.endpoints.iter().map(|c| c.kind).collect::<Vec<_>>(),
            HOST_KINDS
        );
        status.endpoints.iter().map(|c| c.endpoints).collect()
    }

    fn host_dump(&self) -> Vec<Vec<RawRow>> {
        HOST_FAMILIES
            .iter()
            .map(|family| self.rows(family))
            .collect()
    }
}

// ---- Storing ----

#[test]
fn an_observation_is_stored_with_what_it_holds() {
    let f = host_setup();
    let bodies = [
        (Kind::DcLog, dc_kerberos("a")),
        (Kind::DcLog, group_member(Some(at(1)))),
        (Kind::DcLog, group_member(None)),
        (
            Kind::WindowsLogon,
            logon(DaiHostOsFamily::Windows, "a", Some(at(1))),
        ),
        (Kind::LinuxLogon, logon(DaiHostOsFamily::Linux, "a", None)),
        (Kind::LinuxLogon, sudo("a", "root")),
    ];
    for (n, (kind, body)) in bodies.iter().enumerate() {
        let send_id = u64::try_from(n).unwrap();
        let batch = host_batch(
            *kind,
            NOON,
            send_id,
            vec![seen(E1, body.clone(), at(1), at(2))],
        );
        assert_eq!(f.store_host(&batch, at(9)), 0);
        let (id, state, row) = f
            .host_rows()
            .into_iter()
            .find(|(id, _, _)| id.send_id == send_id)
            .unwrap();
        assert_eq!(state, State::Unapplied);
        assert_eq!(
            (id.customer, id.kind, id.slot_start, id.endpoint),
            (CUSTOMER, *kind, NOON, E1)
        );
        assert_eq!(
            row,
            HostRow {
                body: body.clone(),
                first_seen: at(1),
                last_seen: at(2),
                count: 3,
                received_at: at(9),
                waiting_since: None,
            }
        );
    }
    assert_eq!(f.host_rows().len(), bodies.len());
    // Nothing of a sensor is touched.
    assert_eq!(f.pending(), Vec::new());
    assert_eq!(f.observations(), Vec::new());
}

#[test]
fn a_repeated_part_changes_nothing_in_any_state() {
    let f = host_setup();
    let batch = one(Kind::DcLog, NOON, 1, E1, "a");
    assert_eq!(f.store_host(&batch, at(1)), 0);
    let repeat = |expected: State| {
        let before = f.host_dump();
        assert_eq!(f.store_host(&batch, at(20)), 0);
        assert_eq!(f.host_dump(), before);
        let rows = f.host_rows();
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].1, rows[0].2.count), (expected, 3));
    };
    repeat(State::Unapplied);
    assert!(!f.apply_host(10));
    repeat(State::Applied);
    assert!(f.wait_host("a", at(2)));
    repeat(State::Waiting);
    // Stored already, so not refused, whatever is refused by now.
    save_host(&f.dai(), CUSTOMER, true, Some(&[]), at(3));
    repeat(State::Waiting);
    put_endpoint(&f, E1, OTHER);
    save_host(&f.dai(), CUSTOMER, false, None, at(3));
    repeat(State::Waiting);
}

#[test]
fn equal_observations_of_two_sends_are_two_rows() {
    let f = host_setup();
    f.store_host(&one(Kind::DcLog, NOON, 1, E1, "a"), at(1));
    f.apply_host(10);
    f.store_host(&one(Kind::DcLog, NOON, 2, E1, "a"), at(1));
    let rows = f.host_rows();
    assert_eq!(rows.iter().map(|(_, _, row)| row.count).sum::<u32>(), 6);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].0.hash, rows[1].0.hash);
}

#[test]
fn a_part_is_stored_without_the_others() {
    let f = host_setup();
    let mut batch = one(Kind::DcLog, NOON, 1, E1, "a");
    batch.part = 2;
    batch.part_count = 3;
    assert_eq!(f.store_host(&batch, at(1)), 0);
    assert_eq!(f.names_in(State::Unapplied), ["a"]);
    let mut second = one(Kind::DcLog, NOON, 1, E1, "b");
    second.part_count = 3;
    assert_eq!(f.store_host(&second, at(1)), 0);
    assert_eq!(f.host_rows().len(), 2);
}

/// Each content an observation of a batch of [`Kind::DcLog`] in the slot
/// [`NOON`] is refused for.
fn refused_contents() -> Vec<DaiHostObservation> {
    let long = "x".repeat(TOO_LONG);
    let end = at(5);
    let long_account = |set: fn(&mut HostAccountName, String)| {
        let mut held = account("a");
        set(&mut held, long.clone());
        Body::DcKerberos {
            account: held,
            client_ip: ip("10.0.0.1"),
            ticket: DaiHostTicket::Service,
        }
    };
    let member = |set: fn(&mut String, &mut String, &mut HostAccountName, String)| {
        let mut body = group_member(None);
        if let Body::DcGroupMember {
            group_sid,
            member_sid,
            actor,
            ..
        } = &mut body
        {
            set(group_sid, member_sid, actor, long.clone());
        }
        body
    };
    vec![
        // Bodies of another kind.
        seen(E1, logon(DaiHostOsFamily::Windows, "a", None), NOON, NOON),
        seen(E1, logon(DaiHostOsFamily::Linux, "a", None), NOON, NOON),
        seen(E1, sudo("a", "root"), NOON, NOON),
        // Times outside the slot, which ends before `end`.
        seen(E1, dc_kerberos("a"), NOON - 1, NOON),
        seen(E1, dc_kerberos("a"), NOON, end),
        seen(E1, group_member(Some(NOON - 1)), NOON, NOON),
        seen(E1, group_member(Some(end)), NOON, NOON),
        // Long strings.
        seen(E1, long_account(|a, s| a.name = s), NOON, NOON),
        seen(E1, long_account(|a, s| a.domain = Some(s)), NOON, NOON),
        seen(E1, long_account(|a, s| a.sid = Some(s)), NOON, NOON),
        seen(E1, member(|group, _, _, s| *group = s), NOON, NOON),
        seen(E1, member(|_, member, _, s| *member = s), NOON, NOON),
        seen(E1, member(|_, _, actor, s| actor.name = s), NOON, NOON),
        // Endpoints of nobody and of another customer.
        seen(UNKNOWN, dc_kerberos("a"), NOON, NOON),
        seen(E3, dc_kerberos("a"), NOON, NOON),
    ]
}

#[test]
fn each_reason_refuses_its_observation_alone() {
    let f = host_setup();
    for observation in refused_contents() {
        let batch = host_batch(Kind::DcLog, NOON, 1, vec![observation.clone()]);
        assert_eq!(f.store_host(&batch, at(1)), 1, "{observation:?}");
    }
    let long = "x".repeat(TOO_LONG);
    for (kind, body) in [
        (Kind::LinuxLogon, sudo(&long, "root")),
        (Kind::LinuxLogon, sudo("a", &long)),
        (
            Kind::WindowsLogon,
            logon(DaiHostOsFamily::Windows, &long, None),
        ),
        (
            Kind::WindowsLogon,
            logon(DaiHostOsFamily::Windows, "a", Some(at(5))),
        ),
        (
            Kind::WindowsLogon,
            logon(DaiHostOsFamily::Linux, "a", Some(NOON)),
        ),
        (
            Kind::LinuxLogon,
            logon(DaiHostOsFamily::Windows, "a", Some(NOON)),
        ),
    ] {
        let batch = host_batch(kind, NOON, 1, vec![seen(E1, body, NOON, NOON)]);
        assert_eq!(f.store_host(&batch, at(1)), 1, "{batch:?}");
    }
    assert_eq!(f.host_rows(), Vec::new());
    // The last times and the longest string that are accepted.
    let fits = "x".repeat(TOO_LONG - 1);
    let batch = host_batch(
        Kind::DcLog,
        NOON,
        1,
        vec![
            seen(E1, dc_kerberos(&fits), at(5) - 1, at(5) - 1),
            seen(E1, group_member(Some(at(5) - 1)), NOON, NOON),
        ],
    );
    assert_eq!(f.store_host(&batch, at(1)), 0);
    // None is in a counter of the sensors.
    assert_eq!(
        f.counter(CUSTOMER, DaiCounterKind::FilteredAtReceipt, at(1)),
        0
    );
}

#[test]
fn a_refusal_is_logged_without_a_value_of_the_body() {
    let f = host_setup();
    let marker = "secret";
    let long = marker.repeat(TOO_LONG);
    let batch = host_batch(
        Kind::DcLog,
        NOON,
        1,
        vec![
            seen(E1, dc_kerberos(&long), NOON, NOON),
            seen(E1, sudo(marker, marker), NOON, NOON),
            seen(E2, dc_kerberos(marker), NOON - 1, NOON),
            seen(UNKNOWN, dc_kerberos(marker), NOON, NOON),
            seen(UNKNOWN, dc_kerberos("secret2"), NOON, NOON),
        ],
    );
    let (refused, warnings) = crate::test::capture_warnings(|| f.store_host(&batch, at(1)));
    assert_eq!(refused, 5);
    // One line per endpoint and reason, not per observation.
    assert_eq!(warnings.len(), 4, "{warnings:?}");
    for warning in &warnings {
        assert!(
            warning.contains(&format!("customer {CUSTOMER}, kind 13, slot {NOON}")),
            "{warning}"
        );
        for value in [marker, "10.0.0.1"] {
            assert!(!warning.contains(value), "{warning}");
        }
    }
    for (endpoint, lines) in [(E1, 2), (E2, 1), (UNKNOWN, 1)] {
        let named = format!("endpoint {endpoint}");
        assert_eq!(
            warnings.iter().filter(|w| w.contains(&named)).count(),
            lines
        );
    }
}

#[test]
fn a_mixed_part_counts_only_what_is_refused() {
    let f = host_setup();
    let mut observations = refused_contents();
    let refused = u32::try_from(observations.len()).unwrap();
    observations.insert(0, seen(E1, dc_kerberos("first"), NOON, NOON));
    observations.insert(7, seen(E2, dc_kerberos("middle"), NOON, NOON));
    observations.push(seen(E2, dc_kerberos("last"), NOON, NOON));
    let batch = host_batch(Kind::DcLog, NOON, 1, observations);
    assert_eq!(f.store_host(&batch, at(1)), refused);
    assert_eq!(f.host_rows().len(), 3);
    // The repeat refuses the same ones.
    assert_eq!(f.store_host(&batch, at(2)), refused);
    assert_eq!(f.host_rows().len(), 3);
}

#[test]
fn everything_is_refused_while_the_kind_or_identification_is_off() {
    let f = host_setup();
    let batch = |kind| {
        let mut batch = one(kind, NOON, 1, E1, "a");
        batch
            .observations
            .push(seen(UNKNOWN, body_of(kind, "b"), NOON, NOON));
        batch
    };
    for off in BATCH_KINDS {
        let on: Vec<Kind> = HOST_KINDS.into_iter().filter(|kind| *kind != off).collect();
        save_host(&f.dai(), CUSTOMER, true, Some(&on), at(0));
        assert_eq!(f.store_host(&batch(off), at(1)), 2);
        assert_eq!(f.host_rows(), Vec::new());
    }
    save_host(&f.dai(), CUSTOMER, false, Some(&HOST_KINDS), at(0));
    for kind in BATCH_KINDS {
        assert_eq!(f.store_host(&batch(kind), at(1)), 2);
    }
    assert_eq!(f.host_rows(), Vec::new());
    // A customer without settings has identification off.
    let mut unset = batch(Kind::DcLog);
    unset.customer_id = 77;
    assert_eq!(f.store_host(&unset, at(1)), 2);
    save_host(&f.dai(), CUSTOMER, true, None, at(0));
    assert_eq!(f.store_host(&batch(Kind::DcLog), at(1)), 1);
}

#[test]
fn an_invalid_host_batch_is_refused_whole() {
    let f = host_setup();
    let refusal = |change: fn(&mut DaiHostObservationBatch)| {
        let mut batch = one(Kind::DcLog, NOON, 1, E1, "a");
        change(&mut batch);
        let err = f
            .store
            .store_dai_host_observations(&batch, at(1))
            .unwrap_err();
        batch_error(&err).clone()
    };
    for (change, kind) in [
        (
            (|b| b.kind = Kind::HostState) as fn(&mut DaiHostObservationBatch),
            Kind::HostState,
        ),
        (|b| b.kind = Kind::EndpointReport, Kind::EndpointReport),
        (|b| b.kind = Kind::Kerberos, Kind::Kerberos),
    ] {
        assert_eq!(refusal(change), DaiBatchError::HostKind { kind });
    }
    assert_eq!(
        refusal(|b| b.slot_start += 1),
        DaiBatchError::SlotStart {
            slot_start: NOON + 1
        }
    );
    assert_eq!(
        refusal(|b| b.slot_start = i64::MAX - i64::MAX.rem_euclid(FIVE_MINUTES)),
        DaiBatchError::SlotStart {
            slot_start: i64::MAX - i64::MAX.rem_euclid(FIVE_MINUTES)
        }
    );
    assert_eq!(refusal(|b| b.part_count = 0), DaiBatchError::ZeroPartCount);
    assert_eq!(
        refusal(|b| b.part = 1),
        DaiBatchError::PartOutOfRange {
            part: 1,
            part_count: 1
        }
    );
    assert_eq!(f.host_rows(), Vec::new());
}

#[test]
fn a_host_store_racing_a_settings_save_is_decided_again() {
    let f = host_setup();
    set_before_commit_hook(Box::new(|db| {
        let dai = Dai::open(db).unwrap();
        save_host(&dai, CUSTOMER, true, Some(&[Kind::LinuxLogon]), at(0));
    }));
    assert_eq!(f.store_host(&one(Kind::DcLog, NOON, 1, E1, "a"), at(1)), 1);
    assert_eq!(f.host_rows(), Vec::new());
}

#[test]
fn a_sensor_batch_of_a_kind_that_is_not_a_sensors_writes_nothing() {
    let f = host_setup();
    f.cursors(&[A], at(0));
    let before = f.dump();
    // The host kinds are on for the customer, but not for its sensors.
    for kind in [
        Kind::DcLog,
        Kind::WindowsLogon,
        Kind::LinuxLogon,
        Kind::HostState,
        Kind::EndpointReport,
    ] {
        let of_kind = f.batch(A, kind, NOON, Vec::new());
        let mut with_late_slot = f.batch(A, Kind::DnsName, NOON, Vec::new());
        with_late_slot.late_slots = vec![late(kind, at(-5), 0)];
        for batch in [of_kind, with_late_slot] {
            assert_eq!(
                f.store(&batch, at(6)),
                DaiStoreOutcome::Resync {
                    restore_generation: f.generation()
                },
                "{batch:?}"
            );
        }
        assert_eq!(f.row(A, kind), None);
    }
    assert_eq!(f.dump(), before);
}

// ---- Applying ----

#[test]
fn observations_are_applied_once_and_in_order() {
    let f = host_setup();
    // Out of order: two slots, each with several kinds and endpoints.
    for (kind, slot, endpoint, name) in [
        (Kind::LinuxLogon, at(5), E1, "s1-k15"),
        (Kind::DcLog, at(5), E1, "s1-k13"),
        (Kind::LinuxLogon, NOON, E1, "s0-k15"),
        (Kind::DcLog, NOON, E2, "s0-k13-e2"),
        (Kind::DcLog, NOON, E1, "s0-k13-e1"),
        (Kind::WindowsLogon, NOON, E1, "s0-k14"),
    ] {
        f.store_host(&one(kind, slot, 1, endpoint, name), at(6));
    }
    let order = [
        "s0-k13-e1",
        "s0-k13-e2",
        "s0-k14",
        "s0-k15",
        "s1-k13",
        "s1-k15",
    ];
    assert_eq!(f.names_in(State::Unapplied), order);
    assert_eq!(f.backlog(), [(CUSTOMER, NOON)]);

    assert!(f.apply_host(2));
    assert_eq!(f.names_in(State::Unapplied), order[2..]);
    assert_eq!(f.names_in(State::Applied), order[..2]);
    // One for an earlier slot is next.
    f.store_host(&one(Kind::LinuxLogon, at(-5), 1, E1, "early"), at(6));
    assert_eq!(f.backlog(), [(CUSTOMER, at(-5))]);
    assert!(f.apply_host(1));
    assert_eq!(f.names_in(State::Unapplied), order[2..]);
    assert_eq!(f.host_rows().len(), 7);

    assert!(f.apply_host(3));
    assert_eq!(f.backlog(), [(CUSTOMER, at(5))]);
    assert!(!f.apply_host(1), "exactly the last one is taken");
    assert_eq!(f.backlog(), []);
    let applied = f.host_dump();
    assert!(!f.apply_host(DAI_HOST_APPLY_DEFAULT_MAX_COUNT));
    assert_eq!(f.host_dump(), applied);
    assert_eq!(f.names_in(State::Applied).len(), 7);
}

#[test]
fn applying_changes_only_the_state() {
    let f = host_setup();
    f.store_host(&one(Kind::DcLog, NOON, 1, E1, "a"), at(1));
    let (id, _, row) = f.host_rows().remove(0);
    f.apply_host(1);
    assert_eq!(f.host_rows(), [(id, State::Applied, row)]);
}

#[test]
fn a_number_of_0_is_an_error() {
    let f = host_setup();
    f.store_host(&one(Kind::DcLog, NOON, 1, E1, "a"), at(1));
    assert!(
        f.store
            .apply_dai_host_observations(CUSTOMER, 0, NOON)
            .is_err()
    );
    assert_eq!(f.names_in(State::Unapplied), ["a"]);
    assert!(!f.apply_host(usize::MAX));
    assert_eq!(f.names_in(State::Applied), ["a"]);
}

#[test]
fn each_customer_has_its_own_backlog() {
    let f = host_setup();
    f.store_host(&one(Kind::DcLog, at(5), 1, E1, "mine"), at(6));
    let mut other = one(Kind::DcLog, NOON, 1, E3, "theirs");
    other.customer_id = OTHER;
    assert_eq!(f.store_host(&other, at(6)), 0);
    assert_eq!(f.backlog(), [(CUSTOMER, at(5)), (OTHER, NOON)]);
    assert!(!f.apply_host(10));
    assert_eq!(f.names_in(State::Unapplied), ["theirs"]);
    // The applied observations of one customer hide no other's backlog.
    assert_eq!(f.backlog(), [(OTHER, NOON)]);
    assert!(
        !f.store
            .apply_dai_host_observations(OTHER, 10, NOON)
            .unwrap()
    );
    assert_eq!(f.backlog(), []);
}

#[test]
fn what_is_stored_is_applied_after_its_kind_or_identification_is_off() {
    let f = host_setup();
    f.store_host(&one(Kind::DcLog, NOON, 1, E1, "a"), at(1));
    f.store_host(&one(Kind::DcLog, at(5), 1, E1, "b"), at(6));
    save_host(&f.dai(), CUSTOMER, true, Some(&[]), at(7));
    assert_eq!(f.backlog(), [(CUSTOMER, NOON)]);
    assert!(f.apply_host(1));
    save_host(&f.dai(), CUSTOMER, false, None, at(8));
    assert_eq!(f.backlog(), [(CUSTOMER, at(5))]);
    assert!(!f.apply_host(1));
    assert_eq!(f.names_in(State::Applied), ["a", "b"]);
}

#[test]
fn a_store_during_an_application_is_applied_next() {
    let f = host_setup();
    for (slot, name) in [(NOON, "a"), (at(5), "b")] {
        f.store_host(&one(Kind::DcLog, slot, 1, E1, name), at(6));
    }
    set_before_commit_hook(Box::new(|db| {
        let batch = one(Kind::DcLog, at(-5), 1, E1, "early");
        let dai = Dai::open(db).unwrap();
        assert_eq!(dai.store_host_observations(&batch, at(6)).unwrap(), 0);
    }));
    assert!(f.apply_host(1));
    assert_eq!(f.names_in(State::Applied), ["a"]);
    assert_eq!(f.names_in(State::Unapplied), ["early", "b"]);
    assert!(f.apply_host(1));
    assert_eq!(f.names_in(State::Unapplied), ["b"]);
}

#[test]
fn of_two_applications_the_later_applies_what_follows() {
    let f = host_setup();
    for (slot, name) in [(NOON, "a"), (at(5), "b"), (at(10), "c")] {
        f.store_host(&one(Kind::DcLog, slot, 1, E1, name), at(11));
    }
    set_before_commit_hook(Box::new(|db| {
        let dai = Dai::open(db).unwrap();
        assert!(dai.apply_host_observations(CUSTOMER, 1, NOON).unwrap());
    }));
    assert!(f.apply_host(1));
    assert_eq!(f.names_in(State::Applied), ["a", "b"]);
    assert_eq!(f.names_in(State::Unapplied), ["c"]);
}

#[test]
fn parts_stored_while_others_are_applied_are_all_applied_once() {
    const SENDS: u64 = 40;
    let f = host_setup();
    std::thread::scope(|scope| {
        for worker in 0..2_u64 {
            let store = &f.store;
            scope.spawn(move || {
                for send in 0..SENDS {
                    let slot = at(-5 * i64::try_from(send % 7).unwrap());
                    let name = format!("{worker}-{send}");
                    let batch = one(Kind::DcLog, slot, send, E1, &name);
                    assert_eq!(store.store_dai_host_observations(&batch, at(1)).unwrap(), 0);
                }
            });
        }
        for _ in 0..2 {
            let store = &f.store;
            scope.spawn(move || {
                for _ in 0..SENDS {
                    store
                        .apply_dai_host_observations(CUSTOMER, 3, NOON)
                        .unwrap();
                }
            });
        }
    });
    while f.apply_host(3) {}
    assert_eq!(f.backlog(), []);
    let names: BTreeSet<String> = f.names_in(State::Applied).into_iter().collect();
    assert_eq!(names.len(), usize::try_from(2 * SENDS).unwrap());
    assert_eq!(f.host_rows().len(), names.len());
}

// ---- Waiting ----

#[test]
fn a_waiting_observation_is_out_of_the_backlog_until_it_is_applied() {
    let f = host_setup();
    for (slot, name) in [(NOON, "a"), (at(5), "b")] {
        f.store_host(&one(Kind::DcLog, slot, 1, E1, name), at(6));
    }
    // From unapplied.
    assert!(f.wait_host("a", at(7)));
    assert_eq!(f.backlog(), [(CUSTOMER, at(5))]);
    assert!(!f.apply_host(10));
    assert_eq!(f.names_in(State::Waiting), ["a"]);
    // From applied.
    assert!(f.wait_host("b", at(8)));
    assert_eq!(f.backlog(), []);
    assert!(!f.apply_host(10));
    let since = |f: &Fixture| -> BTreeMap<i64, Option<i64>> {
        f.host_rows()
            .into_iter()
            .map(|(id, _, row)| (id.slot_start, row.waiting_since))
            .collect()
    };
    assert_eq!(
        since(&f),
        BTreeMap::from([(NOON, Some(at(7))), (at(5), Some(at(8)))])
    );
    // Waiting already: the time stays.
    assert!(!f.wait_host("a", at(9)));
    assert_eq!(since(&f)[&NOON], Some(at(7)));

    f.mark_host("a");
    assert_eq!(since(&f)[&NOON], None);
    assert_eq!(f.backlog(), []);
    assert_eq!(f.names_in(State::Applied), ["a"]);
    assert_eq!(f.names_in(State::Waiting), ["b"]);
    assert_eq!(f.host_rows().len(), 2);
}

#[test]
fn the_waiting_observations_of_an_endpoint_are_looked_up_alone() {
    let f = host_setup();
    for (kind, slot, endpoint, name) in [
        (Kind::LinuxLogon, at(5), E1, "e1-late"),
        (Kind::WindowsLogon, NOON, E1, "e1-early"),
        (Kind::LinuxLogon, NOON, E2, "e2"),
        (Kind::DcLog, at(-10), E1, "e1-dc"),
        (Kind::DcLog, NOON, E1, "unapplied"),
        (Kind::DcLog, at(-5), E1, "applied"),
    ] {
        f.store_host(&one(kind, slot, 1, endpoint, name), at(6));
    }
    f.apply_host(2);
    for name in ["e1-late", "e1-early", "e2", "e1-dc"] {
        assert!(f.wait_host(name, at(7)));
    }
    let dai = f.dai();
    let waiting = |customer, endpoint| -> Vec<ObservationId> {
        dai.read(|txn| dai.waiting_logon_observations(txn, customer, endpoint))
            .unwrap()
            .into_iter()
            .map(|(id, row)| {
                assert_eq!(row.waiting_since, Some(at(7)));
                id
            })
            .collect()
    };
    // In the order of the slots, whatever the kinds are, and without the record of
    // the domain controller log.
    assert_eq!(
        waiting(CUSTOMER, E1),
        [f.host_id("e1-early"), f.host_id("e1-late")]
    );
    assert_eq!(waiting(CUSTOMER, E2), [f.host_id("e2")]);
    assert_eq!(waiting(OTHER, E1), []);
    assert_eq!(waiting(CUSTOMER, E3), []);
}

#[test]
fn an_observation_that_is_not_stored_neither_waits_nor_is_marked() {
    let f = host_setup();
    f.store_host(&one(Kind::DcLog, NOON, 1, E1, "a"), at(1));
    let mut id = f.host_id("a");
    id.send_id = 2;
    let row = f.host_rows().remove(0).2;
    let dai = f.dai();
    assert!(
        !dai.write(|txn| dai.wait_host_observation(txn, &id, at(2)))
            .unwrap()
    );
    dai.write(|txn| dai.mark_host_observation(txn, &id, State::Waiting, row.clone()))
        .unwrap();
    assert_eq!(f.host_rows().len(), 1);
}

#[test]
fn the_backlog_the_application_and_the_lookup_read_no_applied_value() {
    let f = host_setup();
    f.store_host(&one(Kind::DcLog, NOON, 1, E1, "applied"), at(1));
    f.apply_host(1);
    // A value that cannot be read fails whatever reads it.
    let db = f.store.states.db();
    let family = db
        .cf_handle(super::super::super::DAI_HOST_OBSERVATIONS)
        .unwrap();
    let key = f.host_id("applied").key(State::Applied);
    db.put_cf(family, &key, b"").unwrap();
    assert!(f.store.dai_host_collection_status(CUSTOMER, at(1)).is_err());
    f.store_host(&one(Kind::DcLog, at(5), 1, E1, "next"), at(6));
    assert_eq!(f.backlog(), [(CUSTOMER, at(5))]);
    assert!(!f.apply_host(1));
    assert_eq!(f.backlog(), []);
    let dai = f.dai();
    let waiting = dai
        .read(|txn| dai.waiting_logon_observations(txn, CUSTOMER, E1))
        .unwrap();
    assert_eq!(waiting, []);
}

#[test]
fn host_observation_keys_read_back_in_every_state() {
    let id = ObservationId {
        customer: u32::MAX,
        kind: Kind::LinuxLogon,
        slot_start: -FIVE_MINUTES,
        endpoint: Uuid::max(),
        hash: [255; 16],
        send_id: u64::MAX,
    };
    for state in [State::Unapplied, State::Waiting, State::Applied] {
        assert_eq!(
            ObservationId::decode(&id.key(state)).unwrap(),
            (id.clone(), state)
        );
    }
}

// ---- Status and gaps ----

#[test]
fn the_first_status_adds_no_interrupted_gap() {
    let f = host_setup();
    assert_eq!(f.extractor(), None);
    let mut first = status(Some(at(0)), at(-10), &[]);
    first.last_record_time = vec![
        DaiHostRecordTime {
            kind: Kind::LinuxLogon,
            time: at(1),
        },
        DaiHostRecordTime {
            kind: Kind::DcLog,
            time: at(2),
        },
        // No host kind: ignored.
        DaiHostRecordTime {
            kind: Kind::Kerberos,
            time: at(3),
        },
    ];
    f.store_status("x", &first, at(4));
    assert_eq!(
        f.extractor(),
        Some(DaiHostExtractor {
            agent: "x".to_string(),
            extracting_since: Some(at(0)),
            last_record_time: vec![
                DaiHostRecordTime {
                    kind: Kind::DcLog,
                    time: at(2),
                },
                DaiHostRecordTime {
                    kind: Kind::LinuxLogon,
                    time: at(1),
                },
            ],
            stored_until: Some(at(-10)),
            received_at: Some(at(4)),
        })
    );
    assert_eq!(f.host_gaps(), []);

    // A kind left out keeps its time, one listed gets the new one.
    let mut next = status(Some(at(0)), at(3), &[]);
    next.last_record_time = vec![DaiHostRecordTime {
        kind: Kind::DcLog,
        time: at(5),
    }];
    f.store_status("x", &next, at(6));
    let stored = f.extractor().unwrap();
    assert_eq!(
        stored
            .last_record_time
            .iter()
            .map(|last| (last.kind, last.time))
            .collect::<Vec<_>>(),
        [(Kind::DcLog, at(5)), (Kind::LinuxLogon, at(1))]
    );
    assert_eq!(
        (stored.stored_until, stored.received_at),
        (Some(at(3)), Some(at(6)))
    );
}

#[test]
fn an_unchanged_extracting_since_adds_no_gap() {
    let f = host_setup();
    f.store_status("x", &status(Some(at(0)), at(0), &[]), at(1));
    // However long statuses were missing.
    f.store_status("x", &status(Some(at(0)), at(3000), &[]), at(3001));
    assert_eq!(f.host_gaps(), []);
    // After an interruption `stored_until` can stay before it for a while.
    f.store_status("x", &status(Some(at(3100)), at(3010), &[]), at(3101));
    let one_gap = [interrupted(at(3000), at(3100))];
    assert_eq!(f.host_gaps(), one_gap);
    for until in [3020, 3050, 3099] {
        f.store_status("x", &status(Some(at(3100)), at(until), &[]), at(3102));
        assert_eq!(f.host_gaps(), one_gap);
    }
    // Nor does it when statuses without one came in between.
    f.store_status("x", &status(None, at(0), &[]), at(3103));
    f.store_status("x", &status(Some(at(3100)), at(3099), &[]), at(3104));
    assert_eq!(f.host_gaps(), one_gap);
}

#[test]
fn a_later_extracting_since_adds_one_interrupted_gap() {
    let f = host_setup();
    f.store_status("x", &status(Some(at(0)), at(10), &[]), at(10));
    // One that is not later than what is stored is no interruption.
    f.store_status("x", &status(Some(at(10)), at(10), &[]), at(11));
    assert_eq!(f.host_gaps(), []);
    let resumed = status(Some(at(20)), at(12), &[]);
    f.store_status("y", &resumed, at(21));
    assert_eq!(f.host_gaps(), [interrupted(at(10), at(20))]);
    assert_eq!(f.extractor().unwrap().agent, "y");
    // The same status again adds nothing.
    f.store_status("y", &resumed, at(22));
    f.store_status("x", &resumed, at(23));
    assert_eq!(f.host_gaps(), [interrupted(at(10), at(20))]);
    // The next interruption has its own.
    f.store_status("y", &status(Some(at(40)), at(40), &[]), at(41));
    assert_eq!(
        f.host_gaps(),
        [interrupted(at(10), at(20)), interrupted(at(12), at(40))]
    );
}

#[test]
fn an_interruption_over_several_statuses_becomes_one_gap_when_it_ends() {
    let f = host_setup();
    f.store_status("x", &status(Some(at(0)), at(10), &[]), at(10));
    for minute in [11, 12, 13] {
        f.store_status("x", &status(None, at(minute), &[]), at(minute));
        let stored = f.extractor().unwrap();
        assert_eq!(stored.extracting_since, None);
        assert_eq!(stored.stored_until, Some(at(10)));
        assert_eq!(stored.received_at, Some(at(minute)));
        assert_eq!(f.host_gaps(), []);
    }
    f.store_status("x", &status(Some(at(20)), at(20), &[]), at(21));
    assert_eq!(f.host_gaps(), [interrupted(at(10), at(20))]);
    // Without a `stored_until` to start from there is none.
    let g = &f;
    save_host(&g.dai(), CUSTOMER, true, Some(&[]), at(30));
    save_host(&g.dai(), CUSTOMER, true, Some(&HOST_KINDS), at(31));
    g.store_status("x", &status(None, at(32), &[]), at(32));
    assert_eq!(g.extractor().unwrap().stored_until, None);
    g.store_status("x", &status(Some(at(33)), at(33), &[]), at(33));
    assert_eq!(g.host_gaps().len(), 1);
}

#[test]
fn a_reopened_store_goes_on_from_the_stored_status() {
    let permit = acquire_db_permit();
    let data = tempfile::tempdir().unwrap();
    let backup = tempfile::tempdir().unwrap();
    {
        let store = Store::new(data.path(), backup.path(), None).unwrap();
        populate(&store, at(-60));
        store
            .store_dai_host_status("x", &status(Some(at(0)), at(10), &[]), at(10))
            .unwrap();
    }
    let store = Store::new(data.path(), backup.path(), None).unwrap();
    let read = store.dai_host_collection_status(CUSTOMER, at(11)).unwrap();
    assert_eq!(read.extractor.unwrap().agent, "x");
    for _ in 0..2 {
        store
            .store_dai_host_status("x", &status(Some(at(20)), at(20), &[]), at(20))
            .unwrap();
        assert_eq!(
            store.dai_host_gaps(CUSTOMER, EVER).unwrap(),
            [interrupted(at(10), at(20))]
        );
    }
    drop(store);
    drop(permit);
}

#[test]
fn every_valid_dropped_range_is_recorded() {
    let f = host_setup();
    // In the first status, with an inverted range and one of one instant.
    let ranges = [(at(1), at(2)), (at(5), at(4)), (at(7), at(7))];
    f.store_status("x", &status(Some(at(0)), at(3), &ranges), at(8));
    let first = [dropped(at(1), at(2)), dropped(at(7), at(7))];
    assert_eq!(f.host_gaps(), first);
    // Repeated.
    f.store_status("x", &status(Some(at(0)), at(3), &ranges), at(9));
    assert_eq!(f.host_gaps(), first);
    // With an unchanged `extracting_since`, and without one.
    f.store_status("x", &status(Some(at(0)), at(10), &[(at(8), at(9))]), at(10));
    f.store_status("x", &status(None, at(10), &[(at(11), at(12))]), at(12));
    assert_eq!(
        f.host_gaps()[2..],
        [dropped(at(8), at(9)), dropped(at(11), at(12))]
    );
    // Together with an interruption.
    f.store_status(
        "y",
        &status(Some(at(20)), at(20), &[(at(21), at(22))]),
        at(23),
    );
    assert_eq!(
        f.host_gaps()[2..],
        [
            dropped(at(8), at(9)),
            interrupted(at(10), at(20)),
            dropped(at(11), at(12)),
            dropped(at(21), at(22)),
        ]
    );
}

#[test]
fn of_two_gaps_with_one_start_the_later_end_stays() {
    let f = host_setup();
    let drop_range = |range| f.store_status("x", &status(None, 0, &[range]), at(1));
    drop_range((at(0), at(5)));
    drop_range((at(0), at(3)));
    assert_eq!(f.host_gaps(), [dropped(at(0), at(5))]);
    drop_range((at(0), at(8)));
    assert_eq!(f.host_gaps(), [dropped(at(0), at(8))]);
    // An interruption from the same start, ending later and then earlier.
    f.store_status("x", &status(Some(at(-9)), at(0), &[]), at(9));
    f.store_status("x", &status(Some(at(10)), at(0), &[]), at(11));
    assert_eq!(f.host_gaps(), [interrupted(at(0), at(10))]);
    drop_range((at(0), at(9)));
    assert_eq!(f.host_gaps(), [interrupted(at(0), at(10))]);
    // Of two that end together too, the dropped one stays, in either order.
    drop_range((at(0), at(10)));
    assert_eq!(f.host_gaps(), [dropped(at(0), at(10))]);
    f.store_status("x", &status(Some(at(1)), at(0), &[]), at(11));
    f.store_status("x", &status(Some(at(10)), at(0), &[]), at(11));
    assert_eq!(f.host_gaps(), [dropped(at(0), at(10))]);
    f.store_status(
        "x",
        &status(Some(at(12)), at(12), &[(at(0), at(12))]),
        at(13),
    );
    assert_eq!(f.host_gaps(), [dropped(at(0), at(12))]);
}

#[test]
fn the_extractor_is_recorded_without_a_status() {
    let f = host_setup();
    f.store.record_dai_host_extractor(CUSTOMER, "x").unwrap();
    let none = DaiHostExtractor {
        agent: "x".to_string(),
        extracting_since: None,
        last_record_time: Vec::new(),
        stored_until: None,
        received_at: None,
    };
    assert_eq!(f.extractor(), Some(none));
    f.store_status("x", &status(Some(at(0)), at(10), &[]), at(10));
    let stored = f.extractor().unwrap();
    f.store.record_dai_host_extractor(CUSTOMER, "y").unwrap();
    assert_eq!(
        f.extractor(),
        Some(DaiHostExtractor {
            agent: "y".to_string(),
            ..stored
        })
    );
    // The gap still starts at what the earlier extractor stored.
    f.store_status("y", &status(Some(at(20)), at(20), &[]), at(20));
    assert_eq!(f.host_gaps(), [interrupted(at(10), at(20))]);
}

#[test]
fn turning_host_evidence_off_deletes_the_status_and_leaves_no_gap() {
    type Save = (bool, Option<&'static [Kind]>);
    let cases: [(Save, Save); 3] = [
        ((false, None), (true, None)),
        ((true, Some(&[])), (true, Some(&[Kind::HostState]))),
        ((false, Some(&[])), (true, Some(&HOST_KINDS))),
    ];
    for (off, on) in cases {
        let f = host_setup();
        f.store_status("x", &status(Some(at(0)), at(10), &[(at(1), at(2))]), at(10));
        // A kind alone turned off keeps the row.
        save_host(&f.dai(), CUSTOMER, true, Some(&[Kind::LinuxLogon]), at(11));
        assert!(f.extractor().is_some());

        save_host(&f.dai(), CUSTOMER, off.0, off.1, at(12));
        assert_eq!(f.extractor(), None);
        // Nothing is written while it is off.
        let before = f.host_dump();
        f.store.record_dai_host_extractor(CUSTOMER, "x").unwrap();
        f.store_status(
            "x",
            &status(Some(at(20)), at(20), &[(at(13), at(14))]),
            at(20),
        );
        assert_eq!(f.host_dump(), before);

        save_host(&f.dai(), CUSTOMER, on.0, on.1, at(30));
        assert_eq!(f.extractor(), None);
        f.store_status(
            "x",
            &status(Some(at(31)), at(31), &[(at(31), at(32))]),
            at(33),
        );
        assert_eq!(
            f.host_gaps(),
            [dropped(at(1), at(2)), dropped(at(31), at(32))]
        );
    }
}

#[test]
fn a_status_or_an_extractor_racing_a_save_that_turns_it_off_writes_nothing() {
    let turn_off = || -> TestHook {
        Box::new(|db| {
            let dai = Dai::open(db).unwrap();
            save_host(&dai, CUSTOMER, false, None, at(12));
        })
    };
    let f = host_setup();
    set_before_commit_hook(turn_off());
    f.store_status("x", &status(Some(at(0)), at(10), &[(at(1), at(2))]), at(10));
    assert!(f.host_dump().iter().all(Vec::is_empty));

    save_host(&f.dai(), CUSTOMER, true, None, at(13));
    set_before_commit_hook(turn_off());
    f.store.record_dai_host_extractor(CUSTOMER, "x").unwrap();
    assert!(f.host_dump().iter().all(Vec::is_empty));
}

// ---- Reading ----

#[test]
fn the_collection_status_counts_the_endpoints_of_the_last_24_hours() {
    let f = host_setup();
    let empty = f.store.dai_host_collection_status(CUSTOMER, at(0)).unwrap();
    assert_eq!((empty.extractor, empty.earliest_unapplied), (None, None));
    assert_eq!(f.endpoint_counts(at(0)), [0, 0, 0, 0]);

    let now = NOON + 10 * DAY;
    let edge = now - DAY;
    // Slots say nothing of the receipt.
    for (kind, slot, endpoint, name, received) in [
        (Kind::DcLog, at(5), E1, "a", edge - 1),
        (Kind::DcLog, NOON, E1, "b", edge),
        (Kind::DcLog, NOON, E2, "c", edge - 1),
        (Kind::WindowsLogon, NOON, E1, "d", now),
        (Kind::WindowsLogon, at(5), E1, "e", now),
        (Kind::WindowsLogon, at(5), E2, "f", now),
        (Kind::LinuxLogon, NOON, E2, "g", now + 1),
    ] {
        f.store_host(&one(kind, slot, 1, endpoint, name), received);
    }
    assert_eq!(f.endpoint_counts(now), [1, 2, 0, 0]);
    // The same in every state, and an endpoint in two is counted once.
    assert!(f.apply_host(1));
    assert_eq!(f.endpoint_counts(now), [1, 2, 0, 0]);
    assert!(f.wait_host("d", now));
    assert!(f.wait_host("b", now));
    assert_eq!(f.endpoint_counts(now), [1, 2, 0, 0]);
    assert!(!f.apply_host(100));
    assert_eq!(f.endpoint_counts(now), [1, 2, 0, 0]);
    for name in ["b", "d"] {
        f.mark_host(name);
    }
    assert_eq!(f.endpoint_counts(now), [1, 2, 0, 0]);
    assert_eq!(f.endpoint_counts(now + 1), [0, 2, 1, 0]);
    assert_eq!(f.endpoint_counts(now + DAY), [0, 2, 1, 0]);
    assert_eq!(f.endpoint_counts(now + DAY + 1), [0, 0, 1, 0]);
    // Another customer's are its own.
    let other = f.store.dai_host_collection_status(OTHER, now).unwrap();
    assert!(other.endpoints.iter().all(|count| count.endpoints == 0));
}

#[test]
fn the_collection_status_has_the_earliest_unapplied_slot() {
    let f = host_setup();
    let earliest = || {
        f.store
            .dai_host_collection_status(CUSTOMER, NOON)
            .unwrap()
            .earliest_unapplied
    };
    f.store_host(&one(Kind::DcLog, at(5), 1, E1, "b"), at(6));
    f.store_host(&one(Kind::LinuxLogon, NOON, 1, E1, "a"), at(6));
    assert_eq!(earliest(), Some(NOON));
    f.wait_host("a", at(7));
    assert_eq!(earliest(), Some(at(5)));
    f.apply_host(1);
    assert_eq!(earliest(), None);
}

#[test]
fn the_gaps_that_overlap_a_range_are_read_in_order() {
    let f = host_setup();
    let ranges = [
        (at(20), at(30)),
        (at(0), at(10)),
        (at(5), at(50)),
        (at(40), at(41)),
    ];
    f.store_status("x", &status(None, 0, &ranges), at(60));
    let starts = |from, to| -> Vec<i64> {
        f.store
            .dai_host_gaps(CUSTOMER, DaiTimeRange { from, to })
            .unwrap()
            .into_iter()
            .map(|gap| gap.start)
            .collect()
    };
    assert_eq!(starts(i64::MIN, i64::MAX), [at(0), at(5), at(20), at(40)]);
    // Both edges of the range belong to it, as do those of a gap.
    assert_eq!(starts(at(10), at(20)), [at(0), at(5), at(20)]);
    assert_eq!(starts(at(10) + 1, at(20) - 1), [at(5)]);
    assert_eq!(starts(at(30), at(30)), [at(5), at(20)]);
    assert_eq!(starts(at(30) + 1, at(39)), [at(5)]);
    assert_eq!(starts(at(50) + 1, at(100)), Vec::<i64>::new());
    assert_eq!(starts(at(-10), at(0) - 1), Vec::<i64>::new());
    let other = f.store.dai_host_gaps(OTHER, EVER).unwrap();
    assert_eq!(other, []);
}

// ---- Retention and deletion ----

#[test]
fn an_observation_is_deleted_7_days_after_its_receipt_in_any_state() {
    let f = host_setup();
    let received = NOON + 40 * DAY;
    // The slot is much older than the receipt.
    for (name, late) in [("w", 0), ("a", 0), ("w1", 1), ("a1", 1)] {
        f.store_host(&one(Kind::DcLog, NOON, 1, E1, name), received + late);
    }
    f.wait_host("w", received);
    f.wait_host("w1", received);
    f.apply_host(10);
    for (name, late) in [("u", 0), ("u1", 1)] {
        f.store_host(&one(Kind::DcLog, NOON, 1, E1, name), received + late);
    }
    let counters = f.rows(super::super::super::DAI_COUNTERS);
    f.store
        .dai()
        .apply_whole_retention(received + 7 * DAY)
        .unwrap();
    assert_eq!(f.host_rows().len(), 6);
    f.store
        .dai()
        .apply_whole_retention(received + 7 * DAY + 1)
        .unwrap();
    for (state, name) in [
        (State::Unapplied, "u1"),
        (State::Waiting, "w1"),
        (State::Applied, "a1"),
    ] {
        assert_eq!(f.names_in(state), [name]);
    }
    f.store
        .dai()
        .apply_whole_retention(received + 7 * DAY + 2)
        .unwrap();
    assert_eq!(f.host_rows(), Vec::new());
    assert_eq!(f.rows(super::super::super::DAI_COUNTERS), counters);
    assert_eq!(f.summaries(), Vec::new());
}

#[test]
fn an_observation_that_began_to_wait_late_is_kept_until_it_has_waited() {
    let f = host_setup();
    f.store_host(&one(Kind::WindowsLogon, NOON, 1, E1, "w"), NOON);
    f.store_host(&one(Kind::DcLog, NOON, 1, E1, "dc"), NOON);
    f.wait_host("w", NOON + 7 * DAY);
    f.wait_host("dc", NOON + 7 * DAY);
    f.store.dai().apply_whole_retention(NOON + 8 * DAY).unwrap();
    // A record of a domain controller log is deleted like any observation.
    assert_eq!(f.names_in(State::Waiting), ["w"]);
    f.store
        .dai()
        .apply_whole_retention(NOON + 8 * DAY + 1)
        .unwrap();
    assert_eq!(f.host_rows(), []);
}

#[test]
fn an_observation_that_changes_its_state_during_retention_is_deleted() {
    let f = host_setup();
    f.store_host(&one(Kind::DcLog, NOON, 1, E1, "a"), at(1));
    set_host_scanned_hook(Box::new(|db| {
        let dai = Dai::open(db).unwrap();
        dai.apply_host_observations(CUSTOMER, 1, NOON).unwrap();
    }));
    f.store
        .dai()
        .apply_whole_retention(at(2) + 7 * DAY)
        .unwrap();
    assert_eq!(f.host_rows(), Vec::new());
}

#[test]
fn retention_deletes_more_rows_than_one_transaction_takes() {
    let f = host_setup();
    let count = ROWS_PER_TRANSACTION + 5;
    let observations = (0..count)
        .map(|n| seen(E1, dc_kerberos(&n.to_string()), NOON, NOON))
        .collect();
    let batch = host_batch(Kind::DcLog, NOON, 1, observations);
    assert_eq!(f.store_host(&batch, at(1)), 0);
    f.store_host(&one(Kind::DcLog, NOON, 2, E1, "kept"), at(3));
    f.store
        .dai()
        .apply_whole_retention(at(2) + 7 * DAY)
        .unwrap();
    assert_eq!(f.names_in(State::Unapplied), ["kept"]);
}

#[test]
fn a_gap_is_deleted_by_the_history_period_of_its_customer() {
    let f = host_setup();
    let dai = f.dai();
    for (customer, days) in [(CUSTOMER, 90), (OTHER, 365)] {
        let revision = dai.settings(customer).unwrap().revision;
        let update = DaiSettingsUpdate {
            history_retention_days: Some(days),
            ..settings_update(true)
        };
        dai.set_settings(customer, revision, &update, &NOON)
            .unwrap();
        // A gap starting long before is decided by its end.
        let mut ranges = status(None, 0, &[(at(-9000), at(0)), (at(1), at(1))]);
        ranges.customer_id = customer;
        f.store_status("x", &ranges, at(1));
    }
    let starts = |customer| -> Vec<i64> {
        let gaps = f.store.dai_host_gaps(customer, EVER).unwrap();
        gaps.into_iter().map(|gap| gap.start).collect()
    };
    let both = [at(-9000), at(1)];
    f.store
        .dai()
        .apply_whole_retention(NOON + 90 * DAY)
        .unwrap();
    assert_eq!(
        (starts(CUSTOMER), starts(OTHER)),
        (both.into(), both.into())
    );
    f.store
        .dai()
        .apply_whole_retention(NOON + 90 * DAY + 1)
        .unwrap();
    assert_eq!(
        (starts(CUSTOMER), starts(OTHER)),
        (vec![at(1)], both.into())
    );
    f.store
        .dai()
        .apply_whole_retention(NOON + 365 * DAY)
        .unwrap();
    assert_eq!((starts(CUSTOMER), starts(OTHER)), (vec![], both.into()));
    f.store
        .dai()
        .apply_whole_retention(NOON + 365 * DAY + 1)
        .unwrap();
    assert_eq!(starts(OTHER), [at(1)]);
    // The status has no age limit.
    assert!(f.extractor().is_some());
}

/// Stores rows of every host evidence table for both customers, the
/// observations of [`CUSTOMER`] in every state.
fn fill(f: &Fixture) {
    for (n, name) in ["applied", "waiting", "unapplied"].iter().enumerate() {
        let slot = at(5 * i64::try_from(n).unwrap());
        f.store_host(&one(Kind::DcLog, slot, 1, E1, name), at(16));
    }
    f.apply_host(1);
    f.wait_host("waiting", at(16));
    let mut other = one(Kind::DcLog, NOON, 1, E3, "theirs");
    other.customer_id = OTHER;
    f.store_host(&other, at(1));
    for customer in [CUSTOMER, OTHER] {
        let mut dropped = status(Some(at(0)), at(0), &[(at(1), at(2))]);
        dropped.customer_id = customer;
        f.store_status("x", &dropped, at(3));

        // A stored table, and a later snapshot of it that lacks a part.
        let mut stored = snapshot(at(0), "h1", false, software(&[("a", "1")]));
        stored.customer_id = customer;
        stored.endpoint = if customer == CUSTOMER { E1 } else { E3 };
        f.store_snapshot(&stored, at(3));
        let later = DaiHostSnapshot {
            taken_at: at(2),
            ..stored
        };
        for part in split(&later, 3).iter().take(2) {
            f.store_snapshot(part, at(3));
        }
    }
}

/// Returns the rows of the host evidence tables whose key starts with
/// `customer`.
fn host_rows_of(f: &Fixture, customer: u32) -> Vec<Vec<RawRow>> {
    let mut dump = f.host_dump();
    for rows in &mut dump {
        rows.retain(|(key, _)| key.starts_with(&customer_key(customer)));
    }
    dump
}

#[test]
fn deleting_a_customer_removes_its_host_rows_only() {
    let f = host_setup();
    fill(&f);
    let others = host_rows_of(&f, OTHER);
    assert!(others.iter().all(|rows| !rows.is_empty()));
    let mine = host_rows_of(&f, CUSTOMER);
    assert_eq!(
        mine.iter().map(Vec::len).collect::<Vec<_>>(),
        [3, 1, 1, 2, 1, 2]
    );
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert!(host_rows_of(&f, CUSTOMER).iter().all(Vec::is_empty));
    assert_eq!(host_rows_of(&f, OTHER), others);
}

#[test]
fn a_deletion_leaves_nothing_of_what_arrives_during_it() {
    let arrive = |db: &OptimisticTransactionDB, name: &str| {
        let dai = Dai::open(db).unwrap();
        let batch = one(Kind::DcLog, at(20), 1, E1, name);
        dai.store_host_observations(&batch, at(21)).unwrap();
        dai.store_host_status(
            "x",
            &status(Some(at(20)), at(20), &[(at(30), at(31))]),
            at(31),
        )
        .unwrap();
        dai.record_host_extractor(CUSTOMER, "y").unwrap();
        // The last part of the held snapshot, one of a new one, one that is
        // whole, and a confirmation of the stored table.
        let table = |taken_at| snapshot(taken_at, "h1", false, software(&[("a", "1")]));
        for part in split(&table(at(2)), 3).iter().skip(2) {
            dai.store_host_snapshot(part, at(4)).unwrap();
        }
        dai.store_host_snapshot(&split(&table(at(9)), 2)[0], at(9))
            .unwrap();
        let mut whole = table(at(9));
        whole.endpoint = E2;
        dai.store_host_snapshot(&whole, at(9)).unwrap();
        dai.confirm_host_snapshots(
            &confirm(&[(E1, DaiHostTable::Software, at(200), "h1")]),
            at(200),
        )
        .unwrap();
    };
    let f = host_setup();
    fill(&f);
    let others = host_rows_of(&f, OTHER);
    // Before the settings are deleted, and once the scan of the observations
    // that follows has started, with one changing its state then.
    set_before_commit_hook(Box::new(move |db| arrive(db, "before")));
    set_host_scanned_hook(Box::new(move |db| {
        arrive(db, "after");
        let dai = Dai::open(db).unwrap();
        dai.apply_host_observations(CUSTOMER, 1, NOON).unwrap();
    }));
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert!(host_rows_of(&f, CUSTOMER).iter().all(Vec::is_empty));
    assert_eq!(host_rows_of(&f, OTHER), others);
}

#[test]
fn a_backup_keeps_the_host_tables() {
    let permit = acquire_db_permit();
    let data = tempfile::tempdir().unwrap();
    let backup = tempfile::tempdir().unwrap();
    let store = Store::new(data.path(), backup.path(), None).unwrap();
    populate(&store, at(-60));
    let mut f = Fixture {
        store,
        _permit: permit,
        _dirs: (data, backup),
    };
    f.set_enabled(OTHER, true, at(-60));
    for (endpoint, customer) in [(E1, CUSTOMER), (E3, OTHER)] {
        put_endpoint(&f, endpoint, customer);
    }
    fill(&f);
    let before = f.host_dump();
    f.store.backup(true, 1).unwrap();
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert_ne!(f.host_dump(), before);
    f.store.restore_from_latest_backup().unwrap();
    assert_eq!(f.host_dump(), before);
}
