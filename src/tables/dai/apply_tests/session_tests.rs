//! Tests of the logon sessions of endpoints: when they end, the `end`s that
//! wait, and their merges, reads, retention and deletion.

use std::collections::BTreeSet;

use DaiLogonEndReason::{Expired, Logoff, Reboot, Reused};
use review_protocol::types::{
    DaiHostConfirmation, DaiHostLogonPhase, DaiHostLogonWay, DaiHostObservation,
    DaiHostObservationBatch, DaiHostObservationBody, DaiHostOsFamily, DaiHostOsRow, DaiHostRows,
    DaiHostSession, DaiHostSnapshot, DaiHostSnapshotDigest, DaiHostTable, DaiHostTableId,
    HostAccountName,
};

use super::super::{
    account::{
        AccountRow, LogonKey, LogonProtocol, LogonRow, decode_account_key, decode_logon_key,
        set_accounts_scanned_hook,
    },
    device::DeviceEdits,
    host::{ObservationId, State, set_host_scanned_hook},
    logon_session::{SessionRow, decode_account_session_key, decode_session_key, session_key},
    netbios::set_netbios_replaced_hook,
    set_before_commit_hook,
};
use super::*;
use crate::{
    DaiAuditPolicyState, DaiDailyCount, DaiDeviceContextEdit, DaiDeviceLogonKey,
    DaiEndpointHardware, DaiEndpointReport, DaiEndpointReportTimes, DaiHostSnapshotOutcome,
    DaiLogonEndReason, DaiLogonSession, DaiLogonSessionKey, DaiNetbiosRealm, DaiPage,
    DaiPageDirection, DaiPageRequest, DaiTimeRange, HostNetworkGroup, OwnedNetwork, SentaEndpoint,
    event::NetworkType,
    tables::{
        DAI_ACCOUNT_DEVICES, DAI_ACCOUNT_SESSIONS, DAI_ACCOUNTS, DAI_HOST_OBSERVATIONS,
        DAI_LOGON_SESSIONS, DAI_LOGONS, deserialize,
    },
};

mod count_tests;
mod resolve_tests;

const SESSION_FAMILIES: [&str; 2] = [DAI_LOGON_SESSIONS, DAI_ACCOUNT_SESSIONS];
const EVER: DaiTimeRange = DaiTimeRange {
    from: i64::MIN,
    to: i64::MAX,
};
const NO_TIMES: [i64; 0] = [];
/// The numbers of two sessions.
const X: u64 = 7;
const Y: u64 = 8;

// ---- Helpers ----

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

/// Returns the time `hour`:`minute` of the day of the timelines, which is all
/// within the first 7 days of the customer.
fn h(hour: i64, minute: i64) -> i64 {
    NOON + (hour - 10) * HOUR + minute * MINUTE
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
                host_name: "pc01".to_string(),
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

/// Returns [`setup`] with the default site, `10.0.0.0/8` as internal network
/// and the endpoints 1 to 4 of [`CUSTOMER`].
fn hosts() -> Fixture {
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
    f
}

/// A record of an endpoint, by default the start of a console session of
/// `CORP\alice` on Windows endpoint 1.
#[derive(Clone, Copy, Debug)]
struct Rec {
    customer: u32,
    endpoint: u128,
    os: DaiHostOsFamily,
    way: DaiHostLogonWay,
    phase: DaiHostLogonPhase,
    domain: Option<&'static str>,
    name: &'static str,
    session: Option<DaiHostSession>,
    linked: Option<DaiHostSession>,
    remote: Option<&'static str>,
    time: Option<i64>,
    first: i64,
    last: i64,
    count: u32,
    /// Whether it is a `sudo`.
    sudo: bool,
}

fn windows(logon_id: u64) -> DaiHostSession {
    DaiHostSession::Windows { logon_id }
}

fn linux(boot: u128, pid: u32) -> DaiHostSession {
    DaiHostSession::Linux {
        boot_id: id(boot),
        pid,
    }
}

fn start(logon_id: u64, time: i64) -> Rec {
    Rec {
        customer: CUSTOMER,
        endpoint: 1,
        os: DaiHostOsFamily::Windows,
        way: DaiHostLogonWay::Console,
        phase: DaiHostLogonPhase::Start,
        domain: Some("corp"),
        name: "alice",
        session: Some(windows(logon_id)),
        linked: None,
        remote: None,
        time: Some(time),
        first: time,
        last: time,
        count: 1,
        sudo: false,
    }
}

fn end(logon_id: u64, time: i64) -> Rec {
    start(logon_id, time).ended()
}

/// The start of an SSH session in the boot `boot`.
fn ssh(boot: u128, pid: u32, time: i64) -> Rec {
    Rec {
        os: DaiHostOsFamily::Linux,
        way: DaiHostLogonWay::Ssh,
        session: Some(linux(boot, pid)),
        ..start(0, time)
    }
}

impl Rec {
    fn ended(self) -> Self {
        // The way of an end is not to be relied on, and it has no name.
        Self {
            phase: DaiHostLogonPhase::End,
            way: DaiHostLogonWay::Console,
            domain: None,
            name: "",
            ..self
        }
    }

    fn linked(self, logon_id: u64) -> Self {
        Self {
            linked: Some(windows(logon_id)),
            ..self
        }
    }

    fn on(self, endpoint: u128) -> Self {
        Self { endpoint, ..self }
    }

    fn by(self, name: &'static str) -> Self {
        Self { name, ..self }
    }

    fn local(self) -> Self {
        Self {
            domain: None,
            ..self
        }
    }

    fn from(self, ip: &'static str) -> Self {
        Self {
            remote: Some(ip),
            ..self
        }
    }

    fn observation(&self) -> DaiHostObservation {
        let account = HostAccountName {
            name: self.name.to_string(),
            domain: self.domain.map(str::to_string),
            sid: None,
        };
        DaiHostObservation {
            endpoint: id(self.endpoint),
            first_seen: self.first,
            last_seen: self.last,
            count: self.count,
            body: if self.sudo {
                DaiHostObservationBody::Sudo {
                    account,
                    target: "root".to_string(),
                }
            } else {
                DaiHostObservationBody::Logon {
                    os: self.os,
                    way: self.way,
                    phase: self.phase,
                    account,
                    session: self.session,
                    linked_session: self.linked,
                    remote_ip: self.remote.map(ip),
                    time: self.time,
                }
            },
        }
    }

    fn batch(&self, send_id: u64) -> DaiHostObservationBatch {
        DaiHostObservationBatch {
            customer_id: self.customer,
            kind: match self.os {
                DaiHostOsFamily::Windows => Kind::WindowsLogon,
                DaiHostOsFamily::Linux => Kind::LinuxLogon,
            },
            slot_start: slot_floor(self.first).unwrap(),
            send_id,
            part: 0,
            part_count: 1,
            observations: vec![self.observation()],
        }
    }
}

fn apply_in(dai: &Dai<'_>, rec: &Rec, now: i64) {
    assert_eq!(dai.store_host_observations(&rec.batch(1), now).unwrap(), 0);
    dai.apply_host_observations(rec.customer, 500, now).unwrap();
}

fn os_snapshot(n: u128, last_boot: Option<i64>, taken_at: i64) -> DaiHostSnapshot {
    DaiHostSnapshot {
        customer_id: CUSTOMER,
        endpoint: id(n),
        taken_at,
        host_name: "pc01".to_string(),
        content_hash: format!("{last_boot:?}"),
        partial: false,
        part: 0,
        part_count: 1,
        rows: DaiHostRows::Os(vec![DaiHostOsRow {
            name: None,
            version: None,
            build: None,
            last_boot,
            kernel_release: None,
            edition: None,
            install_time: None,
            domain: None,
            domain_role: None,
        }]),
    }
}

fn process_in(dai: &Dai<'_>, endpoints: &[u128], now: i64) {
    let endpoints: Vec<Uuid> = endpoints.iter().copied().map(id).collect();
    let mut times = DaiEndpointReportTimes::default();
    dai.process_endpoints(CUSTOMER, &endpoints, &mut times, now)
        .unwrap();
}

fn all() -> DaiPageRequest<DaiLogonSessionKey> {
    DaiPageRequest {
        from: None,
        direction: DaiPageDirection::Forward,
        limit: 100,
    }
}

/// The start, the end and its reason of a session.
type Span = (i64, Option<(i64, DaiLogonEndReason)>);

impl Fixture {
    fn send_record(&self, rec: &Rec, send_id: u64, now: i64) {
        let batch = rec.batch(send_id);
        let refused = self.store.store_dai_host_observations(&batch, now);
        assert_eq!(refused.unwrap(), 0);
    }

    fn apply_records(&self, now: i64) {
        let left = self.store.apply_dai_host_observations(CUSTOMER, 500, now);
        assert!(!left.unwrap());
    }

    /// Stores and applies `rec` at `now`.
    fn at_now(&self, now: i64, rec: &Rec) {
        self.send_record(rec, 1, now);
        self.apply_records(now);
    }

    /// Stores an os table of endpoint `n` taken at `taken_at`.
    fn os_table(&self, n: u128, last_boot: Option<i64>, taken_at: i64) {
        let snapshot = os_snapshot(n, last_boot, taken_at);
        assert_eq!(
            self.store
                .store_dai_host_snapshot(&snapshot, taken_at)
                .unwrap(),
            DaiHostSnapshotOutcome::Stored
        );
    }

    fn process_hosts(&self, endpoints: &[u128], now: i64) {
        process_in(&self.dai(), endpoints, now);
    }

    fn session_rows(&self) -> BTreeMap<(Uuid, i64, [u8; 16]), SessionRow> {
        self.rows_of(DAI_LOGON_SESSIONS, CUSTOMER)
            .into_iter()
            .map(|(key, value)| {
                let (_, endpoint, start, hash) = decode_session_key(&key).unwrap();
                ((endpoint, start, hash), deserialize(&value).unwrap())
            })
            .collect()
    }

    /// Returns the sessions of endpoint `n` at `now`, in the order of start.
    fn session_ends_at(&self, n: u128, now: i64) -> Vec<Span> {
        self.session_rows()
            .into_iter()
            .filter(|((endpoint, _, _), _)| *endpoint == id(n))
            .map(|((_, start, _), row)| (start, row.end_at(start, now)))
            .collect()
    }

    /// Returns those of endpoint 1 within their first 30 days.
    fn session_ends(&self) -> Vec<Span> {
        self.session_ends_at(1, NOON)
    }

    /// Returns the times of the `end`s in `state`.
    fn ends_in(&self, state: State) -> Vec<i64> {
        let mut times: Vec<i64> = self
            .rows_of(DAI_HOST_OBSERVATIONS, CUSTOMER)
            .into_iter()
            .filter(|(key, _)| ObservationId::decode(key).unwrap().1 == state)
            .filter_map(|(_, value)| {
                let row: super::super::host::ObservationRow = deserialize(&value).unwrap();
                match row.body {
                    DaiHostObservationBody::Logon {
                        phase: DaiHostLogonPhase::End,
                        time,
                        ..
                    } => time,
                    _ => None,
                }
            })
            .collect();
        times.sort_unstable();
        times
    }

    fn delete_observations(&self) {
        let dai = self.dai();
        dai.delete_prefix(&dai.host_observations, &customer_key(CUSTOMER))
            .unwrap();
    }

    /// Returns the account of each name of [`CUSTOMER`].
    fn account_rows(&self) -> BTreeMap<String, (Uuid, AccountRow)> {
        self.rows_of(DAI_ACCOUNTS, CUSTOMER)
            .into_iter()
            .map(|(key, value)| {
                let row: AccountRow = deserialize(&value).unwrap();
                let account = decode_account_key(&key).unwrap().1;
                (row.name.clone(), (account, row))
            })
            .collect()
    }

    fn id_of_account(&self, name: &str) -> Uuid {
        self.account_rows()
            .remove(name)
            .unwrap_or_else(|| panic!("no account {name}"))
            .0
    }

    /// Creates a device at `time` and puts endpoint `n` on it.
    fn on_device(&self, n: u128, time: i64) -> Uuid {
        put_on_device_in(&self.dai(), n, time)
    }

    fn merge_two(&self, survivor: Uuid, other: Uuid) {
        let choices = DaiDeviceContextEdit::default();
        self.dai()
            .merge_devices(CUSTOMER, survivor, &[other], &choices, &NOON)
            .unwrap();
    }

    fn map_corp_realm(&self) {
        map_corp_in(&self.dai());
    }

    /// Asserts that the two tables agree and every session has its account.
    fn assert_consistent(&self) {
        let accounts: BTreeSet<Uuid> = self
            .account_rows()
            .into_values()
            .map(|(id, _)| id)
            .collect();
        let sessions: BTreeSet<_> = self
            .session_rows()
            .into_iter()
            .flat_map(|((endpoint, start, hash), row)| {
                let accounts = row.accounts().into_iter();
                accounts.map(move |account| (account, start, endpoint, hash))
            })
            .collect();
        let index: BTreeSet<_> = self
            .rows_of(DAI_ACCOUNT_SESSIONS, CUSTOMER)
            .into_iter()
            .map(|(key, _)| {
                let (start, endpoint, hash) = decode_account_session_key(&key).unwrap();
                let account = decode_account_key(&key[..20]).unwrap().1;
                (account, start, endpoint, hash)
            })
            .collect();
        assert_eq!(index, sessions);
        assert!(index.iter().all(|(account, ..)| accounts.contains(account)));
    }

    fn device_sessions(&self, device: Uuid, range: DaiTimeRange, now: i64) -> Vec<DaiLogonSession> {
        let page = self
            .store
            .dai_device_sessions(CUSTOMER, device, range, &all(), now);
        page.unwrap().expect("a device").rows
    }

    fn account_sessions(&self, account: Uuid, range: DaiTimeRange) -> Vec<DaiLogonSession> {
        let page = self
            .store
            .dai_account_sessions(CUSTOMER, account, range, &all(), NOON);
        page.unwrap().expect("an account").rows
    }
}

fn put_on_device_in(dai: &Dai<'_>, n: u128, time: i64) -> Uuid {
    dai.write(|txn| {
        let mut edits = DeviceEdits::default();
        let (device, _) = edits.create(&Identifier::endpoint(id(n)), time);
        dai.put_endpoint_on(txn, CUSTOMER, id(n), device, time, &mut edits)?;
        let classifier = super::super::classify::Classifier::new(time);
        edits.flush(
            dai,
            txn,
            CUSTOMER,
            ChangeSource::Operator,
            time,
            &classifier,
        )?;
        Ok(device)
    })
    .unwrap()
}

fn map_corp_in(dai: &Dai<'_>) {
    let revision = dai.netbios_realms(CUSTOMER).unwrap().revision;
    let entry = DaiNetbiosRealm {
        domain: "corp".to_string(),
        realm: "corp.example".to_string(),
    };
    dai.replace_netbios_realms(CUSTOMER, revision, &[entry], NOON)
        .unwrap();
}

/// Something that becomes known of an endpoint.
#[derive(Clone, Copy, Debug)]
enum Known {
    Record(Rec),
    LastBoot(i64),
}

use Known::{LastBoot, Record};

/// Returns every order of `0..count`.
fn orders(count: usize) -> Vec<Vec<usize>> {
    if count == 0 {
        return vec![Vec::new()];
    }
    let shorter = orders(count - 1);
    let insert = |order: &Vec<usize>, at| {
        let mut order = order.clone();
        order.insert(at, count - 1);
        order
    };
    (0..count)
        .flat_map(|at| shorter.iter().map(move |order| insert(order, at)))
        .collect()
}

/// Asserts that endpoints that get `known` in every order, each with one of them
/// after the other or all records at once, have sessions of the ends `expected`,
/// each session given by one of its starts.
fn assert_ends(known: &[Known], expected: &[Span]) {
    let f = hosts();
    let now = NOON + DAY;
    let mut ends: Vec<_> = expected.iter().map(|(_, end)| *end).collect();
    ends.sort_unstable();
    for (n, order) in (100..).zip(orders(known.len())) {
        put_endpoint(&f, n, CUSTOMER);
        for &at in &order {
            match &known[at] {
                Record(rec) => f.at_now(now, &rec.on(n)),
                LastBoot(boot) => {
                    f.os_table(n, Some(*boot), now);
                    f.process_hosts(&[n], now);
                }
            }
        }
        let spans = f.session_ends_at(n, now);
        let mut found: Vec<_> = spans.iter().map(|(_, end)| *end).collect();
        found.sort_unstable();
        assert_eq!(found, ends, "{order:?}: {spans:?}");
        for (start, end) in expected {
            let same = |span: &Span| (span.0 - start).abs() <= MINUTE && span.1 == *end;
            assert!(spans.iter().any(same), "{order:?}: {spans:?}");
        }
    }
    // All at once.
    put_endpoint(&f, 99, CUSTOMER);
    for boot in known {
        if let LastBoot(boot) = boot {
            f.os_table(99, Some(*boot), now);
        }
    }
    for rec in known {
        if let Record(rec) = rec {
            f.send_record(&rec.on(99), 1, now);
        }
    }
    f.apply_records(now);
    let mut found: Vec<_> = f
        .session_ends_at(99, now)
        .iter()
        .map(|(_, end)| *end)
        .collect();
    found.sort_unstable();
    assert_eq!(found, ends);
    f.assert_consistent();
}

// ---- Ends ----

#[test]
fn a_reused_number_ends_the_session_before_it_in_every_order() {
    let known = [
        Record(start(X, h(10, 10))),
        Record(start(X, h(10, 30))),
        Record(end(X, h(10, 40))),
    ];
    let second = (h(10, 30), Some((h(10, 40), Logoff)));
    assert_ends(&known, &[(h(10, 10), Some((h(10, 30), Reused))), second]);
    let known = [&known[..], &[LastBoot(h(10, 25))]].concat();
    assert_ends(&known, &[(h(10, 10), Some((h(10, 25), Reboot))), second]);
}

#[test]
fn three_sessions_of_one_number_have_their_own_ends_in_every_order() {
    assert_ends(
        &[
            Record(start(X, h(10, 0))),
            Record(end(X, h(10, 5))),
            Record(start(X, h(10, 10))),
            Record(start(X, h(10, 20))),
            // At the time of the next start it still belongs to the one before.
            Record(end(X, h(10, 20))),
        ],
        &[
            (h(10, 0), Some((h(10, 5), Logoff))),
            (h(10, 10), Some((h(10, 20), Logoff))),
            (h(10, 20), None),
        ],
    );
}

#[test]
fn an_open_session_of_an_earlier_boot_does_not_take_the_end_of_a_new_one() {
    for (boot, first) in [
        (h(9, 0), (h(10, 30), Reused)),
        (h(10, 20), (h(10, 20), Reboot)),
        (h(10, 50), (h(10, 30), Reused)),
    ] {
        assert_ends(
            &[
                Record(start(X, h(10, 10))),
                Record(end(X, h(10, 40))),
                Record(start(X, h(10, 30))),
                LastBoot(boot),
            ],
            &[
                (h(10, 10), Some(first)),
                (h(10, 30), Some((h(10, 40), Logoff))),
            ],
        );
    }
}

#[test]
fn at_one_time_the_reason_listed_first_applies() {
    let at = h(10, 30);
    let open = Record(start(X, h(10, 10)));
    let logoff = Record(end(X, at));
    let reused = Record(start(X, at));
    let first = |reason| (h(10, 10), Some((at, reason)));
    assert_ends(&[open, logoff, LastBoot(at)], &[first(Logoff)]);
    assert_ends(&[open, logoff, reused], &[first(Logoff), (at, None)]);
    assert_ends(&[open, reused, LastBoot(at)], &[first(Reboot), (at, None)]);
    // The next boot, whose first session has the number of an earlier one.
    assert_ends(
        &[
            Record(ssh(1, 5, h(10, 10))),
            Record(ssh(2, 5, at)),
            Record(ssh(1, 5, at)),
        ],
        &[first(Reboot), (at, None), (at, None)],
    );
}

#[test]
fn an_earlier_end_displaces_a_later_one_whatever_the_reasons() {
    let open = Record(start(X, h(10, 10)));
    let known = |minute: i64, reason| match reason {
        Logoff => Record(end(X, h(10, minute))),
        Reboot => LastBoot(h(10, minute)),
        _ => Record(start(X, h(10, minute))),
    };
    for (early, late) in [
        (Logoff, Reboot),
        (Reboot, Logoff),
        (Logoff, Reused),
        (Reused, Logoff),
        (Reboot, Reused),
        (Reused, Reboot),
    ] {
        let mut expected = vec![(h(10, 10), Some((h(10, 20), early)))];
        match (early, late) {
            (_, Reused) => expected.push((h(10, 30), None)),
            (Reused, reason) => expected.push((h(10, 20), Some((h(10, 30), reason)))),
            _ => {}
        }
        assert_ends(&[open, known(20, early), known(30, late)], &expected);
    }
}

#[test]
fn records_of_three_linux_boots_end_the_sessions_of_the_others() {
    assert_ends(
        &[
            Record(ssh(1, 5, h(10, 0))),
            Record(ssh(1, 6, h(10, 10))),
            Record(ssh(2, 5, h(10, 20))),
            Record(ssh(3, 5, h(10, 30))),
            Record(ssh(2, 5, h(10, 40)).ended()),
        ],
        &[
            (h(10, 0), Some((h(10, 20), Reboot))),
            (h(10, 10), Some((h(10, 20), Reboot))),
            (h(10, 20), Some((h(10, 30), Reboot))),
            (h(10, 30), Some((h(10, 40), Reboot))),
        ],
    );
}

#[test]
fn a_waiting_end_is_a_record_of_its_linux_boot() {
    assert_ends(
        &[
            Record(ssh(1, 5, h(10, 0))),
            Record(ssh(1, 6, h(10, 30))),
            Record(ssh(2, 9, h(10, 20)).ended()),
        ],
        &[(h(10, 0), Some((h(10, 20), Reboot))), (h(10, 30), None)],
    );
}

#[test]
fn the_last_boot_of_a_linux_table_ends_nothing() {
    assert_ends(
        &[Record(ssh(1, 5, h(10, 0))), LastBoot(h(11, 0))],
        &[(h(10, 0), None)],
    );
}

#[test]
fn of_two_ends_of_one_logoff_the_earlier_closes_the_session() {
    let (first, second) = (h(10, 40), h(10, 40) + NS);
    assert_ends(
        &[
            Record(start(X, h(10, 10))),
            Record(end(X, first)),
            Record(end(X, second)),
        ],
        &[(h(10, 10), Some((first, Logoff)))],
    );
}

#[test]
fn an_end_belongs_to_a_start_before_it_by_at_most_30_days() {
    let month = 30 * DAY;
    for (time, expected) in [
        (0, None),
        (-1, None),
        (1, Some((NOON + 1, Logoff))),
        (month, Some((NOON + month, Logoff))),
        (month + 1, Some((NOON + month, Expired))),
    ] {
        for order in orders(2) {
            let f = hosts();
            let recs = [start(X, NOON), end(X, NOON + time)];
            let now = NOON + month + 2;
            for at in order {
                f.at_now(now, &recs[at]);
            }
            let expected = expected.or(Some((NOON + month, Expired)));
            assert_eq!(f.session_ends_at(1, now), [(NOON, expected)], "{time}");
            let open = f.session_ends_at(1, NOON + month - 1);
            let reported = expected.filter(|(_, reason)| *reason == Logoff);
            assert_eq!(open, [(NOON, reported)], "{time}");
        }
    }
}

#[test]
fn an_expired_end_gives_way_to_an_earlier_one_found_later() {
    let (day29, now) = (NOON + 29 * DAY, NOON + 31 * DAY);
    let expired = (NOON, Some((NOON + 30 * DAY, Expired)));
    let first = |f: &Fixture| f.session_ends_at(1, now)[0];
    for case in 0..3 {
        let f = hosts();
        f.at_now(NOON, &start(X, NOON));
        assert_eq!(first(&f), expired);
        let reason = match case {
            0 => {
                f.at_now(now, &end(X, day29));
                Logoff
            }
            1 => {
                f.at_now(now, &start(X, day29));
                Reused
            }
            _ => {
                f.os_table(1, Some(day29), now);
                f.process_hosts(&[1], now);
                Reboot
            }
        };
        assert_eq!(first(&f), (NOON, Some((day29, reason))));
    }
}

// ---- Waiting ----

#[test]
fn an_end_waits_for_24_hours_from_its_application() {
    for (late, closes) in [(0, true), (1, false)] {
        let f = hosts();
        // The record is much older than its application.
        let applied = NOON + 5 * DAY;
        let record = end(X, NOON + HOUR);
        f.at_now(applied, &record);
        assert_eq!(f.ends_in(State::Waiting), [NOON + HOUR]);
        f.at_now(applied + DAY + late, &start(X, NOON));
        let end = closes.then_some((NOON + HOUR, Logoff));
        assert_eq!(f.session_ends(), [(NOON, end)]);
        // Used or dropped, it waits no longer.
        assert_eq!(f.ends_in(State::Waiting), NO_TIMES);
        assert_eq!(f.ends_in(State::Applied), [NOON + HOUR]);
        // A repeated send brings it back no more.
        f.at_now(applied + 2 * DAY, &record);
        assert_eq!(f.session_ends(), [(NOON, end)]);
    }
}

#[test]
fn an_end_displaced_by_a_late_os_table_waits_24_hours_from_then() {
    for (late, closes) in [(0, true), (1, false)] {
        let f = hosts();
        f.at_now(NOON, &start(X, h(10, 0)));
        f.at_now(NOON, &end(X, h(11, 0)));
        assert_eq!(f.session_ends(), [(h(10, 0), Some((h(11, 0), Logoff)))]);
        let stored = NOON + 2 * DAY;
        f.os_table(1, Some(h(10, 30)), stored);
        f.process_hosts(&[1], stored);
        let first = (h(10, 0), Some((h(10, 30), Reboot)));
        assert_eq!(f.session_ends(), [first]);
        assert_eq!(f.ends_in(State::Waiting), [h(11, 0)]);
        f.at_now(stored + DAY + late, &start(X, h(10, 40)));
        let end = closes.then_some((h(11, 0), Logoff));
        assert_eq!(f.session_ends(), [first, (h(10, 40), end)]);
    }
}

#[test]
fn a_displaced_end_whose_observation_was_deleted_does_not_wait() {
    let f = hosts();
    f.at_now(NOON, &start(X, h(10, 0)));
    f.at_now(NOON, &end(X, h(11, 0)));
    f.delete_observations();
    f.os_table(1, Some(h(10, 30)), NOON);
    f.process_hosts(&[1], NOON);
    assert_eq!(f.session_ends(), [(h(10, 0), Some((h(10, 30), Reboot)))]);
    assert_eq!(f.count(DAI_HOST_OBSERVATIONS), 0);
    f.at_now(NOON, &start(X, h(10, 40)));
    assert_eq!(f.session_ends()[1], (h(10, 40), None));
}

#[test]
fn an_end_passes_to_the_session_it_belongs_to() {
    // Also once its observation is deleted.
    for delete in [false, true] {
        let f = hosts();
        f.at_now(NOON, &start(X, h(10, 0)));
        f.at_now(NOON, &end(X, h(11, 0)));
        if delete {
            f.delete_observations();
        }
        f.at_now(NOON, &start(X, h(10, 40)));
        assert_eq!(
            f.session_ends(),
            [
                (h(10, 0), Some((h(10, 40), Reused))),
                (h(10, 40), Some((h(11, 0), Logoff))),
            ]
        );
        assert_eq!(f.ends_in(State::Waiting), NO_TIMES);
    }
}

#[test]
fn a_later_end_of_a_closed_session_waits() {
    let f = hosts();
    f.at_now(NOON, &start(X, h(10, 0)));
    f.at_now(NOON, &end(X, h(10, 30)));
    let before = f.rows(DAI_LOGON_SESSIONS);
    f.at_now(NOON, &end(X, h(10, 31)));
    assert_eq!(f.rows(DAI_LOGON_SESSIONS), before);
    assert_eq!(f.ends_in(State::Waiting), [h(10, 31)]);
    // The one before it displaces the one that closed the session.
    f.at_now(NOON, &end(X, h(10, 20)));
    assert_eq!(f.session_ends(), [(h(10, 0), Some((h(10, 20), Logoff)))]);
    assert_eq!(f.ends_in(State::Waiting), [h(10, 30), h(10, 31)]);
}

#[test]
fn an_end_in_two_sends_closes_a_session_and_waits_as_both() {
    let f = hosts();
    f.at_now(NOON, &start(X, h(10, 0)));
    for send in [1, 2] {
        f.send_record(&end(X, h(10, 30)), send, NOON);
        f.apply_records(NOON);
    }
    assert_eq!(f.ends_in(State::Applied), [h(10, 30); 2]);
    f.at_now(NOON, &end(X, h(10, 20)));
    assert_eq!(f.ends_in(State::Waiting), [h(10, 30); 2]);
}

#[test]
fn a_dropped_end_keeps_the_reboot_it_showed() {
    let f = hosts();
    f.at_now(NOON, &ssh(1, 5, h(10, 0)));
    f.at_now(NOON, &ssh(2, 5, h(10, 20)).ended());
    let reboot = Some((h(10, 20), Reboot));
    assert_eq!(f.session_ends(), [(h(10, 0), reboot)]);
    // It no longer counts for what arrives now.
    f.at_now(NOON + DAY + 1, &ssh(1, 6, h(10, 10)));
    assert_eq!(f.session_ends(), [(h(10, 0), reboot), (h(10, 10), None)]);
}

#[test]
fn a_record_that_tells_no_session_changes_none() {
    let f = hosts();
    f.at_now(NOON, &start(X, h(10, 0)));
    f.at_now(NOON, &ssh(1, 5, h(10, 0)).on(2));
    let before = SESSION_FAMILIES.map(|family| f.rows(family));
    let other = start(X, h(10, 10));
    for rec in [
        Rec {
            session: None,
            ..other
        },
        Rec {
            time: None,
            ..other
        },
        // No account.
        Rec { name: "", ..other },
        Rec {
            way: DaiHostLogonWay::Ssh,
            ..other
        },
        // A number of another system.
        Rec {
            session: Some(linux(3, 1)),
            ..other
        },
        Rec {
            session: None,
            ..other.ended()
        },
        Rec {
            time: None,
            ..other.ended()
        },
        Rec {
            session: Some(linux(3, 1)),
            ..other.ended()
        },
        Rec {
            way: DaiHostLogonWay::Remote,
            ..ssh(2, 5, h(10, 10)).on(2)
        },
        Rec {
            name: "",
            ..ssh(2, 5, h(10, 10)).on(2)
        },
    ] {
        f.at_now(NOON, &rec);
        assert_eq!(
            SESSION_FAMILIES.map(|family| f.rows(family)),
            before,
            "{rec:?}"
        );
    }
    assert_eq!(f.ends_in(State::Waiting), NO_TIMES);
}

// ---- Reboots ----

#[test]
fn a_new_os_table_ends_every_session_from_before_the_boot() {
    let f = hosts();
    let boot = h(12, 0);
    for (minutes, number) in [(-60, 1), (-3, 2), (-2, 3), (0, 4), (1, 5)] {
        f.at_now(NOON, &start(number, boot + minutes * MINUTE));
    }
    f.at_now(NOON, &start(6, boot - 2 * MINUTE - 1));
    f.at_now(NOON, &start(1, h(11, 0)).on(2));
    f.os_table(1, Some(boot), NOON);
    f.process_hosts(&[1, 2], NOON);
    let ends: Vec<_> = f
        .session_ends()
        .iter()
        .map(|(_, end)| end.is_some())
        .collect();
    assert_eq!(ends, [true, true, true, false, false, false]);
    assert_eq!(f.session_ends_at(2, NOON), [(h(11, 0), None)]);
    // One applied after it goes by it at once.
    f.at_now(NOON, &start(7, h(11, 30)));
    assert_eq!(f.session_ends()[1], (h(11, 30), Some((boot, Reboot))));
}

#[test]
fn a_reboot_keeps_its_effect() {
    let f = hosts();
    let mut times = DaiEndpointReportTimes::default();
    let mut process = |now| {
        let store = &f.store;
        store
            .process_dai_endpoints(CUSTOMER, &[id(1)], &mut times, now)
            .unwrap();
    };
    f.at_now(NOON, &start(X, h(10, 0)));
    f.os_table(1, Some(h(10, 30)), NOON);
    process(NOON);
    let ended = (h(10, 0), Some((h(10, 30), Reboot)));
    assert_eq!(f.session_ends(), [ended]);
    // A later last boot ends only what is open.
    f.at_now(NOON, &start(Y, h(10, 40)));
    f.os_table(1, Some(h(11, 30)), NOON + HOUR);
    process(NOON + HOUR);
    let second = (h(10, 40), Some((h(11, 30), Reboot)));
    assert_eq!(f.session_ends(), [ended, second]);
    // And one that is no longer usable, or absent, reopens none.
    f.os_table(1, None, NOON + 2 * HOUR);
    process(NOON + 2 * HOUR);
    f.at_now(NOON + 40 * DAY, &end(9, h(12, 0)));
    assert_eq!(f.session_ends(), [ended, second]);
}

#[test]
fn only_a_usable_os_table_tells_a_reboot() {
    let boot = h(11, 0);
    let open = [(h(10, 0), None)];
    let ended = [(h(10, 0), Some((boot, Reboot)))];
    let month = 30 * DAY;
    // Its age.
    for (late, spans) in [(0, ended), (1, open)] {
        let f = hosts();
        f.os_table(1, Some(boot), NOON);
        f.at_now(NOON + month + late, &start(X, h(10, 0)));
        f.process_hosts(&[1], NOON + month + late);
        assert_eq!(f.session_ends(), spans);
    }
    // Stored while the key counts as duplicated, and confirmed after.
    let f = hosts();
    let mut times = DaiEndpointReportTimes::default();
    let mut process = |now| {
        let store = &f.store;
        store
            .process_dai_endpoints(CUSTOMER, &[id(1)], &mut times, now)
            .unwrap();
    };
    f.store.record_dai_duplicate_key(id(1), NOON, NOON).unwrap();
    f.os_table(1, Some(boot), NOON + HOUR);
    f.at_now(NOON + HOUR, &start(X, h(10, 0)));
    process(NOON + HOUR);
    assert_eq!(f.session_ends(), open);
    let confirmation = |time| DaiHostConfirmation {
        customer_id: CUSTOMER,
        snapshots: vec![DaiHostSnapshotDigest {
            endpoint: id(1),
            table: DaiHostTable::Os,
            taken_at: time,
            content_hash: format!("{:?}", Some(boot)),
        }],
    };
    let missing: Vec<DaiHostTableId> = Vec::new();
    for (time, spans) in [(NOON + DAY, open), (NOON + DAY + 2 * HOUR, ended)] {
        assert_eq!(
            f.store
                .confirm_dai_host_snapshots(&confirmation(time), time)
                .unwrap(),
            missing
        );
        process(time);
        assert_eq!(f.session_ends(), spans);
    }
}

#[test]
fn a_table_that_was_unusable_meanwhile_is_gone_by_again() {
    let f = hosts();
    let mut times = DaiEndpointReportTimes::default();
    let boot = h(11, 0);
    f.os_table(1, Some(boot), NOON);
    f.store
        .process_dai_endpoints(CUSTOMER, &[id(1)], &mut times, NOON)
        .unwrap();
    // Applied while the table is too old.
    let later = NOON + 31 * DAY;
    f.at_now(later, &start(X, h(10, 0)));
    assert_eq!(f.session_ends(), [(h(10, 0), None)]);
    let confirmation = DaiHostConfirmation {
        customer_id: CUSTOMER,
        snapshots: vec![DaiHostSnapshotDigest {
            endpoint: id(1),
            table: DaiHostTable::Os,
            taken_at: later,
            content_hash: format!("{:?}", Some(boot)),
        }],
    };
    f.store
        .confirm_dai_host_snapshots(&confirmation, later)
        .unwrap();
    f.store
        .process_dai_endpoints(CUSTOMER, &[id(1)], &mut times, later)
        .unwrap();
    assert_eq!(f.session_ends(), [(h(10, 0), Some((boot, Reboot)))]);
}

// ---- Two sessions of one logon ----

#[test]
fn the_two_starts_of_a_logon_are_one_session_in_every_order() {
    let (x, y) = (h(10, 10), h(10, 10) + 30 * NS);
    let pair = [Record(start(X, x).linked(Y)), Record(start(Y, y).linked(X))];
    let with = |more: &[Known]| [&pair[..], more].concat();
    let one = |end| [(x, end)];
    assert_ends(&with(&[]), &one(None));
    for number in [X, Y] {
        assert_ends(
            &with(&[Record(end(number, h(11, 0)))]),
            &one(Some((h(11, 0), Logoff))),
        );
        // Between the two starts it ends nothing.
        assert_ends(&with(&[Record(end(number, x + NS))]), &one(None));
        // Either number is reused.
        assert_ends(
            &with(&[Record(start(number, h(11, 0)))]),
            &[(x, Some((h(11, 0), Reused))), (h(11, 0), None)],
        );
    }
    // The 2 minutes count from the later start.
    assert_ends(&with(&[LastBoot(x + 2 * MINUTE + 1)]), &one(None));
    assert_ends(&with(&[LastBoot(y + 2 * MINUTE)]), &one(None));
    let boot = y + 2 * MINUTE + 1;
    assert_ends(&with(&[LastBoot(boot)]), &one(Some((boot, Reboot))));
    // An earlier session with the number of the second start ends at that.
    assert_ends(
        &with(&[Record(start(Y, h(9, 0)))]),
        &[(h(9, 0), Some((y, Reused))), (x, None)],
    );
}

#[test]
fn only_starts_near_each_other_that_name_each_other_are_one_logon() {
    let x = h(10, 10);
    for (apart, linked, sessions) in [
        (MINUTE, Some(X), 1),
        (-MINUTE, Some(X), 1),
        (MINUTE + 1, Some(X), 2),
        (-MINUTE - 1, Some(X), 2),
        (0, None, 2),
        (0, Some(9), 2),
    ] {
        let first = start(X, x).linked(Y);
        let second = Rec {
            linked: linked.map(windows),
            ..start(Y, x + apart)
        };
        for recs in [[&first, &second], [&second, &first]] {
            let f = hosts();
            for rec in recs {
                f.at_now(NOON, rec);
            }
            assert_eq!(f.session_ends().len(), sessions, "{apart} {linked:?}");
        }
    }
}

#[test]
fn a_second_start_joins_after_the_observation_of_the_first_is_deleted() {
    let f = hosts();
    let (x, y) = (h(10, 10), h(10, 10) + 30 * NS);
    f.at_now(NOON, &start(X, x).linked(Y));
    f.delete_observations();
    f.at_now(NOON + 8 * DAY, &start(Y, y).linked(X));
    // Another send of either changes nothing.
    let joined = f.session_rows();
    for (send, rec) in [(2, start(Y, y).linked(X)), (3, start(X, x).linked(Y))] {
        f.send_record(&rec, send, NOON + 8 * DAY);
        f.apply_records(NOON + 8 * DAY);
    }
    assert_eq!(f.session_rows(), joined);
    let row = joined.into_values().next().unwrap();
    assert_eq!(row.number, windows(X));
    assert_eq!(row.linked, Some(windows(Y)));
    assert_eq!(
        row.second.map(|second| (second.number, second.start)),
        Some((windows(Y), y))
    );
    // It takes no third one.
    f.at_now(NOON, &start(Y, y + NS).linked(X));
    assert_eq!(f.session_ends().len(), 2);
}

#[test]
fn a_displaced_end_closes_no_session_that_has_only_the_other_number() {
    let f = hosts();
    f.at_now(NOON, &start(X, h(10, 0)).linked(Y));
    f.at_now(NOON, &start(Y, h(10, 0)).linked(X));
    f.at_now(NOON, &end(X, h(11, 0)));
    f.at_now(NOON, &start(Y, h(10, 30)));
    assert_eq!(
        f.session_ends(),
        [(h(10, 0), Some((h(10, 30), Reused))), (h(10, 30), None),]
    );
    assert_eq!(f.ends_in(State::Waiting), [h(11, 0)]);
    // One with the number does take it.
    f.at_now(NOON, &start(X, h(10, 40)));
    assert_eq!(f.session_ends()[2], (h(10, 40), Some((h(11, 0), Logoff))));
}

#[test]
fn thirty_days_count_from_the_later_start() {
    let month = 30 * DAY;
    let y = NOON + MINUTE;
    let recs = [
        start(X, NOON).linked(Y),
        start(Y, y).linked(X),
        end(X, y + month),
    ];
    for order in orders(3) {
        let f = hosts();
        for at in order {
            f.at_now(y + month, &recs[at]);
        }
        let end = f.session_ends_at(1, y + month)[0].1;
        assert_eq!(end, Some((y + month, Logoff)));
    }
}

// ---- What is read ----

#[test]
fn only_sessions_around_the_records_are_read() {
    let f = hosts();
    let day = |day: i64| NOON + day * DAY;
    // Rows that cannot be read: a read of one fails.
    let invalid = |endpoint, start| {
        let key = session_key(CUSTOMER, id(endpoint), start, &[0; 16]);
        let family = f.db().cf_handle(DAI_LOGON_SESSIONS).unwrap();
        f.db().put_cf(family, key, b"").unwrap();
    };
    for start in [day(-31), day(32), day(69), day(131)] {
        invalid(1, start);
    }
    invalid(2, day(0));
    // Two records far apart in one application, however late "now" is.
    f.send_record(&start(X, day(0)), 1, NOON);
    f.send_record(&start(X, day(100)), 1, NOON);
    f.apply_records(day(200));
    f.at_now(day(200), &end(X, day(1)));
    let dai = f.dai();
    let read = |start| {
        let key = customer_key(CUSTOMER);
        let rows = dai.read(|txn| Dai::scan(&dai.logon_sessions, txn, &key));
        rows.unwrap()
            .into_iter()
            .find(|(key, _)| decode_session_key(key).unwrap().2 == start)
            .map(|(_, value)| deserialize::<SessionRow>(&value).unwrap().end)
            .unwrap()
    };
    assert_eq!(read(day(0)).map(|end| end.time), Some(day(1)));
    assert_eq!(read(day(100)), None);
}

// ---- Accounts ----

#[test]
fn the_sessions_of_a_merged_account_move_to_the_survivor() {
    let f = hosts();
    let realm = Rec {
        domain: None,
        name: "alice@corp.example",
        ..start(1, h(10, 0)).on(2)
    };
    f.at_now(NOON, &start(X, h(10, 0)));
    f.at_now(NOON, &start(Y, h(10, 5)).by("bob"));
    f.at_now(NOON, &realm);
    let (merged, survivor) = (
        f.id_of_account("CORP\\ALICE"),
        f.id_of_account("ALICE@CORP.EXAMPLE"),
    );
    let contents = |f: &Fixture| -> Vec<SessionRow> {
        let without_account = |row| SessionRow {
            account: Uuid::nil(),
            ..row
        };
        f.session_rows()
            .into_values()
            .map(without_account)
            .collect()
    };
    let before = contents(&f);
    f.map_corp_realm();
    f.assert_consistent();
    assert_eq!(contents(&f), before);
    let of = |account| {
        let sessions = f.account_sessions(account, EVER);
        let keys = sessions.iter().map(|session| session.key.endpoint);
        keys.collect::<BTreeSet<_>>()
    };
    assert_eq!(of(survivor), [id(1), id(2)].into());
    assert_eq!(of(merged), of(survivor));
    // Renamed, not merged.
    assert_eq!(
        f.account_sessions(f.id_of_account("BOB@CORP.EXAMPLE"), EVER)
            .len(),
        1
    );
    // The end of a moved session still finds it.
    f.at_now(NOON, &end(X, h(11, 0)));
    assert_eq!(f.session_ends()[0], (h(10, 0), Some((h(11, 0), Logoff))));
}

#[test]
fn the_account_of_a_second_start_is_kept_for_a_session_of_its_own() {
    let f = hosts();
    let (b, c) = (h(10, 0) + 50 * NS, h(10, 0) + 100 * NS);
    f.at_now(
        NOON,
        &Rec {
            domain: None,
            name: "alice@corp.example",
            ..start(1, h(9, 0)).on(2)
        },
    );
    f.at_now(NOON, &start(Y, b).linked(X).by("bob"));
    f.at_now(NOON, &start(X, c).linked(Y));
    f.assert_consistent();
    let (bob, alice) = (f.id_of_account("CORP\\BOB"), f.id_of_account("CORP\\ALICE"));
    let starts = |f: &Fixture, account| -> Vec<i64> {
        let sessions = f.account_sessions(account, EVER).into_iter();
        sessions.map(|session| session.key.start).collect()
    };
    // The session is that of its first start only.
    assert_eq!(starts(&f, bob), [b]);
    assert_eq!(starts(&f, alice), NO_TIMES);

    // The other account is merged, and then its start is a session of its own.
    f.map_corp_realm();
    f.assert_consistent();
    let survivor = f.id_of_account("ALICE@CORP.EXAMPLE");
    assert_eq!(starts(&f, survivor), [h(9, 0)]);
    f.delete_observations();
    f.at_now(NOON, &start(X, h(10, 0)).linked(Y).by("bob"));
    f.assert_consistent();
    assert_eq!(starts(&f, survivor), [c, h(9, 0)]);
    assert_eq!(starts(&f, f.id_of_account("BOB@CORP.EXAMPLE")), [b]);

    // Both rows go with the session.
    f.store
        .dai()
        .apply_whole_retention(NOON + 400 * DAY)
        .unwrap();
    assert_eq!(f.session_rows().len(), 0);
    f.assert_consistent();
}

#[test]
fn sessions_applied_during_a_merge_of_accounts_are_the_survivors() {
    let realm = Rec {
        domain: None,
        name: "alice@corp.example",
        ..start(1, h(10, 0)).on(2)
    };
    // An application commits while the accounts are merged, and the reverse.
    for merge_first in [false, true] {
        let f = hosts();
        f.at_now(NOON, &start(X, h(10, 0)));
        f.at_now(NOON, &realm);
        let survivor = f.id_of_account("ALICE@CORP.EXAMPLE");
        if merge_first {
            set_before_commit_hook(Box::new(|db| map_corp_in(&open_dai(db))));
            f.at_now(NOON, &start(Y, h(10, 30)));
        } else {
            set_netbios_replaced_hook(Box::new(|db| {
                apply_in(&open_dai(db), &start(Y, h(10, 30)), NOON);
            }));
            f.map_corp_realm();
        }
        f.assert_consistent();
        assert_eq!(f.account_sessions(survivor, EVER).len(), 3);
        assert_eq!(f.account_rows().len(), 1);
    }
}

#[test]
fn an_account_a_session_names_does_not_expire() {
    let f = hosts();
    let old = NOON - 10 * DAY;
    f.at_now(NOON, &start(X, NOON).by("kept"));
    f.at_now(NOON, &start(Y, old).by("gone"));
    // Only the session of the first is left of what refers to it.
    let dai = f.dai();
    for family in [&dai.logons, &dai.account_devices] {
        dai.delete_prefix(family, &customer_key(CUSTOMER)).unwrap();
    }
    let (kept, mut row) = f.account_rows().remove("CORP\\KEPT").unwrap();
    row.last_seen = old;
    let key = super::super::account::account_key(CUSTOMER, kept);
    f.put(DAI_ACCOUNTS, &key, &row);
    f.retention(old + 180 * DAY + 1);
    assert_eq!(
        f.account_rows().into_keys().collect::<Vec<_>>(),
        ["CORP\\KEPT"]
    );
    assert_eq!(f.session_rows().len(), 1);
    f.assert_consistent();
    // Nor one that gets a session while it is about to expire.
    set_accounts_scanned_hook(Box::new(|db| {
        apply_in(&open_dai(db), &start(9, NOON + DAY).by("kept"), NOON);
    }));
    f.retention(NOON + 180 * DAY + 1);
    assert_eq!(f.session_rows().len(), 1);
    f.assert_consistent();
    f.retention(NOON + 181 * DAY + 1);
    assert_eq!(f.account_rows().len(), 0);
}

// ---- Races ----

#[test]
fn an_application_racing_an_os_table_or_a_processing_is_as_if_sequential() {
    let ended = [(h(10, 0), Some((h(10, 30), Reboot)))];
    // The table is stored, and gone by, during the application.
    let f = hosts();
    set_before_commit_hook(Box::new(|db| {
        let dai = open_dai(db);
        dai.store_host_snapshot(&os_snapshot(1, Some(h(10, 30)), NOON), NOON)
            .unwrap();
        process_in(&dai, &[1], NOON);
    }));
    f.at_now(NOON, &start(X, h(10, 0)));
    assert_eq!(f.session_ends(), ended);
    drop(f);

    // An `end` is applied during the processing.
    let f = hosts();
    f.at_now(NOON, &start(X, h(10, 0)));
    f.os_table(1, Some(h(10, 30)), NOON);
    set_before_commit_hook(Box::new(|db| {
        apply_in(&open_dai(db), &end(X, h(10, 20)), NOON);
    }));
    f.process_hosts(&[1], NOON);
    assert_eq!(f.session_ends(), [(h(10, 0), Some((h(10, 20), Logoff)))]);
    assert_eq!(f.ends_in(State::Waiting), NO_TIMES);
    drop(f);

    // The processing displaces the `end` of a session while its next one is
    // applied, which takes it.
    let f = hosts();
    f.at_now(NOON, &start(X, h(10, 0)));
    f.at_now(NOON, &end(X, h(11, 0)));
    f.os_table(1, Some(h(10, 30)), NOON);
    set_before_commit_hook(Box::new(|db| process_in(&open_dai(db), &[1], NOON)));
    f.at_now(NOON, &start(X, h(10, 40)));
    assert_eq!(f.session_ends()[0], ended[0]);
    assert_eq!(f.session_ends()[1], (h(10, 40), Some((h(11, 0), Logoff))));
    assert_eq!(f.ends_in(State::Waiting), NO_TIMES);
}

#[test]
fn of_two_applications_for_one_endpoint_the_later_sees_the_earlier() {
    // The start is applied while the end is, which finds no session at first.
    let f = hosts();
    f.send_record(&end(X, h(10, 30)), 1, NOON);
    set_before_commit_hook(Box::new(|db| {
        let dai = open_dai(db);
        let batch = start(X, h(10, 0)).batch(1);
        dai.store_host_observations(&batch, NOON).unwrap();
        // Only the one of the earlier slot.
        assert!(dai.apply_host_observations(CUSTOMER, 1, NOON).unwrap());
    }));
    f.apply_records(NOON);
    let closed = [(h(10, 0), Some((h(10, 30), Logoff)))];
    assert_eq!(f.session_ends(), closed);
    assert_eq!(f.ends_in(State::Applied), [h(10, 30)]);
}

// ---- Reads ----

#[test]
fn a_session_is_read_with_everything_it_has() {
    let f = hosts();
    let device = f.on_device(1, NOON);
    let rec = Rec {
        way: DaiHostLogonWay::Remote,
        ..start(X, h(10, 0)).from("203.0.113.5")
    };
    f.at_now(NOON, &rec);
    f.at_now(NOON, &end(X, h(11, 0)));
    f.at_now(NOON, &ssh(1, 5, h(12, 0)).on(2));
    let account = f.id_of_account("CORP\\ALICE");
    let sessions = f.account_sessions(account, EVER);
    let keys: Vec<_> = sessions.iter().map(|session| session.key).collect();
    let expected = [
        DaiLogonSession {
            key: keys[0],
            device: None,
            account,
            system: DaiHostOsFamily::Linux,
            way: DaiHostLogonWay::Ssh,
            remote_ip: None,
            remote_subject: None,
            end: None,
            end_reason: None,
            is_administrator: None,
        },
        DaiLogonSession {
            key: keys[1],
            device: Some(device),
            account,
            system: DaiHostOsFamily::Windows,
            way: DaiHostLogonWay::Remote,
            remote_ip: Some(ip("203.0.113.5")),
            remote_subject: Some("ip:203.0.113.5".to_string()),
            end: Some(h(11, 0)),
            end_reason: Some(Logoff),
            is_administrator: None,
        },
    ];
    assert_eq!(sessions, expected);
    assert_eq!((keys[0].start, keys[0].endpoint), (h(12, 0), id(2)));
    assert_eq!((keys[1].start, keys[1].endpoint), (h(10, 0), id(1)));
    assert_eq!(f.device_sessions(device, EVER, NOON), expected[1..]);
    // Logons are read apart, and an unknown id gives none.
    let unknown = id(77);
    let of_device = |customer, device| {
        f.store
            .dai_device_sessions(customer, device, EVER, &all(), NOON)
            .unwrap()
    };
    assert_eq!(of_device(CUSTOMER, unknown), None);
    assert_eq!(of_device(OTHER, device), None);
    let of_account = |customer, account| {
        f.store
            .dai_account_sessions(customer, account, EVER, &all(), NOON)
            .unwrap()
    };
    assert_eq!(of_account(CUSTOMER, unknown), None);
    assert_eq!(of_account(OTHER, account), None);
}

#[test]
fn sessions_that_overlap_a_closed_range_are_read() {
    let f = hosts();
    let device = f.on_device(1, NOON);
    let day = |day: i64| NOON + day * DAY;
    f.at_now(NOON, &start(1, day(0)));
    f.at_now(NOON, &end(1, day(2)));
    f.at_now(NOON, &start(2, day(5)));
    let account = f.id_of_account("CORP\\ALICE");
    let read = |from, to, now| -> Vec<i64> {
        let range = DaiTimeRange { from, to };
        let sessions = f.device_sessions(device, range, now);
        let of_account = f
            .store
            .dai_account_sessions(CUSTOMER, account, range, &all(), now);
        assert_eq!(of_account.unwrap().unwrap().rows, sessions);
        sessions.iter().map(|session| session.key.start).collect()
    };
    let (first, second) = (day(0), day(5));
    assert_eq!(read(i64::MIN, first - 1, day(6)), NO_TIMES);
    assert_eq!(read(i64::MIN, first, day(6)), [first]);
    assert_eq!(read(day(1), day(1), day(6)), [first]);
    assert_eq!(read(day(2), day(4), day(6)), [first]);
    assert_eq!(read(day(2) + 1, day(4), day(6)), NO_TIMES);
    assert_eq!(read(day(2), day(5), day(6)), [second, first]);
    // An open one overlaps whatever comes, until it is expired.
    assert_eq!(read(day(80), day(90), day(34)), [second]);
    assert_eq!(read(day(80), day(90), day(35)), NO_TIMES);
    assert_eq!(read(day(35), day(90), day(100)), [second]);
    assert_eq!(read(day(35) + 1, day(90), day(100)), NO_TIMES);
    assert_eq!(read(day(9), day(1), day(6)), NO_TIMES);
}

#[test]
fn sessions_are_read_in_pages() {
    let f = hosts();
    let device = f.on_device(1, NOON);
    f.dai()
        .write(|txn| {
            let mut edits = DeviceEdits::default();
            let dai = f.dai();
            dai.put_endpoint_on(txn, CUSTOMER, id(2), device, NOON, &mut edits)?;
            let classifier = super::super::classify::Classifier::new(NOON);
            edits.flush(
                &dai,
                txn,
                CUSTOMER,
                ChangeSource::Operator,
                NOON,
                &classifier,
            )
        })
        .unwrap();
    for minute in 0..3 {
        for number in [X, Y] {
            f.at_now(NOON, &start(number, h(10, minute)).on(1));
            f.at_now(NOON, &start(number, h(10, minute)).on(2));
        }
    }
    let whole = f.device_sessions(device, EVER, NOON);
    assert_eq!(whole.len(), 12);
    let keys: Vec<_> = whole.iter().map(|session| session.key).collect();
    let mut sorted = keys.clone();
    sorted.sort_unstable();
    assert_eq!(keys, sorted);
    assert!(keys.is_sorted_by_key(|key| std::cmp::Reverse(key.start)));
    let read = |from, direction, limit| -> DaiPage<DaiLogonSession> {
        let request = DaiPageRequest {
            from,
            direction,
            limit,
        };
        f.store
            .dai_device_sessions(CUSTOMER, device, EVER, &request, NOON)
            .unwrap()
            .unwrap()
    };
    let mut paged = Vec::new();
    let mut from = None;
    loop {
        let page = read(from, DaiPageDirection::Forward, 5);
        assert_eq!(page.total, 12);
        from = page.rows.last().map(|session| session.key);
        paged.extend(page.rows);
        if !page.has_more {
            break;
        }
    }
    assert_eq!(paged, whole);
    let back = read(Some(keys[4]), DaiPageDirection::Backward, 3);
    assert_eq!((back.rows, back.has_more), (whole[1..4].to_vec(), true));
}

#[test]
fn a_page_holds_at_most_100_sessions() {
    let f = hosts();
    for number in 0..101 {
        let time = h(10, 0) + i64::try_from(number).unwrap();
        f.send_record(&start(number, time), number, NOON);
    }
    f.apply_records(NOON);
    let request = DaiPageRequest {
        limit: usize::MAX,
        ..all()
    };
    let account = f.id_of_account("CORP\\ALICE");
    let page = f
        .store
        .dai_account_sessions(CUSTOMER, account, EVER, &request, NOON)
        .unwrap()
        .unwrap();
    assert_eq!(page.rows.len(), crate::DAI_LOGON_SESSION_MAX_ROWS);
    assert_eq!((page.total, page.has_more), (101, true));
}

#[test]
fn a_device_has_the_sessions_of_the_endpoints_it_has_now() {
    let f = hosts();
    let (one, two) = (f.on_device(1, NOON), f.on_device(2, NOON));
    let empty = f.on_device(3, NOON);
    f.at_now(NOON, &start(X, h(10, 0)).on(1));
    f.at_now(NOON, &start(Y, h(10, 5)).on(2));
    let stored = SESSION_FAMILIES.map(|family| f.rows(family));
    let endpoints = |device| -> Vec<u128> {
        let sessions = f.device_sessions(device, EVER, NOON);
        assert!(sessions.iter().all(|session| {
            let now = f.store.dai_endpoint_device(CUSTOMER, session.key.endpoint);
            session.device == now.unwrap()
        }));
        sessions
            .iter()
            .map(|session| session.key.endpoint.as_u128())
            .collect()
    };
    assert_eq!((endpoints(one), endpoints(two)), (vec![1], vec![2]));
    assert_eq!(endpoints(empty), Vec::<u128>::new());
    f.merge_two(one, two);
    // An old id is followed.
    assert_eq!((endpoints(one), endpoints(two)), (vec![2, 1], vec![2, 1]));
    let split = f
        .dai()
        .split_device(
            CUSTOMER,
            one,
            &[(&Identifier::endpoint(id(1))).into()],
            &NOON,
        )
        .unwrap();
    assert_eq!((endpoints(one), endpoints(split)), (vec![2], vec![1]));
    assert_eq!(SESSION_FAMILIES.map(|family| f.rows(family)), stored);
}

#[test]
fn a_detached_endpoint_takes_its_sessions_along() {
    let f = hosts();
    let device = f.on_device(1, m(0));
    f.at_now(NOON, &start(X, h(10, 0)).on(1));
    f.at_now(NOON, &start(Y, h(10, 5)).on(2));
    let stored = SESSION_FAMILIES.map(|family| f.rows(family));
    let mut times = DaiEndpointReportTimes::default();
    for n in [1, 2] {
        let dai = f.dai();
        dai.write(|txn| dai.set_endpoint_vdi(txn, CUSTOMER, id(n), false))
            .unwrap();
    }
    // The second has the hardware of the first and joins its device, until the
    // two turn out to be alive at the same time.
    let mut held = Vec::new();
    for (minute, n) in (1..).zip([1, 2, 1, 2]) {
        let report = DaiEndpointReport {
            endpoint: id(n),
            received_at: m(minute),
            hardware: DaiEndpointHardware {
                machine_id_hash: [1; 32],
                smbios_uuid: None,
                smbios_serial: None,
            },
            audit_policy: DaiAuditPolicyState::Applied,
            os_family: DaiHostOsFamily::Windows,
            addresses: Vec::new(),
        };
        f.store.store_dai_endpoint_report(&report).unwrap();
        f.store
            .process_dai_endpoints(CUSTOMER, &[id(n)], &mut times, m(minute))
            .unwrap();
        held.push(f.device_sessions(device, EVER, NOON).len());
    }
    assert_eq!(held, [1, 2, 2, 1]);
    let new = f.store.dai_endpoint_device(CUSTOMER, id(2)).unwrap();
    let sessions = f.device_sessions(new.expect("a device"), EVER, NOON);
    assert_eq!(sessions.len(), 1);
    assert_eq!((sessions[0].key.endpoint, sessions[0].device), (id(2), new));
    assert_eq!(SESSION_FAMILIES.map(|family| f.rows(family)), stored);
}

// ---- Retention and deletion ----

/// Returns [`hosts`] with endpoint 9 of [`OTHER`], whose settings are stored.
fn two_customers() -> Fixture {
    let f = hosts();
    f.store.ensure_default_site(OTHER).unwrap();
    put_endpoint(&f, 9, OTHER);
    let update = DaiSettingsUpdate {
        device_account_identification: true,
        observation_kinds: DaiSettings::default().enabled_observation_kinds(),
        inactivity_multiplier: 2,
        no_lease_inactivity_secs: 3600,
        evidence_aging_secs: 180 * 86_400,
        kerberos_preauth_realms: Vec::new(),
        coverage_alert_percent: None,
        history_retention_days: Some(90),
        host_kinds: None,
    };
    f.dai().set_settings(OTHER, 0, &update, &NOON).unwrap();
    f
}

fn of_other(rec: Rec) -> Rec {
    Rec {
        customer: OTHER,
        endpoint: 9,
        ..rec
    }
}

#[test]
fn a_session_is_deleted_by_the_history_period_of_its_customer() {
    let f = two_customers();
    for time in [NOON, NOON + 1] {
        let number = u64::try_from(time - NOON).unwrap();
        f.at_now(NOON, &start(number, time));
        apply_in(&f.dai(), &of_other(start(number, time)), NOON);
    }
    let counts = |f: &Fixture| {
        [CUSTOMER, OTHER].map(|customer| {
            let [sessions, index] =
                SESSION_FAMILIES.map(|family| f.rows_of(family, customer).len());
            assert_eq!(sessions, index);
            sessions
        })
    };
    for (now, left) in [
        (NOON + 90 * DAY, [2, 2]),
        (NOON + 90 * DAY + 1, [2, 1]),
        (NOON + 90 * DAY + 2, [2, 0]),
        (NOON + 180 * DAY, [2, 0]),
        (NOON + 180 * DAY + 1, [1, 0]),
        (NOON + 180 * DAY + 2, [0, 0]),
    ] {
        f.retention(now);
        assert_eq!(counts(&f), left);
        f.assert_consistent();
    }
}

#[test]
fn a_deletion_leaves_no_session_of_the_customer() {
    let f = two_customers();
    f.at_now(NOON, &start(X, h(10, 0)));
    f.send_record(&start(3, h(10, 50)), 1, NOON);
    apply_in(&f.dai(), &of_other(start(X, h(10, 0))), NOON);
    let others = SESSION_FAMILIES.map(|family| f.rows_of(family, OTHER));
    assert!(others.iter().all(|rows| rows.len() == 1));
    // Applied while the settings are being deleted.
    set_before_commit_hook(Box::new(|db| {
        apply_in(&open_dai(db), &start(Y, h(10, 30)), NOON);
        apply_in(&open_dai(db), &end(9, h(10, 30)), NOON);
        let late = start(4, h(11, 30)).batch(1);
        open_dai(db).store_host_observations(&late, NOON).unwrap();
    }));
    // And once they are gone.
    set_host_scanned_hook(Box::new(|db| {
        let dai = open_dai(db);
        dai.apply_host_observations(CUSTOMER, 500, NOON).unwrap();
    }));
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    for family in [
        DAI_LOGON_SESSIONS,
        DAI_ACCOUNT_SESSIONS,
        DAI_LOGONS,
        DAI_ACCOUNTS,
        DAI_ACCOUNT_DEVICES,
        DAI_HOST_OBSERVATIONS,
        crate::tables::DAI_ENDPOINTS,
        crate::tables::DAI_COUNTERS,
    ] {
        assert_eq!(f.rows_of(family, CUSTOMER), [], "{family}");
    }
    assert_eq!(
        SESSION_FAMILIES.map(|family| f.rows_of(family, OTHER)),
        others
    );
}

#[test]
fn without_settings_no_session_is_made() {
    let f = hosts();
    f.send_record(&start(X, h(10, 0)), 1, NOON);
    f.send_record(&end(X, h(10, 30)), 1, NOON);
    let dai = f.dai();
    dai.delete_prefix(&dai.settings, &customer_key(CUSTOMER))
        .unwrap();
    f.apply_records(NOON);
    assert_eq!(f.session_rows(), BTreeMap::new());
    assert_eq!(f.ends_in(State::Applied), [h(10, 30)]);
}

#[test]
fn a_backup_keeps_the_sessions() {
    let mut f = hosts();
    f.at_now(NOON, &start(X, h(10, 0)));
    f.at_now(NOON, &end(X, h(11, 0)));
    let before = SESSION_FAMILIES.map(|family| f.rows(family));
    let store = Rc::get_mut(&mut f.store).expect("the store is shared with nothing");
    store.backup(false, 1).unwrap();
    {
        let dai = store.states.dai();
        for map in [&dai.logon_sessions, &dai.account_sessions] {
            dai.delete_prefix(map, &customer_key(CUSTOMER)).unwrap();
        }
    }
    store.restore_from_latest_backup().unwrap();
    assert_eq!(SESSION_FAMILIES.map(|family| f.rows(family)), before);
}
