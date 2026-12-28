//! Tests of the unregistered addresses endpoints report: which count, on which
//! date, in which range and at which site, the limits, and their retention and
//! deletion. How the candidates come of them is in `candidate_tests`.

use std::collections::BTreeSet;

use DaiHostLogonPhase::{End, Start};
use DaiHostLogonWay::{Console, Network, Remote, Ssh};
use DaiHostOsFamily::{Linux, Windows};
use ipnet::IpNet;
use review_protocol::types::{
    DaiHostConfirmation, DaiHostInterfaceRow, DaiHostLogonPhase, DaiHostLogonWay,
    DaiHostObservation, DaiHostObservationBatch, DaiHostObservationBody, DaiHostOsFamily,
    DaiHostOsRow, DaiHostRows, DaiHostSnapshot, DaiHostSnapshotDigest, DaiHostTable, DaiHostTicket,
    HostAccountName,
};

use super::super::{
    account::DC_ACCOUNT_CAP,
    host::{ObservationId, State, set_host_scanned_hook},
    host_range::{HostRangeEvidence as Evidence, HostRangeKey, HostRangeRow, MAX_RANGES},
    observation::{endpoint_counter_key, range_counter_key},
    set_before_commit_hook,
};
use super::*;
use crate::{
    DaiEndpointReportTimes, DaiHostSnapshotOutcome, DaiNetworkSite, HostNetworkGroup, OwnedNetwork,
    SentaEndpoint,
    event::NetworkType,
    tables::{DAI_COUNTERS, DAI_HOST_OBSERVATIONS, DAI_HOST_RANGES, DAI_UNKNOWN_SITE_ADDRESSES},
};

mod candidate_tests;

/// The Windows endpoints of [`CUSTOMER`]: a domain controller once [`fixture`]
/// gave it an os table, and one without tables.
const DC: u128 = 1;
const WIN: u128 = 2;
/// Its Linux endpoints.
const LIN: u128 = 3;
const LIN2: u128 = 4;
/// Its endpoint whose enrollment names no known system.
const ODD: u128 = 5;
/// The Linux endpoint of [`OTHER`].
const THEIRS: u128 = 9;
const CONTROLLER: &str = "domain_controller";
const SERVICE: DaiHostTicket = DaiHostTicket::Service;
const TGT: DaiHostTicket = DaiHostTicket::Tgt {
    preauth_type: Some(2),
};

// ---- Helpers ----

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

/// Returns the time `days` days after [`NOON`].
fn d(days: i64) -> i64 {
    NOON + days * DAY
}

/// Returns the number of days from the date of [`NOON`] to that of `time`.
fn days(time: i64) -> i32 {
    date_of(time).unwrap() - date_of(NOON).unwrap()
}

/// Returns the first time of the date `days` days after that of [`NOON`].
fn midnight(days: i64) -> i64 {
    (i64::from(date_of(NOON).unwrap()) + days) * DAY
}

fn net(cidr: &str) -> IpNet {
    cidr.parse().unwrap()
}

fn put_endpoint(f: &Fixture, n: u128, customer_id: u32, os: &str) {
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
                host_name: "host".to_string(),
                os: os.to_string(),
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

fn network(network_type: NetworkType, group: HostNetworkGroup) -> OwnedNetwork {
    OwnedNetwork {
        name: format!("{network_type:?}"),
        network_type,
        group,
    }
}

/// Returns [`setup`] with the endpoints, one site in use, [`DC`] as a confirmed
/// domain controller, and as registered networks the intranet `10.200.0.0/16`,
/// the extranet range from `10.201.0.0` to `10.201.0.127` and the gateway host
/// `10.202.0.1`.
fn fixture() -> Fixture {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    let range = ip("10.201.0.0")..=ip("10.201.0.127");
    let networks = vec![
        network(
            NetworkType::Intranet,
            HostNetworkGroup::new(Vec::new(), vec![net("10.200.0.0/16")], Vec::new()),
        ),
        network(
            NetworkType::Extranet,
            HostNetworkGroup::new(Vec::new(), Vec::new(), vec![range]),
        ),
        network(
            NetworkType::Gateway,
            HostNetworkGroup::new(vec![ip("10.202.0.1")], Vec::new(), Vec::new()),
        ),
    ];
    f.store
        .customer_networks_map()
        .replace(CUSTOMER, 1, networks)
        .unwrap();
    for (n, os) in [
        (DC, "Windows"),
        (WIN, "windows"),
        (LIN, "linux"),
        (LIN2, "linux"),
        (ODD, "os"),
    ] {
        put_endpoint(&f, n, CUSTOMER, os);
    }
    put_endpoint(&f, THEIRS, OTHER, "linux");
    f.put_role(DC, Some(CONTROLLER), NOON);
    f
}

/// Returns [`fixture`] with a second and a third site, and the tokens of the
/// default one, of that of the sensor [`B`] and of the third.
fn multi() -> (Fixture, [String; 3]) {
    let f = fixture();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let create = |name: &str, sensors: &[&str]| {
        let sensors: Vec<String> = sensors.iter().map(ToString::to_string).collect();
        f.dai()
            .create_site(CUSTOMER, name, &sensors, &[], &(NOON - DAY))
            .unwrap()
    };
    let (east, west) = (create("east", &[B]), create("west", &[]));
    (f, [default, east, west])
}

/// An interface of a table, by its type, address, prefix length and whether the
/// default route goes through it.
type Interface<'a> = (Option<&'a str>, &'a str, Option<u8>, Option<bool>);

fn ethernet(addr: &str) -> Interface<'_> {
    (Some("ethernet"), addr, Some(24), None)
}

fn interface_rows(interfaces: &[Interface<'_>]) -> DaiHostRows {
    DaiHostRows::Interface(
        interfaces
            .iter()
            .enumerate()
            .map(
                |(n, (kind, addr, prefix_len, default_route))| DaiHostInterfaceRow {
                    name: format!("if{n}"),
                    r#type: kind.map(str::to_string),
                    mac: None,
                    up: Some(true),
                    address: Some(ip(addr)),
                    prefix_len: *prefix_len,
                    dhcp: None,
                    default_route: *default_route,
                },
            )
            .collect(),
    )
}

fn os_rows(role: Option<&str>) -> DaiHostRows {
    DaiHostRows::Os(vec![DaiHostOsRow {
        name: None,
        version: None,
        build: None,
        last_boot: None,
        kernel_release: None,
        edition: None,
        install_time: None,
        domain: None,
        domain_role: role.map(str::to_string),
    }])
}

fn table_of(n: u128, rows: DaiHostRows, taken_at: i64, partial: bool) -> DaiHostSnapshot {
    DaiHostSnapshot {
        customer_id: CUSTOMER,
        endpoint: id(n),
        taken_at,
        host_name: "host".to_string(),
        content_hash: format!("{rows:?}"),
        partial,
        part: 0,
        part_count: 1,
        rows,
    }
}

fn store_in(dai: &Dai<'_>, table: &DaiHostSnapshot, now: i64) {
    let outcome = dai.store_host_snapshot(table, now).unwrap();
    assert_eq!(outcome, DaiHostSnapshotOutcome::Stored);
}

fn account(name: &str) -> HostAccountName {
    HostAccountName {
        name: name.to_string(),
        domain: Some("CORP".to_string()),
        sid: None,
    }
}

fn seen(n: u128, body: DaiHostObservationBody, time: i64, count: u32) -> DaiHostObservation {
    DaiHostObservation {
        endpoint: id(n),
        first_seen: time,
        last_seen: time,
        count,
        body,
    }
}

/// Returns a ticket of `alice` from `client` in the log of endpoint `n`.
fn ticket(n: u128, client: &str, time: i64) -> DaiHostObservation {
    let body = DaiHostObservationBody::DcKerberos {
        account: account("alice"),
        client_ip: ip(client),
        ticket: TGT,
    };
    seen(n, body, time, 1)
}

/// Returns a logon of `alice` from `remote` to endpoint `n`.
fn logon_as(
    n: u128,
    (os, way, phase): (DaiHostOsFamily, DaiHostLogonWay, DaiHostLogonPhase),
    remote: &str,
    time: i64,
) -> DaiHostObservation {
    let body = DaiHostObservationBody::Logon {
        os,
        way,
        phase,
        account: account("alice"),
        session: None,
        linked_session: None,
        remote_ip: Some(ip(remote)),
        time: None,
    };
    seen(n, body, time, 1)
}

/// Returns the start of an SSH session from `remote` on endpoint `n`.
fn ssh(n: u128, remote: &str, time: i64) -> DaiHostObservation {
    logon_as(n, (Linux, Ssh, Start), remote, time)
}

fn kind_of(body: &DaiHostObservationBody) -> Kind {
    match body {
        DaiHostObservationBody::DcKerberos { .. }
        | DaiHostObservationBody::DcGroupMember { .. } => Kind::DcLog,
        DaiHostObservationBody::Logon { os: Windows, .. } => Kind::WindowsLogon,
        DaiHostObservationBody::Logon { os: Linux, .. } | DaiHostObservationBody::Sudo { .. } => {
            Kind::LinuxLogon
        }
    }
}

fn send_in(dai: &Dai<'_>, observations: &[DaiHostObservation], now: i64) {
    static SEND: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    for observation in observations {
        let batch = DaiHostObservationBatch {
            customer_id: CUSTOMER,
            kind: kind_of(&observation.body),
            slot_start: slot_floor(observation.first_seen).unwrap(),
            send_id: SEND.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            part: 0,
            part_count: 1,
            observations: vec![observation.clone()],
        };
        assert_eq!(dai.store_host_observations(&batch, now).unwrap(), 0);
    }
}

/// A row as the tests compare it: its date, as days after that of [`NOON`], its
/// evidence, its range and its value.
type Row = (i32, Evidence, String, HostRangeRow);

impl Fixture {
    fn put_role(&self, n: u128, role: Option<&str>, time: i64) {
        store_in(&self.dai(), &table_of(n, os_rows(role), time, false), time);
    }

    /// Stores the interface table of endpoint `n` taken and received at `time`.
    fn put_interfaces(&self, n: u128, interfaces: &[Interface<'_>], time: i64) {
        let table = table_of(n, interface_rows(interfaces), time, false);
        store_in(&self.dai(), &table, time);
    }

    /// Has endpoint `n` confirm its stored `table` at `time`.
    fn confirm_table(&self, n: u128, table: DaiHostTable, time: i64) {
        self.confirm_tables(&[(n, table)], time);
    }

    /// Confirms at `time`, in one call, the stored `tables`, each of an endpoint.
    fn confirm_tables(&self, tables: &[(u128, DaiHostTable)], time: i64) {
        let snapshots = tables
            .iter()
            .map(|&(n, table)| {
                let stored = self.store.dai_host_state(CUSTOMER, id(n), table).unwrap();
                DaiHostSnapshotDigest {
                    endpoint: id(n),
                    table,
                    taken_at: time,
                    content_hash: stored.unwrap().content_hash,
                }
            })
            .collect();
        let confirmation = DaiHostConfirmation {
            customer_id: CUSTOMER,
            snapshots,
        };
        let missing = self.store.confirm_dai_host_snapshots(&confirmation, time);
        assert_eq!(missing.unwrap(), []);
    }

    fn apply_host_log(&self, now: i64) {
        while self
            .store
            .apply_dai_host_observations(CUSTOMER, 500, now)
            .unwrap()
        {}
    }

    /// Stores and applies `observations` at `now`.
    fn hosts_at(&self, observations: &[DaiHostObservation], now: i64) {
        send_in(&self.dai(), observations, now);
        self.apply_host_log(now);
    }

    /// Stores and applies `observation` at the time it was seen.
    fn host(&self, observation: &DaiHostObservation) {
        self.hosts_at(std::slice::from_ref(observation), observation.first_seen);
    }

    fn process(&self, endpoints: &[u128], now: i64) {
        let endpoints: Vec<Uuid> = endpoints.iter().copied().map(id).collect();
        let mut times = DaiEndpointReportTimes::default();
        self.dai()
            .process_endpoints(CUSTOMER, &endpoints, &mut times, now)
            .unwrap();
    }

    fn turn_host_state(&self, on: bool) {
        let mut kinds = vec![Kind::DcLog, Kind::WindowsLogon, Kind::LinuxLogon];
        if on {
            kinds.push(Kind::HostState);
        }
        self.update_settings(|update| update.host_kinds = Some(kinds));
    }

    /// Replaces the network-to-site table.
    fn put_sites(&self, rows: &[(&str, Option<u128>, &str)]) {
        let revision = self.store.dai_network_sites(CUSTOMER).unwrap().revision;
        let rows: Vec<DaiNetworkSite> = rows
            .iter()
            .map(|(network, server, site)| DaiNetworkSite {
                network: net(network),
                server: server.map(id),
                site: (*site).to_string(),
            })
            .collect();
        self.store
            .replace_dai_network_sites(CUSTOMER, revision, &rows)
            .unwrap();
    }

    fn ranges_of(&self, customer: u32) -> Vec<Row> {
        self.rows_of(DAI_HOST_RANGES, customer)
            .into_iter()
            .map(|(key, value)| {
                let key = HostRangeKey::decode(&key).unwrap();
                let row = crate::tables::deserialize(&value).unwrap();
                let date = key.date - date_of(NOON).unwrap();
                (date, key.evidence, key.range.to_string(), row)
            })
            .collect()
    }

    /// Returns the date, the evidence, the range and the count of each row.
    fn range_counts(&self) -> Vec<(i32, Evidence, String, u64)> {
        self.ranges_of(CUSTOMER)
            .into_iter()
            .map(|(date, evidence, range, row)| (date, evidence, range, row.count))
            .collect()
    }

    /// Returns the addresses counted, in the order of the rows.
    fn addrs(&self) -> Vec<String> {
        self.ranges_of(CUSTOMER)
            .into_iter()
            .flat_map(|(_, _, _, row)| row.addrs)
            .map(|addr| addr.to_string())
            .collect()
    }

    /// Returns the sites of each row, and whether one was unknown.
    fn row_sites(&self) -> Vec<(Vec<String>, bool)> {
        self.ranges_of(CUSTOMER)
            .into_iter()
            .map(|(_, _, _, row)| (row.sites.into_iter().collect(), row.site_unknown))
            .collect()
    }

    /// Returns the counter `kind` of `evidence` `days` days after [`NOON`].
    fn range_counter(&self, kind: DaiCounterKind, days: i32, evidence: Evidence) -> u64 {
        let key = range_counter_key(CUSTOMER, kind, date_of(NOON).unwrap() + days, evidence);
        let dai = self.dai();
        dai.read(|txn| Dai::get_row(txn, &dai.counters, &key))
            .unwrap()
            .unwrap_or_default()
    }

    fn stored_ranges(&self, days: i32, evidence: Evidence) -> u64 {
        self.range_counter(DaiCounterKind::HostRanges, days, evidence)
    }

    fn ranges_left_out(&self, days: i32, evidence: Evidence) -> u64 {
        self.range_counter(DaiCounterKind::HostRangeAddressesLeftOut, days, evidence)
    }
}

fn row(range: &str, evidence: Evidence, count: u64) -> (i32, Evidence, String, u64) {
    (0, evidence, range.to_string(), count)
}

// ---- What counts: observations ----

#[test]
fn a_logon_counts_by_its_way_and_phase() {
    let f = fixture();
    let mut expected = Vec::new();
    for (n, (os, way, phase, counts)) in [
        (Windows, Remote, Start, true),
        (Windows, Remote, End, false),
        (Windows, Network, Start, true),
        (Windows, Network, End, true),
        (Windows, Console, Start, false),
        (Windows, Ssh, Start, true),
        (Linux, Ssh, Start, true),
        (Linux, Ssh, End, false),
        (Linux, Remote, Start, true),
        (Linux, Network, End, true),
        (Linux, Console, Start, false),
        (Linux, Console, End, false),
    ]
    .into_iter()
    .enumerate()
    {
        let range = format!("192.168.{n}.0/24");
        f.host(&logon_as(
            WIN,
            (os, way, phase),
            &format!("192.168.{n}.9"),
            NOON,
        ));
        expected.extend(counts.then(|| row(&range, Evidence::Logon, 1)));
        assert_eq!(f.range_counts(), expected, "{os:?} {way:?} {phase:?}");
    }
}

#[test]
fn only_unregistered_host_addresses_count() {
    let f = fixture();
    let mut expected = 0;
    // The address, whether it counts at all, and whether for a logon too.
    for (addr, counts, for_logon) in [
        ("10.1.2.3", true, true),
        ("172.31.0.1", true, true),
        ("192.168.0.1", true, true),
        ("100.64.1.1", true, true),
        ("fd00::1", true, true),
        ("203.0.113.5", true, false),
        ("2001:db8::5", true, false),
        ("172.32.0.1", true, false),
        // Registered: a network, both sides of the end of a range, and a host.
        ("10.200.3.4", false, false),
        ("10.201.0.127", false, false),
        ("10.201.0.128", true, true),
        ("10.202.0.1", false, false),
        ("10.202.0.2", true, true),
        ("127.0.0.1", false, false),
        ("169.254.3.4", false, false),
        ("224.0.0.251", false, false),
        ("255.255.255.255", false, false),
        ("0.0.0.0", false, false),
        ("::1", false, false),
        ("::", false, false),
        ("fe80::1", false, false),
        ("ff02::1", false, false),
    ] {
        f.host(&ticket(DC, addr, NOON));
        expected += usize::from(counts);
        assert_eq!(f.addrs().len(), expected, "a ticket from {addr}");
        f.put_interfaces(LIN, &[ethernet(addr)], NOON);
        expected += usize::from(counts);
        assert_eq!(f.addrs().len(), expected, "a server at {addr}");
        f.host(&ssh(LIN, addr, NOON));
        expected += usize::from(for_logon);
        assert_eq!(f.addrs().len(), expected, "a logon from {addr}");
    }
}

#[test]
fn an_observation_counts_as_often_as_it_was_seen() {
    let f = fixture();
    let times = |count, observation| DaiHostObservation {
        count,
        ..observation
    };
    let service = DaiHostObservationBody::DcKerberos {
        account: account("bob"),
        client_ip: ip("10.1.0.2"),
        ticket: SERVICE,
    };
    f.hosts_at(
        &[
            times(3, ticket(DC, "10.1.0.1", NOON)),
            times(4, ticket(DC, "10.1.0.1", m(5))),
            seen(DC, service, NOON, 5),
        ],
        NOON,
    );
    assert_eq!(f.range_counts(), [row("10.1.0.0/24", Evidence::DcLog, 12)]);
    assert_eq!(f.addrs(), ["10.1.0.1", "10.1.0.2"]);
}

#[test]
fn an_observation_counts_without_a_device_or_an_account() {
    let f = fixture();
    // None of the endpoints has a device, and these names name no account.
    let nameless = |mut observation: DaiHostObservation| {
        if let DaiHostObservationBody::Logon { account, .. }
        | DaiHostObservationBody::DcKerberos { account, .. } = &mut observation.body
        {
            account.name = String::new();
        }
        observation
    };
    f.host(&nameless(ssh(LIN, "10.1.0.1", NOON)));
    f.host(&nameless(ticket(DC, "10.2.0.1", NOON)));
    assert_eq!(f.count(super::super::super::DAI_ACCOUNTS), 0);
    let expected = [
        row("10.2.0.0/24", Evidence::DcLog, 1),
        row("10.1.0.0/24", Evidence::Logon, 1),
    ];
    assert_eq!(f.range_counts(), expected);
    drop(f);

    // The daily cap refuses these accounts.
    let f = fixture();
    let capped = d(7);
    f.put_role(DC, Some(CONTROLLER), capped);
    let date = date_of(capped).unwrap();
    for n in [DC, LIN] {
        let key = endpoint_counter_key(CUSTOMER, DaiCounterKind::HostAccountsCreated, date, id(n));
        f.put(DAI_COUNTERS, &key, &DC_ACCOUNT_CAP);
    }
    f.host(&ssh(LIN, "10.1.0.1", capped));
    f.host(&ticket(DC, "10.2.0.1", capped));
    assert_eq!(f.count(super::super::super::DAI_ACCOUNTS), 0);
    assert_eq!(f.addrs(), ["10.2.0.1", "10.1.0.1"]);
}

#[test]
fn an_observation_counts_after_identification_is_turned_off() {
    let f = fixture();
    send_in(&f.dai(), &[ssh(LIN, "10.1.0.1", NOON)], NOON);
    f.update_settings(|update| update.device_account_identification = false);
    f.apply_host_log(NOON);
    assert_eq!(f.range_counts(), [row("10.1.0.0/24", Evidence::Logon, 1)]);
    // Applying again counts nothing again.
    f.apply_host_log(d(1));
    assert_eq!(f.range_counts(), [row("10.1.0.0/24", Evidence::Logon, 1)]);
}

#[test]
fn only_a_believed_domain_controller_counts() {
    let deny = |f: &Fixture, n| {
        f.store
            .set_dai_domain_controller_denied(CUSTOMER, id(n), true, NOON)
            .unwrap();
    };
    let f = fixture();
    deny(&f, DC);
    f.put_role(WIN, Some("member_server"), NOON);
    f.hosts_at(
        &[ticket(DC, "10.1.0.1", NOON), ticket(WIN, "10.1.0.1", NOON)],
        NOON,
    );
    assert_eq!(f.range_counts(), []);

    // While `HostState` is off, all but these two are believed.
    f.turn_host_state(false);
    f.hosts_at(
        &[
            ticket(DC, "10.1.0.1", NOON),
            ticket(WIN, "10.1.0.1", NOON),
            ticket(LIN, "10.3.0.1", NOON),
        ],
        NOON,
    );
    assert_eq!(f.range_counts(), [row("10.3.0.0/24", Evidence::DcLog, 1)]);
}

#[test]
fn a_ticket_that_waited_counts_once_on_the_date_it_was_seen() {
    let f = fixture();
    f.host(&ticket(WIN, "10.1.0.1", NOON));
    let waiting = || {
        f.rows_of(DAI_HOST_OBSERVATIONS, CUSTOMER)
            .into_iter()
            .filter(|(key, _)| ObservationId::decode(key).unwrap().1 == State::Waiting)
            .count()
    };
    assert_eq!((waiting(), f.range_counts()), (1, vec![]));
    f.put_role(WIN, Some(CONTROLLER), d(2));
    for _ in 0..2 {
        f.process(&[WIN], d(2));
        f.apply_host_log(d(2));
        assert_eq!(waiting(), 0);
        assert_eq!(f.range_counts(), [row("10.1.0.0/24", Evidence::DcLog, 1)]);
    }

    // One that turns out to be none counts nothing.
    f.host(&ticket(ODD, "10.2.0.1", NOON));
    f.put_role(ODD, Some("workstation"), d(2));
    f.process(&[ODD], d(2));
    f.apply_host_log(d(2));
    assert_eq!((waiting(), f.range_counts().len()), (0, 1));
}

// ---- What counts: interface tables ----

#[test]
fn an_interface_counts_by_its_type() {
    let f = fixture();
    let interface = |kind, addr, default_route| (kind, addr, Some(24), default_route);
    f.put_role(WIN, Some("server"), NOON);
    f.put_interfaces(
        WIN,
        &[
            interface(Some("ethernet"), "10.1.0.1", None),
            interface(Some("wifi"), "10.2.0.1", None),
            interface(Some("ppp"), "10.3.0.1", Some(true)),
            interface(Some("tunnel"), "10.4.0.1", Some(true)),
            interface(Some("virtual"), "10.5.0.1", Some(true)),
            interface(Some("virtual"), "10.6.0.1", Some(false)),
            interface(Some("virtual"), "10.7.0.1", None),
            interface(Some("other"), "10.8.0.1", Some(true)),
            interface(None, "10.9.0.1", Some(true)),
        ],
        NOON,
    );
    assert_eq!(f.addrs(), ["10.1.0.1", "10.2.0.1", "10.5.0.1"]);
}

#[test]
fn only_a_server_counts_its_addresses() {
    // Windows, by the role in its domain.
    for (role, counts) in [
        (Some("server"), true),
        (Some("member_server"), true),
        (Some(CONTROLLER), true),
        (Some("workstation"), false),
        (Some("member"), false),
        (None, false),
    ] {
        let f = fixture();
        f.put_role(WIN, role, NOON);
        f.put_interfaces(WIN, &[ethernet("10.1.0.1")], NOON);
        assert_eq!(f.addrs().len(), usize::from(counts), "{role:?}");
    }
    // Without an os table.
    let f = fixture();
    f.put_interfaces(WIN, &[ethernet("10.1.0.1")], NOON);
    assert_eq!(f.addrs(), Vec::<String>::new());
    drop(f);

    // Linux, by its interfaces, whatever its os table says.
    let wifi = (Some("wifi"), "10.9.0.1", Some(24), None);
    for (interfaces, partial, counts) in [
        (vec![ethernet("10.1.0.1")], false, true),
        (vec![ethernet("10.1.0.1"), wifi], false, false),
        (vec![ethernet("10.1.0.1")], true, false),
        (vec![ethernet("10.1.0.1"), wifi], true, false),
    ] {
        let f = fixture();
        let table = table_of(LIN, interface_rows(&interfaces), NOON, partial);
        store_in(&f.dai(), &table, NOON);
        f.put_role(LIN, Some("server"), NOON);
        assert_eq!(
            f.addrs().len(),
            usize::from(counts),
            "{interfaces:?} {partial}"
        );
    }
}

#[test]
fn the_system_of_an_endpoint_is_that_of_its_enrollment_or_its_reports() {
    let f = fixture();
    f.put_interfaces(ODD, &[ethernet("10.1.0.1")], NOON);
    assert_eq!(f.addrs(), Vec::<String>::new());
    // An enrollment that names a system goes before the reports.
    for (n, family) in [(ODD, Linux), (WIN, Linux)] {
        let dai = f.dai();
        dai.write(|txn| {
            dai.change_endpoint(txn, CUSTOMER, id(n), |row| row.os_family = Some(family))
        })
        .unwrap();
    }
    f.put_interfaces(ODD, &[ethernet("10.1.0.1")], m(1));
    f.put_interfaces(WIN, &[ethernet("10.2.0.1")], m(1));
    assert_eq!(f.addrs(), ["10.1.0.1"]);
}

#[test]
fn an_interface_table_counts_each_time_it_is_confirmed() {
    let f = fixture();
    let interfaces = [ethernet("10.1.0.1"), ethernet("10.1.0.2")];
    f.put_interfaces(LIN, &interfaces, NOON);
    let hosts = |date, count| (date, Evidence::HostState, "10.1.0.0/24".to_string(), count);
    // Once for the table, not for each address.
    assert_eq!(f.range_counts(), [hosts(0, 1)]);
    // One that does not move the time of the table counts nothing.
    f.confirm_table(LIN, DaiHostTable::Interface, NOON + HOUR);
    assert_eq!(f.range_counts(), [hosts(0, 1)]);
    f.confirm_table(LIN, DaiHostTable::Interface, NOON + HOUR + 1);
    assert_eq!(f.range_counts(), [hosts(0, 2)]);
    for day in 1..=3 {
        f.confirm_table(LIN, DaiHostTable::Interface, d(day));
    }
    let expected = [hosts(0, 2), hosts(1, 1), hosts(2, 1), hosts(3, 1)];
    assert_eq!(f.range_counts(), expected);
    // The same snapshot again is a repeat, and a later one of the same content is
    // stored.
    let repeat = table_of(LIN, interface_rows(&interfaces), NOON, false);
    f.store.store_dai_host_snapshot(&repeat, d(3)).unwrap();
    assert_eq!(f.range_counts(), expected);
    f.put_interfaces(LIN, &interfaces, d(3) + 1);
    assert_eq!(f.range_counts()[3], hosts(3, 2));
}

#[test]
fn one_confirmation_counts_each_of_its_tables_once() {
    use DaiHostTable::{Interface, Os};
    // The os table of the Windows endpoint is too old by then, so its confirmation
    // makes the endpoint a server, before or after that of the interface table.
    let later = d(31);
    for windows in [[Os, Interface], [Interface, Os]] {
        let f = fixture();
        f.put_role(WIN, Some("server"), NOON);
        for (n, addr) in [(WIN, "10.1.0.1"), (LIN, "10.1.0.2"), (LIN2, "10.1.0.3")] {
            f.put_interfaces(n, &[ethernet(addr)], NOON);
        }
        let [first, second] = windows;
        let tables = [
            (WIN, first),
            (LIN, Interface),
            (WIN, second),
            (LIN2, Interface),
        ];
        f.confirm_tables(&tables, later);
        // One row holds what all of them counted in the one transaction.
        let hosts = |date| (date, Evidence::HostState, "10.1.0.0/24".to_string(), 3);
        assert_eq!(f.range_counts(), [hosts(0), hosts(31)], "{windows:?}");
        assert_eq!(f.stored_ranges(31, Evidence::HostState), 1);
        let (_, _, _, row) = f.ranges_of(CUSTOMER).remove(1);
        assert_eq!(row.addrs.len(), 3, "{windows:?}");
    }
}

#[test]
fn a_table_counts_on_the_date_it_is_confirmed_at() {
    let f = fixture();
    let before = midnight(1) - 1;
    let table = table_of(LIN, interface_rows(&[ethernet("10.1.0.1")]), before, false);
    store_in(&f.dai(), &table, midnight(1) + HOUR);
    f.put_interfaces(LIN2, &[ethernet("10.1.0.2")], midnight(1));
    let dates: Vec<_> = f
        .ranges_of(CUSTOMER)
        .into_iter()
        .map(|(date, _, _, row)| (date, row.addrs.len()))
        .collect();
    assert_eq!(dates, [(0, 1), (1, 1)]);
    // The first seen time decides for an observation.
    f.hosts_at(&[ssh(LIN, "10.2.0.1", before)], midnight(1) + HOUR);
    assert_eq!(f.range_counts()[0].1, Evidence::Logon);
}

#[test]
fn an_os_table_that_makes_a_server_counts_the_interfaces_once() {
    let f = fixture();
    f.put_interfaces(WIN, &[ethernet("10.1.0.1")], NOON);
    assert_eq!(f.range_counts(), []);
    // A day later, on the date of the interface table.
    f.put_role(WIN, Some("server"), d(1));
    let once = [row("10.1.0.0/24", Evidence::HostState, 1)];
    assert_eq!(f.range_counts(), once);
    // Nothing else counts it: a confirmation, another table of the role, a
    // processing.
    f.confirm_table(WIN, DaiHostTable::Os, d(2));
    f.put_role(WIN, Some("member_server"), d(3));
    f.process(&[WIN], d(3));
    f.process(&[WIN], d(3));
    assert_eq!(f.range_counts(), once);
    // Only a table that makes it one again does.
    f.put_role(WIN, Some("workstation"), d(4));
    assert_eq!(f.range_counts(), once);
    f.confirm_table(WIN, DaiHostTable::Interface, d(4));
    assert_eq!(f.range_counts(), once);
    f.put_role(WIN, Some("server"), d(5));
    let again = (4, Evidence::HostState, "10.1.0.0/24".to_string(), 1);
    assert_eq!(f.range_counts(), [once[0].clone(), again]);
}

#[test]
fn a_restart_counts_nothing_again() {
    let f = fixture();
    f.put_role(WIN, Some("server"), NOON);
    f.put_interfaces(WIN, &[ethernet("10.1.0.1")], NOON);
    f.host(&ssh(LIN, "10.2.0.1", NOON));
    let before = f.ranges_of(CUSTOMER);
    assert_eq!(before.len(), 2);
    let Fixture {
        store,
        _permit: permit,
        dirs,
    } = f;
    drop(store);
    let store = Store::new(dirs.0.path(), dirs.1.path(), None).unwrap();
    let f = Fixture {
        store: Rc::new(store),
        _permit: permit,
        dirs,
    };
    f.confirm_table(WIN, DaiHostTable::Os, d(1));
    f.process(&[WIN, LIN], d(1));
    f.apply_host_log(d(1));
    assert_eq!(f.ranges_of(CUSTOMER), before);
}

#[test]
fn a_table_counts_only_while_it_is_usable() {
    // An os table from 30 days ago, and one from a moment earlier.
    for (age, counts) in [(30 * DAY, true), (30 * DAY + 1, false)] {
        let f = fixture();
        f.put_role(WIN, Some("server"), d(40) - age);
        f.put_interfaces(WIN, &[ethernet("10.1.0.1")], d(40));
        assert_eq!(f.range_counts().len(), usize::from(counts), "{age}");
        // Confirmed, it makes the endpoint a server that it was not.
        f.confirm_table(WIN, DaiHostTable::Os, d(40));
        assert_eq!(f.range_counts()[0].3, 1, "{age}");
    }

    // Tables from the time in which the key counts as duplicated.
    let f = fixture();
    f.store
        .record_dai_duplicate_key(id(LIN), NOON, NOON)
        .unwrap();
    f.store
        .record_dai_duplicate_key(id(WIN), NOON, NOON)
        .unwrap();
    f.put_interfaces(LIN, &[ethernet("10.1.0.1")], d(1));
    f.put_role(WIN, Some("server"), d(1));
    f.put_interfaces(WIN, &[ethernet("10.2.0.1")], d(1) + 1);
    assert_eq!(f.range_counts(), []);
    f.confirm_table(LIN, DaiHostTable::Interface, d(1) + 2 * HOUR);
    assert_eq!(f.addrs(), ["10.1.0.1"]);
    f.confirm_table(WIN, DaiHostTable::Os, d(1) + 2 * HOUR);
    // On the date of the interface table, which is the one before.
    assert_eq!(f.addrs(), ["10.2.0.1", "10.1.0.1"]);
}

#[test]
fn a_host_state_range_is_the_network_of_the_address() {
    let f = fixture();
    let of = |addr, prefix_len| (Some("ethernet"), addr, prefix_len, None);
    f.put_interfaces(
        LIN,
        &[
            of("10.1.2.3", Some(16)),
            of("10.2.2.3", Some(24)),
            of("10.3.2.3", Some(28)),
            of("10.4.2.3", None),
            of("10.5.2.3", Some(0)),
            of("10.6.2.3", Some(33)),
            of("fd00:1::3", Some(64)),
            of("fd00:2::3", Some(128)),
        ],
        NOON,
    );
    let ranges: Vec<String> = f.range_counts().into_iter().map(|row| row.2).collect();
    assert_eq!(
        ranges,
        [
            "10.1.0.0/16",
            "10.2.2.0/24",
            "10.3.2.0/24",
            "10.4.2.0/24",
            "10.5.2.0/24",
            "10.6.2.0/24",
            "fd00:1::/64",
            "fd00:2::/64",
        ]
    );
}

// ---- Dates ----

#[test]
fn only_dates_near_that_of_now_count() {
    for (first, counts) in [
        (midnight(-14), true),
        (midnight(-14) - 1, false),
        (midnight(2) - 1, true),
        (midnight(2), false),
        // Days late, on its own date.
        (d(-6), true),
    ] {
        let f = fixture();
        f.hosts_at(&[ssh(LIN, "10.1.0.1", first)], NOON);
        let table = table_of(LIN, interface_rows(&[ethernet("10.1.0.1")]), first, false);
        store_in(&f.dai(), &table, NOON);
        let date = |evidence| (days(first), evidence, "10.1.0.0/24".to_string(), 1);
        let expected = if counts {
            vec![date(Evidence::Logon), date(Evidence::HostState)]
        } else {
            Vec::new()
        };
        assert_eq!(f.range_counts(), expected, "{}", days(first));
        if !counts {
            assert_eq!(f.stored_ranges(days(first), Evidence::Logon), 0);
        }
    }
}

// ---- Limits ----

/// Returns `count` addresses from `10.first.0.1` on, each in a /24 of its own.
fn spread(first: u8, count: usize) -> Vec<String> {
    (0..count)
        .map(|n| format!("10.{}.{}.1", usize::from(first) + n / 256, n % 256))
        .collect()
}

fn all_ethernet(addrs: &[String]) -> Vec<Interface<'_>> {
    addrs.iter().map(|addr| ethernet(addr)).collect()
}

#[test]
fn a_row_holds_256_addresses() {
    let f = fixture();
    let addrs: Vec<String> = (0..256).map(|n| format!("10.1.{n}.1")).collect();
    let wide = |addr| (Some("ethernet"), addr, Some(16), None);
    let table: Vec<_> = addrs.iter().map(|addr| wide(addr.as_str())).collect();
    f.put_interfaces(LIN, &table, NOON);
    let held = |f: &Fixture| {
        let (_, _, _, row) = f.ranges_of(CUSTOMER).remove(0);
        (row.addrs.len(), row.addrs_left_out, row.count)
    };
    assert_eq!(held(&f), (256, false, 1));
    // A repeated one leaves none out.
    f.put_interfaces(LIN2, &[wide("10.1.7.1")], NOON);
    assert_eq!(held(&f), (256, false, 2));
    f.put_interfaces(LIN2, &[wide("10.1.7.2")], m(1));
    assert_eq!(held(&f), (256, true, 3));
    assert_eq!(f.ranges_left_out(0, Evidence::HostState), 0);
}

#[test]
fn a_date_has_1000_ranges_of_an_evidence() {
    let f = fixture();
    let addrs = spread(1, 1_000);
    let last = &addrs[999];
    f.put_interfaces(LIN, &all_ethernet(&addrs[..999]), NOON);
    assert_eq!(f.stored_ranges(0, Evidence::HostState), 999);
    f.put_interfaces(LIN2, &[ethernet(last)], NOON);
    assert_eq!(f.stored_ranges(0, Evidence::HostState), 1_000);
    assert_eq!(
        (
            f.range_counts().len(),
            f.ranges_left_out(0, Evidence::HostState)
        ),
        (1_000, 0)
    );

    // A further range is only counted, by its addresses, and a new address in a
    // stored one is added.
    let further = ["10.90.0.1", "10.90.0.2", "10.91.0.1", "10.1.0.9"];
    f.put_interfaces(LIN2, &further.map(ethernet), m(1));
    assert_eq!(
        (
            f.range_counts().len(),
            f.ranges_left_out(0, Evidence::HostState)
        ),
        (1_000, 3)
    );
    let (_, _, range, first) = f.ranges_of(CUSTOMER).remove(0);
    assert_eq!((range.as_str(), first.addrs.len()), ("10.1.0.0/24", 2));

    // Neither the other evidences nor other dates are affected.
    f.host(&ssh(LIN, "10.90.0.1", NOON));
    f.put_interfaces(LIN2, &[ethernet("10.90.0.1")], d(1));
    assert_eq!(f.range_counts().len(), 1_002);
    assert_eq!(f.stored_ranges(0, Evidence::Logon), 1);
    assert_eq!(f.stored_ranges(1, Evidence::HostState), 1);
    assert_eq!(f.ranges_left_out(1, Evidence::HostState), 0);
}

#[test]
fn the_limit_holds_for_observations_that_arrive_late() {
    let f = fixture();
    let key = |days| {
        let date = date_of(NOON).unwrap() + days;
        range_counter_key(CUSTOMER, DaiCounterKind::HostRanges, date, Evidence::Logon)
    };
    f.put(DAI_COUNTERS, &key(0), &(MAX_RANGES - 1));
    // Retention after the date does not delete the number.
    f.retention(d(6));
    let late = [ssh(LIN, "10.1.0.1", NOON), ssh(LIN, "10.2.0.1", m(5))];
    f.hosts_at(&late, d(6));
    assert_eq!(f.addrs(), ["10.1.0.1"]);
    assert_eq!(f.stored_ranges(0, Evidence::Logon), MAX_RANGES);
    // The one left out is counted on its own date.
    assert_eq!(f.ranges_left_out(0, Evidence::Logon), 1);
    assert_eq!(f.ranges_left_out(6, Evidence::Logon), 0);
    // It is in no count of the statuses.
    let status = f.store.dai_collection_status(CUSTOMER, d(6)).unwrap();
    assert_eq!((status.not_applied, status.candidate_ranges), (vec![], 0));
}

#[test]
fn an_address_left_out_counts_as_often_as_it_was_seen() {
    let f = fixture();
    let evidences = [Evidence::DcLog, Evidence::Logon];
    let date = date_of(NOON).unwrap();
    for evidence in evidences {
        let key = range_counter_key(CUSTOMER, DaiCounterKind::HostRanges, date, evidence);
        f.put(DAI_COUNTERS, &key, &MAX_RANGES);
    }
    let times = |count, observation| DaiHostObservation {
        count,
        ..observation
    };
    let left_out = |days| evidences.map(|evidence| f.ranges_left_out(days, evidence));
    f.hosts_at(
        &[
            times(20, ticket(DC, "10.1.0.1", NOON)),
            times(7, ssh(LIN, "10.1.0.1", NOON)),
        ],
        NOON,
    );
    assert_eq!(left_out(0), [20, 7]);

    // Observations that arrive late add to the number of their own date.
    f.hosts_at(
        &[
            times(4, ticket(DC, "10.2.0.1", m(5))),
            times(5, ssh(LIN, "10.2.0.1", m(5))),
        ],
        d(6),
    );
    assert_eq!((left_out(0), left_out(6)), ([24, 12], [0, 0]));
    assert_eq!(f.range_counts(), []);
}

#[test]
fn of_two_tables_at_once_only_one_gets_the_last_range() {
    let f = fixture();
    let date = date_of(NOON).unwrap();
    let kind = DaiCounterKind::HostRanges;
    let key = range_counter_key(CUSTOMER, kind, date, Evidence::HostState);
    f.put(DAI_COUNTERS, &key, &(MAX_RANGES - 1));
    set_before_commit_hook(Box::new(|db| {
        let table = table_of(LIN2, interface_rows(&[ethernet("10.2.0.1")]), NOON, false);
        store_in(&open_dai(db), &table, NOON);
    }));
    f.put_interfaces(LIN, &[ethernet("10.1.0.1")], NOON);
    assert_eq!(f.addrs(), ["10.2.0.1"]);
    assert_eq!(f.stored_ranges(0, Evidence::HostState), MAX_RANGES);
    assert_eq!(f.ranges_left_out(0, Evidence::HostState), 1);
}

// ---- Sites ----

#[test]
fn with_one_site_in_use_every_address_is_there() {
    let f = fixture();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    f.host(&ticket(DC, "10.1.0.1", NOON));
    f.host(&ssh(LIN, "10.1.0.1", NOON));
    f.put_interfaces(LIN, &[ethernet("10.1.0.1")], NOON);
    assert_eq!(f.row_sites(), vec![(vec![default], false); 3]);
}

#[test]
fn with_several_sites_the_table_decides_for_each_evidence() {
    let (f, [_, east, west]) = multi();
    let count = |f: &Fixture, addr: &str, time| {
        f.host(&ticket(DC, addr, time));
        f.host(&ssh(LIN, addr, time));
        f.put_interfaces(LIN, &[ethernet(addr)], time);
    };
    count(&f, "10.1.0.1", NOON);
    let unknown = (Vec::new(), true);
    assert_eq!(f.row_sites(), vec![unknown.clone(); 3]);
    // A row for every endpoint, and one for one.
    f.put_sites(&[
        ("10.0.0.0/8", None, &east),
        ("10.1.0.0/16", Some(LIN), &west),
    ]);
    count(&f, "10.1.0.1", d(1));
    let at = |site: &String| (vec![site.clone()], false);
    let next = [at(&east), at(&west), at(&west)];
    assert_eq!(f.row_sites()[3..], next);
    // What was counted stays, and a date has what each address got then.
    assert_eq!(f.row_sites()[..3], vec![unknown; 3]);
    f.put_sites(&[("10.1.0.0/16", Some(LIN), &east)]);
    count(&f, "10.1.0.2", d(1) + 1);
    let mut both = vec![east.clone(), west.clone()];
    both.sort_unstable();
    let next = [(vec![east], true), (both.clone(), false), (both, false)];
    assert_eq!(f.row_sites()[3..], next);
}

#[test]
fn sensors_do_not_decide_the_site_of_a_servers_address() {
    let (f, [_, east, west]) = multi();
    // The sensor of the site east just saw the address with the MAC of the server.
    f.applied(B, &Lease::ack(NOON, "10.1.0.1", 7));
    let mut rows = interface_rows(&[ethernet("10.1.0.1")]);
    if let DaiHostRows::Interface(rows) = &mut rows {
        rows[0].mac = Some([0x02, 0, 0, 0, 0, 7]);
    }
    store_in(&f.dai(), &table_of(LIN, rows.clone(), m(1), false), m(1));
    assert_eq!(f.row_sites(), [(Vec::new(), true)]);
    f.put_sites(&[("10.1.0.0/24", None, &west)]);
    store_in(&f.dai(), &table_of(LIN, rows, d(1), false), d(1));
    assert_eq!(f.row_sites()[1], (vec![west], false));
    assert!(!f.row_sites().iter().any(|(sites, _)| sites.contains(&east)));
}

#[test]
fn an_unregistered_address_is_no_other_evidence() {
    let (f, [_, east, _]) = multi();
    let read = |f: &Fixture| {
        let status = f.store.dai_host_collection_status(CUSTOMER, NOON).unwrap();
        assert_eq!(status.unknown_site_endpoint_networks, []);
        assert_eq!(status.unknown_site_record_networks, []);
        for family in [
            DAI_UNKNOWN_SITE_ADDRESSES,
            super::super::super::DAI_ACCOUNT_EVIDENCE,
            super::super::super::DAI_HOST_EVIDENCE,
            super::super::super::DAI_BINDINGS,
            super::super::super::DAI_DEVICES,
        ] {
            assert_eq!(f.rows_of(family, CUSTOMER), [], "{family}");
        }
    };
    let count = |f: &Fixture| {
        f.host(&ticket(DC, "10.1.0.1", NOON));
        f.host(&ssh(LIN, "10.1.0.1", NOON));
        f.put_interfaces(LIN2, &[ethernet("10.1.0.1")], NOON);
    };
    count(&f);
    read(&f);
    f.put_sites(&[("10.1.0.0/16", None, &east)]);
    count(&f);
    read(&f);
    // An internal one still is, and counts for no range.
    let before = f.range_counts();
    f.host(&ticket(DC, "10.200.0.1", NOON));
    assert_eq!(f.count(DAI_UNKNOWN_SITE_ADDRESSES), 1);
    assert_eq!(f.range_counts(), before);
}

#[test]
fn an_application_reads_the_networks_and_the_sites_once() {
    let scans = |addresses: u8| {
        let f = fixture();
        let logons: Vec<_> = (0..addresses)
            .map(|n| ssh(LIN, &format!("10.{n}.0.1"), NOON))
            .collect();
        send_in(&f.dai(), &logons, NOON);
        super::super::CUSTOMER_SCAN_COUNT.with(|count| count.set(Some(0)));
        f.apply_host_log(NOON);
        let count = super::super::CUSTOMER_SCAN_COUNT.with(|count| count.replace(None));
        assert_eq!(f.range_counts().len(), usize::from(addresses));
        count
    };
    assert_eq!(scans(1), scans(20));
}

// ---- Concurrency ----

#[test]
fn an_application_racing_the_storage_of_tables_loses_nothing() {
    let f = fixture();
    f.put_role(WIN, Some("server"), NOON);
    send_in(
        &f.dai(),
        &[ssh(LIN, "10.1.0.1", NOON), ticket(DC, "10.1.0.1", NOON)],
        NOON,
    );
    set_before_commit_hook(Box::new(|db| {
        let dai = open_dai(db);
        for (n, addr) in [(LIN, "10.1.0.2"), (WIN, "10.1.0.3")] {
            let table = table_of(n, interface_rows(&[ethernet(addr)]), NOON, false);
            store_in(&dai, &table, NOON);
        }
        // Another application takes the observations first.
        dai.apply_host_observations(CUSTOMER, 1, NOON).unwrap();
        send_in(&dai, &[ssh(LIN2, "10.1.0.4", NOON)], NOON);
    }));
    f.apply_host_log(NOON);
    f.apply_host_log(NOON);
    let expected = [
        row("10.1.0.0/24", Evidence::DcLog, 1),
        row("10.1.0.0/24", Evidence::Logon, 2),
        row("10.1.0.0/24", Evidence::HostState, 2),
    ];
    assert_eq!(f.range_counts(), expected);
    let addrs = ["10.1.0.1", "10.1.0.1", "10.1.0.4", "10.1.0.2", "10.1.0.3"];
    assert_eq!(f.addrs(), addrs);
}

#[test]
fn two_tables_of_one_range_at_once_are_both_counted() {
    let (f, [_, east, west]) = multi();
    f.put_sites(&[
        ("10.1.0.0/24", Some(LIN), &east),
        ("10.1.0.0/24", Some(LIN2), &west),
    ]);
    set_before_commit_hook(Box::new(|db| {
        let table = table_of(LIN2, interface_rows(&[ethernet("10.1.0.2")]), NOON, false);
        store_in(&open_dai(db), &table, NOON);
    }));
    f.put_interfaces(LIN, &[ethernet("10.1.0.1")], NOON);
    assert_eq!(
        f.range_counts(),
        [row("10.1.0.0/24", Evidence::HostState, 2)]
    );
    assert_eq!(f.addrs(), ["10.1.0.1", "10.1.0.2"]);
    let mut both = vec![east, west];
    both.sort_unstable();
    assert_eq!(f.row_sites(), [(both, false)]);
}

#[test]
fn the_os_and_the_interface_table_at_once_count_once() {
    let os = || table_of(WIN, os_rows(Some("server")), NOON, false);
    let interfaces = || table_of(WIN, interface_rows(&[ethernet("10.1.0.1")]), NOON, false);
    for os_first in [true, false] {
        let f = fixture();
        let (first, second) = if os_first {
            (os(), interfaces())
        } else {
            (interfaces(), os())
        };
        set_before_commit_hook(Box::new(move |db| store_in(&open_dai(db), &first, NOON)));
        store_in(&f.dai(), &second, NOON);
        assert_eq!(
            f.range_counts(),
            [row("10.1.0.0/24", Evidence::HostState, 1)],
            "{os_first}"
        );
    }
}

// ---- Retention, deletion and backups ----

#[test]
fn a_row_is_deleted_14_days_after_its_date() {
    let f = fixture();
    f.host(&ssh(LIN, "10.1.0.1", NOON));
    f.host(&ssh(LIN, "10.1.0.1", d(1)));
    f.retention(midnight(15) - 1);
    assert_eq!(f.range_counts().len(), 2);
    f.retention(midnight(15));
    assert_eq!(
        f.range_counts(),
        [(1, Evidence::Logon, "10.1.0.0/24".to_string(), 1)]
    );
    // The number of the ranges stays as long as any counter.
    f.retention(midnight(31) - 1);
    assert_eq!(
        (f.range_counts(), f.stored_ranges(0, Evidence::Logon)),
        (vec![], 1)
    );
    f.retention(midnight(31));
    assert_eq!(f.stored_ranges(0, Evidence::Logon), 0);
}

#[test]
fn a_deleted_customer_keeps_no_row() {
    let f = fixture();
    f.host(&ssh(LIN, "10.1.0.1", NOON));
    f.put_interfaces(LIN, &[ethernet("10.1.0.1")], NOON);
    let key = |customer: u32| {
        let mut key = f.rows_of(DAI_HOST_RANGES, CUSTOMER).remove(0).0.into_vec();
        key.splice(..4, customer_key(customer));
        key
    };
    f.put(DAI_HOST_RANGES, &key(OTHER), &HostRangeRow::default());
    let others = f.rows_of(DAI_HOST_RANGES, OTHER);
    // More arrives right before the settings are deleted, and after that.
    let arrive = |db: &rocksdb::OptimisticTransactionDB, n: i64| {
        let dai = open_dai(db);
        dai.apply_host_observations(CUSTOMER, 1, NOON).unwrap();
        let table = table_of(LIN, interface_rows(&[ethernet("10.3.0.1")]), m(n), false);
        dai.store_host_snapshot(&table, m(n)).unwrap();
    };
    send_in(
        &f.dai(),
        &[ssh(LIN, "10.4.0.1", NOON), ssh(LIN, "10.5.0.1", NOON)],
        NOON,
    );
    let seen = Rc::new(Cell::new(0));
    let before = Rc::clone(&seen);
    set_before_commit_hook(Box::new(move |db| {
        arrive(db, 1);
        let cf = db.cf_handle(DAI_HOST_RANGES).unwrap();
        before.set(db.iterator_cf(cf, rocksdb::IteratorMode::Start).count());
    }));
    set_host_scanned_hook(Box::new(move |db| arrive(db, 2)));
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    // Two of before, that of the other customer, and two that arrived.
    assert_eq!(seen.get(), 5);
    assert_eq!(f.ranges_of(CUSTOMER), []);
    assert_eq!(f.rows_of(DAI_COUNTERS, CUSTOMER), []);
    assert_eq!(f.rows_of(DAI_HOST_RANGES, OTHER), others);
}

#[test]
fn a_backup_keeps_the_rows() {
    let f = fixture();
    f.host(&ssh(LIN, "10.1.0.1", NOON));
    f.put_interfaces(LIN, &[ethernet("10.1.0.1")], NOON);
    let before = f.ranges_of(CUSTOMER);
    let Fixture {
        store,
        _permit: permit,
        dirs,
    } = f;
    let mut store = Rc::into_inner(store).unwrap();
    store.backup(true, 1).unwrap();
    store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    store.restore_from_latest_backup().unwrap();
    let f = Fixture {
        store: Rc::new(store),
        _permit: permit,
        dirs,
    };
    assert_eq!(f.ranges_of(CUSTOMER), before);
}
