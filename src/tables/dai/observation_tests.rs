//! Tests of the DAI observation, cursor and restore tables.

use std::{
    collections::BTreeSet,
    net::IpAddr,
    sync::{Arc, RwLock},
};

use review_protocol::types::{
    DaiChannel, DaiDhcpMsg, DaiDnsNameSource, DaiLateSlot, DaiObservation, DaiObservationBatch,
    DaiObservationBody, DaiObservationKind as Kind, DaiReextractMark, DaiSide, DaiSoftwareSource,
    HostNetworkGroup as ProtocolGroup,
};
use tempfile::TempDir;

use super::cursor::{CursorRow, DAY, date_of, pair_key, slot_floor};
use super::hash::identifier_hash;
use super::kind_receipt::KindReceiptRow;
use super::observation::{
    ActivityRow, DaiCounterKind, GapRow, ObservationRow, SeenRow, decode_observation_key,
    decode_pending_key, observation_key, pending_key, summary_key,
};
use super::*;
use crate::test::{DbGuard, acquire_db_permit};
use crate::{
    Agent, AgentKind, AgentStatus, DaiBatchError, DaiStoreOutcome, HostNetworkGroup, Node,
    NodeProfile, OwnedNetwork, OwnedNetworkSet, OwnedNetworkTable, Store, dai_network_digest,
    event::NetworkType,
};

const NS: i64 = 1_000_000_000;
const MINUTE: i64 = 60 * NS;
const HOUR: i64 = 60 * MINUTE;
/// "12:00", a slot boundary: 1,700,000,100 is a multiple of 300.
const NOON: i64 = 1_700_000_100 * NS;
const CUSTOMER: u32 = 1;
const OTHER: u32 = 2;
const A: &str = "piglet.a.example";
const B: &str = "piglet.b.example";
/// A sensor of [`CUSTOMER`] that moves to [`OTHER`] in a deletion test.
const C: &str = "piglet.c.example";
/// The sensor of [`OTHER`].
const D: &str = "piglet.d.example";
/// A sensor of [`CUSTOMER`] whose node a deletion test removes.
const GONE: &str = "piglet.g.example";
/// A name nodes of both customers give, so not a customer sensor.
const SHARED: &str = "piglet.s.example";
/// The DAI column families.
const FAMILIES: [&str; 21] = [
    super::super::DAI_CUSTOMER_SETTINGS,
    super::super::DAI_RELAY_SITES,
    super::super::DAI_SENSOR_SITE_HISTORY,
    super::super::DAI_SENSOR_STATE,
    super::super::DAI_SITE_POLICY_GUARD,
    super::super::DAI_CUSTOMER_SITES,
    super::super::DAI_META,
    super::super::DAI_CURSORS,
    super::super::DAI_SLOT_SENDS,
    super::super::DAI_SEND_PARTS,
    super::super::DAI_SENSOR_GAPS,
    super::super::DAI_SENSOR_DEPARTURES,
    super::super::DAI_CUT_SLOTS,
    super::super::DAI_CUT_SLOT_NOTICES,
    super::super::DAI_SENSOR_KIND_RECEIPTS,
    super::super::DAI_COUNTERS,
    super::super::DAI_EARLIEST_PENDING,
    super::super::DAI_OBSERVATIONS,
    super::super::DAI_OBSERVATION_SUMMARIES,
    super::super::DAI_PENDING,
    super::super::DAI_IP_ACTIVITY,
];

/// Returns the time `minutes` after [`NOON`].
fn at(minutes: i64) -> i64 {
    NOON + minutes * MINUTE
}

fn ip(addr: &str) -> IpAddr {
    addr.parse().unwrap()
}

fn agent(key: &str, kind: AgentKind) -> Agent {
    let mut agent = Agent::new(0, key.to_string(), kind, AgentStatus::Enabled, None, None).unwrap();
    agent.instance = Some(1);
    agent
}

fn node(name: &str, customer_id: u32, hostname: &str) -> Node {
    Node {
        id: 0,
        host_address: None,
        name: name.to_string(),
        name_draft: None,
        profile: Some(NodeProfile {
            customer_id,
            description: String::new(),
            hostname: hostname.to_string(),
        }),
        profile_draft: None,
        agents: vec![agent("piglet", AgentKind::Sensor)],
        external_services: Vec::new(),
        creation_time: jiff::Timestamp::now(),
    }
}

fn network(name: &str, network_type: NetworkType, group: HostNetworkGroup) -> OwnedNetwork {
    OwnedNetwork {
        name: name.to_string(),
        network_type,
        group,
    }
}

fn cidr_group(cidrs: &[&str]) -> HostNetworkGroup {
    HostNetworkGroup::new(
        Vec::new(),
        cidrs.iter().map(|cidr| cidr.parse().unwrap()).collect(),
        Vec::new(),
    )
}

fn settings_update(enabled: bool) -> DaiSettingsUpdate {
    DaiSettingsUpdate {
        device_account_identification: enabled,
        observation_kinds: DaiSettings::default().enabled_observation_kinds(),
        inactivity_multiplier: 2,
        no_lease_inactivity_secs: 3600,
        evidence_aging_secs: 86_400,
        kerberos_preauth_realms: Vec::new(),
        coverage_alert_percent: None,
        history_retention_days: None,
        host_kinds: None,
    }
}

/// Fills a store with the nodes of the sensors [`A`], [`B`], [`C`] and
/// [`GONE`] of [`CUSTOMER`], [`D`] of [`OTHER`], and [`SHARED`] of both,
/// gives [`CUSTOMER`] an `Intranet` network, and turns [`CUSTOMER`] on at
/// `enabled_at`.
fn populate(store: &Store, enabled_at: i64) {
    for (name, customer, host) in [
        ("a", CUSTOMER, "a.example"),
        ("b", CUSTOMER, "b.example"),
        ("c", CUSTOMER, "c.example"),
        ("g", CUSTOMER, "g.example"),
        ("d", OTHER, "d.example"),
        ("s1", CUSTOMER, "s.example"),
        ("s2", OTHER, "s2.example"),
    ] {
        let mut nodes = store.node_map();
        nodes.set_clock(at(-24 * 60));
        nodes.put(&node(name, customer, host)).unwrap();
    }
    // The node table refuses a hostname in use, so the second node giving
    // the shared name is written as a stored row would hold it.
    let db = store.states.db();
    let nodes = db.cf_handle(super::super::NODES).unwrap();
    for entry in db.iterator_cf(nodes, rocksdb::IteratorMode::Start) {
        let (key, value) = entry.unwrap();
        if key.is_empty() {
            continue;
        }
        let mut inner: crate::tables::InnerNode = super::super::deserialize(&value).unwrap();
        if inner.name == "s2" {
            inner.profile.as_mut().unwrap().hostname = "s.example".to_string();
            db.put_cf(nodes, key, super::super::serialize(&inner).unwrap())
                .unwrap();
        }
    }
    store
        .customer_networks_map()
        .replace(
            CUSTOMER,
            1,
            vec![network(
                "intranet",
                NetworkType::Intranet,
                cidr_group(&["10.0.0.0/8"]),
            )],
        )
        .unwrap();
    store
        .states
        .dai()
        .set_settings(CUSTOMER, 0, &settings_update(true), &enabled_at)
        .unwrap();
}

struct Fixture {
    store: Store,
    _permit: DbGuard<'static>,
    _dirs: (TempDir, TempDir),
}

/// A store [`populate`]d with [`CUSTOMER`] turned on an hour before
/// [`NOON`].
fn setup() -> Fixture {
    let permit = acquire_db_permit();
    let data = tempfile::tempdir().unwrap();
    let backup = tempfile::tempdir().unwrap();
    let store = Store::new(data.path(), backup.path(), None).unwrap();
    populate(&store, at(-60));
    Fixture {
        store,
        _permit: permit,
        _dirs: (data, backup),
    }
}

impl Fixture {
    fn reopen_for_release(self) -> Self {
        let Self {
            store,
            _permit: permit,
            _dirs: dirs,
        } = self;
        drop(store);
        Self {
            store: Store::new(dirs.0.path(), dirs.1.path(), None).unwrap(),
            _permit: permit,
            _dirs: dirs,
        }
    }

    fn dai(&self) -> Dai<'_> {
        self.store.states.dai()
    }

    fn set_enabled(&self, customer: u32, enabled: bool, now: i64) {
        set_enabled(&self.dai(), customer, enabled, now);
    }

    fn cursors(&self, sensors: &[&str], now: i64) -> review_protocol::types::DaiCursors {
        let sensors: Vec<String> = sensors.iter().map(ToString::to_string).collect();
        self.store.dai_cursors(&sensors, now).unwrap()
    }

    fn row(&self, sensor: &str, kind: Kind) -> Option<CursorRow> {
        let dai = self.dai();
        dai.read(|txn| dai.cursor_in(txn, sensor, kind)).unwrap()
    }

    /// Returns a one-part send of `observations` in the slot starting at
    /// `slot_start`, counted from the slot start, with the current check
    /// values of `sensor`.
    fn batch(
        &self,
        sensor: &str,
        kind: Kind,
        slot_start: i64,
        observations: Vec<DaiObservation>,
    ) -> DaiObservationBatch {
        let dai = self.dai();
        let customer = dai
            .read(|txn| Ok(dai.customer_sensors_in(txn)?.customer(sensor)))
            .unwrap();
        let networks = customer.and_then(|c| self.store.customer_networks_map().get(c).unwrap());
        DaiObservationBatch {
            restore_generation: self.store.dai_restore_generation().unwrap(),
            config_epoch: self.store.dai_sensor_config_epoch(sensor).unwrap(),
            network_digest: dai_network_digest(networks.as_ref()).unwrap().digest,
            sensor: sensor.to_string(),
            kind,
            slot_start,
            slot_len_secs: 300,
            send_id: rand::random(),
            part: 0,
            part_count: 1,
            observations,
            last_record_time: None,
            late_slots: Vec::new(),
            reextract_mark: None,
            lost_before: None,
            counted_from: slot_start,
            left_out: 0,
            left_out_one_device: 0,
        }
    }

    fn store(&self, batch: &DaiObservationBatch, now: i64) -> DaiStoreOutcome {
        self.store.store_dai_observations(batch, now).unwrap()
    }

    /// Stores `batch` and asserts it finished.
    fn stored(&self, batch: &DaiObservationBatch, now: i64) -> Vec<DaiReextractMark> {
        match self.store(batch, now) {
            DaiStoreOutcome::Stored { marks, .. } => marks,
            other => panic!("not stored: {other:?}"),
        }
    }

    fn generation(&self) -> u64 {
        self.store.dai_restore_generation().unwrap()
    }

    fn rows(&self, family: &str) -> Vec<RawRow> {
        let txn = self.store.states.db().transaction();
        let map = Map::open(self.store.states.db(), family).unwrap();
        Dai::scan(&map, &txn, &[]).unwrap()
    }

    /// Returns every row of the DAI families.
    fn dump(&self) -> Vec<Vec<RawRow>> {
        FAMILIES.iter().map(|family| self.rows(family)).collect()
    }

    fn observations(&self) -> Vec<(String, Kind, i64, ObservationRow)> {
        self.rows(super::super::DAI_OBSERVATIONS)
            .into_iter()
            .map(|(key, value)| {
                let (sensor, kind, slot, _, _) = decode_observation_key(&key).unwrap();
                (
                    sensor,
                    kind,
                    slot,
                    super::super::deserialize(&value).unwrap(),
                )
            })
            .collect()
    }

    fn pending(&self) -> Vec<(String, i64, Kind, SeenRow)> {
        self.rows(super::super::DAI_PENDING)
            .into_iter()
            .map(|(key, value)| {
                let (sensor, slot, kind, _, _) = decode_pending_key(&key).unwrap();
                (
                    sensor,
                    slot,
                    kind,
                    super::super::deserialize(&value).unwrap(),
                )
            })
            .collect()
    }

    fn summaries(&self) -> Vec<SeenRow> {
        self.rows(super::super::DAI_OBSERVATION_SUMMARIES)
            .into_iter()
            .map(|(_, value)| super::super::deserialize(&value).unwrap())
            .collect()
    }

    /// Returns the customer and the time of the receipt of (`sensor`, `kind`).
    fn receipt(&self, sensor: &str, kind: Kind) -> Option<(u32, i64)> {
        let dai = self.dai();
        let row: Option<KindReceiptRow> = dai
            .read(|txn| Dai::get_row(txn, &dai.sensor_kind_receipts, &pair_key(sensor, kind)))
            .unwrap();
        row.map(|row| (row.customer_id, row.time))
    }

    fn earliest(&self, sensor: &str, kind: Kind) -> Option<i64> {
        let dai = self.dai();
        dai.read(|txn| Dai::get_row(txn, &dai.earliest_pending, &pair_key(sensor, kind)))
            .unwrap()
    }

    /// Returns the gaps of [`CUSTOMER`].
    fn gaps(&self, sensor: &str, kind: Kind) -> Vec<(i64, i64)> {
        self.gaps_of(CUSTOMER, sensor, kind)
    }

    fn gaps_of(&self, customer: u32, sensor: &str, kind: Kind) -> Vec<(i64, i64)> {
        let dai = self.dai();
        dai.read(|txn| dai.gaps_in(txn, customer, sensor, kind))
            .unwrap()
    }

    fn counter(&self, customer: u32, counter: DaiCounterKind, now: i64) -> u64 {
        self.dai().counter(customer, counter, date_of(now).unwrap())
    }

    fn sensor_state(&self, sensor: &str) -> SensorState {
        let dai = self.dai();
        dai.read(|txn| dai.sensor_state_for_update(txn, sensor))
            .unwrap()
    }

    /// Deletes every pending row and earliest pending slot, as applying
    /// them would.
    fn clear_pending(&self) {
        let dai = self.dai();
        dai.write(|txn| {
            for map in [&dai.pending, &dai.earliest_pending] {
                for (key, _) in Dai::scan(map, txn, &[])? {
                    txn.delete_cf(map.cf, key)?;
                }
            }
            Ok(())
        })
        .unwrap();
    }
}

fn set_enabled(dai: &Dai<'_>, customer: u32, enabled: bool, now: i64) {
    let revision = dai.settings(customer).unwrap().revision;
    dai.set_settings(customer, revision, &settings_update(enabled), &now)
        .unwrap();
}

/// Returns the channel of `input_port` and `channel_vlan`.
#[allow(clippy::unnecessary_wraps)] // An observation holds an optional channel.
fn channel(input_port: &str, channel_vlan: Option<u16>) -> Option<DaiChannel> {
    Some(DaiChannel {
        input_port: input_port.to_string(),
        channel_vlan,
    })
}

fn dns(name: &str, first: i64, last: i64, count: u32) -> DaiObservation {
    DaiObservation {
        first_seen: first,
        last_seen: last,
        count,
        body: DaiObservationBody::DnsName {
            name: name.to_string(),
            ip: ip("10.0.0.1"),
            source: DaiDnsNameSource::Query,
        },
        channel: None,
    }
}

fn lease_body(time: i64, hostname: Option<&str>) -> DaiObservationBody {
    DaiObservationBody::DhcpLease {
        time,
        msg: DaiDhcpMsg::Ack,
        ip: ip("10.0.0.5"),
        chaddr: vec![0, 1, 2, 3, 4, 5],
        xid: 7,
        server_ip: ip("10.0.0.254"),
        server_id: None,
        giaddr: ip("0.0.0.0"),
        client_id: None,
        hostname: hostname.map(ToString::to_string),
        lease_secs: None,
        subnet_mask: None,
        routers: Vec::new(),
    }
}

fn lease(time: i64, hostname: Option<&str>) -> DaiObservation {
    DaiObservation {
        first_seen: time,
        last_seen: time,
        count: 1,
        body: lease_body(time, hostname),
        channel: None,
    }
}

fn activity(addr: &str, first: i64, last: i64) -> DaiObservation {
    DaiObservation {
        first_seen: first,
        last_seen: last,
        count: 1,
        body: DaiObservationBody::IpActivity {
            ip: ip(addr),
            side: DaiSide::Client,
        },
        channel: None,
    }
}

fn kerberos(first: i64, last: i64) -> DaiObservation {
    DaiObservation {
        first_seen: first,
        last_seen: last,
        count: 1,
        body: DaiObservationBody::Kerberos {
            client_ip: ip("10.0.0.2"),
            realm: "EXAMPLE.COM".to_string(),
            cname: vec!["alice".to_string()],
            sname: vec!["krbtgt".to_string()],
            msg_type: 10,
            accepted: true,
            preauth: 2,
            error_code: None,
            server_ip: ip("10.0.0.250"),
        },
        channel: None,
    }
}

fn late(kind: Kind, slot_start: i64, delay_ns: i64) -> DaiLateSlot {
    DaiLateSlot {
        kind,
        slot_start,
        delay_ns,
    }
}

fn batch_error(error: &anyhow::Error) -> &DaiBatchError {
    error
        .downcast_ref::<DaiBatchError>()
        .unwrap_or_else(|| panic!("not a DAI batch error: {error:#}"))
}

// ---- Hashes ----

/// Returns the identifier hash by the documented formula.
fn expected_hash<T: serde::Serialize>(identifier: &T) -> [u8; 16] {
    let encoded = bincode2::serde::encode_to_vec(identifier, bincode2::config::standard()).unwrap();
    let sha = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &encoded);
    *sha.as_ref().first_chunk::<16>().unwrap()
}

#[test]
fn the_identifier_hash_covers_the_identifier_fields_only() {
    let lease = lease_body(at(1), None);
    let DaiObservationBody::DhcpLease {
        time,
        msg,
        ip: addr,
        chaddr,
        xid,
        server_ip,
        server_id,
        giaddr,
        ..
    } = lease.clone()
    else {
        unreachable!()
    };
    assert_eq!(
        identifier_hash(&lease).unwrap(),
        expected_hash(&(time, msg, addr, chaddr, xid, server_ip, server_id, giaddr))
    );
    let dns_body = DaiObservationBody::DnsName {
        name: "host".to_string(),
        ip: ip("10.0.0.1"),
        source: DaiDnsNameSource::Canonical,
    };
    assert_eq!(
        identifier_hash(&dns_body).unwrap(),
        expected_hash(&("host", ip("10.0.0.1"), DaiDnsNameSource::Canonical))
    );

    // The value fields leave it as it is.
    let hash = identifier_hash(&lease).unwrap();
    let mut filled = lease.clone();
    if let DaiObservationBody::DhcpLease {
        client_id,
        hostname,
        lease_secs,
        subnet_mask,
        routers,
        ..
    } = &mut filled
    {
        *client_id = Some(vec![9]);
        *hostname = Some("host".to_string());
        *lease_secs = Some(3600);
        *subnet_mask = Some(ip("255.255.255.0"));
        *routers = vec![ip("10.0.0.254")];
    }
    assert_eq!(identifier_hash(&filled).unwrap(), hash);
    let service = |external_client| DaiObservationBody::Service {
        server_ip: ip("10.0.0.3"),
        port: 443,
        proto: 6,
        external_client,
    };
    assert_eq!(
        identifier_hash(&service(false)).unwrap(),
        identifier_hash(&service(true)).unwrap()
    );
}

#[test]
fn the_identifier_hash_follows_the_formula_for_every_other_variant() {
    // Distinct values in the fields of each tuple, so that a field in the
    // wrong place, missing or added changes the encoding.
    let server = ip("10.0.0.3");
    let identifier = ip("10.0.0.4");
    assert_eq!(
        identifier_hash(&DaiObservationBody::DhcpServer {
            server_ip: server,
            server_id: Some(identifier),
        })
        .unwrap(),
        expected_hash(&(server, Some(identifier)))
    );

    let client_ip = ip("10.0.0.2");
    let realm = "EXAMPLE.COM";
    let cname = vec!["alice".to_string()];
    let sname = vec!["krbtgt".to_string(), "CORP.EXAMPLE.COM".to_string()];
    let msg_type: u8 = 30;
    let preauth: u8 = 2;
    let error_code: u32 = 24;
    let kdc = ip("10.0.0.250");
    assert_eq!(
        identifier_hash(&DaiObservationBody::Kerberos {
            client_ip,
            realm: realm.to_string(),
            cname: cname.clone(),
            sname: sname.clone(),
            msg_type,
            accepted: false,
            preauth,
            error_code: Some(error_code),
            server_ip: kdc,
        })
        .unwrap(),
        expected_hash(&(
            client_ip,
            realm,
            &cname,
            &sname,
            msg_type,
            false,
            preauth,
            Some(error_code),
            kdc,
        ))
    );

    let addr = ip("10.0.0.5");
    assert_eq!(
        identifier_hash(&DaiObservationBody::Ntlm {
            ip: addr,
            workstation: "WS01".to_string(),
            user: "alice".to_string(),
            domain: "CORP".to_string(),
            success: true,
            server_ip: kdc,
        })
        .unwrap(),
        expected_hash(&(addr, "WS01", "alice", "CORP", true, kdc))
    );

    let port: u16 = 443;
    let proto: u8 = 6;
    assert_eq!(
        identifier_hash(&DaiObservationBody::Service {
            server_ip: server,
            port,
            proto,
            external_client: true,
        })
        .unwrap(),
        expected_hash(&(server, port, proto))
    );

    assert_eq!(
        identifier_hash(&DaiObservationBody::SoftwareString {
            ip: addr,
            side: DaiSide::Server,
            source: DaiSoftwareSource::TlsCertSubject,
            text: "OpenSSH_9.6".to_string(),
        })
        .unwrap(),
        expected_hash(&(
            addr,
            DaiSide::Server,
            DaiSoftwareSource::TlsCertSubject,
            "OpenSSH_9.6",
        ))
    );

    assert_eq!(
        identifier_hash(&DaiObservationBody::IpActivity {
            ip: addr,
            side: DaiSide::Server,
        })
        .unwrap(),
        expected_hash(&(addr, DaiSide::Server))
    );
}

/// A change of an observation body, for the tests.
type Edit = Box<dyn Fn(&mut DaiObservationBody)>;

#[test]
#[allow(clippy::too_many_lines)] // One scenario, checked step by step.
fn every_identifier_field_changes_the_identifier_hash() {
    let lease = lease_body(at(1), None);
    let hash = identifier_hash(&lease).unwrap();
    let service = |external_client| DaiObservationBody::Service {
        server_ip: ip("10.0.0.3"),
        port: 443,
        proto: 6,
        external_client,
    };
    let edits: Vec<Edit> = vec![
        Box::new(|b| {
            if let DaiObservationBody::DhcpLease { time, .. } = b {
                *time += 1;
            }
        }),
        Box::new(|b| {
            if let DaiObservationBody::DhcpLease { msg, .. } = b {
                *msg = DaiDhcpMsg::Release;
            }
        }),
        Box::new(|b| {
            if let DaiObservationBody::DhcpLease { ip: addr, .. } = b {
                *addr = ip("10.0.0.6");
            }
        }),
        Box::new(|b| {
            if let DaiObservationBody::DhcpLease { chaddr, .. } = b {
                chaddr.push(6);
            }
        }),
        Box::new(|b| {
            if let DaiObservationBody::DhcpLease { xid, .. } = b {
                *xid += 1;
            }
        }),
        Box::new(|b| {
            if let DaiObservationBody::DhcpLease { server_ip, .. } = b {
                *server_ip = ip("10.0.0.253");
            }
        }),
        Box::new(|b| {
            if let DaiObservationBody::DhcpLease { server_id, .. } = b {
                *server_id = Some(ip("10.0.0.254"));
            }
        }),
        Box::new(|b| {
            if let DaiObservationBody::DhcpLease { giaddr, .. } = b {
                *giaddr = ip("10.1.0.1");
            }
        }),
    ];
    for edit in &edits {
        let mut changed = lease.clone();
        edit(&mut changed);
        assert_ne!(changed, lease);
        assert_ne!(identifier_hash(&changed).unwrap(), hash, "{changed:?}");
    }
    assert_ne!(
        identifier_hash(&service(false)).unwrap(),
        identifier_hash(&DaiObservationBody::Service {
            server_ip: ip("10.0.0.3"),
            port: 80,
            proto: 6,
            external_client: false,
        })
        .unwrap()
    );
    let software = |text: &str, side| DaiObservationBody::SoftwareString {
        ip: ip("10.0.0.3"),
        side,
        source: DaiSoftwareSource::Ssh,
        text: text.to_string(),
    };
    let base = identifier_hash(&software("a", DaiSide::Client)).unwrap();
    assert_ne!(
        identifier_hash(&software("b", DaiSide::Client)).unwrap(),
        base
    );
    assert_ne!(
        identifier_hash(&software("a", DaiSide::Server)).unwrap(),
        base
    );
    let ntlm = |user: &str, success| DaiObservationBody::Ntlm {
        ip: ip("10.0.0.3"),
        workstation: "ws".to_string(),
        user: user.to_string(),
        domain: "d".to_string(),
        success,
        server_ip: ip("10.0.0.250"),
    };
    let base = identifier_hash(&ntlm("u", true)).unwrap();
    assert_ne!(identifier_hash(&ntlm("v", true)).unwrap(), base);
    assert_ne!(identifier_hash(&ntlm("u", false)).unwrap(), base);
    let server = |server_id| DaiObservationBody::DhcpServer {
        server_ip: ip("10.0.0.3"),
        server_id,
    };
    assert_ne!(
        identifier_hash(&server(None)).unwrap(),
        identifier_hash(&server(Some(ip("10.0.0.3")))).unwrap()
    );
    assert_ne!(
        identifier_hash(&activity("10.0.0.1", 0, 0).body).unwrap(),
        identifier_hash(&activity("10.0.0.2", 0, 0).body).unwrap()
    );
    let mut realm = kerberos(0, 0).body;
    if let DaiObservationBody::Kerberos { realm: r, .. } = &mut realm {
        *r = "OTHER".to_string();
    }
    assert_ne!(
        identifier_hash(&kerberos(0, 0).body).unwrap(),
        identifier_hash(&realm).unwrap()
    );
}

fn set_of(networks: Vec<OwnedNetwork>) -> OwnedNetworkSet {
    OwnedNetworkSet {
        revision: 1,
        networks,
        updated_at: jiff::Timestamp::now(),
    }
}

fn digest(networks: Vec<OwnedNetwork>) -> u64 {
    dai_network_digest(Some(&set_of(networks))).unwrap().digest
}

#[test]
fn the_network_digest_follows_the_documented_formula() {
    let set = set_of(vec![
        network(
            "intranet",
            NetworkType::Intranet,
            HostNetworkGroup::new(
                vec![ip("10.0.0.9"), ip("10.0.0.1")],
                vec!["10.1.0.0/16".parse().unwrap()],
                vec![ip("10.2.0.1")..=ip("10.2.0.9")],
            ),
        ),
        network(
            "gateway",
            NetworkType::Gateway,
            HostNetworkGroup::new(vec![ip("10.0.0.1")], Vec::new(), Vec::new()),
        ),
        network(
            "extranet",
            NetworkType::Extranet,
            HostNetworkGroup::new(
                vec![ip("192.0.2.1")],
                vec!["198.51.100.0/24".parse().unwrap()],
                Vec::new(),
            ),
        ),
    ]);
    let networks = dai_network_digest(Some(&set)).unwrap();
    assert_eq!(networks.internal.hosts, [ip("10.0.0.1"), ip("10.0.0.9")]);
    assert_eq!(
        networks.internal.networks,
        ["10.1.0.0/16".parse::<ipnet::IpNet>().unwrap()]
    );
    assert_eq!(
        networks.internal.ip_ranges,
        [ip("10.2.0.1")..=ip("10.2.0.9")]
    );
    assert_eq!(
        networks.registered.hosts,
        [ip("10.0.0.1"), ip("10.0.0.9"), ip("192.0.2.1")]
    );
    assert_eq!(networks.registered.networks.len(), 2);

    let encoded = bincode2::serde::encode_to_vec(
        (&networks.internal, &networks.registered),
        bincode2::config::standard(),
    )
    .unwrap();
    let sha = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &encoded);
    let expected = u64::from_le_bytes(*sha.as_ref().first_chunk::<8>().unwrap());
    assert_eq!(networks.digest, expected);

    // No row: two empty groups and their digest.
    let none = dai_network_digest(None).unwrap();
    assert_eq!(none.internal, ProtocolGroup::default());
    assert_eq!(none.registered, ProtocolGroup::default());
    let encoded = bincode2::serde::encode_to_vec(
        (&none.internal, &none.registered),
        bincode2::config::standard(),
    )
    .unwrap();
    let sha = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &encoded);
    assert_eq!(
        none.digest,
        u64::from_le_bytes(*sha.as_ref().first_chunk::<8>().unwrap())
    );
    assert_eq!(digest(Vec::new()), none.digest);
}

/// Returns the documented digest of `(internal, registered)`.
fn documented_digest(internal: &ProtocolGroup, registered: &ProtocolGroup) -> u64 {
    let encoded =
        bincode2::serde::encode_to_vec((internal, registered), bincode2::config::standard())
            .unwrap();
    let sha = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &encoded);
    u64::from_le_bytes(*sha.as_ref().first_chunk::<8>().unwrap())
}

fn protocol(group: &HostNetworkGroup) -> ProtocolGroup {
    ProtocolGroup {
        hosts: group.hosts().to_vec(),
        networks: group.networks().to_vec(),
        ip_ranges: group.ip_ranges().to_vec(),
    }
}

#[test]
fn the_network_digest_without_overlap_merges_intranet_and_gateway() {
    let intranet = network("office", NetworkType::Intranet, cidr_group(&["10.0.0.0/8"]));
    let gateway = network(
        "edge",
        NetworkType::Gateway,
        cidr_group(&["192.168.0.0/24"]),
    );
    let extranet = network(
        "partner",
        NetworkType::Extranet,
        cidr_group(&["172.16.0.0/12"]),
    );
    let internal = cidr_group(&["10.0.0.0/8", "192.168.0.0/24"]);
    let registered = cidr_group(&["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/24"]);
    let networks = dai_network_digest(Some(&set_of(vec![intranet, gateway, extranet]))).unwrap();
    // What the Intranet and Gateway groups merged gave before the rule.
    assert_eq!(networks.internal, protocol(&internal));
    assert_eq!(networks.registered, protocol(&registered));
    assert_eq!(
        networks.digest,
        documented_digest(&protocol(&internal), &protocol(&registered))
    );
}

#[test]
fn the_network_digest_leaves_a_nested_extranet_network_out_of_internal() {
    let set = set_of(vec![
        network("office", NetworkType::Intranet, cidr_group(&["10.0.0.0/8"])),
        network(
            "partner",
            NetworkType::Extranet,
            cidr_group(&["10.200.0.0/16"]),
        ),
    ]);
    let networks = dai_network_digest(Some(&set)).unwrap();
    assert_eq!(networks.internal.hosts, Vec::<IpAddr>::new());
    assert_eq!(networks.internal.networks, Vec::<ipnet::IpNet>::new());
    assert_eq!(
        networks.internal.ip_ranges,
        [
            ip("10.0.0.0")..=ip("10.199.255.255"),
            ip("10.201.0.0")..=ip("10.255.255.255")
        ]
    );
    assert_eq!(
        networks.registered,
        protocol(&cidr_group(&["10.0.0.0/8", "10.200.0.0/16"]))
    );
    assert_eq!(
        networks.digest,
        documented_digest(&networks.internal, &networks.registered)
    );
}

#[test]
fn the_network_digest_depends_only_on_the_groups() {
    let intranet = |name: &str, hosts: &[&str]| {
        network(
            name,
            NetworkType::Intranet,
            HostNetworkGroup::new(
                hosts.iter().map(|h| ip(h)).collect(),
                vec!["10.1.0.0/16".parse().unwrap()],
                Vec::new(),
            ),
        )
    };
    let extranet = || {
        network(
            "partner",
            NetworkType::Extranet,
            cidr_group(&["198.51.100.0/24"]),
        )
    };
    let base = digest(vec![intranet("lan", &["10.0.0.1", "10.0.0.2"]), extranet()]);

    // The order of networks and of the lists inside them.
    assert_eq!(
        digest(vec![extranet(), intranet("lan", &["10.0.0.2", "10.0.0.1"])]),
        base
    );
    // Renaming a network.
    assert_eq!(
        digest(vec![
            intranet("office", &["10.0.0.1", "10.0.0.2"]),
            extranet()
        ]),
        base
    );
    // A network whose entries already appear in the groups it joins.
    assert_eq!(
        digest(vec![
            intranet("lan", &["10.0.0.1", "10.0.0.2"]),
            extranet(),
            intranet("again", &["10.0.0.1"]),
        ]),
        base
    );
    // Moving a network between Intranet and Gateway.
    let mut gateway = intranet("lan", &["10.0.0.1", "10.0.0.2"]);
    gateway.network_type = NetworkType::Gateway;
    assert_eq!(digest(vec![gateway, extranet()]), base);

    // A change of either group.
    assert_ne!(
        digest(vec![intranet("lan", &["10.0.0.1", "10.0.0.3"]), extranet()]),
        base
    );
    assert_ne!(
        digest(vec![
            intranet("lan", &["10.0.0.1", "10.0.0.2"]),
            network(
                "partner",
                NetworkType::Extranet,
                cidr_group(&["203.0.113.0/24"])
            ),
        ]),
        base
    );
    // Moving a network between internal and registered only.
    let mut moved = intranet("lan", &["10.0.0.1", "10.0.0.2"]);
    moved.network_type = NetworkType::Extranet;
    assert_ne!(digest(vec![moved, extranet()]), base);
}

// ---- Cursors ----

/// Returns the kinds a customer with the default settings has on, in number
/// order.
fn default_kinds() -> Vec<Kind> {
    let settings = DaiSettings::default();
    KINDS
        .into_iter()
        .filter(|kind| settings.is_kind_enabled(*kind))
        .collect()
}

#[test]
fn a_cursor_read_creates_the_missing_rows() {
    let f = setup();
    let cursors = f.cursors(&[B, A, "piglet.unknown", SHARED, D], at(1));
    assert_eq!(cursors.restore_generation, f.generation());
    assert!(cursors.range_days.is_empty(), "{:?}", cursors.range_days);
    let expected: Vec<(String, Kind)> = [A, B, D]
        .iter()
        .flat_map(|sensor| {
            default_kinds()
                .into_iter()
                .map(|kind| (sensor.to_string(), kind))
        })
        .collect();
    let got: Vec<(String, Kind)> = cursors
        .entries
        .iter()
        .map(|entry| (entry.sensor.clone(), entry.kind))
        .collect();
    assert_eq!(got, expected);
    for entry in &cursors.entries {
        assert_eq!(entry.read_floor, at(1));
        assert_eq!(entry.cursor, at(0));
        assert!(entry.reextract.is_empty(), "{:?}", entry.reextract);
    }
    assert_eq!(f.store.dai_first_cursor_time(A).unwrap(), Some(at(1)));
    assert_eq!(f.store.dai_first_cursor_time(D).unwrap(), Some(at(1)));
    assert_eq!(f.store.dai_first_cursor_time(SHARED).unwrap(), None);

    // A later read returns the same rows and keeps the first cursor time.
    let again = f.cursors(&[A, B, D], at(7));
    assert_eq!(again, cursors);
    assert_eq!(f.store.dai_first_cursor_time(A).unwrap(), Some(at(1)));
}

#[test]
fn a_creation_takes_the_later_last_enabled_time() {
    let f = setup();
    f.set_enabled(OTHER, true, at(20));
    let cursors = f.cursors(&[A, D], at(10));
    for entry in &cursors.entries {
        let expected = if entry.sensor == D { at(20) } else { at(10) };
        assert_eq!(entry.read_floor, expected, "{entry:?}");
        assert_eq!(entry.cursor, expected);
    }
    // A disabled customer's last-enabled time is not used.
    f.set_enabled(CUSTOMER, false, at(30));
    f.set_enabled(CUSTOMER, true, at(40));
    f.set_enabled(CUSTOMER, false, at(41));
    let cursors = f.cursors(&[B], at(32));
    assert!(cursors.entries.iter().all(|e| e.read_floor == at(32)));
}

#[test]
fn all_stands_for_every_customer_sensor() {
    let f = setup();
    let cursors = f.cursors(&["all"], at(0));
    let mut sensors: Vec<&str> = cursors.entries.iter().map(|e| e.sensor.as_str()).collect();
    sensors.dedup();
    assert_eq!(sensors, [A, B, C, D, GONE]);
    let named = f.cursors(&["all", A], at(0));
    assert!(named.entries.iter().all(|e| e.sensor == A));
    assert_eq!(named.entries.len(), default_kinds().len());
}

#[test]
fn a_cursor_read_that_creates_nothing_writes_nothing() {
    let f = setup();
    f.cursors(&[A], at(0));
    let before = f.dump();
    f.cursors(&[A, SHARED], at(5));
    assert_eq!(f.dump(), before);
}

#[test]
fn turning_the_setting_on_again_moves_every_cursor_of_the_customer() {
    let f = setup();
    f.cursors(&[A, B, D], at(-30));
    let mut batch = f.batch(A, Kind::DnsName, at(5), Vec::new());
    batch.late_slots = vec![late(Kind::DnsName, at(-5), 0)];
    f.stored(&batch, at(11));
    let row = f.row(A, Kind::DnsName).unwrap();
    assert_eq!(row.confirmed.len(), 1);
    assert_eq!(row.marks.len(), 1);

    f.set_enabled(CUSTOMER, false, at(30));
    assert_eq!(f.row(A, Kind::DnsName).unwrap(), row);
    f.set_enabled(CUSTOMER, true, at(62));
    for sensor in [A, B] {
        for kind in default_kinds() {
            let row = f.row(sensor, kind).unwrap();
            assert_eq!(row.read_floor, at(62));
            assert_eq!(row.cursor, at(60));
            assert!(row.confirmed.is_empty(), "{:?}", row.confirmed);
            assert!(row.marks.is_empty(), "{:?}", row.marks);
        }
    }
    let other = f.row(D, Kind::DnsName).unwrap();
    assert_eq!(other.read_floor, at(-30));
}

#[test]
fn a_slot_of_the_enable_time_is_counted_from_it() {
    let f = setup();
    f.cursors(&[A], at(-30));
    f.set_enabled(CUSTOMER, false, at(-10));
    f.set_enabled(CUSTOMER, true, at(2));
    let row = f.row(A, Kind::DnsName).unwrap();
    assert_eq!(row.read_floor, at(2));
    assert_eq!(row.cursor, at(0));
    let mut batch = f.batch(A, Kind::DnsName, at(0), Vec::new());
    batch.counted_from = at(2);
    f.stored(&batch, at(6));
    assert_eq!(f.row(A, Kind::DnsName).unwrap().cursor, at(5));
}

#[test]
fn a_creation_racing_an_enable_ends_after_the_enable_time() {
    let f = setup();
    f.set_enabled(CUSTOMER, false, at(-30));
    set_before_commit_hook(Box::new(|db| {
        set_enabled(&Dai::open(db).unwrap(), CUSTOMER, true, at(20));
    }));
    let cursors = f.cursors(&[A], at(10));
    assert_eq!(cursors.entries.len(), default_kinds().len());
    for entry in &cursors.entries {
        assert_eq!(entry.read_floor, at(20));
        assert_eq!(entry.cursor, at(20));
    }
    assert_eq!(
        f.store.dai_settings(CUSTOMER).unwrap().last_enabled_time,
        Some(at(20))
    );
    assert_eq!(f.row(A, Kind::Ntlm).unwrap().read_floor, at(20));
}

#[test]
fn opening_a_store_draws_the_generation() {
    let f = setup();
    let generation = f.rows(super::super::DAI_META);
    assert_eq!(generation.len(), 1);
    let generation: u64 = super::super::deserialize(&generation[0].1).unwrap();
    assert_eq!(f.generation(), generation);
}

#[test]
fn calls_that_write_nothing_write_nothing_on_a_new_store() {
    // No call has read the restore generation before `before` is taken.
    let f = setup();
    let before = f.dump();
    let cursors = f.cursors(&[SHARED, "piglet.unknown"], at(0));
    assert!(cursors.entries.is_empty(), "{:?}", cursors.entries);
    assert_eq!(f.dump(), before);

    let not_collected = f.batch(SHARED, Kind::DnsName, at(0), Vec::new());
    assert!(matches!(
        f.store(&not_collected, at(6)),
        DaiStoreOutcome::NotCollected { .. }
    ));
    let mut invalid = f.batch(A, Kind::DnsName, at(0), Vec::new());
    invalid.slot_len_secs = 60;
    let error = f.store.store_dai_observations(&invalid, at(6)).unwrap_err();
    assert_eq!(batch_error(&error), &DaiBatchError::SlotLength { secs: 60 });
    // B has no cursor row.
    let resync = f.batch(B, Kind::DnsName, at(0), Vec::new());
    assert!(matches!(
        f.store(&resync, at(6)),
        DaiStoreOutcome::Resync { .. }
    ));
    assert_eq!(f.dump(), before);
}

#[test]
fn concurrent_first_reads_return_one_generation() {
    let f = setup();
    let dai = f.dai();
    dai.write(|txn| Dai::delete_row(txn, &dai.meta, b"restore generation"))
        .unwrap();
    assert!(
        f.rows(super::super::DAI_META).is_empty(),
        "{:?}",
        f.rows(super::super::DAI_META)
    );
    let generations: Vec<u64> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| f.store.dai_restore_generation().unwrap()))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert!(generations.windows(2).all(|w| w.first() == w.last()));
    assert_eq!(f.generation(), *generations.first().unwrap());
}

// ---- After a restore ----

/// The cursor rows a restore test writes, at slot boundary `base`, and the
/// cursor each must have after a restore.
fn restore_rows(base: i64, today: i32) -> Vec<(&'static str, Kind, CursorRow, i64)> {
    let row = |cursor, read_floor| CursorRow {
        cursor,
        read_floor,
        ..CursorRow::default()
    };
    let mut plain = row(base, base - 3 * DAY);
    plain
        .confirmed
        .insert(base + 10 * MINUTE, base + 5 * MINUTE);
    plain.marks.insert(base - HOUR, 7);
    let mut long_delay = row(base, base - 3 * DAY);
    long_delay.delays.insert(today, 30 * HOUR + MINUTE);
    let mut old_delay = row(base, base - 3 * DAY);
    old_delay.delays.insert(today - 31, 40 * HOUR);
    // A delay dated after today is not recent, however long.
    let mut future_delay = row(base, base - 3 * DAY);
    future_delay.delays.insert(today + 1, 40 * HOUR);
    vec![
        // D's customer was never enabled: the lookback alone.
        (D, Kind::DnsName, plain, base - 24 * HOUR),
        (D, Kind::Kerberos, long_delay, base - 30 * HOUR - 5 * MINUTE),
        (D, Kind::Ntlm, old_delay, base - 24 * HOUR),
        (D, Kind::DhcpLease, future_delay, base - 24 * HOUR),
        (
            D,
            Kind::Service,
            row(base, base - 2 * HOUR - 2 * MINUTE),
            base - 2 * HOUR - 5 * MINUTE,
        ),
        // Not a customer sensor: no last-enabled time.
        (
            SHARED,
            Kind::DnsName,
            row(base, base - 3 * DAY),
            base - 24 * HOUR,
        ),
        // CUSTOMER was turned on 5 hours before `base`.
        (A, Kind::DnsName, row(base, base - 3 * DAY), base - 5 * HOUR),
        // Never later than the restored cursor.
        (
            A,
            Kind::Service,
            row(base - 6 * HOUR, base - 3 * DAY),
            base - 6 * HOUR,
        ),
    ]
}

/// Fills `store` for a restore test at the current time, and returns the
/// slot boundary the rows are written at.
fn prepare_restore(store: &Store) -> i64 {
    let now = now_nanos().unwrap();
    let base = slot_floor(now).unwrap();
    populate(store, base - 5 * HOUR);
    let dai = store.states.dai();
    for (sensor, kind, row, _) in restore_rows(base, date_of(now).unwrap()) {
        dai.write(|txn| dai.put_cursor(txn, sensor, kind, &row))
            .unwrap();
    }
    store.dai_restore_generation().unwrap();
    base
}

/// Asserts that every cursor of [`restore_rows`] moved back as expected,
/// keeping its read floor, marks and delays, with no confirmed slot, and
/// that the restore generation is not one of `earlier` and no restore
/// marker is left.
fn assert_restored(store: &Store, base: i64, earlier: &mut Vec<u64>) {
    assert!(!is_marked_restored(store.states.db()).unwrap());
    let generation = store.dai_restore_generation().unwrap();
    assert!(!earlier.contains(&generation), "{generation} {earlier:?}");
    earlier.push(generation);
    let dai = store.states.dai();
    let today = date_of(now_nanos().unwrap()).unwrap();
    for (sensor, kind, written, expected) in restore_rows(base, today) {
        let row = dai
            .read(|txn| dai.cursor_in(txn, sensor, kind))
            .unwrap()
            .unwrap();
        assert_eq!(row.cursor, expected, "{sensor} {kind:?}");
        assert_eq!(row.read_floor, written.read_floor);
        assert_eq!(row.marks, written.marks);
        assert_eq!(row.delays, written.delays);
        assert!(row.confirmed.is_empty(), "{:?}", row.confirmed);
    }
}

/// Opens a store in `data` and `backup`, fills it for a restore test, backs
/// it up, and returns it with the slot boundary of its rows and its restore
/// generation.
fn backed_up_store(data: &TempDir, backup: &TempDir) -> (Arc<RwLock<Store>>, i64, u64) {
    let store = Arc::new(RwLock::new(
        Store::new(data.path(), backup.path(), None).unwrap(),
    ));
    let base = prepare_restore(&store.read().unwrap());
    let generation = store.read().unwrap().dai_restore_generation().unwrap();
    crate::backup::create(&store, true, 5).unwrap();
    (store, base, generation)
}

#[test]
fn every_online_restore_renews_the_generation_and_moves_the_cursors_back() {
    let _permit = acquire_db_permit();
    let data = tempfile::tempdir().unwrap();
    let backup = tempfile::tempdir().unwrap();
    let (store, base, generation) = backed_up_store(&data, &backup);
    let mut generations = vec![generation];
    crate::backup::restore(&store, Some(1)).unwrap();
    assert_restored(&store.read().unwrap(), base, &mut generations);
    store.write().unwrap().restore_from_backup(1).unwrap();
    assert_restored(&store.read().unwrap(), base, &mut generations);
    crate::backup::restore(&store, Some(1)).unwrap();
    assert_restored(&store.read().unwrap(), base, &mut generations);
}

#[test]
fn a_restore_of_the_latest_backup_moves_the_cursors_back() {
    let _permit = acquire_db_permit();
    for through_backup in [true, false] {
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let (store, base, generation) = backed_up_store(&data, &backup);
        if through_backup {
            crate::backup::restore(&store, None).unwrap();
        } else {
            store.write().unwrap().restore_from_latest_backup().unwrap();
        }
        assert_restored(&store.read().unwrap(), base, &mut vec![generation]);
    }
}

#[test]
fn an_offline_restore_moves_the_cursors_back_at_the_next_open() {
    let _permit = acquire_db_permit();
    let data = tempfile::tempdir().unwrap();
    let backup = tempfile::tempdir().unwrap();
    let (base, mut generations) = {
        let (_store, base, generation) = backed_up_store(&data, &backup);
        (base, vec![generation])
    };
    for _ in 0..2 {
        crate::backup::restore_states_offline(data.path(), backup.path(), 1).unwrap();
        let store = Store::new(data.path(), backup.path(), None).unwrap();
        assert_restored(&store, base, &mut generations);
        // The marker is applied once.
        let generation = store.dai_restore_generation().unwrap();
        drop(store);
        let store = Store::new(data.path(), backup.path(), None).unwrap();
        assert_eq!(store.dai_restore_generation().unwrap(), generation);
    }
}

#[test]
fn an_offline_restore_of_a_backup_without_the_cursor_families_marks_nothing() {
    let _permit = acquire_db_permit();
    let data = tempfile::tempdir().unwrap();
    let source = tempfile::tempdir().unwrap();
    let mut opts = rocksdb::Options::default();
    opts.create_if_missing(true);
    let db = rocksdb::DB::open(&opts, source.path()).unwrap();
    let mut engine = crate::tables::open_rocksdb_backup_engine(data.path()).unwrap();
    engine.create_new_backup_flush(&db, true).unwrap();
    drop(db);
    let restored = tempfile::tempdir().unwrap();
    crate::tables::restore_rocksdb_backup(&mut engine, restored.path(), 1).unwrap();
    mark_restored(restored.path()).unwrap();
    let families = rocksdb::DB::list_cf(&rocksdb::Options::default(), restored.path()).unwrap();
    assert_eq!(families, ["default"]);
    let db = rocksdb::DB::open_default(restored.path()).unwrap();
    assert_eq!(db.get(super::cursor::RESTORE_MARKER).unwrap(), None);
}

// ---- The checks of a store, in order ----

#[test]
fn a_repeated_part_of_a_finished_send_gets_its_reply_again() {
    let f = setup();
    f.cursors(&[A], at(0));
    let mut batch = f.batch(A, Kind::DnsName, at(5), vec![dns("x", at(6), at(7), 1)]);
    batch.late_slots = vec![late(Kind::DnsName, at(0), MINUTE)];
    batch.lost_before = Some(at(3));
    let stored = f.store(&batch, at(11));
    assert!(matches!(&stored, DaiStoreOutcome::Stored { marks, .. } if marks.len() == 1));
    let before = f.dump();
    assert_eq!(f.store(&batch, at(12)), stored);
    assert_eq!(f.dump(), before);

    // After a configuration epoch change, and after an off → on cycle.
    f.dai().record_config_hash(A, b"changed").unwrap();
    assert_eq!(f.store(&batch, at(13)), stored);
    f.set_enabled(CUSTOMER, false, at(14));
    f.set_enabled(CUSTOMER, true, at(15));
    assert_eq!(f.store(&batch, at(16)), stored);
    f.set_enabled(CUSTOMER, false, at(17));
    assert_eq!(f.store(&batch, at(18)), stored);

    // After a restore.
    f.set_enabled(CUSTOMER, true, at(19));
    f.dai().after_restore(at(20)).unwrap();
    let before = f.dump();
    assert_eq!(
        f.store(&batch, at(21)),
        DaiStoreOutcome::Resync {
            restore_generation: f.generation()
        }
    );
    assert_eq!(f.dump(), before);
}

#[test]
fn sensors_that_are_not_collected_get_not_collected() {
    let f = setup();
    f.cursors(&["all"], at(0));
    let before = f.dump();
    for sensor in [SHARED, "piglet.unknown", D] {
        let batch = f.batch(
            sensor,
            Kind::DnsName,
            at(0),
            vec![dns("x", at(1), at(1), 1)],
        );
        assert_eq!(
            f.store(&batch, at(6)),
            DaiStoreOutcome::NotCollected {
                restore_generation: f.generation()
            },
            "{sensor}"
        );
    }
    assert_eq!(f.dump(), before);
    // A sensor of a customer that turned the setting off.
    f.set_enabled(CUSTOMER, false, at(1));
    let before_off = f.dump();
    let batch = f.batch(A, Kind::DnsName, at(0), Vec::new());
    assert!(matches!(
        f.store(&batch, at(6)),
        DaiStoreOutcome::NotCollected { .. }
    ));
    assert_eq!(f.dump(), before_off);
    assert_ne!(before, before_off);
}

#[test]
fn each_invalid_field_is_refused_with_its_own_variant() {
    let f = setup();
    f.cursors(&[A], at(0));
    let valid = f.batch(A, Kind::DnsName, at(0), vec![dns("x", at(1), at(1), 1)]);
    let mut cases: Vec<(DaiObservationBatch, DaiBatchError)> = Vec::new();
    let mut batch = valid.clone();
    batch.slot_len_secs = 60;
    cases.push((batch, DaiBatchError::SlotLength { secs: 60 }));
    let mut batch = valid.clone();
    batch.slot_start = at(1);
    batch.counted_from = at(1);
    cases.push((batch, DaiBatchError::SlotStart { slot_start: at(1) }));
    let mut batch = valid.clone();
    batch.part_count = 0;
    cases.push((batch, DaiBatchError::ZeroPartCount));
    let mut batch = valid.clone();
    batch.part = 3;
    batch.part_count = 3;
    cases.push((
        batch,
        DaiBatchError::PartOutOfRange {
            part: 3,
            part_count: 3,
        },
    ));
    for counted_from in [at(5), at(0) - 1] {
        let mut batch = valid.clone();
        batch.counted_from = counted_from;
        cases.push((
            batch,
            DaiBatchError::CountedFrom {
                counted_from,
                slot_start: at(0),
            },
        ));
    }
    let mut batch = valid.clone();
    batch.late_slots = vec![late(Kind::DnsName, at(-5), 0), late(Kind::Ntlm, at(-1), 0)];
    cases.push((batch, DaiBatchError::LateSlotStart { slot_start: at(-1) }));

    let before = f.dump();
    for (batch, expected) in cases {
        let error = f.store.store_dai_observations(&batch, at(6)).unwrap_err();
        assert_eq!(batch_error(&error), &expected);
        assert_eq!(f.dump(), before);
    }
    f.stored(&valid, at(6));
}

#[test]
fn each_resync_cause_writes_nothing() {
    let f = setup();
    f.cursors(&[A], at(0));
    let valid = f.batch(A, Kind::DnsName, at(0), vec![dns("x", at(1), at(1), 1)]);
    let mut cases = Vec::new();
    let mut batch = valid.clone();
    batch.restore_generation = batch.restore_generation.wrapping_add(1);
    cases.push(batch);
    let mut batch = valid.clone();
    batch.config_epoch += 1;
    cases.push(batch);
    let mut batch = valid.clone();
    batch.network_digest = batch.network_digest.wrapping_add(1);
    cases.push(batch);
    // No cursor row for the batch kind: B never read its cursors.
    cases.push(f.batch(B, Kind::DnsName, at(0), Vec::new()));
    // No cursor row for the kind of a late slot.
    let dai = f.dai();
    dai.write(|txn| Dai::delete_row(txn, &dai.cursors, &pair_key(A, Kind::Ntlm)))
        .unwrap();
    let mut batch = valid.clone();
    batch.late_slots = vec![late(Kind::Ntlm, at(-5), 0)];
    cases.push(batch);

    let before = f.dump();
    for batch in cases {
        assert_eq!(
            f.store(&batch, at(6)),
            DaiStoreOutcome::Resync {
                restore_generation: f.generation()
            },
            "{batch:?}"
        );
        assert_eq!(f.dump(), before);
    }
}

#[test]
fn a_batch_with_an_old_network_digest_gets_resync() {
    let f = setup();
    f.cursors(&[A], at(0));
    let old = f.batch(A, Kind::DnsName, at(0), Vec::new());
    let networks = f.store.customer_networks_map();
    let intranet = |cidr| {
        vec![network(
            "intranet",
            NetworkType::Intranet,
            cidr_group(&[cidr]),
        )]
    };

    // Replaced with different networks under the same revision.
    networks
        .replace(CUSTOMER, 1, intranet("192.168.0.0/16"))
        .unwrap();
    assert!(matches!(
        f.store(&old, at(6)),
        DaiStoreOutcome::Resync { .. }
    ));
    // Removed and recreated with an older revision and other content.
    networks.remove(CUSTOMER).unwrap();
    networks
        .replace(CUSTOMER, 0, intranet("172.16.0.0/12"))
        .unwrap();
    assert!(matches!(
        f.store(&old, at(6)),
        DaiStoreOutcome::Resync { .. }
    ));
    // Recreated with identical content.
    networks.remove(CUSTOMER).unwrap();
    networks
        .replace(CUSTOMER, 0, intranet("10.0.0.0/8"))
        .unwrap();
    f.stored(&old, at(6));
}

#[test]
fn a_store_racing_a_network_replace_is_retried() {
    let f = setup();
    f.cursors(&[A], at(0));
    let batch = f.batch(A, Kind::DnsName, at(0), vec![dns("x", at(1), at(1), 1)]);
    set_before_commit_hook(Box::new(|db| {
        OwnedNetworkTable::open(db)
            .unwrap()
            .replace(
                CUSTOMER,
                2,
                vec![network(
                    "intranet",
                    NetworkType::Intranet,
                    cidr_group(&["192.168.0.0/16"]),
                )],
            )
            .unwrap();
    }));
    assert!(matches!(
        f.store(&batch, at(6)),
        DaiStoreOutcome::Resync { .. }
    ));
    assert!(f.observations().is_empty(), "{:?}", f.observations());
    assert!(
        f.rows(super::super::DAI_SLOT_SENDS).is_empty(),
        "{:?}",
        f.rows(super::super::DAI_SLOT_SENDS)
    );
}

#[test]
fn a_store_racing_a_configuration_write_is_retried() {
    let f = setup();
    f.cursors(&[A], at(0));
    let batch = f.batch(A, Kind::DnsName, at(0), vec![dns("x", at(1), at(1), 1)]);
    set_before_commit_hook(Box::new(|db| {
        let dai = Dai::open(db).unwrap();
        let revision = dai.relay_sites(CUSTOMER).unwrap().revision;
        dai.replace_relay_sites(CUSTOMER, revision, &[]).unwrap();
    }));
    assert!(matches!(
        f.store(&batch, at(6)),
        DaiStoreOutcome::Resync { .. }
    ));
    assert!(f.observations().is_empty(), "{:?}", f.observations());

    let batch = f.batch(A, Kind::DnsName, at(0), vec![dns("x", at(1), at(1), 1)]);
    set_before_commit_hook(Box::new(|db| {
        set_enabled(&Dai::open(db).unwrap(), CUSTOMER, false, at(1));
    }));
    assert!(matches!(
        f.store(&batch, at(6)),
        DaiStoreOutcome::NotCollected { .. }
    ));
    assert!(f.observations().is_empty(), "{:?}", f.observations());
}

// ---- Staging and finishing ----

/// Returns part `part` of a three-part send of `send_id` carrying one
/// observation named after the part.
fn part(f: &Fixture, send_id: u64, part: u32) -> DaiObservationBatch {
    let mut batch = f.batch(
        A,
        Kind::DnsName,
        at(0),
        vec![dns(&format!("p{part}"), at(1), at(2), 1)],
    );
    batch.send_id = send_id;
    batch.part = part;
    batch.part_count = 3;
    batch.last_record_time = Some(at(4));
    batch
}

#[test]
fn a_send_is_stored_when_its_last_missing_part_arrives() {
    let f = setup();
    f.cursors(&[A], at(0));
    let staged = DaiStoreOutcome::Staged {
        restore_generation: f.generation(),
    };
    assert_eq!(f.store(&part(&f, 1, 2), at(6)), staged);
    assert_eq!(f.store(&part(&f, 1, 0), at(6)), staged);
    // A repeated part overwrites.
    assert_eq!(f.store(&part(&f, 1, 0), at(6)), staged);
    assert!(f.observations().is_empty(), "{:?}", f.observations());
    assert!(f.pending().is_empty(), "{:?}", f.pending());
    assert_eq!(f.row(A, Kind::DnsName).unwrap().cursor, at(0));
    f.stored(&part(&f, 1, 1), at(7));
    assert_eq!(f.observations().len(), 3);
    assert_eq!(f.pending().len(), 3);
    assert_eq!(f.row(A, Kind::DnsName).unwrap().cursor, at(5));
    assert!(
        f.rows(super::super::DAI_SEND_PARTS).is_empty(),
        "{:?}",
        f.rows(super::super::DAI_SEND_PARTS)
    );
    let state = f.sensor_state(A);
    assert_eq!(state.last_record_time, Some(at(4)));
    assert_eq!(state.last_store_time, Some(at(7)));
}

#[test]
fn a_send_with_a_missing_part_confirms_nothing() {
    let f = setup();
    f.cursors(&[A], at(0));
    f.store(&part(&f, 1, 2), at(6));
    f.store(&part(&f, 1, 0), at(6));
    assert_eq!(f.row(A, Kind::DnsName).unwrap().cursor, at(0));
    assert!(
        f.row(A, Kind::DnsName).unwrap().confirmed.is_empty(),
        "{:?}",
        f.row(A, Kind::DnsName).unwrap().confirmed
    );
    assert!(f.observations().is_empty(), "{:?}", f.observations());
}

#[test]
fn a_part_with_other_metadata_discards_the_send() {
    let f = setup();
    f.cursors(&[A], at(0));
    // The metadata of the first arriving part is what finishing applies.
    f.store(&part(&f, 1, 2), at(6));
    let mut other = part(&f, 1, 0);
    other.last_record_time = Some(at(3));
    let before = f.dump();
    assert_eq!(
        f.store(&other, at(6)),
        DaiStoreOutcome::Resync {
            restore_generation: f.generation()
        }
    );
    assert!(
        f.rows(super::super::DAI_SLOT_SENDS).is_empty(),
        "{:?}",
        f.rows(super::super::DAI_SLOT_SENDS)
    );
    assert!(
        f.rows(super::super::DAI_SEND_PARTS).is_empty(),
        "{:?}",
        f.rows(super::super::DAI_SEND_PARTS)
    );
    assert_ne!(f.dump(), before);
    assert_eq!(f.row(A, Kind::DnsName).unwrap().cursor, at(0));

    // A different part count.
    f.store(&part(&f, 2, 2), at(6));
    let mut other = part(&f, 2, 0);
    other.part_count = 4;
    assert!(matches!(
        f.store(&other, at(6)),
        DaiStoreOutcome::Resync { .. }
    ));
    assert!(
        f.rows(super::super::DAI_SEND_PARTS).is_empty(),
        "{:?}",
        f.rows(super::super::DAI_SEND_PARTS)
    );

    // Each piece of metadata.
    for change in [
        (|b: &mut DaiObservationBatch| b.late_slots = vec![late(Kind::DnsName, at(-5), 0)])
            as fn(&mut DaiObservationBatch),
        |b| b.reextract_mark = Some(1),
        |b| b.lost_before = Some(at(-1)),
        |b| b.counted_from = at(1),
        |b| b.left_out = 1,
        |b| b.left_out_one_device = 1,
    ] {
        f.store(&part(&f, 3, 2), at(6));
        let mut other = part(&f, 3, 1);
        change(&mut other);
        assert!(matches!(
            f.store(&other, at(6)),
            DaiStoreOutcome::Resync { .. }
        ));
        assert!(
            f.rows(super::super::DAI_SLOT_SENDS).is_empty(),
            "{:?}",
            f.rows(super::super::DAI_SLOT_SENDS)
        );
    }
}

#[test]
fn a_repeated_finishing_part_applies_once() {
    let f = setup();
    f.cursors(&[A], at(0));
    let mut batch = f.batch(
        A,
        Kind::DnsName,
        at(10),
        vec![dns("x", at(11), at(12), 1), dns("y", at(0), at(0), 1)],
    );
    batch.late_slots = vec![late(Kind::DnsName, at(0), MINUTE)];
    batch.lost_before = Some(at(7));
    let marks = f.stored(&batch, at(16));
    let before = f.dump();
    assert_eq!(f.stored(&batch, at(17)), marks);
    assert_eq!(f.dump(), before);
    assert_eq!(
        f.counter(CUSTOMER, DaiCounterKind::FilteredAtReceipt, at(16)),
        1
    );
    assert_eq!(
        f.counter(CUSTOMER, DaiCounterKind::SkippedByCatchup, at(16)),
        2
    );
}

#[test]
fn staged_parts_never_reach_the_observation_tables() {
    let f = setup();
    f.cursors(&[A], at(0));
    let mut unfinished = f.batch(
        A,
        Kind::DnsName,
        at(0),
        vec![dns("staged", at(1), at(1), 1)],
    );
    unfinished.part_count = 2;
    assert!(matches!(
        f.store(&unfinished, at(6)),
        DaiStoreOutcome::Staged { .. }
    ));
    f.stored(
        &f.batch(
            A,
            Kind::DnsName,
            at(0),
            vec![dns("finished", at(1), at(1), 1)],
        ),
        at(6),
    );
    let names: Vec<DaiObservationBody> = f
        .observations()
        .into_iter()
        .map(|(_, _, _, row)| row.body)
        .collect();
    assert_eq!(names, [dns("finished", 0, 0, 0).body]);
    assert_eq!(f.pending().len(), 1);
    assert_eq!(f.rows(super::super::DAI_SEND_PARTS).len(), 1);
}

// ---- Upserts and pending ----

#[test]
fn counts_grow_and_times_widen_only() {
    let f = setup();
    f.cursors(&[A], at(0));
    let store = |observation| {
        f.stored(&f.batch(A, Kind::DnsName, at(0), vec![observation]), at(6));
        let rows = f.observations();
        assert_eq!(rows.len(), 1);
        rows.into_iter().next().unwrap().3
    };
    assert_eq!(store(dns("x", at(1), at(2), 10)).count, 10);
    assert_eq!(store(dns("x", at(1), at(2), 11)).count, 11);
    let row = store(dns("x", at(1), at(2), 10));
    assert_eq!(row.count, 11);
    let row = store(dns("x", at(0), at(3), 1));
    assert_eq!(
        (row.first_seen, row.last_seen, row.count),
        (at(0), at(3), 11)
    );
    let row = store(dns("x", at(2), at(2), 1));
    assert_eq!((row.first_seen, row.last_seen), (at(0), at(3)));
    assert_eq!(row.customer_id, CUSTOMER);
}

#[test]
fn only_a_changed_observation_is_enqueued() {
    let f = setup();
    f.cursors(&[A], at(0));
    let store = |kind, observation| {
        f.stored(&f.batch(A, kind, at(0), vec![observation]), at(6));
    };
    store(Kind::DnsName, dns("x", at(1), at(2), 1));
    let pending = f.pending();
    assert_eq!(pending.len(), 1);
    assert_eq!(
        (pending[0].3.first_seen, pending[0].3.last_seen),
        (at(1), at(2))
    );
    assert_eq!(f.earliest(A, Kind::DnsName), Some(at(0)));
    f.clear_pending();

    // The same observation, and a count-only change.
    store(Kind::DnsName, dns("x", at(1), at(2), 1));
    store(Kind::DnsName, dns("x", at(1), at(2), 5));
    assert!(f.pending().is_empty(), "{:?}", f.pending());
    assert_eq!(f.earliest(A, Kind::DnsName), None);
    // A widened time.
    store(Kind::DnsName, dns("x", at(1), at(3), 1));
    let pending = f.pending();
    assert_eq!(pending.len(), 1);
    assert_eq!(
        (pending[0].3.first_seen, pending[0].3.last_seen),
        (at(1), at(3))
    );
    f.clear_pending();

    // A filled DHCP value, kept in one row.
    store(Kind::DhcpLease, lease(at(1), None));
    f.clear_pending();
    store(Kind::DhcpLease, lease(at(1), Some("host")));
    let pending = f.pending();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].3.body, lease_body(at(1), Some("host")));
    f.clear_pending();
    store(Kind::DhcpLease, lease(at(1), Some("other")));
    store(Kind::DhcpLease, lease(at(1), None));
    assert!(f.pending().is_empty(), "{:?}", f.pending());
    let leases: Vec<ObservationRow> = f
        .observations()
        .into_iter()
        .filter(|(_, kind, _, _)| *kind == Kind::DhcpLease)
        .map(|(_, _, _, row)| row)
        .collect();
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0].body, lease_body(at(1), Some("host")));
}

#[test]
fn the_service_external_client_is_merged_with_or() {
    let f = setup();
    f.cursors(&[A], at(0));
    let service = |external_client| DaiObservation {
        first_seen: at(1),
        last_seen: at(1),
        count: 1,
        body: DaiObservationBody::Service {
            server_ip: ip("10.0.0.3"),
            port: 22,
            proto: 6,
            external_client,
        },
        channel: None,
    };
    for external in [false, true, false] {
        f.stored(
            &f.batch(A, Kind::Service, at(0), vec![service(external)]),
            at(6),
        );
    }
    let rows = f.observations();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].3.body, service(true).body);
}

#[test]
fn the_earliest_pending_slot_follows_the_pending_rows() {
    let f = setup();
    f.cursors(&[A], at(0));
    for (slot, name) in [(at(10), "a"), (at(0), "b"), (at(5), "c")] {
        f.stored(
            &f.batch(A, Kind::DnsName, slot, vec![dns(name, slot, slot, 1)]),
            at(16),
        );
    }
    assert_eq!(f.earliest(A, Kind::DnsName), Some(at(0)));
    assert_eq!(f.earliest(A, Kind::Ntlm), None);
}

#[test]
fn ip_activity_is_stored_and_widens_the_address_activity() {
    let f = setup();
    f.cursors(&[A], at(0));
    f.stored(
        &f.batch(
            A,
            Kind::IpActivity,
            at(0),
            vec![activity("10.0.0.9", at(1), at(2))],
        ),
        at(6),
    );
    f.stored(
        &f.batch(
            A,
            Kind::IpActivity,
            at(5),
            vec![activity("10.0.0.9", at(6), at(7))],
        ),
        at(11),
    );
    assert_eq!(f.observations().len(), 2);
    assert!(f.pending().is_empty(), "{:?}", f.pending());
    assert_eq!(f.earliest(A, Kind::IpActivity), None);
    let rows = f.rows(super::super::DAI_IP_ACTIVITY);
    assert_eq!(rows.len(), 1);
    let activity: ActivityRow = super::super::deserialize(&rows[0].1).unwrap();
    assert_eq!(
        activity,
        ActivityRow {
            first_seen: at(1),
            last_seen: at(7)
        }
    );
    let default = f
        .store
        .dai_sensor_site(CUSTOMER, A, at(0))
        .unwrap()
        .unwrap();
    assert!(
        rows[0]
            .0
            .starts_with(&KeyWriter::default().u32(CUSTOMER).str(&default).finish())
    );
}

#[test]
fn filtered_observations_are_counted_and_not_stored() {
    let f = setup();
    f.cursors(&[A], at(0));
    let observations = vec![
        dns("kept", at(1), at(1), 1),
        dns(&"x".repeat(512), at(1), at(1), 1),
        lease(at(1), None),
        dns("early", at(0) - 1, at(1), 1),
        dns("late", at(1), at(5), 1),
        dns(&"x".repeat(513), at(1), at(1), 1),
    ];
    f.stored(&f.batch(A, Kind::DnsName, at(0), observations), at(6));
    assert_eq!(f.observations().len(), 2);
    assert_eq!(
        f.counter(CUSTOMER, DaiCounterKind::FilteredAtReceipt, at(6)),
        4
    );

    // A DHCP lease whose own time is outside the slot.
    let mut outside = lease(at(1), None);
    outside.body = lease_body(at(6), None);
    f.stored(&f.batch(A, Kind::DhcpLease, at(0), vec![outside]), at(6));
    assert_eq!(
        f.counter(CUSTOMER, DaiCounterKind::FilteredAtReceipt, at(6)),
        5
    );
    // A Kerberos name over 512 bytes.
    let mut long = kerberos(at(1), at(1));
    if let DaiObservationBody::Kerberos { cname, .. } = &mut long.body {
        cname.push("n".repeat(513));
    }
    f.stored(&f.batch(A, Kind::Kerberos, at(0), vec![long]), at(6));
    assert_eq!(
        f.counter(CUSTOMER, DaiCounterKind::FilteredAtReceipt, at(6)),
        6
    );
    assert_eq!(f.observations().len(), 2);
    // Nothing stored, so no receipt of the kind.
    assert_eq!(f.receipt(A, Kind::Kerberos), None);
    assert_eq!(f.receipt(A, Kind::DnsName), Some((CUSTOMER, at(6))));
}

#[test]
fn an_old_slot_goes_to_the_summary_and_folding_keeps_pending() {
    let f = setup();
    f.cursors(&[A], at(0));
    let now = at(0) + 8 * DAY;
    let store = |observation| {
        f.stored(&f.batch(A, Kind::DnsName, at(0), vec![observation]), now);
    };
    store(dns("x", at(1), at(2), 1));
    assert!(f.observations().is_empty(), "{:?}", f.observations());
    let summaries = f.summaries();
    assert_eq!(summaries.len(), 1);
    assert_eq!(
        (summaries[0].first_seen, summaries[0].last_seen),
        (at(1), at(2))
    );
    assert_eq!(f.pending().len(), 1);
    f.clear_pending();
    store(dns("x", at(1), at(2), 3));
    assert!(f.pending().is_empty(), "{:?}", f.pending());
    store(dns("x", at(1), at(3), 1));
    let pending = f.pending();
    assert_eq!(
        (pending[0].3.first_seen, pending[0].3.last_seen),
        (at(1), at(3))
    );
    // The observation's own times widened by the pending row it overwrites.
    store(dns("x", at(0), at(1), 1));
    let pending = f.pending();
    assert_eq!(pending.len(), 1);
    assert_eq!(
        (pending[0].3.first_seen, pending[0].3.last_seen),
        (at(0), at(3))
    );
    assert_eq!(f.summaries()[0].first_seen, at(0));
    assert_eq!(f.earliest(A, Kind::DnsName), Some(at(0)));

    // Folding a recent slot later keeps its pending row.
    f.stored(
        &f.batch(A, Kind::DnsName, at(5), vec![dns("y", at(6), at(7), 1)]),
        at(11),
    );
    assert_eq!(f.observations().len(), 1);
    f.store
        .dai()
        .apply_whole_retention(at(5) + 8 * DAY)
        .unwrap();
    assert!(f.observations().is_empty(), "{:?}", f.observations());
    assert_eq!(f.summaries().len(), 2);
    assert_eq!(f.pending().len(), 2);
}

#[test]
fn an_old_slot_folds_the_per_slot_row_retention_has_not_folded_yet() {
    let f = setup();
    f.cursors(&[A], at(0));
    let now = at(0) + 8 * DAY;
    let store = |kind, observation, now| {
        f.stored(&f.batch(A, kind, at(0), vec![observation]), now);
    };

    // A filled hostname stored recently, then sent again without it once
    // the slot is old, before retention folded the per-slot row.
    store(Kind::DhcpLease, lease(at(1), Some("host")), at(6));
    store(Kind::DhcpLease, lease(at(1), None), now);
    assert!(f.observations().is_empty(), "{:?}", f.observations());
    let summaries = f.summaries();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].body, lease_body(at(1), Some("host")));
    let pending = f.pending();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].3.body, lease_body(at(1), Some("host")));
    f.clear_pending();
    store(Kind::DhcpLease, lease(at(1), None), now);
    assert!(f.pending().is_empty(), "{:?}", f.pending());

    // The pending row of a widened observation starts from the slot's own
    // times, not only the observation's.
    store(Kind::DnsName, dns("x", at(1), at(3), 1), at(6));
    f.clear_pending();
    store(Kind::DnsName, dns("x", at(2), at(4), 1), now);
    let pending = f.pending();
    assert_eq!(pending.len(), 1);
    assert_eq!(
        (pending[0].3.first_seen, pending[0].3.last_seen),
        (at(1), at(4))
    );
    assert_eq!(f.earliest(A, Kind::DnsName), Some(at(0)));

    // Retention then has nothing left to fold.
    let summaries = f.summaries();
    f.store.dai().apply_whole_retention(now).unwrap();
    assert_eq!(f.summaries(), summaries);
    assert_eq!(f.pending(), pending);
}

// ---- Cursors, marks, skips and gaps ----

#[test]
fn the_cursor_stops_at_the_last_contiguous_boundary() {
    let f = setup();
    f.cursors(&[A], at(0));
    f.stored(&f.batch(A, Kind::DnsName, at(5), Vec::new()), at(11));
    f.stored(&f.batch(A, Kind::DnsName, at(10), Vec::new()), at(16));
    let row = f.row(A, Kind::DnsName).unwrap();
    assert_eq!(row.cursor, at(0));
    assert_eq!(
        row.confirmed.into_iter().collect::<Vec<_>>(),
        [(at(10), at(5)), (at(15), at(10))]
    );
    // An empty batch advances the cursor.
    f.stored(&f.batch(A, Kind::DnsName, at(0), Vec::new()), at(16));
    let row = f.row(A, Kind::DnsName).unwrap();
    assert_eq!(row.cursor, at(15));
    assert!(row.confirmed.is_empty(), "{:?}", row.confirmed);
}

#[test]
fn an_overflowing_confirmed_list_marks_the_gap_for_re_extraction() {
    const SLOTS: i64 = 2_017;
    let f = setup();
    f.cursors(&[A], at(0));
    let mut template = f.batch(A, Kind::DnsName, at(0), Vec::new());
    for i in 1..=SLOTS {
        template.slot_start = at(5 * i);
        template.counted_from = at(5 * i);
        template.send_id = u64::try_from(i).unwrap();
        f.stored(&template, at(5 * i + 6));
    }
    let row = f.row(A, Kind::DnsName).unwrap();
    assert_eq!(row.cursor, at(0));
    assert_eq!(row.confirmed.len(), 2_016);
    assert_eq!(row.confirmed.keys().next(), Some(&at(15)));
    let marks: Vec<(i64, u64)> = row.marks.into_iter().collect();
    assert_eq!(marks, [(at(0), 0), (at(5), 1)]);
    let entries = f.cursors(&[A], at(5 * SLOTS + 6)).entries;
    let entry = entries.iter().find(|e| e.kind == Kind::DnsName).unwrap();
    assert_eq!(entry.reextract.len(), 2);

    // Re-extracting them makes the cursor continue.
    let now = at(5 * SLOTS + 10);
    for (slot, mark) in marks {
        let mut batch = f.batch(A, Kind::DnsName, slot, Vec::new());
        batch.reextract_mark = Some(mark);
        f.stored(&batch, now);
    }
    let row = f.row(A, Kind::DnsName).unwrap();
    assert_eq!(row.cursor, at(5 * SLOTS + 5));
    assert!(row.confirmed.is_empty(), "{:?}", row.confirmed);
    assert!(row.marks.is_empty(), "{:?}", row.marks);
}

#[test]
fn late_slots_get_new_marks() {
    let f = setup();
    f.cursors(&[A], at(-30));
    let mut batch = f.batch(A, Kind::DnsName, at(0), Vec::new());
    batch.late_slots = vec![
        late(Kind::DnsName, at(-10), 5 * MINUTE),
        late(Kind::Kerberos, at(-10), 2 * MINUTE),
        late(Kind::DnsName, at(-10), 7 * MINUTE),
        late(Kind::DnsName, at(-5), -3),
    ];
    let marks = f.stored(&batch, at(6));
    let mark = |kind, slot_start, mark| DaiReextractMark {
        kind,
        slot_start,
        mark,
    };
    assert_eq!(
        marks,
        [
            mark(Kind::DnsName, at(-10), 0),
            mark(Kind::Kerberos, at(-10), 1),
            mark(Kind::DnsName, at(-5), 2),
        ]
    );
    let today = date_of(at(6)).unwrap();
    let dns_row = f.row(A, Kind::DnsName).unwrap();
    assert_eq!(
        dns_row.marks.into_iter().collect::<Vec<_>>(),
        [(at(-10), 0), (at(-5), 2)]
    );
    assert_eq!(dns_row.delays.get(&today), Some(&(7 * MINUTE)));
    let kerberos_row = f.row(A, Kind::Kerberos).unwrap();
    assert_eq!(kerberos_row.delays.get(&today), Some(&(2 * MINUTE)));
    let entries = f.cursors(&[A], at(7)).entries;
    let dns_entry = entries.iter().find(|e| e.kind == Kind::DnsName).unwrap();
    assert_eq!(
        dns_entry.reextract,
        [
            mark(Kind::DnsName, at(-10), 0),
            mark(Kind::DnsName, at(-5), 2)
        ]
    );

    // A newer mark replaces the old one; numbers are not reused.
    let mut batch = f.batch(A, Kind::DnsName, at(5), Vec::new());
    batch.late_slots = vec![late(Kind::DnsName, at(-10), 0)];
    assert_eq!(f.stored(&batch, at(11)), [mark(Kind::DnsName, at(-10), 3)]);
}

#[test]
fn an_older_mark_does_not_clear_a_newer_one() {
    let f = setup();
    f.cursors(&[A], at(-30));
    let mut batch = f.batch(A, Kind::DnsName, at(0), Vec::new());
    batch.late_slots = vec![late(Kind::DnsName, at(-10), 0)];
    let [first] = f.stored(&batch, at(6)).try_into().unwrap();

    // Two senders read the mark; one finishes.
    let mut one = f.batch(A, Kind::DnsName, at(-10), Vec::new());
    one.reextract_mark = Some(first.mark);
    let mut two = one.clone();
    two.send_id = one.send_id.wrapping_add(1);
    f.stored(&one, at(7));
    assert!(
        f.row(A, Kind::DnsName).unwrap().marks.is_empty(),
        "{:?}",
        f.row(A, Kind::DnsName).unwrap().marks
    );
    // A new late record is reported.
    let mut batch = f.batch(A, Kind::DnsName, at(5), Vec::new());
    batch.late_slots = vec![late(Kind::DnsName, at(-10), 0)];
    let [second] = f.stored(&batch, at(11)).try_into().unwrap();
    // The other's old result arrives.
    f.stored(&two, at(12));
    let marks = f.row(A, Kind::DnsName).unwrap().marks;
    assert_eq!(marks.get(&at(-10)), Some(&second.mark));

    // A late slot naming the batch slot keeps its new mark.
    let mut batch = f.batch(A, Kind::DnsName, at(-10), Vec::new());
    batch.reextract_mark = Some(second.mark);
    batch.late_slots = vec![late(Kind::DnsName, at(-10), 0)];
    let [third] = f.stored(&batch, at(13)).try_into().unwrap();
    let marks = f.row(A, Kind::DnsName).unwrap().marks;
    assert_eq!(marks.get(&at(-10)), Some(&third.mark));
}

#[test]
fn a_catch_up_skip_moves_the_cursor_and_counts_the_skipped_slots() {
    let f = setup();
    f.cursors(&[A], at(0));
    // A slot confirmed out of order inside the skipped range.
    f.stored(&f.batch(A, Kind::DnsName, at(10), Vec::new()), at(16));
    let mut batch = f.batch(A, Kind::DnsName, at(20), Vec::new());
    batch.lost_before = Some(at(17));
    f.stored(&batch, at(26));
    let row = f.row(A, Kind::DnsName).unwrap();
    assert_eq!(row.cursor, at(15));
    assert_eq!(row.read_floor, at(17));
    assert_eq!(row.confirmed.keys().copied().collect::<Vec<_>>(), [at(25)]);
    assert_eq!(
        f.gaps(A, Kind::DnsName),
        [(at(0), at(10)), (at(15), at(17))]
    );
    assert_eq!(
        f.counter(CUSTOMER, DaiCounterKind::SkippedByCatchup, at(26)),
        3
    );
}

#[test]
fn a_catch_up_skip_never_moves_the_read_floor_earlier() {
    let f = setup();
    f.cursors(&[A], at(2));
    let mut batch = f.batch(A, Kind::DnsName, at(5), Vec::new());
    batch.lost_before = Some(at(1));
    f.stored(&batch, at(11));
    let row = f.row(A, Kind::DnsName).unwrap();
    assert_eq!(row.read_floor, at(2));
    assert_eq!(f.gaps(A, Kind::DnsName), [(at(0), at(1))]);
    assert_eq!(
        f.counter(CUSTOMER, DaiCounterKind::SkippedByCatchup, at(11)),
        1
    );
}

#[test]
fn a_second_catch_up_skip_counts_each_slot_once() {
    let f = setup();
    f.cursors(&[A], at(0));
    let mut first = f.batch(A, Kind::DnsName, at(20), Vec::new());
    first.lost_before = Some(at(12));
    f.stored(&first, at(26));
    assert_eq!(f.gaps(A, Kind::DnsName), [(at(0), at(12))]);
    let row = f.row(A, Kind::DnsName).unwrap();
    assert_eq!(row.cursor, at(10));
    assert_eq!(
        f.counter(CUSTOMER, DaiCounterKind::SkippedByCatchup, at(26)),
        3
    );

    // The second skip starts in the slot the first one's gap reaches into,
    // and passes the slot the first send confirmed.
    let mut second = f.batch(A, Kind::DnsName, at(30), Vec::new());
    second.lost_before = Some(at(27));
    f.stored(&second, at(36));
    assert_eq!(
        f.gaps(A, Kind::DnsName),
        [(at(0), at(12)), (at(12), at(20)), (at(25), at(27))]
    );
    // Slots 0, 5 and 10 by the first skip, 15 and 25 by the second.
    assert_eq!(
        f.counter(CUSTOMER, DaiCounterKind::SkippedByCatchup, at(36)),
        5
    );
    let row = f.row(A, Kind::DnsName).unwrap();
    assert_eq!(row.cursor, at(25));
    assert_eq!(row.read_floor, at(27));
}

/// A write that races a catch-up skip on the gap starting at `at(0)`,
/// committed straight to the family of the gaps.
#[derive(Clone, Copy, Debug)]
enum GapRace {
    Delete,
    /// Moves the end to `at(11)`.
    Shorten,
}

/// Leaves (`A`, `DnsName`) as the first skip of
/// [`a_second_catch_up_skip_counts_each_slot_once`] does, and returns the
/// second send with the raw key of the gap starting at `at(0)`.
fn first_skip_done(f: &Fixture) -> (DaiObservationBatch, Box<[u8]>) {
    f.cursors(&[A], at(0));
    let mut first = f.batch(A, Kind::DnsName, at(20), Vec::new());
    first.lost_before = Some(at(12));
    f.stored(&first, at(26));
    assert_eq!(f.gaps(A, Kind::DnsName), [(at(0), at(12))]);
    assert_eq!(f.row(A, Kind::DnsName).unwrap().cursor, at(10));
    assert_eq!(
        f.counter(CUSTOMER, DaiCounterKind::SkippedByCatchup, at(26)),
        3
    );
    let [(key, _)] = f
        .rows(super::super::DAI_SENSOR_GAPS)
        .try_into()
        .expect("one gap row");
    let mut second = f.batch(A, Kind::DnsName, at(30), Vec::new());
    second.lost_before = Some(at(27));
    (second, key)
}

/// Returns a hook committing `race` on the gap row under `key`.
fn gap_race(race: GapRace, key: Box<[u8]>) -> TestHook {
    Box::new(move |db| {
        let cf = db
            .cf_handle(super::super::DAI_SENSOR_GAPS)
            .expect("the family of the gaps exists");
        match race {
            GapRace::Delete => db.delete_cf(cf, &key).unwrap(),
            GapRace::Shorten => db
                .put_cf(
                    cf,
                    &key,
                    super::super::serialize(&GapRow::everywhere(at(11))).unwrap(),
                )
                .unwrap(),
        }
    })
}

/// Asserts the state a second skip leaves after `race` changed the gap
/// starting at `at(0)` before the skip's decision.
fn assert_skipped_after(f: &Fixture, race: GapRace) {
    let (gaps, count) = match race {
        // Slots 10, 15 and 25 are new: the deleted gap no longer covers 10.
        GapRace::Delete => (vec![(at(10), at(20)), (at(25), at(27))], 6),
        // Slots 15 and 25 are new: the shortened gap still covers 10.
        GapRace::Shorten => (vec![(at(0), at(11)), (at(11), at(20)), (at(25), at(27))], 5),
    };
    assert_eq!(f.gaps(A, Kind::DnsName), gaps, "{race:?}");
    assert_eq!(
        f.counter(CUSTOMER, DaiCounterKind::SkippedByCatchup, at(36)),
        count,
        "{race:?}"
    );
    let row = f.row(A, Kind::DnsName).unwrap();
    assert_eq!(row.cursor, at(25), "{race:?}");
    assert_eq!(row.read_floor, at(27), "{race:?}");
}

/// Runs the second skip with `race` committed between the skip's scan of the
/// gaps and its reads of them.
fn race_after_gap_scan(race: GapRace) {
    let f = setup();
    let (second, key) = first_skip_done(&f);
    set_gaps_scanned_hook(gap_race(race, key));
    f.stored(&second, at(36));
    assert_skipped_after(&f, race);
}

/// Runs the second skip with `race` committed after the skip read the gaps,
/// right before the store commits. The retry no longer runs the hook.
///
/// The shrinking of gaps later in the same store also reads the gap for
/// update, so this race conflicts even without the skip's own tracked read;
/// it checks that the retry, not the first attempt, decides the result.
fn race_before_commit(race: GapRace) {
    let f = setup();
    let (second, key) = first_skip_done(&f);
    set_before_commit_hook(gap_race(race, key));
    f.stored(&second, at(36));
    assert_skipped_after(&f, race);
}

#[test]
fn a_catch_up_skip_ignores_a_gap_deleted_after_its_scan() {
    race_after_gap_scan(GapRace::Delete);
}

#[test]
fn a_catch_up_skip_uses_a_gap_changed_after_its_scan_as_it_reads_it() {
    race_after_gap_scan(GapRace::Shorten);
}

#[test]
fn a_catch_up_skip_racing_a_gap_deletion_is_retried() {
    race_before_commit(GapRace::Delete);
}

#[test]
fn a_catch_up_skip_racing_a_gap_change_is_retried() {
    race_before_commit(GapRace::Shorten);
}

#[test]
fn finishing_slots_shrinks_the_gaps_in_either_order() {
    for skip_first in [false, true] {
        let f = setup();
        f.cursors(&[A], at(0));
        let first = f.batch(A, Kind::DnsName, at(0), Vec::new());
        let mut second = f.batch(A, Kind::DnsName, at(5), Vec::new());
        second.counted_from = at(7);
        second.lost_before = Some(at(12));
        if skip_first {
            f.stored(&second, at(16));
            assert_eq!(f.gaps(A, Kind::DnsName), [(at(0), at(7)), (at(10), at(12))]);
            f.stored(&first, at(16));
        } else {
            f.stored(&first, at(16));
            f.stored(&second, at(16));
        }
        assert_eq!(
            f.gaps(A, Kind::DnsName),
            [(at(5), at(7)), (at(10), at(12))],
            "skip first: {skip_first}"
        );
        let expected = if skip_first { 3 } else { 2 };
        assert_eq!(
            f.counter(CUSTOMER, DaiCounterKind::SkippedByCatchup, at(16)),
            expected
        );
        let row = f.row(A, Kind::DnsName).unwrap();
        assert_eq!(row.cursor, at(10));
        assert_eq!(row.read_floor, at(12));
    }
}

#[test]
fn a_sensor_moved_to_another_site_stores_under_the_site_at_slot_start() {
    let f = setup();
    f.cursors(&[A], at(-10));
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let seoul = f
        .dai()
        .create_site(CUSTOMER, "Seoul", &[A.to_string()], &[], &at(2))
        .unwrap();
    f.stored(
        &f.batch(A, Kind::DnsName, at(0), vec![dns("old", at(1), at(1), 1)]),
        at(6),
    );
    f.stored(
        &f.batch(A, Kind::DnsName, at(5), vec![dns("new", at(6), at(6), 1)]),
        at(11),
    );
    let sites: Vec<(i64, String)> = f
        .observations()
        .into_iter()
        .map(|(_, _, slot, row)| (slot, row.site))
        .collect();
    assert_eq!(sites, [(at(0), default), (at(5), seoul)]);
}

// ---- Retention ----

#[test]
#[allow(clippy::too_many_lines)] // One scenario, checked step by step.
fn retention_removes_what_aged_out() {
    let f = setup();
    f.cursors(&[A], at(-30));
    let later = at(0) + 2 * DAY;
    // Pending observations at 12:00 (two kinds) and two days later.
    f.stored(
        &f.batch(A, Kind::DnsName, at(0), vec![dns("x", at(1), at(1), 1)]),
        at(6),
    );
    f.stored(
        &f.batch(A, Kind::Kerberos, at(0), vec![kerberos(at(1), at(1))]),
        at(6),
    );
    f.stored(
        &f.batch(A, Kind::DnsName, later, vec![dns("y", later, later, 1)]),
        later + 6 * MINUTE,
    );
    // Address activity at 12:00 and two days later.
    f.stored(
        &f.batch(
            A,
            Kind::IpActivity,
            at(0),
            vec![activity("10.0.0.1", at(1), at(1))],
        ),
        at(6),
    );
    f.stored(
        &f.batch(
            A,
            Kind::IpActivity,
            later,
            vec![activity("10.0.0.2", later, later)],
        ),
        later + 6 * MINUTE,
    );
    // A filtered observation, a mark at 11:35 and a gap ending at 12:00.
    let mut batch = f.batch(
        A,
        Kind::Ntlm,
        at(5),
        vec![dns("wrong kind", at(6), at(6), 1)],
    );
    batch.late_slots = vec![late(Kind::Ntlm, at(-25), 0)];
    batch.lost_before = Some(at(0));
    f.stored(&batch, at(11));
    // A recent mark, and a gap ending two days later.
    let mut batch = f.batch(A, Kind::Ntlm, later, Vec::new());
    batch.late_slots = vec![late(Kind::Ntlm, later - 5 * MINUTE, 0)];
    batch.lost_before = Some(later);
    f.stored(&batch, later + 6 * MINUTE);
    // An unfinished send at 12:00.
    let mut unfinished = f.batch(A, Kind::Service, at(0), Vec::new());
    unfinished.part_count = 2;
    f.store(&unfinished, at(6));
    assert_eq!(f.gaps(A, Kind::Ntlm).len(), 3);
    let sends = f.rows(super::super::DAI_SLOT_SENDS).len();

    // 31 days on.
    let now = at(0) + 31 * DAY;
    f.store.dai().apply_whole_retention(now).unwrap();
    assert!(f.observations().is_empty(), "{:?}", f.observations());
    assert_eq!(f.summaries().len(), 5);
    let pending: Vec<(i64, Kind)> = f
        .pending()
        .into_iter()
        .map(|(_, slot, kind, _)| (slot, kind))
        .collect();
    assert_eq!(pending, [(later, Kind::DnsName)]);
    assert_eq!(f.earliest(A, Kind::DnsName), Some(later));
    assert_eq!(f.earliest(A, Kind::Kerberos), None);
    assert_eq!(f.counter(CUSTOMER, DaiCounterKind::NotApplied, now), 2);
    assert!(sends > 0);
    assert!(
        f.rows(super::super::DAI_SLOT_SENDS).is_empty(),
        "{:?}",
        f.rows(super::super::DAI_SLOT_SENDS)
    );
    assert!(
        f.rows(super::super::DAI_SEND_PARTS).is_empty(),
        "{:?}",
        f.rows(super::super::DAI_SEND_PARTS)
    );
    let marks: Vec<i64> = f.row(A, Kind::Ntlm).unwrap().marks.into_keys().collect();
    assert_eq!(marks, [later - 5 * MINUTE]);
    assert_eq!(
        f.counter(CUSTOMER, DaiCounterKind::FilteredAtReceipt, at(6)),
        0
    );
    assert_eq!(f.gaps(A, Kind::Ntlm).len(), 3);
    assert_eq!(f.rows(super::super::DAI_IP_ACTIVITY).len(), 2);

    // 181 days on.
    let now = at(0) + 181 * DAY;
    f.store.dai().apply_whole_retention(now).unwrap();
    let summaries: Vec<i64> = f.summaries().into_iter().map(|s| s.last_seen).collect();
    assert_eq!(summaries.len(), 2);
    assert!(summaries.iter().all(|last| *last >= later));
    let activity = f.rows(super::super::DAI_IP_ACTIVITY);
    assert_eq!(activity.len(), 1);
    assert!(activity[0].0.ends_with(&[10, 0, 0, 2]));
    assert_eq!(
        f.gaps(A, Kind::Ntlm)
            .iter()
            .map(|g| g.1)
            .collect::<Vec<_>>(),
        [later]
    );
    assert_eq!(
        f.counter(CUSTOMER, DaiCounterKind::NotApplied, at(0) + 31 * DAY),
        0
    );
}

#[test]
fn expiring_pending_rows_counts_for_their_own_customer_only() {
    let f = setup();
    f.cursors(&[C], at(0));
    f.stored(
        &f.batch(C, Kind::DnsName, at(0), vec![dns("x", at(1), at(1), 1)]),
        at(6),
    );
    // C's node moves to OTHER's customer.
    change_node(&f, "c", OTHER, at(7));
    let now = at(0) + 31 * DAY;
    f.store.dai().apply_whole_retention(now).unwrap();
    assert!(f.pending().is_empty(), "{:?}", f.pending());
    assert_eq!(f.counter(CUSTOMER, DaiCounterKind::NotApplied, now), 1);
    assert_eq!(f.counter(OTHER, DaiCounterKind::NotApplied, now), 0);
}

#[test]
fn expiring_pending_rows_conflicts_with_a_store_adding_an_earlier_one() {
    let f = setup();
    let now = at(0) + 40 * DAY;
    let expired = at(0);
    let recent = now - 2 * DAY;
    let added = now - 10 * DAY;
    f.cursors(&[A], at(-5));
    for slot in [expired, recent] {
        f.stored(
            &f.batch(A, Kind::DnsName, slot, vec![dns("x", slot, slot, 1)]),
            slot + 6 * MINUTE,
        );
    }
    assert_eq!(f.earliest(A, Kind::DnsName), Some(expired));

    // While retention recomputes the earliest pending slot from its scan, a
    // store of an older slot adds a pending row before the recent one.
    let batch = f.batch(A, Kind::DnsName, added, vec![dns("y", added, added, 1)]);
    set_pending_scanned_hook(Box::new(move |db| {
        let outcome = Dai::open(db).unwrap().store_observations(&batch, now);
        assert!(
            matches!(outcome, Ok(DaiStoreOutcome::Stored { .. })),
            "{outcome:?}"
        );
    }));
    f.store.dai().apply_whole_retention(now).unwrap();

    let slots: Vec<i64> = f.pending().iter().map(|(_, slot, _, _)| *slot).collect();
    assert_eq!(slots, [added, recent]);
    assert_eq!(f.earliest(A, Kind::DnsName), Some(added));
    assert_eq!(f.counter(CUSTOMER, DaiCounterKind::NotApplied, now), 1);
}

// ---- Customer deletion ----

/// Moves the node named `name` to `customer` at `time`.
fn change_node(f: &Fixture, name: &str, customer: u32, time: i64) {
    let mut nodes = f.store.node_map();
    nodes.set_clock(time);
    let node = nodes
        .iter(rocksdb::Direction::Forward, None)
        .map(Result::unwrap)
        .find(|node| node.name == name)
        .unwrap();
    let old = crate::NodeUpdate::from(node.clone());
    let mut new = crate::NodeUpdate::from(node.clone());
    if let Some(profile) = new.profile.as_mut() {
        profile.customer_id = customer;
    }
    nodes.update(node.id, &old, &new).unwrap();
}

/// Returns the rows of the sensor-keyed observation families whose key
/// starts with `sensor`.
fn sensor_rows(f: &Fixture, sensor: &str) -> Vec<RawRow> {
    [
        super::super::DAI_CURSORS,
        super::super::DAI_SLOT_SENDS,
        super::super::DAI_SEND_PARTS,
        super::super::DAI_SENSOR_KIND_RECEIPTS,
        super::super::DAI_EARLIEST_PENDING,
        super::super::DAI_OBSERVATIONS,
        super::super::DAI_OBSERVATION_SUMMARIES,
        super::super::DAI_PENDING,
    ]
    .iter()
    .flat_map(|family| f.rows(family))
    .filter(|(key, _)| key.starts_with(&sensor_key(sensor)))
    .collect()
}

#[test]
#[allow(clippy::too_many_lines)] // One scenario, checked step by step.
fn deleting_a_customer_removes_its_observation_rows_only() {
    let f = setup();
    f.set_enabled(OTHER, true, at(-60));
    f.cursors(&["all"], at(-30));
    let full = |sensor: &str, slot: i64| {
        let mut batch = f.batch(
            sensor,
            Kind::DnsName,
            slot,
            vec![dns("x", slot, slot, 1), lease(slot, None)],
        );
        batch.late_slots = vec![late(Kind::DnsName, at(-20), 0)];
        batch.lost_before = Some(at(-10));
        f.stored(&batch, slot + 6 * MINUTE);
        let mut unfinished = f.batch(sensor, Kind::Ntlm, slot, Vec::new());
        unfinished.part_count = 2;
        f.store(&unfinished, slot + 6 * MINUTE);
        f.stored(
            &f.batch(
                sensor,
                Kind::IpActivity,
                slot,
                vec![activity("10.0.0.1", slot, slot)],
            ),
            slot + 6 * MINUTE,
        );
        f.stored(
            &f.batch(
                sensor,
                Kind::DnsName,
                at(0) - 8 * DAY,
                vec![dns("old", at(0) - 8 * DAY, at(0) - 8 * DAY, 1)],
            ),
            slot + 6 * MINUTE,
        );
    };
    for sensor in [A, C, D, GONE] {
        full(sensor, at(0));
    }
    // C moves to OTHER's node; GONE's node is removed.
    change_node(&f, "c", OTHER, at(5));
    let gone = f
        .store
        .node_map()
        .iter(rocksdb::Direction::Forward, None)
        .map(Result::unwrap)
        .find(|node| node.name == "g")
        .unwrap();
    f.store.node_map().remove(gone.id).unwrap();
    // C stores for OTHER too.
    f.stored(
        &f.batch(
            C,
            Kind::DnsName,
            at(5),
            vec![dns("for other", at(6), at(6), 1)],
        ),
        at(11),
    );

    let d_rows = sensor_rows(&f, D);
    let c_rows = sensor_rows(&f, C);
    assert!(!sensor_rows(&f, A).is_empty(), "{:?}", sensor_rows(&f, A));
    assert!(
        !sensor_rows(&f, GONE).is_empty(),
        "{:?}",
        sensor_rows(&f, GONE)
    );
    let other_customer_rows = |family: &str| -> Vec<RawRow> {
        f.rows(family)
            .into_iter()
            .filter(|(key, _)| key.starts_with(&customer_key(OTHER)))
            .collect()
    };
    let other_counters = other_customer_rows(super::super::DAI_COUNTERS);
    let other_activity = other_customer_rows(super::super::DAI_IP_ACTIVITY);
    assert!(!other_counters.is_empty(), "{other_counters:?}");
    assert!(!other_activity.is_empty(), "{other_activity:?}");
    let meta = f.rows(super::super::DAI_META);

    let names = vec![GONE.to_string(), C.to_string()];
    f.store.delete_dai_customer(CUSTOMER, &names).unwrap();
    for sensor in [A, B, GONE] {
        assert!(sensor_rows(&f, sensor).is_empty(), "{sensor}");
    }
    assert_eq!(sensor_rows(&f, D), d_rows);
    // C keeps every row but its observations, summaries, pending ones and
    // receipts naming CUSTOMER, and the earliest slot of the pending ones.
    let c_after = sensor_rows(&f, C);
    let removed = c_rows.iter().filter(|row| !c_after.contains(row)).count();
    // Two observations, a summary, two pending rows and the receipt of the kind
    // OTHER has not received, and the earliest slot of the pending rows, which is
    // now another.
    assert_eq!(removed, 7);
    assert_eq!(c_after.len(), c_rows.len() - 6);
    assert_eq!(f.receipt(C, Kind::IpActivity), None);
    assert_eq!(f.receipt(C, Kind::DnsName), Some((OTHER, at(11))));
    assert_eq!(f.earliest(C, Kind::DnsName), Some(at(5)));
    let of_c: Vec<u32> = f
        .observations()
        .iter()
        .filter(|(sensor, ..)| sensor == C)
        .map(|(_, _, _, row)| row.customer_id)
        .chain(
            f.pending()
                .iter()
                .filter(|(sensor, ..)| sensor == C)
                .map(|(_, _, _, row)| row.customer_id),
        )
        .collect();
    assert_eq!(of_c, [OTHER, OTHER]);
    assert!(f.summaries().iter().all(|row| row.customer_id == OTHER));
    for family in [super::super::DAI_COUNTERS, super::super::DAI_IP_ACTIVITY] {
        assert!(
            f.rows(family)
                .iter()
                .all(|(key, _)| !key.starts_with(&customer_key(CUSTOMER))),
            "{family}"
        );
    }
    assert_eq!(
        other_customer_rows(super::super::DAI_COUNTERS),
        other_counters
    );
    assert_eq!(
        other_customer_rows(super::super::DAI_IP_ACTIVITY),
        other_activity
    );
    assert_eq!(f.rows(super::super::DAI_META), meta);

    let after = f.dump();
    f.store.delete_dai_customer(CUSTOMER, &names).unwrap();
    assert_eq!(f.dump(), after);
}

// ---- Keys ----

#[test]
fn an_interrupted_deletion_keeps_the_earliest_pending_slots() {
    let f = setup();
    f.cursors(&[A], at(0));
    for (kind, slot, observation) in [
        (Kind::DnsName, at(5), dns("x", at(5), at(5), 1)),
        (Kind::DnsName, at(0), dns("y", at(0), at(0), 1)),
        (Kind::DhcpLease, at(10), lease(at(10), None)),
    ] {
        f.stored(&f.batch(A, kind, slot, vec![observation]), at(16));
    }

    // The deletion stops while it deletes the pending rows.
    set_pending_scanned_hook(Box::new(|_| panic!("deletion interrupted")));
    let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        f.store.delete_dai_customer(CUSTOMER, &[A.to_string()])
    }));
    assert!(interrupted.is_err());
    let slots: Vec<(Kind, i64)> = f
        .pending()
        .iter()
        .map(|(_, slot, kind, _)| (*kind, *slot))
        .collect();
    assert_eq!(
        slots,
        [
            (Kind::DnsName, at(0)),
            (Kind::DnsName, at(5)),
            (Kind::DhcpLease, at(10))
        ]
    );
    assert_eq!(f.earliest(A, Kind::DnsName), Some(at(0)));
    assert_eq!(f.earliest(A, Kind::DhcpLease), Some(at(10)));

    f.store
        .delete_dai_customer(CUSTOMER, &[A.to_string()])
        .unwrap();
    assert!(sensor_rows(&f, A).is_empty(), "{:?}", sensor_rows(&f, A));
}

#[test]
fn observation_keys_read_back_and_order_by_their_components() {
    let hash = [7; 16];
    // No channel, an untagged one and a tagged one are three.
    let channels = [
        None,
        channel("p", None),
        channel("p", Some(0)),
        channel("p", Some(300)),
        channel("p\0", None),
        channel("", None),
    ];
    let mut keys = BTreeSet::new();
    for channel in &channels {
        let key = pending_key("s", at(0), Kind::IpActivity, &hash, channel.as_ref());
        assert_eq!(
            decode_pending_key(&key).unwrap(),
            (
                "s".to_string(),
                at(0),
                Kind::IpActivity,
                hash,
                channel.clone()
            )
        );
        assert!(key.starts_with(&sensor_key("s")));
        assert!(keys.insert(key));
        let key = observation_key("s", Kind::IpActivity, at(0), &hash, channel.as_ref());
        assert_eq!(
            decode_observation_key(&key).unwrap(),
            (
                "s".to_string(),
                Kind::IpActivity,
                at(0),
                hash,
                channel.clone()
            )
        );
        assert!(keys.insert(key));
        assert!(keys.insert(summary_key("s", Kind::IpActivity, &hash, channel.as_ref())));
    }
    assert_eq!(keys.len(), 3 * channels.len());
    assert!(
        summary_key("s", Kind::DhcpLease, &[0xFF; 16], None)
            < summary_key("s", Kind::DhcpServer, &[0; 16], None)
    );
    assert!(pair_key("s", Kind::DnsName) < pair_key("s", Kind::IpActivity));
    let counter = super::observation::counter_key(1, 4, -1);
    assert_eq!(
        super::observation::decode_counter_key(&counter).unwrap(),
        (1, 4, -1, super::observation::CounterSubject::Customer)
    );
    assert!(super::observation::counter_key(1, 4, -1) < super::observation::counter_key(1, 4, 0));
    for kind in KINDS {
        assert_eq!(kind_from_number(kind_number(kind)), Some(kind));
    }
    assert_eq!(kind_from_number(2), Some(Kind::DhcpFingerprint));
    assert_eq!(kind_from_number(9), None);
}

#[cfg(test)]
mod channel_tests;
mod cut_slot_tests;
#[cfg(test)]
mod host_tests;
mod kind_tests;
mod move_tests;
mod sent_tests;

#[test]
#[allow(clippy::too_many_lines)] // Cover both kinds of backup and every interruption with the same assertions.
fn confirmation_release_keeps_backup_pending_and_deletes_received_and_merged_rows() {
    let failures = [
        None,
        Some("plan"),
        Some("policy snapshot"),
        Some("events"),
        Some("marks"),
        Some("policies"),
        Some("documents"),
        Some("receipts"),
        Some("pending"),
    ];
    for (backup_in_mode, failure) in [false, true]
        .into_iter()
        .flat_map(|mode| failures.map(|failure| (mode, failure)))
    {
        let mut f = setup();
        f.cursors(&[A, B], at(0));
        let timestamp = |n| jiff::Timestamp::from_nanosecond(i128::from(at(n))).unwrap();
        if backup_in_mode {
            f.store.record_restore(timestamp(0), timestamp(-5)).unwrap();
        }
        for sensor in [A, B] {
            let batch = f.batch(
                sensor,
                Kind::DnsName,
                at(0),
                vec![
                    dns("backup", at(1), at(4), 1),
                    dns("backup-before", at(1), at(2), 1),
                    dns("merged", at(1), at(4), 1),
                ],
            );
            f.stored(&batch, at(6));
        }
        f.store.backup(true, 1).unwrap();
        f.store.restore_from_backup(1).unwrap();
        f.store.record_restore(timestamp(6), timestamp(0)).unwrap();
        for sensor in [A, B] {
            let batch = f.batch(
                sensor,
                Kind::DnsName,
                at(0),
                vec![
                    dns("merged", at(1), at(4), 2),
                    dns("before", at(1), at(2), 1),
                    dns("boundary", at(1), at(3), 1),
                    dns("after", at(3), at(4), 1),
                ],
            );
            f.stored(&batch, at(7));
        }
        for confirmation in f.store.sensor_confirmations().unwrap() {
            f.store
                .answer_sensor(
                    &confirmation.sensor,
                    if confirmation.sensor == A {
                        crate::SensorAnswer::Moved(Some(at(3)))
                    } else {
                        crate::SensorAnswer::Correct
                    },
                )
                .unwrap();
        }
        if let Some(step) = failure {
            super::super::confirmation_release::fail_at(step);
            assert!(f.store.release_confirmation_mode().is_err(), "{step}");
            f = f.reopen_for_release();
            assert!(f.store.restore_record().unwrap().unwrap().confirmation_mode);
            assert!(
                f.store
                    .answer_sensor(A, crate::SensorAnswer::Correct)
                    .is_err()
            );
        }
        f.store.release_confirmation_mode().unwrap();
        let pending = f.pending();
        let names = |sensor| {
            pending
                .iter()
                .filter(|r| r.0 == sensor)
                .map(|r| match &r.3.body {
                    DaiObservationBody::DnsName { name, .. } => name.as_str(),
                    _ => panic!("unexpected pending body"),
                })
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(
            names(A),
            ["backup", "backup-before", "before"].into_iter().collect()
        );
        assert_eq!(
            names(B),
            [
                "after",
                "backup",
                "backup-before",
                "before",
                "boundary",
                "merged"
            ]
            .into_iter()
            .collect()
        );
        assert_eq!(f.earliest(A, Kind::DnsName), Some(at(0)));
    }
}

#[test]
fn a_pending_receipt_committed_during_release_is_not_missed() {
    let f = setup();
    f.cursors(&[A], at(0));
    let timestamp = |n| jiff::Timestamp::from_nanosecond(i128::from(at(n))).unwrap();
    f.store.record_restore(timestamp(6), timestamp(0)).unwrap();
    for confirmation in f.store.sensor_confirmations().unwrap() {
        f.store
            .answer_sensor(
                &confirmation.sensor,
                if confirmation.sensor == A {
                    crate::SensorAnswer::Moved(Some(at(3)))
                } else {
                    crate::SensorAnswer::Correct
                },
            )
            .unwrap();
    }
    let batch = f.batch(
        A,
        Kind::DnsName,
        at(0),
        vec![dns("during", at(3), at(4), 1)],
    );
    super::super::confirmation_release::begin(f.store.states.db()).unwrap();
    let dai = f.dai();
    dai.write(|tx| {
        Dai::put_row(
            tx,
            &dai.resolver_points,
            &super::device::resolver_point_key(A),
            &Some(at(0)),
        )
    })
    .unwrap();
    // The first commit resumes the persisted plan. The second has already
    // scanned receipts and cleaned the state, but has not made the mode off.
    super::super::txn::hook::before_next_commit(move |_| {
        super::super::txn::hook::before_next_commit(move |db| {
            let outcome = Dai::open(db)
                .unwrap()
                .store_observations(&batch, at(7))
                .unwrap();
            assert!(
                matches!(outcome, DaiStoreOutcome::Stored { .. }),
                "{outcome:?}"
            );
        });
    });
    f.store.release_confirmation_mode().unwrap();
    super::super::txn::hook::assert_ran();
    assert_eq!(f.pending(), Vec::new());
    assert_eq!(f.earliest(A, Kind::DnsName), None);
    assert_eq!(
        dai.read(|tx| Dai::get_row::<Option<i64>>(
            tx,
            &dai.resolver_points,
            &super::device::resolver_point_key(A)
        ))
        .unwrap(),
        Some(None)
    );
    assert!(!f.store.restore_record().unwrap().unwrap().confirmation_mode);
}

#[test]
fn release_keeps_pending_for_a_different_customer_and_advances_cursors() {
    let f = setup();
    f.cursors(&[A, B], at(0));
    let backup = f.batch(
        A,
        Kind::DnsName,
        at(10),
        vec![dns("backup", at(11), at(12), 1)],
    );
    f.stored(&backup, at(16));
    let timestamp = |n| jiff::Timestamp::from_nanosecond(i128::from(at(n))).unwrap();
    f.store.record_restore(timestamp(16), timestamp(0)).unwrap();
    for sensor in [A, B] {
        let batch = f.batch(
            sensor,
            Kind::DnsName,
            at(0),
            vec![dns("received", at(3), at(4), 1)],
        );
        f.stored(&batch, at(17));
    }
    let dai = f.dai();
    dai.write(|tx| {
        for (key, value) in f.rows(super::super::DAI_PENDING) {
            let (sensor, ..) = decode_pending_key(&key)?;
            if sensor == B {
                let mut row: SeenRow = super::super::deserialize(&value)?;
                row.customer_id = OTHER;
                Dai::put_row(tx, &dai.pending, &key, &row)?;
            }
        }
        dai.write_resolver_point(tx, A)?;
        dai.write_resolver_point(tx, B)?;
        Ok(())
    })
    .unwrap();
    for confirmation in f.store.sensor_confirmations().unwrap() {
        f.store
            .answer_sensor(
                &confirmation.sensor,
                if [A, B].contains(&confirmation.sensor.as_str()) {
                    crate::SensorAnswer::Moved(Some(at(3)))
                } else {
                    crate::SensorAnswer::Correct
                },
            )
            .unwrap();
    }
    f.store.release_confirmation_mode().unwrap();
    let rows = f.pending();
    assert_eq!(rows.len(), 2);
    assert_eq!(f.earliest(A, Kind::DnsName), Some(at(10)));
    assert_eq!(f.earliest(B, Kind::DnsName), Some(at(0)));
    for (sensor, expected) in [(A, at(10)), (B, at(0))] {
        assert_eq!(
            dai.read(|tx| Dai::get_row::<Option<i64>>(
                tx,
                &dai.resolver_points,
                &super::device::resolver_point_key(sensor)
            ))
            .unwrap(),
            Some(Some(expected))
        );
    }
    assert!(rows.iter().any(|r| r.0 == B && r.3.customer_id == OTHER));
}

fn confirmation_receipts(f: &Fixture) -> BTreeSet<Vec<u8>> {
    let prefix = b"confirmation pending receipt/";
    let map = Map::open(f.store.states.db(), super::super::META).unwrap();
    f.store
        .states
        .db()
        .iterator_cf(map.cf, rocksdb::IteratorMode::Start)
        .map(Result::unwrap)
        .filter_map(|(key, _)| key.strip_prefix(prefix).map(|key| key[8..].to_vec()))
        .collect()
}

fn restore_for_receipts(f: &Fixture, moved: bool) {
    let timestamp = jiff::Timestamp::from_nanosecond(i128::from(at(6))).unwrap();
    let backup = jiff::Timestamp::from_nanosecond(i128::from(at(0))).unwrap();
    f.store.record_restore(timestamp, backup).unwrap();
    for confirmation in f.store.sensor_confirmations().unwrap() {
        f.store
            .answer_sensor(
                &confirmation.sensor,
                if moved && confirmation.sensor == A {
                    crate::SensorAnswer::Moved(Some(at(3)))
                } else {
                    crate::SensorAnswer::Correct
                },
            )
            .unwrap();
    }
}

#[test]
fn confirmation_receipts_follow_pending_rows_including_unchanged_resends() {
    let f = setup();
    f.cursors(&[A], at(0));
    let batch = f.batch(
        A,
        Kind::DnsName,
        at(0),
        vec![dns("applied", at(1), at(4), 1)],
    );
    f.stored(&batch, at(5));
    restore_for_receipts(&f, false);
    assert!(confirmation_receipts(&f).is_empty());
    // This resend changes nothing, but the backup's pending row is still there.
    f.stored(
        &f.batch(A, Kind::DnsName, at(0), batch.observations.clone()),
        at(7),
    );
    assert_eq!(confirmation_receipts(&f).len(), 1);
    f.store.apply_dai_slot(A, at(0), 100, at(8)).unwrap();
    assert_eq!(f.pending(), Vec::new());
    assert!(confirmation_receipts(&f).is_empty());
    f.stored(
        &f.batch(A, Kind::DnsName, at(0), batch.observations.clone()),
        at(9),
    );
    assert!(confirmation_receipts(&f).is_empty());
    let expired = f.batch(
        A,
        Kind::DnsName,
        at(0),
        vec![dns("expired", at(1), at(4), 1)],
    );
    f.stored(&expired, at(10));
    assert_eq!(confirmation_receipts(&f).len(), 1);
    let retention_time = at(10) + 31 * DAY;
    let mut run = crate::DaiRetentionRun::new(retention_time);
    while !f.store.apply_dai_retention_step(&mut run).unwrap() {}
    assert_eq!(f.pending(), Vec::new());
    assert!(confirmation_receipts(&f).is_empty());
    f.stored(
        &f.batch(A, Kind::DnsName, at(0), expired.observations),
        retention_time + MINUTE,
    );
    assert!(confirmation_receipts(&f).is_empty());
    f.stored(
        &f.batch(
            A,
            Kind::DnsName,
            at(0),
            vec![dns("pending", at(1), at(4), 1)],
        ),
        retention_time + 2 * MINUTE,
    );
    let expected: BTreeSet<_> = f
        .rows(super::super::DAI_PENDING)
        .into_iter()
        .map(|(k, _)| k.to_vec())
        .collect();
    assert_eq!(confirmation_receipts(&f), expected);
}

#[test]
fn release_finishes_with_continuous_observations_of_an_unmoved_sensor() {
    use std::sync::{
        Barrier,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    for _ in 0..20 {
        let f = setup();
        f.cursors(&[A, B], at(0));
        restore_for_receipts(&f, true);
        let barrier = Barrier::new(2);
        let done = AtomicBool::new(false);
        let stored = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            let writer = scope.spawn(|| {
                let batch = f.batch(B, Kind::DnsName, at(0), vec![dns("busy", at(3), at(4), 1)]);
                f.stored(&batch, at(7));
                stored.fetch_add(1, Ordering::Relaxed);
                barrier.wait();
                while !done.load(Ordering::Acquire) {
                    let batch = f.batch(B, Kind::DnsName, at(0), batch.observations.clone());
                    f.stored(&batch, at(7));
                    stored.fetch_add(1, Ordering::Relaxed);
                }
            });
            barrier.wait();
            let result = f.store.release_confirmation_mode();
            done.store(true, Ordering::Release);
            writer.join().unwrap();
            result.unwrap();
        });
        assert!(stored.load(Ordering::Relaxed) > 0);
        assert!(!f.store.restore_record().unwrap().unwrap().confirmation_mode);
        assert!(confirmation_receipts(&f).is_empty());
    }
}

#[test]
fn correct_receipts_are_cleaned_after_mode_off_in_restartable_batches() {
    const COUNT: u32 = 100_000;
    for moved in [false, true] {
        let mut f = setup();
        restore_for_receipts(&f, moved);
        let dai = f.dai();
        let row = SeenRow {
            customer_id: CUSTOMER,
            body: dns("bulk", at(1), at(4), 1).body,
            first_seen: at(1),
            last_seen: at(4),
        };
        dai.write(|tx| {
            for n in 0..COUNT {
                let mut hash = [0; 16];
                hash[..4].copy_from_slice(&n.to_be_bytes());
                let key = pending_key(B, at(0), Kind::DnsName, &hash, None);
                Dai::put_row(tx, &dai.pending, &key, &row)?;
                super::super::confirmation_release::received_pending(
                    f.store.states.db(),
                    tx,
                    B,
                    &key,
                )?;
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(
            confirmation_receipts(&f).len(),
            usize::try_from(COUNT).unwrap()
        );
        super::super::confirmation_release::fail_at("mode off");
        assert!(f.store.release_confirmation_mode().is_err());
        assert!(!f.store.restore_record().unwrap().unwrap().confirmation_mode);
        // The transaction that turned off the mode touched none of these receipts.
        assert_eq!(
            confirmation_receipts(&f).len(),
            usize::try_from(COUNT).unwrap()
        );
        super::super::confirmation_release::fail_at("receipt batch");
        assert!(f.store.release_confirmation_mode().is_err());
        assert_eq!(
            confirmation_receipts(&f).len(),
            usize::try_from(COUNT - 500).unwrap()
        );
        assert!(!f.store.restore_record().unwrap().unwrap().confirmation_mode);
        f = f.reopen_for_release();
        assert!(confirmation_receipts(&f).is_empty());
        assert_eq!(f.pending().len(), usize::try_from(COUNT).unwrap());
    }
}

#[test]
fn startup_removes_old_restore_receipts_and_keeps_the_new_restore_receipts() {
    for reopen in [false, true] {
        let mut f = setup();
        f.cursors(&[A], at(0));
        restore_for_receipts(&f, false);
        f.stored(
            &f.batch(A, Kind::DnsName, at(0), vec![dns("old", at(3), at(4), 1)]),
            at(7),
        );
        assert_eq!(confirmation_receipts(&f).len(), 1);
        restore_for_receipts(&f, true);
        f.stored(
            &f.batch(A, Kind::DnsName, at(0), vec![dns("new", at(3), at(4), 1)]),
            at(8),
        );
        assert_eq!(confirmation_receipts(&f).len(), 2);
        if reopen {
            f = f.reopen_for_release();
            assert_eq!(confirmation_receipts(&f).len(), 1);
        }
        assert!(f.store.restore_record().unwrap().unwrap().confirmation_mode);
        f.store.release_confirmation_mode().unwrap();
        let pending = f.pending();
        assert_eq!(pending.len(), 1);
        assert!(
            matches!(&pending[0].3.body, DaiObservationBody::DnsName { name, .. } if name == "old")
        );
        assert!(confirmation_receipts(&f).is_empty());
    }
}

#[test]
fn an_unmoved_receipt_committed_after_the_scan_does_not_restart_release() {
    use std::{cell::Cell, rc::Rc};

    use super::super::{HookPoint, set_hook, txn};

    let f = setup();
    f.cursors(&[A, B], at(0));
    restore_for_receipts(&f, true);
    let batch = f.batch(
        B,
        Kind::DnsName,
        at(0),
        vec![dns("during", at(3), at(4), 1)],
    );
    let attempts = Rc::new(Cell::new(0));
    let observed = attempts.clone();
    set_hook(HookPoint::ReleaseDefinitions, move |_| {
        observed.set(1);
        set_hook(HookPoint::ReleaseDefinitions, move |_| observed.set(2));
        txn::hook::before_next_commit(move |db| {
            assert!(matches!(
                Dai::open(db)
                    .unwrap()
                    .store_observations(&batch, at(7))
                    .unwrap(),
                DaiStoreOutcome::Stored { .. }
            ));
        });
    });
    f.store.release_confirmation_mode().unwrap();
    txn::hook::assert_ran();
    assert_eq!(attempts.get(), 1);
    assert_eq!(f.pending().len(), 1);
    assert!(confirmation_receipts(&f).is_empty());
}
