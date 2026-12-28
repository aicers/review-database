//! Tests of the endpoints on the devices: storing and processing their
//! reports, and what merges, splits, retention and a customer's deletion make
//! of them.

use std::{
    collections::BTreeSet,
    ops::{Deref, DerefMut},
};

use DaiConflictState::{Acknowledged, Dismissed, Open};
use review_protocol::types::DaiHostOsFamily;

use super::super::super::{
    change_feed::FeedRow,
    classify::Classifier,
    device::{DeviceEdits, decode_identifier_key},
    endpoint::endpoint_key,
    operator::set_before_operation_commit_hook,
    set_before_commit_hook,
};
use super::*;
use crate::{
    DAI_PROCESS_MAX_ENDPOINTS, DaiAuditPolicyState, DaiCertainty, DaiChangeSource,
    DaiConflictState, DaiDeviceContextEdit, DaiDeviceEndpoint, DaiDeviceError, DaiEndpointAddress,
    DaiEndpointHardware, DaiEndpointReport, DaiEndpointReportTimes, DaiReportedEndpoint,
    DaiVdiState, SentaEndpoint,
    tables::{
        DAI_BINDINGS, DAI_CHANGE_FEED, DAI_CONFLICTS, DAI_CUSTOMER_SETTINGS, DAI_DEVICE_BINDINGS,
        DAI_DEVICE_CHANGES, DAI_DEVICE_CLASSIFICATION, DAI_DEVICE_IDENTIFIERS, DAI_DEVICES,
        DAI_ENDPOINT_ADDRESSES, DAI_ENDPOINT_HARDWARE, DAI_ENDPOINT_REPORTS, DAI_ENDPOINTS,
        MAP_NAMES, deserialize,
    },
};

const FAMILIES: [&str; 4] = [
    DAI_ENDPOINT_REPORTS,
    DAI_ENDPOINT_ADDRESSES,
    DAI_ENDPOINTS,
    DAI_ENDPOINT_HARDWARE,
];
/// The addresses of the devices 1 to 4 of [`World::device`].
const ADDRS: [&str; 4] = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"];
/// The endpoint of [`OTHER`].
const THEIRS: u128 = 9;
/// The source of the changes a report makes.
const REPORT: ChangeSource = ChangeSource::Observation(23);

// ---- Helpers ----

/// The hardware whose machine id hash is `machine` and whose SMBIOS UUID, if
/// it has one, is `smbios`.
fn hw(machine: u8, smbios: Option<u8>) -> DaiEndpointHardware {
    DaiEndpointHardware {
        machine_id_hash: [machine; 32],
        smbios_uuid: smbios.map(|n| uuid_of(n).to_string()),
        smbios_serial: None,
    }
}

fn uuid_of(smbios: u8) -> Uuid {
    Uuid::from_u128(0x4c4c_4544_0000_0000_0000_0000_0000_0000 + u128::from(smbios))
}

fn machine(n: u8) -> Identifier {
    Identifier {
        kind: IdentifierKind::MachineIdHash,
        value: format!("{n:02x}").repeat(32),
    }
}

fn smbios(n: u8) -> Identifier {
    Identifier {
        kind: IdentifierKind::Smbios,
        value: uuid_of(n).to_string(),
    }
}

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn endpoint_id(n: u128) -> Identifier {
    Identifier::endpoint(id(n))
}

fn put_endpoint(store: &Store, n: u128, customer_id: u32) {
    let txn = store.states.db().transaction();
    store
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
                os: "windows".to_string(),
                senta_version: "1.0.0".to_string(),
                bundle: "bundle".to_string(),
                // An endpoint of a higher number is enrolled later.
                enrolled_at: i64::try_from(n).unwrap(),
                last_connected_at: 1,
                connected: true,
            },
        )
        .unwrap();
    txn.commit().unwrap();
}

fn report_of(n: u128, hardware: DaiEndpointHardware, time: i64) -> DaiEndpointReport {
    DaiEndpointReport {
        endpoint: id(n),
        received_at: time,
        hardware,
        audit_policy: DaiAuditPolicyState::Applied,
        os_family: DaiHostOsFamily::Windows,
        addresses: Vec::new(),
    }
}

fn set_vdi_in(dai: &Dai<'_>, n: u128, vdi: bool) {
    dai.write(|txn| dai.set_endpoint_vdi(txn, CUSTOMER, id(n), vdi))
        .unwrap();
}

fn process_in(dai: &Dai<'_>, endpoints: &[u128], now: i64) {
    let endpoints: Vec<Uuid> = endpoints.iter().copied().map(id).collect();
    dai.process_endpoints(
        CUSTOMER,
        &endpoints,
        &mut DaiEndpointReportTimes::default(),
        now,
    )
    .unwrap();
}

fn merge_in(dai: &Dai<'_>, survivor: Uuid, others: &[Uuid]) -> anyhow::Result<Uuid> {
    dai.merge_devices(
        CUSTOMER,
        survivor,
        others,
        &DaiDeviceContextEdit::default(),
        &NOW,
    )
}

fn split_in(dai: &Dai<'_>, device: Uuid, ids: &[Identifier]) -> anyhow::Result<Uuid> {
    let ids: Vec<DaiIdentifier> = ids.iter().map(Into::into).collect();
    dai.split_device(CUSTOMER, device, &ids, &NOW)
}

/// A fixture with the endpoints 1 to 6 of [`CUSTOMER`], none a VDI, and
/// [`THEIRS`] of [`OTHER`], and the record the caller of the processing keeps.
struct World {
    f: Fixture,
    times: DaiEndpointReportTimes,
}

impl Deref for World {
    type Target = Fixture;

    fn deref(&self) -> &Fixture {
        &self.f
    }
}

impl DerefMut for World {
    fn deref_mut(&mut self) -> &mut Fixture {
        &mut self.f
    }
}

fn world() -> World {
    let f = setup();
    for n in 1..=6 {
        put_endpoint(&f.store, n, CUSTOMER);
        set_vdi_in(&f.dai(), n, false);
    }
    put_endpoint(&f.store, THEIRS, OTHER);
    World {
        f,
        times: DaiEndpointReportTimes::default(),
    }
}

impl World {
    fn report(&self, n: u128, hardware: DaiEndpointHardware, time: i64) {
        self.store
            .store_dai_endpoint_report(&report_of(n, hardware, time))
            .unwrap();
    }

    fn process(&mut self, endpoints: &[u128], now: i64) {
        let endpoints: Vec<Uuid> = endpoints.iter().copied().map(id).collect();
        self.f
            .store
            .process_dai_endpoints(CUSTOMER, &endpoints, &mut self.times, now)
            .unwrap();
    }

    /// Stores the report of endpoint `n` received at `time` and processes it.
    fn reported(&mut self, n: u128, hardware: DaiEndpointHardware, time: i64) {
        self.report(n, hardware, time);
        self.process(&[n], time);
    }

    /// Reports and processes the endpoints `turns`, all of the hardware
    /// `hardware`, one minute after the other from minute `from` on.
    fn take_turns(&mut self, turns: &[u128], hardware: &DaiEndpointHardware, from: i64) {
        for (minute, n) in (from..).zip(turns) {
            self.reported(*n, hardware.clone(), m(minute));
        }
    }

    /// Creates the device of the MAC `n`, with a binding at an address of its
    /// own from [`NOON`] on.
    fn device_of_mac(&self, n: u8) -> Uuid {
        self.applied(A, &long_ack(m(0), ADDRS[usize::from(n) - 1], n));
        self.owner(n)
    }

    /// Puts endpoint `n`, whose hardware is `hardware`, on `device`, as a later
    /// rule gives it its first device, and returns the device.
    fn on_device(&mut self, n: u128, hardware: DaiEndpointHardware, device: Uuid) -> Uuid {
        self.reported(n, hardware, m(1));
        assert_eq!(self.device_of(n), None);
        self.put_on(n, device, m(1));
        device
    }

    /// Puts endpoint `n` on `device` at `time`.
    fn put_on(&self, n: u128, device: Uuid, time: i64) {
        let dai = self.dai();
        dai.write(|txn| {
            let mut edits = DeviceEdits::default();
            dai.put_endpoint_on(txn, CUSTOMER, id(n), device, time, &mut edits)?;
            edits.flush(&dai, txn, CUSTOMER, REPORT, time, &Classifier::new(time))
        })
        .unwrap();
    }

    /// Returns the current device of endpoint `n`.
    fn device_of(&self, n: u128) -> Option<Uuid> {
        self.store.dai_endpoint_device(CUSTOMER, id(n)).unwrap()
    }

    fn ids(&self, device: Uuid) -> BTreeSet<Identifier> {
        self.f.device(device).identifiers.into_iter().collect()
    }

    fn endpoints_of(&self, device: Uuid) -> Vec<DaiDeviceEndpoint> {
        self.store.dai_device_endpoints(CUSTOMER, device).unwrap()
    }

    fn placed(&self, n: u128) -> bool {
        self.dai()
            .endpoint_row(CUSTOMER, id(n))
            .unwrap()
            .is_some_and(|row| row.placed_by_operator)
    }

    fn place(&self, n: u128) {
        let dai = self.dai();
        dai.write(|txn| dai.place_by_operator(txn, CUSTOMER, id(n)))
            .unwrap();
    }

    fn disputes(&self) -> BTreeMap<Identifier, ConflictRow> {
        self.rows_of(DAI_CONFLICTS, CUSTOMER)
            .into_iter()
            .map(|(key, value)| {
                let (_, id) = decode_identifier_key(&key).unwrap();
                (id, deserialize(&value).unwrap())
            })
            .collect()
    }

    /// Returns the one conflict, which is over `id`.
    fn dispute(&self, id: &Identifier) -> ConflictRow {
        let mut disputes = self.disputes();
        let row = disputes.remove(id).expect("a conflict over the identifier");
        assert_eq!(disputes, BTreeMap::new());
        row
    }

    /// Stores a conflict of `devices` over `id` in `state`.
    fn put_dispute(&self, id: &Identifier, devices: &[Uuid], state: DaiConflictState) {
        let row = ConflictRow {
            state,
            ..conflict_row(devices, m(0), m(0))
        };
        self.put(DAI_CONFLICTS, &identifier_key(CUSTOMER, id), &row);
    }

    fn dismiss(&self, id: &Identifier) {
        let row = self.dispute(id);
        self.dai()
            .set_conflict_state(CUSTOMER, row.id, row.version, Dismissed, &NOW)
            .unwrap();
    }

    /// Returns the observed time and the change of each row of the feed.
    fn feed_rows(&self) -> Vec<(i64, FeedChange)> {
        self.rows_of(DAI_CHANGE_FEED, CUSTOMER)
            .into_iter()
            .map(|(_, value)| deserialize::<FeedRow>(&value).unwrap())
            .map(|row| (row.observed_at, row.change))
            .collect()
    }

    /// Returns every row of every column family.
    fn everything(&self) -> Vec<Vec<RawRow>> {
        MAP_NAMES.iter().map(|family| self.rows(family)).collect()
    }

    fn written(&self) -> u64 {
        self.db().latest_sequence_number()
    }

    /// Returns the rows of the four tables whose key starts with `customer`.
    fn endpoint_rows_of(&self, customer: u32) -> Vec<Vec<RawRow>> {
        FAMILIES
            .iter()
            .map(|family| self.rows_of(family, customer))
            .collect()
    }

    fn off(&self) {
        self.update_settings(|update| update.device_account_identification = false);
    }
}

fn set(devices: &[Uuid]) -> BTreeSet<Uuid> {
    devices.iter().copied().collect()
}

// ---- Storing reports ----

#[test]
fn a_report_is_stored_with_the_periods_of_the_ip_history() {
    let w = world();
    let history = w.store.senta_endpoint_ip_history_map();
    let quarter = 15 * MINUTE;
    let (v4, v6) = (ip("10.0.0.1"), ip("fd00::1"));
    // Both sides of 15 minutes, a repeated address, one that comes and goes,
    // none at all, and a report that is no later than the one before.
    let sent: [(i64, &[IpAddr]); 7] = [
        (0, &[v4, v6, v4]),
        (quarter, &[v4]),
        (quarter + 1, &[]),
        (2 * quarter, &[v4]),
        (2 * quarter, &[v4]),
        (3 * quarter + 1, &[v4, v6]),
        (3 * quarter, &[v4]),
    ];
    for (time, addresses) in sent {
        let report = DaiEndpointReport {
            addresses: addresses.to_vec(),
            ..report_of(1, hw(1, Some(1)), NOON + time)
        };
        w.store.store_dai_endpoint_report(&report).unwrap();
        history
            .record(CUSTOMER, id(1), addresses, NOON + time)
            .unwrap();
    }
    let found = w.store.dai_endpoint_addresses(CUSTOMER, id(1)).unwrap();
    let period = |ip, first, last| DaiEndpointAddress {
        ip,
        first_seen: NOON + first,
        last_seen: NOON + last,
    };
    assert_eq!(
        found,
        [
            period(v4, 0, 2 * quarter),
            period(v4, 3 * quarter + 1, 3 * quarter + 1),
            period(v6, 0, 0),
            period(v6, 3 * quarter + 1, 3 * quarter + 1),
        ]
    );
    let of_history: Vec<_> = history
        .iter()
        .map(Result::unwrap)
        .map(|row| period(row.ip, row.first_seen - NOON, row.last_seen - NOON))
        .collect();
    assert_eq!(found, of_history);
    // Each report replaces the one before.
    assert_eq!(
        w.store.dai_reported_endpoints(CUSTOMER).unwrap(),
        [DaiReportedEndpoint {
            endpoint: id(1),
            received_at: NOON + 3 * quarter,
        }]
    );
    // Nothing else was written.
    assert_eq!(w.count(DAI_ENDPOINT_HARDWARE), 0);
    assert_eq!(w.count(DAI_DEVICES), 0);
}

#[test]
fn the_addresses_of_an_endpoint_are_read_without_those_of_others() {
    let w = world();
    let report = |n| DaiEndpointReport {
        addresses: vec![ip("10.0.0.1")],
        ..report_of(n, hw(1, None), m(0))
    };
    w.store.store_dai_endpoint_report(&report(2)).unwrap();
    // Rows of others that cannot be read, on both sides in key order.
    for n in [1, 3] {
        let mut key = endpoint_key(CUSTOMER, id(n));
        key.extend_from_slice(b"invalid");
        w.put(DAI_ENDPOINT_ADDRESSES, &key, &());
    }
    let found = w.store.dai_endpoint_addresses(CUSTOMER, id(2)).unwrap();
    assert_eq!(found.len(), 1);
    w.store.store_dai_endpoint_report(&report(2)).unwrap();
}

#[test]
fn a_report_of_an_unknown_endpoint_or_with_identification_off_writes_nothing() {
    let w = world();
    let before = w.written();
    // The first has no row, and the customer of the second has it off.
    for n in [77, THEIRS] {
        w.report(n, hw(1, Some(1)), m(1));
        w.store.record_dai_duplicate_key(id(n), m(1), m(1)).unwrap();
    }
    assert_eq!(w.written(), before);
    w.off();
    let before = w.written();
    w.report(1, hw(1, Some(1)), m(1));
    w.store.record_dai_duplicate_key(id(1), m(1), m(1)).unwrap();
    assert_eq!(w.written(), before);
    assert_eq!(w.store.dai_reported_endpoints(CUSTOMER).unwrap(), []);
}

#[test]
fn storing_a_report_touches_two_tables_only() {
    let w = world();
    let report = DaiEndpointReport {
        addresses: vec![ip("10.0.0.1")],
        ..report_of(1, hw(1, Some(1)), m(0))
    };
    let before = w.everything();
    w.store.store_dai_endpoint_report(&report).unwrap();
    let changed: Vec<&str> = MAP_NAMES
        .into_iter()
        .zip(before.iter().zip(w.everything()))
        .filter(|(_, (before, after))| *before != after)
        .map(|(family, _)| family)
        .collect();
    assert_eq!(changed, [DAI_ENDPOINT_REPORTS, DAI_ENDPOINT_ADDRESSES]);
}

#[test]
fn a_settings_save_racing_a_report_is_seen_by_it() {
    let w = world();
    set_before_commit_hook(Box::new(|db| {
        let dai = open_dai(db);
        let stored = dai.settings(CUSTOMER).unwrap();
        let update = DaiSettingsUpdate {
            device_account_identification: false,
            observation_kinds: stored.enabled_observation_kinds(),
            inactivity_multiplier: 2,
            no_lease_inactivity_secs: 3600,
            evidence_aging_secs: 86_400,
            kerberos_preauth_realms: Vec::new(),
            coverage_alert_percent: None,
            history_retention_days: None,
            host_kinds: None,
        };
        dai.set_settings(CUSTOMER, stored.revision, &update, &m(0))
            .unwrap();
    }));
    w.report(1, hw(1, None), m(1));
    assert_eq!(w.count(DAI_ENDPOINT_REPORTS), 0);
}

// ---- Taking over ----

#[test]
fn processing_takes_the_report_over_and_repeats_write_nothing() {
    let mut w = world();
    let device = w.device_of_mac(1);
    w.on_device(1, hw(1, Some(1)), device);
    // The first report counts also if a later one replaced it unprocessed.
    w.report(2, hw(2, None), m(2));
    let later = DaiEndpointReport {
        audit_policy: DaiAuditPolicyState::Off,
        os_family: DaiHostOsFamily::Linux,
        ..report_of(2, hw(2, None), m(7))
    };
    w.store.store_dai_endpoint_report(&later).unwrap();
    w.process(&[1, 2, 2, 5], m(8));
    let row = w.dai().endpoint_row(CUSTOMER, id(2)).unwrap().unwrap();
    assert_eq!(
        (row.first_report, row.audit_policy, row.os_family, row.vdi),
        (
            Some(m(2)),
            Some(DaiAuditPolicyState::Off),
            Some(DaiHostOsFamily::Linux),
            DaiVdiState::No
        )
    );
    // No rule finds a device for it, and none is created. One without a
    // report is skipped.
    assert_eq!(w.device_of(2), None);
    assert_eq!(w.devices().len(), 1);

    let before = w.written();
    w.process(&[1, 2, 5], m(9));
    w.times = DaiEndpointReportTimes::default();
    w.process(&[1, 2, 3, 4, 5, 6], m(9));
    assert_eq!(w.written(), before);

    let too_many: Vec<Uuid> = (0..=DAI_PROCESS_MAX_ENDPOINTS)
        .map(|n| id(u128::try_from(n).unwrap()))
        .collect();
    let mut times = DaiEndpointReportTimes::default();
    let mut process = |endpoints: &[Uuid]| {
        w.store
            .process_dai_endpoints(CUSTOMER, endpoints, &mut times, m(9))
    };
    assert!(process(&too_many).is_err());
    process(&too_many[1..]).unwrap();
}

#[test]
fn processing_with_identification_off_does_nothing() {
    let mut w = world();
    let device = w.device_of_mac(1);
    w.on_device(1, hw(1, Some(1)), device);
    w.report(2, hw(1, Some(1)), m(2));
    w.off();
    let before = w.written();
    w.process(&[1, 2], m(3));
    assert_eq!(w.written(), before);
    assert_eq!(w.device_of(2), None);
    // The rows stay.
    assert_eq!(w.store.dai_reported_endpoints(CUSTOMER).unwrap().len(), 2);
}

// ---- Reinstallation ----

#[test]
fn a_reinstalled_endpoint_is_put_on_the_device_it_was_on() {
    let mut w = world();
    let device = w.device_of_mac(1);
    w.on_device(1, hw(1, Some(1)), device);
    assert_eq!(
        w.ids(device),
        BTreeSet::from([mac_id(1), endpoint_id(1), machine(1), smbios(1)])
    );
    let version = w.device(device).version;
    // A new installation has another machine id.
    w.reported(2, hw(2, Some(1)), m(20));
    assert_eq!(w.device_of(2), Some(device));
    assert_eq!(
        w.ids(device),
        BTreeSet::from([
            mac_id(1),
            endpoint_id(1),
            endpoint_id(2),
            machine(1),
            machine(2),
            smbios(1)
        ])
    );
    let (_, entry) = w.changes(device).pop().unwrap();
    assert_eq!(
        (entry.kind, entry.source, entry.time),
        (ChangeKind::Changed, REPORT, m(20))
    );
    assert_eq!(w.device(device).version, version + 1);
    assert_eq!(
        w.history(device)[0].source,
        DaiChangeSource::Observation(Some(Kind::EndpointReport))
    );
    assert_eq!(w.disputes(), BTreeMap::new());
    assert_eq!(w.feed_rows(), []);
}

/// Returns the device of endpoint 2, reporting `hardware`, after endpoint 1
/// reported `old` on a device, with what `change` changes before endpoint 2 is
/// processed; and that device.
fn reinstalled(
    old: DaiEndpointHardware,
    hardware: DaiEndpointHardware,
    change: impl FnOnce(&World, Uuid),
) -> (Option<Uuid>, Uuid) {
    let mut w = world();
    let device = w.device_of_mac(1);
    w.on_device(1, old, device);
    change(&w, device);
    w.reported(2, hardware, m(20));
    (w.device_of(2), device)
}

#[test]
fn an_endpoint_is_linked_only_by_usable_equal_hardware_of_endpoints_that_are_no_vdi() {
    let same = hw(1, Some(1));
    for (old, new, linked) in [
        (hw(1, Some(1)), hw(2, Some(1)), true),
        (hw(1, Some(1)), hw(1, Some(2)), false),
        (hw(1, Some(1)), hw(2, Some(2)), false),
        (hw(1, Some(1)), hw(1, None), true),
        (hw(1, None), hw(1, Some(1)), true),
        (hw(1, None), hw(1, None), true),
        (hw(1, None), hw(2, Some(1)), false),
        (hw(1, None), hw(2, None), false),
    ] {
        let context = format!("{old:?} {new:?}");
        let (found, device) = reinstalled(old, new, |_, _| {});
        assert_eq!(found, linked.then_some(device), "{context}");
    }
    let unset = |machine| DaiEndpointHardware {
        smbios_uuid: Some("03000200-0400-0500-0006-000700080009".to_string()),
        smbios_serial: Some("SN-0042".to_string()),
        ..hw(machine, None)
    };
    assert_eq!(reinstalled(unset(1), unset(2), |_, _| {}).0, None);

    for old in [Some(false), Some(true), None] {
        for new in [Some(false), Some(true), None] {
            let (found, device) = reinstalled(same.clone(), same.clone(), |w, _| {
                for (n, vdi) in [(1, old), (2, new)] {
                    if let Some(vdi) = vdi {
                        set_vdi_in(&w.dai(), n, vdi);
                    } else {
                        // Approved before the state was stored.
                        let key = endpoint_key(CUSTOMER, id(n));
                        let dai = w.dai();
                        dai.write(|txn| Dai::delete_row(txn, &dai.endpoints, &key))
                            .unwrap();
                    }
                }
            });
            let linked = (old, new) == (Some(false), Some(false));
            assert_eq!(found, linked.then_some(device), "{old:?} {new:?}");
        }
    }
}

#[test]
fn each_other_condition_alone_prevents_a_link() {
    let same = || hw(1, Some(1));
    for (state, linked) in [(Open, false), (Acknowledged, false), (Dismissed, true)] {
        let (found, device) = reinstalled(same(), same(), |w, device| {
            w.put_dispute(&smbios(1), &[device], state);
        });
        assert_eq!(found, linked.then_some(device), "{state:?}");
    }
    // A conflict over an identifier the two do not share does not count.
    let (found, device) = reinstalled(same(), same(), |w, device| {
        w.put_dispute(&machine(1), &[device], Open);
    });
    assert_eq!(found, Some(device));

    let (found, _) = reinstalled(same(), same(), |w, _| w.place(2));
    assert_eq!(found, None);
    // That another endpoint was placed does not matter.
    let (found, device) = reinstalled(same(), same(), |w, _| w.place(1));
    assert_eq!(found, Some(device));

    let (found, _) = reinstalled(same(), same(), |w, _| {
        w.store
            .record_dai_duplicate_key(id(2), m(10), m(10))
            .unwrap();
    });
    assert_eq!(found, None);

    // The other endpoint has no device itself.
    let mut w = world();
    w.reported(1, same(), m(1));
    w.reported(2, same(), m(2));
    assert_eq!((w.device_of(1), w.device_of(2)), (None, None));
    assert_eq!(w.devices().len(), 0);
}

#[test]
fn an_endpoint_alive_with_its_hardware_is_not_linked_and_nothing_is_recorded() {
    let mut w = world();
    let same = hw(1, Some(1));
    let device = w.device_of_mac(1);
    w.on_device(1, same.clone(), device);
    // While it may be a VDI, endpoint 2 has no hardware.
    set_vdi_in(&w.dai(), 2, true);
    w.take_turns(&[2, 1, 2], &same, 2);
    assert_eq!(w.device_of(2), None);
    set_vdi_in(&w.dai(), 2, false);
    w.process(&[2], m(5));
    assert_eq!(w.device_of(2), None);
    assert_eq!(w.disputes(), BTreeMap::new());
    // Endpoint 3 is alive with neither.
    w.reported(3, same.clone(), m(6));
    assert_eq!(w.device_of(3), Some(device));

    // After a restart the same reports change nothing, however late.
    let before = w.written();
    for now in [m(6), m(600)] {
        w.times = DaiEndpointReportTimes::default();
        w.process(&[1, 2, 3], now);
        w.process(&[2], now);
        assert_eq!(w.written(), before);
    }
    assert_eq!(w.device_of(2), None);
    // The first of the four turns was at minute 1. A new report counts after
    // the 30 minutes only, as with the record kept.
    w.reported(2, same.clone(), m(31));
    assert_eq!(w.device_of(2), None);
    w.times = DaiEndpointReportTimes::default();
    w.reported(2, same, m(31) + 1);
    assert_eq!(w.device_of(2), Some(device));
    assert_eq!(w.disputes(), BTreeMap::new());
}

#[test]
fn a_clone_found_by_the_report_of_the_other_is_not_linked_after_a_restart() {
    for changed in [false, true] {
        let mut w = world();
        let same = hw(1, Some(1));
        let device = w.device_of_mac(1);
        w.on_device(1, same.clone(), device);
        // An open conflict keeps endpoint 2 off the device, and the last turn
        // is of endpoint 1.
        w.put_dispute(&smbios(1), &[device], Open);
        w.take_turns(&[2, 1, 2, 1], &same, 2);
        assert_eq!(w.device_of(2), None);
        w.dismiss(&smbios(1));
        w.times = DaiEndpointReportTimes::default();
        w.process(&[1, 2], m(6));
        assert_eq!(w.device_of(2), None);
        // It was found on the hardware the endpoint had: another one counts
        // at once.
        if changed {
            w.on_device(3, hw(3, Some(3)), device);
            w.reported(2, hw(2, Some(3)), m(7));
            assert_eq!(w.device_of(2), Some(device));
        } else {
            w.reported(2, same, m(7));
            assert_eq!(w.device_of(2), None);
        }
    }
}

#[test]
fn the_longest_time_a_clone_was_found_alive_outlasts_a_restart() {
    // The reports of (endpoint, minute) after those of endpoints 1 and 3 at
    // minute 1, and the last minute they show endpoint 2 alive with another.
    let cases: [(&[(u128, i64)], i64); 2] = [
        // The last one, of endpoint 1, extends what endpoint 2 was found with
        // at its own last report, which was until minute 31.
        (&[(2, 5), (1, 10), (2, 15), (1, 20)], 35),
        // The last one shows it until minute 31 with endpoint 1 and until
        // minute 34 with endpoint 3.
        (&[(3, 4), (2, 5), (3, 10), (1, 11), (2, 15)], 34),
    ];
    for (reports, until) in cases {
        let mut w = world();
        let same = hw(1, Some(1));
        let device = w.device_of_mac(1);
        // An open conflict keeps endpoint 2 off the device.
        w.put_dispute(&smbios(1), &[device], Open);
        w.on_device(1, same.clone(), device);
        w.on_device(3, same.clone(), device);
        for (n, minute) in reports {
            w.reported(*n, same.clone(), m(*minute));
        }
        assert_eq!(w.device_of(2), None);
        w.dismiss(&smbios(1));

        w.times = DaiEndpointReportTimes::default();
        let before = w.written();
        w.process(&[1, 2, 3], m(21));
        assert_eq!(w.written(), before);
        for (time, linked) in [(m(until), None), (m(until) + 1, Some(device))] {
            w.times = DaiEndpointReportTimes::default();
            w.reported(2, same.clone(), time);
            assert_eq!(w.device_of(2), linked, "{reports:?} {time}");
        }
    }
}

#[test]
fn of_several_devices_that_of_the_endpoint_that_reported_last_is_taken() {
    for last in [1, 3] {
        let mut w = world();
        let same = hw(1, Some(1));
        let devices = [1, 3].map(|n| (u128::from(n), w.device_of_mac(n)));
        w.on_device(1, same.clone(), devices[0].1);
        w.on_device(3, hw(3, Some(3)), devices[1].1);
        // Endpoint 3 moves to the same hardware, which makes a conflict.
        w.reported(3, same.clone(), m(2));
        assert_eq!(
            w.dispute(&smbios(1)).devices,
            set(&[devices[0].1, devices[1].1])
        );
        w.dismiss(&smbios(1));
        w.reported(last, same.clone(), m(5));
        w.reported(2, same, m(6));
        let expected = devices.iter().find(|(n, _)| *n == last).unwrap().1;
        assert_eq!(w.device_of(2), Some(expected), "{last}");
    }
}

#[test]
fn a_value_another_device_holds_stays_there_without_a_conflict() {
    let mut w = world();
    let (one, three) = (w.device_of_mac(1), w.device_of_mac(3));
    w.on_device(1, hw(1, Some(1)), one);
    w.on_device(3, hw(7, Some(3)), three);
    w.reported(2, hw(7, Some(1)), m(5));
    assert_eq!(w.device_of(2), Some(one));
    assert!(!w.ids(one).contains(&machine(7)));
    assert!(w.ids(three).contains(&machine(7)));
    assert_eq!(w.identifier(&machine(7)).unwrap().device, Some(three));
    assert_eq!(w.disputes(), BTreeMap::new());

    // An endpoint that has a device stays on it.
    w.reported(3, hw(1, Some(1)), m(6));
    assert_eq!(w.device_of(3), Some(three));
}

// ---- Alive at the same time ----

#[test]
fn a_pc_with_two_systems_stays_one_device() {
    let mut w = world();
    let same = hw(1, Some(1));
    let device = w.device_of_mac(1);
    w.on_device(1, same.clone(), device);
    w.take_turns(&[2, 1], &same, 5);
    assert_eq!(
        (w.device_of(1), w.device_of(2)),
        (Some(device), Some(device))
    );
    assert_eq!(w.disputes(), BTreeMap::new());
    assert_eq!(w.devices().len(), 1);
}

#[test]
fn a_clone_is_detached_and_one_conflict_names_both_devices() {
    // Whichever of the two reports last, the one enrolled later leaves.
    for turns in [[2, 1, 2].as_slice(), &[2, 1, 2, 1]] {
        let mut w = world();
        let same = hw(1, Some(1));
        let device = w.device_of_mac(1);
        w.on_device(1, same.clone(), device);
        w.take_turns(turns, &same, 5);
        let new = w.device_of(2).unwrap();
        assert_ne!(new, device);
        assert_eq!(w.device_of(1), Some(device));
        assert_eq!(w.ids(new), BTreeSet::from([endpoint_id(2)]));
        let row = w.dispute(&smbios(1));
        assert_eq!(row.devices, set(&[device, new]));
        assert_eq!((row.state, row.version, row.first), (Open, 1, m(7)));
        assert_eq!(row.last, m(4 + i64::try_from(turns.len()).unwrap()));
        // It is in the feed once, at the time of the report.
        assert_eq!(
            w.feed_rows(),
            [(
                m(7),
                FeedChange::ConflictOpened {
                    conflict: row.id,
                    identifier_kind: IdentifierKind::Smbios,
                    devices: row.devices,
                }
            )]
        );

        // With an empty record nothing changes, and none is linked again.
        let before = w.written();
        w.times = DaiEndpointReportTimes::default();
        w.process(&[1, 2], m(20));
        w.process(&[2, 1], m(20));
        assert_eq!(w.written(), before);
        // While the conflict is open, a reinstalled one is not linked.
        w.reported(3, hw(3, Some(1)), m(21));
        assert_eq!(w.device_of(3), None);
        w.dismiss(&smbios(1));
        w.reported(3, hw(3, Some(1)), m(26));
        assert!(w.device_of(3).is_some());
    }
}

#[test]
fn turns_count_within_thirty_minutes_only() {
    for (late, detached) in [(0, true), (1, false)] {
        let mut w = world();
        let same = hw(1, Some(1));
        let device = w.device_of_mac(1);
        w.on_device(1, same.clone(), device);
        w.reported(2, same.clone(), m(2));
        w.reported(1, same.clone(), m(3));
        w.reported(2, same.clone(), m(31) + late);
        assert_eq!(w.device_of(2) != Some(device), detached, "{late}");
        assert_eq!(w.disputes().len(), usize::from(detached));
    }
    // A record lost in between only delays it.
    let mut w = world();
    let same = hw(1, Some(1));
    let device = w.device_of_mac(1);
    w.on_device(1, same.clone(), device);
    w.take_turns(&[2, 1], &same, 5);
    w.times = DaiEndpointReportTimes::default();
    w.take_turns(&[2, 1, 2], &same, 7);
    assert_eq!(w.device_of(2), Some(device));
    w.take_turns(&[1], &same, 10);
    assert_ne!(w.device_of(2), Some(device));
}

#[test]
fn clones_of_one_machine_id_with_their_own_smbios_are_no_conflict() {
    let mut w = world();
    let (one, two) = (w.device_of_mac(1), w.device_of_mac(2));
    w.on_device(1, hw(1, Some(1)), one);
    w.on_device(2, hw(1, Some(2)), two);
    for minute in 5..12 {
        let (n, hardware) = if minute % 2 == 0 {
            (1, hw(1, Some(1)))
        } else {
            (2, hw(1, Some(2)))
        };
        w.reported(n, hardware, m(minute));
    }
    assert_eq!((w.device_of(1), w.device_of(2)), (Some(one), Some(two)));
    assert_eq!(w.disputes(), BTreeMap::new());
}

#[test]
fn three_clones_end_on_three_devices_in_one_conflict() {
    let mut w = world();
    let same = hw(1, Some(1));
    let device = w.device_of_mac(1);
    w.on_device(1, same.clone(), device);
    for n in [2, 3] {
        w.reported(n, same.clone(), m(2));
        assert_eq!(w.device_of(n), Some(device));
    }
    w.take_turns(&[1, 2, 3, 1, 2, 3], &same, 3);
    let devices = [1, 2, 3].map(|n| w.device_of(n).unwrap());
    assert_eq!(devices[0], device);
    assert_eq!(set(&devices).len(), 3);
    assert_eq!(w.dispute(&smbios(1)).devices, set(&devices));
}

#[test]
fn clones_on_two_devices_only_make_a_conflict() {
    let mut w = world();
    let (one, two) = (w.device_of_mac(1), w.device_of_mac(2));
    // Both are known before either has a device, so neither is linked, and
    // putting them on their devices records no conflict.
    w.take_turns(&[1, 2], &hw(1, None), 1);
    w.put_on(1, one, m(2));
    w.put_on(2, two, m(2));
    assert_eq!(w.disputes(), BTreeMap::new());
    w.take_turns(&[1, 2, 1, 2], &hw(1, None), 5);
    assert_eq!((w.device_of(1), w.device_of(2)), (Some(one), Some(two)));
    assert_eq!(w.dispute(&machine(1)).devices, set(&[one, two]));
}

#[test]
fn an_operators_endpoint_is_not_detached() {
    // The one enrolled later is placed: the conflict names one device.
    let mut w = world();
    let same = hw(1, Some(1));
    let device = w.device_of_mac(1);
    w.on_device(1, same.clone(), device);
    w.reported(2, same.clone(), m(2));
    w.place(2);
    w.take_turns(&[1, 2, 1, 2], &same, 3);
    assert_eq!(w.device_of(2), Some(device));
    assert_eq!(w.dispute(&smbios(1)).devices, set(&[device]));
    // Dismissed, it stays so whatever they report.
    w.dismiss(&smbios(1));
    w.take_turns(&[1, 2, 1, 2], &same, 8);
    let row = w.dispute(&smbios(1));
    assert_eq!((row.state, row.version, row.last), (Dismissed, 2, m(11)));
    drop(w);

    // The one enrolled earlier is placed: the other leaves.
    let mut w = world();
    let device = w.device_of_mac(1);
    w.on_device(1, same.clone(), device);
    w.reported(2, same.clone(), m(2));
    w.place(1);
    w.take_turns(&[1, 2, 1, 2], &same, 3);
    assert_eq!(w.device_of(1), Some(device));
    assert_ne!(w.device_of(2), Some(device));
}

// ---- Changed hardware ----

#[test]
fn a_hardware_change_moves_the_identifiers_and_not_the_endpoint() {
    let mut w = world();
    let device = w.device_of_mac(1);
    w.on_device(1, hw(1, Some(1)), device);
    w.reported(1, hw(1, Some(2)), m(5));
    assert_eq!(w.device_of(1), Some(device));
    assert_eq!(
        w.ids(device),
        BTreeSet::from([mac_id(1), endpoint_id(1), machine(1), smbios(2)])
    );
    let left = w.identifier(&smbios(1)).unwrap();
    assert_eq!(left.device, None);
    assert_eq!(left.owner_at(m(5) - 1), Some(device));
    assert_eq!(left.owner_at(m(5)), None);
    let (_, entry) = w.changes(device).pop().unwrap();
    assert_eq!((entry.source, entry.time), (REPORT, m(5)));
    assert_eq!(entry.fields.len(), 2);
    // No endpoint is linked by the old value, but one is by the new.
    w.reported(2, hw(9, Some(1)), m(6));
    assert_eq!(w.device_of(2), None);
    w.reported(3, hw(8, Some(2)), m(7));
    assert_eq!(w.device_of(3), Some(device));

    // A serial number that appears changes the value too.
    let with_serial = DaiEndpointHardware {
        smbios_serial: Some("SN-0042".to_string()),
        ..hw(1, Some(2))
    };
    w.reported(1, with_serial, m(8));
    let value = Identifier {
        value: format!("{}/SN-0042", smbios(2).value),
        ..smbios(2)
    };
    // Endpoint 3 still has the value without it.
    assert!(
        w.ids(device)
            .is_superset(&BTreeSet::from([value, smbios(2)]))
    );
}

#[test]
fn an_old_value_another_endpoint_of_the_device_has_stays() {
    for shared in [true, false] {
        let mut w = world();
        let device = w.device_of_mac(1);
        w.on_device(1, hw(1, Some(1)), device);
        if shared {
            w.reported(2, hw(2, Some(1)), m(2));
            assert_eq!(w.device_of(2), Some(device));
        }
        w.reported(1, hw(1, Some(5)), m(3));
        assert_eq!(w.ids(device).contains(&smbios(1)), shared);
        w.reported(3, hw(3, Some(1)), m(4));
        assert_eq!(w.device_of(3), shared.then_some(device));
    }
}

#[test]
fn a_new_value_another_device_holds_stays_and_is_disputed_only_by_its_endpoint() {
    // An endpoint of the device has the same hardware.
    let mut w = world();
    let (one, two) = (w.device_of_mac(1), w.device_of_mac(2));
    w.on_device(1, hw(1, Some(1)), one);
    w.on_device(2, hw(2, Some(2)), two);
    w.reported(2, hw(1, Some(1)), m(5));
    let row = w.dispute(&smbios(1));
    assert_eq!(row.devices, set(&[one, two]));
    assert_eq!((row.first, row.last, row.state), (m(5), m(5), Open));
    assert_eq!(w.feed_rows().len(), 1);
    assert_eq!(w.feed_rows()[0].0, m(5));
    assert_eq!(w.ids(two), BTreeSet::from([mac_id(2), endpoint_id(2)]));
    assert!(w.ids(one).contains(&smbios(1)));
    drop(w);

    // The endpoint of the device has another SMBIOS identifier.
    let mut w = world();
    let (one, two) = (w.device_of_mac(1), w.device_of_mac(2));
    w.on_device(1, hw(1, Some(1)), one);
    w.on_device(2, hw(2, Some(2)), two);
    w.reported(2, hw(1, Some(2)), m(5));
    assert_eq!(w.disputes(), BTreeMap::new());
    assert!(w.ids(one).contains(&machine(1)));
    drop(w);

    // The device holds the value without an endpoint that has it.
    let mut w = world();
    let (one, two) = (w.device_of_mac(1), w.device_of_mac(2));
    w.on_device(1, hw(1, Some(1)), one);
    w.on_device(2, hw(2, Some(2)), two);
    let only = split_in(&w.dai(), one, &[smbios(1)]).unwrap();
    w.reported(2, hw(2, Some(1)), m(5));
    assert_eq!(w.disputes(), BTreeMap::new());
    assert_eq!(w.identifier(&smbios(1)).unwrap().device, Some(only));
}

#[test]
fn a_changed_vdi_state_is_changed_hardware() {
    let mut w = world();
    let device = w.device_of_mac(1);
    w.on_device(1, hw(1, Some(1)), device);
    set_vdi_in(&w.dai(), 1, true);
    // Until it is processed the identifiers stay, but link nothing.
    w.reported(2, hw(2, Some(1)), m(4));
    assert_eq!(w.device_of(2), None);
    w.process(&[1], m(5));
    assert_eq!(w.device_of(1), Some(device));
    assert_eq!(w.ids(device), BTreeSet::from([mac_id(1), endpoint_id(1)]));
    set_vdi_in(&w.dai(), 1, false);
    w.reported(1, hw(1, Some(1)), m(6));
    assert!(w.ids(device).contains(&smbios(1)));
    // Long after its last report, so that the two are not alive together.
    w.reported(2, hw(2, Some(1)), m(60));
    assert_eq!(w.device_of(2), Some(device));
}

// ---- Detaching ----

/// Returns a binding of `device` that `evidence` started.
fn binding_of(device: Uuid, evidence: Identifier, end: Option<i64>) -> BindingRow {
    BindingRow {
        end,
        device,
        evidence_kind: 23,
        evidence_identifier: evidence,
        server_id: None,
        last_strong: m(2),
        inactivity: DAY,
        end_estimated: false,
        exclusion_close: false,
        tentative: false,
        device_by_ndp: false,
        lease_end: None,
        dhcpv6_client: None,
        endpoint: None,
        shared_mac: false,
    }
}

#[test]
fn a_detachment_ends_the_open_bindings_of_the_endpoint_id_only() {
    let mut w = world();
    collecting(&w, A, NOW);
    let same = hw(1, Some(1));
    let device = w.device_of_mac(1);
    w.on_device(1, same.clone(), device);
    w.reported(2, same.clone(), m(2));
    w.dai()
        .import_devices(CUSTOMER, &[import_row("asset", &[1], &[])], &m(2))
        .unwrap();
    let site = w.store.ensure_default_site(CUSTOMER).unwrap();
    let mut ended = binding_of(device, endpoint_id(2), Some(m(3)));
    ended.last_strong = m(1);
    let mut inactive = binding_of(device, endpoint_id(2), None);
    inactive.inactivity = MINUTE;
    let rows = [
        ("10.0.1.1", binding_of(device, endpoint_id(2), None)),
        ("10.0.1.2", ended),
        ("10.0.1.3", binding_of(device, endpoint_id(1), None)),
        ("10.0.1.4", inactive),
    ];
    for (addr, row) in &rows {
        w.put(
            DAI_BINDINGS,
            &binding_key(CUSTOMER, &site, ip(addr), m(1)),
            row,
        );
        w.put(
            DAI_DEVICE_BINDINGS,
            &device_binding_key(CUSTOMER, device, &site, ip(addr), m(1)),
            &(),
        );
    }
    let before = w.device(device);
    assert_eq!(certainty_of(&w, ADDRS[0]), Some(DaiCertainty::High));

    w.report(1, same.clone(), m(3));
    w.process(&[1], m(3));
    w.report(2, same, m(4));
    let now = m(4) + 7;
    w.process(&[2], now);
    let new = w.device_of(2).unwrap();
    assert_ne!(new, device);
    for (addr, row) in rows {
        let found = w.binding(addr, m(1));
        let expected = if addr == "10.0.1.1" {
            BindingRow {
                end: Some(now),
                ..row
            }
        } else {
            row
        };
        assert_eq!(found, expected, "{addr}");
    }
    assert!(w.bindings().iter().all(|bound| bound.5 == device));

    let held = w.identifier(&endpoint_id(2)).unwrap();
    assert_eq!(held.owner_at(now - 1), Some(device));
    assert_eq!(held.owner_at(now), Some(new));
    // All but the endpoint id stays with the old device.
    let after = w.device(device);
    assert!(w.ids(device).is_superset(&BTreeSet::from([
        mac_id(1),
        endpoint_id(1),
        machine(1),
        smbios(1)
    ])));
    assert_eq!(after.operator_asset_id, before.operator_asset_id);
    assert_eq!(after.names, before.names);
    let created = w.device(new);
    assert_eq!(created.identifiers, [endpoint_id(2)]);
    assert_eq!((created.created, created.operator_asset_id), (now, None));

    // Both have an entry, as in a split.
    for (one, other) in [(device, new), (new, device)] {
        let (_, entry) = w.changes(one).pop().unwrap();
        assert_eq!(
            (entry.kind, entry.source, entry.time, entry.related_device),
            (ChangeKind::Split, ChangeSource::Automatic, now, Some(other))
        );
        assert_eq!(w.history(one)[0].source, DaiChangeSource::Automatic);
    }
    // The open conflict is over an identifier the old device holds.
    assert_eq!(certainty_of(&w, ADDRS[0]), Some(DaiCertainty::Low));
    w.dismiss(&smbios(1));
    assert_eq!(certainty_of(&w, ADDRS[0]), Some(DaiCertainty::High));
}

fn certainty_of(f: &Fixture, addr: &str) -> Option<DaiCertainty> {
    answer(f, at(None, addr, m(5))).certainty
}

// ---- Last seen ----

#[test]
fn a_report_moves_the_last_seen_time_at_most_once_a_day() {
    let mut w = world();
    let device = w.device_of_mac(1);
    w.on_device(1, hw(1, None), device);
    let start = w.device(device).last_seen.unwrap();
    assert_eq!(start, m(0));
    let version = w.device(device).version;
    for (time, expected) in [
        (start + DAY - 1, start),
        (start + DAY, start + DAY),
        (start + DAY + HOUR, start + DAY),
        (start + 3 * DAY, start + 3 * DAY),
    ] {
        w.reported(1, hw(1, None), time);
        assert_eq!(w.device(device).last_seen, Some(expected));
    }
    assert_eq!(w.device(device).version, version);

    // Without any binding, it stays active as long as the endpoint reports.
    let mut time = start + 3 * DAY;
    for _ in 0..4 {
        time += 80 * DAY;
        w.reported(1, hw(1, None), time);
        w.retention(time + 80 * DAY);
        assert_eq!(w.device(device).activity, Activity::Active);
    }
    w.retention(time + 90 * DAY + 1);
    assert_eq!(w.device(device).activity, Activity::NotSeen);
    // The report processed again after a restart does not wake it up.
    let before = w.written();
    w.times = DaiEndpointReportTimes::default();
    w.process(&[1], time + 90 * DAY + 2);
    assert_eq!(w.written(), before);
    w.reported(1, hw(1, None), time + 91 * DAY);
    let row = w.device(device);
    assert_eq!(
        (row.activity, row.last_seen),
        (Activity::Active, Some(time + 91 * DAY))
    );
}

#[test]
fn each_new_kind_keeps_the_identifiers_and_is_not_seen_after_ninety_days() {
    for id in [endpoint_id(1), machine(1), smbios(1)] {
        let w = world();
        w.update_settings(|update| update.evidence_aging_secs = 86_400);
        let device = w.device_of_mac(1);
        let dai = w.dai();
        dai.write(|txn| {
            let mut edits = DeviceEdits::default();
            let (_, _) = edits.create(&id, m(0));
            edits
                .existing(&dai, txn, CUSTOMER, device)?
                .add_identifier(&id);
            edits.flush(&dai, txn, CUSTOMER, REPORT, m(0), &Classifier::new(m(0)))
        })
        .unwrap();
        // The MAC was last confirmed longer ago than the aging time.
        w.applied(A, &Lease::ack(m(0) + 2 * DAY, "10.0.0.1", 1));
        assert_eq!(w.owner(1), device, "{id:?}");

        // A device with it alone.
        let alone = w
            .devices()
            .into_iter()
            .find(|(found, _)| *found != device)
            .unwrap();
        assert_eq!(alone.1.identifiers.as_slice(), std::slice::from_ref(&id));
        w.retention(m(0) + 90 * DAY);
        assert_eq!(w.device(alone.0).activity, Activity::Active);
        w.retention(m(0) + 90 * DAY + 1);
        assert_eq!(w.device(alone.0).activity, Activity::NotSeen, "{id:?}");
    }
}

// ---- Duplicated key ----

#[test]
fn a_duplicated_key_keeps_the_hardware_for_a_day() {
    let mut w = world();
    let device = w.device_of_mac(1);
    w.on_device(1, hw(1, Some(1)), device);
    let ids = w.ids(device);
    let until = |w: &World| w.endpoints_of(device)[0].key_duplicated_until;
    let event = |w: &World, at, now| w.store.record_dai_duplicate_key(id(1), at, now).unwrap();

    // One whose 24 hours are over is ignored.
    event(&w, m(0), m(0) + DAY);
    assert_eq!(until(&w), None);
    event(&w, m(1), m(0) + DAY);
    event(&w, m(10), m(10));
    assert_eq!(until(&w), Some(m(10) + DAY));
    // An older event does not shorten the mark.
    let before = w.written();
    event(&w, m(5), m(10));
    event(&w, m(10), m(10));
    assert_eq!(w.written(), before);

    for (minute, machine) in (11..20).zip([1, 2].into_iter().cycle()) {
        w.reported(1, hw(machine, Some(machine)), m(minute));
        assert_eq!(w.ids(device), ids);
    }
    w.reported(1, hw(2, Some(2)), m(10) + DAY - 1);
    assert_eq!(w.ids(device), ids);
    // That report may be of the other machine, so that it changes nothing when
    // it is processed again after the mark, as after a restart.
    let before = w.written();
    w.times = DaiEndpointReportTimes::default();
    w.process(&[1], m(10) + DAY);
    assert_eq!(w.written(), before);
    // One received from then on counts again.
    w.reported(1, hw(2, Some(2)), m(10) + DAY);
    assert!(w.ids(device).contains(&smbios(2)));
    assert!(!w.ids(device).contains(&smbios(1)));

    // An endpoint without a device is linked only after it.
    event(&w, m(10), m(10));
    w.store
        .record_dai_duplicate_key(id(2), m(10), m(10))
        .unwrap();
    w.reported(2, hw(3, Some(2)), m(9) + DAY);
    assert_eq!(w.device_of(2), None);
    w.process(&[2], m(10) + DAY);
    assert_eq!(w.device_of(2), None);
    w.reported(2, hw(3, Some(2)), m(10) + DAY);
    assert_eq!(w.device_of(2), Some(device));
}

// ---- Merges and splits ----

#[test]
fn a_merge_of_two_devices_with_endpoints_places_them_all() {
    for (with, placed) in [(0, false), (1, false), (2, true)] {
        let mut w = world();
        let devices = [1, 2, 3].map(|n| w.device_of_mac(n));
        if with > 0 {
            w.on_device(1, hw(1, Some(1)), devices[0]);
            w.reported(4, hw(4, Some(1)), m(2));
            assert_eq!(w.device_of(4), Some(devices[0]));
        }
        if with > 1 {
            w.on_device(2, hw(2, Some(2)), devices[1]);
        }
        let survivor = merge_in(&w.dai(), devices[2], &devices[..2]).unwrap();
        for n in [1, 4, 2] {
            assert_eq!(w.placed(n), placed, "{with} {n}");
        }
        let expected = [vec![], vec![id(1), id(4)], vec![id(1), id(2), id(4)]];
        let found: Vec<Uuid> = w
            .endpoints_of(survivor)
            .iter()
            .map(|e| e.endpoint)
            .collect();
        assert_eq!(found, expected[with]);
        // An old id is followed.
        assert_eq!(w.endpoints_of(devices[0]).len(), found.len());
    }
}

#[test]
fn endpoints_an_operator_merged_stay_and_a_dismissed_conflict_stays_dismissed() {
    let mut w = world();
    let same = hw(1, Some(1));
    let device = w.device_of_mac(1);
    w.on_device(1, same.clone(), device);
    w.take_turns(&[2, 1, 2], &same, 2);
    let new = w.device_of(2).unwrap();
    assert_eq!(w.dispute(&smbios(1)).devices, set(&[device, new]));
    // The merge leaves one device, which ends that conflict.
    merge_in(&w.dai(), device, &[new]).unwrap();
    assert_eq!(w.disputes(), BTreeMap::new());
    w.take_turns(&[1, 2, 1, 2], &same, 6);
    assert_eq!(
        (w.device_of(1), w.device_of(2)),
        (Some(device), Some(device))
    );
    assert_eq!(w.dispute(&smbios(1)).devices, set(&[device]));
    w.dismiss(&smbios(1));
    w.take_turns(&[1, 2, 1, 2], &same, 12);
    assert_eq!(w.dispute(&smbios(1)).state, Dismissed);

    // A split moves one of them; it stays there too.
    let split = split_in(&w.dai(), device, &[endpoint_id(2)]).unwrap();
    w.take_turns(&[1, 2, 1, 2], &same, 18);
    assert_eq!(
        (w.device_of(1), w.device_of(2)),
        (Some(device), Some(split))
    );
    let row = w.dispute(&smbios(1));
    assert_eq!((row.state, row.devices), (Open, set(&[device, split])));
    w.dismiss(&smbios(1));
    w.take_turns(&[1, 2, 1, 2], &same, 24);
    assert_eq!(w.dispute(&smbios(1)).state, Dismissed);
}

#[test]
fn a_merge_keeps_a_conflict_that_named_one_device() {
    for state in [Open, Acknowledged, Dismissed] {
        let w = world();
        let [one, two, three] = [1, 2, 3].map(|n| w.device_of_mac(n));
        w.put_dispute(&smbios(1), &[two], state);
        w.put_dispute(&smbios(2), &[one, two], state);
        w.put_dispute(&smbios(3), &[two, three], state);
        w.put_dispute(&smbios(4), &[one], state);
        merge_in(&w.dai(), one, &[two]).unwrap();
        let found: Vec<_> = w
            .disputes()
            .into_iter()
            .map(|(id, row)| (id, row.devices, row.version, row.state))
            .collect();
        assert_eq!(
            found,
            [
                (smbios(1), set(&[one]), 2, state),
                (smbios(3), set(&[one, three]), 2, state),
                (smbios(4), set(&[one]), 1, state),
            ]
        );
    }
}

#[test]
fn a_split_takes_the_hardware_no_other_endpoint_has_along() {
    let mut w = world();
    let device = w.device_of_mac(1);
    w.on_device(1, hw(1, Some(1)), device);
    w.reported(2, hw(2, Some(1)), m(2));
    for id in [machine(2), smbios(1)] {
        w.put_dispute(&id, &[device], Open);
    }
    let new = split_in(&w.dai(), device, &[endpoint_id(2)]).unwrap();
    assert_eq!(w.device_of(2), Some(new));
    assert_eq!(w.ids(new), BTreeSet::from([endpoint_id(2), machine(2)]));
    assert_eq!(
        w.ids(device),
        BTreeSet::from([mac_id(1), endpoint_id(1), machine(1), smbios(1)])
    );
    assert_eq!((w.placed(1), w.placed(2)), (false, true));
    // Past ownership moves as in any split, and so does the conflict's end.
    assert_eq!(
        w.identifier(&endpoint_id(2)).unwrap().owner_at(m(0)),
        Some(new)
    );
    assert_eq!(w.dispute(&smbios(1)).devices, set(&[device]));

    // A hardware identifier alone, also one that is shared, moves alone.
    let alone = split_in(&w.dai(), device, &[smbios(1)]).unwrap();
    assert_eq!(w.ids(alone), BTreeSet::from([smbios(1)]));
    assert_eq!(w.disputes(), BTreeMap::new());
    assert_eq!(w.device_of(1), Some(device));
    assert!(!w.placed(1));
}

#[test]
fn a_split_deletes_the_conflicts_of_the_hardware_it_moves_only() {
    let own = hw(2, Some(2));
    // The hardware of endpoint 2, which is on the device of endpoint 1, whose
    // hardware is (1, 1); what is chosen; and the hardware that moves.
    let cases = [
        // An endpoint takes its hardware along.
        (
            own.clone(),
            vec![endpoint_id(2)],
            vec![machine(2), smbios(2)],
        ),
        // Hardware alone, with and without an endpoint that stays and has it.
        (own.clone(), vec![machine(2)], vec![machine(2)]),
        (own.clone(), vec![smbios(2)], vec![smbios(2)]),
        (
            own,
            vec![machine(1), smbios(2)],
            vec![machine(1), smbios(2)],
        ),
        (hw(2, Some(1)), vec![smbios(1)], vec![smbios(1)]),
        // What endpoint 1 has too stays with it.
        (hw(2, Some(1)), vec![endpoint_id(2)], vec![machine(2)]),
        (hw(1, None), vec![endpoint_id(2)], vec![]),
    ];
    for (hardware, chosen, moved) in cases {
        for state in [Open, Acknowledged, Dismissed] {
            for named in [1, 2] {
                let mut w = world();
                let devices = [1, 2].map(|n| w.device_of_mac(n));
                let device = devices[0];
                w.on_device(1, hw(1, Some(1)), device);
                w.reported(2, hardware.clone(), m(2));
                if w.device_of(2).is_none() {
                    w.put_on(2, device, m(2));
                }
                assert_eq!(w.device_of(2), Some(device));
                for id in [machine(1), machine(2), smbios(1), smbios(2)] {
                    w.put_dispute(&id, &devices[..named], state);
                }
                let mut left = w.disputes();
                left.retain(|id, _| !moved.contains(id));

                let new = split_in(&w.dai(), device, &chosen).unwrap();
                let context = format!("{chosen:?} {state:?} {named}");
                assert_eq!(w.disputes(), left, "{context}");
                assert_eq!(
                    w.ids(new),
                    chosen.iter().chain(&moved).cloned().collect(),
                    "{context}"
                );
                assert!(w.ids(new).is_disjoint(&w.ids(device)), "{context}");
            }
        }
    }
}

#[test]
fn a_split_that_leaves_nothing_is_refused_and_writes_nothing() {
    let mut w = world();
    let device = w.device_of_mac(1);
    w.on_device(1, hw(1, Some(1)), device);
    let new = split_in(&w.dai(), device, &[endpoint_id(1)]).unwrap();
    assert_eq!(
        w.ids(new),
        BTreeSet::from([endpoint_id(1), machine(1), smbios(1)])
    );
    let before = w.everything();
    // The hardware goes along, so the endpoint id alone is everything.
    let error = split_in(&w.dai(), new, &[endpoint_id(1)]).unwrap_err();
    assert_eq!(
        error.downcast::<DaiDeviceError>().unwrap(),
        DaiDeviceError::SplitAllIdentifiers
    );
    assert_eq!(w.everything(), before);
}

// ---- Races ----

/// A change that commits while another operation runs.
type Racing = fn(&rocksdb::OptimisticTransactionDB, [Uuid; 2]);

/// Returns a world with endpoint 1 on the first of two devices and an
/// unprocessed report of endpoint 2 on the same hardware, and the devices.
fn before_link() -> (World, [Uuid; 2]) {
    let mut w = world();
    let devices = [1, 2].map(|n| w.device_of_mac(n));
    w.on_device(1, hw(1, Some(1)), devices[0]);
    w.report(2, hw(2, Some(1)), m(5));
    (w, devices)
}

#[test]
fn processing_racing_another_write_has_the_result_of_one_after_the_other() {
    let merge: Racing = |db, [one, two]| {
        merge_in(&open_dai(db), two, &[one]).unwrap();
    };
    let split: Racing = |db, [one, _]| {
        split_in(&open_dai(db), one, &[endpoint_id(1)]).unwrap();
    };
    let reapproval: Racing = |db, _| set_vdi_in(&open_dai(db), 1, true);
    let settings: Racing = |db, _| {
        let dai = open_dai(db);
        let mut stored = dai.settings(CUSTOMER).unwrap();
        stored.device_account_identification = false;
        dai.write(|txn| {
            dai.lock_customer(txn, CUSTOMER)?;
            dai.put_settings(txn, CUSTOMER, &stored)
        })
        .unwrap();
    };
    for (name, racing, linked) in [
        ("merge", merge, true),
        ("split", split, true),
        ("re-approval", reapproval, false),
        ("settings", settings, false),
    ] {
        let (mut w, devices) = before_link();
        set_before_commit_hook(Box::new(move |db| racing(db, devices)));
        w.process(&[2], m(6));
        // The retry finds endpoint 1 where the other write left it.
        let expected = if linked { w.device_of(1) } else { None };
        assert_eq!(w.device_of(2), expected, "{name}");
        if linked {
            assert_ne!(expected, Some(devices[0]), "{name}");
            assert!(w.ids(expected.unwrap()).contains(&endpoint_id(2)));
        }
        assert!(
            w.devices()
                .into_values()
                .all(|row| row.identifiers.iter().all(|id| {
                    w.identifier(id)
                        .unwrap()
                        .device
                        .is_some_and(|holder| w.device(holder).identifiers.contains(id))
                })),
            "{name}"
        );
    }
}

#[test]
fn a_merge_or_split_racing_the_processing_sees_what_it_did() {
    // The merge gives the survivor the endpoint linked meanwhile.
    let (w, [one, two]) = before_link();
    set_before_operation_commit_hook(Box::new(|db| {
        process_in(&open_dai(db), &[2], m(6));
    }));
    merge_in(&w.dai(), two, &[one]).unwrap();
    assert_eq!((w.device_of(1), w.device_of(2)), (Some(two), Some(two)));
    assert!(w.ids(two).contains(&endpoint_id(2)));
    drop(w);

    // The split leaves the hardware the endpoint linked meanwhile has too.
    let (w, [one, _]) = before_link();
    set_before_operation_commit_hook(Box::new(|db| {
        process_in(&open_dai(db), &[2], m(6));
    }));
    let new = split_in(&w.dai(), one, &[endpoint_id(1)]).unwrap();
    assert_eq!((w.device_of(1), w.device_of(2)), (Some(new), Some(one)));
    assert!(w.ids(one).contains(&smbios(1)));
    assert!(w.ids(new).contains(&machine(1)));
}

// ---- Reading ----

#[test]
fn the_endpoints_of_a_device_are_read_with_what_is_known_of_them() {
    let mut w = world();
    let device = w.device_of_mac(1);
    w.on_device(1, hw(1, Some(1)), device);
    w.report(1, hw(1, Some(1)), m(3));
    let off = DaiEndpointReport {
        audit_policy: DaiAuditPolicyState::ManagedByGpo,
        os_family: DaiHostOsFamily::Linux,
        ..report_of(2, hw(2, Some(1)), m(4))
    };
    w.store.store_dai_endpoint_report(&off).unwrap();
    w.process(&[2], m(4));
    w.store.record_dai_duplicate_key(id(2), m(5), m(5)).unwrap();
    let expected = [
        DaiDeviceEndpoint {
            endpoint: id(1),
            host_name: Some("host".to_string()),
            first_report: Some(m(1)),
            last_report: Some(m(3)),
            vdi: DaiVdiState::No,
            audit_policy: Some(DaiAuditPolicyState::Applied),
            os_family: Some(DaiHostOsFamily::Windows),
            key_duplicated_until: None,
        },
        DaiDeviceEndpoint {
            endpoint: id(2),
            host_name: Some("host".to_string()),
            first_report: Some(m(4)),
            last_report: Some(m(4)),
            vdi: DaiVdiState::No,
            audit_policy: Some(DaiAuditPolicyState::ManagedByGpo),
            os_family: Some(DaiHostOsFamily::Linux),
            key_duplicated_until: Some(m(5) + DAY),
        },
    ];
    assert_eq!(w.endpoints_of(device), expected);
    assert_eq!(w.endpoints_of(id(99)), []);
    assert_eq!(w.device_of(99), None);
    assert_eq!(
        w.store.dai_reported_endpoints(CUSTOMER).unwrap(),
        [(1, m(3)), (2, m(4))].map(|(n, received_at)| DaiReportedEndpoint {
            endpoint: id(n),
            received_at,
        })
    );
    // The detail shows the new kinds, and the search does not match them.
    let detail = w.store.dai_device(CUSTOMER, device, NOW).unwrap().unwrap();
    let kinds: BTreeSet<_> = detail
        .identifiers
        .iter()
        .map(|held| held.identifier.kind)
        .collect();
    assert_eq!(kinds.len(), 4);
    for id in w.ids(device) {
        let found = w
            .store
            .dai_search(CUSTOMER, &id.value, false, NOW)
            .unwrap()
            .matches;
        assert_eq!(found.len(), usize::from(id == mac_id(1)), "{id:?}");
    }
}

#[test]
fn windows_endpoints_without_an_audit_policy_are_counted_for_a_day() {
    let w = world();
    let send = |n, audit_policy, os_family, time| {
        let report = DaiEndpointReport {
            audit_policy,
            os_family,
            ..report_of(n, hw(1, None), time)
        };
        w.store.store_dai_endpoint_report(&report).unwrap();
    };
    let count = |now| {
        w.store
            .dai_host_collection_status(CUSTOMER, now)
            .unwrap()
            .windows_audit_policy_off
    };
    let (windows, linux) = (DaiHostOsFamily::Windows, DaiHostOsFamily::Linux);
    send(1, DaiAuditPolicyState::Off, windows, m(0));
    send(2, DaiAuditPolicyState::Off, windows, m(1));
    send(3, DaiAuditPolicyState::Off, linux, m(1));
    for (n, state) in (4..).zip([
        DaiAuditPolicyState::Applied,
        DaiAuditPolicyState::ManagedByGpo,
        DaiAuditPolicyState::Other,
    ]) {
        send(n, state, windows, m(1));
    }
    assert_eq!(count(m(0)), 1);
    assert_eq!(count(m(0) + DAY), 2);
    assert_eq!(count(m(0) + DAY + 1), 1);
    assert_eq!(count(m(1) + DAY + 1), 0);
    // Only the latest report counts.
    send(2, DaiAuditPolicyState::Applied, windows, m(2));
    assert_eq!(count(m(2)), 1);
}

// ---- Retention and deletion ----

#[test]
fn retention_deletes_an_address_period_after_thirty_days_and_nothing_else() {
    let mut w = world();
    for (n, minute) in [(1, 0), (1, 20), (2, 0)] {
        let report = DaiEndpointReport {
            addresses: vec![ip("10.0.0.1")],
            ..report_of(n, hw(1, Some(1)), m(minute))
        };
        w.store.store_dai_endpoint_report(&report).unwrap();
    }
    w.process(&[1, 2], m(20));
    let starts = |n| -> Vec<i64> {
        let periods = w.store.dai_endpoint_addresses(CUSTOMER, id(n)).unwrap();
        periods.iter().map(|period| period.first_seen).collect()
    };
    let others = || FAMILIES.map(|family| w.count(family));
    let before = others();
    w.retention(m(0) + 30 * DAY);
    assert_eq!((starts(1), starts(2)), (vec![m(0), m(20)], vec![m(0)]));
    w.retention(m(0) + 30 * DAY + 1);
    assert_eq!((starts(1), starts(2)), (vec![m(20)], vec![]));
    w.off();
    w.retention(m(0) + 1000 * DAY);
    let after = others();
    assert_eq!(after, [before[0], 0, before[2], before[3]]);
}

#[test]
fn retention_takes_a_vdi_off_its_device_after_the_history_period() {
    let mut w = world();
    w.update_settings(|update| update.history_retention_days = Some(90));
    let device = w.device_of_mac(1);
    w.on_device(1, hw(1, Some(1)), device);
    w.on_device(2, hw(2, Some(2)), device);
    for n in [1, 2] {
        w.place(n);
    }
    set_vdi_in(&w.dai(), 2, true);
    w.process(&[2], m(2));
    w.retention(m(1) + 90 * DAY);
    assert_eq!(w.device_of(2), Some(device));
    assert!(w.placed(2));
    let now = m(1) + 90 * DAY + 1;
    w.retention(now);
    assert_eq!(w.device_of(2), None);
    assert!(!w.placed(2));
    let (_, entry) = w.changes(device).pop().unwrap();
    assert_eq!((entry.source, entry.time), (ChangeSource::Expiry, now));
    // One that is no VDI stays.
    assert_eq!(w.device_of(1), Some(device));
    assert!(w.placed(1));
    assert_eq!(
        w.identifier(&endpoint_id(2)).unwrap().owner_at(now - 1),
        Some(device)
    );
    let before = w.written();
    let dai = w.dai();
    let starts = dai.history_starts(now).unwrap();
    dai.apply_endpoint_retention(now, &starts).unwrap();
    assert_eq!(w.written(), before);

    // It reports again: it has no device, as any new one.
    w.reported(2, hw(2, Some(2)), now + HOUR);
    assert_eq!(w.device_of(2), None);
    // Put on one again, it belongs to that one from its removal on.
    let other = w.device_of_mac(3);
    w.put_on(2, other, now + HOUR);
    let held = w.identifier(&endpoint_id(2)).unwrap();
    assert_eq!(
        (held.owner_at(now - 1), held.owner_at(now + HOUR)),
        (Some(device), Some(other))
    );
}

#[test]
fn a_history_period_saved_while_a_vdi_is_taken_off_counts_from_the_next_run() {
    let retain = |w: &World, now, hook: Option<u32>| {
        let dai = w.dai();
        let starts = dai.history_starts(now).unwrap();
        if let Some(days) = hook {
            set_before_commit_hook(Box::new(move |db| {
                let dai = open_dai(db);
                let mut stored = dai.settings(CUSTOMER).unwrap();
                stored.history_retention_days = days;
                dai.write(|txn| {
                    dai.lock_customer(txn, CUSTOMER)?;
                    dai.put_settings(txn, CUSTOMER, &stored)
                })
                .unwrap();
            }));
        }
        dai.apply_endpoint_retention(now, &starts).unwrap();
    };
    // Saved right before the transaction that takes it off commits, which then
    // runs again.
    for (days, saved) in [(90, 180), (180, 90)] {
        let mut w = world();
        w.update_settings(|update| update.history_retention_days = Some(days));
        let device = w.device_of_mac(1);
        w.on_device(2, hw(2, Some(2)), device);
        w.place(2);
        set_vdi_in(&w.dai(), 2, true);
        let now = m(1) + 100 * DAY;
        retain(&w, now, Some(saved));
        assert_eq!(
            w.dai().settings(CUSTOMER).unwrap().history_retention_days,
            saved
        );
        let stays = days == 180;
        assert_eq!(w.device_of(2), stays.then_some(device));
        assert_eq!(w.placed(2), stays);
        // Placed there again if it was taken off.
        if !stays {
            w.put_on(2, device, now);
            w.place(2);
        }
        retain(&w, now, None);
        assert_eq!(w.device_of(2), (!stays).then_some(device));
        assert_eq!(w.placed(2), !stays);
    }
}

#[test]
fn deleting_a_customer_leaves_none_of_its_endpoint_rows() {
    let mut w = world();
    // Give the other customer rows of all four tables.
    let dai = w.dai();
    let stored = dai.settings(OTHER).unwrap();
    let update = DaiSettingsUpdate {
        device_account_identification: true,
        observation_kinds: stored.enabled_observation_kinds(),
        inactivity_multiplier: 2,
        no_lease_inactivity_secs: 3600,
        evidence_aging_secs: 86_400,
        kerberos_preauth_realms: Vec::new(),
        coverage_alert_percent: None,
        history_retention_days: None,
        host_kinds: None,
    };
    dai.set_settings(OTHER, stored.revision, &update, &m(-60))
        .unwrap();
    dai.write(|txn| dai.set_endpoint_vdi(txn, OTHER, id(THEIRS), false))
        .unwrap();
    let with_address = |n| DaiEndpointReport {
        addresses: vec![ip("10.0.0.1")],
        ..report_of(n, hw(1, Some(1)), m(1))
    };
    for n in [1, 2, THEIRS] {
        w.store.store_dai_endpoint_report(&with_address(n)).unwrap();
    }
    w.process(&[1, 2], m(1));
    w.store
        .process_dai_endpoints(
            OTHER,
            &[id(THEIRS)],
            &mut DaiEndpointReportTimes::default(),
            m(1),
        )
        .unwrap();
    let theirs = w.endpoint_rows_of(OTHER);
    for customer in [CUSTOMER, OTHER] {
        assert!(w.endpoint_rows_of(customer).iter().all(|r| !r.is_empty()));
    }
    // A report arrives, and is processed, right before the settings go.
    set_before_commit_hook(Box::new(move |db| {
        let dai = open_dai(db);
        dai.store_endpoint_report(&with_address(3)).unwrap();
        process_in(&dai, &[3], m(2));
        dai.record_duplicate_key(id(4), m(2), m(2)).unwrap();
        // What a detachment leaves that committed while the devices were being
        // deleted, after they were listed.
        dai.write(|txn| {
            let mut edits = DeviceEdits::default();
            let (new, edit) = edits.create(&endpoint_id(2), m(2));
            edit.mark(ChangeKind::Split, new);
            let row = IdentifierRow {
                device: Some(new),
                last_confirmed: m(2),
                earlier_owners: Vec::new(),
            };
            dai.put_identifier(txn, CUSTOMER, &endpoint_id(2), &row)?;
            dai.record_conflict(txn, CUSTOMER, &smbios(1), [new, new], (m(2), m(2)), m(2))?;
            edits.flush(&dai, txn, CUSTOMER, REPORT, m(2), &Classifier::new(m(2)))
        })
        .unwrap();
    }));
    w.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert!(w.endpoint_rows_of(CUSTOMER).iter().all(Vec::is_empty));
    for family in [
        DAI_DEVICES,
        DAI_DEVICE_IDENTIFIERS,
        DAI_DEVICE_CHANGES,
        DAI_DEVICE_CLASSIFICATION,
        DAI_CONFLICTS,
        DAI_CUSTOMER_SETTINGS,
    ] {
        assert_eq!(w.rows_of(family, CUSTOMER), Vec::new(), "{family}");
    }
    assert_eq!(w.endpoint_rows_of(OTHER), theirs);
    // Nor does one that arrives later leave any.
    w.report(1, hw(1, Some(1)), m(3));
    assert!(w.endpoint_rows_of(CUSTOMER).iter().all(Vec::is_empty));
}

#[test]
fn a_backup_keeps_the_endpoint_tables() {
    let mut w = world();
    let device = w.device_of_mac(1);
    w.on_device(1, hw(1, Some(1)), device);
    let report = DaiEndpointReport {
        addresses: vec![ip("10.0.0.1")],
        ..report_of(1, hw(1, Some(1)), m(2))
    };
    w.store.store_dai_endpoint_report(&report).unwrap();
    let before = w.endpoint_rows_of(CUSTOMER);
    assert!(before.iter().all(|rows| !rows.is_empty()));
    let World { mut f, .. } = w;
    let store = Rc::get_mut(&mut f.store).unwrap();
    store.backup(true, 1).unwrap();
    store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    store.restore_from_latest_backup().unwrap();
    let after: Vec<_> = FAMILIES
        .iter()
        .map(|family| f.rows_of(family, CUSTOMER))
        .collect();
    assert_eq!(after, before);
}

mod link_tests;
mod port_alert_tests;
mod replay_tests;
