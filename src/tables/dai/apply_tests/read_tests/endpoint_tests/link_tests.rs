//! Tests of what the interface and os tables of an endpoint make of its device:
//! the first one, the MACs, the machine account, the host name, and what a
//! detachment and an import do with the MACs.

use review_protocol::types::{
    DaiHostConfirmation, DaiHostInterfaceRow, DaiHostOsRow, DaiHostRows, DaiHostSnapshot,
    DaiHostSnapshotDigest, DaiHostTable,
};

use super::super::super::super::{
    auto_merge::QueueRow,
    device::{DeviceEdit, change_key},
    duplicate_candidate::{DevicePair, set_computed_hook},
    host_mac::{HostMacRow, decode_host_mac_key},
};
use super::*;
use crate::{
    DaiChangeReason, DaiDeviceType, DaiDuplicateCandidateState, DaiDuplicateEvidence,
    DaiHostSnapshotOutcome, DaiMacEndpoint, DaiMergeRun, DaiNameSource, DaiSharedMac,
    tables::{DAI_ACCOUNTS, DAI_HOST_MACS, DAI_MERGE_BLOCKS, DAI_MERGE_QUEUE},
};

mod merge_tests;
mod report_tests;
mod self_report_tests;

const LAN: &str = "ethernet";
const WLAN: &str = "wifi";
const HOST_STATE: ChangeSource = ChangeSource::Observation(16);
/// The three tables of the merges without an operator.
const LINK_FAMILIES: [&str; 3] = [DAI_HOST_MACS, DAI_MERGE_QUEUE, DAI_MERGE_BLOCKS];

// ---- Helpers ----

/// Returns the bytes of the MAC `n` of [`mac`].
fn lan(n: u8) -> [u8; 6] {
    [0x02, 0, 0, 0, 0, n]
}

/// Returns a universally administered MAC, as a `wifi` row needs.
fn wlan(n: u8) -> [u8; 6] {
    [0x00, 0x50, 0x56, 0, 0, n]
}

fn wlan_id(n: u8) -> Identifier {
    Identifier::mac(&format!("00:50:56:00:00:{n:02x}"))
}

fn nics(adapters: &[(&str, [u8; 6])]) -> DaiHostRows {
    DaiHostRows::Interface(
        (0..)
            .zip(adapters)
            .map(|(nth, (kind, mac))| DaiHostInterfaceRow {
                name: format!("if{nth}"),
                r#type: Some((*kind).to_string()),
                mac: Some(*mac),
                up: Some(true),
                address: None,
                prefix_len: None,
                dhcp: None,
                default_route: None,
            })
            .collect(),
    )
}

fn os_rows(role: Option<&str>, domain: Option<&str>) -> DaiHostRows {
    DaiHostRows::Os(vec![DaiHostOsRow {
        name: Some("an OS".to_string()),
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

fn account_id(value: &str) -> Identifier {
    Identifier {
        kind: IdentifierKind::MachineAccount,
        value: value.to_string(),
    }
}

/// Returns the snapshot of a table of endpoint `n` taken at `time`.
fn table_of(n: u128, rows: DaiHostRows, host_name: &str, time: i64) -> DaiHostSnapshot {
    DaiHostSnapshot {
        customer_id: CUSTOMER,
        endpoint: id(n),
        taken_at: time,
        host_name: host_name.to_string(),
        content_hash: format!("{rows:?}"),
        partial: false,
        part: 0,
        part_count: 1,
        rows,
    }
}

fn store_table(dai: &Dai<'_>, snapshot: &DaiHostSnapshot, now: i64) {
    let outcome = dai.store_host_snapshot(snapshot, now).unwrap();
    assert_eq!(outcome, DaiHostSnapshotOutcome::Stored);
}

impl World {
    /// Stores the interface table of endpoint `n` with `adapters`, taken and
    /// received at `time`.
    fn interfaces(&self, n: u128, adapters: &[(&str, [u8; 6])], time: i64) {
        self.interfaces_received(n, adapters, time, time);
    }

    fn interfaces_received(&self, n: u128, adapters: &[(&str, [u8; 6])], taken: i64, now: i64) {
        store_table(&self.dai(), &table_of(n, nics(adapters), "", taken), now);
    }

    fn os_table(&self, n: u128, role: &str, domain: &str, host_name: &str, time: i64) {
        let rows = os_rows(Some(role), Some(domain));
        store_table(&self.dai(), &table_of(n, rows, host_name, time), time);
    }

    /// Has endpoint `n` confirm its stored `table`, received at `time` too.
    fn confirmed(&self, n: u128, table: DaiHostTable, time: i64) {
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

    /// Records that endpoint `n` reported `addr` from `first` to `last`.
    fn had(&self, n: u128, addr: &str, first: i64, last: i64) {
        let key = KeyWriter::default()
            .u32(CUSTOMER)
            .uuid(id(n))
            .ip(ip(addr))
            .i64(first)
            .finish();
        self.put(DAI_ENDPOINT_ADDRESSES, &key, &last);
    }

    /// Creates the device of the MAC `mac` by a lease of `addr` at `time`.
    fn leased(&self, mac: [u8; 6], addr: &'static str, time: i64) -> Uuid {
        let lease = Lease {
            chaddr: mac.to_vec(),
            ..long_ack(time, addr, 0)
        };
        self.applied(A, &lease);
        self.holder(&Identifier::mac(
            &super::super::super::super::observed::mac_text(mac),
        ))
        .unwrap()
    }

    /// Stores and processes a report of endpoint `n` at `time`, of hardware of
    /// its own.
    fn alive(&mut self, n: u128, time: i64) {
        self.reported(n, own_hw(n), time);
    }

    fn holder(&self, id: &Identifier) -> Option<Uuid> {
        self.identifier(id).and_then(|row| row.device)
    }

    /// Changes `device` as `change` says.
    fn edit(&self, device: Uuid, change: impl Fn(&mut DeviceEdit)) {
        let dai = self.dai();
        dai.write(|txn| {
            let mut edits = DeviceEdits::default();
            change(edits.existing(&dai, txn, CUSTOMER, device)?);
            let classifier = Classifier::new(m(0));
            edits.flush(
                &dai,
                txn,
                CUSTOMER,
                ChangeSource::Operator,
                m(0),
                &classifier,
            )
        })
        .unwrap();
    }

    /// Gives `device` the identifier `id`, which no device holds.
    fn give(&self, device: Uuid, id: &Identifier) {
        let dai = self.dai();
        let row = IdentifierRow {
            device: Some(device),
            last_confirmed: m(0),
            earlier_owners: Vec::new(),
        };
        dai.write(|txn| dai.put_identifier(txn, CUSTOMER, id, &row))
            .unwrap();
        self.edit(device, |edit| edit.add_identifier(id));
    }

    /// Returns the stored first and last time endpoint `n` reported each MAC.
    fn macs_of(&self, n: u128) -> BTreeMap<String, (i64, i64)> {
        self.rows_of(DAI_HOST_MACS, CUSTOMER)
            .into_iter()
            .filter_map(|(key, value)| {
                let (mac, endpoint) = decode_host_mac_key(&key).unwrap();
                let row: HostMacRow = deserialize(&value).unwrap();
                (endpoint == id(n)).then_some((mac, (row.first, row.last)))
            })
            .collect()
    }

    fn queue(&self) -> BTreeMap<BTreeSet<Uuid>, QueueRow> {
        self.rows_of(DAI_MERGE_QUEUE, CUSTOMER)
            .into_iter()
            .map(|(key, value)| {
                let pair = DevicePair::decode(&key).unwrap();
                (pair.devices().into(), deserialize(&value).unwrap())
            })
            .collect()
    }

    fn blocks(&self) -> BTreeSet<BTreeSet<Uuid>> {
        self.rows_of(DAI_MERGE_BLOCKS, CUSTOMER)
            .into_iter()
            .map(|(key, _)| DevicePair::decode(&key).unwrap().devices().into())
            .collect()
    }

    /// Returns the state and the evidence of each duplicate candidate.
    fn candidates(&self) -> BTreeMap<BTreeSet<Uuid>, Candidate> {
        self.store
            .dai_duplicate_candidates(CUSTOMER, true, &forward(None, usize::MAX), NOW)
            .unwrap()
            .rows
            .into_iter()
            .map(|pair| {
                let devices = set(&[pair.first.device.device, pair.second.device.device]);
                (devices, (pair.state, pair.evidence))
            })
            .collect()
    }

    fn merge(&self, max_count: usize, now: i64) -> (usize, usize) {
        let DaiMergeRun { merged, left } = self
            .store
            .merge_dai_queued_devices(CUSTOMER, max_count, now)
            .unwrap();
        (merged, left)
    }

    /// Asserts that every identifier a device holds names it as its holder, and
    /// the other way round.
    fn assert_consistent(&self) {
        let devices = self.devices();
        for (device, row) in &devices {
            for id in &row.identifiers {
                assert_eq!(self.holder(id), Some(*device), "{id:?}");
            }
        }
        for (key, value) in self.rows_of(DAI_DEVICE_IDENTIFIERS, CUSTOMER) {
            let row: IdentifierRow = deserialize(&value).unwrap();
            let (_, id) = decode_identifier_key(&key).unwrap();
            if let Some(device) = row.device {
                assert!(devices[&device].identifiers.contains(&id), "{id:?}");
            }
        }
    }
}

type Candidate = (DaiDuplicateCandidateState, BTreeSet<DaiDuplicateEvidence>);

fn own_hw(n: u128) -> DaiEndpointHardware {
    let machine = 100 + u8::try_from(n).unwrap();
    hw(machine, Some(machine))
}

// ---- The MACs endpoints report ----

#[test]
fn the_times_of_a_reported_mac_move_by_more_than_an_hour() {
    let w = world();
    let mac = mac_id(1).value;
    let wired = [(LAN, lan(1))];
    w.interfaces(1, &wired, m(0));
    assert_eq!(w.macs_of(1), BTreeMap::from([(mac.clone(), (m(0), m(0)))]));
    w.confirmed(1, DaiHostTable::Interface, m(60));
    assert_eq!(w.macs_of(1)[&mac], (m(0), m(0)));
    w.confirmed(1, DaiHostTable::Interface, m(60) + 1);
    assert_eq!(w.macs_of(1)[&mac], (m(0), m(60) + 1));

    // One that is gone keeps its row, and one that returns its first time.
    w.interfaces(1, &[(WLAN, wlan(2))], m(130));
    assert_eq!(w.macs_of(1)[&mac], (m(0), m(60) + 1));
    assert_eq!(w.macs_of(1)[&wlan_id(2).value], (m(130), m(130)));
    w.interfaces(1, &wired, m(300));
    assert_eq!(w.macs_of(1)[&mac], (m(0), m(300)));
    // Another table has none.
    let rows = w.macs_of(1);
    w.os_table(1, "member_server", "corp.example", "pc", m(500));
    assert_eq!(w.macs_of(1), rows);
}

#[test]
fn a_duplicated_key_leaves_the_reported_macs_as_they_are() {
    let mut w = world();
    let key = |at| w.store.record_dai_duplicate_key(id(1), at, at).unwrap();
    key(m(0));
    w.interfaces(1, &[(LAN, lan(1))], m(0) + DAY);
    assert_eq!(w.macs_of(1), BTreeMap::new());
    // Nor is there a device by a table from before the end of the mark.
    w.alive(1, m(1) + DAY);
    assert_eq!(w.device_of(1), None);
    w.interfaces(1, &[(LAN, lan(1))], m(0) + DAY + 1);
    assert_eq!(w.macs_of(1).len(), 1);
    w.process(&[1], m(2) + DAY);
    assert!(w.ids(w.device_of(1).unwrap()).contains(&mac_id(1)));

    // A confirmation while a later mark lasts moves nothing.
    let before = w.macs_of(1);
    w.store
        .record_dai_duplicate_key(id(1), m(3) + DAY, m(3) + DAY)
        .unwrap();
    w.confirmed(1, DaiHostTable::Interface, m(200) + DAY);
    assert_eq!(w.macs_of(1), before);
}

#[test]
fn a_table_counts_for_thirty_days() {
    for (age, usable) in [(30 * DAY, true), (30 * DAY + 1, false)] {
        let mut w = world();
        w.interfaces(1, &[(LAN, lan(1))], m(0));
        w.report(1, own_hw(1), m(0) + age);
        w.process(&[1], m(0) + age);
        assert_eq!(w.device_of(1).is_some(), usable, "{age}");
        w.assert_replays_write_nothing(m(0) + age);
    }
}

#[test]
fn a_table_stored_before_the_macs_were_recorded_has_them_recorded() {
    let mut w = world();
    w.interfaces(1, &[(LAN, lan(1))], m(0));
    let expected = w.macs_of(1);
    let dai = w.dai();
    dai.delete_prefix(&dai.host_macs, &customer_key(CUSTOMER))
        .unwrap();
    w.alive(1, m(1));
    assert_eq!(w.macs_of(1), expected);
}

// ---- The first device ----

#[test]
fn an_endpoint_has_no_device_before_its_first_interface_table() {
    let mut w = world();
    let count = |w: &World, now| {
        w.store
            .dai_host_collection_status(CUSTOMER, now)
            .unwrap()
            .endpoints_without_interfaces
    };
    w.os_table(1, "member_server", "corp.example", "pc", m(0));
    w.alive(1, m(1));
    assert_eq!((w.device_of(1), w.count(DAI_DEVICES)), (None, 0));
    assert_eq!((count(&w, m(1)), count(&w, m(1) + DAY)), (1, 1));
    assert_eq!((count(&w, m(0)), count(&w, m(1) + DAY + 1)), (0, 0));

    // It is new at once, with everything its tables tell, and not in the feed.
    w.interfaces(1, &[(LAN, lan(1)), (WLAN, wlan(2))], m(2));
    w.process(&[1], m(3));
    let device = w.device_of(1).unwrap();
    assert_eq!(count(&w, m(3)), 0);
    let expected = BTreeSet::from([
        endpoint_id(1),
        machine(101),
        smbios(101),
        mac_id(1),
        wlan_id(2),
        account_id("PC$@CORP.EXAMPLE"),
    ]);
    assert_eq!(w.ids(device), expected);
    let [(1, created)] = &w.changes(device)[..] else {
        panic!("a new device has one entry");
    };
    assert_eq!(
        (created.kind, created.source, created.time),
        (ChangeKind::Created, HOST_STATE, m(2))
    );
    assert_eq!(w.feed_rows(), []);
    w.assert_consistent();
    w.assert_replays_write_nothing(m(4));
}

#[test]
fn a_table_without_macs_gives_a_new_device_at_once() {
    let mut w = world();
    w.interfaces(1, &[], m(0));
    w.interfaces(2, &[("virtual", lan(2))], m(0));
    for n in [1, 2] {
        w.alive(n, m(1));
        let device = w.device_of(n).unwrap();
        assert!(
            w.ids(device)
                .iter()
                .all(|id| id.kind != IdentifierKind::Mac)
        );
    }
    w.assert_replays_write_nothing(m(2));
}

#[test]
fn a_reinstalled_endpoint_needs_no_table() {
    let mut w = world();
    w.interfaces(1, &[(LAN, lan(1))], m(0));
    w.reported(1, hw(1, Some(1)), m(1));
    let device = w.device_of(1).unwrap();
    w.reported(2, hw(1, Some(1)), m(60));
    assert_eq!(w.device_of(2), Some(device));
    // Nor does a MAC of another device move it.
    let other = w.leased(lan(2), "10.0.0.2", m(61));
    w.had(2, "10.0.0.2", m(61), m(62));
    w.interfaces(2, &[(LAN, lan(2))], m(62));
    w.process(&[2], m(63));
    assert_eq!(w.device_of(2), Some(device));
    assert_eq!(
        w.queue().into_keys().collect::<Vec<_>>(),
        [set(&[device, other])]
    );
}

/// Returns a world where endpoint 1 reports the MAC of a device, seen at an
/// address it had, with a stored and unprocessed report.
fn plugged_in() -> (World, Uuid) {
    let w = world();
    let device = w.leased(lan(1), "10.0.0.1", m(0));
    w.had(1, "10.0.0.1", m(0), m(5));
    w.interfaces(1, &[(LAN, lan(1))], m(5));
    w.report(1, own_hw(1), m(5));
    (w, device)
}

#[test]
fn an_endpoint_goes_to_the_device_that_holds_its_mac() {
    let (mut w, device) = plugged_in();
    w.process(&[1], m(6));
    assert_eq!(w.device_of(1), Some(device));
    let expected = [mac_id(1), endpoint_id(1), machine(101), smbios(101)];
    assert_eq!(w.ids(device), BTreeSet::from(expected));
    assert_eq!(
        (w.queue(), w.candidates()),
        (BTreeMap::new(), BTreeMap::new())
    );
    w.assert_consistent();
    w.assert_replays_write_nothing(m(7));
    drop(w);

    // Also to one that is ignored or hidden.
    for ignored in [true, false] {
        let (mut w, device) = plugged_in();
        w.edit(device, |edit| {
            if ignored {
                edit.set_verdict(Verdict::Ignored);
            } else {
                edit.set_activity(Activity::Hidden);
            }
        });
        w.process(&[1], m(6));
        assert_eq!(w.device_of(1), Some(device));
    }
}

#[test]
fn only_an_endpoint_that_is_no_vdi_brings_its_hardware() {
    for vdi in [DaiVdiState::No, DaiVdiState::Yes, DaiVdiState::Unknown] {
        // By a MAC, for a new device, and, for a VDI, where one was before.
        for step in [1, 2, 4] {
            if step == 1 && vdi != DaiVdiState::Yes {
                continue;
            }
            let (mut w, holder) = plugged_in();
            if step == 1 {
                set_vdi_in(&w.dai(), 2, true);
                w.reported(2, own_hw(2), m(1));
                w.put_on(2, holder, m(1));
            } else if step == 4 {
                w.interfaces(1, &[(LAN, lan(9))], m(6));
            }
            let dai = w.dai();
            dai.write(|txn| {
                let key = endpoint_key(CUSTOMER, id(1));
                let mut row = dai.endpoint_in(txn, CUSTOMER, id(1))?;
                row.vdi = vdi;
                Dai::put_row(txn, &dai.endpoints, &key, &row)
            })
            .unwrap();
            w.process(&[1], m(7));
            let device = w.device_of(1).unwrap();
            assert_eq!(device == holder, step != 4, "{vdi:?} {step}");
            let has = w
                .ids(device)
                .iter()
                .any(|id| id.kind.is_endpoint_hardware());
            assert_eq!(has, vdi == DaiVdiState::No, "{vdi:?} {step}");
        }
    }
}

#[test]
fn an_endpoint_waits_a_day_for_evidence() {
    for restarted in [false, true] {
        // The table is a day old when it is received.
        let mut w = world();
        let holder = w.leased(lan(1), "10.0.0.1", m(0));
        w.interfaces_received(1, &[(LAN, lan(1))], m(0) - DAY, m(10));
        w.had(1, "192.168.0.7", m(30), m(35));
        w.alive(1, m(40));
        assert_eq!(w.device_of(1), None);
        if restarted {
            w.times = DaiEndpointReportTimes::default();
        }
        w.process(&[1], m(10) + DAY - 1);
        assert_eq!(w.device_of(1), None);
        // A wait changes nothing.
        w.assert_replays_write_nothing(m(10) + DAY - 1);
        w.process(&[1], m(10) + DAY);
        let device = w.device_of(1).unwrap();
        assert_ne!(device, holder);
        assert_eq!(
            (w.queue(), w.candidates()),
            (BTreeMap::new(), BTreeMap::new())
        );
        assert_eq!(w.holder(&mac_id(1)), Some(holder));
        w.assert_replays_write_nothing(m(11) + DAY);
    }
}

#[test]
fn a_confirmation_that_makes_a_table_usable_starts_the_wait() {
    let confirmed = m(90);
    // The table is too old when it is received, or its key counts as duplicated.
    for duplicated in [false, true] {
        for restarted in [false, true] {
            let mut w = world();
            let holder = w.leased(lan(1), "10.0.0.1", m(0));
            let taken = if duplicated {
                w.store
                    .record_dai_duplicate_key(id(1), m(5) - DAY, m(5) - DAY)
                    .unwrap();
                m(4)
            } else {
                m(0) - 31 * DAY
            };
            w.interfaces_received(1, &[(LAN, lan(1))], taken, m(10));
            let received = |w: &World| {
                let row = w.dai().endpoint_row(CUSTOMER, id(1)).unwrap().unwrap();
                row.interfaces_received
            };
            assert_eq!(received(&w), None);
            w.confirmed(1, DaiHostTable::Interface, confirmed);
            assert_eq!(received(&w), Some(confirmed), "{duplicated}");
            if restarted {
                // Processed during the wait, and again after a restart.
                w.alive(1, confirmed + DAY - 1);
                assert_eq!(w.device_of(1), None);
                w.times = DaiEndpointReportTimes::default();
                w.process(&[1], confirmed + DAY);
            } else {
                // First processed when the wait is over.
                w.alive(1, confirmed + DAY + HOUR);
            }
            let device = w.device_of(1).unwrap();
            assert_ne!(device, holder);
            assert_eq!(w.holder(&mac_id(1)), Some(holder));
            w.assert_replays_write_nothing(confirmed + DAY + HOUR);
        }
    }
}

#[test]
fn an_endpoint_waits_only_for_a_device_that_lacks_nothing_but_evidence() {
    // Without and with a MAC that the endpoint never reported.
    for unfit in [false, true] {
        let mut w = world();
        let holder = w.leased(lan(1), "10.0.0.1", m(0));
        if unfit {
            w.give(holder, &mac_id(7));
        }
        w.interfaces(1, &[(LAN, lan(1))], m(10));
        w.alive(1, m(11));
        assert_eq!(w.device_of(1).is_some(), unfit);
        assert_ne!(w.device_of(1), Some(holder));
        assert_eq!(
            (w.queue(), w.candidates()),
            (BTreeMap::new(), BTreeMap::new())
        );
        w.assert_replays_write_nothing(m(12));
    }
}

#[test]
fn evidence_that_arrives_during_the_wait_links_the_endpoint() {
    let mut w = world();
    let holder = w.leased(lan(1), "10.0.0.1", m(0));
    w.interfaces(1, &[(LAN, lan(1))], m(10));
    w.alive(1, m(11));
    assert_eq!(w.device_of(1), None);
    w.applied(A, &long_ack(m(30), "10.0.0.1", 1));
    w.had(1, "10.0.0.1", m(30), m(75));
    w.process(&[1], m(40));
    assert_eq!(w.device_of(1), None);
    w.confirmed(1, DaiHostTable::Interface, m(71));
    w.process(&[1], m(72));
    assert_eq!(w.device_of(1), Some(holder));
}

#[test]
fn a_vdi_that_comes_back_stays_one_device() {
    let mut w = world();
    let mut devices = BTreeSet::new();
    for n in 1..=4 {
        set_vdi_in(&w.dai(), n, true);
        let start = m(0) + i64::try_from(n).unwrap() * DAY;
        w.interfaces(n, &[(LAN, lan(1))], start);
        w.alive(n, start + MINUTE);
        w.alive(n, start + HOUR);
        devices.insert(w.device_of(n).unwrap());
    }
    assert_eq!(devices.len(), 1);
    let device = devices.pop_first().unwrap();
    assert_eq!(w.endpoints_of(device).len(), 4);
    assert_eq!(w.candidates(), BTreeMap::new());
    w.assert_replays_write_nothing(m(70) + 4 * DAY);
}

#[test]
fn a_vdi_comes_back_only_where_all_others_are_vdis_that_are_gone() {
    // The VDI state of the new endpoint, of the old one, when that reported
    // last, the adapter, and whether the new one is put on the device.
    let (yes, no) = (Some(true), Some(false));
    for (new, old, last, adapter, joins) in [
        (yes, yes, 5, LAN, true),
        (yes, yes, 10, LAN, false),
        (yes, yes, 20, LAN, false),
        (yes, yes, 5, WLAN, false),
        (yes, no, 5, LAN, false),
        (yes, None, 5, LAN, false),
        (no, yes, 5, LAN, false),
        (None, yes, 5, LAN, false),
        (yes, yes, i64::MIN, LAN, false),
    ] {
        let case = (new, old, last, adapter, joins);
        let mut w = world();
        let mac = wlan(1);
        let holder = w.leased(mac, "10.0.0.1", m(0));
        if last != i64::MIN {
            w.report(2, own_hw(2), m(1));
            w.process(&[2], m(1));
            w.put_on(2, holder, m(1));
            w.report(2, own_hw(2), m(last));
        }
        let dai = w.dai();
        for (n, vdi) in [(1, new), (2, old)] {
            let state = match vdi {
                Some(true) => DaiVdiState::Yes,
                Some(false) => DaiVdiState::No,
                None => DaiVdiState::Unknown,
            };
            dai.write(|txn| {
                let mut row = dai.endpoint_in(txn, CUSTOMER, id(n))?;
                row.vdi = state;
                Dai::put_row(txn, &dai.endpoints, &endpoint_key(CUSTOMER, id(n)), &row)
            })
            .unwrap();
        }
        w.interfaces(1, &[(adapter, mac)], m(10));
        w.report(1, own_hw(1), m(10));
        w.process(&[1], m(11) + 2 * DAY);
        let device = w.device_of(1).unwrap();
        assert_eq!(device == holder, joins, "{case:?}");
    }
}

#[test]
fn of_several_former_devices_of_a_vdi_the_first_created_is_taken() {
    let mut w = world();
    let later = w.leased(lan(1), "10.0.0.1", m(3));
    let earlier = w.leased(lan(2), "10.0.0.2", m(2));
    for (n, device) in [(2, later), (3, earlier)] {
        set_vdi_in(&w.dai(), n, true);
        w.reported(n, own_hw(n), m(4));
        w.put_on(n, device, m(4));
    }
    set_vdi_in(&w.dai(), 1, true);
    w.interfaces(1, &[(LAN, lan(1)), (LAN, lan(2))], m(10));
    w.alive(1, m(10));
    assert_eq!(w.device_of(1), Some(earlier));
}

// ---- MACs, machine accounts and names ----

#[test]
fn a_free_mac_goes_to_the_first_device_and_stays() {
    let mut w = world();
    for n in [1, 2] {
        w.interfaces(
            n,
            &[(LAN, lan(9)), (LAN, lan(u8::try_from(n).unwrap()))],
            m(0),
        );
        w.alive(n, m(1));
    }
    let [one, two] = [1, 2].map(|n| w.device_of(n).unwrap());
    assert_ne!(one, two);
    assert_eq!(w.holder(&mac_id(9)), Some(one));
    assert_eq!(
        (w.queue(), w.candidates()),
        (BTreeMap::new(), BTreeMap::new())
    );
    // Its new MAC is attached when the table changes, as a change of it.
    w.interfaces(2, &[(WLAN, wlan(3))], m(5));
    w.process(&[2], m(6));
    assert_eq!(w.holder(&wlan_id(3)), Some(two));
    assert_eq!(w.holder(&mac_id(2)), Some(two));
    let (_, entry) = w.changes(two).pop().unwrap();
    assert_eq!((entry.source, entry.time), (HOST_STATE, m(5)));
    w.assert_replays_write_nothing(m(7));
}

#[test]
fn a_machine_account_is_attached_for_windows_only_and_disputed_if_held() {
    let value = "PC1$@CORP.EXAMPLE";
    for family in [DaiHostOsFamily::Windows, DaiHostOsFamily::Linux] {
        for held in [false, true] {
            let mut w = world();
            let holder = w.leased(lan(8), "10.0.0.8", m(0));
            if held {
                w.give(holder, &account_id(value));
            }
            w.interfaces(1, &[(LAN, lan(1))], m(1));
            w.os_table(
                1,
                "member_workstation",
                "corp.example",
                "pc1.corp.example",
                m(2),
            );
            let report = DaiEndpointReport {
                os_family: family,
                ..report_of(1, own_hw(1), m(3))
            };
            w.store.store_dai_endpoint_report(&report).unwrap();
            w.process(&[1], m(3));
            let device = w.device_of(1).unwrap();
            let windows = family == DaiHostOsFamily::Windows;
            let expected = match (held, windows) {
                (true, _) => Some(holder),
                (false, true) => Some(device),
                (false, false) => None,
            };
            assert_eq!(w.holder(&account_id(value)), expected);
            if held && windows {
                let row = w.dispute(&account_id(value));
                assert_eq!(row.devices, set(&[holder, device]));
                assert_eq!((row.first, row.last, row.state), (m(2), m(2), Open));
                assert_eq!(w.feed_rows().len(), 1);
            } else {
                assert_eq!(w.disputes(), BTreeMap::new());
            }
            w.assert_replays_write_nothing(m(4));
        }
    }
}

#[test]
fn an_earlier_machine_account_stays_and_an_account_row_gets_the_device() {
    let mut w = world();
    // The account is known from a logon, without a device.
    w.enqueue(A, &verified("10.0.0.77", "pc2$"), m(0), m(0));
    w.apply_all();
    assert_eq!(w.count(DAI_ACCOUNTS), 1);
    w.interfaces(1, &[(LAN, lan(1))], m(1));
    w.os_table(1, "member_server", "corp.example", "pc1", m(1));
    w.alive(1, m(2));
    w.os_table(1, "member_server", "corp.example", "pc2", m(10));
    w.process(&[1], m(11));
    let device = w.device_of(1).unwrap();
    for value in ["PC1$@CORP.EXAMPLE", "PC2$@CORP.EXAMPLE"] {
        assert_eq!(w.holder(&account_id(value)), Some(device), "{value}");
    }
    let (_, value) = w.rows_of(DAI_ACCOUNTS, CUSTOMER).remove(0);
    let row: super::super::super::super::account::AccountRow = deserialize(&value).unwrap();
    assert_eq!(row.machine_device, Some(device));
}

#[test]
fn the_host_name_is_that_of_the_table_taken_later() {
    let mut w = world();
    let name = |w: &World| {
        let device = w.f.device(w.device_of(1).unwrap());
        device.representative_name().map(str::to_string)
    };
    let send = |w: &World, rows, host_name, time| {
        store_table(&w.dai(), &table_of(1, rows, host_name, time), time);
    };
    send(&w, nics(&[(LAN, lan(1))]), "by-interface", m(1));
    send(&w, os_rows(None, None), "by-os", m(0));
    w.alive(1, m(2));
    assert_eq!(name(&w).as_deref(), Some("by-interface"));
    send(&w, os_rows(None, None), "by-os", m(3));
    w.process(&[1], m(4));
    assert_eq!(name(&w).as_deref(), Some("by-os"));
    // A confirmation of the table taken earlier does not bring its name back.
    w.confirmed(1, DaiHostTable::Interface, m(90));
    w.process(&[1], m(91));
    assert_eq!(name(&w).as_deref(), Some("by-os"));
    w.assert_replays_write_nothing(m(92));

    // Between the DHCP name and the operator's.
    let device = w.device_of(1).unwrap();
    w.edit(device, |edit| {
        edit.add_name("by-dhcp", NameSource::Dhcp, m(500));
    });
    assert_eq!(name(&w).as_deref(), Some("by-os"));
    let detail = w.store.dai_device(CUSTOMER, device, NOW).unwrap().unwrap();
    let sources: Vec<_> = detail.names.iter().map(|name| name.source).collect();
    let host = DaiNameSource::Host;
    assert_eq!(sources, [host, host, DaiNameSource::Dhcp]);
    w.edit(device, |edit| edit.set_operator_name(Some("mine"), m(0)));
    assert_eq!(name(&w).as_deref(), Some("mine"));
    // It expires like the DHCP name, by the time it was last sent.
    w.edit(device, |edit| edit.set_operator_name(None, m(0)));
    w.retention(m(90) + 180 * DAY);
    assert_eq!(name(&w).as_deref(), Some("by-os"));
    w.retention(m(90) + 180 * DAY + 1);
    assert_eq!(name(&w).as_deref(), Some("by-dhcp"));
}

#[test]
fn a_name_a_late_snapshot_brings_back_is_the_latest() {
    // Whichever table was confirmed after the late snapshot was taken.
    for confirmed in [DaiHostTable::Interface, DaiHostTable::Os] {
        for restarted in [false, true] {
            let mut w = world();
            let name = |w: &World| {
                let device = w.f.device(w.device_of(1).unwrap());
                device.representative_name().map(str::to_string)
            };
            let os = |w: &World, domain, host_name, taken, now| {
                let rows = os_rows(None, Some(domain));
                store_table(&w.dai(), &table_of(1, rows, host_name, taken), now);
            };
            let rows = nics(&[(LAN, lan(1))]);
            store_table(&w.dai(), &table_of(1, rows, "a", m(1)), m(1));
            w.alive(1, m(2));
            assert_eq!(name(&w).as_deref(), Some("a"));
            os(&w, "one", "b", m(3), m(3));
            w.process(&[1], m(3));
            assert_eq!(name(&w).as_deref(), Some("b"));
            w.confirmed(1, confirmed, m(90));
            w.process(&[1], m(90));
            assert_eq!(name(&w).as_deref(), Some("b"));
            if restarted {
                w.times = DaiEndpointReportTimes::default();
            }

            os(&w, "two", "a", m(4), m(91));
            w.process(&[1], m(91));
            assert_eq!(name(&w).as_deref(), Some("a"), "{confirmed:?}");
            w.assert_replays_write_nothing(m(92));
            // And once more the other way round.
            os(&w, "three", "b", m(5), m(93));
            w.process(&[1], m(93));
            assert_eq!(name(&w).as_deref(), Some("b"), "{confirmed:?}");
            w.assert_replays_write_nothing(m(94));
        }
    }
}

#[test]
fn a_host_name_makes_no_duplicate_candidate() {
    let mut w = world();
    for n in [1, 2] {
        let rows = nics(&[(LAN, lan(u8::try_from(n).unwrap()))]);
        store_table(&w.dai(), &table_of(n, rows, "same", m(0)), m(0));
        w.alive(n, m(1));
    }
    w.store
        .find_dai_duplicate_candidates(CUSTOMER, m(2))
        .unwrap();
    assert_eq!(w.candidates(), BTreeMap::new());
}

// ---- Detaching and importing ----

#[test]
fn a_detachment_moves_the_macs_only_that_endpoint_reported() {
    let mut w = world();
    let same = hw(1, Some(1));
    let device = w.leased(lan(1), "10.0.0.1", m(0));
    for (n, addr) in [(2, "10.0.0.2"), (3, "10.0.0.3"), (4, "10.0.0.4")] {
        let other = w.leased(lan(n), addr, m(1));
        merge_in(&w.dai(), device, &[other]).unwrap();
    }
    w.on_device(1, same.clone(), device);
    w.reported(2, same.clone(), m(2));
    // MAC 2 is of endpoint 2 alone, 3 of both, 1 of the other and 4 of none.
    w.interfaces(1, &[(LAN, lan(1)), (LAN, lan(3))], m(2));
    w.interfaces(2, &[(LAN, lan(2)), (LAN, lan(3))], m(2));
    w.reported(1, same.clone(), m(4));
    w.report(2, same, m(5));
    let now = m(6);
    w.process(&[2], now);
    let new = w.device_of(2).unwrap();
    assert_ne!(new, device);
    assert_eq!(w.ids(new), BTreeSet::from([endpoint_id(2), mac_id(2)]));
    for n in [1, 3, 4] {
        assert_eq!(w.holder(&mac_id(n)), Some(device), "{n}");
    }
    let held = w.identifier(&mac_id(2)).unwrap();
    assert_eq!(
        (held.owner_at(now - 1), held.owner_at(now)),
        (Some(device), Some(new))
    );
    assert_eq!(w.spans("10.0.0.2"), [(m(1), Some(now))]);
    assert_eq!(w.spans("10.0.0.3"), [(m(1), None)]);
    assert_eq!(w.blocks(), BTreeSet::new());
    w.assert_consistent();

    // A late observation from before it is of the old device and moves no end.
    let ended = |w: &World| {
        let row = w.binding("10.0.0.2", m(1));
        (row.device, row.end, row.end_estimated)
    };
    // What makes the next one late.
    w.applied(B, &long_ack(m(30), "10.0.0.2", 7));
    w.applied(A, &long_ack(m(3), "10.0.0.2", 2));
    assert_eq!(w.binding("10.0.0.2", m(1)).last_strong, m(3));
    assert_eq!(ended(&w), (device, Some(now), false));
    // One from after it is of the new one, up to the next.
    w.applied(A, &long_ack(m(20), "10.0.0.2", 2));
    assert_eq!(ended(&w), (device, Some(now), false));
    let after = w.binding("10.0.0.2", m(20));
    assert_eq!((after.device, after.end), (new, Some(m(30))));
    assert_eq!(w.spans("10.0.0.2").len(), 3);
}

#[test]
fn an_endpoint_a_report_moves_has_its_tables_gone_by_again() {
    // Detached after its tables were gone by, the endpoint is on a new device,
    // which gets its name then and not only after a restart.
    let mut w = world();
    let same = hw(1, Some(1));
    let device = w.leased(lan(1), "10.0.0.1", m(0));
    w.on_device(1, same.clone(), device);
    w.reported(2, same.clone(), m(2));
    assert_eq!(w.device_of(2), Some(device));
    let table = table_of(2, nics(&[(LAN, lan(2))]), "pc2", m(2));
    store_table(&w.dai(), &table, m(2));
    w.process(&[2], m(3));
    assert_eq!(w.holder(&mac_id(2)), Some(device));
    w.reported(1, same.clone(), m(4));
    w.reported(2, same, m(5));
    let new = w.device_of(2).unwrap();
    assert_ne!(new, device);
    assert_eq!(w.device(new).representative_name(), Some("pc2"));
    w.assert_replays_write_nothing(m(6));

    // Linked by its hardware during a wait, it has the MACs at once.
    let mut w = world();
    let holder = w.leased(lan(1), "10.0.0.1", m(0));
    let old = w.leased(lan(3), "10.0.0.3", m(0));
    w.on_device(1, hw(1, Some(1)), old);
    w.interfaces(2, &[(LAN, lan(1)), (LAN, lan(4))], m(50));
    w.reported(2, hw(2, Some(2)), m(50));
    assert_eq!(w.device_of(2), None);
    w.reported(2, hw(1, Some(1)), m(60));
    assert_eq!(w.device_of(2), Some(old));
    assert_eq!(w.holder(&mac_id(1)), Some(holder));
    assert_eq!(w.holder(&mac_id(4)), Some(old));
    w.assert_replays_write_nothing(m(61));
}

#[test]
fn a_replayed_extension_after_a_detachment_starts_a_binding_of_its_own() {
    // The old device keeps another MAC, seen at the same address afterwards.
    let mut w = world();
    let same = hw(1, Some(1));
    let device = w.leased(lan(1), "10.0.0.1", m(0));
    let other = w.leased(lan(2), "10.0.0.2", m(1));
    merge_in(&w.dai(), device, &[other]).unwrap();
    w.on_device(1, same.clone(), device);
    w.reported(2, same.clone(), m(2));
    w.interfaces(2, &[(LAN, lan(2))], m(2));
    w.reported(1, same.clone(), m(4));
    w.report(2, same, m(5));
    w.process(&[2], m(6));
    w.applied(A, &long_ack(m(10), "10.0.0.2", 1));
    let expected = [(m(1), Some(m(6))), (m(10), None)];
    assert_eq!(w.spans("10.0.0.2"), expected);
    w.applied(B, &long_ack(m(3), "10.0.0.2", 2));
    assert_eq!(w.spans("10.0.0.2"), expected);
    // An import, which ends no binding, still has none ended by a replay.
    w.applied(A, &long_ack(m(11), "10.0.0.5", 1));
    w.dai()
        .import_devices(CUSTOMER, &[import_row("asset", &[1], &[])], &m(12))
        .unwrap();
    w.dai()
        .import_devices(CUSTOMER, &[import_row("asset", &[], &[])], &m(13))
        .unwrap();
    assert_eq!(w.holder(&mac_id(1)), None);
    w.applied(B, &dns_free_ack(m(9)));
    assert_eq!(w.spans("10.0.0.5"), [(m(9), None)]);
}

/// Returns an ACK of MAC 1 at the address of the import above.
fn dns_free_ack(time: i64) -> Lease {
    long_ack(time, "10.0.0.5", 1)
}

#[test]
fn an_import_keeps_the_macs_an_endpoint_of_the_device_still_reports() {
    for (age, kept) in [(30 * DAY, true), (30 * DAY + 1, false)] {
        let mut w = world();
        w.interfaces(1, &[(LAN, lan(1)), (LAN, lan(2))], m(0));
        w.alive(1, m(1));
        // Another endpoint reported MAC 3, which the device got from elsewhere.
        w.interfaces(2, &[(LAN, lan(3))], m(0) + age);
        let device = w.device_of(1).unwrap();
        let other = w.leased(lan(3), "10.0.0.3", m(2));
        merge_in(&w.dai(), device, &[other]).unwrap();
        let row = import_row("asset", &[1], &[]);
        for _ in 0..2 {
            w.dai()
                .import_devices(CUSTOMER, std::slice::from_ref(&row), &(m(0) + age))
                .unwrap();
        }
        assert_eq!(w.holder(&mac_id(2)), kept.then_some(device), "{age}");
        assert_eq!(w.holder(&mac_id(3)), None);
        assert_eq!(w.holder(&mac_id(1)), Some(device));
        w.assert_consistent();
    }
}

// ---- Reads and stored forms ----

#[test]
fn the_macs_shared_with_other_devices_are_listed() {
    let mut w = world();
    w.interfaces(1, &[(LAN, lan(1)), (LAN, lan(9))], m(0));
    w.interfaces(2, &[(LAN, lan(2)), (LAN, lan(9))], m(0));
    w.interfaces(3, &[(LAN, lan(9))], m(0) + DAY);
    // Endpoint 4 has no device.
    w.interfaces(4, &[(LAN, lan(9)), (LAN, lan(1))], m(0));
    for n in [1, 2, 3] {
        w.alive(n, m(1) + DAY);
    }
    let [one, two, three] = [1, 2, 3].map(|n| w.device_of(n).unwrap());
    let shared = |device, now| w.store.dai_shared_macs(CUSTOMER, device, now).unwrap();
    let of = |endpoint: u128, others: &[(u128, Uuid)]| DaiSharedMac {
        mac: mac_id(9).value,
        endpoints: vec![id(endpoint)],
        others: others
            .iter()
            .map(|&(n, device)| DaiMacEndpoint {
                endpoint: id(n),
                device,
            })
            .collect(),
    };
    let now = m(0) + 30 * DAY;
    assert_eq!(shared(one, now), [of(1, &[(2, two), (3, three)])]);
    assert_eq!(shared(three, now), [of(3, &[(1, one), (2, two)])]);
    assert_eq!(shared(one, now + 1), []);
    assert_eq!(shared(id(99), now), []);
    // An old id is followed, and what one device shares with itself is not.
    merge_in(&w.dai(), one, &[two]).unwrap();
    let both = DaiSharedMac {
        endpoints: vec![id(1), id(2)],
        ..of(1, &[(3, three)])
    };
    assert_eq!(shared(two, now), [both]);
}

#[test]
fn a_change_stored_without_a_reason_is_read() {
    let w = world();
    let device = w.device_of_mac(1);
    let stored = w.changes(device).remove(0).1;
    assert_eq!(stored.reason, None);
    let key = change_key(CUSTOMER, device, 1);
    let mut value = crate::tables::serialize(&stored).unwrap();
    assert_eq!(value.pop(), Some(0));
    let db = w.db();
    db.put_cf(db.cf_handle(DAI_DEVICE_CHANGES).unwrap(), key, value)
        .unwrap();
    let history = w.history(device);
    assert_eq!((history.len(), history[0].time), (1, stored.time));
    assert_eq!(history[0].reason, None);
    w.retention(m(0) + 181 * DAY);
    assert_eq!(
        w.history(device).iter().filter(|c| c.version == 1).count(),
        0
    );
}

#[test]
fn a_run_reads_a_change_stored_without_a_reason_meanwhile() {
    let w = world();
    let [one, two] = [1, 2].map(|n| w.device_of_mac(n));
    for device in [one, two] {
        w.edit(device, |edit| edit.add_name("pc", NameSource::Dhcp, m(0)));
    }
    let key = change_key(CUSTOMER, one, w.device(one).version + 1);
    let mut value = crate::tables::serialize(&w.changes(one).remove(0).1).unwrap();
    value.pop();
    set_computed_hook(Box::new(move |db| {
        let dai = open_dai(db);
        dai.write(|txn| {
            let mut row = dai.device_in(txn, CUSTOMER, one)?.unwrap();
            row.version += 1;
            Dai::put_row(txn, &dai.devices, &device_key(CUSTOMER, one), &row)
        })
        .unwrap();
        db.put_cf(db.cf_handle(DAI_DEVICE_CHANGES).unwrap(), &key, &value)
            .unwrap();
    }));
    w.store
        .find_dai_duplicate_candidates(CUSTOMER, m(1))
        .unwrap();
    assert_eq!(w.candidates().len(), 1);
}

#[test]
fn an_endpoint_row_of_an_earlier_form_is_read() {
    let mut w = world();
    let key = endpoint_key(CUSTOMER, id(1));
    let full = w.rows_of(DAI_ENDPOINTS, CUSTOMER)[0].1.to_vec();
    // Release 0.99.0 wrote four fields less, and 0.99.1 three.
    for missing in 1..=4 {
        let short = &full[..full.len() - missing];
        let db = w.db();
        db.put_cf(db.cf_handle(DAI_ENDPOINTS).unwrap(), &key, short)
            .unwrap();
        let row = w.dai().endpoint_row(CUSTOMER, id(1)).unwrap().unwrap();
        assert_eq!(row.vdi, DaiVdiState::No);
    }
    let db = w.db();
    db.put_cf(
        db.cf_handle(DAI_ENDPOINTS).unwrap(),
        &key,
        &full[..full.len() - 5],
    )
    .unwrap();
    assert!(w.dai().endpoint_row(CUSTOMER, id(1)).is_err());
    db.put_cf(
        db.cf_handle(DAI_ENDPOINTS).unwrap(),
        &key,
        &full[..full.len() - 4],
    )
    .unwrap();
    w.interfaces(1, &[(LAN, lan(1))], m(0));
    w.alive(1, m(1));
    assert!(w.device_of(1).is_some());
}

/// Returns the reason of a merge that endpoint `n` led to by reporting `mac`.
fn reason_of(n: u128, mac: &Identifier) -> DaiChangeReason {
    DaiChangeReason {
        endpoint: id(n),
        mac: mac.value.clone(),
    }
}

/// Returns `device_type` as an operator sets it.
fn typed(device_type: DaiDeviceType) -> crate::DaiOperatorClassification {
    crate::DaiOperatorClassification {
        device_type: Some(device_type),
        ..crate::DaiOperatorClassification::default()
    }
}
