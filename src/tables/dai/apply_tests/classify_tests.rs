//! Tests of the stored device classifications: what computes a device, the
//! history it leaves, the races it survives and the reads that show it.

mod check_tests;
mod dhcp_server_tests;
mod feed_tests;
mod fingerprint_tests;
mod override_tests;
mod product_tests;
mod recompute_tests;
mod shared_ip_tests;

use std::sync::atomic::{AtomicBool, Ordering};

use review_protocol::types::{DaiDhcpClientMsg, DaiObservationBody as Body};

use super::super::{
    device::device_prefix, device_retention::set_inputs_deleted_hook,
    operator::set_before_operation_commit_hook, self_report::ClassificationRow,
};
use super::*;
use crate::{
    ClassificationPack, ClassificationPackOrigin, DaiClassificationSummary, DaiConfidence,
    DaiDeviceClassification, DaiDeviceFilter, DaiDeviceType, DaiIdentifier, DaiIdentifierKind,
    DaiImportOutcome, DaiImportRow, DaiInferenceOrigin, DaiInferredField, DaiInputKind,
    DaiOsFamily, DaiPageDirection, DaiPageRequest, DaiResolveItem, DaiResolveWhen,
    NewClassificationPack, PackVersion, classification::tests::test_pack,
};

const ADDR: &str = "10.0.0.1";
const FAMILY: &str = super::super::super::DAI_DEVICE_CLASSIFICATION;
const UBUNTU: &str = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3";
/// The time of an operator operation.
const NOW: i64 = NOON + HOUR;

/// Returns MAC `n` with the prefix of the pack's vendor Acme, at low.
fn acme(n: u8) -> [u8; 6] {
    [0x00, 0x00, 0x5e, 0, 0, n]
}

/// Returns MAC `n` with the prefix of the pack's vendor Globex, at low.
fn globex(n: u8) -> [u8; 6] {
    [0x00, 0x00, 0x5e, 0x10, 0, n]
}

fn id(mac: [u8; 6]) -> Identifier {
    Identifier::mac(&super::super::observed::mac_text(mac))
}

/// Returns an ACK of `mac` at [`ADDR`] whose binding lasts 200 days.
fn ack(time: i64, mac: [u8; 6]) -> Body {
    ack_at(time, ADDR, mac)
}

fn ack_at(time: i64, addr: &'static str, mac: [u8; 6]) -> Body {
    Lease {
        chaddr: mac.to_vec(),
        secs: Some(100 * 86_400),
        ..Lease::ack(time, addr, 0)
    }
    .body()
}

/// Returns a DHCP fingerprint of `mac` the pack takes for Linux, at low.
fn fingerprint(mac: [u8; 6]) -> Body {
    Body::DhcpFingerprint {
        mac,
        msg: DaiDhcpClientMsg::Request,
        param_req_list: vec![1, 3],
        class_id: Vec::new(),
        client_id_type: None,
        client_arch: Vec::new(),
        lease_secs: None,
        htype: 1,
        hops: 0,
        flags: 0,
        sname: String::new(),
        file: String::new(),
        ip_ttl: None,
        renewing: false,
    }
}

/// Returns an mDNS advertisement of a printer service, at medium.
fn printer(host: &str, other_service: &str) -> Body {
    Body::MdnsAdvert {
        ip: ip(ADDR),
        host: host.to_string(),
        services: vec!["_ipp._tcp".to_string(), other_service.to_string()],
        txt: Vec::new(),
    }
}

/// Returns an SSDP advertisement of a media device of Globex, at medium.
fn television(addr: &str) -> Body {
    Body::SsdpAdvert {
        ip: ip(addr),
        kind: String::new(),
        usn: String::new(),
        server: "Globex TV".to_string(),
    }
}

fn service(port: u16) -> Body {
    Body::Service {
        server_ip: ip(ADDR),
        port,
        proto: 6,
        external_client: false,
    }
}

/// Returns an import row of `asset` holding `macs`.
fn row(asset: &str, macs: &[[u8; 6]]) -> DaiImportRow {
    DaiImportRow {
        asset_id: asset.to_string(),
        macs: macs.iter().map(|mac| mac.to_vec()).collect(),
        ..DaiImportRow::default()
    }
}

/// Stages and applies the test pack as `version`, changed by `edit`.
pub(super) fn apply_pack(store: &Store, version: &str, edit: impl FnOnce(&mut ClassificationPack)) {
    let mut pack = test_pack();
    pack.manifest.version = version.parse().unwrap();
    edit(&mut pack);
    store
        .stage_classification_pack(&NewClassificationPack {
            pack: &pack,
            archive: b"",
            archive_sha256: [0; 32],
            origin: ClassificationPackOrigin::Bundled,
            fetched_url: None,
            received_at: jiff::Timestamp::UNIX_EPOCH,
        })
        .unwrap();
    store
        .apply_classification_pack(pack.manifest.version, jiff::Timestamp::UNIX_EPOCH)
        .unwrap();
}

/// Queues and applies `body`, seen at `time` by sensor [`A`], at `now`.
fn observe(store: &Store, body: &Body, time: i64, now: i64) {
    let slot = slot_floor(time).unwrap();
    enqueue_in(&store.dai(), A, slot, body, time, time);
    store
        .apply_dai_slot(A, slot, DAI_APPLY_DEFAULT_MAX_COUNT, now)
        .unwrap();
}

/// Returns a fixture whose customer has a site and the pack `20261218.1`
/// applied.
fn classified() -> Fixture {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    apply_pack(&f.store, "20261218.1", |_| {});
    f
}

/// Returns the value and grade of each field, in the order type, family,
/// name, version, vendor, `?` for a conflict, `-` for an empty one and `set`
/// as the grade of a value an operator set.
fn text(summary: &DaiClassificationSummary) -> String {
    macro_rules! field {
        ($field:expr) => {
            match &$field.inferred {
                Some(inferred) => {
                    let (origin, grade) = match inferred.grade {
                        Some(grade) => (DaiInferenceOrigin::Pack, grade.to_string()),
                        None => (DaiInferenceOrigin::DeviceOperator, "set".to_string()),
                    };
                    assert_eq!(inferred.origin, origin);
                    format!("{}:{grade}", inferred.value)
                }
                None if $field.in_conflict => "?".to_string(),
                None => "-".to_string(),
            }
        };
    }
    [
        field!(summary.device_type),
        field!(summary.os_family),
        field!(summary.os_name),
        field!(summary.os_version),
        field!(summary.vendor),
    ]
    .join(" ")
}

const EMPTY: &str = "- - - - -";

impl Fixture {
    /// Returns the device holding `mac`.
    fn holder(&self, mac: [u8; 6]) -> Uuid {
        self.identifier(&id(mac)).unwrap().device.unwrap()
    }

    /// Returns the stored classification of `device`, if it has one.
    fn stored(&self, device: Uuid) -> Option<DaiDeviceClassification> {
        let key = device_key(CUSTOMER, device);
        self.rows(FAMILY)
            .into_iter()
            .find(|(stored, _)| **stored == *key)
            .map(|(_, value)| {
                crate::tables::deserialize::<ClassificationRow>(&value)
                    .unwrap()
                    .result
            })
    }

    /// Returns the stored values of `device` as [`text`] shows them.
    fn values(&self, device: Uuid) -> String {
        text(&self.stored(device).expect("a computed device").into())
    }

    fn computed_at(&self, device: Uuid) -> i64 {
        self.stored(device).unwrap().computed_at.unwrap()
    }

    /// Returns the source of the latest change entry of `device` and the
    /// paths of its fields.
    fn latest_change(&self, device: Uuid) -> (ChangeSource, Vec<String>) {
        let (version, entry) = self.changes(device).pop().unwrap();
        assert_eq!(version, self.device(device).version);
        let paths = entry.fields.into_iter().map(|field| field.path).collect();
        (entry.source, paths)
    }

    fn import_rows(&self, rows: &[DaiImportRow]) -> Vec<Uuid> {
        self.dai()
            .import_devices(CUSTOMER, rows, &NOW)
            .unwrap()
            .into_iter()
            .map(|outcome| match outcome {
                DaiImportOutcome::Created { device }
                | DaiImportOutcome::Updated { device }
                | DaiImportOutcome::Attached { device } => device,
                DaiImportOutcome::Error(error) => panic!("the row was refused: {error}"),
            })
            .collect()
    }

    /// Asserts that the stored classification of `device` is the one its
    /// inputs give, by computing it again.
    fn assert_current(&self, device: Uuid) {
        let stored = self.stored(device).unwrap();
        let dai = self.dai();
        let products = self.rows_of(super::super::super::DAI_SOFTWARE_PRODUCTS, CUSTOMER);
        let computed = dai
            .read(|txn| {
                let row = dai.device_in(txn, CUSTOMER, device)?.unwrap();
                let classifier = super::super::classify::Classifier::new(0);
                dai.rebuild_unknown_fingerprints(
                    txn,
                    CUSTOMER,
                    &BTreeMap::from([(device, Some(&row))]),
                    classifier.matcher(&dai, txn)?,
                )?;
                let computed = dai.classify(txn, CUSTOMER, device, &row, &classifier)?;
                let prefix = device_prefix(CUSTOMER, device);
                let rebuilt = Dai::scan(&dai.software_products, txn, &prefix)?;
                let previous: Vec<_> = products
                    .iter()
                    .filter(|(key, _)| key.starts_with(&prefix))
                    .cloned()
                    .collect();
                assert_eq!(previous, rebuilt);
                Ok(computed)
            })
            .unwrap();
        assert_eq!(
            stored,
            DaiDeviceClassification {
                computed_at: stored.computed_at,
                ..computed.result
            }
        );
    }
}

// ---- Triggers ----

#[test]
fn an_observation_that_adds_an_input_computes_its_device() {
    let f = classified();
    let s = &f.store;
    observe(s, &ack(m(0), acme(1)), m(0), 10);
    let device = f.holder(acme(1));
    assert_eq!(f.computed_at(device), 10);
    assert_eq!(f.values(device), "- - - - Acme:low");
    let lease = ChangeSource::Observation(1);
    assert_eq!(
        f.latest_change(device),
        (
            lease,
            vec![
                "identifiers".to_string(),
                "classification.vendor".to_string()
            ]
        )
    );

    let agent = Body::SoftwareString {
        ip: ip(ADDR),
        side: DaiSide::Client,
        source: DaiSoftwareSource::HttpUserAgent,
        text: "x (Linux; AcmePhone Build)".to_string(),
    };
    let dhcp_server = Body::DhcpServer {
        server_ip: ip(ADDR),
        server_id: None,
    };
    let os = "- linux:low - - Acme:low";
    let named = "- linux:high Ubuntu:high - Acme:low";
    let all = "printer:medium linux:high Ubuntu:high - Acme:low";
    // Each body, the values it leaves and the paths its entry has.
    let steps: [(Body, &str, &[&str]); 7] = [
        (fingerprint(acme(1)), os, &["classification.os_family"]),
        (
            software(ADDR, UBUNTU),
            named,
            &["classification.os_family", "classification.os_name"],
        ),
        (printer("", "_a._tcp"), all, &["classification.device_type"]),
        // Evidence only, then rows no rule reads.
        (printer("", "_b._tcp"), all, &[]),
        (service(22), all, &[]),
        (
            dhcp_server,
            all,
            &["was_dhcp_server", "classification.roles"],
        ),
        (
            agent,
            "? linux:high Ubuntu:high - Acme:high",
            &["classification.device_type", "classification.vendor"],
        ),
    ];
    for (minute, (body, values, paths)) in (1..).zip(&steps) {
        let version = f.device(device).version;
        observe(s, body, m(minute), 100 * minute);
        assert_eq!(f.computed_at(device), 100 * minute, "{body:?}");
        assert_eq!(f.values(device), *values, "{body:?}");
        if paths.is_empty() {
            assert_eq!(f.device(device).version, version, "{body:?}");
        } else {
            let kind = kind_number(super::super::observation::body_kind(body));
            assert_eq!(f.device(device).version, version + 1);
            let (source, changed) = f.latest_change(device);
            assert_eq!(source, ChangeSource::Observation(kind));
            assert_eq!(changed, *paths);
        }
        f.assert_current(device);
    }
    let evidence = f.stored(device).unwrap().os_family.evidence;
    assert_eq!(evidence.len(), 2);

    // Seen again, each only widens its row.
    let before = f.stored(device);
    let version = f.device(device).version;
    for (minute, (body, ..)) in (20..).zip(&steps) {
        observe(s, body, m(minute), 9_999);
    }
    observe(s, &ack(m(40), acme(1)), m(40), 9_999);
    assert_eq!(f.stored(device), before);
    assert_eq!(f.device(device).version, version);
    assert_eq!(f.device(device).last_seen, Some(m(40)));
}

#[test]
fn removing_a_service_computes_the_device_and_a_later_sighting_does_not() {
    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    observe(&f.store, &service(22), m(1), 11);
    let device = f.holder(acme(1));
    let version = f.device(device).version;
    // The removal is the first computation with the new pack, under which
    // the vendor of the MAC is another.
    apply_pack(&f.store, "20261219.1", |pack| {
        pack.oui[0].vendor = "Globex".to_string();
    });
    assert_eq!(f.values(device), "- - - - Acme:low");
    let remove = |now: i64| {
        f.dai()
            .remove_service(CUSTOMER, device, 22, 6, &now)
            .unwrap();
    };
    remove(12);
    assert_eq!(f.values(device), "- - - - Globex:low");
    assert_eq!(f.computed_at(device), 12);
    assert_eq!(f.device(device).version, version + 1);
    let (_, entry) = f.changes(device).pop().unwrap();
    assert_eq!((entry.source, entry.time), (ChangeSource::Operator, 12));

    // The flag is set already, and an observation keeps it.
    remove(13);
    observe(&f.store, &service(22), m(2), 14);
    assert_eq!(f.computed_at(device), 12);
    let removed: ServiceRow =
        super::super::super::deserialize(&f.rows(super::super::super::DAI_SERVICES)[0].1).unwrap();
    assert!(removed.removed);
}

#[test]
fn attaching_and_removing_a_mac_computes_the_devices() {
    let f = classified();
    // A fingerprint stored before its MAC has a device computes nothing,
    // and counts as soon as an import or an ACK attaches the MAC.
    for mac in [acme(1), acme(2)] {
        observe(&f.store, &fingerprint(mac), m(0), 10);
    }
    assert_eq!(f.count(FAMILY), 0);
    let device = f.import_rows(&[row("asset", &[])])[0];
    assert_eq!(f.stored(device), None);
    f.import_rows(&[row("asset", &[acme(1)])]);
    assert_eq!(f.values(device), "- linux:low - - Acme:low");
    assert_eq!(f.computed_at(device), NOW);
    assert_eq!(
        f.latest_change(device),
        (
            ChangeSource::Import,
            vec![
                "identifiers".to_string(),
                "classification.os_family".to_string(),
                "classification.vendor".to_string()
            ]
        )
    );
    observe(&f.store, &ack(m(1), acme(2)), m(1), 11);
    assert_eq!(f.values(f.holder(acme(2))), "- linux:low - - Acme:low");
    // An import that leaves the MACs computes nothing.
    f.dai()
        .import_devices(CUSTOMER, &[row("asset", &[acme(1)])], &(NOW + 1))
        .unwrap();
    assert_eq!(f.computed_at(device), NOW);

    // Removed, the MAC takes its fingerprint along; nobody holds it.
    f.import_rows(&[row("asset", &[globex(3)])]);
    assert_eq!(f.values(device), "- - - - Globex:low");
    let mut other = fingerprint(acme(1));
    if let Body::DhcpFingerprint { htype, .. } = &mut other {
        *htype = 6;
    }
    let before = f.rows(FAMILY);
    observe(&f.store, &other, m(2), 12);
    assert_eq!(f.rows(FAMILY), before);
    f.import_rows(&[row("second", &[acme(1)])]);
    assert_eq!(f.values(f.holder(acme(1))), "- linux:low - - Acme:low");
}

#[test]
fn a_mac_evidence_aging_moves_computes_both_devices() {
    let f = classified();
    f.update_settings(|update| update.evidence_aging_secs = 86_400);
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    observe(&f.store, &fingerprint(acme(1)), m(1), 11);
    observe(&f.store, &software(ADDR, UBUNTU), m(1), 11);
    let old = f.holder(acme(1));
    let later = m(0) + 2 * DAY;
    observe(&f.store, &ack(later, acme(1)), later, 12);
    let new = f.holder(acme(1));
    assert_ne!(old, new);
    // The banner stays, the MAC moves with its fingerprint.
    assert_eq!(f.values(old), "- linux:high Ubuntu:high - -");
    assert_eq!(f.values(new), "- linux:low - - Acme:low");
    for (device, paths) in [
        (old, &["identifiers", "classification.vendor"][..]),
        (
            new,
            &[
                "identifiers",
                "classification.os_family",
                "classification.vendor",
            ],
        ),
    ] {
        assert_eq!(f.computed_at(device), 12);
        let (source, changed) = f.latest_change(device);
        assert_eq!(source, ChangeSource::Observation(1));
        assert_eq!(changed, paths);
        f.assert_current(device);
    }
}

#[test]
fn without_a_pack_a_computed_device_has_an_empty_row() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    let device = f.holder(acme(1));
    let empty = DaiDeviceClassification {
        computed_at: Some(10),
        ..DaiDeviceClassification::default()
    };
    assert_eq!(f.stored(device), Some(empty));
    assert_eq!(f.latest_change(device).1, ["identifiers"]);
    // Applying a pack computes nothing; the next input uses it.
    apply_pack(&f.store, "20261218.1", |_| {});
    assert_eq!(f.computed_at(device), 10);
    observe(&f.store, &service(22), m(1), 11);
    assert_eq!(f.values(device), "- - - - Acme:low");
    assert_eq!(
        f.stored(device).unwrap().pack_version,
        Some("20261218.1".parse().unwrap())
    );
    assert_eq!(f.latest_change(device).1, ["classification.vendor"]);
}

// ---- History ----

#[test]
fn a_write_leaves_one_entry_with_the_values_as_json() {
    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    let device = f.holder(acme(1));
    let [(1, created)] = &f.changes(device)[..] else {
        panic!("one entry");
    };
    assert_eq!(created.kind, ChangeKind::Created);
    let json = |text: &str| serde_json::from_str::<serde_json::Value>(text).unwrap();
    let acme_at =
        |grade: &str| serde_json::json!({"value": "Acme", "grade": grade, "origin": "pack"});
    let vendor = created.fields.last().unwrap();
    assert_eq!(vendor.op, ChangeOp::Set);
    assert_eq!(vendor.before, "null");
    assert_eq!(json(&vendor.after), acme_at("low"));

    // A name and a type in one observation.
    observe(&f.store, &printer("office", "_a._tcp"), m(1), 11);
    assert_eq!(f.device(device).version, 2);
    assert_eq!(
        f.latest_change(device).1,
        ["names", "classification.device_type"]
    );

    // A grade alone, then a conflict, which is no value.
    let camera = |model: &str| Body::MdnsAdvert {
        ip: ip(ADDR),
        host: String::new(),
        services: Vec::new(),
        txt: vec![format!("model={model}")],
    };
    observe(&f.store, &camera("Acme Cam 1"), m(2), 12);
    let (version, entry) = f.changes(device).pop().unwrap();
    assert_eq!(version, 3);
    let [device_type, vendor] = &entry.fields[..] else {
        panic!("two fields");
    };
    assert_eq!(device_type.path, "classification.device_type");
    assert_eq!(json(&device_type.before)["value"], "printer");
    assert_eq!(device_type.after, "null");
    assert_eq!(json(&vendor.before), acme_at("low"));
    assert_eq!(json(&vendor.after), acme_at("high"));
    assert_eq!(f.values(device), "? - - - Acme:high");

    // One more candidate of each side changes evidence and conflict only.
    let before = f.stored(device).unwrap();
    observe(&f.store, &camera("Acme Cam 2"), m(3), 13);
    let after = f.stored(device).unwrap();
    assert_eq!(
        after.vendor.evidence.len(),
        before.vendor.evidence.len() + 1
    );
    assert_eq!(
        after.device_type.conflict.len(),
        before.device_type.conflict.len() + 1
    );
    assert_eq!(after.computed_at, Some(13));
    assert_eq!(f.device(device).version, 3);
    assert_eq!(f.changes(device).len(), 3);
}

// ---- Retention ----

#[test]
fn retention_computes_a_device_without_the_rows_it_deletes() {
    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    let device = f.holder(acme(1));
    observe(&f.store, &fingerprint(acme(1)), m(0), 10);
    observe(&f.store, &printer("", "_a._tcp"), m(5), 11);
    observe(&f.store, &software(ADDR, UBUNTU), m(10), 12);
    observe(&f.store, &service(22), m(15), 13);
    // One of a MAC no device holds.
    observe(&f.store, &fingerprint(globex(9)), m(0), 10);
    let start = "printer:medium linux:high Ubuntu:high - Acme:low";
    assert_eq!(f.values(device), start);
    let families = [
        super::super::super::DAI_DHCP_FINGERPRINTS,
        super::super::super::DAI_DEVICE_ATTRIBUTES,
        super::super::super::DAI_SOFTWARE_STRINGS,
        super::super::super::DAI_SERVICES,
    ];
    let counts = || families.map(|family| f.count(family));
    assert_eq!(counts(), [2, 1, 1, 1]);

    let half_year = 180 * DAY;
    f.retention(m(0) + half_year);
    assert_eq!(counts(), [2, 1, 1, 1]);
    assert_eq!(f.computed_at(device), 13);

    // The fingerprints: only evidence is lost, and the unheld one goes too.
    let version = f.device(device).version;
    f.retention(m(0) + half_year + 1);
    assert_eq!(counts(), [0, 1, 1, 1]);
    assert_eq!(f.values(device), start);
    assert_eq!(f.stored(device).unwrap().os_family.evidence.len(), 1);
    assert_eq!(f.computed_at(device), m(0) + half_year + 1);
    assert_eq!(f.device(device).version, version);

    for (minute, left, values, paths) in [
        (
            5,
            [0, 0, 1, 1],
            "- linux:high Ubuntu:high - Acme:low",
            &["classification.device_type"][..],
        ),
        (
            10,
            [0, 0, 0, 1],
            "- - - - Acme:low",
            &["classification.os_family", "classification.os_name"],
        ),
    ] {
        let now = m(minute) + half_year + 1;
        f.retention(now);
        assert_eq!(counts(), left);
        assert_eq!(f.values(device), values);
        let (_, entry) = f.changes(device).pop().unwrap();
        assert_eq!((entry.source, entry.time), (ChangeSource::Expiry, now));
        let changed: Vec<_> = entry.fields.iter().map(|field| &field.path).collect();
        assert_eq!(changed, paths);
        f.assert_current(device);
    }
    let now = m(15) + half_year + 1;
    f.retention(now);
    assert_eq!(counts(), [0; 4]);
    assert_eq!(f.computed_at(device), now);
    // The classification itself never expires.
    f.retention(now + 10 * half_year);
    assert_eq!(f.computed_at(device), now);
}

#[test]
fn retention_deletes_the_rows_of_a_device_in_one_step() {
    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    let device = f.holder(acme(1));
    observe(&f.store, &printer("", "_a._tcp"), m(0), 10);
    observe(&f.store, &software(ADDR, UBUNTU), m(0), 10);
    let version = f.device(device).version;
    // Past the activity change, which is a step of its own.
    f.retention(m(0) + 100 * DAY);
    assert_eq!(f.device(device).version, version + 1);
    f.retention(m(0) + 181 * DAY);
    assert_eq!(f.device(device).version, version + 2);
    assert_eq!(
        f.latest_change(device).1,
        [
            "classification.device_type",
            "classification.os_family",
            "classification.os_name"
        ]
    );
}

#[test]
fn a_row_seen_again_before_its_deletion_stays() {
    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    let device = f.holder(acme(1));
    observe(&f.store, &software(ADDR, UBUNTU), m(0), 10);
    observe(&f.store, &printer("", "_a._tcp"), m(0), 10);
    let store = Rc::clone(&f.store);
    set_inputs_deleted_hook(Box::new(move |_| {
        observe(&store, &software(ADDR, UBUNTU), m(0) + DAY, 11);
    }));
    f.retention(m(0) + 180 * DAY + 1);
    assert_eq!(f.count(super::super::super::DAI_SOFTWARE_STRINGS), 1);
    assert_eq!(f.count(super::super::super::DAI_DEVICE_ATTRIBUTES), 0);
    assert_eq!(f.values(device), "- linux:high Ubuntu:high - Acme:low");
    f.assert_current(device);
}

// ---- Concurrency ----

#[test]
fn two_applications_to_one_device_count_both_inputs() {
    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    let device = f.holder(acme(1));
    let store = Rc::clone(&f.store);
    set_before_apply_commit_hook(Box::new(move |_| {
        // Another sensor of the site, so the two share no pending row.
        enqueue_in(&store.dai(), B, NOON, &software(ADDR, UBUNTU), m(1), m(1));
        store.apply_dai_slot(B, NOON, 10, 11).unwrap();
    }));
    observe(&f.store, &fingerprint(acme(1)), m(1), 12);
    assert_eq!(f.stored(device).unwrap().os_family.evidence.len(), 2);
    assert_eq!(f.computed_at(device), 12);
    f.assert_current(device);
    // One entry each, the second changing no value.
    assert_eq!(f.changes(device).len(), 2);
}

#[test]
fn a_fingerprint_racing_the_import_of_its_mac_is_counted() {
    for known in [false, true] {
        for import_first in [false, true] {
            let f = classified();
            if known {
                // The MAC has a row with no holder.
                f.import_rows(&[row("asset", &[acme(1)])]);
                f.import_rows(&[row("asset", &[])]);
            }
            let store = Rc::clone(&f.store);
            let rows = [row("asset", &[acme(1)])];
            if import_first {
                set_before_apply_commit_hook(Box::new(move |_| {
                    store.dai().import_devices(CUSTOMER, &rows, &NOW).unwrap();
                }));
                observe(&f.store, &fingerprint(acme(1)), m(0), 10);
            } else {
                set_before_operation_commit_hook(Box::new(move |_| {
                    observe(&store, &fingerprint(acme(1)), m(0), 10);
                }));
                f.import_rows(&rows);
            }
            let device = f.holder(acme(1));
            assert_eq!(f.values(device), "- linux:low - - Acme:low");
            f.assert_current(device);
        }
    }
}

#[test]
fn an_unheld_fingerprint_expiring_while_its_mac_is_attached_does_not_count() {
    for import_first in [false, true] {
        let f = classified();
        observe(&f.store, &fingerprint(acme(1)), m(0), 10);
        let store = Rc::clone(&f.store);
        let now = m(0) + 180 * DAY + 1;
        let rows = [row("asset", &[acme(1)])];
        if import_first {
            set_inputs_deleted_hook(Box::new(move |_| {
                store.dai().import_devices(CUSTOMER, &rows, &NOW).unwrap();
            }));
            f.retention(now);
        } else {
            set_before_operation_commit_hook(Box::new(move |_| {
                store.dai().apply_whole_retention(now).unwrap();
            }));
            f.import_rows(&rows);
        }
        assert_eq!(f.count(super::super::super::DAI_DHCP_FINGERPRINTS), 0);
        let device = f.holder(acme(1));
        assert_eq!(f.values(device), "- - - - Acme:low");
        f.assert_current(device);
    }
}

#[test]
fn an_application_racing_retention_leaves_the_result_of_what_is_stored() {
    for retention_first in [false, true] {
        let f = classified();
        observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
        let device = f.holder(acme(1));
        observe(&f.store, &software(ADDR, UBUNTU), m(0), 10);
        let store = Rc::clone(&f.store);
        let now = m(0) + 180 * DAY + 1;
        // Recent enough for retention to leave it pending.
        let recent = m(0) + 179 * DAY;
        if retention_first {
            set_before_apply_commit_hook(Box::new(move |_| {
                store.dai().apply_whole_retention(now).unwrap();
            }));
            observe(&f.store, &printer("", "_a._tcp"), recent, 11);
        } else {
            set_inputs_deleted_hook(Box::new(move |_| {
                observe(&store, &printer("", "_a._tcp"), recent, 11);
            }));
            f.retention(now);
        }
        assert_eq!(f.count(super::super::super::DAI_SOFTWARE_STRINGS), 0);
        assert_eq!(f.values(device), "printer:medium - - - Acme:low");
        f.assert_current(device);
    }
}

#[test]
fn a_fingerprint_racing_the_merge_of_its_device_is_counted() {
    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    observe(&f.store, &ack_at(m(0), "10.0.0.2", acme(2)), m(0), 10);
    let (survivor, absorbed) = (f.holder(acme(1)), f.holder(acme(2)));
    let store = Rc::clone(&f.store);
    set_before_operation_commit_hook(Box::new(move |_| {
        observe(&store, &fingerprint(acme(2)), m(1), 11);
    }));
    f.dai()
        .merge_devices(
            CUSTOMER,
            survivor,
            &[absorbed],
            &crate::DaiDeviceContextEdit::default(),
            &NOW,
        )
        .unwrap();
    assert_eq!(f.values(survivor), "- linux:low - - Acme:low");
    f.assert_current(survivor);
    assert_eq!(f.stored(absorbed), None);
}

#[test]
fn a_computation_racing_a_pack_apply_uses_the_new_pack() {
    let reclassify = |pack: &mut ClassificationPack| {
        pack.oui[0].vendor = "Globex".to_string();
    };
    // Also for the first pack ever applied.
    for first in [false, true] {
        let f = if first { setup() } else { classified() };
        f.store.ensure_default_site(CUSTOMER).unwrap();
        let store = Rc::clone(&f.store);
        set_before_apply_commit_hook(Box::new(move |_| {
            apply_pack(&store, "20261219.1", reclassify);
        }));
        observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
        let device = f.holder(acme(1));
        assert_eq!(f.values(device), "- - - - Globex:low");
        assert_eq!(
            f.stored(device).unwrap().pack_version,
            Some("20261219.1".parse().unwrap())
        );
        assert_eq!(f.device(device).version, 1);
    }
    let f = classified();
    let store = Rc::clone(&f.store);
    set_before_operation_commit_hook(Box::new(move |_| {
        apply_pack(&store, "20261219.1", reclassify);
    }));
    let device = f.import_rows(&[row("asset", &[acme(1)])])[0];
    assert_eq!(f.values(device), "- - - - Globex:low");
}

/// Sets the flag when dropped, so that a failed assertion ends the thread
/// polling it too.
struct SetOnDrop<'a>(&'a AtomicBool);

impl Drop for SetOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

#[test]
fn no_result_of_a_replaced_pack_is_stored_after_the_apply() {
    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 1);
    let device = f.holder(acme(1));
    let store: &Store = &f.store;
    let done = AtomicBool::new(false);
    let read = || {
        let found = store.dai_device(CUSTOMER, device, NOON).unwrap().unwrap();
        let classification = found.classification;
        (
            classification.computed_at.unwrap(),
            classification.pack_version.unwrap(),
        )
    };
    std::thread::scope(|scope| {
        let _done = SetOnDrop(&done);
        let worker = scope.spawn(|| {
            // Each call computes the device, at a later time than the last.
            let mut now = 2;
            while !done.load(Ordering::Relaxed) {
                let port = u16::try_from(now % 60_000).unwrap();
                observe(store, &service(port), m(1), now);
                now += 1;
            }
        });
        for number in 1..=40 {
            let version: PackVersion = format!("20261219.{number}").parse().unwrap();
            apply_pack(store, &version.to_string(), |_| {});
            // What is committed after the apply returned is of its version.
            let (applied_by, _) = read();
            let (_, later) = loop {
                let found = read();
                if found.0 > applied_by {
                    break found;
                }
                assert!(!worker.is_finished(), "the computing thread failed");
                std::thread::yield_now();
            };
            assert_eq!(later, version);
        }
    });
}

// ---- Operator operations, deletion and backup ----

#[test]
fn a_merge_leaves_the_survivor_a_row_and_a_split_both_devices() {
    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    observe(&f.store, &ack_at(m(0), "10.0.0.2", globex(2)), m(0), 10);
    let (one, two) = (f.holder(acme(1)), f.holder(globex(2)));
    observe(&f.store, &software(ADDR, UBUNTU), m(1), 10);
    observe(&f.store, &television("10.0.0.2"), m(1), 10);
    observe(&f.store, &fingerprint(globex(2)), m(1), 10);
    assert_eq!(f.values(two), "media:medium linux:low - - Globex:high");
    let version = f.device(one).version;

    f.dai()
        .merge_devices(
            CUSTOMER,
            one,
            &[two],
            &crate::DaiDeviceContextEdit::default(),
            &NOW,
        )
        .unwrap();
    assert_eq!(f.count(FAMILY), 1);
    assert_eq!(
        f.values(one),
        "media:medium linux:high Ubuntu:high - Globex:high"
    );
    assert_eq!(f.computed_at(one), NOW);
    assert_eq!(f.device(one).version, version + 1);
    let (source, paths) = f.latest_change(one);
    assert_eq!(source, ChangeSource::Operator);
    assert!(paths.contains(&"classification.device_type".to_string()));
    assert!(paths.contains(&"classification.vendor".to_string()));
    f.assert_current(one);

    let ids = [DaiIdentifier::from(&id(globex(2)))];
    let new = f
        .dai()
        .split_device(CUSTOMER, one, &ids, &(NOW + 1))
        .unwrap();
    assert_eq!(f.count(FAMILY), 2);
    // The software string stays; the attribute and the MAC move.
    assert_eq!(f.values(one), "- linux:high Ubuntu:high - Acme:low");
    assert_eq!(f.values(new), "media:medium linux:low - - Globex:high");
    for device in [one, new] {
        assert_eq!(f.computed_at(device), NOW + 1);
        let (_, entry) = f.changes(device).pop().unwrap();
        assert_eq!(entry.kind, ChangeKind::Split);
        assert_eq!(entry.source, ChangeSource::Operator);
        assert!(
            entry
                .fields
                .iter()
                .any(|field| field.path == "classification.vendor")
        );
        f.assert_current(device);
    }
    assert_eq!(f.device(new).version, 1);
}

#[test]
fn a_split_and_a_merge_that_move_no_mac_compute_the_devices() {
    let f = classified();
    let old = f.import_rows(&[row("asset", &[acme(1)])])[0];
    let asset = DaiIdentifier {
        kind: DaiIdentifierKind::OperatorAssetId,
        value: "asset".to_string(),
    };
    let new = f
        .dai()
        .split_device(CUSTOMER, old, &[asset], &(NOW + 1))
        .unwrap();
    assert_eq!(f.values(old), "- - - - Acme:low");
    assert_eq!(f.values(new), EMPTY);
    for device in [old, new] {
        assert_eq!(f.computed_at(device), NOW + 1);
        f.assert_current(device);
    }

    f.dai()
        .merge_devices(
            CUSTOMER,
            old,
            &[new],
            &crate::DaiDeviceContextEdit::default(),
            &(NOW + 2),
        )
        .unwrap();
    assert_eq!(f.computed_at(old), NOW + 2);
    f.assert_current(old);
    assert_eq!(f.stored(new), None);
}

#[test]
fn a_customer_deletion_deletes_its_rows_and_a_restore_brings_them_back() {
    let mut f = classified();
    f.store.ensure_default_site(OTHER).unwrap();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    enqueue_in(&f.dai(), D, NOON, &ack(m(0), acme(1)), m(0), m(0));
    f.apply(D, NOON);
    let device = f.holder(acme(1));
    observe(&f.store, &software(ADDR, UBUNTU), m(1), 11);
    let products = f.rows(super::super::super::DAI_SOFTWARE_PRODUCTS);
    assert_eq!(products.len(), 1);
    let rows = f.rows(FAMILY);
    assert_eq!(rows.len(), 2);

    let backup = |f: &mut Fixture| Rc::get_mut(&mut f.store).unwrap().backup(true, 1).unwrap();
    backup(&mut f);
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert_eq!(
        f.rows_of(super::super::super::DAI_SOFTWARE_PRODUCTS, CUSTOMER),
        Vec::<RawRow>::new()
    );
    assert_eq!(f.rows(FAMILY).len(), 1);
    assert_eq!(f.rows_of(FAMILY, OTHER).len(), 1);
    let store = Rc::get_mut(&mut f.store).unwrap();
    store.restore_from_latest_backup().unwrap();
    assert_eq!(f.rows(FAMILY), rows);
    assert_eq!(f.rows(super::super::super::DAI_SOFTWARE_PRODUCTS), products);
    // The restored store computes on.
    observe(&f.store, &software(ADDR, UBUNTU), m(1), 11);
    assert_eq!(f.values(device), "- linux:high Ubuntu:high - Acme:low");
}

// ---- Reads ----

/// Returns the devices `filter` selects.
fn listed(f: &Fixture, filter: &DaiDeviceFilter) -> Vec<Uuid> {
    let page = DaiPageRequest {
        from: None,
        direction: DaiPageDirection::Forward,
        limit: 10,
    };
    let page = f.store.dai_devices(CUSTOMER, filter, &page, NOW).unwrap();
    assert_eq!(page.total, page.rows.len());
    page.rows.into_iter().map(|row| row.device).collect()
}

/// Returns a fixture with a device with values at 10.0.0.1, one whose type
/// is in conflict at 10.0.0.2, and one never computed fixed at 10.0.0.3.
fn read_fixture() -> (Fixture, [Uuid; 3]) {
    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    observe(&f.store, &printer("", "_a._tcp"), m(1), 10);
    observe(&f.store, &software(ADDR, UBUNTU), m(1), 10);
    let valued = f.holder(acme(1));
    // A media device that is a printer as well: a conflict of the type.
    observe(&f.store, &ack_at(m(0), "10.0.0.2", globex(2)), m(0), 10);
    let tied = f.holder(globex(2));
    observe(&f.store, &television("10.0.0.2"), m(1), 10);
    let Body::MdnsAdvert { services, txt, .. } = printer("", "_a._tcp") else {
        unreachable!();
    };
    let body = Body::MdnsAdvert {
        ip: ip("10.0.0.2"),
        host: String::new(),
        services,
        txt,
    };
    observe(&f.store, &body, m(1), 10);
    let fixed = DaiImportRow {
        fixed_ips: vec![(
            f.store.ensure_default_site(CUSTOMER).unwrap(),
            ip("10.0.0.3"),
        )],
        ..row("asset", &[])
    };
    let never = f.import_rows(&[fixed])[0];
    (f, [valued, tied, never])
}

#[test]
fn the_reads_return_values_conflicts_and_devices_never_computed() {
    let (f, [valued, tied, never]) = read_fixture();
    let rows = f
        .store
        .dai_devices_by_id(CUSTOMER, &[valued, tied, never], NOW)
        .unwrap();
    let resolved = f
        .store
        .dai_resolve(
            CUSTOMER,
            &["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"].map(|addr| DaiResolveItem {
                site: None,
                sensors: Vec::new(),
                channels: Vec::new(),
                ip: ip(addr),
                when: DaiResolveWhen::At(m(2)),
            }),
            crate::DaiResolveOptions {
                with_explanation: false,
                ..Default::default()
            },
            NOW,
        )
        .unwrap();
    let expected = [
        "printer:medium linux:high Ubuntu:high - Acme:low",
        "? - - - Globex:high",
        EMPTY,
    ];
    for (((device, row), answer), expected) in rows.into_iter().zip(&resolved).zip(expected) {
        let row = row.unwrap();
        assert_eq!(text(&row.classification), expected);
        let answer = answer.as_ref().unwrap();
        assert_eq!(answer.subject, format!("dev:{device}"));
        assert_eq!(answer.classification.as_ref(), Some(&row.classification));
        let detail = f.store.dai_device(CUSTOMER, device, NOW).unwrap().unwrap();
        assert_eq!(detail.classification, f.stored(device).unwrap_or_default());
        assert_eq!(
            DaiClassificationSummary::from(detail.classification),
            row.classification
        );
    }
    assert_eq!(resolved[3].as_ref().unwrap().classification, None);
    let detail = f.store.dai_device(CUSTOMER, tied, NOW).unwrap().unwrap();
    let conflict: Vec<_> = detail
        .classification
        .device_type
        .conflict
        .iter()
        .map(|c| (c.value, c.grade, c.evidence.input))
        .collect();
    assert_eq!(
        conflict,
        [
            (
                DaiDeviceType::Printer,
                DaiConfidence::Medium,
                DaiInputKind::Mdns
            ),
            (
                DaiDeviceType::Media,
                DaiConfidence::Medium,
                DaiInputKind::Ssdp
            ),
        ]
    );
    let detail = f.store.dai_device(CUSTOMER, never, NOW).unwrap().unwrap();
    assert_eq!(detail.classification.computed_at, None);
    assert_eq!(detail.classification.vendor, DaiInferredField::default());
}

#[test]
fn each_filter_selects_by_the_stored_values() {
    let (f, [valued, tied, never]) = read_fixture();
    let sorted = |devices: &[Uuid]| {
        let mut devices = devices.to_vec();
        devices.sort_unstable();
        devices
    };
    let filter = DaiDeviceFilter::default;
    let vendor = |part: &str| DaiDeviceFilter {
        vendor: Some(part.to_string()),
        ..filter()
    };
    let types = |types: &[DaiDeviceType]| DaiDeviceFilter {
        device_types: Some(types.to_vec()),
        ..filter()
    };
    let unknown = |unknown| DaiDeviceFilter {
        type_unknown: Some(unknown),
        ..filter()
    };
    let families = |families: &[DaiOsFamily]| DaiDeviceFilter {
        os_families: Some(families.to_vec()),
        ..filter()
    };
    for (filter, expected) in [
        (filter(), &[valued, tied, never][..]),
        (types(&[DaiDeviceType::Printer]), &[valued]),
        (types(&[DaiDeviceType::Media]), &[]),
        (types(&[]), &[]),
        (unknown(true), &[tied, never]),
        (unknown(false), &[valued]),
        (families(&[DaiOsFamily::Linux, DaiOsFamily::Bsd]), &[valued]),
        (families(&[DaiOsFamily::Windows]), &[]),
        (vendor(" LOB "), &[tied]),
        (vendor("c"), &[valued]),
        (vendor("acme inc"), &[]),
        (vendor("  "), &[valued, tied, never]),
        (
            DaiDeviceFilter {
                type_unknown: Some(true),
                ..vendor("globex")
            },
            &[tied],
        ),
    ] {
        assert_eq!(listed(&f, &filter), sorted(expected), "{filter:?}");
    }
}

#[test]
fn a_vendor_in_conflict_matches_no_vendor_filter() {
    let f = classified();
    let device = f.import_rows(&[row("asset", &[acme(1), globex(2)])])[0];
    assert_eq!(f.values(device), "- - - - ?");
    let filter = |vendor: &str| DaiDeviceFilter {
        vendor: Some(vendor.to_string()),
        ..DaiDeviceFilter::default()
    };
    assert_eq!(listed(&f, &filter("acme")), [] as [Uuid; 0]);
    assert_eq!(listed(&f, &filter("")), [device]);
}

#[test]
fn service_roles_are_read_filtered_and_removed_in_one_history_step() {
    use crate::DaiDeviceRole;
    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    let device = f.holder(acme(1));
    let before = f.device(device).version;
    observe(&f.store, &service(53), m(1), 11);
    assert_eq!(f.device(device).version, before + 1);
    assert_eq!(f.values(device), "server:medium - - - Acme:low");
    let roles = &f.stored(device).unwrap().roles;
    assert_eq!(roles.len(), 1);
    assert_eq!(roles[0].role, DaiDeviceRole::DnsServer);
    let filter = DaiDeviceFilter {
        roles: Some(vec![DaiDeviceRole::Printer, DaiDeviceRole::DnsServer]),
        ..Default::default()
    };
    assert_eq!(listed(&f, &filter), [device]);
    assert_eq!(
        listed(
            &f,
            &DaiDeviceFilter {
                type_unknown: Some(true),
                ..Default::default()
            }
        ),
        [] as [Uuid; 0]
    );
    assert_eq!(
        listed(
            &f,
            &DaiDeviceFilter {
                device_types: Some(vec![DaiDeviceType::Server]),
                ..Default::default()
            }
        ),
        [device]
    );
    let detail = f.store.dai_device(CUSTOMER, device, NOW).unwrap().unwrap();
    assert_eq!(&detail.classification.roles, roles);
    let listed_row = f
        .store
        .dai_devices_by_id(CUSTOMER, &[device], NOW)
        .unwrap()
        .pop()
        .unwrap()
        .1
        .unwrap();
    assert_eq!(listed_row.classification.roles.len(), 1);
    let answer = f
        .store
        .dai_resolve(
            CUSTOMER,
            &[DaiResolveItem {
                site: None,
                sensors: Vec::new(),
                channels: Vec::new(),
                ip: ip(ADDR),
                when: DaiResolveWhen::At(m(1)),
            }],
            crate::DaiResolveOptions {
                with_explanation: false,
                ..Default::default()
            },
            NOW,
        )
        .unwrap()
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(
        answer.classification.unwrap().roles,
        listed_row.classification.roles
    );
    // Another supporting service changes evidence only.
    let mut other = service(53);
    if let Body::Service { proto, .. } = &mut other {
        *proto = 17;
    }
    observe(&f.store, &other, m(2), 12);
    assert_eq!(f.device(device).version, before + 1);
    assert_eq!(f.stored(device).unwrap().roles[0].evidence.len(), 2);
    f.dai()
        .remove_service(CUSTOMER, device, 53, 6, &13)
        .unwrap();
    assert_eq!(f.device(device).version, before + 1);
    f.dai()
        .remove_service(CUSTOMER, device, 53, 17, &14)
        .unwrap();
    assert_eq!(f.device(device).version, before + 2);
    assert_eq!(f.stored(device).unwrap().roles, []);
    assert!(f.stored(device).unwrap().device_type.value().is_none());
    let (source, paths) = f.latest_change(device);
    assert_eq!(source, ChangeSource::Operator);
    assert!(paths.contains(&"classification.roles".to_string()));
    assert!(paths.contains(&"classification.device_type".to_string()));
    assert_eq!(listed(&f, &filter), [] as [Uuid; 0]);
    f.assert_current(device);
}

#[test]
fn retention_removes_a_service_role_and_its_fallback_in_one_step() {
    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    observe(&f.store, &service(53), m(1), 11);
    let device = f.holder(acme(1));
    // Settle binding/activity expiry before crossing the service's boundary.
    f.retention(m(1) + 180 * DAY);
    assert_eq!(f.stored(device).unwrap().roles.len(), 1);
    let version = f.device(device).version;
    f.retention(m(1) + 180 * DAY + 1);
    assert_eq!(f.device(device).version, version + 1);
    assert_eq!(f.stored(device).unwrap().roles, []);
    assert!(f.stored(device).unwrap().device_type.value().is_none());
    let (source, paths) = f.latest_change(device);
    assert_eq!(source, ChangeSource::Expiry);
    assert!(paths.contains(&"classification.roles".to_string()));
    assert!(paths.contains(&"classification.device_type".to_string()));
    f.assert_current(device);
}

#[test]
fn a_later_type_candidate_replaces_role_fallback_and_override_reset_restores_roles() {
    use crate::{DaiDeviceRole, DaiOperatorClassification};

    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    observe(&f.store, &service(53), m(1), 11);
    let device = f.holder(acme(1));
    assert_eq!(
        f.stored(device).unwrap().device_type.value(),
        Some(&DaiDeviceType::Server)
    );
    let version = f.device(device).version;
    let entries = f.changes(device).len();
    let removed = DaiOperatorClassification {
        remove_roles: [DaiDeviceRole::DnsServer].into(),
        ..Default::default()
    };
    f.set(device, &removed).unwrap();
    assert_eq!(f.stored(device).unwrap().roles, []);
    assert!(f.stored(device).unwrap().device_type.value().is_none());
    f.set(device, &DaiOperatorClassification::default())
        .unwrap();
    assert_eq!(
        f.stored(device).unwrap().roles[0].origin,
        DaiInferenceOrigin::Pack
    );
    assert_eq!(f.device(device).version, version + 2);
    assert_eq!(f.changes(device).len(), entries + 2);

    observe(&f.store, &printer("", "_a._tcp"), m(2), 12);
    let stored = f.stored(device).unwrap();
    assert_eq!(stored.device_type.value(), Some(&DaiDeviceType::Printer));
    assert_eq!(stored.roles[0].role, DaiDeviceRole::DnsServer);
    assert!(
        stored
            .device_type
            .evidence
            .iter()
            .all(|e| e.input != DaiInputKind::Role)
    );
    assert_eq!(f.device(device).version, version + 3);
    assert_eq!(f.changes(device).len(), entries + 3);
    f.assert_current(device);
}

#[test]
fn merge_and_split_recompute_pack_roles_from_moved_fingerprints() {
    use crate::DaiDeviceRole;

    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    apply_pack(&f.store, "20261218.1", |pack| {
        pack.roles = serde_json::from_value(serde_json::json!([
            {"id":"dns", "role":"dns_server", "grade":"high",
             "any_service":[{"port":53,"proto":"tcp"}]},
            {"id":"print", "role":"printer", "grade":"low", "dhcp_vendor_class":"^Print$"}
        ]))
        .unwrap();
    });
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    observe(&f.store, &ack_at(m(0), "10.0.0.2", globex(2)), m(0), 10);
    observe(&f.store, &service(53), m(1), 11);
    let mut body = fingerprint(globex(2));
    if let Body::DhcpFingerprint { class_id, .. } = &mut body {
        *class_id = b"Print".to_vec();
    }
    observe(&f.store, &body, m(1), 11);
    let (one, two) = (f.holder(acme(1)), f.holder(globex(2)));
    assert_eq!(
        f.stored(one).unwrap().roles[0].role,
        DaiDeviceRole::DnsServer
    );
    assert_eq!(f.stored(two).unwrap().roles[0].role, DaiDeviceRole::Printer);
    let version = f.device(one).version;
    let entries = f.changes(one).len();
    f.dai()
        .merge_devices(
            CUSTOMER,
            one,
            &[two],
            &crate::DaiDeviceContextEdit::default(),
            &NOW,
        )
        .unwrap();
    let merged = f.stored(one).unwrap();
    assert_eq!(
        merged.roles.iter().map(|r| r.role).collect::<Vec<_>>(),
        [DaiDeviceRole::DnsServer, DaiDeviceRole::Printer]
    );
    assert!(merged.device_type.in_conflict());
    assert_eq!(f.device(one).version, version + 1);
    assert_eq!(f.changes(one).len(), entries + 1);
    assert_eq!(f.latest_change(one).0, ChangeSource::Operator);
    assert!(
        f.latest_change(one)
            .1
            .contains(&"classification.roles".to_string())
    );

    let new = f
        .dai()
        .split_device(
            CUSTOMER,
            one,
            &[DaiIdentifier::from(&id(globex(2)))],
            &(NOW + 1),
        )
        .unwrap();
    assert_eq!(
        f.stored(one).unwrap().roles[0].role,
        DaiDeviceRole::DnsServer
    );
    assert_eq!(f.stored(new).unwrap().roles[0].role, DaiDeviceRole::Printer);
    assert_eq!(f.stored(one).unwrap().roles.len(), 1);
    assert_eq!(f.stored(new).unwrap().roles.len(), 1);
    assert_eq!(
        f.stored(one).unwrap().device_type.value(),
        Some(&DaiDeviceType::Server)
    );
    assert_eq!(
        f.stored(new).unwrap().device_type.value(),
        Some(&DaiDeviceType::Printer)
    );
    assert_eq!(f.device(one).version, version + 2);
    assert_eq!(f.changes(one).len(), entries + 2);
    for device in [one, new] {
        assert_eq!(f.latest_change(device).0, ChangeSource::Operator);
        assert!(
            f.latest_change(device)
                .1
                .contains(&"classification.roles".to_string())
        );
        f.assert_current(device);
    }
}

#[test]
fn mdns_role_changes_are_recorded_and_reads_preserve_all_role_metadata() {
    use crate::DaiDeviceRole;

    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    let device = f.holder(acme(1));
    let mut body = fingerprint(acme(1));
    if let Body::DhcpFingerprint { class_id, .. } = &mut body {
        *class_id = b"Print".to_vec();
    }
    observe(&f.store, &body, m(1), 11);
    assert_eq!(f.stored(device).unwrap().roles, []);
    let version = f.device(device).version;
    let entries = f.changes(device).len();
    observe(&f.store, &printer("", "_a._tcp"), m(2), 12);
    assert_eq!(f.device(device).version, version + 1);
    assert_eq!(f.changes(device).len(), entries + 1);
    assert_eq!(
        f.latest_change(device).0,
        ChangeSource::Observation(kind_number(super::super::observation::body_kind(&printer(
            "", "_a._tcp"
        ))))
    );
    let change = f
        .latest_values(device)
        .into_iter()
        .find(|(path, _, _)| path == "classification.roles")
        .unwrap();
    assert_eq!(change.1, "null");
    assert_eq!(
        change.2,
        r#"[{"value":"printer","grade":"medium","origin":"pack"}]"#
    );
    observe(&f.store, &service(53), m(3), 13);
    let roles = f.stored(device).unwrap().role_values();
    assert_eq!(
        roles.iter().map(|r| r.value).collect::<Vec<_>>(),
        [DaiDeviceRole::DnsServer, DaiDeviceRole::Printer]
    );
    let row = f
        .store
        .dai_devices_by_id(CUSTOMER, &[device], NOW)
        .unwrap()
        .pop()
        .unwrap()
        .1
        .unwrap();
    assert_eq!(row.classification.roles, roles);
    let answer = f
        .store
        .dai_resolve(
            CUSTOMER,
            &[DaiResolveItem {
                site: None,
                sensors: Vec::new(),
                channels: Vec::new(),
                ip: ip(ADDR),
                when: DaiResolveWhen::At(m(3)),
            }],
            crate::DaiResolveOptions {
                with_explanation: false,
                ..Default::default()
            },
            NOW,
        )
        .unwrap()
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(answer.classification.unwrap().roles, roles);
    assert_eq!(
        listed(
            &f,
            &DaiDeviceFilter {
                roles: Some(vec![DaiDeviceRole::Printer]),
                ..Default::default()
            }
        ),
        [device]
    );
    assert_eq!(
        listed(
            &f,
            &DaiDeviceFilter {
                roles: Some(vec![DaiDeviceRole::DhcpServer]),
                ..Default::default()
            }
        ),
        [] as [Uuid; 0]
    );
    f.assert_current(device);
}
