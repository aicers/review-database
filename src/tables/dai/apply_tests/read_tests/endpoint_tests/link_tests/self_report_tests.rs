//! Tests of what the os and hardware tables of the endpoints on a device make
//! of its classification: when it is computed, what the history, the change
//! feed and the checks show of it, and the end of the tables' use.

use std::rc::Rc;

use review_protocol::types::{
    DaiHostHardwareRow, DaiHostListeningPortRow, DaiHostSoftwareRow, DaiSide, DaiSoftwareSource,
};

use super::{
    super::super::super::{
        super::{
            change_feed::push_classification, classify::Classifier,
            operator::set_before_operation_commit_hook, self_report::ClassificationRow,
        },
        classify_tests::apply_pack,
        enable_at,
    },
    *,
};
use crate::{
    ClassificationPack, DAI_SELF_REPORT_MAX_DEVICES, DaiCheckReason, DaiConfidence, DaiDeviceCheck,
    DaiDeviceClassification, DaiDeviceRole, DaiFingerprintKind, DaiFingerprintLabelFields,
    DaiInferenceOrigin, DaiInferredField, DaiInferredRole, DaiInferredValue, DaiNotJudgedReason,
    DaiOperatorClassification, DaiOsFamily, NewClassificationPack, PackEolRow, PackPatternRule,
    classification::tests::host_pack,
};

mod read_tests;

/// The limit of the age of a usable table.
const AGE: i64 = 30 * DAY;
const NO_DEVICE: [Uuid; 0] = [];

// ---- Helpers ----

/// Changes `pack` to [`host_pack`] with a rule for each SSDP server a test
/// observes, end-of-support rows and user agents of Windows 10.
fn host_rules(pack: &mut ClassificationPack) {
    let version = pack.manifest.version;
    *pack = host_pack();
    pack.manifest.version = version;
    for (id, result) in [
        (
            "linux-printer",
            serde_json::json!({"device_type": "printer", "os_family": "linux", "vendor": "Acme"}),
        ),
        (
            "windows-server",
            serde_json::json!({"device_type": "server", "os_family": "windows"}),
        ),
        (
            "windows-10-22h2",
            serde_json::json!({"os_name": "Windows 10", "os_version": "22H2"}),
        ),
        (
            "windows-10-21h2",
            serde_json::json!({"os_name": "Windows 10", "os_version": "21H2"}),
        ),
        (
            "windows-server-2012",
            serde_json::json!({"os_name": "Windows Server 2012"}),
        ),
    ] {
        pack.ssdp.push(PackPatternRule {
            id: format!("ssdp-{id}"),
            pattern: format!("^{id}$"),
            result: serde_json::from_value(result).unwrap(),
            grade: DaiConfidence::Medium,
        });
    }
    let eol = |id: &str, name: &str, version: Option<&str>, date: &str| PackEolRow {
        id: id.to_string(),
        os_name: name.to_string(),
        os_version: version.map(str::to_string),
        eol: date.parse().unwrap(),
    };
    pack.eol = vec![
        eol("eol-21", "Windows 10", Some("21H2"), "2023-06-13"),
        eol("eol-22", "Windows 10", Some("22H2"), "2099-10-14"),
        eol("eol-12", "Windows Server 2012", None, "2023-10-10"),
    ];
    pack.ua_regexes["os_parsers"] = serde_json::json!([
        {"regex": "(Windows NT 10\\.0)", "os_replacement": "Windows", "os_v1_replacement": "10"},
    ]);
}

/// Returns a world with [`host_rules`] applied whose customer's learning period
/// ended long before [`NOON`].
fn ruled() -> World {
    let w = world();
    apply_pack(&w.store, "20261218.1", host_rules);
    enable_at(&w, NOON - 90 * DAY);
    w
}

fn windows(role: &str, name: &str, build: &str) -> DaiHostRows {
    let DaiHostRows::Os(mut rows) = os_rows(Some(role), None) else {
        unreachable!("it returns an os table");
    };
    rows[0].name = Some(name.to_string());
    rows[0].build = Some(build.to_string());
    DaiHostRows::Os(rows)
}

fn windows_10(role: &str) -> DaiHostRows {
    windows(role, "Windows 10 Pro", "19045.1")
}

fn made_by(vendor: &str) -> DaiHostRows {
    DaiHostRows::Hardware(vec![DaiHostHardwareRow {
        vendor: Some(vendor.to_string()),
        model: None,
        r#virtual: None,
    }])
}

fn ssdp(server: &str) -> DaiObservationBody {
    DaiObservationBody::SsdpAdvert {
        ip: ip(ADDRS[0]),
        kind: String::new(),
        usn: String::new(),
        server: server.to_string(),
    }
}

fn service(port: u16) -> DaiObservationBody {
    DaiObservationBody::Service {
        server_ip: ip(ADDRS[0]),
        port,
        proto: 6,
        external_client: false,
    }
}

/// Returns a value with the first letter of its origin, `-` for none.
fn short<T: std::fmt::Display>(field: &DaiInferredField<T>) -> String {
    field.inferred.as_ref().map_or_else(
        || "-".to_string(),
        |inferred| format!("{}:{}", &inferred.origin.to_string()[..1], inferred.value),
    )
}

impl World {
    fn store_rows(&self, n: u128, rows: DaiHostRows, time: i64) {
        store_table(&self.dai(), &table_of(n, rows, "", time), time);
    }

    fn row_of(&self, device: Uuid) -> ClassificationRow {
        let dai = self.dai();
        dai.read(|txn| dai.lock_classification_row(txn, CUSTOMER, device))
            .unwrap()
            .unwrap_or_default()
    }

    fn classified(&self, device: Uuid) -> DaiDeviceClassification {
        self.row_of(device).result
    }

    /// Returns the type, the OS, the vendor and the roles of `device`.
    fn values(&self, device: Uuid) -> String {
        let of = self.classified(device);
        let mut texts = vec![
            short(&of.device_type),
            short(&of.os_family),
            short(&of.os_name),
            short(&of.os_version),
            short(&of.vendor),
        ];
        texts.extend(
            of.roles
                .iter()
                .map(|role| format!("{}:{}", &role.origin.to_string()[..1], role.role)),
        );
        texts.join(" ")
    }

    /// Creates the device of the MAC 1, puts endpoint 1 on it as its MAC does
    /// and returns it, with nothing in the feed.
    fn with_endpoint(&mut self) -> Uuid {
        let device = self.device_of_mac(1);
        self.on_device(1, own_hw(1), device);
        self.process(&[1], m(1));
        self.clear_feed();
        device
    }

    /// Returns the source, the time and the paths of the changes of `device`
    /// after the version `version`.
    fn changes_after(&self, device: Uuid, version: u64) -> Vec<(ChangeSource, i64, Vec<String>)> {
        self.changes(device)
            .into_iter()
            .filter(|(at, _)| *at > version)
            .map(|(_, entry)| {
                let paths = entry.fields.into_iter().map(|field| field.path).collect();
                (entry.source, entry.time, paths)
            })
            .collect()
    }

    fn version(&self, device: Uuid) -> u64 {
        self.f.device(device).version
    }

    /// Asserts that the stored classification of `device` is the one its
    /// inputs and the tables usable at `now` give.
    fn assert_current(&self, device: Uuid, now: i64) {
        let dai = self.dai();
        let computed = dai
            .read(|txn| {
                let row = dai.device_in(txn, CUSTOMER, device)?.unwrap();
                dai.classify(txn, CUSTOMER, device, &row, &Classifier::new(now))
            })
            .unwrap()
            .result;
        let stored = self.classified(device);
        let expected = DaiDeviceClassification {
            computed_at: stored.computed_at,
            ..computed
        };
        assert_eq!(stored, expected);
    }

    fn expired(&self, now: i64) -> Vec<Uuid> {
        self.store.dai_expired_self_reports(CUSTOMER, now).unwrap()
    }

    fn recompute(&self, devices: &[Uuid], now: i64) {
        self.store
            .recompute_dai_self_reports(CUSTOMER, devices, now)
            .unwrap();
    }

    fn duplicate_key(&self, n: u128, time: i64) {
        self.store
            .record_dai_duplicate_key(id(n), time, time)
            .unwrap();
    }
}

fn paths(fields: &[&str]) -> Vec<String> {
    fields
        .iter()
        .map(|field| format!("classification.{field}"))
        .collect()
}

fn type_changed(device: Uuid, before: DaiDeviceType, after: DaiDeviceType) -> FeedChange {
    FeedChange::DeviceTypeChanged {
        device,
        before,
        after,
    }
}

fn roles_changed(device: Uuid, added: &[DaiDeviceRole], removed: &[DaiDeviceRole]) -> FeedChange {
    FeedChange::RolesChanged {
        device,
        added: added.iter().copied().collect(),
        removed: removed.iter().copied().collect(),
    }
}

const DC: DaiDeviceRole = DaiDeviceRole::DomainController;
const SERVER_TYPE: DaiDeviceType = DaiDeviceType::Server;
const WORKSTATION: DaiDeviceType = DaiDeviceType::Workstation;

// ---- Values ----

#[test]
fn a_host_gives_its_device_a_family_a_type_and_a_role_without_a_pack() {
    let mut w = world();
    let device = w.with_endpoint();
    assert_eq!(w.values(device), "- - - - -");
    w.store_rows(1, windows_10("domain_controller"), m(2));
    w.store_rows(1, made_by("Dell Inc."), m(2));
    w.process(&[1], m(3));
    let expected = "s:server s:windows - - - s:domain_controller";
    assert_eq!(w.values(device), expected);
    assert_eq!(w.classified(device).self_report, Some(id(1)));

    // The next pack gives the names.
    apply_pack(&w.store, "20261218.1", host_rules);
    while !w.store.recompute_dai_customer(CUSTOMER, m(4)).unwrap() {}
    let expected = "s:server s:windows s:Windows 10 s:22H2 s:Dell s:domain_controller";
    assert_eq!(w.values(device), expected);
}

#[test]
fn a_linux_host_has_the_family_of_its_enrollment() {
    let mut w = ruled();
    let device = w.with_endpoint();
    let txn = w.db().transaction();
    let map = w.store.senta_endpoint_map();
    let mut enrolled = w.dai().senta_endpoint_in(&txn, id(1)).unwrap().unwrap();
    enrolled.os = "linux".to_string();
    map.write_row(&txn, &enrolled).unwrap();
    txn.commit().unwrap();
    let DaiHostRows::Os(mut rows) = os_rows(Some("domain_controller"), None) else {
        unreachable!("it returns an os table");
    };
    rows[0].name = Some("ubuntu".to_string());
    rows[0].version = Some("22.04.3".to_string());
    w.store_rows(1, DaiHostRows::Os(rows), m(2));
    w.process(&[1], m(3));
    assert_eq!(w.values(device), "- s:linux s:Ubuntu s:22.04 -");
}

#[test]
fn an_operator_goes_before_the_host_on_the_device_and_on_a_fingerprint() {
    let mut w = ruled();
    let device = w.with_endpoint();
    let syn = DaiObservationBody::SynFingerprint {
        ip: ip(ADDRS[0]),
        mac: None,
        ip_ttl: 63,
        df: false,
        tcp_flags: 2,
        window: 1,
        window_scale: None,
        mss: None,
        options: vec![2],
    };
    w.observed(A, &syn, m(2), m(2));
    w.store_rows(1, windows_10("domain_controller"), m(2));
    w.store_rows(1, made_by("Dell Inc."), m(2));
    w.process(&[1], m(3));
    let host = "s:server s:windows s:Windows 10 s:22H2 s:Dell s:domain_controller";
    assert_eq!(w.values(device), host);

    let all = DaiPageRequest {
        from: None,
        direction: DaiPageDirection::Forward,
        limit: 10,
    };
    let found = w
        .store
        .dai_unknown_fingerprints(CUSTOMER, Some(DaiFingerprintKind::Syn), None, &all)
        .unwrap();
    let hash = &found.rows[0].fingerprint_hash;
    let label = |fields: Option<&DaiFingerprintLabelFields>| {
        w.dai()
            .change_fingerprint_label(
                CUSTOMER,
                DaiFingerprintKind::Syn,
                hash,
                fields.map(|fields| (fields, "")),
                m(4),
            )
            .unwrap();
    };
    label(Some(&DaiFingerprintLabelFields {
        device_type: Some(DaiDeviceType::Media),
        vendor: Some("Globex".to_string()),
        ..DaiFingerprintLabelFields::default()
    }));
    assert_eq!(
        w.values(device),
        "f:media s:windows s:Windows 10 s:22H2 f:Globex s:domain_controller"
    );
    label(Some(&DaiFingerprintLabelFields {
        os_family: Some(DaiOsFamily::Linux),
        ..DaiFingerprintLabelFields::default()
    }));
    assert_eq!(
        w.values(device),
        "s:server f:linux - - s:Dell s:domain_controller"
    );
    let set = DaiOperatorClassification {
        device_type: Some(DaiDeviceType::Iot),
        os_family: Some(DaiOsFamily::Windows),
        remove_roles: [DC].into(),
        ..DaiOperatorClassification::default()
    };
    w.edit(device, |edit| {
        edit.set_operator_classification(set.clone()).unwrap();
    });
    let values = "d:iot d:windows s:Windows 10 s:22H2 s:Dell";
    assert_eq!(w.values(device), values);
    assert_eq!(w.classified(device).self_report, Some(id(1)));
}

#[test]
fn every_combination_of_the_layers_goes_by_their_order() {
    let syn = DaiObservationBody::SynFingerprint {
        ip: ip(ADDRS[0]),
        mac: None,
        ip_ttl: 63,
        df: false,
        tcp_flags: 2,
        window: 1,
        window_scale: None,
        mss: None,
        options: vec![2],
    };
    for (reports, seen) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut w = ruled();
        let device = w.with_endpoint();
        w.observed(A, &syn, m(2), m(2));
        if seen {
            w.observed(A, &ssdp("linux-printer"), m(2), m(2));
        }
        if reports {
            w.store_rows(1, windows_10("server"), m(2));
            w.store_rows(1, made_by("Dell Inc."), m(2));
            w.process(&[1], m(3));
        }
        let hash = w
            .store
            .dai_unknown_fingerprints(
                CUSTOMER,
                Some(DaiFingerprintKind::Syn),
                None,
                &DaiPageRequest {
                    from: None,
                    direction: DaiPageDirection::Forward,
                    limit: 1,
                },
            )
            .unwrap()
            .rows
            .remove(0)
            .fingerprint_hash;
        for (labelled, set) in [(false, false), (true, false), (true, true), (false, true)] {
            let fields = DaiFingerprintLabelFields {
                device_type: Some(DaiDeviceType::Media),
                os_family: Some(DaiOsFamily::Bsd),
                vendor: Some("Globex".to_string()),
                ..DaiFingerprintLabelFields::default()
            };
            w.dai()
                .change_fingerprint_label(
                    CUSTOMER,
                    DaiFingerprintKind::Syn,
                    &hash,
                    labelled.then_some((&fields, "")),
                    m(4),
                )
                .unwrap();
            let operator = if set {
                DaiOperatorClassification {
                    device_type: Some(DaiDeviceType::Iot),
                    os_family: Some(DaiOsFamily::Embedded),
                    vendor: Some("Acme".to_string()),
                    ..DaiOperatorClassification::default()
                }
            } else {
                DaiOperatorClassification::default()
            };
            w.edit(device, |edit| {
                edit.set_operator_classification(operator.clone()).unwrap();
            });
            let expected = if set {
                "d:iot d:embedded - - d:Acme"
            } else if labelled {
                "f:media f:bsd - - f:Globex"
            } else if reports {
                "s:server s:windows s:Windows 10 s:22H2 s:Dell"
            } else if seen {
                "p:printer p:linux - - p:Acme"
            } else {
                "- - - - -"
            };
            let case = (reports, seen, labelled, set);
            assert_eq!(w.values(device), expected, "{case:?}");
        }
    }
}

// ---- Which tables count ----

#[test]
fn a_table_counts_within_thirty_days_and_after_the_mark_of_its_key() {
    for (after, counts) in [(AGE, true), (AGE + 1, false)] {
        let mut w = ruled();
        let device = w.with_endpoint();
        w.store_rows(1, windows_10("server"), m(2));
        w.process(&[1], m(2) + after);
        let values = w.values(device);
        assert_eq!(values != "- - - - -", counts, "{after}: {values}");
        w.assert_replays_write_nothing(m(2) + after);
    }
    for (after, counts) in [(DAY, false), (DAY + 1, true)] {
        let mut w = ruled();
        let device = w.with_endpoint();
        w.duplicate_key(1, m(2));
        w.store_rows(1, windows_10("server"), m(2) + after);
        w.process(&[1], m(2) + after);
        let values = w.values(device);
        assert_eq!(values != "- - - - -", counts, "{after}: {values}");
    }
}

#[test]
fn a_hardware_table_counts_only_beside_a_usable_os_table() {
    let mut w = ruled();
    let device = w.with_endpoint();
    let version = w.version(device);
    w.store_rows(1, made_by("Dell Inc."), m(2));
    w.process(&[1], m(3));
    assert_eq!(w.values(device), "- - - - -");
    assert_eq!(w.version(device), version);
    // Without one, and with one no longer usable.
    let os = "s:server s:windows s:Windows 10 s:22H2 -";
    w.store_rows(1, windows_10("server"), m(2) + AGE + 1);
    w.process(&[1], m(2) + AGE + 1);
    assert_eq!(w.values(device), os);
    let time = m(3) + AGE;
    w.confirmed(1, DaiHostTable::Hardware, time);
    w.process(&[1], time);
    let all = "s:server s:windows s:Windows 10 s:22H2 s:Dell";
    assert_eq!(w.values(device), all);
    // The later of the two tables gives the time.
    let changed = w.changes_after(device, version);
    assert_eq!(
        changed,
        [
            (
                HOST_STATE,
                m(2) + AGE + 1,
                paths(&["device_type", "os_family", "os_name", "os_version"])
            ),
            (HOST_STATE, time, paths(&["vendor"])),
        ]
    );
}

#[test]
fn the_endpoint_confirmed_last_gives_the_values_at_the_next_computation() {
    let mut w = ruled();
    let device = w.with_endpoint();
    w.reported(2, own_hw(2), m(1));
    w.put_on(2, device, m(1));
    w.store_rows(1, windows_10("server"), m(2));
    w.store_rows(2, windows_10("workstation"), m(2));
    w.process(&[1, 2], m(3));
    // Of two confirmed at the same time, the one of the smaller id.
    assert_eq!(w.classified(device).self_report, Some(id(1)));
    assert!(w.values(device).starts_with("s:server"));

    // A confirmation alone computes nothing, also after a restart.
    let version = w.version(device);
    w.confirmed(2, DaiHostTable::Os, m(90));
    w.process(&[1, 2], m(91));
    w.times = DaiEndpointReportTimes::default();
    w.process(&[1, 2], m(92));
    assert_eq!(w.version(device), version);
    assert_eq!(w.classified(device).self_report, Some(id(1)));

    // The next computation uses it, whatever causes it.
    w.observed(A, &ssdp("linux-printer"), m(93), m(93));
    assert_eq!(w.classified(device).self_report, Some(id(2)));
    assert!(w.values(device).starts_with("s:workstation"));
    let changed = w.changes_after(device, version);
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0].1, m(93));

    // One stored for the other has the device computed.
    w.store_rows(1, windows_10("domain_controller"), m(94));
    w.process(&[1], m(95));
    assert_eq!(w.classified(device).self_report, Some(id(1)));
}

#[test]
fn endpoints_confirmed_for_long_do_not_take_turns() {
    let mut w = ruled();
    let device = w.with_endpoint();
    w.reported(2, own_hw(2), m(1));
    w.put_on(2, device, m(1));
    w.store_rows(1, windows_10("server"), m(2));
    w.store_rows(2, windows_10("workstation"), m(2));
    w.process(&[1, 2], m(3));
    w.clear_feed();
    let version = w.version(device);
    let computed = w.classified(device);
    assert_eq!(computed.self_report, Some(id(1)));

    // Both tables stay usable all the time, long after the 30 days that follow
    // the computation, and the other endpoint is always confirmed last.
    let mut time = m(2);
    for round in 0..8 {
        time += 10 * DAY;
        w.confirmed(1, DaiHostTable::Os, time);
        w.confirmed(2, DaiHostTable::Os, time + HOUR);
        if round % 2 == 0 {
            w.times = DaiEndpointReportTimes::default();
        }
        w.process(&[1, 2], time + 2 * HOUR);
        assert_eq!(w.classified(device), computed, "{round}");
        w.assert_replays_write_nothing(time + 2 * HOUR);
    }
    assert_eq!((w.version(device), w.feed_rows()), (version, vec![]));

    // One that was not confirmed for that long became usable again.
    time += AGE + DAY;
    w.confirmed(2, DaiHostTable::Os, time);
    w.process(&[2], time);
    assert_eq!(w.classified(device).self_report, Some(id(2)));
}

/// Returns a world with the endpoints 1 and 2, whose values differ, on one
/// device, both with an os and a hardware table of [`START`], and that device,
/// computed with the self-report of endpoint 1.
fn with_two_endpoints() -> (World, Uuid) {
    let mut w = ruled();
    let device = w.with_endpoint();
    w.reported(2, own_hw(2), m(1));
    w.put_on(2, device, m(1));
    for (n, role, vendor) in [
        (1, "server", "Dell Inc."),
        (2, "workstation", "GLOBEX CORP"),
    ] {
        w.store_rows(n, windows_10(role), START);
        w.store_rows(n, made_by(vendor), START);
    }
    w.process(&[1, 2], START);
    w.clear_feed();
    assert_eq!(w.values(device), VALUES_OF_1);
    (w, device)
}

/// When the tables of [`with_two_endpoints`] were taken.
const START: i64 = NOON + 2 * MINUTE;
const VALUES_OF_1: &str = "s:server s:windows s:Windows 10 s:22H2 s:Dell";
const VALUES_OF_2: &str = "s:workstation s:windows s:Windows 10 s:22H2 s:Globex";

impl World {
    /// Has both endpoints confirm `table` at `time`, endpoint 2 a nanosecond
    /// later, so that its values are those of the next computation.
    fn both_confirmed(&self, table: DaiHostTable, time: i64) {
        for (n, time) in [(1, time), (2, time + 1)] {
            self.confirmed(n, table, time);
        }
    }

    /// Has both endpoints confirm the table that is not `table` every 10 days
    /// after [`START`] until `end` and processes them each time.
    fn other_confirmed_until(&mut self, table: DaiHostTable, end: i64) {
        let other = match table {
            DaiHostTable::Os => DaiHostTable::Hardware,
            _ => DaiHostTable::Os,
        };
        let mut time = START + 10 * DAY;
        while time < end {
            self.both_confirmed(other, time);
            self.process(&[1, 2], time + 1);
            time += 10 * DAY;
        }
    }

    /// Returns everything a computation of `device` can change.
    fn state_of(&self, device: Uuid) -> (ClassificationRow, u64, usize, Vec<(i64, FeedChange)>) {
        (
            self.row_of(device),
            self.version(device),
            self.changes(device).len(),
            self.feed_rows(),
        )
    }
}

#[test]
fn a_confirmation_after_no_gap_computes_nothing_however_old_the_computation_is() {
    for table in [DaiHostTable::Os, DaiHostTable::Hardware] {
        for (last, computes) in [
            (30 * DAY + 12 * HOUR, false),
            (23 * HOUR + AGE, false),
            // More than 30 days after the one before it.
            (23 * HOUR + AGE + 1, true),
        ] {
            for processed in [false, true] {
                let case = format!("{table:?} {last} {processed}");
                let (mut w, device) = with_two_endpoints();
                let before = w.state_of(device);
                w.both_confirmed(table, START + 23 * HOUR);
                if processed {
                    w.process(&[1, 2], START + 23 * HOUR + 1);
                }
                w.other_confirmed_until(table, START + last);
                assert_eq!(w.state_of(device), before, "{case}");

                w.both_confirmed(table, START + last);
                let now = START + last + 1;
                w.process(&[1, 2], now);
                if computes {
                    assert_eq!(w.classified(device).computed_at, Some(now), "{case}");
                    assert_eq!(w.values(device), VALUES_OF_2, "{case}");
                    assert_eq!(w.version(device), before.1 + 1, "{case}");
                } else {
                    assert_eq!(w.state_of(device), before, "{case}");
                }
                // Also with nothing in memory.
                w.assert_replays_write_nothing(now);
            }
        }
    }
}

#[test]
fn a_table_confirmed_after_a_lapse_computes_the_device() {
    for table in [DaiHostTable::Os, DaiHostTable::Hardware] {
        for recomputed in [false, true] {
            // One confirmation after the gap, or two before the processing.
            for again in [false, true] {
                let case = format!("{table:?} {recomputed} {again}");
                let (mut w, device) = with_two_endpoints();
                let lapsed = START + AGE + DAY;
                w.other_confirmed_until(table, lapsed);
                if recomputed {
                    assert_eq!(w.expired(lapsed), [device], "{case}");
                    w.recompute(&[device], lapsed);
                    let expected = match table {
                        DaiHostTable::Os => "- - - - -",
                        _ => "s:workstation s:windows s:Windows 10 s:22H2 -",
                    };
                    assert_eq!(w.values(device), expected, "{case}");
                }
                w.both_confirmed(table, lapsed + HOUR);
                let mut now = lapsed + HOUR + 1;
                if again {
                    now += 2 * HOUR;
                    w.both_confirmed(table, now - 1);
                }
                w.times = DaiEndpointReportTimes::default();
                w.process(&[1, 2], now);
                assert_eq!(w.classified(device).computed_at, Some(now), "{case}");
                assert_eq!(w.values(device), VALUES_OF_2, "{case}");
                w.assert_replays_write_nothing(now);
            }
        }
    }
}

#[test]
fn a_time_in_which_the_key_counted_as_duplicated_is_a_gap() {
    for table in [DaiHostTable::Os, DaiHostTable::Hardware] {
        // Confirmed in that time too, or only after it.
        for meanwhile in [false, true] {
            let case = format!("{table:?} {meanwhile}");
            let (mut w, device) = with_two_endpoints();
            let before = w.state_of(device);
            let mark = START + 2 * DAY;
            w.duplicate_key(1, mark);
            if meanwhile {
                w.confirmed(1, table, mark + DAY);
                w.process(&[1, 2], mark + DAY);
            }
            // Of the endpoint whose key it is not, nothing had a gap.
            w.confirmed(2, table, mark + DAY + 1);
            w.process(&[1, 2], mark + DAY + 1);
            assert_eq!(w.state_of(device), before, "{case}");

            let now = mark + DAY + 2;
            w.confirmed(1, table, now + HOUR);
            w.process(&[1, 2], now + HOUR);
            let computed = w.classified(device).computed_at;
            assert_eq!(computed, Some(now + HOUR), "{case}");
            w.assert_replays_write_nothing(now + HOUR);
            // The next one follows without a gap.
            let after = w.state_of(device);
            w.confirmed(1, table, now + 2 * DAY);
            w.process(&[1, 2], now + 2 * DAY);
            assert_eq!(w.state_of(device), after, "{case}");
        }
    }
}

#[test]
fn a_confirmation_that_is_not_stored_closes_no_gap() {
    let (mut w, device) = with_two_endpoints();
    w.both_confirmed(DaiHostTable::Os, START + HOUR - 1);
    w.other_confirmed_until(DaiHostTable::Os, START + AGE);
    let now = START + AGE + 2;
    w.both_confirmed(DaiHostTable::Os, now - 1);
    w.process(&[1, 2], now);
    assert_eq!(w.classified(device).computed_at, Some(now));
}

#[test]
fn a_confirmation_does_not_write_the_classification() {
    let (mut w, device) = with_two_endpoints();
    let before = w.row_of(device);
    // Several within a day, and then one every other day.
    let hours = (2..=22).step_by(4).chain((48..=1_200).step_by(48));
    for hour in hours {
        let time = START + hour * HOUR;
        w.both_confirmed(DaiHostTable::Os, time);
        w.both_confirmed(DaiHostTable::Hardware, time);
        let written = w.written();
        w.process(&[1, 2], time + 1);
        assert_eq!(w.written(), written, "{hour}");
    }
    assert_eq!(w.row_of(device), before);
}

// ---- What computes a device ----

#[test]
fn a_stored_table_computes_the_device_once() {
    let mut w = ruled();
    let device = w.with_endpoint();
    let version = w.version(device);
    w.store_rows(1, windows_10("server"), m(2));
    // Not before the endpoint is processed.
    assert_eq!(w.values(device), "- - - - -");
    w.process(&[1], m(3));
    let first = paths(&["device_type", "os_family", "os_name", "os_version"]);
    let expected = [(HOST_STATE, m(2), first)];
    assert_eq!(w.changes_after(device, version), expected);
    // One without a difference, and a confirmation, change nothing.
    let version = w.version(device);
    w.store_rows(1, windows_10("server"), m(4));
    w.process(&[1], m(5));
    w.confirmed(1, DaiHostTable::Os, m(70));
    w.process(&[1], m(71));
    assert_eq!(w.version(device), version);
    w.assert_replays_write_nothing(m(72));
    w.assert_current(device, m(72));
    // One that is not usable takes the values away, "now".
    w.duplicate_key(1, m(80));
    w.store_rows(1, windows_10("workstation"), m(81));
    w.process(&[1], m(82));
    assert_eq!(w.values(device), "- - - - -");
    let changed = w.changes_after(device, version);
    assert_eq!(
        (changed.len(), changed[0].0, changed[0].1),
        (1, HOST_STATE, m(82))
    );
    assert_eq!(w.feed_rows(), []);
}

#[test]
fn an_endpoint_without_a_table_computes_the_device_only_when_it_leaves() {
    let mut w = ruled();
    let device = w.with_endpoint();
    w.store_rows(1, windows_10("server"), m(2));
    w.process(&[1], m(3));
    let before = w.row_of(device);
    for n in [2, 3] {
        w.reported(n, own_hw(n), m(4));
    }
    w.store_rows(3, made_by("GLOBEX CORP"), m(4));

    w.put_on(2, device, m(5));
    w.process(&[1, 2], m(5));
    assert_eq!(w.row_of(device), before);
    // One with a table is a reason, also if its table is not used.
    w.put_on(3, device, m(6));
    w.process(&[1, 2, 3], m(6));
    assert_eq!(w.classified(device).computed_at, Some(m(6)));
    assert_eq!(w.classified(device).self_report, Some(id(1)));

    split_in(&w.dai(), device, &[endpoint_id(2)]).unwrap();
    assert_eq!(w.classified(device).computed_at, Some(NOW));
}

#[test]
fn a_confirmation_that_makes_a_table_usable_computes_the_device() {
    let mut w = ruled();
    let device = w.with_endpoint();
    w.store_rows(1, windows_10("server"), m(2));
    w.process(&[1], m(3));
    let version = w.version(device);
    let late = m(2) + AGE + DAY;
    w.recompute(&w.expired(late), late);
    assert_eq!(w.values(device), "- - - - -");
    for restarted in [false, true] {
        if restarted {
            w.times = DaiEndpointReportTimes::default();
        }
        w.process(&[1], late + 1);
        assert_eq!(w.values(device), "- - - - -");
    }
    w.confirmed(1, DaiHostTable::Os, late + DAY);
    w.process(&[1], late + DAY + 1);
    assert!(w.values(device).starts_with("s:server"));
    let changed = w.changes_after(device, version);
    let times: Vec<_> = changed.iter().map(|change| (change.0, change.1)).collect();
    assert_eq!(times, [(HOST_STATE, late), (HOST_STATE, late + DAY)]);
    assert_eq!(w.feed_rows(), []);

    // The same for the end of a mark, which no one asked about meanwhile.
    let mark = late + 2 * DAY;
    w.duplicate_key(1, mark);
    w.recompute(&w.expired(mark), mark);
    assert_eq!(w.values(device), "- - - - -");
    w.confirmed(1, DaiHostTable::Os, mark + DAY + 1);
    w.process(&[1], mark + DAY + 1);
    assert!(w.values(device).starts_with("s:server"));
}

#[test]
fn a_new_device_is_created_with_the_values_of_its_host() {
    let mut w = ruled();
    w.interfaces(1, &[], m(0));
    w.store_rows(1, windows_10("domain_controller"), m(2));
    w.store_rows(1, made_by("Dell Inc."), m(3));
    w.alive(1, m(4));
    let device = w.device_of(1).unwrap();
    let expected = "s:server s:windows s:Windows 10 s:22H2 s:Dell s:domain_controller";
    assert_eq!(w.values(device), expected);
    let [(1, created)] = &w.changes(device)[..] else {
        panic!("a new device has one entry");
    };
    assert_eq!((created.kind, created.time), (ChangeKind::Created, m(2)));
    assert_eq!(w.feed_rows(), []);
    w.assert_replays_write_nothing(m(5));
}

#[test]
fn an_endpoint_linked_by_its_mac_changes_the_classification_at_the_time_of_its_tables() {
    let mut w = ruled();
    let device = w.leased(lan(1), ADDRS[0], m(0));
    w.observed(A, &ssdp("linux-printer"), m(0), m(0));
    // An operator's type, as a printer is no machine an endpoint is on.
    let set = DaiOperatorClassification {
        device_type: Some(SERVER_TYPE),
        ..DaiOperatorClassification::default()
    };
    w.edit(device, |edit| {
        edit.set_operator_classification(set.clone()).unwrap();
    });
    assert_eq!(w.values(device), "d:server p:linux - - p:Acme");
    w.clear_feed();
    let version = w.version(device);
    w.had(1, ADDRS[0], m(0), m(5));
    w.interfaces(1, &[(LAN, lan(1))], m(5));
    w.store_rows(1, windows_10("member_server"), m(3));
    w.store_rows(1, made_by("Dell Inc."), m(4));
    w.alive(1, m(6));
    assert_eq!(w.device_of(1), Some(device));
    assert_eq!(
        w.values(device),
        "d:server s:windows s:Windows 10 s:22H2 s:Dell"
    );
    let changed = w.changes_after(device, version);
    let of_values: Vec<_> = changed
        .iter()
        .filter(|(_, _, paths)| paths.iter().any(|path| path.starts_with("classification.")))
        .collect();
    let all = paths(&["os_family", "os_name", "os_version", "vendor"]);
    assert_eq!(of_values, [&(HOST_STATE, m(4), all)]);
    assert_eq!(w.feed_rows(), []);
    w.assert_replays_write_nothing(m(7));
}

#[test]
fn a_reinstalled_endpoint_changes_the_values_as_a_stored_table_does() {
    let mut w = ruled();
    let device = w.device_of_mac(1);
    w.on_device(1, hw(1, Some(1)), device);
    w.store_rows(1, windows_10("workstation"), m(2));
    w.process(&[1], m(3));
    w.clear_feed();
    let version = w.version(device);
    w.store_rows(2, windows_10("server"), m(10));
    w.reported(2, hw(1, Some(1)), m(12));
    assert_eq!(w.device_of(2), Some(device));
    assert_eq!(w.classified(device).self_report, Some(id(2)));
    let changed = w.changes_after(device, version);
    assert_eq!(
        changed.last(),
        Some(&(HOST_STATE, m(10), paths(&["device_type"])))
    );
    let expected = [(m(10), type_changed(device, WORKSTATION, SERVER_TYPE))];
    assert_eq!(w.feed_rows(), expected);
}

#[test]
fn a_detachment_a_merge_and_a_split_compute_with_their_own_source() {
    let mut w = ruled();
    let first = w.with_endpoint();
    let second = w.device_of_mac(2);
    w.on_device(2, own_hw(2), second);
    w.store_rows(1, windows_10("server"), m(2));
    w.store_rows(2, windows_10("workstation"), m(3));
    w.process(&[1, 2], m(4));
    w.clear_feed();
    let version = w.version(first);

    merge_in(&w.dai(), first, &[second]).unwrap();
    assert_eq!(w.classified(first).self_report, Some(id(2)));
    let merged = w.changes_after(first, version);
    assert_eq!(
        (merged.len(), merged[0].0, merged[0].1),
        (1, ChangeSource::Operator, NOW)
    );
    assert!(
        merged[0]
            .2
            .contains(&"classification.device_type".to_string())
    );
    w.process(&[1, 2], NOW + 1);
    w.assert_replays_write_nothing(NOW + 1);

    let version = w.version(first);
    let new = split_in(&w.dai(), first, &[endpoint_id(2)]).unwrap();
    assert_eq!(w.classified(first).self_report, Some(id(1)));
    assert_eq!(w.classified(new).self_report, Some(id(2)));
    let split = w.changes_after(first, version);
    assert_eq!(
        (split.len(), split[0].0, split[0].1),
        (1, ChangeSource::Operator, NOW)
    );
    assert_eq!(w.feed_rows(), []);
    w.process(&[1, 2], NOW + 2);
    w.assert_replays_write_nothing(NOW + 2);
    drop(w);

    // A detachment: two endpoints of one hardware that take turns.
    let mut w = ruled();
    let device = w.with_endpoint();
    let shared = hw(9, Some(9));
    w.reported(1, shared.clone(), m(2));
    w.reported(2, shared.clone(), m(3));
    assert_eq!(w.device_of(2), Some(device));
    w.store_rows(1, windows_10("server"), m(3));
    w.store_rows(2, windows_10("workstation"), m(4));
    w.process(&[1, 2], m(4));
    assert_eq!(w.classified(device).self_report, Some(id(2)));
    w.clear_feed();
    w.take_turns(&[1, 2, 1, 2], &shared, 5);
    let new = w.device_of(2).unwrap();
    assert_ne!(new, device);
    for (device, n) in [(device, 1), (new, 2)] {
        assert_eq!(w.classified(device).self_report, Some(id(n)));
        w.assert_current(device, m(9));
        let sources: Vec<_> = w
            .changes(device)
            .into_iter()
            .filter(|(_, entry)| entry.kind == ChangeKind::Split)
            .map(|(_, entry)| (entry.source, entry.fields.len() > 1))
            .collect();
        assert_eq!(sources, [(ChangeSource::Automatic, true)]);
    }
    let kinds: Vec<_> = w
        .feed_rows()
        .into_iter()
        .map(|(_, change)| change)
        .collect();
    assert!(
        kinds
            .iter()
            .all(|change| matches!(change, FeedChange::ConflictOpened { .. })),
        "{kinds:?}"
    );
}

#[test]
fn a_vdi_taken_off_its_device_takes_its_values_along() {
    let mut w = ruled();
    set_vdi_in(&w.dai(), 1, true);
    let device = w.with_endpoint();
    w.store_rows(1, windows_10("workstation"), m(2));
    w.process(&[1], m(3));
    // The table is confirmed to the end, the reports are not.
    let late = m(3) + 200 * DAY;
    w.confirmed(1, DaiHostTable::Os, late);
    w.retention(late);
    assert_eq!(w.device_of(1), None);
    assert_eq!(w.values(device), "- - - - -");
    assert_eq!(
        w.changes(device).pop().unwrap().1.source,
        ChangeSource::Expiry
    );
}

// ---- The change feed ----

#[test]
fn installing_an_endpoint_changes_the_history_and_not_the_feed() {
    let mut w = ruled();
    let device = w.with_endpoint();
    w.observed(A, &ssdp("linux-printer"), m(1), m(1));
    w.clear_feed();
    let version = w.version(device);
    w.store_rows(1, windows_10("domain_controller"), m(2));
    w.process(&[1], m(3));
    let expected = "s:server s:windows s:Windows 10 s:22H2 p:Acme s:domain_controller";
    assert_eq!(w.values(device), expected);
    let all = ["device_type", "os_family", "os_name", "os_version", "roles"];
    assert_eq!(
        w.changes_after(device, version),
        [(HOST_STATE, m(2), paths(&all))]
    );
    assert_eq!(w.feed_rows(), []);
}

#[test]
fn a_change_of_what_the_host_reports_is_in_the_feed_once() {
    let mut w = ruled();
    let device = w.with_endpoint();
    let mut minute = 2;
    let mut then = |w: &mut World, role: &str| {
        minute += 2;
        w.clear_feed();
        w.store_rows(1, windows_10(role), m(minute));
        w.process(&[1], m(minute + 1));
        let rows = w.feed_rows();
        assert!(rows.iter().all(|(time, _)| *time == m(minute)));
        rows.into_iter()
            .map(|(_, change)| change)
            .collect::<Vec<_>>()
    };
    assert_eq!(then(&mut w, "workstation"), []);
    assert_eq!(
        then(&mut w, "server"),
        [type_changed(device, WORKSTATION, SERVER_TYPE)]
    );
    assert_eq!(
        then(&mut w, "domain_controller"),
        [roles_changed(device, &[DC], &[])]
    );
    assert_eq!(then(&mut w, "domain_controller"), []);
    assert_eq!(
        then(&mut w, "member_server"),
        [roles_changed(device, &[], &[DC])]
    );
    // A role the pack gives too stays when the host stops giving it.
    for port in [88, 389] {
        w.observed(A, &service(port), m(30), m(30));
    }
    assert!(w.values(device).ends_with("p:domain_controller"));
    minute = 40;
    let mut then = |w: &mut World, role: &str| {
        minute += 2;
        w.clear_feed();
        w.store_rows(1, windows_10(role), m(minute));
        w.process(&[1], m(minute + 1));
        w.feed_rows().len()
    };
    assert_eq!(then(&mut w, "domain_controller"), 0);
    assert!(w.values(device).ends_with("s:domain_controller"));
    assert_eq!(then(&mut w, "member_server"), 0);
}

#[test]
fn an_observation_that_sees_a_new_table_first_reports_its_change() {
    let mut w = ruled();
    let device = w.with_endpoint();
    w.store_rows(1, windows_10("workstation"), m(2));
    w.process(&[1], m(3));
    w.clear_feed();
    let version = w.version(device);
    w.store_rows(1, windows_10("server"), m(4));
    w.observed(A, &ssdp("nothing"), m(6), m(6));
    let expected = [(m(6), type_changed(device, WORKSTATION, SERVER_TYPE))];
    assert_eq!(w.feed_rows(), expected);
    let source = ChangeSource::Observation(kind_number(Kind::SsdpAdvert));
    let changed = [(source, m(6), paths(&["device_type"]))];
    assert_eq!(w.changes_after(device, version), changed);
    // The processing finds nothing left to do.
    w.process(&[1], m(7));
    assert_eq!(w.changes_after(device, version), changed);
    assert_eq!(w.feed_rows(), expected);
}

#[test]
fn a_change_of_a_table_is_held_back_in_the_learning_period() {
    let mut w = ruled();
    let device = w.with_endpoint();
    let start = m(0);
    enable_at(&w, start);
    let end = start + 7 * DAY;
    for (time, role, is_written) in [
        (end - 2, "workstation", false),
        (end - 1, "server", false),
        (end, "workstation", true),
    ] {
        w.clear_feed();
        w.store_rows(1, windows_10(role), time);
        // The time of the table decides, not "now".
        w.process(&[1], end + HOUR);
        assert_eq!(w.feed_rows().len(), usize::from(is_written), "{role}");
    }
    assert!(w.values(device).starts_with("s:workstation"));
}

/// Returns a classification with a type, a family and the domain controller
/// role, each with its origin, computed with a self-report if one is of it or
/// if `reported`.
fn with_origins(
    device_type: (DaiDeviceType, DaiInferenceOrigin),
    family: (DaiOsFamily, DaiInferenceOrigin),
    role: Option<(DaiInferenceOrigin, DaiConfidence)>,
    reported: bool,
) -> DaiDeviceClassification {
    fn field<T>((value, origin): (T, DaiInferenceOrigin)) -> DaiInferredField<T> {
        DaiInferredField {
            inferred: Some(DaiInferredValue {
                value,
                grade: Some(DaiConfidence::High),
                origin,
            }),
            ..DaiInferredField::default()
        }
    }
    DaiDeviceClassification {
        device_type: field(device_type),
        os_family: field(family),
        roles: role
            .into_iter()
            .map(|(origin, grade)| DaiInferredRole {
                role: DC,
                grade: Some(grade),
                origin,
                evidence: Vec::new(),
            })
            .collect(),
        self_report: reported.then(|| id(1)),
        ..DaiDeviceClassification::default()
    }
}

#[test]
fn the_feed_leaves_out_what_only_a_layer_changed() {
    use DaiConfidence::{High, Low};
    use DaiInferenceOrigin::{DeviceOperator, Pack, SelfReport};
    let device = id(77);
    let changes = |before: &DaiDeviceClassification, after: &DaiDeviceClassification| {
        let mut feed = Vec::new();
        push_classification(&mut feed, device, false, before, after);
        feed.into_iter()
            .map(|change| match change {
                FeedChange::DeviceTypeChanged { .. } => "type",
                FeedChange::OsChanged { .. } => "os",
                FeedChange::RolesChanged { added, removed, .. } => {
                    match (added.len(), removed.len()) {
                        (1, 0) => "+role",
                        (0, 1) => "-role",
                        other => panic!("{other:?}"),
                    }
                }
                other => panic!("{other:?}"),
            })
            .collect::<Vec<_>>()
    };
    // The type and the family, each value in each layer.
    for before in [Pack, DeviceOperator, SelfReport] {
        for after in [Pack, DeviceOperator, SelfReport] {
            let one = with_origins(
                (SERVER_TYPE, before),
                (DaiOsFamily::Linux, before),
                None,
                true,
            );
            let other = with_origins(
                (WORKSTATION, after),
                (DaiOsFamily::Windows, after),
                None,
                true,
            );
            let is_written = (before == SelfReport) == (after == SelfReport);
            let expected: &[&str] = if is_written { &["type", "os"] } else { &[] };
            assert_eq!(changes(&one, &other), expected, "{before} {after}");
        }
    }
    let of = |role, reported| {
        with_origins(
            (SERVER_TYPE, Pack),
            (DaiOsFamily::Linux, Pack),
            role,
            reported,
        )
    };
    let (host, pack, low) = (
        Some((SelfReport, High)),
        Some((Pack, High)),
        Some((Pack, Low)),
    );
    for (before, after, expected) in [
        // The host starts and ceases to report.
        (of(None, false), of(host, true), &[][..]),
        (of(host, true), of(None, false), &[]),
        // It reported before, and still does.
        (of(None, true), of(host, true), &["+role"]),
        (of(host, true), of(None, true), &["-role"]),
        // A role both layers give, and one of them loses.
        (of(pack, false), of(host, true), &[]),
        (of(host, true), of(pack, false), &[]),
        (of(host, true), of(pack, true), &[]),
        // A pack role changes beside the host, whether it reports or not.
        (of(pack, true), of(None, true), &["-role"]),
        (of(None, false), of(pack, true), &["+role"]),
        (of(pack, true), of(None, false), &["-role"]),
        // A low role of the pack counts as none.
        (of(low, false), of(host, true), &[]),
        (of(low, true), of(host, true), &["+role"]),
    ] {
        assert_eq!(changes(&before, &after), expected, "{before:?} {after:?}");
    }
}

// ---- The end of the use of a table ----

#[test]
fn an_expired_table_gives_the_values_of_the_pack_back() {
    let mut w = ruled();
    let device = w.with_endpoint();
    w.observed(A, &ssdp("linux-printer"), m(1), m(1));
    let of_pack = w.values(device);
    w.store_rows(1, windows_10("domain_controller"), m(2));
    w.store_rows(1, made_by("Dell Inc."), m(3));
    w.process(&[1], m(3));
    w.clear_feed();
    let reported = w.values(device);
    // Both ends of the 30 days, and of each table on its own.
    assert_eq!(w.expired(m(2) + AGE), NO_DEVICE);
    assert_eq!(w.expired(m(2) + AGE + 1), [device]);
    w.confirmed(1, DaiHostTable::Os, m(100));
    assert_eq!(w.expired(m(3) + AGE), NO_DEVICE);
    let now = m(3) + AGE + 1;
    assert_eq!(w.expired(now), [device]);
    let version = w.version(device);
    w.recompute(&[device], now);
    assert_eq!(w.values(device), reported.replace("s:Dell", "p:Acme"));
    assert_eq!(
        w.changes_after(device, version),
        [(HOST_STATE, m(100), paths(&["vendor"]))]
    );
    assert_eq!(w.expired(now), NO_DEVICE);

    let now = m(100) + AGE + 1;
    assert_eq!(w.expired(now), [device]);
    let version = w.version(device);
    w.recompute(&[device], now);
    assert_eq!(w.values(device), of_pack);
    let all = ["device_type", "os_family", "os_name", "os_version", "roles"];
    assert_eq!(
        w.changes_after(device, version),
        [(HOST_STATE, now, paths(&all))]
    );
    assert_eq!((w.expired(now), w.feed_rows()), (vec![], vec![]));
    w.assert_replays_write_nothing(now);
}

#[test]
fn a_key_that_begins_to_count_as_duplicated_ends_the_use_too() {
    let mut w = ruled();
    let device = w.with_endpoint();
    w.store_rows(1, windows_10("server"), m(2));
    w.process(&[1], m(3));
    assert_eq!(w.expired(m(4)), NO_DEVICE);
    w.duplicate_key(1, m(4));
    // Nothing is stored before it is looked for.
    w.process(&[1], m(5));
    assert!(w.values(device).starts_with("s:server"));
    assert_eq!(w.expired(m(5)), [device]);
    w.recompute(&[device], m(5));
    assert_eq!(w.values(device), "- - - - -");
}

#[test]
fn the_recompute_takes_what_is_there_when_it_runs() {
    let mut w = ruled();
    let device = w.with_endpoint();
    let gone = w.device_of_mac(2);
    w.on_device(2, own_hw(2), gone);
    for n in [1, 2] {
        w.store_rows(n, windows_10("server"), m(2));
    }
    w.process(&[1, 2], m(3));
    let now = m(2) + AGE + 1;
    let mut listed = w.expired(now);
    listed.sort_unstable();
    let mut both = vec![device, gone];
    both.sort_unstable();
    assert_eq!(listed, both);

    // One confirmed after it was listed keeps its values.
    w.confirmed(1, DaiHostTable::Os, now);
    let version = w.version(device);
    // One merged away is passed over, and so is one that never was.
    merge_in(&w.dai(), device, &[gone]).unwrap();
    let merged = w.version(device);
    assert!(merged > version);
    w.recompute(&[gone, id(99), device, device], now);
    assert_eq!(w.version(device), merged);
    assert!(w.values(device).starts_with("s:server"));

    // With identification off nothing is done.
    let now = now + AGE + 1;
    assert_eq!(w.expired(now), [device]);
    w.off();
    let written = w.written();
    w.recompute(&[device], now);
    assert_eq!(w.written(), written);
}

#[test]
fn the_recompute_takes_a_hundred_devices() {
    let w = ruled();
    let many: Vec<Uuid> = (0..=100).map(id).collect();
    assert_eq!(many.len(), DAI_SELF_REPORT_MAX_DEVICES + 1);
    let written = w.written();
    w.store
        .recompute_dai_self_reports(CUSTOMER, &many, m(0))
        .unwrap_err();
    w.recompute(&many[1..], m(0));
    assert_eq!(w.written(), written);
}

#[test]
fn more_than_a_hundred_devices_expire_in_chunks() {
    let mut w = ruled();
    for n in 201..=305 {
        put_endpoint(&w.store, n, CUSTOMER);
        w.interfaces(n, &[], m(0));
        w.store_rows(n, windows_10("server"), m(0));
        w.report(n, hw(1, None), m(1));
    }
    let all: Vec<u128> = (201..=305).collect();
    for chunk in all.chunks(DAI_PROCESS_MAX_ENDPOINTS) {
        w.process(chunk, m(1));
    }
    let now = m(0) + AGE + 1;
    let expired = w.expired(now);
    assert_eq!(expired.len(), 105);
    for chunk in expired.chunks(DAI_SELF_REPORT_MAX_DEVICES) {
        w.recompute(chunk, now);
    }
    assert_eq!(w.expired(now), NO_DEVICE);
    assert_eq!(w.feed_rows(), []);
}

// ---- Racing and repeating ----

#[test]
fn a_table_stored_during_a_computation_is_found_by_the_next_processing() {
    let store_dc = |db: &rocksdb::OptimisticTransactionDB| {
        store_table(
            &open_dai(db),
            &table_of(1, windows_10("domain_controller"), "", m(10)),
            m(10),
        );
    };
    // During the processing, which is run again, and during a sensor's
    // observation, which may miss it.
    let mut w = ruled();
    let device = w.with_endpoint();
    w.store_rows(1, windows_10("server"), m(2));
    set_before_commit_hook(Box::new(store_dc));
    w.process(&[1], m(11));
    assert!(w.values(device).ends_with("s:domain_controller"));
    w.assert_current(device, m(11));
    drop(w);

    let mut w = ruled();
    let device = w.with_endpoint();
    w.store_rows(1, windows_10("server"), m(2));
    w.process(&[1], m(3));
    w.clear_feed();
    super::super::super::super::super::apply::set_before_apply_commit_hook(Box::new(store_dc));
    w.observed(A, &ssdp("nothing"), m(11), m(11));
    w.process(&[1], m(12));
    assert!(w.values(device).ends_with("s:domain_controller"));
    w.assert_current(device, m(12));
    let expected = [roles_changed(device, &[DC], &[])];
    let feed: Vec<_> = w
        .feed_rows()
        .into_iter()
        .map(|(_, change)| change)
        .collect();
    assert_eq!(feed, expected);
}

#[test]
fn a_change_during_a_processing_or_a_recompute_is_not_lost() {
    // A pack applied while an endpoint is processed.
    let mut w = world();
    let device = w.with_endpoint();
    w.store_rows(1, windows_10("server"), m(2));
    apply_pack(&w.store, "20261218.1", host_rules);
    let mut pack = host_pack();
    pack.manifest.version = "20261219.1".parse().unwrap();
    host_rules(&mut pack);
    pack.host_os[0].os_version = Some("21H2 LTSC".to_string());
    let store = Rc::clone(&w.store);
    set_before_commit_hook(Box::new(move |_| {
        apply_pack(&store, "20261219.1", |to| *to = pack);
    }));
    w.process(&[1], m(3));
    while !w.store.recompute_dai_customer(CUSTOMER, m(4)).unwrap() {}
    assert_eq!(
        w.values(device),
        "s:server s:windows s:Windows 10 s:21H2 LTSC -"
    );
    w.assert_current(device, m(4));

    // A table stored while the device is computed for one that expired.
    let now = m(2) + AGE + 1;
    set_before_commit_hook(Box::new(move |db| {
        let table = table_of(1, windows_10("workstation"), "", now);
        store_table(&open_dai(db), &table, now);
    }));
    w.recompute(&w.expired(now), now);
    w.process(&[1], now + 1);
    assert!(w.values(device).starts_with("s:workstation"));
    w.assert_current(device, now + 1);
}

#[test]
fn a_merge_or_a_split_racing_a_processing_has_the_new_table() {
    for splits in [false, true] {
        let mut w = ruled();
        let device = w.with_endpoint();
        let other = w.device_of_mac(2);
        w.store_rows(1, windows_10("workstation"), m(2));
        w.process(&[1], m(3));
        if splits {
            merge_in(&w.dai(), device, &[other]).unwrap();
            w.process(&[1], m(4));
        }
        let store = Rc::clone(&w.store);
        set_before_operation_commit_hook(Box::new(move |_| {
            let table = table_of(1, windows_10("server"), "", m(10));
            store_table(&store.dai(), &table, m(10));
            store
                .process_dai_endpoints(
                    CUSTOMER,
                    &[id(1)],
                    &mut DaiEndpointReportTimes::default(),
                    m(11),
                )
                .unwrap();
        }));
        if splits {
            split_in(&w.dai(), device, &[mac_id(2)]).unwrap();
        } else {
            merge_in(&w.dai(), device, &[other]).unwrap();
        }
        w.process(&[1], m(12));
        assert!(w.values(device).starts_with("s:server"), "{splits}");
        w.assert_current(device, m(12));
        w.assert_replays_write_nothing(m(13));
    }
}

#[test]
fn the_order_of_what_happens_to_a_device_makes_no_difference() {
    #[derive(Clone, Copy, Debug)]
    enum Step {
        Table,
        Hardware,
        Observation,
        Merge,
        Pack,
    }
    use Step::{Hardware, Merge, Observation, Pack, Table};
    let steps = [Table, Hardware, Observation, Merge, Pack];
    let mut orders: Vec<Vec<Step>> = Vec::new();
    for shift in 0..steps.len() {
        let mut order = steps.to_vec();
        order.rotate_left(shift);
        orders.push(order.clone());
        order.reverse();
        orders.push(order);
    }
    for (nth, order) in orders.into_iter().enumerate() {
        let mut w = ruled();
        let device = w.with_endpoint();
        let other = w.device_of_mac(2);
        let mut time = 10;
        for step in &order {
            time += 5;
            match step {
                Table => w.store_rows(1, windows_10("domain_controller"), m(time)),
                Hardware => w.store_rows(1, made_by("Dell Inc."), m(time)),
                Observation => w.observed(A, &ssdp("linux-printer"), m(time), m(time)),
                Merge => {
                    merge_in(&w.dai(), device, &[other]).unwrap();
                }
                Pack => apply_pack(&w.store, "20261219.1", host_rules),
            }
            // Processed in between in every other order.
            if nth % 2 == 0 {
                w.process(&[1], m(time + 1));
            }
        }
        let split = split_in(&w.dai(), device, &[mac_id(2)]).unwrap();
        w.process(&[1], m(60));
        while !w.store.recompute_dai_customer(CUSTOMER, m(61)).unwrap() {}
        let expected = "s:server s:windows s:Windows 10 s:22H2 s:Dell s:domain_controller";
        assert_eq!(w.values(device), expected, "{order:?}");
        for device in [device, split] {
            w.assert_current(device, m(61));
        }
        w.assert_replays_write_nothing(m(62));
    }
}

#[test]
fn a_preview_counts_the_devices_the_apply_changes() {
    let mut w = ruled();
    let device = w.with_endpoint();
    let other = w.device_of_mac(2);
    w.on_device(2, own_hw(2), other);
    w.device_of_mac(3);
    w.store_rows(1, windows_10("server"), m(2));
    w.store_rows(2, windows("server", "Windows Server 2012", "9200"), m(2));
    w.process(&[1, 2], m(3));
    w.clear_feed();

    // A pack in which the build of the first is another version.
    let mut pack = host_pack();
    pack.manifest.version = "20261219.1".parse().unwrap();
    host_rules(&mut pack);
    pack.host_os[0].os_version = Some("21H2 LTSC".to_string());
    w.store
        .stage_classification_pack(&NewClassificationPack {
            pack: &pack,
            archive: b"",
            archive_sha256: [0; 32],
            origin: crate::ClassificationPackOrigin::Upload,
            fetched_url: None,
            received_at: jiff::Timestamp::UNIX_EPOCH,
        })
        .unwrap();
    let version = pack.manifest.version;
    let count = |now| {
        w.store
            .preview_classification_pack(version, CUSTOMER, now)
            .unwrap()
    };
    let late = m(2) + AGE + 1;
    // Later both have lost their values.
    assert_eq!((count(m(4)), count(late)), (1, 2));
    let before: Vec<u64> = [device, other].map(|device| w.version(device)).to_vec();
    w.store
        .apply_classification_pack(version, jiff::Timestamp::UNIX_EPOCH)
        .unwrap();
    while !w.store.recompute_dai_customer(CUSTOMER, m(4)).unwrap() {}
    let after: Vec<u64> = [device, other].map(|device| w.version(device)).to_vec();
    assert_eq!(after, [before[0] + 1, before[1]]);
    assert_eq!(w.feed_rows(), []);
}

// ---- The end of support ----

impl World {
    /// Returns the OS and version the stored `eol_os` match of `device` is by.
    fn stored_eol(&self, device: Uuid) -> Option<String> {
        let dai = self.dai();
        let matches = dai
            .read(|txn| dai.matches_in(txn, CUSTOMER, DaiDeviceCheck::EolOs))
            .unwrap();
        matches.get(&device).map(|row| match &row.reason {
            DaiCheckReason::EolOs {
                os_name,
                os_version,
                ..
            } => format!("{os_name}/{}", os_version.as_deref().unwrap_or("-")),
            other => panic!("{other:?}"),
        })
    }

    /// Evaluates the checks at `now` and returns what `eol_os` says of
    /// `device`: the OS and version it matches by, or `-`.
    fn eol(&self, device: Uuid, now: i64) -> String {
        self.store.evaluate_dai_checks(CUSTOMER, now).unwrap();
        let checks = self.store.dai_checks(CUSTOMER, now).unwrap();
        let evaluation = checks.statuses[0].last_evaluation.clone().unwrap();
        match self.stored_eol(device) {
            Some(matched) => matched,
            None => match evaluation.not_judged.into_iter().next() {
                Some((DaiNotJudgedReason::VersionUnknown, _)) => "version_unknown".to_string(),
                Some((DaiNotJudgedReason::OsUnknown, _)) => "os_unknown".to_string(),
                Some((other, _)) => panic!("{other:?}"),
                None => "-".to_string(),
            },
        }
    }
}

#[test]
fn a_reported_os_out_of_support_matches_without_evidence() {
    for (name, build, reason) in [
        ("Windows 10 Pro", "19044", "Windows 10/21H2"),
        (
            "Windows Server 2012 Standard",
            "9200",
            "Windows Server 2012/-",
        ),
    ] {
        let mut w = ruled();
        let device = w.with_endpoint();
        let agent = DaiObservationBody::SoftwareString {
            ip: ip(ADDRS[0]),
            side: DaiSide::Client,
            source: DaiSoftwareSource::HttpUserAgent,
            text: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)".to_string(),
        };
        w.observed(A, &agent, m(1), m(1));
        w.store_rows(1, windows("server", name, build), m(2));
        w.process(&[1], m(3));
        assert_eq!(w.eol(device, m(4)), reason);

        // It stays after the 30 days until the device is computed.
        let (last, late) = (m(2) + AGE, m(2) + AGE + 1);
        assert_eq!(w.eol(device, last), reason);
        assert_eq!(w.eol(device, late), reason);
        // A new match is not made then.
        w.dai().delete_customer_checks(CUSTOMER).unwrap();
        assert_eq!(w.eol(device, late), "version_unknown");
        assert_eq!(w.eol(device, last), reason);
        // Nor is one by another row.
        w.dai().delete_customer_checks(CUSTOMER).unwrap();
        w.recompute(&[device], late);
        // The user agent still gives the family and a name without a date.
        assert_eq!(w.values(device), "- p:windows p:Windows - -");
        assert_eq!(w.eol(device, late), "version_unknown");
    }
}

#[test]
fn a_reported_match_is_judged_by_the_inputs_once_the_expired_table_is_gone() {
    /// The row of a name and the one of a version: the match by it, the server
    /// that gives it and the values of the pack with that.
    const BY_NAME: (&str, &str, &str) = (
        "Windows Server 2012/-",
        "windows-server-2012",
        "- p:windows p:Windows Server 2012 - -",
    );
    const BY_VERSION: (&str, &str, &str) = (
        "Windows 10/21H2",
        "windows-10-21h2",
        "- p:windows p:Windows 10 p:21H2 -",
    );
    let table_time = m(2);
    let late = table_time + AGE + 1;
    for (name, build, reported, own, other) in [
        (
            "Windows Server 2012 Standard",
            "9200",
            "s:server s:windows s:Windows Server 2012 - -",
            BY_NAME,
            BY_VERSION,
        ),
        (
            "Windows 10 Pro",
            "19044",
            "s:server s:windows s:Windows 10 s:21H2 -",
            BY_VERSION,
            BY_NAME,
        ),
    ] {
        for (row, is_same) in [(own, true), (other, false)] {
            // Exactly 30 days before the evaluation, and just beyond.
            for (seen, is_recent) in [(late - AGE, true), (late - AGE - 1, false)] {
                let case = format!("{name}, {}, recent: {is_recent}", row.0);
                let mut w = ruled();
                let device = w.with_endpoint();
                w.observed(A, &ssdp(row.1), seen, seen);
                w.store_rows(1, windows("server", name, build), table_time);
                w.process(&[1], m(3));
                assert_eq!(w.values(device), reported, "{case}");
                assert_eq!(w.eol(device, m(4)), own.0, "{case}");

                // The match stays until the first evaluation after the
                // recompute, which gives the values of the pack.
                assert_eq!(w.expired(late - 1), NO_DEVICE, "{case}");
                assert_eq!(w.expired(late), [device], "{case}");
                assert_eq!(w.eol(device, late), own.0, "{case}");
                w.recompute(&[device], late);
                assert_eq!(w.classified(device).self_report, None, "{case}");
                assert_eq!(w.values(device), row.2, "{case}");
                assert_eq!(w.stored_eol(device).as_deref(), Some(own.0), "{case}");

                let stays = is_same || is_recent;
                let expected = if stays { row.0 } else { "version_unknown" };
                assert_eq!(w.eol(device, late), expected, "{case}");
                let stored = w.stored_eol(device);
                assert_eq!(stored.as_deref(), stays.then_some(row.0), "{case}");
            }
        }
    }
}

#[test]
fn a_match_by_another_row_needs_a_usable_table() {
    let mut w = ruled();
    let device = w.with_endpoint();
    w.store_rows(1, windows("server", "Windows Server 2012", "9200"), m(2));
    w.process(&[1], m(3));
    assert_eq!(w.eol(device, m(4)), "Windows Server 2012/-");
    w.store_rows(1, windows("server", "Windows 10", "19044"), m(5));
    w.process(&[1], m(6));
    let late = m(5) + AGE + 1;
    assert_eq!(w.eol(device, late), "version_unknown");
    assert_eq!(w.eol(device, m(7)), "Windows 10/21H2");
}

#[test]
fn a_pack_version_under_a_reported_name_still_needs_evidence() {
    let mut w = ruled();
    let device = w.with_endpoint();
    w.observed(A, &ssdp("windows-10-21h2"), m(1), m(1));
    // A build without a row gives the name alone.
    w.store_rows(1, windows("server", "Windows 10", "1"), m(2) + 29 * DAY);
    w.process(&[1], m(3) + 29 * DAY);
    assert_eq!(w.values(device), "s:server s:windows s:Windows 10 p:21H2 -");
    assert_eq!(w.eol(device, m(1) + AGE), "Windows 10/21H2");
    w.dai().delete_customer_checks(CUSTOMER).unwrap();
    assert_eq!(w.eol(device, m(1) + AGE + 1), "version_unknown");
}

// ---- What the other tables do not change ----

#[test]
fn software_and_port_tables_change_nothing_of_a_device() {
    let mut w = ruled();
    let device = w.with_endpoint();
    w.store_rows(1, windows_10("server"), m(2));
    w.process(&[1], m(3));
    let of_device = |w: &World| {
        [
            super::super::super::super::super::super::DAI_SOFTWARE_PRODUCTS,
            super::super::super::super::super::super::DAI_SOFTWARE_STRINGS,
            super::super::super::super::super::super::DAI_SERVICES,
            DAI_DEVICES,
            DAI_DEVICE_CLASSIFICATION,
            DAI_DEVICE_CHANGES,
            DAI_CHANGE_FEED,
        ]
        .map(|family| w.rows(family))
    };
    let before = of_device(&w);
    w.store_rows(
        1,
        DaiHostRows::Software(vec![DaiHostSoftwareRow {
            name: "OpenSSH".to_string(),
            version: Some("9.6".to_string()),
            publisher: None,
        }]),
        m(4),
    );
    let ports = [88, 389].map(|port| DaiHostListeningPortRow {
        protocol: "tcp".to_string(),
        address: ip("0.0.0.0"),
        port,
        process_name: Some("lsass.exe".to_string()),
    });
    w.store_rows(1, DaiHostRows::ListeningPort(ports.to_vec()), m(4));
    w.process(&[1], m(5));
    w.times = DaiEndpointReportTimes::default();
    w.process(&[1], m(6));
    assert_eq!(of_device(&w), before);
    w.assert_current(device, m(6));
    // Also when the device is computed anyway.
    w.recompute(&[device], m(7));
    assert!(!w.values(device).contains("domain_controller"));
}
