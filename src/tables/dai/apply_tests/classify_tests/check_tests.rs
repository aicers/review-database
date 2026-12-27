//! Tests of the checks: what each matches, their settings, the evaluation
//! with its baselines and races, and the reads that show them.

mod endpoint_step_tests;
mod evaluation_tests;
mod judge_tests;
mod resolve_tests;
mod settings_tests;
mod silent_tests;

use super::{
    super::super::{
        check::{CheckPoint, MatchRow, StateRow, check_key, match_key, set_check_hook},
        device::{Origin, software_key},
        observation::ActivityRow,
        observed::{AttributeRow, ObservedRow, attribute_key, mac_text},
    },
    override_tests::ssdp_at,
    *,
};
use crate::{
    DaiCheckError, DaiCheckMatchKey, DaiCheckReason, DaiCheckSettings, DaiChecks, DaiCriticality,
    DaiDeviceCheck as Check, DaiDeviceContextEdit, DaiGradeFloor, DaiInferredValue,
    DaiNotJudgedReason as NotJudged, DaiServerRange, DaiValueChange, PackEolRow, PackNormalizeRow,
    PackPatternRule, PackSshRule, PackUaMapRule,
};

const SETTINGS: &str = super::super::super::super::DAI_CHECK_SETTINGS;
const MATCHES: &str = super::super::super::super::DAI_CHECK_MATCHES;
const STATE: &str = super::super::super::super::DAI_CHECK_STATE;
/// The version of the pack of [`eol_pack`].
const PACK: &str = "20261218.1";
/// The start of the UTC day of [`NOW`], 2023-11-14.
const TODAY: i64 = NOW.div_euclid(DAY) * DAY;
/// The oldest time that is recent at [`NOW`].
const RECENT: i64 = NOW - 30 * DAY;
const WINDOWS_7: &str = "Mozilla/5.0 (Windows NT 6.1; Win64; x64)";
const WINDOWS_10: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)";
/// A user agent that gives version 7 of `CentOS`.
const CENTOS_7: &str = "Mozilla/5.0 (X11; CentOS 7)";
/// The OS names and versions the rules of [`eol_pack`] yield.
const SYSTEMS: [(&str, &str); 11] = [
    ("Windows 7", ""),
    ("Windows 10", ""),
    ("CentOS", ""),
    ("CentOS", "7"),
    ("CentOS", "8"),
    ("CentOS", "9"),
    ("Ubuntu", ""),
    ("Ubuntu", "24.04"),
    ("Yesterday", ""),
    ("Today", ""),
    ("Tomorrow", ""),
];

fn eol(id: &str, name: &str, version: Option<&str>, date: &str) -> PackEolRow {
    PackEolRow {
        id: id.to_string(),
        os_name: name.to_string(),
        os_version: version.map(str::to_string),
        eol: date.parse().unwrap(),
    }
}

/// Changes `pack` so that an SSDP server, an SSH banner or a DHCP vendor
/// class `<name>/<version>/<grade>` yields one of [`SYSTEMS`] at that grade,
/// and [`WINDOWS_7`], [`WINDOWS_10`] and [`CENTOS_7`] theirs at medium.
fn eol_pack(pack: &mut ClassificationPack) {
    use crate::{PackNormalizeKind as Kind, PackUaField};

    let mut normalize = |kind, value: &str, family, os_name: Option<&str>| {
        let row = PackNormalizeRow {
            kind,
            value: value.to_string(),
            family,
            os_name: os_name.map(str::to_string),
            display: None,
        };
        if !pack.normalize.contains(&row) {
            pack.normalize.push(row);
        }
    };
    for (name, version) in SYSTEMS {
        if version.is_empty() {
            let family = if name.starts_with("Windows") {
                DaiOsFamily::Windows
            } else {
                DaiOsFamily::Linux
            };
            normalize(Kind::OsName, name, Some(family), None);
        } else {
            normalize(Kind::OsVersion, version, None, Some(name));
        }
    }
    let result = |name: &str, version: &str| {
        let mut result = serde_json::json!({ "os_name": name });
        if !version.is_empty() {
            result["os_version"] = version.into();
        }
        result
    };
    for (name, version) in SYSTEMS {
        for grade in [
            DaiConfidence::Low,
            DaiConfidence::Medium,
            DaiConfidence::High,
        ] {
            let pattern = format!("^{name}/{}/{grade}$", version.replace('.', "\\."));
            let rule = |kind: &str| PackPatternRule {
                id: format!("{kind}-{name}-{version}-{grade}"),
                pattern: pattern.clone(),
                result: serde_json::from_value(result(name, version)).unwrap(),
                grade,
            };
            pack.ssdp.push(rule("ssdp-os"));
            pack.dhcp_vendor_class.push(rule("class-os"));
            let rule = rule("ssh-os");
            pack.ssh.push(PackSshRule {
                id: rule.id,
                pattern: rule.pattern,
                result: Some(rule.result),
                product: None,
                version_group: None,
                grade,
            });
        }
    }
    pack.ua_regexes["os_parsers"] = serde_json::json!([
        {"regex": "(Windows NT 10\\.0)", "os_replacement": "Windows", "os_v1_replacement": "10"},
        {"regex": "(Windows NT 6\\.1)", "os_replacement": "Windows", "os_v1_replacement": "7"},
        {"regex": "(CentOS) (\\d+)"},
    ]);
    pack.ua_map = [
        ("Windows", "7", "Windows 7", ""),
        ("Windows", "10", "Windows 10", ""),
        ("CentOS", "7", "CentOS", "7"),
    ]
    .map(|(family, major, name, version)| PackUaMapRule {
        id: format!("ua-os-{family}-{major}"),
        field: PackUaField::Os,
        family: family.to_string(),
        os_major: Some(major.to_string()),
        os_minor: None,
        result: serde_json::from_value(result(name, version)).unwrap(),
        grade: DaiConfidence::Medium,
    })
    .to_vec();
    pack.eol = vec![
        eol("eol-w7", "Windows 7", None, "2020-01-14"),
        eol("eol-c", "CentOS", None, "2021-12-31"),
        eol("eol-c7", "CentOS", Some("7"), "2020-06-30"),
        eol("eol-c9", "CentOS", Some("9"), "2027-05-31"),
        eol("eol-y", "Yesterday", None, "2023-11-13"),
        eol("eol-t", "Today", None, "2023-11-14"),
        eol("eol-m", "Tomorrow", None, "2023-11-15"),
    ];
}

/// Returns a fixture with [`eol_pack`] applied, whose customer has a default
/// site and a learning period that ended long ago.
fn checked() -> Fixture {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    apply_pack(&f.store, PACK, eol_pack);
    enable(&f.store, NOW - 60 * DAY);
    f
}

/// Turns device identification of [`CUSTOMER`] on or off at `time`.
fn switch(store: &Store, on: bool, time: i64) {
    let stored = store.dai_settings(CUSTOMER).unwrap();
    let update = DaiSettingsUpdate {
        device_account_identification: on,
        observation_kinds: stored.enabled_observation_kinds(),
        inactivity_multiplier: stored.inactivity_multiplier,
        no_lease_inactivity_secs: stored.no_lease_inactivity_secs,
        evidence_aging_secs: stored.evidence_aging_secs,
        kerberos_preauth_realms: stored.kerberos_preauth_realms,
        coverage_alert_percent: None,
        history_retention_days: None,
        host_kinds: None,
    };
    store
        .dai()
        .set_settings(CUSTOMER, stored.revision, &update, &time)
        .unwrap();
}

/// Turns device identification off and on again at `time`.
fn enable(store: &Store, time: i64) {
    switch(store, false, time);
    switch(store, true, time);
}

/// Saves the check settings of [`CUSTOMER`], changed by `edit`.
fn configure(store: &Store, edit: impl FnOnce(&mut DaiChecks)) -> Result<DaiCheckSettings> {
    let stored = store.dai_checks(CUSTOMER, NOW).unwrap().settings;
    let mut checks = stored.checks;
    edit(&mut checks);
    store
        .dai()
        .set_check_settings(CUSTOMER, stored.revision, &checks, &NOW)
}

fn uuid(n: u16) -> Uuid {
    Uuid::from_u128(u128::from(n))
}

/// The values of a classification a test gives a device: each with its
/// grade, `None` for one an operator set.
#[derive(Clone, Copy, Default)]
struct Values<'a> {
    kind: Option<(DaiDeviceType, Option<DaiConfidence>)>,
    family: Option<(DaiOsFamily, Option<DaiConfidence>)>,
    name: Option<(&'a str, Option<DaiConfidence>)>,
    version: Option<(&'a str, Option<DaiConfidence>)>,
}

const LOW: Option<DaiConfidence> = Some(DaiConfidence::Low);
const MEDIUM: Option<DaiConfidence> = Some(DaiConfidence::Medium);
const HIGH: Option<DaiConfidence> = Some(DaiConfidence::High);
const SET: Option<DaiConfidence> = None;

/// Returns the values of OS `name`, in `version` unless it is empty, at
/// high.
fn system<'a>(name: &'a str, version: &'a str) -> Values<'a> {
    Values {
        name: Some((name, HIGH)),
        version: (!version.is_empty()).then_some((version, HIGH)),
        ..Values::default()
    }
}

fn field<S, T: From<S>>(value: Option<(S, Option<DaiConfidence>)>) -> DaiInferredField<T> {
    DaiInferredField {
        inferred: value.map(|(value, grade)| DaiInferredValue {
            value: value.into(),
            grade,
            origin: if grade.is_some() {
                DaiInferenceOrigin::Pack
            } else {
                DaiInferenceOrigin::DeviceOperator
            },
        }),
        ..DaiInferredField::default()
    }
}

impl From<Values<'_>> for DaiDeviceClassification {
    fn from(values: Values<'_>) -> Self {
        Self {
            device_type: field(values.kind),
            os_family: field(values.family),
            os_name: field(values.name),
            os_version: field(values.version),
            pack_version: Some(PACK.parse().unwrap()),
            computed_at: Some(NOON),
            ..Self::default()
        }
    }
}

/// An input a test gives a device.
#[derive(Clone, Copy, Debug)]
enum Input {
    Agent(&'static str),
    /// A server-side HTTP user agent, which no rule reads.
    ServerAgent(&'static str),
    Ssh(&'static str),
    Ssdp(&'static str),
    VendorClass(&'static str),
}

impl Fixture {
    /// Stores device `n`, created 60 days ago and seen now, changed by
    /// `edit`, as an observation would have left it.
    fn add(&self, n: u16, edit: impl FnOnce(&mut DeviceRow)) -> Uuid {
        let mut row = DeviceRow {
            identifiers: Vec::new(),
            names: Vec::new(),
            dhcp_server_seen: None,
            first_seen: Some(NOW - 60 * DAY),
            last_seen: Some(NOW),
            created: NOW - 60 * DAY,
            verdict: Verdict::Observed,
            activity: Activity::Active,
            origin: Origin::Observation,
            operator_asset_id: None,
            tags: Vec::new(),
            owner: None,
            criticality: None,
            memo: String::new(),
            fixed_ips: std::collections::BTreeSet::new(),
            operator_classification: crate::DaiOperatorClassification::default(),
            version: 1,
        };
        edit(&mut row);
        self.put(
            super::super::super::super::DAI_DEVICES,
            &device_key(CUSTOMER, uuid(n)),
            &row,
        );
        uuid(n)
    }

    /// Stores critical devices without an owner, numbered `numbers`.
    fn add_critical(&self, numbers: impl IntoIterator<Item = u16>) -> Vec<Uuid> {
        numbers
            .into_iter()
            .map(|n| self.add(n, |row| row.criticality = Some(DaiCriticality::Critical)))
            .collect()
    }

    /// Changes the stored row of `device`, with a new version.
    fn alter(&self, device: Uuid, edit: impl FnOnce(&mut DeviceRow)) {
        let mut row = self.device(device);
        edit(&mut row);
        row.version += 1;
        self.put(
            super::super::super::super::DAI_DEVICES,
            &device_key(CUSTOMER, device),
            &row,
        );
    }

    fn classify_as(&self, device: Uuid, values: impl Into<DaiDeviceClassification>) {
        let row = ClassificationRow {
            result: values.into(),
            ..ClassificationRow::default()
        };
        self.put(FAMILY, &device_key(CUSTOMER, device), &row);
    }

    /// Stores `input` of `device`, last seen at `last_seen`. A vendor class
    /// is one of the device's MAC, which [`add_mac`](Self::add_mac) gave it.
    fn input(&self, device: Uuid, input: Input, last_seen: i64) {
        use review_protocol::types::{DaiSide, DaiSoftwareSource as Source};

        use super::super::super::apply::{side_number, software_source_number};

        let seen = ObservedRow {
            body: ssdp_at(ADDR, ""),
            first_seen: last_seen - 1,
            last_seen,
        };
        let software = |side, source, text: &str| {
            let (side, source) = (side_number(side), software_source_number(source));
            self.put(
                super::super::super::super::DAI_SOFTWARE_STRINGS,
                &software_key(CUSTOMER, device, side, source, text),
                &SeenTimes {
                    first_seen: last_seen - 1,
                    last_seen,
                },
            );
        };
        match input {
            Input::Agent(text) => software(DaiSide::Client, Source::HttpUserAgent, text),
            Input::ServerAgent(text) => software(DaiSide::Server, Source::HttpUserAgent, text),
            Input::Ssh(text) => {
                software(DaiSide::Server, Source::Ssh, &format!("SSH-2.0-{text}"));
            }
            Input::Ssdp(text) => {
                let body = ssdp_at(ADDR, text);
                self.put(
                    super::super::super::super::DAI_DEVICE_ATTRIBUTES,
                    &attribute_key(CUSTOMER, device, &body).unwrap(),
                    &AttributeRow {
                        observed: ObservedRow { body, ..seen },
                        site: "site".to_string(),
                        ip: ip(ADDR),
                    },
                );
            }
            Input::VendorClass(text) => {
                let mut body = fingerprint(acme(1));
                if let Body::DhcpFingerprint { class_id, .. } = &mut body {
                    *class_id = text.as_bytes().to_vec();
                }
                let hash = identifier_hash(&body).unwrap();
                self.put(
                    super::super::super::super::DAI_DHCP_FINGERPRINTS,
                    &KeyWriter::default()
                        .u32(CUSTOMER)
                        .str(&mac_text(acme(1)))
                        .hash(&hash)
                        .finish(),
                    &ObservedRow { body, ..seen },
                );
            }
        }
    }

    /// Deletes every input of every device.
    fn clear_inputs(&self) {
        let dai = self.dai();
        for map in [&dai.software, &dai.attributes, &dai.fingerprints] {
            dai.delete_prefix(map, &customer_key(CUSTOMER)).unwrap();
        }
    }

    fn evaluate_checks(&self, now: i64) {
        self.store.evaluate_dai_checks(CUSTOMER, now).unwrap();
    }

    /// Deletes the matches and states, so that nothing matches yet.
    fn forget(&self) {
        self.dai().delete_customer_checks(CUSTOMER).unwrap();
    }

    /// Returns the stored matches of `check`, on or off, by device.
    fn stored_matches(&self, check: Check) -> BTreeMap<Uuid, MatchRow> {
        let dai = self.dai();
        dai.read(|txn| dai.matches_in(txn, CUSTOMER, check))
            .unwrap()
    }

    fn matching(&self, check: Check) -> Vec<Uuid> {
        self.stored_matches(check).into_keys().collect()
    }

    fn check_state(&self, check: Check) -> Option<StateRow> {
        let dai = self.dai();
        let key = check_key(CUSTOMER, check);
        dai.read(|txn| Dai::value_in(txn, &dai.check_state, &key))
            .unwrap()
    }

    /// Returns what the last finished evaluation of `check` found.
    fn evaluation(&self, check: Check) -> DaiCheckEvaluation {
        self.check_state(check)
            .and_then(|state| state.evaluation)
            .expect("an evaluated check")
    }

    /// Evaluates at `now` and returns what `check` says of the only device
    /// there is: `match`, `none` or why it was not judged.
    fn verdict(&self, check: Check, now: i64) -> &'static str {
        self.evaluate_checks(now);
        let evaluation = self.evaluation(check);
        assert_eq!(evaluation.evaluated_at, now);
        assert_eq!(evaluation.matches, self.stored_matches(check).len());
        let not_judged: Vec<_> = evaluation.not_judged.into_iter().collect();
        match (evaluation.matches, not_judged.as_slice()) {
            (1, []) => "match",
            (0, []) => "none",
            (0, [(NotJudged::OsUnknown, 1)]) => "os_unknown",
            (0, [(NotJudged::VersionUnknown, 1)]) => "version_unknown",
            (0, [(NotJudged::SiteAmbiguous, 1)]) => "site_ambiguous",
            (0, [(NotJudged::EndpointUndecided, 1)]) => "endpoint_undecided",
            (0, [(NotJudged::NeverHeard, 1)]) => "never_heard",
            (0, [(NotJudged::SensorDataMissing, 1)]) => "sensor_data_missing",
            other => panic!("not of one device: {other:?}"),
        }
    }

    /// Returns [`verdict`](Self::verdict) for a device with no match yet.
    fn first_verdict(&self, check: Check, now: i64) -> &'static str {
        self.forget();
        self.verdict(check, now)
    }

    /// Returns the check changes in the feed, in order.
    fn reported(&self) -> Vec<(Check, Uuid)> {
        self.written()
            .into_iter()
            .map(|change| match change {
                FeedChange::CheckMatched { check, device } => (check, device),
                other => panic!("not of a check: {other:?}"),
            })
            .collect()
    }

    /// Binds `addr` at `site` to `device` from `start` to `end`.
    fn bind_on(&self, device: Uuid, site: &str, addr: &str, start: i64, end: Option<i64>) {
        let row = BindingRow {
            end,
            device,
            evidence_kind: 1,
            evidence_identifier: mac_id(1),
            server_id: None,
            last_strong: start,
            inactivity: 1_000 * DAY,
            end_estimated: false,
            exclusion_close: false,
            tentative: false,
            device_by_ndp: false,
            lease_end: None,
            dhcpv6_client: None,
            endpoint: None,
            shared_mac: false,
        };
        self.put(
            super::super::super::super::DAI_BINDINGS,
            &binding_key(CUSTOMER, site, ip(addr), start),
            &row,
        );
        self.put(
            super::super::super::super::DAI_DEVICE_BINDINGS,
            &device_binding_key(CUSTOMER, device, site, ip(addr), start),
            &(),
        );
    }

    fn clear_bindings(&self) {
        let dai = self.dai();
        for map in [&dai.bindings, &dai.device_bindings] {
            dai.delete_prefix(map, &customer_key(CUSTOMER)).unwrap();
        }
    }

    /// Records that `addr` was last active at `site` at `last_seen`.
    fn active_at(&self, site: &str, addr: &str, last_seen: i64) {
        self.put(
            super::super::super::super::DAI_IP_ACTIVITY,
            &address_key(CUSTOMER, site, ip(addr)),
            &ActivityRow {
                first_seen: last_seen - DAY,
                last_seen,
            },
        );
    }

    /// Records that an endpoint reported `addr` at `time`.
    fn report(&self, addr: &str, time: i64) {
        self.store
            .senta_endpoint_ip_history_map()
            .record(CUSTOMER, uuid(0xe0), &[ip(addr)], time)
            .unwrap();
    }

    fn clear_reports(&self) {
        self.store
            .senta_endpoint_ip_history_map()
            .delete_customer(CUSTOMER)
            .unwrap();
    }

    fn first_site(&self) -> String {
        self.store.ensure_default_site(CUSTOMER).unwrap()
    }

    fn other_site(&self) -> String {
        self.dai()
            .create_site(CUSTOMER, "Other", &[], &[], &(NOW - 60 * DAY))
            .unwrap()
    }
}

fn range(site: &str, network: &str) -> DaiServerRange {
    DaiServerRange {
        site: site.to_string(),
        network: network.parse().unwrap(),
    }
}
