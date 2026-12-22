//! Tests of what an operator sets of a device's classification: the checks,
//! the history it leaves, a merge and a split, and the races it survives.

use std::collections::BTreeSet;

use super::*;
use crate::{
    DaiDeviceError, DaiDeviceRole, DaiOperatorClassification, PackNormalizeKind, PackNormalizeRow,
    PackPatternRule, tables::MAP_NAMES,
};

/// Changes `pack` so that its SSDP rules yield `Ubuntu` with `24.04` and
/// `Debian` with `12`, both at medium, from the texts `ubuntu` and `debian`.
pub(super) fn with_linux_names(pack: &mut ClassificationPack) {
    let normalize = |kind, value: &str, family, os_name: Option<&str>| PackNormalizeRow {
        kind,
        value: value.to_string(),
        family,
        os_name: os_name.map(ToString::to_string),
        display: None,
    };
    pack.normalize.extend([
        normalize(
            PackNormalizeKind::OsName,
            "Debian",
            Some(DaiOsFamily::Linux),
            None,
        ),
        normalize(PackNormalizeKind::OsVersion, "12", None, Some("Debian")),
    ]);
    for (pattern, name, version) in [("ubuntu", "Ubuntu", "24.04"), ("debian", "Debian", "12")] {
        pack.ssdp.push(PackPatternRule {
            id: format!("ssdp-{pattern}"),
            pattern: pattern.to_string(),
            result: serde_json::from_value(
                serde_json::json!({"os_name": name, "os_version": version}),
            )
            .unwrap(),
            grade: DaiConfidence::Medium,
        });
    }
}

/// Removes the OS name `Ubuntu` and everything resting on it from `pack`.
pub(super) fn without_ubuntu(pack: &mut ClassificationPack) {
    pack.normalize
        .retain(|row| row.value != "Ubuntu" && row.os_name.as_deref() != Some("Ubuntu"));
    pack.ssh.retain(|rule| !rule.pattern.ends_with("Ubuntu"));
    pack.ssdp.retain(|rule| rule.pattern != "ubuntu");
}

pub(super) fn ssdp_at(addr: &str, server: &str) -> Body {
    Body::SsdpAdvert {
        ip: ip(addr),
        kind: String::new(),
        usn: String::new(),
        server: server.to_string(),
    }
}

/// Returns a fixture with the pack of [`with_linux_names`] applied.
pub(super) fn linux_names() -> Fixture {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    apply_pack(&f.store, "20261218.1", with_linux_names);
    f
}

pub(super) fn none() -> DaiOperatorClassification {
    DaiOperatorClassification::default()
}

/// Returns the classification that sets an OS name alone.
pub(super) fn named(name: &str) -> DaiOperatorClassification {
    DaiOperatorClassification {
        os_name: Some(name.to_string()),
        ..none()
    }
}

/// Returns `set` as it is stored, with the family `linux`.
fn linux(set: DaiOperatorClassification) -> DaiOperatorClassification {
    DaiOperatorClassification {
        os_family: Some(DaiOsFamily::Linux),
        ..set
    }
}

fn roles(roles: &[DaiDeviceRole]) -> BTreeSet<DaiDeviceRole> {
    roles.iter().copied().collect()
}

impl Fixture {
    /// Sets `set` on `device`, whose stored version is expected, at `now`.
    pub(super) fn set_at(
        &self,
        device: Uuid,
        set: &DaiOperatorClassification,
        now: i64,
    ) -> Result<u64> {
        let version = self.device(device).version;
        self.dai()
            .set_operator_classification(CUSTOMER, device, version, set, &now)
    }

    pub(super) fn set(&self, device: Uuid, set: &DaiOperatorClassification) -> Result<u64> {
        self.set_at(device, set, NOW)
    }

    /// Returns every row of every column family.
    pub(super) fn everything(&self) -> Vec<Vec<RawRow>> {
        MAP_NAMES.iter().map(|family| self.rows(family)).collect()
    }

    /// Returns the paths, with the values before and after, of the latest
    /// change entry of `device`.
    pub(super) fn latest_values(&self, device: Uuid) -> Vec<(String, String, String)> {
        let (_, entry) = self.changes(device).pop().unwrap();
        entry
            .fields
            .into_iter()
            .map(|field| {
                assert_eq!(field.op, ChangeOp::Set);
                (field.path, field.before, field.after)
            })
            .collect()
    }
}

fn refusal(result: Result<u64>) -> DaiDeviceError {
    result.unwrap_err().downcast().unwrap()
}

fn change(path: &str, before: &str, after: &str) -> (String, String, String) {
    (path.to_string(), before.to_string(), after.to_string())
}

// ---- The checks ----

#[test]
fn each_refusal_is_its_own_error_and_writes_nothing() {
    let f = linux_names();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    let device = f.holder(acme(1));
    f.set(device, &named("Ubuntu")).unwrap();
    let version = f.device(device).version;
    let before = f.everything();

    let write = |id, version, set: &DaiOperatorClassification| {
        f.store
            .set_dai_device_classification(CUSTOMER, id, version, set)
    };
    let unknown = Uuid::from_bytes([7; 16]);
    assert_eq!(
        refusal(write(unknown, version, &none())),
        DaiDeviceError::UnknownDevice { device: unknown }
    );
    let other = f
        .store
        .set_dai_device_classification(OTHER, device, version, &none());
    assert_eq!(refusal(other), DaiDeviceError::UnknownDevice { device });
    for wrong in [version - 1, version + 1] {
        assert_eq!(
            refusal(write(device, wrong, &none())),
            DaiDeviceError::StaleDeviceVersion { stored: version }
        );
    }
    let shared = roles(&[DaiDeviceRole::SharedIpOwner]);
    let cases = [
        (named("Plan 9"), DaiDeviceError::UnknownOsName),
        (
            DaiOperatorClassification {
                os_version: Some("9".to_string()),
                ..named("Ubuntu")
            },
            DaiDeviceError::UnknownOsVersion,
        ),
        (
            DaiOperatorClassification {
                vendor: Some("acme".to_string()),
                ..none()
            },
            DaiDeviceError::UnknownVendor,
        ),
        (
            DaiOperatorClassification {
                os_family: Some(DaiOsFamily::Bsd),
                ..named("Ubuntu")
            },
            DaiDeviceError::OsFamilyMismatch {
                family: DaiOsFamily::Linux,
            },
        ),
        (
            DaiOperatorClassification {
                os_version: Some("12".to_string()),
                ..linux(none())
            },
            DaiDeviceError::OsVersionWithoutName,
        ),
        (
            DaiOperatorClassification {
                os_version: Some("12".to_string()),
                ..named("Ubuntu")
            },
            DaiDeviceError::OsVersionOfOtherName,
        ),
        (
            DaiOperatorClassification {
                add_roles: shared.clone(),
                ..none()
            },
            DaiDeviceError::SharedIpOwnerRole,
        ),
        (
            DaiOperatorClassification {
                remove_roles: shared,
                ..none()
            },
            DaiDeviceError::SharedIpOwnerRole,
        ),
        (
            DaiOperatorClassification {
                add_roles: roles(&[DaiDeviceRole::DnsServer, DaiDeviceRole::Printer]),
                remove_roles: roles(&[DaiDeviceRole::Printer]),
                ..none()
            },
            DaiDeviceError::RoleAddedAndRemoved {
                role: DaiDeviceRole::Printer,
            },
        ),
    ];
    for (set, expected) in cases {
        let error = refusal(write(device, version, &set));
        assert_eq!(error, expected, "{set:?}");
        // The message names no value but those of fixed vocabularies.
        for value in ["Plan 9", "acme"] {
            assert!(!error.to_string().contains(value));
        }
    }
    assert_eq!(f.everything(), before);
}

#[test]
fn without_a_pack_only_a_type_and_a_family_can_be_set() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    let device = f.holder(acme(1));
    for (set, expected) in [
        (named("Ubuntu"), DaiDeviceError::UnknownOsName),
        (
            DaiOperatorClassification {
                os_version: Some("24.04".to_string()),
                ..none()
            },
            DaiDeviceError::UnknownOsVersion,
        ),
        (
            DaiOperatorClassification {
                vendor: Some("Acme".to_string()),
                ..none()
            },
            DaiDeviceError::UnknownVendor,
        ),
    ] {
        assert_eq!(refusal(f.set(device, &set)), expected);
    }
    let set = DaiOperatorClassification {
        device_type: Some(DaiDeviceType::Server),
        ..linux(none())
    };
    assert_eq!(f.set(device, &set).unwrap(), 2);
    assert_eq!(f.values(device), "server:set linux:set - - -");
    assert_eq!(f.stored(device).unwrap().pack_version, None);
    f.set(device, &none()).unwrap();
    assert_eq!(f.values(device), EMPTY);
}

// ---- History ----

#[test]
fn a_change_is_one_version_and_one_entry_with_both_classifications() {
    let f = linux_names();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    let device = f.holder(acme(1));
    observe(&f.store, &ssdp_at(ADDR, "ubuntu debian"), m(1), 10);
    assert_eq!(f.values(device), "- linux:medium ? - Acme:low");
    let version = f.device(device).version;

    assert_eq!(f.set(device, &named("Ubuntu")).unwrap(), version + 1);
    assert_eq!(
        f.values(device),
        "- linux:set Ubuntu:set 24.04:medium Acme:low"
    );
    f.assert_current(device);
    assert_eq!(f.device(device).version, version + 1);
    let (_, entry) = f.changes(device).pop().unwrap();
    assert_eq!((entry.source, entry.time), (ChangeSource::Operator, NOW));
    assert_eq!(entry.kind, ChangeKind::Changed);
    let family = r#"{"value":"linux","grade":"medium","origin":"pack"}"#;
    let set_family = r#"{"value":"linux","grade":null,"origin":"device_operator"}"#;
    let set_name = r#"{"value":"Ubuntu","grade":null,"origin":"device_operator"}"#;
    let os_version = r#"{"value":"24.04","grade":"medium","origin":"pack"}"#;
    assert_eq!(
        f.latest_values(device),
        [
            change("operator_classification.os_family", "null", "\"linux\""),
            change("operator_classification.os_name", "null", "\"Ubuntu\""),
            change("classification.os_family", family, set_family),
            change("classification.os_name", "null", set_name),
            change("classification.os_version", "null", os_version),
        ]
    );

    // The same again, with its family given or not, writes nothing.
    let before = f.everything();
    for same in [named("Ubuntu"), linux(named("Ubuntu"))] {
        assert_eq!(f.set_at(device, &same, NOW + 1).unwrap(), version + 1);
    }
    assert_eq!(f.everything(), before);

    // Added roles are stored in the result and recorded together with the override.
    let with_roles = DaiOperatorClassification {
        add_roles: roles(&[DaiDeviceRole::Printer, DaiDeviceRole::DomainController]),
        remove_roles: roles(&[DaiDeviceRole::DnsServer]),
        ..named("Ubuntu")
    };
    assert_eq!(f.set(device, &with_roles).unwrap(), version + 2);
    assert_eq!(
        f.latest_values(device),
        [
            change(
                "operator_classification.add_roles",
                "null",
                r#"["domain_controller","printer"]"#
            ),
            change(
                "operator_classification.remove_roles",
                "null",
                r#"["dns_server"]"#
            ),
            change(
                "classification.roles",
                "null",
                r#"[{"value":"domain_controller","grade":null,"origin":"device_operator"},{"value":"printer","grade":null,"origin":"device_operator"}]"#
            ),
        ]
    );
    assert_eq!(f.stored(device).unwrap().roles.len(), 2);
    assert!(f.stored(device).unwrap().device_type.in_conflict());

    // The detail shows what is stored.
    let detail = f.store.dai_device(CUSTOMER, device, NOW).unwrap().unwrap();
    assert_eq!(detail.operator_classification, linux(with_roles));
    assert_eq!(detail.version, version + 2);

    // Removed, the pack's result is back.
    assert_eq!(f.set(device, &none()).unwrap(), version + 3);
    assert_eq!(f.values(device), "- linux:medium ? - Acme:low");
    assert_eq!(f.device(device).operator_classification, none());
    let paths: Vec<_> = f.latest_change(device).1;
    assert_eq!(
        paths,
        [
            "operator_classification.os_family",
            "operator_classification.os_name",
            "operator_classification.add_roles",
            "operator_classification.remove_roles",
            "classification.os_family",
            "classification.os_name",
            "classification.os_version",
            "classification.roles",
        ]
    );
    let reset: Vec<_> = f.latest_values(device);
    assert!(reset[..4].iter().all(|(_, _, after)| after == "null"));
    f.assert_current(device);
}

#[test]
fn a_set_type_and_vendor_show_in_the_list_and_its_filters() {
    let f = linux_names();
    let device = f.import_rows(&[row("asset", &[acme(1), globex(2)])])[0];
    assert_eq!(f.values(device), "- - - - ?");
    let set = DaiOperatorClassification {
        device_type: Some(DaiDeviceType::Iot),
        vendor: Some("Globex".to_string()),
        ..none()
    };
    f.set(device, &set).unwrap();
    assert_eq!(f.values(device), "iot:set - - - Globex:set");
    assert_eq!(
        f.latest_change(device).1,
        [
            "operator_classification.device_type",
            "operator_classification.vendor",
            "classification.device_type",
            "classification.vendor",
        ]
    );
    let filter = DaiDeviceFilter {
        device_types: Some(vec![DaiDeviceType::Iot]),
        vendor: Some("glob".to_string()),
        type_unknown: Some(false),
        ..DaiDeviceFilter::default()
    };
    assert_eq!(listed(&f, &filter), [device]);
}

#[test]
fn a_later_pack_leaves_a_set_name_and_its_family() {
    let f = linux_names();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    observe(&f.store, &ssdp_at(ADDR, "ubuntu debian"), m(1), 10);
    let device = f.holder(acme(1));
    f.set(device, &named("Ubuntu")).unwrap();
    let set = f.device(device).operator_classification;
    let version = f.device(device).version;

    // The name is of another family in this pack.
    apply_pack(&f.store, "20261219.1", |pack| {
        with_linux_names(pack);
        for row in &mut pack.normalize {
            if row.value == "Ubuntu" {
                row.family = Some(DaiOsFamily::Bsd);
            }
        }
        pack.ssh.clear();
        pack.products.clear();
    });
    f.finish_recompute();
    let values = "- linux:set Ubuntu:set 24.04:medium Acme:low";
    assert_eq!(f.values(device), values);
    assert_eq!(f.device(device).version, version);

    // This one lacks it, so nothing gives its version.
    apply_pack(&f.store, "20261220.1", |pack| {
        with_linux_names(pack);
        without_ubuntu(pack);
    });
    f.finish_recompute();
    assert_eq!(f.values(device), "- linux:set Ubuntu:set - Acme:low");
    assert_eq!(f.device(device).operator_classification, set);
    assert_eq!(f.latest_change(device).1, ["classification.os_version"]);
    // An input computes on with it, and only writing it is refused.
    observe(&f.store, &fingerprint(acme(1)), m(2), 11);
    assert_eq!(f.values(device), "- linux:set Ubuntu:set - Acme:low");
    assert_eq!(
        refusal(f.set(device, &named("Ubuntu"))),
        DaiDeviceError::UnknownOsName
    );

    // The version read before the recompute is stale.
    let write = |version| {
        f.store
            .set_dai_device_classification(CUSTOMER, device, version, &none())
    };
    assert_eq!(
        refusal(write(version)),
        DaiDeviceError::StaleDeviceVersion {
            stored: version + 1
        }
    );
    assert_eq!(write(version + 1).unwrap(), version + 2);
    assert_eq!(
        f.values(device),
        "- linux:high Debian:medium 12:medium Acme:low"
    );
}

// ---- Merge and split ----

/// Merges devices on which an operator set `others` into one with `survivor`
/// and asserts that the survivor has `expected` afterwards.
fn check_merge(
    survivor: &DaiOperatorClassification,
    others: &[DaiOperatorClassification],
    expected: &DaiOperatorClassification,
) {
    let f = linux_names();
    let devices: Vec<Uuid> = (1..)
        .zip([survivor].into_iter().chain(others))
        .map(|(n, set)| {
            observe(
                &f.store,
                &ack(m(i64::from(n)), acme(n)),
                m(i64::from(n)),
                10,
            );
            let device = f.holder(acme(n));
            f.set(device, set).unwrap();
            device
        })
        .collect();
    let before = f.device(devices[0]);
    f.dai()
        .merge_devices(
            CUSTOMER,
            devices[0],
            &devices[1..],
            &crate::DaiDeviceContextEdit::default(),
            &NOW,
        )
        .unwrap();
    let after = f.device(devices[0]);
    assert_eq!(after.operator_classification, *expected);
    assert_eq!(after.version, before.version + 1);
    f.assert_current(devices[0]);
    assert_eq!(
        f.stored(devices[0])
            .unwrap()
            .roles
            .iter()
            .map(|r| r.role)
            .collect::<BTreeSet<_>>(),
        expected.add_roles
    );

    let (source, paths) = f.latest_change(devices[0]);
    assert_eq!(source, ChangeSource::Operator);
    assert_eq!(
        paths
            .iter()
            .any(|path| path.starts_with("operator_classification.")),
        before.operator_classification != *expected
    );

    // An old id is followed.
    let cleared =
        f.store
            .set_dai_device_classification(CUSTOMER, devices[1], after.version, &none());
    assert_eq!(cleared.unwrap(), after.version + 1);
    assert_eq!(f.device(devices[0]).operator_classification, none());
}

#[test]
fn a_merge_takes_what_the_survivor_leaves_open() {
    let debian = DaiOperatorClassification {
        os_version: Some("12".to_string()),
        ..linux(named("Debian"))
    };
    let typed = |device_type, vendor: Option<&str>| DaiOperatorClassification {
        device_type,
        vendor: vendor.map(ToString::to_string),
        ..none()
    };
    let with = |add: &[DaiDeviceRole], remove: &[DaiDeviceRole]| DaiOperatorClassification {
        add_roles: roles(add),
        remove_roles: roles(remove),
        ..none()
    };
    let (dns, dhcp, printer) = (
        DaiDeviceRole::DnsServer,
        DaiDeviceRole::DhcpServer,
        DaiDeviceRole::Printer,
    );
    let (server, iot) = (Some(DaiDeviceType::Server), Some(DaiDeviceType::Iot));
    // The survivor's, those of the others in order, and the result.
    let cases = [
        (
            named("Ubuntu"),
            vec![debian.clone()],
            linux(named("Ubuntu")),
        ),
        // A family alone keeps the bundle out as well.
        (linux(none()), vec![debian.clone()], linux(none())),
        (
            typed(server, None),
            vec![none(), debian.clone()],
            DaiOperatorClassification {
                device_type: server,
                ..debian.clone()
            },
        ),
        // Of two others that set a field the first counts.
        (
            none(),
            vec![
                typed(iot, None),
                typed(server, Some("Acme")),
                debian.clone(),
            ],
            DaiOperatorClassification {
                device_type: iot,
                vendor: Some("Acme".to_string()),
                ..debian.clone()
            },
        ),
        (
            none(),
            vec![linux(named("Ubuntu")), debian],
            linux(named("Ubuntu")),
        ),
        (
            with(&[dns], &[printer]),
            vec![with(&[printer, dhcp], &[dns])],
            with(&[dns, dhcp], &[printer]),
        ),
        // The first other is the result so far for the second.
        (
            none(),
            vec![with(&[dns], &[]), with(&[printer], &[dns])],
            with(&[dns, printer], &[]),
        ),
    ];
    for (survivor, others, expected) in cases {
        check_merge(&survivor, &others, &expected);
    }
}

#[test]
fn a_split_leaves_the_classification_on_the_original() {
    let f = linux_names();
    let device = f.import_rows(&[row("asset", &[acme(1), globex(2)])])[0];
    let set = DaiOperatorClassification {
        add_roles: roles(&[DaiDeviceRole::IotCandidate]),
        ..named("Ubuntu")
    };
    f.set(device, &set).unwrap();
    let moved = [DaiIdentifier::from(&id(globex(2)))];
    let new = f
        .dai()
        .split_device(CUSTOMER, device, &moved, &(NOW + 1))
        .unwrap();
    assert_eq!(f.values(device), "- linux:set Ubuntu:set - Acme:low");
    assert_eq!(f.values(new), "- - - - Globex:low");
    assert_eq!(f.device(new).operator_classification, none());
    assert_eq!(f.stored(new).unwrap().roles, []);
    assert_eq!(
        f.stored(device).unwrap().roles[0].role,
        DaiDeviceRole::IotCandidate
    );
    f.assert_current(device);
    f.assert_current(new);
    assert_eq!(f.device(device).operator_classification, linux(set));
}

// ---- Concurrency ----

#[test]
fn a_write_racing_an_apply_is_checked_against_the_new_pack() {
    let f = linux_names();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    let device = f.holder(acme(1));
    let store = Rc::clone(&f.store);
    set_before_operation_commit_hook(Box::new(move |_| {
        apply_pack(&store, "20261219.1", without_ubuntu);
    }));
    assert_eq!(
        refusal(f.set(device, &named("Ubuntu"))),
        DaiDeviceError::UnknownOsName
    );
    assert_eq!(f.device(device).operator_classification, none());

    // Refused by the old pack, it passes with the new one.
    let store = Rc::clone(&f.store);
    set_before_operation_commit_hook(Box::new(move |_| {
        apply_pack(&store, "20261220.1", |_| {});
    }));
    f.set(device, &named("Ubuntu")).unwrap();
    assert_eq!(f.values(device), "- linux:set Ubuntu:set - Acme:low");
    assert_eq!(
        f.stored(device).unwrap().pack_version,
        Some("20261220.1".parse().unwrap())
    );
}

#[test]
fn a_write_racing_an_observation_keeps_both() {
    let f = linux_names();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    let device = f.holder(acme(1));
    // The observation changes no version, so the write is not refused.
    f.set(device, &named("Debian")).unwrap();
    let store = Rc::clone(&f.store);
    set_before_operation_commit_hook(Box::new(move |_| {
        observe(&store, &service(22), m(1), 11);
    }));
    f.set(device, &named("Ubuntu")).unwrap();
    f.assert_current(device);

    let store = Rc::clone(&f.store);
    let version = f.device(device).version;
    set_before_apply_commit_hook(Box::new(move |_| {
        store
            .set_dai_device_classification(CUSTOMER, device, version, &named("Debian"))
            .unwrap();
    }));
    observe(&f.store, &ssdp_at(ADDR, "ubuntu debian"), m(2), 12);
    assert_eq!(
        f.values(device),
        "- linux:set Debian:set 12:medium Acme:low"
    );
    f.assert_current(device);
}
