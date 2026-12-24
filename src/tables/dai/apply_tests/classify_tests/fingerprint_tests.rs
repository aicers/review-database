//! Fingerprint identities, index lifetime and atomic operator labels.

use super::*;
use crate::{DaiFingerprintKind as Kind, DaiFingerprintLabelFields as Fields};

fn listed(f: &Fixture) -> Vec<crate::DaiUnknownFingerprint> {
    f.store
        .dai_unknown_fingerprints(
            CUSTOMER,
            None,
            None,
            &DaiPageRequest {
                from: None,
                direction: DaiPageDirection::Forward,
                limit: usize::MAX,
            },
        )
        .unwrap()
        .rows
}

fn unknown(mac: [u8; 6]) -> Body {
    let mut body = fingerprint(mac);
    if let Body::DhcpFingerprint {
        param_req_list,
        class_id,
        ..
    } = &mut body
    {
        *param_req_list = vec![1, 3, 6, 15];
        *class_id = b"MSFT 5.0".to_vec();
    }
    body
}

#[test]
fn hashes_normalization_and_ignored_columns() {
    use super::super::super::unknown_fingerprints::identity;
    let body = unknown(acme(1));
    let (_, hash, value) = identity(&body).unwrap().unwrap();
    assert_eq!(
        hash,
        "3c03c3c069f50545dd13ce536cf6460f0bed3627325f6029277bd41d4c80d460"
    );
    assert_eq!(
        value,
        serde_json::json!({"class_id":"MSFT 5.0", "param_req_list":[1,3,6,15]})
    );
    let mut other = body.clone();
    if let Body::DhcpFingerprint {
        mac,
        lease_secs,
        ip_ttl,
        ..
    } = &mut other
    {
        *mac = acme(2);
        *lease_secs = Some(100);
        *ip_ttl = Some(3);
    }
    assert_eq!(identity(&body).unwrap(), identity(&other).unwrap());
    for (bytes, expected) in [
        (vec![], serde_json::Value::Null),
        (vec![255, 128], serde_json::json!("ff80")),
        (b"hello".to_vec(), serde_json::json!("hello")),
    ] {
        if let Body::DhcpFingerprint { class_id, .. } = &mut other {
            *class_id = bytes;
        }
        assert_eq!(identity(&other).unwrap().unwrap().2["class_id"], expected);
    }
    let mut syn = Body::SynFingerprint {
        ip: ip(ADDR),
        mac: None,
        ip_ttl: 57,
        df: true,
        tcp_flags: 2,
        window: 64240,
        window_scale: Some(7),
        mss: Some(1460),
        options: vec![2, 4, 8, 1, 3],
    };
    let first = identity(&syn).unwrap().unwrap();
    assert_eq!(
        first.1,
        "e74aa10ada1c88d9a114fb9dedfe5cf665372cf05cb1bc5d5fba85115890b8fa"
    );
    if let Body::SynFingerprint { ip_ttl, .. } = &mut syn {
        *ip_ttl = 64;
    }
    assert_eq!(identity(&syn).unwrap().unwrap(), first);
    if let Body::SynFingerprint {
        ip_ttl,
        window_scale,
        mss,
        ..
    } = &mut syn
    {
        *ip_ttl = 65;
        *window_scale = None;
        *mss = None;
    }
    let next = identity(&syn).unwrap().unwrap();
    assert_ne!(first.1, next.1);
    assert_eq!(next.2["ttl"], 128);
    assert!(next.2["window_scale"].is_null());
    assert!(next.2["mss"].is_null());
}

#[test]
fn index_labels_dates_filter_export_and_pack_changes() {
    let f = classified();
    for (n, addr) in [(1, ADDR), (2, "10.0.0.2")] {
        observe(&f.store, &ack_at(m(0), addr, acme(n)), m(0), 1);
        observe(&f.store, &unknown(acme(n)), m(1), 2);
    }
    let first = listed(&f);
    assert_eq!(first.len(), 1);
    let hash = &first[0].fingerprint_hash;
    assert_eq!(first[0].devices, 2);
    let device = f.holder(acme(1));
    let before = f.stored(device).unwrap();
    let fields = Fields {
        device_type: Some(DaiDeviceType::Printer),
        os_name: Some("Ubuntu".into()),
        vendor: Some("Globex".into()),
        ..Fields::default()
    };
    f.store
        .set_dai_fingerprint_label(CUSTOMER, Kind::Dhcp, hash, &fields, "private memo")
        .unwrap();
    for n in [1, 2] {
        let stored = f.stored(f.holder(acme(n))).unwrap();
        assert_eq!(stored.device_type.value(), Some(&DaiDeviceType::Printer));
        assert_eq!(
            stored.device_type.inferred.unwrap().origin,
            DaiInferenceOrigin::FingerprintOperator
        );
        assert_eq!(stored.os_name.value().map(String::as_str), Some("Ubuntu"));
        assert!(stored.os_version.value().is_none());
    }
    let set = listed(&f)[0].label.clone().unwrap();
    let computed = f.computed_at(device);
    f.store
        .set_dai_fingerprint_label(CUSTOMER, Kind::Dhcp, hash, &fields, "edited")
        .unwrap();
    assert_eq!(listed(&f)[0].label.as_ref().unwrap().set_at, set.set_at);
    assert_eq!(f.computed_at(device), computed);
    observe(&f.store, &unknown(acme(1)), m(1) + 86_400_000_000_000, 20);
    assert_eq!(f.computed_at(device), computed);
    assert_ne!(listed(&f)[0].last_seen, first[0].last_seen);
    let filter = DaiDeviceFilter {
        fingerprint: Some((Kind::Dhcp, hash.clone())),
        ..Default::default()
    };
    let page = f
        .store
        .dai_devices(
            CUSTOMER,
            &filter,
            &DaiPageRequest {
                from: None,
                direction: DaiPageDirection::Forward,
                limit: 10,
            },
            NOW,
        )
        .unwrap();
    assert_eq!(page.rows.len(), 2);
    let export = f.store.export_dai_unknown_fingerprints(CUSTOMER).unwrap();
    let json = serde_json::to_value(&export.rows[0]).unwrap();
    assert_eq!(json.as_object().unwrap().len(), 7);
    assert_eq!(json["label"].as_object().unwrap().len(), 4);
    assert!(!json.to_string().contains("memo"));
    apply_pack(&f.store, "20261218.2", |pack| {
        pack.dhcp[0].param_req_list = vec![1, 3, 6, 15];
        pack.dhcp[0].class_id = None;
    });
    while !f.store.recompute_dai_customer(CUSTOMER, NOW).unwrap() {}
    assert!(listed(&f)[0].matched_by_pack);
    assert_eq!(listed(&f)[0].devices, 2);
    f.store
        .remove_dai_fingerprint_label(CUSTOMER, Kind::Dhcp, hash)
        .unwrap();
    assert_eq!(listed(&f), []);
    assert_ne!(before, f.stored(device).unwrap());
}

#[test]
fn no_pack_and_refusals_write_nothing() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 1);
    observe(&f.store, &unknown(acme(1)), m(1), 2);
    let rows = listed(&f);
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].matched_by_pack);
    let hash = &rows[0].fingerprint_hash;
    for fields in [
        Fields::default(),
        Fields {
            os_name: Some("nonexistent".into()),
            ..Default::default()
        },
        Fields {
            vendor: Some("nonexistent".into()),
            ..Default::default()
        },
    ] {
        assert!(
            f.store
                .set_dai_fingerprint_label(CUSTOMER, Kind::Dhcp, hash, &fields, "secret")
                .is_err()
        );
        assert_eq!(listed(&f), rows);
    }
    f.store
        .remove_dai_fingerprint_label(CUSTOMER, Kind::Dhcp, hash)
        .unwrap();
    f.store
        .remove_dai_fingerprint_label(CUSTOMER, Kind::Dhcp, hash)
        .unwrap();
    assert!(
        f.store
            .remove_dai_fingerprint_label(CUSTOMER, Kind::Dhcp, "missing")
            .is_err()
    );
}

#[test]
fn os_layers_never_mix_names_or_versions() {
    use super::override_tests::{linux_names, named, ssdp_at};
    let f = linux_names();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 1);
    observe(&f.store, &unknown(acme(1)), m(1), 2);
    let device = f.holder(acme(1));
    let hash = listed(&f)[0].fingerprint_hash.clone();
    let fields = Fields {
        os_name: Some("Ubuntu".into()),
        ..Default::default()
    };
    f.store
        .set_dai_fingerprint_label(CUSTOMER, Kind::Dhcp, &hash, &fields, "")
        .unwrap();
    observe(&f.store, &ssdp_at(ADDR, "debian"), m(2), 3);
    let result = f.stored(device).unwrap();
    assert_eq!(result.os_name.value().map(String::as_str), Some("Ubuntu"));
    assert_eq!(result.os_version.value(), None);
    observe(&f.store, &ssdp_at(ADDR, "ubuntu"), m(3), 4);
    let result = f.stored(device).unwrap();
    assert_field(
        &result.os_family,
        &DaiOsFamily::Linux,
        DaiInferenceOrigin::FingerprintOperator,
        None,
    );
    assert_field(
        &result.os_name,
        &"Ubuntu".to_string(),
        DaiInferenceOrigin::FingerprintOperator,
        None,
    );
    assert_field(
        &result.os_version,
        &"24.04".to_string(),
        DaiInferenceOrigin::Pack,
        Some(DaiConfidence::Medium),
    );
    let set = crate::DaiOperatorClassification {
        os_family: Some(DaiOsFamily::Linux),
        ..Default::default()
    };
    f.store
        .set_dai_device_classification(CUSTOMER, device, f.device(device).version, &set)
        .unwrap();
    let result = f.stored(device).unwrap();
    assert_eq!(
        result.os_family.inferred.unwrap().origin,
        DaiInferenceOrigin::DeviceOperator
    );
    assert!(result.os_name.in_conflict());
    f.store
        .set_dai_device_classification(CUSTOMER, device, f.device(device).version, &named("Debian"))
        .unwrap();
    let result = f.stored(device).unwrap();
    assert_eq!(result.os_name.value().map(String::as_str), Some("Debian"));
    assert_eq!(result.os_version.value().map(String::as_str), Some("12"));
}

#[test]
fn merges_splits_retention_orphans_and_label_reappearance() {
    for labelled in [false, true] {
        let f = classified();
        observe(&f.store, &unknown(acme(9)), m(0), 1);
        assert_eq!(listed(&f), []);
        for (n, addr) in [(1, ADDR), (2, "10.0.0.2")] {
            observe(&f.store, &ack_at(m(0), addr, acme(n)), m(0), 1);
            observe(&f.store, &unknown(acme(n)), m(1), 2);
        }
        let hash = listed(&f)[0].fingerprint_hash.clone();
        let fields = Fields {
            device_type: Some(DaiDeviceType::Printer),
            ..Default::default()
        };
        if labelled {
            f.store
                .set_dai_fingerprint_label(CUSTOMER, Kind::Dhcp, &hash, &fields, "")
                .unwrap();
        }
        let (one, two) = (f.holder(acme(1)), f.holder(acme(2)));
        f.dai()
            .merge_devices(
                CUSTOMER,
                one,
                &[two],
                &crate::DaiDeviceContextEdit::default(),
                &NOW,
            )
            .unwrap();
        assert_eq!(listed(&f)[0].devices, 1);
        let ids = [DaiIdentifier::from(&id(acme(2)))];
        f.dai()
            .split_device(CUSTOMER, one, &ids, &(NOW + 1))
            .unwrap();
        assert_eq!(listed(&f)[0].devices, 2);
        f.retention(m(1) + 180 * DAY + 1);
        if labelled {
            assert_eq!(listed(&f)[0].devices, 0);
            observe(&f.store, &unknown(acme(1)), m(2) + 180 * DAY, NOW + 2);
            assert_eq!(listed(&f)[0].devices, 1);
            assert_eq!(
                f.stored(one).unwrap().device_type.value(),
                Some(&DaiDeviceType::Printer)
            );
        } else {
            assert_eq!(listed(&f), []);
        }
    }
}

#[test]
fn atomic_interruption_and_reopen_for_set_and_removal() {
    for removing in [false, true] {
        let mut f = classified();
        for (n, addr) in [(1, ADDR), (2, "10.0.0.2")] {
            observe(&f.store, &ack_at(m(0), addr, acme(n)), m(0), 1);
            observe(&f.store, &unknown(acme(n)), m(1), 2);
        }
        let hash = listed(&f)[0].fingerprint_hash.clone();
        let fields = Fields {
            device_type: Some(DaiDeviceType::Printer),
            ..Default::default()
        };
        if removing {
            f.store
                .set_dai_fingerprint_label(CUSTOMER, Kind::Dhcp, &hash, &fields, "")
                .unwrap();
        }
        let before = listed(&f);
        let results = [f.stored(f.holder(acme(1))), f.stored(f.holder(acme(2)))];
        set_before_operation_commit_hook(Box::new(|_| panic!("interrupt before atomic commit")));
        let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if removing {
                f.store
                    .remove_dai_fingerprint_label(CUSTOMER, Kind::Dhcp, &hash)
                    .unwrap();
            } else {
                f.store
                    .set_dai_fingerprint_label(CUSTOMER, Kind::Dhcp, &hash, &fields, "")
                    .unwrap();
            }
        }));
        assert!(interrupted.is_err());
        let old = Rc::try_unwrap(f.store).ok().unwrap();
        drop(old);
        f.store = Rc::new(Store::new(f.dirs.0.path(), f.dirs.1.path(), None).unwrap());
        assert_eq!(listed(&f), before);
        assert_eq!(
            [f.stored(f.holder(acme(1))), f.stored(f.holder(acme(2)))],
            results
        );
    }
}

#[test]
fn concurrent_acquisition_pack_apply_and_label_change_retry() {
    let f = classified();
    for (n, addr) in [(1, ADDR), (2, "10.0.0.2")] {
        observe(&f.store, &ack_at(m(0), addr, acme(n)), m(0), 1);
    }
    observe(&f.store, &unknown(acme(1)), m(1), 2);
    let hash = listed(&f)[0].fingerprint_hash.clone();
    let fields = Fields {
        device_type: Some(DaiDeviceType::Printer),
        ..Default::default()
    };
    let store = Rc::clone(&f.store);
    set_before_operation_commit_hook(Box::new(move |_| {
        observe(&store, &unknown(acme(2)), m(2), 3);
    }));
    f.store
        .set_dai_fingerprint_label(CUSTOMER, Kind::Dhcp, &hash, &fields, "")
        .unwrap();
    assert_eq!(listed(&f)[0].devices, 2);
    for n in [1, 2] {
        assert_eq!(
            f.stored(f.holder(acme(n))).unwrap().device_type.value(),
            Some(&DaiDeviceType::Printer)
        );
    }
    let store = Rc::clone(&f.store);
    set_before_operation_commit_hook(Box::new(move |_| {
        apply_pack(&store, "20261219.1", |_| {});
    }));
    f.store
        .remove_dai_fingerprint_label(CUSTOMER, Kind::Dhcp, &hash)
        .unwrap();
    for n in [1, 2] {
        assert_eq!(
            f.stored(f.holder(acme(n))).unwrap().pack_version,
            Some("20261219.1".parse().unwrap())
        );
    }
}

#[test]
fn customer_deletion_and_online_restore_keep_all_fingerprint_families() {
    let mut f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 1);
    observe(&f.store, &unknown(acme(1)), m(1), 2);
    let hash = listed(&f)[0].fingerprint_hash.clone();
    f.store
        .set_dai_fingerprint_label(
            CUSTOMER,
            Kind::Dhcp,
            &hash,
            &Fields {
                device_type: Some(DaiDeviceType::Printer),
                ..Default::default()
            },
            "memo",
        )
        .unwrap();
    let before = listed(&f);
    Rc::get_mut(&mut f.store).unwrap().backup(true, 1).unwrap();
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    for family in [
        "dai unknown fingerprints",
        "dai unknown fingerprint devices",
        "dai fingerprint labels",
    ] {
        assert_eq!(f.rows_of(family, CUSTOMER), []);
    }
    Rc::get_mut(&mut f.store)
        .unwrap()
        .restore_from_latest_backup()
        .unwrap();
    assert_eq!(listed(&f), before);
}

#[test]
fn dhcp_coverage_uses_only_ordered_options_and_class_id() {
    for condition in 0..6 {
        let f = setup();
        f.store.ensure_default_site(CUSTOMER).unwrap();
        apply_pack(&f.store, "20261218.1", |pack| {
            pack.dhcp.truncate(1);
            let rule = &mut pack.dhcp[0];
            rule.param_req_list = vec![1, 3, 6, 15];
            rule.class_id = None;
            rule.client_id_type = None;
            rule.client_arch = None;
            rule.ip_ttl = None;
            match condition {
                0 => rule.client_id_type = Some(9),
                1 => rule.client_arch = Some(vec![9]),
                2 => rule.ip_ttl = Some(128),
                3 => rule.class_id = Some("^MSFT".into()),
                4 => rule.class_id = Some("^other".into()),
                5 => rule.param_req_list.reverse(),
                _ => unreachable!(),
            }
        });
        observe(&f.store, &ack(m(0), acme(1)), m(0), 1);
        observe(&f.store, &unknown(acme(1)), m(1), 2);
        assert_eq!(listed(&f).len(), usize::from(condition >= 4));
    }
}

#[test]
fn every_vocabulary_refusal_is_typed_and_changes_no_rows() {
    use crate::DaiDeviceError as Error;
    let f = super::override_tests::linux_names();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 1);
    observe(&f.store, &unknown(acme(1)), m(1), 2);
    let hash = listed(&f)[0].fingerprint_hash.clone();
    let before = f.everything();
    for (fields, expected) in [
        (
            Fields {
                os_name: Some("missing".into()),
                ..Default::default()
            },
            Error::UnknownOsName,
        ),
        (
            Fields {
                os_version: Some("missing".into()),
                ..Default::default()
            },
            Error::UnknownOsVersion,
        ),
        (
            Fields {
                vendor: Some("missing".into()),
                ..Default::default()
            },
            Error::UnknownVendor,
        ),
        (
            Fields {
                os_name: Some("Ubuntu".into()),
                os_family: Some(DaiOsFamily::Windows),
                ..Default::default()
            },
            Error::OsFamilyMismatch {
                family: DaiOsFamily::Linux,
            },
        ),
        (
            Fields {
                os_version: Some("12".into()),
                ..Default::default()
            },
            Error::OsVersionWithoutName,
        ),
        (
            Fields {
                os_name: Some("Ubuntu".into()),
                os_version: Some("12".into()),
                ..Default::default()
            },
            Error::OsVersionOfOtherName,
        ),
    ] {
        let error = f
            .store
            .set_dai_fingerprint_label(CUSTOMER, Kind::Dhcp, &hash, &fields, "private")
            .unwrap_err();
        assert_eq!(error.downcast_ref::<Error>(), Some(&expected));
        assert_eq!(f.everything(), before);
        assert!(listed(&f)[0].label.is_none());
    }
}

// Keep the complete precedence sequence together to expose time and hash ties.
#[allow(clippy::too_many_lines)]
#[test]
fn label_order_kind_time_hash_and_independent_fields() {
    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 1);
    let device = f.holder(acme(1));
    let first = unknown(acme(1));
    let mut second = first.clone();
    if let Body::DhcpFingerprint { class_id, .. } = &mut second {
        *class_id = b"second".to_vec();
    }
    let syn = Body::SynFingerprint {
        ip: ip(ADDR),
        mac: None,
        ip_ttl: 57,
        df: true,
        tcp_flags: 2,
        window: 12345,
        window_scale: None,
        mss: None,
        options: vec![],
    };
    for body in [&first, &second, &syn] {
        observe(&f.store, body, m(1), 2);
    }
    let rows = listed(&f);
    assert_eq!(rows.len(), 3);
    let dhcp: Vec<_> = rows.iter().filter(|r| r.kind == Kind::Dhcp).collect();
    let syn = rows.iter().find(|r| r.kind == Kind::Syn).unwrap();
    let printer = Fields {
        device_type: Some(DaiDeviceType::Printer),
        ..Default::default()
    };
    let server = Fields {
        device_type: Some(DaiDeviceType::Server),
        vendor: Some("Globex".into()),
        ..Default::default()
    };
    f.dai()
        .change_fingerprint_label(
            CUSTOMER,
            Kind::Syn,
            &syn.fingerprint_hash,
            Some((&server, "")),
            100,
        )
        .unwrap();
    f.dai()
        .change_fingerprint_label(
            CUSTOMER,
            Kind::Dhcp,
            &dhcp[0].fingerprint_hash,
            Some((&printer, "")),
            10,
        )
        .unwrap();
    let result = f.stored(device).unwrap();
    assert_eq!(result.device_type.value(), Some(&DaiDeviceType::Printer));
    assert_eq!(result.vendor.value().map(String::as_str), Some("Globex"));
    f.dai()
        .change_fingerprint_label(
            CUSTOMER,
            Kind::Dhcp,
            &dhcp[1].fingerprint_hash,
            Some((&server, "")),
            10,
        )
        .unwrap();
    assert_eq!(
        f.stored(device).unwrap().device_type.value(),
        Some(&DaiDeviceType::Printer)
    );
    f.dai()
        .change_fingerprint_label(
            CUSTOMER,
            Kind::Dhcp,
            &dhcp[1].fingerprint_hash,
            Some((&printer, "")),
            20,
        )
        .unwrap();
    f.dai()
        .change_fingerprint_label(
            CUSTOMER,
            Kind::Dhcp,
            &dhcp[1].fingerprint_hash,
            Some((&server, "")),
            30,
        )
        .unwrap();
    assert_eq!(
        f.stored(device).unwrap().device_type.value(),
        Some(&DaiDeviceType::Server)
    );
    let unlabelled = f
        .store
        .dai_unknown_fingerprints(
            CUSTOMER,
            None,
            Some(false),
            &DaiPageRequest {
                from: None,
                direction: DaiPageDirection::Forward,
                limit: 10,
            },
        )
        .unwrap();
    assert_eq!(unlabelled.total, 0);
    let page = f
        .store
        .dai_unknown_fingerprints(
            CUSTOMER,
            Some(Kind::Dhcp),
            Some(true),
            &DaiPageRequest {
                from: Some((
                    std::cmp::Reverse(1),
                    Kind::Dhcp,
                    dhcp[0].fingerprint_hash.clone(),
                )),
                direction: DaiPageDirection::Forward,
                limit: 1,
            },
        )
        .unwrap();
    assert_eq!(page.rows[0].fingerprint_hash, dhcp[1].fingerprint_hash);
    assert!(!page.has_more);
}

#[test]
fn many_devices_finish_with_one_operator_version_step_each() {
    let f = classified();
    let imported: Vec<_> = (1..=120)
        .map(|n| row(&format!("device-{n}"), &[acme(n)]))
        .collect();
    let devices = f.import_rows(&imported);
    for n in 1..=120 {
        observe(&f.store, &unknown(acme(n)), m(1), 2);
    }
    let hash = listed(&f)[0].fingerprint_hash.clone();
    let before: Vec<_> = devices
        .iter()
        .map(|device| f.device(*device).version)
        .collect();
    let fields = Fields {
        device_type: Some(DaiDeviceType::Printer),
        ..Default::default()
    };
    f.store
        .set_dai_fingerprint_label(CUSTOMER, Kind::Dhcp, &hash, &fields, "")
        .unwrap();
    assert_eq!(listed(&f)[0].devices, devices.len());
    for (device, version) in devices.iter().zip(&before) {
        assert_eq!(f.device(*device).version, version + 1);
        assert_eq!(f.latest_change(*device).0, ChangeSource::Operator);
    }
    f.store
        .set_dai_fingerprint_label(CUSTOMER, Kind::Dhcp, &hash, &fields, "")
        .unwrap();
    for (device, version) in devices.iter().zip(&before) {
        assert_eq!(f.device(*device).version, version + 1);
    }
    f.store
        .remove_dai_fingerprint_label(CUSTOMER, Kind::Dhcp, &hash)
        .unwrap();
    for (device, version) in devices.iter().zip(&before) {
        assert_eq!(f.device(*device).version, version + 2);
    }
}

#[test]
fn preview_uses_labels_and_counts_only_classification_changes() {
    let f = classified();
    for (n, addr) in [(1, ADDR), (2, "10.0.0.2")] {
        observe(&f.store, &ack_at(m(0), addr, acme(n)), m(0), 1);
        let mut body = unknown(acme(n));
        if n == 2
            && let Body::DhcpFingerprint { class_id, .. } = &mut body
        {
            *class_id = vec![];
        }
        observe(&f.store, &body, m(1), 2);
    }
    let rows = listed(&f);
    let hash = rows
        .iter()
        .find(|row| row.fingerprint["class_id"] == "MSFT 5.0")
        .unwrap()
        .fingerprint_hash
        .clone();
    f.store
        .set_dai_fingerprint_label(
            CUSTOMER,
            Kind::Dhcp,
            &hash,
            &Fields {
                device_type: Some(DaiDeviceType::Printer),
                ..Default::default()
            },
            "memo",
        )
        .unwrap();
    let before: Vec<_> = [1, 2]
        .iter()
        .map(|n| f.stored(f.holder(acme(*n))).unwrap())
        .collect();
    let mut pack = test_pack();
    pack.manifest.version = "20261219.1".parse().unwrap();
    pack.dhcp[0].param_req_list = vec![1, 3, 6, 15];
    pack.dhcp[0].class_id = None;
    f.store
        .stage_classification_pack(&NewClassificationPack {
            pack: &pack,
            archive: b"",
            archive_sha256: [0; 32],
            origin: ClassificationPackOrigin::Bundled,
            fetched_url: None,
            received_at: jiff::Timestamp::UNIX_EPOCH,
        })
        .unwrap();
    let before_preview = listed(&f);
    let count = f
        .store
        .preview_classification_pack(pack.manifest.version, CUSTOMER, NOW)
        .unwrap();
    assert_eq!(listed(&f), before_preview);
    f.store
        .apply_classification_pack(pack.manifest.version, jiff::Timestamp::UNIX_EPOCH)
        .unwrap();
    while !f.store.recompute_dai_customer(CUSTOMER, NOW).unwrap() {}
    let changed = [1, 2]
        .iter()
        .zip(&before)
        .filter(|(n, before)| !f.stored(f.holder(acme(**n))).unwrap().has_values_of(before))
        .count();
    assert_eq!(count, u64::try_from(changed).unwrap());
    assert_eq!(listed(&f).len(), 1);
    assert_eq!(listed(&f)[0].fingerprint_hash, hash);
    assert!(listed(&f)[0].matched_by_pack);
}

#[test]
fn later_packs_preserve_label_values_memo_time_and_original_family() {
    use super::override_tests::{with_linux_names, without_ubuntu};
    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 1);
    observe(&f.store, &unknown(acme(1)), m(1), 2);
    let device = f.holder(acme(1));
    let hash = listed(&f)[0].fingerprint_hash.clone();
    f.store
        .set_dai_fingerprint_label(
            CUSTOMER,
            Kind::Dhcp,
            &hash,
            &Fields {
                os_name: Some("Ubuntu".into()),
                ..Default::default()
            },
            "keep this memo",
        )
        .unwrap();
    let label = listed(&f)[0].label.clone();
    for (version, remove) in [("20261219.1", false), ("20261220.1", true)] {
        apply_pack(&f.store, version, |pack| {
            with_linux_names(pack);
            if remove {
                without_ubuntu(pack);
            } else {
                for row in &mut pack.normalize {
                    if row.value == "Ubuntu" {
                        row.family = Some(DaiOsFamily::Bsd);
                    }
                }
                pack.ssh.clear();
                pack.products.clear();
            }
        });
        f.finish_recompute();
        assert_eq!(listed(&f)[0].label, label);
        let result = f.stored(device).unwrap();
        assert_eq!(result.os_name.value().map(String::as_str), Some("Ubuntu"));
        assert_eq!(result.os_family.value(), Some(&DaiOsFamily::Linux));
        assert_eq!(
            result.os_family.inferred.unwrap().origin,
            DaiInferenceOrigin::FingerprintOperator
        );
    }
}

#[test]
fn unchanged_label_fields_survive_vocabulary_changes() {
    use super::override_tests::{with_linux_names, without_ubuntu};
    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 1);
    observe(&f.store, &unknown(acme(1)), m(1), 2);
    let device = f.holder(acme(1));
    let hash = listed(&f)[0].fingerprint_hash.clone();
    let fields = Fields {
        os_name: Some("Ubuntu".into()),
        ..Default::default()
    };
    f.store
        .set_dai_fingerprint_label(CUSTOMER, Kind::Dhcp, &hash, &fields, "original")
        .unwrap();
    let original = listed(&f)[0].label.clone().unwrap();
    for (version, remove) in [("20261219.1", false), ("20261220.1", true)] {
        apply_pack(&f.store, version, |pack| {
            with_linux_names(pack);
            if remove {
                without_ubuntu(pack);
            } else {
                for row in &mut pack.normalize {
                    if row.value == "Ubuntu" {
                        row.family = Some(DaiOsFamily::Bsd);
                    }
                }
                pack.ssh.clear();
                pack.products.clear();
            }
        });
        f.finish_recompute();
        let before = f.everything();
        f.store
            .set_dai_fingerprint_label(CUSTOMER, Kind::Dhcp, &hash, &fields, "original")
            .unwrap();
        assert_eq!(f.everything(), before);
        let computed = f.computed_at(device);
        let version = f.device(device).version;
        f.store
            .set_dai_fingerprint_label(CUSTOMER, Kind::Dhcp, &hash, &fields, "edited")
            .unwrap();
        let label = listed(&f)[0].label.clone().unwrap();
        assert_eq!(label.fields, original.fields);
        assert_eq!(label.set_at, original.set_at);
        assert_eq!(label.memo, "edited");
        assert_eq!(f.computed_at(device), computed);
        assert_eq!(f.device(device).version, version);
        // Restore the memo to exercise the equal call in the next pack too.
        f.store
            .set_dai_fingerprint_label(CUSTOMER, Kind::Dhcp, &hash, &label.fields, "original")
            .unwrap();
    }
}

#[test]
fn simultaneous_first_acquisitions_share_one_row_and_exact_count() {
    let f = classified();
    for (n, addr) in [(1, ADDR), (2, "10.0.0.2")] {
        observe(&f.store, &ack_at(m(0), addr, acme(n)), m(0), 1);
    }
    let store = Rc::clone(&f.store);
    set_before_apply_commit_hook(Box::new(move |_| {
        observe(&store, &unknown(acme(2)), m(2), 3);
    }));
    observe(&f.store, &unknown(acme(1)), m(1), 2);
    let rows = listed(&f);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].devices, 2);
}

#[test]
fn label_change_racing_recompute_keeps_operator_result() {
    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 1);
    observe(&f.store, &unknown(acme(1)), m(1), 2);
    let hash = listed(&f)[0].fingerprint_hash.clone();
    apply_pack(&f.store, "20261219.1", |_| {});
    let store = Rc::clone(&f.store);
    set_before_operation_commit_hook(Box::new(move |_| {
        store
            .set_dai_fingerprint_label(
                CUSTOMER,
                Kind::Dhcp,
                &hash,
                &Fields {
                    device_type: Some(DaiDeviceType::Printer),
                    ..Default::default()
                },
                "",
            )
            .unwrap();
    }));
    f.finish_recompute();
    let device = f.holder(acme(1));
    assert_eq!(
        f.stored(device).unwrap().device_type.value(),
        Some(&DaiDeviceType::Printer)
    );
    assert_eq!(f.latest_change(device).0, ChangeSource::Operator);
}

#[test]
fn same_day_and_late_sightings_update_dates_without_computation() {
    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 1);
    observe(&f.store, &unknown(acme(1)), m(1), 2);
    let device = f.holder(acme(1));
    let computed = f.computed_at(device);
    let version = f.device(device).version;
    let original = listed(&f);
    observe(&f.store, &unknown(acme(1)), m(2), 3);
    assert_eq!(listed(&f), original);
    observe(&f.store, &unknown(acme(1)), m(1) - DAY, 4);
    let late = listed(&f);
    assert!(late[0].first_seen < original[0].first_seen);
    assert_eq!(late[0].last_seen, original[0].last_seen);
    assert_eq!(f.computed_at(device), computed);
    assert_eq!(f.device(device).version, version);
}

#[test]
fn unlabelled_export_has_exact_keys_and_unknown_hash_matches_no_device() {
    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 1);
    observe(&f.store, &unknown(acme(1)), m(1), 2);
    let export = f.store.export_dai_unknown_fingerprints(CUSTOMER).unwrap();
    assert_eq!(export.pack_version, Some("20261218.1".parse().unwrap()));
    let json = serde_json::to_value(&export.rows[0]).unwrap();
    let keys: std::collections::BTreeSet<_> = json
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        [
            "kind",
            "fingerprint",
            "fingerprint_hash",
            "devices",
            "first_seen",
            "last_seen"
        ]
        .into_iter()
        .collect()
    );
    let page = f
        .store
        .dai_devices(
            CUSTOMER,
            &DaiDeviceFilter {
                fingerprint: Some((Kind::Dhcp, "0".repeat(64))),
                ..Default::default()
            },
            &DaiPageRequest {
                from: None,
                direction: DaiPageDirection::Forward,
                limit: 10,
            },
            NOW,
        )
        .unwrap();
    assert_eq!(page.total, 0);
    assert_eq!(page.rows.len(), 0);
}

#[test]
fn setting_label_racing_loss_of_last_member_refuses_without_orphan_label() {
    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 1);
    observe(&f.store, &unknown(acme(1)), m(1), 2);
    let hash = listed(&f)[0].fingerprint_hash.clone();
    let store = Rc::clone(&f.store);
    set_before_operation_commit_hook(Box::new(move |_| {
        let now = m(1) + 180 * DAY + 1;
        let dai = store.dai();
        let starts = dai.history_starts(now).unwrap();
        dai.apply_device_retention(now, &starts).unwrap();
    }));
    let error = f
        .store
        .set_dai_fingerprint_label(
            CUSTOMER,
            Kind::Dhcp,
            &hash,
            &Fields {
                device_type: Some(DaiDeviceType::Printer),
                ..Default::default()
            },
            "",
        )
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref::<crate::DaiFingerprintLabelError>(),
        Some(crate::DaiFingerprintLabelError::UnknownFingerprint)
    ));
    assert_eq!(listed(&f), []);
    assert_eq!(f.rows_of("dai fingerprint labels", CUSTOMER), []);
}

#[test]
fn label_batch_customer_scans_do_not_grow_with_devices_or_fingerprints() {
    let mut scans = Vec::new();
    for count in [1, 120] {
        let f = classified();
        let imported: Vec<_> = (1..=count)
            .map(|n| row(&format!("device-{n}"), &[acme(n)]))
            .collect();
        f.import_rows(&imported);
        for n in 1..=count {
            observe(&f.store, &unknown(acme(n)), m(1), 2);
            let mut distinct = unknown(acme(n));
            if let Body::DhcpFingerprint { class_id, .. } = &mut distinct {
                *class_id = format!("unique-{n}").into_bytes();
            }
            observe(&f.store, &distinct, m(2), 3);
        }
        let hash = listed(&f)
            .into_iter()
            .find(|row| row.fingerprint["class_id"] == "MSFT 5.0")
            .unwrap()
            .fingerprint_hash;
        super::super::super::CUSTOMER_SCAN_COUNT.with(|count| count.set(Some(0)));
        let result = f.store.set_dai_fingerprint_label(
            CUSTOMER,
            Kind::Dhcp,
            &hash,
            &Fields {
                device_type: Some(DaiDeviceType::Printer),
                ..Default::default()
            },
            "",
        );
        scans.push(
            super::super::super::CUSTOMER_SCAN_COUNT
                .with(std::cell::Cell::take)
                .unwrap(),
        );
        result.unwrap();
        let rows = listed(&f);
        assert_eq!(rows.len(), usize::from(count) + 1);
        assert_eq!(rows[0].devices, usize::from(count));
        assert_eq!(
            f.stored(f.holder(acme(count))).unwrap().device_type.value(),
            Some(&DaiDeviceType::Printer)
        );
    }
    assert_eq!(scans, [0, 0]);
}

#[test]
fn orphan_sightings_do_not_change_indexed_dates() {
    let f = classified();
    observe(&f.store, &ack_at(m(0), ADDR, acme(1)), m(0), 1);
    observe(&f.store, &unknown(acme(1)), m(1), 2);
    let before = listed(&f);
    let device = f.holder(acme(1));
    let computed = f.computed_at(device);
    for time in [m(1) + DAY, m(1) - DAY] {
        observe(&f.store, &unknown(acme(9)), time, 3);
        assert_eq!(listed(&f), before);
        assert_eq!(f.computed_at(device), computed);
    }
    // A label recomputes the indexed device; neither date may change.
    f.store
        .set_dai_fingerprint_label(
            CUSTOMER,
            Kind::Dhcp,
            &before[0].fingerprint_hash,
            &Fields {
                device_type: Some(DaiDeviceType::Printer),
                ..Default::default()
            },
            "",
        )
        .unwrap();
    let after = listed(&f);
    assert_eq!(after[0].first_seen, before[0].first_seen);
    assert_eq!(after[0].last_seen, before[0].last_seen);
    // Once the orphan acquires a device, its source dates do contribute.
    observe(&f.store, &ack_at(m(2), "10.0.0.9", acme(9)), m(2), 4);
    let after = listed(&f);
    assert_eq!(after[0].devices, 2);
    assert!(after[0].first_seen < before[0].first_seen);
    assert!(after[0].last_seen > before[0].last_seen);
}

#[test]
fn individual_computations_do_not_scan_customer_fingerprint_tables() {
    for count in [1, 40] {
        let f = classified();
        let imported: Vec<_> = (1..=count)
            .map(|n| row(&format!("device-{n}"), &[acme(n)]))
            .collect();
        f.import_rows(&imported);
        for n in 1..=count {
            observe(&f.store, &unknown(acme(n)), m(1), 2);
            let mut distinct = unknown(acme(n));
            if let Body::DhcpFingerprint { class_id, .. } = &mut distinct {
                *class_id = format!("unique-{n}").into_bytes();
            }
            observe(&f.store, &distinct, m(2), 3);
        }
        super::super::super::CUSTOMER_SCAN_COUNT.with(|count| count.set(Some(0)));
        // Exercise the per-device transaction used by observation updates and
        // recompute, excluding unrelated scans by observation queue handling.
        for n in 1..=count {
            f.dai()
                .write_operation(|txn| {
                    let mut edits = super::super::super::device::DeviceEdits::default();
                    edits
                        .get(&f.dai(), txn, CUSTOMER, f.holder(acme(n)))?
                        .unwrap()
                        .mark_inputs_changed();
                    edits.flush(
                        &f.dai(),
                        txn,
                        CUSTOMER,
                        super::super::super::device::ChangeSource::Operator,
                        NOW,
                        &super::super::super::classify::Classifier::new(NOW),
                    )
                })
                .unwrap();
        }
        let scans = super::super::super::CUSTOMER_SCAN_COUNT
            .with(std::cell::Cell::take)
            .unwrap();
        assert_eq!(scans, 0);
        let rows = listed(&f);
        assert_eq!(rows.len(), usize::from(count) + 1);
        assert_eq!(rows[0].devices, usize::from(count));
    }
}

fn assert_field<T: std::fmt::Debug + PartialEq>(
    field: &DaiInferredField<T>,
    value: &T,
    origin: DaiInferenceOrigin,
    grade: Option<DaiConfidence>,
) {
    let inferred = field.inferred.as_ref().unwrap();
    assert_eq!(&inferred.value, value);
    assert_eq!(inferred.origin, origin);
    assert_eq!(inferred.grade, grade);
    assert_eq!(field.conflict, []);
    if grade.is_none() {
        assert_eq!(field.evidence, []);
    }
}

/// Returns a device with conflicting pack type and vendor candidates and an
/// unlabelled DHCP fingerprint.
fn type_vendor_conflicts() -> (Fixture, Uuid, String) {
    let f = classified();
    apply_pack(&f.store, "20261218.2", |pack| {
        pack.oui.clear();
        for (id, device_type, vendor) in [
            ("printer", "printer", "Acme"),
            ("server", "server", "Globex"),
        ] {
            pack.ssdp.push(crate::PackPatternRule {
                id: format!("ssdp-{id}"),
                pattern: "conflicting device".into(),
                result: serde_json::from_value(serde_json::json!({
                    "device_type": device_type, "vendor": vendor,
                }))
                .unwrap(),
                grade: DaiConfidence::High,
            });
        }
    });
    observe(&f.store, &ack(m(0), acme(1)), m(0), 1);
    observe(&f.store, &unknown(acme(1)), m(1), 2);
    observe(
        &f.store,
        &super::override_tests::ssdp_at(ADDR, "conflicting device"),
        m(2),
        3,
    );
    let device = f.holder(acme(1));
    let result = f.stored(device).unwrap();
    assert!(result.device_type.inferred.is_none());
    assert!(result.device_type.in_conflict());
    assert_eq!(
        result
            .device_type
            .conflict
            .iter()
            .map(|c| c.value)
            .collect::<Vec<_>>(),
        [DaiDeviceType::Printer, DaiDeviceType::Server],
    );
    assert!(result.vendor.inferred.is_none());
    assert!(result.vendor.in_conflict());
    assert_eq!(
        result
            .vendor
            .conflict
            .iter()
            .map(|c| c.value.as_str())
            .collect::<Vec<_>>(),
        ["Acme", "Globex"],
    );
    let hash = listed(&f).first().unwrap().fingerprint_hash.clone();
    (f, device, hash)
}

#[test]
fn type_label_resolves_pack_conflict_and_yields_to_device_override() {
    let (f, device, hash) = type_vendor_conflicts();
    f.store
        .set_dai_fingerprint_label(
            CUSTOMER,
            Kind::Dhcp,
            &hash,
            &Fields {
                device_type: Some(DaiDeviceType::Media),
                ..Default::default()
            },
            "",
        )
        .unwrap();
    let labelled = f.stored(device).unwrap();
    assert_field(
        &labelled.device_type,
        &DaiDeviceType::Media,
        DaiInferenceOrigin::FingerprintOperator,
        None,
    );
    assert!(labelled.vendor.in_conflict());
    f.set(
        device,
        &crate::DaiOperatorClassification {
            device_type: Some(DaiDeviceType::Network),
            ..Default::default()
        },
    )
    .unwrap();
    let overridden = f.stored(device).unwrap();
    assert_field(
        &overridden.device_type,
        &DaiDeviceType::Network,
        DaiInferenceOrigin::DeviceOperator,
        None,
    );
    assert_eq!(overridden.vendor, labelled.vendor);
}

#[test]
fn vendor_label_resolves_pack_conflict_and_yields_to_device_override() {
    let (f, device, hash) = type_vendor_conflicts();
    f.store
        .set_dai_fingerprint_label(
            CUSTOMER,
            Kind::Dhcp,
            &hash,
            &Fields {
                vendor: Some("Globex".into()),
                ..Default::default()
            },
            "",
        )
        .unwrap();
    let labelled = f.stored(device).unwrap();
    assert_field(
        &labelled.vendor,
        &"Globex".to_string(),
        DaiInferenceOrigin::FingerprintOperator,
        None,
    );
    assert!(labelled.device_type.in_conflict());
    f.set(
        device,
        &crate::DaiOperatorClassification {
            vendor: Some("Acme".into()),
            ..Default::default()
        },
    )
    .unwrap();
    let overridden = f.stored(device).unwrap();
    assert_field(
        &overridden.vendor,
        &"Acme".to_string(),
        DaiInferenceOrigin::DeviceOperator,
        None,
    );
    assert_eq!(overridden.device_type, labelled.device_type);
}

#[test]
fn family_override_ignores_label_name_with_only_debian_candidates() {
    use super::override_tests::{linux_names, ssdp_at};
    let f = linux_names();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 1);
    observe(&f.store, &unknown(acme(1)), m(1), 2);
    observe(&f.store, &ssdp_at(ADDR, "debian"), m(2), 3);
    let device = f.holder(acme(1));
    let hash = listed(&f)[0].fingerprint_hash.clone();
    f.store
        .set_dai_fingerprint_label(
            CUSTOMER,
            Kind::Dhcp,
            &hash,
            &Fields {
                os_name: Some("Ubuntu".into()),
                ..Default::default()
            },
            "",
        )
        .unwrap();
    let result = f.stored(device).unwrap();
    assert_field(
        &result.os_family,
        &DaiOsFamily::Linux,
        DaiInferenceOrigin::FingerprintOperator,
        None,
    );
    assert_field(
        &result.os_name,
        &"Ubuntu".to_string(),
        DaiInferenceOrigin::FingerprintOperator,
        None,
    );
    assert_eq!(result.os_version, DaiInferredField::default());
    f.set(
        device,
        &crate::DaiOperatorClassification {
            os_family: Some(DaiOsFamily::Linux),
            ..Default::default()
        },
    )
    .unwrap();
    let result = f.stored(device).unwrap();
    assert_field(
        &result.os_family,
        &DaiOsFamily::Linux,
        DaiInferenceOrigin::DeviceOperator,
        None,
    );
    assert_field(
        &result.os_name,
        &"Debian".to_string(),
        DaiInferenceOrigin::Pack,
        Some(DaiConfidence::Medium),
    );
    assert_field(
        &result.os_version,
        &"12".to_string(),
        DaiInferenceOrigin::Pack,
        Some(DaiConfidence::Medium),
    );
}

#[test]
fn family_only_label_filters_names_and_override_name_wins() {
    use super::override_tests::{linux_names, named, ssdp_at, with_linux_names};
    let f = linux_names();
    apply_pack(&f.store, "20261219.1", |pack| {
        with_linux_names(pack);
        pack.ssdp.push(crate::PackPatternRule {
            id: "ssdp-windows".into(),
            pattern: "windows".into(),
            result: serde_json::from_value(serde_json::json!({"os_name":"Windows"})).unwrap(),
            grade: DaiConfidence::High,
        });
    });
    observe(&f.store, &ack(m(0), acme(1)), m(0), 1);
    observe(&f.store, &unknown(acme(1)), m(1), 2);
    observe(&f.store, &ssdp_at(ADDR, "debian windows"), m(2), 3);
    let device = f.holder(acme(1));
    assert_eq!(
        f.stored(device)
            .unwrap()
            .os_name
            .value()
            .map(String::as_str),
        Some("Windows")
    );
    let hash = listed(&f)[0].fingerprint_hash.clone();
    f.store
        .set_dai_fingerprint_label(
            CUSTOMER,
            Kind::Dhcp,
            &hash,
            &Fields {
                os_family: Some(DaiOsFamily::Linux),
                ..Default::default()
            },
            "",
        )
        .unwrap();
    let result = f.stored(device).unwrap();
    assert_field(
        &result.os_family,
        &DaiOsFamily::Linux,
        DaiInferenceOrigin::FingerprintOperator,
        None,
    );
    assert_field(
        &result.os_name,
        &"Debian".to_string(),
        DaiInferenceOrigin::Pack,
        Some(DaiConfidence::Medium),
    );
    assert_field(
        &result.os_version,
        &"12".to_string(),
        DaiInferenceOrigin::Pack,
        Some(DaiConfidence::Medium),
    );
    // Use a different family so mixing the two layers cannot pass unnoticed.
    f.set(device, &named("Windows")).unwrap();
    let result = f.stored(device).unwrap();
    assert_field(
        &result.os_family,
        &DaiOsFamily::Windows,
        DaiInferenceOrigin::DeviceOperator,
        None,
    );
    assert_field(
        &result.os_name,
        &"Windows".to_string(),
        DaiInferenceOrigin::DeviceOperator,
        None,
    );
    assert_eq!(result.os_version, DaiInferredField::default());
}

#[test]
fn label_type_precedes_role_fallback() {
    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 1);
    observe(&f.store, &unknown(acme(1)), m(1), 2);
    observe(&f.store, &service(53), m(2), 3);
    let device = f.holder(acme(1));
    let before = f.stored(device).unwrap();
    assert_eq!(before.device_type.value(), Some(&DaiDeviceType::Server));
    assert_eq!(before.roles[0].role, crate::DaiDeviceRole::DnsServer);
    let hash = listed(&f)[0].fingerprint_hash.clone();
    f.store
        .set_dai_fingerprint_label(
            CUSTOMER,
            Kind::Dhcp,
            &hash,
            &Fields {
                device_type: Some(DaiDeviceType::Printer),
                ..Default::default()
            },
            "",
        )
        .unwrap();
    let result = f.stored(device).unwrap();
    assert_field(
        &result.device_type,
        &DaiDeviceType::Printer,
        DaiInferenceOrigin::FingerprintOperator,
        None,
    );
    assert_eq!(result.roles, before.roles);
}

#[test]
fn fingerprint_reads_keep_one_snapshot_during_writes() {
    use super::super::super::unknown_fingerprints::set_after_read_snapshot_hook;
    for read in 0..3 {
        let f = classified();
        for (n, addr) in [(1, ADDR), (2, "10.0.0.2")] {
            observe(&f.store, &ack_at(m(0), addr, acme(n)), m(0), 1);
        }
        observe(&f.store, &unknown(acme(1)), m(1), 2);
        let before = listed(&f);
        let hash = before[0].fingerprint_hash.clone();
        let old_export = f.store.export_dai_unknown_fingerprints(CUSTOMER).unwrap();
        let store = Rc::clone(&f.store);
        let label_hash = hash.clone();
        set_after_read_snapshot_hook(Box::new(move |_| {
            // Commit after snapshot capture, before membership/label/table reads.
            observe(&store, &unknown(acme(2)), m(1) + DAY, 3);
            store
                .set_dai_fingerprint_label(
                    CUSTOMER,
                    Kind::Dhcp,
                    &label_hash,
                    &Fields {
                        device_type: Some(DaiDeviceType::Printer),
                        ..Default::default()
                    },
                    "",
                )
                .unwrap();
            apply_pack(&store, "20261219.1", |pack| {
                pack.dhcp[0].param_req_list = vec![1, 3, 6, 15];
                pack.dhcp[0].class_id = None;
            });
        }));
        match read {
            0 => assert_eq!(listed(&f), before),
            1 => {
                let export = f.store.export_dai_unknown_fingerprints(CUSTOMER).unwrap();
                assert_eq!(export.pack_version, old_export.pack_version);
                assert_eq!(
                    serde_json::to_value(export.rows).unwrap(),
                    serde_json::to_value(old_export.rows).unwrap()
                );
            }
            _ => {
                let page = f
                    .store
                    .dai_devices(
                        CUSTOMER,
                        &DaiDeviceFilter {
                            fingerprint: Some((Kind::Dhcp, hash)),
                            ..Default::default()
                        },
                        &DaiPageRequest {
                            from: None,
                            direction: DaiPageDirection::Forward,
                            limit: 10,
                        },
                        NOW,
                    )
                    .unwrap();
                assert_eq!(page.total, 1);
                assert_eq!(page.rows.len(), 1);
                assert_eq!(page.rows[0].device, f.holder(acme(1)));
                assert_ne!(
                    page.rows[0].classification.device_type.value(),
                    Some(&DaiDeviceType::Printer)
                );
            }
        }
        let after = listed(&f);
        assert_eq!(after[0].devices, 2);
        assert!(after[0].label.is_some());
        assert!(after[0].matched_by_pack);
        assert!(after[0].last_seen > before[0].last_seen);
    }
}
