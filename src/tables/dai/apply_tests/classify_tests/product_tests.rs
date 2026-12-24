//! Products share classification transactions but do not create history.

use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::{DaiSoftwareProduct, PackProductRow};

const PRODUCTS: &str = super::super::super::super::DAI_SOFTWARE_PRODUCTS;

fn products(f: &Fixture, device: Uuid) -> Vec<DaiSoftwareProduct> {
    f.store
        .dai_device(CUSTOMER, device, NOW)
        .unwrap()
        .unwrap()
        .software_products
}

fn ua(text: &str) -> Body {
    Body::SoftwareString {
        ip: ip(ADDR),
        side: DaiSide::Client,
        source: DaiSoftwareSource::HttpUserAgent,
        text: text.into(),
    }
}

fn map_ua(pack: &mut ClassificationPack) {
    pack.products.push(PackProductRow {
        source: "uap-core".into(),
        name: "Firefox".into(),
        product: "dropbear".into(),
    });
}

#[test]
fn versions_sources_times_retention_and_order() {
    type StoredProduct = (
        Option<PackVersion>,
        BTreeMap<Option<String>, BTreeSet<(u8, u8, String)>>,
    );
    let f = classified();
    apply_pack(&f.store, "20261218.2", map_ua);
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    let device = f.holder(acme(1));
    assert_eq!(products(&f, device), Vec::<DaiSoftwareProduct>::new());
    for (minute, body) in [
        (1, ua("Firefox/120.0 a")),
        (2, ua("Firefox/120.0 b")),
        (3, ua("Firefox/121.0")),
        (4, software(ADDR, UBUNTU)),
        (5, software(ADDR, "dropbear")),
    ] {
        observe(&f.store, &body, m(minute), minute);
    }
    let rows = f.rows(PRODUCTS);
    let stored: Vec<StoredProduct> = rows
        .iter()
        .map(|(_, value)| crate::tables::deserialize(value).unwrap())
        .collect();
    assert!(
        stored
            .iter()
            .all(|(version, _)| { *version == Some("20261218.2".parse().unwrap()) })
    );
    let sources = stored
        .iter()
        .find_map(|(_, versions)| versions.get(&Some("120.0".into())))
        .unwrap();
    assert_eq!(
        sources
            .iter()
            .map(|(_, _, text)| text.as_str())
            .collect::<Vec<_>>(),
        ["Firefox/120.0 a", "Firefox/120.0 b"]
    );
    let result = products(&f, device);
    assert_eq!(
        result
            .iter()
            .map(|row| row.name.as_str())
            .collect::<Vec<_>>(),
        ["dropbear", "openssh"]
    );
    assert_eq!(
        result[0]
            .versions
            .iter()
            .map(|row| row.version.as_deref())
            .collect::<Vec<_>>(),
        [None, Some("121.0"), Some("120.0")]
    );
    assert_eq!(
        (
            result[0].versions[2].first_seen,
            result[0].versions[2].last_seen
        ),
        (m(1), m(2))
    );
    let computed = f.computed_at(device);
    observe(&f.store, &ua("Firefox/120.0 a"), m(6), 20);
    assert_eq!(f.rows(PRODUCTS), rows);
    assert_eq!(f.computed_at(device), computed);
    assert_eq!(
        products(&f, device)[0].versions[0].version.as_deref(),
        Some("120.0")
    );
    assert_eq!(products(&f, device)[0].versions[0].last_seen, m(6));
    f.retention(m(2) + 180 * DAY + 1);
    let result = products(&f, device);
    let version = result[0]
        .versions
        .iter()
        .find(|row| row.version.as_deref() == Some("120.0"))
        .unwrap();
    assert_eq!((version.first_seen, version.last_seen), (m(1), m(6)));
    f.retention(m(6) + 180 * DAY + 1);
    assert_eq!(products(&f, device), Vec::<DaiSoftwareProduct>::new());
    assert_eq!(f.rows(PRODUCTS), Vec::<RawRow>::new());
}

#[test]
fn product_only_pack_preview_and_recompute() {
    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    let device = f.holder(acme(1));
    observe(&f.store, &ua("Firefox/120.0"), m(1), 11);
    observe(&f.store, &software(ADDR, "dropbear"), m(2), 12);
    let rows = f.rows(PRODUCTS);
    let version = f.device(device).version;
    let history = f.changes(device);
    let mut pack = test_pack();
    pack.manifest.version = "20261218.2".parse().unwrap();
    map_ua(&mut pack);
    pack.ssh.remove(1);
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
    assert_eq!(
        f.store
            .preview_classification_pack(pack.manifest.version, CUSTOMER, NOW)
            .unwrap(),
        0
    );
    assert_eq!(f.rows(PRODUCTS), rows);
    f.store
        .apply_classification_pack(pack.manifest.version, jiff::Timestamp::UNIX_EPOCH)
        .unwrap();
    f.finish_recompute();
    assert_eq!(
        products(&f, device)[0].versions[0].version.as_deref(),
        Some("120.0")
    );
    assert_eq!(f.device(device).version, version);
    assert_eq!(f.changes(device), history);
    f.assert_current(device);
    apply_pack(&f.store, "20261218.3", |pack| {
        map_ua(pack);
        pack.products.last_mut().unwrap().product = "openssh".into();
    });
    // An unrelated input computes using the new pack before its recompute.
    observe(&f.store, &service(22), m(3), 13);
    assert_eq!(
        products(&f, device)
            .iter()
            .map(|row| row.name.as_str())
            .collect::<Vec<_>>(),
        ["dropbear", "openssh"]
    );
    f.assert_current(device);
}

#[test]
fn merged_products_and_split_strings() {
    let f = classified();
    for (addr, mac) in [(ADDR, acme(1)), ("10.0.0.2", acme(2))] {
        observe(&f.store, &ack_at(m(0), addr, mac), m(0), 10);
        observe(&f.store, &software(addr, UBUNTU), m(1), 11);
    }
    observe(
        &f.store,
        &software("10.0.0.2", "SSH-2.0-OpenSSH_9.7p1 Ubuntu"),
        m(2),
        12,
    );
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
    assert_eq!(f.rows(PRODUCTS).len(), 1);
    assert_eq!(products(&f, one)[0].versions.len(), 2);
    f.assert_current(one);
    let new = f
        .dai()
        .split_device(
            CUSTOMER,
            one,
            &[DaiIdentifier::from(&id(acme(2)))],
            &(NOW + 1),
        )
        .unwrap();
    assert_eq!(products(&f, new), Vec::<DaiSoftwareProduct>::new());
    assert_eq!(products(&f, one)[0].versions.len(), 2);
    f.assert_current(one);
    f.assert_current(new);
}

#[test]
fn concurrent_strings_and_retention_preserve_all_current_products() {
    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    let device = f.holder(acme(1));
    let store = Rc::clone(&f.store);
    set_before_apply_commit_hook(Box::new(move |_| {
        enqueue_in(&store.dai(), B, NOON, &software(ADDR, UBUNTU), m(1), m(1));
        store.apply_dai_slot(B, NOON, 10, 11).unwrap();
    }));
    observe(&f.store, &software(ADDR, "dropbear"), m(1), 12);
    assert_eq!(products(&f, device).len(), 2);
    f.assert_current(device);
    let store = Rc::clone(&f.store);
    set_inputs_deleted_hook(Box::new(move |_| {
        observe(
            &store,
            &software(ADDR, "SSH-2.0-OpenSSH_9.7p1 Ubuntu"),
            m(0) + 179 * DAY,
            13,
        );
    }));
    f.retention(m(1) + 180 * DAY + 1);
    let result = products(&f, device);
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].versions[0].version.as_deref(), Some("9.7p1"));
    f.assert_current(device);
}

#[test]
fn equal_versions_from_both_sides_combine_and_no_pack_yields_nothing() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    let device = f.holder(acme(1));
    observe(&f.store, &software(ADDR, UBUNTU), m(1), 11);
    assert_eq!(products(&f, device), Vec::<DaiSoftwareProduct>::new());
    apply_pack(&f.store, "20261218.1", |_| {});
    let mut client = software(ADDR, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-other");
    if let Body::SoftwareString { side, .. } = &mut client {
        *side = DaiSide::Client;
    }
    observe(&f.store, &client, m(2), 12);
    let result = products(&f, device);
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].display, "OpenSSH");
    assert_eq!(result[0].versions.len(), 1);
    assert_eq!(
        (
            result[0].versions[0].first_seen,
            result[0].versions[0].last_seen
        ),
        (m(1), m(2))
    );
    f.assert_current(device);
}

#[test]
fn version_ties_and_current_pack_display_names() {
    let f = classified();
    apply_pack(&f.store, "20261218.2", |pack| {
        pack.ssh[1].pattern = "^dropbear_(.*)$".into();
        pack.ssh[1].version_group = Some(1);
    });
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    let device = f.holder(acme(1));
    for text in ["dropbear_2", "dropbear_1", "dropbear_"] {
        observe(&f.store, &software(ADDR, text), m(1), 11);
    }
    let result = products(&f, device);
    assert_eq!(result[0].display, "dropbear");
    assert_eq!(
        result[0]
            .versions
            .iter()
            .map(|row| row.version.as_deref())
            .collect::<Vec<_>>(),
        [Some("1"), Some("2"), None]
    );
    let rows = f.rows(PRODUCTS);
    apply_pack(&f.store, "20261218.3", |pack| {
        pack.normalize
            .iter_mut()
            .find(|row| row.value == "dropbear")
            .unwrap()
            .display = Some("Dropbear SSH".into());
    });
    assert_eq!(products(&f, device)[0].display, "Dropbear SSH");
    assert_eq!(f.rows(PRODUCTS), rows);
}
