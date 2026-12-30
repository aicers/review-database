use AlertKind::{
    CaptureLoss, Clock, ComponentStopped, CpuUsage, DiskUsage, LinkDown, MemoryUsage,
    MetricsMissing, NoDataStoreConnection, NoTraffic, PacketRetention, ReceiveErrors, StorageLoss,
    UnsentRecords,
};
use AlertLevel::{Critical, Warning};

use super::*;
use crate::{
    Store,
    tables::{
        alert_setting::AlertSettingChanged,
        alert_test_store::{TestStore, one_succeeded, race},
        monitored_host::MonitoredHostTable,
        txn::hook,
    },
};

type Write<'a> = Box<dyn FnOnce() -> Result<AlertSettingRevision> + Send + 'a>;

fn own(levels: &[(AlertKind, AlertLevel, AlertThreshold)]) -> HostAlertThresholds {
    HostAlertThresholds {
        levels: levels
            .iter()
            .map(|(kind, level, threshold)| ((*kind, *level), *threshold))
            .collect(),
        no_traffic_off: BTreeSet::new(),
    }
}

fn off(value: f64) -> AlertThreshold {
    AlertThreshold {
        on: false,
        value: Some(value),
    }
}

/// Changes one level of the installation, based on what is stored.
fn set_installation(
    store: &Store,
    kind: AlertKind,
    level: AlertLevel,
    threshold: AlertThreshold,
) -> Result<AlertSettingRevision> {
    let table = store.alert_thresholds_map();
    let AlertSetting {
        mut value,
        revision,
    } = table.installation()?;
    value.set(kind, level, threshold);
    table.set_installation(&value, revision)
}

/// Replaces the own set of a host, based on what is stored.
fn set_host(store: &Store, host: &str, set: &HostAlertThresholds) -> Result<AlertSettingRevision> {
    let table = store.alert_thresholds_map();
    table.set_host(host, set, table.host(host)?.revision)
}

fn inverted(installation: &[AlertKind], hosts: &[(&str, AlertKind)]) -> AlertThresholdError {
    AlertThresholdError::Inverted {
        installation: installation.to_vec(),
        hosts: hosts
            .iter()
            .map(|(host, kind)| InvertedAlertThreshold {
                host: (*host).to_string(),
                kind: *kind,
            })
            .collect(),
    }
}

/// The kinds with their warning and critical defaults and the allowed values, as the
/// documentation lists them.
type Row = (
    AlertKind,
    Option<AlertThreshold>,
    Option<AlertThreshold>,
    Option<(f64, f64)>,
);

const ON: AlertThreshold = AlertThreshold {
    on: true,
    value: None,
};

const fn at(value: f64) -> AlertThreshold {
    AlertThreshold {
        on: true,
        value: Some(value),
    }
}

const TABLE: [Row; 14] = [
    (
        CpuUsage,
        Some(at(80.0)),
        Some(at(95.0)),
        Some((10.0, 100.0)),
    ),
    (
        MemoryUsage,
        Some(at(80.0)),
        Some(at(95.0)),
        Some((10.0, 100.0)),
    ),
    (
        DiskUsage,
        Some(at(80.0)),
        Some(at(95.0)),
        Some((10.0, 100.0)),
    ),
    (
        ReceiveErrors,
        Some(at(0.01)),
        Some(at(0.1)),
        Some((0.001, 100.0)),
    ),
    (
        CaptureLoss,
        Some(at(0.1)),
        Some(at(1.0)),
        Some((0.001, 100.0)),
    ),
    (
        StorageLoss,
        Some(at(0.1)),
        Some(at(1.0)),
        Some((0.001, 100.0)),
    ),
    (UnsentRecords, Some(ON), Some(at(1.0)), Some((0.001, 100.0))),
    (
        PacketRetention,
        Some(ON),
        Some(at(168.0)),
        Some((24.0, 8_760.0)),
    ),
    (LinkDown, None, Some(ON), None),
    (NoTraffic, Some(ON), Some(ON), None),
    (ComponentStopped, None, Some(ON), None),
    (NoDataStoreConnection, None, Some(ON), None),
    (MetricsMissing, Some(ON), None, None),
    (Clock, Some(at(0.5)), Some(at(1.0)), Some((0.1, 60.0))),
];

#[test]
fn a_new_store_has_the_defaults() {
    let test = TestStore::new();
    let table = test.store().alert_thresholds_map();
    let AlertSetting { value, revision } = table.installation().unwrap();
    assert_eq!(revision, AlertSettingRevision::default());
    assert_eq!(value, AlertThresholdSet::default());
    for (kind, warning, critical, _) in TABLE {
        let expected = AlertThresholds { warning, critical };
        assert_eq!(value.of(kind), expected, "{kind:?}");
    }
    let levels = |row: &Row| usize::from(row.1.is_some()) + usize::from(row.2.is_some());
    assert_eq!(
        value.iter().count(),
        TABLE.iter().map(levels).sum::<usize>()
    );

    let none = table.host("h").unwrap();
    assert!(none.value.is_empty());
    assert_eq!(none.revision, AlertSettingRevision::default());
    let merged = table.merged("h").unwrap();
    assert_eq!(merged.levels, value);
    assert!(merged.no_traffic_off.is_empty());
    assert_eq!(table.hosts().unwrap(), Vec::new());
}

#[test]
fn values_from_the_lowest_through_the_highest_are_allowed() {
    let test = TestStore::new();
    let store = test.store();
    for (kind, warning, critical, range) in TABLE {
        let Some((min, max)) = range else {
            continue;
        };
        for (level, default) in [(Warning, warning), (Critical, critical)] {
            if default == Some(ON) {
                continue;
            }
            let other = if level == Warning { Critical } else { Warning };
            // The other level is off and the host sets none, so that no value inverts
            // them.
            set_host(store, "h", &HostAlertThresholds::default()).unwrap();
            if store
                .alert_thresholds_map()
                .installation()
                .unwrap()
                .value
                .get(kind, other)
                .unwrap()
                .value
                .is_some()
            {
                set_installation(store, kind, other, off(min)).unwrap();
            }
            for value in [min, max] {
                set_installation(store, kind, level, at(value)).unwrap();
                let set = own(&[(kind, level, at(value))]);
                set_host(store, "h", &set).unwrap();
                let merged = store.alert_thresholds_map().merged("h").unwrap();
                let stored = merged.levels.get(kind, level);
                assert_eq!(stored, Some(at(value)));
            }
            for value in [min.next_down(), max.next_up(), 0.0, -1.0, f64::INFINITY] {
                let refused = AlertThresholdError::OutOfRange {
                    kind,
                    level,
                    value,
                    min,
                    max,
                };
                // Also if the level is off.
                for threshold in [at(value), off(value)] {
                    test.assert_refused(&refused, |store| {
                        set_installation(store, kind, level, threshold)
                    });
                    test.assert_refused(&refused, |store| {
                        set_host(store, "h", &own(&[(kind, level, threshold)]))
                    });
                }
            }
            let before = test.dump();
            let set = own(&[(kind, level, at(f64::NAN))]);
            for result in [
                set_installation(store, kind, level, at(f64::NAN)),
                set_host(store, "h", &set),
            ] {
                let error = result.unwrap_err();
                assert!(matches!(
                    error.downcast_ref(),
                    Some(AlertThresholdError::OutOfRange { value, .. }) if value.is_nan()
                ));
            }
            assert_eq!(test.dump(), before);
        }
    }
}

#[test]
fn levels_that_do_not_exist_are_refused() {
    let test = TestStore::new();
    let on = AlertThreshold::switch(true);
    for (kind, level) in [(LinkDown, Warning), (MetricsMissing, Critical)] {
        let refused = AlertThresholdError::NoSuchLevel { kind, level };
        test.assert_refused(&refused, |store| set_installation(store, kind, level, on));
        test.assert_refused(&refused, |store| {
            set_host(store, "h", &own(&[(kind, level, on)]))
        });
    }
    for kind in [
        AlertKind::BackupSetOverdue,
        AlertKind::BackupDeltaOverdue,
        AlertKind::BackupDataIncomplete,
    ] {
        let set = AlertThresholdSet::default();
        assert_eq!(set.of(kind), AlertThresholds::default());
        for level in [Warning, Critical] {
            let refused = AlertThresholdError::NoSuchLevel { kind, level };
            for threshold in [on, AlertThreshold::switch(false), at(1.0)] {
                test.assert_refused(&refused, |store| {
                    set_installation(store, kind, level, threshold)
                });
                test.assert_refused(&refused, |store| {
                    set_host(store, "h", &own(&[(kind, level, threshold)]))
                });
            }
        }
    }
    for (kind, level, threshold) in [(CpuUsage, Warning, on), (UnsentRecords, Warning, at(1.0))] {
        let refused = AlertThresholdError::ValueMismatch { kind, level };
        test.assert_refused(&refused, |store| {
            set_installation(store, kind, level, threshold)
        });
        test.assert_refused(&refused, |store| {
            set_host(store, "h", &own(&[(kind, level, threshold)]))
        });
    }
    // The warning for watched channels, which the installation can turn off.
    let refused = AlertThresholdError::InstallationOnly {
        kind: NoTraffic,
        level: Warning,
    };
    test.assert_refused(&refused, |store| {
        set_host(store, "h", &own(&[(NoTraffic, Warning, on)]))
    });
    let off = AlertThreshold::switch(false);
    set_installation(test.store(), NoTraffic, Warning, off).unwrap();
}

#[test]
fn a_host_follows_the_installation_where_it_sets_nothing() {
    let mut test = TestStore::new();
    let store = test.store();
    let table = store.alert_thresholds_map();
    let mut set = own(&[
        (CpuUsage, Warning, at(50.0)),
        (LinkDown, Critical, AlertThreshold::switch(false)),
    ]);
    set.no_traffic_off = BTreeSet::from([AlertSensorPort {
        sensor: "piglet".to_string(),
        port: "0000:3b:00.0".to_string(),
    }]);
    let revision = set_host(store, "h", &set).unwrap();
    assert_eq!(
        table.hosts().unwrap(),
        [(
            "h".to_string(),
            AlertSetting {
                value: set.clone(),
                revision
            }
        )]
    );

    // Every level is changed for the installation, and the host follows but for its
    // two own ones.
    let AlertSetting {
        value: mut changed,
        revision,
    } = table.installation().unwrap();
    for level in LEVELS {
        let value = level.value.map(|[default, ..]| default + 1.0);
        changed.set(level.kind, level.level, AlertThreshold { on: false, value });
    }
    table.set_installation(&changed, revision).unwrap();

    test.reopen();
    let table = test.store().alert_thresholds_map();
    let merged = table.merged("h").unwrap();
    assert_eq!(merged.no_traffic_off, set.no_traffic_off);
    for (kind, level, threshold) in merged.levels.iter() {
        let expected = match (kind, level) {
            (CpuUsage, Warning) => Some(at(50.0)),
            (LinkDown, Critical) => Some(AlertThreshold::switch(false)),
            _ => changed.get(kind, level),
        };
        assert_eq!(Some(threshold), expected, "{kind:?} {level:?}");
    }
    assert_eq!(table.installation().unwrap().value, changed);
    assert_eq!(table.merged("h.b").unwrap().levels, changed);
}

#[test]
fn a_warning_above_the_critical_level_is_refused() {
    let test = TestStore::new();
    let store = test.store();

    // The installation itself, while no host has an own set.
    test.assert_refused(&inverted(&[MemoryUsage], &[]), |store| {
        set_installation(store, MemoryUsage, Critical, at(79.0))
    });

    // The set of a host, against the installation and against itself.
    let refused = inverted(&[], &[("h", CpuUsage)]);
    for set in [
        own(&[(CpuUsage, Critical, at(79.9))]),
        own(&[
            (CpuUsage, Warning, at(60.0)),
            (CpuUsage, Critical, at(50.0)),
        ]),
    ] {
        test.assert_refused(&refused, |store| set_host(store, "h", &set));
    }
    // Equal levels, and an inversion with one level off, are allowed.
    for (host, set) in [
        ("equal", own(&[(CpuUsage, Critical, at(80.0))])),
        ("low", own(&[(CpuUsage, Warning, at(95.0))])),
        (
            "off",
            own(&[
                (CpuUsage, Warning, off(90.0)),
                (CpuUsage, Critical, at(50.0)),
            ]),
        ),
        ("a", own(&[(DiskUsage, Warning, at(90.0))])),
        ("b", own(&[(DiskUsage, Warning, at(91.0))])),
    ] {
        set_host(store, host, &set).unwrap();
    }

    // The installation: the inversion of one, two and no hosts.
    test.assert_refused(&inverted(&[], &[("equal", CpuUsage)]), |store| {
        set_installation(store, CpuUsage, Warning, at(80.1))
    });
    let hosts = [("a", DiskUsage), ("b", DiskUsage)];
    test.assert_refused(&inverted(&[], &hosts), |store| {
        set_installation(store, DiskUsage, Critical, at(89.0))
    });
    test.assert_refused(&inverted(&[], &hosts[1..]), |store| {
        set_installation(store, DiskUsage, Critical, at(90.0))
    });
    set_installation(store, DiskUsage, Critical, at(91.0)).unwrap();
    // Turning the critical level off for all, a host that has it off is no matter.
    set_installation(store, DiskUsage, Critical, off(10.0)).unwrap();
    // Without its own set, the host follows again.
    set_host(store, "equal", &HostAlertThresholds::default()).unwrap();
    set_installation(store, CpuUsage, Warning, at(80.1)).unwrap();

    // Both a host and the kinds are named.
    let table = store.alert_thresholds_map();
    let AlertSetting {
        mut value,
        revision,
    } = table.installation().unwrap();
    value.set(CpuUsage, Critical, at(70.0));
    value.set(Clock, Critical, at(0.4));
    let error = table.set_installation(&value, revision).unwrap_err();
    let hosts = [("a", CpuUsage), ("a", Clock), ("b", CpuUsage), ("b", Clock)];
    let hosts = [
        &hosts[..],
        &[("low", CpuUsage), ("low", Clock), ("off", Clock)],
    ]
    .concat();
    assert_eq!(
        error.downcast_ref(),
        Some(&inverted(&[CpuUsage, Clock], &hosts))
    );
    assert!(
        error.to_string().contains("Clock of host \"off\""),
        "{error}"
    );
}

/// The sets of a host and of the installation are written at once, each allowed by
/// what the other one has read.
#[test]
fn concurrent_writes_do_not_invert_a_host() {
    let test = TestStore::new();
    let store = test.store();
    for round in 0..20 {
        // Each round has a host without a row, which only the guard tells of.
        let host = &format!("h{round}");
        let installation: Write =
            Box::new(|| set_installation(store, CpuUsage, Critical, at(85.0)));
        let set = own(&[(CpuUsage, Warning, at(90.0))]);
        let of_host: Write = Box::new(move || set_host(store, host, &set));
        let (_, refused): (_, AlertThresholdError) = one_succeeded(race([installation, of_host]));
        assert_eq!(refused, inverted(&[], &[(host, CpuUsage)]));
        let merged = store.alert_thresholds_map().merged(host).unwrap();
        assert!(merged.levels.inverted().next().is_none());

        set_host(store, host, &HostAlertThresholds::default()).unwrap();
        set_installation(store, CpuUsage, Critical, at(95.0)).unwrap();
    }

    // The same with one overtaking the other before its commit.
    hook::before_next_commit(|db| {
        let table = AlertThresholdTable::open(db).unwrap();
        let set = own(&[(CpuUsage, Warning, at(90.0))]);
        table
            .set_host("new", &set, AlertSettingRevision::default())
            .unwrap();
    });
    let error = set_installation(store, CpuUsage, Critical, at(85.0)).unwrap_err();
    hook::assert_ran();
    assert_eq!(
        error.downcast_ref(),
        Some(&inverted(&[], &[("new", CpuUsage)]))
    );
    hook::before_next_commit(|db| {
        let table = AlertThresholdTable::open(db).unwrap();
        let AlertSetting {
            mut value,
            revision,
        } = table.installation().unwrap();
        value.set(DiskUsage, Critical, at(85.0));
        table.set_installation(&value, revision).unwrap();
    });
    let set = own(&[(DiskUsage, Warning, at(90.0))]);
    let error = set_host(store, "newer", &set).unwrap_err();
    hook::assert_ran();
    assert_eq!(
        error.downcast_ref(),
        Some(&inverted(&[], &[("newer", DiskUsage)]))
    );
}

#[test]
fn one_of_two_writes_on_a_revision_succeeds() {
    let test = TestStore::new();
    let store = test.store();
    let table = store.alert_thresholds_map();
    for round in 0..20 {
        // Both state the same, and the first round is the first write there is.
        let AlertSetting { value, revision } = table.installation().unwrap();
        let write = || -> Write {
            let value = value.clone();
            Box::new(move || {
                store
                    .alert_thresholds_map()
                    .set_installation(&value, revision)
            })
        };
        let (current, refused): (_, AlertSettingChanged) = one_succeeded(race([write(), write()]));
        assert_eq!(refused, AlertSettingChanged { current });
        assert_eq!(table.installation().unwrap().revision, current);

        let host = if round < 10 { "h" } else { "g" };
        let revision = table.host(host).unwrap().revision;
        let write = |value: f64| -> Write {
            let set = own(&[(CpuUsage, Warning, at(value))]);
            Box::new(move || store.alert_thresholds_map().set_host(host, &set, revision))
        };
        let (current, refused): (_, AlertSettingChanged) =
            one_succeeded(race([write(20.0), write(30.0)]));
        assert_eq!(refused, AlertSettingChanged { current });
        assert_eq!(table.host(host).unwrap().revision, current);
    }
}

#[test]
fn an_old_revision_is_refused_also_after_the_content_was_removed() {
    let test = TestStore::new();
    let store = test.store();
    let table = store.alert_thresholds_map();
    let set = own(&[(CpuUsage, Warning, at(50.0))]);
    // A write that is wrong in another way too is told its old revision.
    let wrong = own(&[(CpuUsage, Warning, at(1.0))]);
    let mut revisions = vec![table.host("h").unwrap().revision];
    let assert_old_refused = |revisions: &[AlertSettingRevision]| {
        let current = table.host("h").unwrap().revision;
        assert_eq!(revisions.last(), Some(&current));
        for old in &revisions[..revisions.len() - 1] {
            for set in [&set, &wrong] {
                test.assert_refused(&AlertSettingChanged { current }, |store| {
                    store.alert_thresholds_map().set_host("h", set, *old)
                });
            }
            test.assert_refused(&AlertSettingChanged { current }, |store| {
                store.alert_thresholds_map().remove_host("h", *old)
            });
        }
    };
    for _ in 0..2 {
        let last = *revisions.last().unwrap();
        revisions.push(table.set_host("h", &set, last).unwrap());
        assert_old_refused(&revisions);
        let last = *revisions.last().unwrap();
        revisions.push(table.remove_host("h", last).unwrap());
        assert!(table.host("h").unwrap().value.is_empty());
        assert_eq!(table.hosts().unwrap(), Vec::new());
        assert_old_refused(&revisions);
        // Removing the host, with an own set and without.
        store.monitored_hosts_map().remove_host("h", 0).unwrap();
        revisions.push(table.host("h").unwrap().revision);
        assert_old_refused(&revisions);
    }
    let unique: BTreeSet<_> = revisions.iter().map(ToString::to_string).collect();
    assert_eq!(unique.len(), revisions.len());

    // The host is removed between the reading and the commit.
    let revision = *revisions.last().unwrap();
    hook::before_next_commit(|db| {
        let hosts = MonitoredHostTable::open(db).unwrap();
        hosts.remove_host("h", 0).unwrap();
    });
    let error = table.set_host("h", &set, revision).unwrap_err();
    hook::assert_ran();
    assert!(error.is::<AlertSettingChanged>(), "{error}");
    assert!(table.host("h").unwrap().value.is_empty());
}

/// A later kind of alert changes neither these rows nor what they mean.
#[test]
fn sets_are_stored_as_before() {
    let test = TestStore::new();
    let store = test.store();
    let table = store.alert_thresholds_map();
    let mut set = own(&[
        (CpuUsage, Critical, off(90.0)),
        (LinkDown, Critical, AlertThreshold::switch(true)),
    ]);
    set.no_traffic_off = BTreeSet::from([AlertSensorPort {
        sensor: "s".to_string(),
        port: "p".to_string(),
    }]);
    set_host(store, "h", &set).unwrap();
    let row = table.map.get(b"\x01h\0\0").unwrap().unwrap();
    let expected = [
        &[2, 0, 1, 0, 1],
        &90.0_f64.to_le_bytes()[..],
        &[8, 1, 1, 0],
        b"\x01\x01s\x01p",
    ]
    .concat();
    assert_eq!(row.as_ref(), expected);

    // A row that lacks a level, as one written before the level was added.
    let row = [&[1, 0, 0, 1, 1], &70.0_f64.to_le_bytes()[..]].concat();
    table.map.put(&[INSTALLATION], &row).unwrap();
    let mut expected = AlertThresholdSet::default();
    expected.set(CpuUsage, Warning, at(70.0));
    assert_eq!(table.installation().unwrap().value, expected);
}
