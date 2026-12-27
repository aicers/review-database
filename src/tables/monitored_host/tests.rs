use review_protocol::types::PacketChannel;

use super::*;
use crate::{
    Store,
    tables::{
        alert::{
            AlertChannelLoss, AlertCondition, AlertKind, AlertLevel, AlertSensor, AlertThreshold,
            AlertThresholds, AlertValue, NewAlert,
        },
        alert_pause::AlertPause,
        alert_setting::AlertSettingRevision,
        alert_test_store::{SECOND, TestStore, race},
        alert_threshold::HostAlertThresholds,
        excluded_period::ExclusionCause,
        txn::hook,
    },
};

/// A time that all tests are around.
const T: i64 = 1_800_000_000 * SECOND;

fn component(host: &str, component: &str, first_seen: i64) -> HostComponent {
    HostComponent {
        host: host.to_string(),
        component: component.to_string(),
        first_seen,
    }
}

fn unregistered(host: &str, first_seen: i64) -> UnregisteredHost {
    UnregisteredHost {
        host: host.to_string(),
        first_seen,
    }
}

#[test]
fn hosts_and_components_are_recorded_once() {
    let mut test = TestStore::new();
    let table = test.store().monitored_hosts_map();
    assert!(table.record_unregistered("a.b", T).unwrap());
    assert!(table.record_unregistered("a", T + 1).unwrap());
    assert!(!table.record_unregistered("a", T + 2).unwrap());
    // Two instances of one component have two keys.
    for (host, name) in [("a", "piglet-1"), ("a", "piglet-2"), ("a.b", "roxyd")] {
        assert!(table.record_component(host, name, T).unwrap());
        assert!(!table.record_component(host, name, T - 1).unwrap());
    }

    test.reopen();
    let table = test.store().monitored_hosts_map();
    assert_eq!(
        table.unregistered().unwrap(),
        [unregistered("a", T + 1), unregistered("a.b", T)]
    );
    let of_a = [component("a", "piglet-1", T), component("a", "piglet-2", T)];
    let of_b = [component("a.b", "roxyd", T)];
    assert_eq!(table.components(Some("a")).unwrap(), of_a);
    assert_eq!(table.components(Some("a.b")).unwrap(), of_b);
    assert_eq!(table.components(None).unwrap(), [&of_a[..], &of_b].concat());

    // Removed and recorded again.
    assert!(table.forget_unregistered("a").unwrap());
    assert!(!table.forget_unregistered("a").unwrap());
    assert_eq!(table.unregistered().unwrap(), [unregistered("a.b", T)]);
    assert!(table.record_unregistered("a", T + 9).unwrap());
    assert_eq!(table.unregistered().unwrap()[0], unregistered("a", T + 9));
    assert!(table.forget_component("a", "piglet-1").unwrap());
    assert!(!table.forget_component("a", "piglet-1").unwrap());
    assert_eq!(table.components(Some("a")).unwrap(), of_a[1..]);
    assert!(table.record_component("a", "piglet-1", T + 9).unwrap());
    let again = component("a", "piglet-1", T + 9);
    assert_eq!(table.components(Some("a")).unwrap()[0], again);
}

#[test]
fn one_of_two_concurrent_records_counts() {
    let test = TestStore::new();
    let store = test.store();
    for round in 0..20 {
        let host = &format!("h{round}");
        let record = |time| {
            Box::new(move || store.monitored_hosts_map().record_unregistered(host, time))
                as Box<dyn FnOnce() -> Result<bool> + Send>
        };
        let recorded = race([record(1), record(2)]).map(Result::unwrap);
        assert_ne!(recorded[0], recorded[1]);
        let hosts = store.monitored_hosts_map().unregistered().unwrap();
        let first_seen = if recorded[0] { 1 } else { 2 };
        assert!(hosts.contains(&unregistered(host, first_seen)));
    }
}

/// Gives `host` something in every table.
fn fill(store: &Store, host: &str) {
    let table = store.monitored_hosts_map();
    table.record_unregistered(host, T).unwrap();
    for name in ["piglet", "roxyd"] {
        table.record_component(host, name, T).unwrap();
    }
    let mut own = HostAlertThresholds::default();
    let level = (AlertKind::CpuUsage, AlertLevel::Warning);
    own.levels.insert(level, AlertThreshold::at(50.0));
    let thresholds = store.alert_thresholds_map();
    let revision = thresholds.host(host).unwrap().revision;
    thresholds.set_host(host, &own, revision).unwrap();
    let pause = AlertPause {
        start: T,
        end: T + 100,
        reason: "maintenance".to_string(),
    };
    let pauses = store.alert_pauses_map();
    let revision = pauses.get(host, T).unwrap().revision;
    pauses.set(host, &pause, revision).unwrap();
    let periods = store.excluded_periods_map();
    let cause = ExclusionCause::HostNotAnswering;
    periods.start(host, &cause, T).unwrap();
    let condition = AlertCondition::StorageLoss {
        sensor: AlertSensor {
            host: host.to_string(),
            sensor: "piglet".to_string(),
        },
        percent: AlertValue::new(2.0),
        channels: vec![AlertChannelLoss {
            channel: PacketChannel {
                input_port: "p".to_string(),
                channel_vlan: None,
            },
            lost_packets: 1,
            percent: 2.0,
        }],
    };
    let new = NewAlert {
        customer_id: None,
        level: AlertLevel::Critical,
        condition,
        thresholds: AlertThresholds::default(),
        last_value: T,
        opened: T,
    };
    store.alerts_map().open_alert(&new).unwrap();
}

/// Everything of `host` but its alerts and periods.
fn settings(store: &Store, host: &str) -> impl PartialEq + std::fmt::Debug + use<> {
    let table = store.monitored_hosts_map();
    let mut hosts = table.unregistered().unwrap();
    hosts.retain(|of| of.host == host);
    (
        hosts,
        table.components(Some(host)).unwrap(),
        store.alert_thresholds_map().host(host).unwrap(),
        store.alert_pauses_map().get(host, T + 1).unwrap(),
    )
}

#[test]
fn removing_a_host_leaves_nothing_of_it_and_all_of_the_others() {
    let test = TestStore::new();
    let store = test.store();
    for host in ["a", "a.b", "b"] {
        fill(store, host);
    }
    let others = ["a.b", "b"].map(|host| settings(store, host));
    let table = store.monitored_hosts_map();
    table.remove_host("a", T + 10).unwrap();

    let hosts = table.unregistered().unwrap();
    assert_eq!(hosts, [unregistered("a.b", T), unregistered("b", T)]);
    assert_eq!(table.components(Some("a")).unwrap(), Vec::new());
    let own = store.alert_thresholds_map().host("a").unwrap();
    assert!(own.value.is_empty());
    assert_ne!(own.revision, AlertSettingRevision::default());
    assert_eq!(store.alert_thresholds_map().hosts().unwrap().len(), 2);
    let pause = store.alert_pauses_map().get("a", T + 1).unwrap();
    assert_eq!(pause.value, None);
    assert_eq!(store.alert_pauses_map().list(T).unwrap().len(), 2);
    assert_eq!(["a.b", "b"].map(|host| settings(store, host)), others);

    // The alerts and periods stay, and that of the pause ends.
    let scope = crate::AlertScope::all();
    assert_eq!(store.alerts_map().open_alerts(&scope).unwrap().len(), 3);
    let periods = store.excluded_periods_map();
    let ends = |host| -> Vec<_> {
        let periods = periods.of_host(host, &(0..i64::MAX)).unwrap();
        periods.into_iter().map(|period| period.end).collect()
    };
    assert_eq!(ends("a"), [Some(T + 10), None]);
    assert_eq!(ends("a.b"), [Some(T + 100), None]);

    // A host without anything.
    table.remove_host("a", T + 20).unwrap();
    table.remove_host("unknown", T + 20).unwrap();
    assert_eq!(ends("a"), [Some(T + 10), None]);
    assert_eq!(ends("unknown"), Vec::new());
}

/// A pause that is set while the host is removed is ended by the removal.
#[test]
fn a_removal_that_is_overtaken_is_done_anew() {
    let test = TestStore::new();
    let store = test.store();
    hook::before_next_commit(|db| {
        let pause = AlertPause {
            start: T,
            end: T + 100,
            reason: "maintenance".to_string(),
        };
        let pauses = AlertPauseTable::open(db).unwrap();
        pauses
            .set("h", &pause, AlertSettingRevision::default())
            .unwrap();
    });
    store.monitored_hosts_map().remove_host("h", T + 5).unwrap();
    hook::assert_ran();
    assert_eq!(store.alert_pauses_map().get("h", T).unwrap().value, None);
    let periods = store.excluded_periods_map();
    let periods = periods.of_host("h", &(0..i64::MAX)).unwrap();
    assert_eq!(periods.len(), 1);
    assert_eq!(periods[0].end, Some(T + 5));
}
