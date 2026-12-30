use std::collections::{BTreeMap, HashSet};

use review_protocol::types::{PacketChannel, node::BackupData};

use super::{delete::Rule, *};
use crate::{
    Store,
    tables::{
        alert_test_store::{HOUR, SECOND, TestStore, one_succeeded, race},
        txn::hook,
    },
};

mod delete_tests;
mod format_tests;
mod read_tests;
mod write_tests;

/// A time that all tests are around.
const T: i64 = 1_800_000_000 * SECOND;

pub(super) fn sensor(host: &str, key: &str) -> AlertSensor {
    AlertSensor {
        host: host.to_string(),
        sensor: key.to_string(),
    }
}

fn port(host: &str, key: &str, name: &str) -> AlertPort {
    AlertPort {
        host: host.to_string(),
        sensor: key.to_string(),
        port: name.to_string(),
    }
}

fn cpu(host: &str) -> AlertCondition {
    AlertCondition::CpuUsage {
        host: host.to_string(),
        percent: AlertValue::new(80.5),
    }
}

fn disk(host: &str, mount_point: &str) -> AlertCondition {
    AlertCondition::DiskUsage {
        host: host.to_string(),
        mount_point: mount_point.to_string(),
        percent: AlertValue::new(1.0 / 3.0),
    }
}

fn watched_channel(customer_id: u32, channel_id: u32) -> AlertCondition {
    AlertCondition::NoTraffic {
        target: NoTrafficTarget::Channel {
            customer_id,
            channel_id,
            name: "line".to_string(),
        },
    }
}

fn incomplete(host: &str, data: BackupData, last_complete: Option<i64>) -> AlertCondition {
    AlertCondition::BackupDataIncomplete {
        host: host.to_string(),
        data,
        last_complete,
    }
}

fn loss(port: &str, channel_vlan: Option<u16>) -> AlertChannelLoss {
    AlertChannelLoss {
        channel: PacketChannel {
            input_port: port.to_string(),
            channel_vlan,
        },
        lost_packets: 7,
        percent: 1.5,
    }
}

fn storage_loss(host: &str, channels: Vec<AlertChannelLoss>) -> AlertCondition {
    AlertCondition::StorageLoss {
        sensor: sensor(host, "piglet"),
        percent: AlertValue::new(1.5),
        channels,
    }
}

/// Conditions of every kind, with each of its targets, causes and absent values. No
/// two have the same target.
#[allow(clippy::too_many_lines)] // Every kind, one after the other.
fn conditions() -> Vec<AlertCondition> {
    let absent = AlertValue {
        opening: None,
        worst: None,
    };
    let mut all = vec![
        cpu("h"),
        AlertCondition::MemoryUsage {
            host: "h".to_string(),
            percent: AlertValue {
                opening: Some(0.0),
                worst: Some(99.999_999_9),
            },
        },
        disk("h", "/"),
        AlertCondition::ReceiveErrors {
            port: port("h", "s", "p"),
            percent: AlertValue::new(0.01),
        },
        AlertCondition::CaptureLoss {
            port: port("h", "s", "p"),
            percent: AlertValue::new(0.1),
        },
        storage_loss(
            "h",
            vec![loss("p", Some(20)), loss("p", None), loss("p", Some(10))],
        ),
        storage_loss("without-channels", Vec::new()),
        AlertCondition::UnsentRecords {
            sensor: sensor("h", "s"),
            records: AlertValue::new(3),
            percent: AlertValue::new(1.25),
        },
        AlertCondition::UnsentRecords {
            sensor: sensor("none-created", "s"),
            records: AlertValue::new(0),
            percent: AlertValue::default(),
        },
        AlertCondition::LinkDown {
            port: port("h", "s", "p"),
        },
        AlertCondition::NoTraffic {
            target: NoTrafficTarget::Port(port("h", "s", "p")),
        },
        watched_channel(7, 11),
        AlertCondition::NoDataStoreConnection {
            sensor: sensor("h", "s"),
            data_store: Some("giganto".to_string()),
        },
        AlertCondition::NoDataStoreConnection {
            sensor: sensor("no-name", "s"),
            data_store: None,
        },
        AlertCondition::MetricsMissing {
            target: MetricsMissingTarget::Sensor(sensor("h", "s")),
        },
        AlertCondition::MetricsMissing {
            target: MetricsMissingTarget::Host {
                host: "h".to_string(),
            },
        },
        AlertCondition::Clock {
            host: "h".to_string(),
            offset_micros: AlertValue {
                opening: Some(-500_000),
                worst: Some(0),
            },
            cause: ClockCause::Offset,
        },
        AlertCondition::Clock {
            host: "unknown-offset".to_string(),
            offset_micros: absent,
            cause: ClockCause::NotSynchronized,
        },
        AlertCondition::BackupSetOverdue {
            last_completed: Some(T - 1),
        },
        AlertCondition::BackupDeltaOverdue {
            last_completed: None,
        },
        incomplete("h", BackupData::Evidence, Some(T - 2)),
        incomplete("h", BackupData::InvestigationAgent, None),
        incomplete("h2", BackupData::Evidence, None),
    ];
    for (host, cause) in [
        ("h", PacketRetentionCause::VolumeTooSmall),
        ("h2", PacketRetentionCause::DeletedEarly),
    ] {
        all.push(AlertCondition::PacketRetention {
            sensor: sensor(host, "s"),
            hours: AlertValue::new(100.5),
            cause,
            configured_hours: 168,
        });
    }
    for (name, cause) in [
        ("a", ComponentStopCause::NotConnected),
        ("b", ComponentStopCause::ConfigurationNotAccepted),
        ("c", ComponentStopCause::StoppedOrFailed),
        ("d", ComponentStopCause::NoAnswer),
        ("e", ComponentStopCause::ReconnectsRepeatedly),
    ] {
        all.push(AlertCondition::ComponentStopped {
            target: StoppedTarget::Component {
                host: "h".to_string(),
                component: name.to_string(),
                cause,
            },
        });
        all.push(AlertCondition::ComponentStopped {
            target: StoppedTarget::DataStore {
                host: "h".to_string(),
                data_store: name.to_string(),
                cause,
            },
        });
    }
    for (host, cause) in [
        ("h", HostStopCause::HostAgentStopped),
        ("h2", HostStopCause::HostAgentReconnectsRepeatedly),
        ("h3", HostStopCause::HostNotAnswering),
    ] {
        all.push(AlertCondition::ComponentStopped {
            target: StoppedTarget::Host {
                host: host.to_string(),
                cause,
            },
        });
    }
    all
}

/// Returns `thresholds`, or none if an alert of the kind can hold none.
fn thresholds_of(condition: &AlertCondition, thresholds: AlertThresholds) -> AlertThresholds {
    match condition {
        AlertCondition::BackupSetOverdue { .. }
        | AlertCondition::BackupDeltaOverdue { .. }
        | AlertCondition::BackupDataIncomplete { .. } => AlertThresholds::default(),
        _ => thresholds,
    }
}

fn new_alert(condition: AlertCondition) -> NewAlert {
    let customer_id = match condition {
        AlertCondition::NoTraffic {
            target: NoTrafficTarget::Channel { customer_id, .. },
        } => Some(customer_id),
        _ => None,
    };
    let thresholds = AlertThresholds {
        warning: Some(AlertThreshold::at(80.0)),
        critical: Some(AlertThreshold::switch(false)),
    };
    NewAlert {
        customer_id,
        level: AlertLevel::Warning,
        thresholds: thresholds_of(&condition, thresholds),
        condition,
        last_value: T - 1,
        opened: T,
    }
}

/// Opens an alert for the host `host`, which no other test alert has.
fn open_at(table: &AlertTable<'_>, host: &str, customer_id: Option<u32>, opened: i64) -> u64 {
    table
        .open_alert(&NewAlert {
            customer_id,
            opened,
            ..new_alert(cpu(host))
        })
        .unwrap()
}

fn level(level: AlertLevel) -> AlertChange {
    AlertChange {
        level: Some(level),
        ..AlertChange::default()
    }
}

fn numbers(alerts: &[Alert]) -> Vec<u64> {
    alerts.iter().map(|alert| alert.number).collect()
}

/// The number, kind and level of each event.
fn told(events: &[AlertEvent]) -> Vec<(u64, AlertEventKind, AlertLevel)> {
    events
        .iter()
        .map(|event| (event.alert, event.kind, event.level))
        .collect()
}

fn all_events(table: &AlertTable<'_>) -> Vec<AlertEvent> {
    table.events(0, usize::MAX).unwrap()
}
