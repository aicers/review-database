//! The stored form of the alerts, compared with bytes written by hand. A change that
//! makes stored alerts unreadable, such as a new kind that is not the last, fails
//! here.

use AlertLevel::{Critical, Warning};

use super::*;

fn text(value: &str) -> Vec<u8> {
    let len = u8::try_from(value.len()).unwrap();
    [&[len], value.as_bytes()].concat()
}

fn some(value: &[u8]) -> Vec<u8> {
    [&[1], value].concat()
}

fn fraction(value: f64) -> Vec<u8> {
    some(&value.to_le_bytes())
}

/// The stored bytes and the target in the key of each kind and target.
#[allow(clippy::too_many_lines)] // Every kind, one after the other.
fn stored() -> Vec<(AlertCondition, Vec<u8>, &'static [u8])> {
    let h = text("h");
    let port_bytes = [text("h"), text("s"), text("p")].concat();
    let sensor_bytes = [text("h"), text("s")].concat();
    let value = AlertValue {
        opening: Some(1.5),
        worst: None,
    };
    let value_bytes = [fraction(1.5), vec![0]].concat();
    let host = || "h".to_string();
    vec![
        (
            AlertCondition::CpuUsage {
                host: host(),
                percent: value,
            },
            [&[0], &h[..], &value_bytes].concat(),
            b"\x00h\0\0",
        ),
        (
            AlertCondition::MemoryUsage {
                host: host(),
                percent: value,
            },
            [&[1], &h[..], &value_bytes].concat(),
            b"\x01h\0\0",
        ),
        (
            AlertCondition::DiskUsage {
                host: host(),
                mount_point: "/".to_string(),
                percent: value,
            },
            [&[2], &h[..], &text("/"), &value_bytes].concat(),
            b"\x02h\0\0/\0\0",
        ),
        (
            AlertCondition::ReceiveErrors {
                port: port("h", "s", "p"),
                percent: value,
            },
            [&[3], &port_bytes[..], &value_bytes].concat(),
            b"\x03h\0\0s\0\0p\0\0",
        ),
        (
            AlertCondition::CaptureLoss {
                port: port("h", "s", "p"),
                percent: value,
            },
            [&[4], &port_bytes[..], &value_bytes].concat(),
            b"\x04h\0\0s\0\0p\0\0",
        ),
        (
            AlertCondition::StorageLoss {
                sensor: sensor("h", "s"),
                percent: value,
                channels: vec![loss("p", Some(20)), loss("p", None)],
            },
            [
                &[5],
                &sensor_bytes[..],
                &value_bytes,
                &[2],
                &text("p"),
                &[1, 20, 7],
                &1.5_f64.to_le_bytes(),
                &text("p"),
                &[0, 7],
                &1.5_f64.to_le_bytes(),
            ]
            .concat(),
            b"\x05h\0\0s\0\0",
        ),
        (
            AlertCondition::UnsentRecords {
                sensor: sensor("h", "s"),
                records: AlertValue::new(9),
                percent: value,
            },
            [&[6], &sensor_bytes[..], &[1, 9, 1, 9], &value_bytes].concat(),
            b"\x06h\0\0s\0\0",
        ),
        (
            AlertCondition::PacketRetention {
                sensor: sensor("h", "s"),
                hours: value,
                cause: PacketRetentionCause::DeletedEarly,
                configured_hours: 168,
            },
            [&[7], &sensor_bytes[..], &value_bytes, &[1, 168]].concat(),
            b"\x07h\0\0s\0\0",
        ),
        (
            AlertCondition::LinkDown {
                port: port("h", "s", "p"),
            },
            [&[8], &port_bytes[..]].concat(),
            b"\x08h\0\0s\0\0p\0\0",
        ),
        (
            AlertCondition::NoTraffic {
                target: NoTrafficTarget::Port(port("h", "s", "p")),
            },
            [&[9, 0], &port_bytes[..]].concat(),
            b"\x09\x00h\0\0s\0\0p\0\0",
        ),
        (
            watched_channel(7, 11),
            [&[9, 1, 7, 11], &text("line")[..]].concat(),
            b"\x09\x01\0\0\0\x07\0\0\0\x0b",
        ),
        (
            AlertCondition::ComponentStopped {
                target: StoppedTarget::Component {
                    host: host(),
                    component: "c".to_string(),
                    cause: ComponentStopCause::NotConnected,
                },
            },
            [&[10, 0], &h[..], &text("c"), &[0]].concat(),
            b"\x0a\x00h\0\0c\0\0",
        ),
        (
            AlertCondition::ComponentStopped {
                target: StoppedTarget::DataStore {
                    host: host(),
                    data_store: "c".to_string(),
                    cause: ComponentStopCause::ReconnectsRepeatedly,
                },
            },
            [&[10, 1], &h[..], &text("c"), &[4]].concat(),
            b"\x0a\x01h\0\0c\0\0",
        ),
        (
            AlertCondition::ComponentStopped {
                target: StoppedTarget::Host {
                    host: host(),
                    cause: HostStopCause::HostNotAnswering,
                },
            },
            [&[10, 2], &h[..], &[2]].concat(),
            b"\x0a\x02h\0\0",
        ),
        (
            AlertCondition::NoDataStoreConnection {
                sensor: sensor("h", "s"),
                data_store: Some("g".to_string()),
            },
            [&[11], &sensor_bytes[..], &some(&text("g"))].concat(),
            b"\x0bh\0\0s\0\0",
        ),
        (
            AlertCondition::MetricsMissing {
                target: MetricsMissingTarget::Sensor(sensor("h", "s")),
            },
            [&[12, 0], &sensor_bytes[..]].concat(),
            b"\x0c\x00h\0\0s\0\0",
        ),
        (
            AlertCondition::MetricsMissing {
                target: MetricsMissingTarget::Host { host: host() },
            },
            [&[12, 1], &h[..]].concat(),
            b"\x0c\x01h\0\0",
        ),
        (
            AlertCondition::Clock {
                host: host(),
                offset_micros: AlertValue {
                    opening: None,
                    worst: Some(-3),
                },
                cause: ClockCause::Offset,
            },
            // A signed number is stored with its sign in the lowest bit.
            [&[13], &h[..], &[0, 1, 5, 1]].concat(),
            b"\x0dh\0\0",
        ),
        (
            AlertCondition::BackupSetOverdue {
                last_completed: Some(3),
            },
            vec![14, 1, 6],
            b"\x0e",
        ),
        (
            AlertCondition::BackupDeltaOverdue {
                last_completed: None,
            },
            vec![15, 0],
            b"\x0f",
        ),
        (
            incomplete("h", BackupData::Evidence, Some(3)),
            [&[16], &h[..], &[0, 1, 6]].concat(),
            b"\x10h\0\0\x00",
        ),
        (
            incomplete("h", BackupData::InvestigationAgent, None),
            [&[16], &h[..], &[1, 0]].concat(),
            b"\x10h\0\0\x01",
        ),
    ]
}

/// Every kind is compared: its number in a key is its place in the enum.
#[test]
fn an_alert_of_each_kind_is_stored_as_before() {
    let stored = stored();
    let kinds: BTreeSet<_> = stored.iter().map(|(of, ..)| of.kind()).collect();
    assert_eq!(
        kinds.iter().map(|kind| kind.number()).collect::<Vec<_>>(),
        (0..17).collect::<Vec<_>>()
    );

    for (condition, bytes, target) in stored {
        let alert = Alert {
            number: 1,
            customer_id: Some(2),
            level: Warning,
            highest_level: Critical,
            condition,
            thresholds: AlertThresholds {
                warning: Some(AlertThreshold::at(0.5)),
                critical: Some(AlertThreshold::switch(false)),
            },
            last_value: 3,
            opened: 4,
            closed: Some(AlertClosing {
                time: 5,
                reason: AlertCloseReason::LargerCause,
            }),
        };
        let expected = [
            &[1, 1, 2, 0, 1],
            &bytes[..],
            // The thresholds.
            &[1, 1],
            &fraction(0.5),
            &[1, 0, 0],
            // The times and the reason.
            &[6, 8, 1, 10, 5],
        ]
        .concat();
        assert_eq!(
            crate::tables::serialize(&alert).unwrap(),
            expected,
            "{alert:?}"
        );
        assert_eq!(decode_alert(1, &expected).unwrap(), alert);

        assert_eq!(open_key(&alert.condition), [&[OPEN], target].concat());
    }
}

#[test]
fn causes_reasons_and_events_are_stored_as_before() {
    fn bytes(value: &impl serde::Serialize) -> Vec<u8> {
        crate::tables::serialize(value).unwrap()
    }

    let kinds = stored().into_iter().map(|(of, ..)| of.kind());
    for kind in kinds {
        assert_eq!(bytes(&kind), [kind.number()]);
    }
    for (number, cause) in (0..).zip([
        ComponentStopCause::NotConnected,
        ComponentStopCause::ConfigurationNotAccepted,
        ComponentStopCause::StoppedOrFailed,
        ComponentStopCause::NoAnswer,
        ComponentStopCause::ReconnectsRepeatedly,
    ]) {
        assert_eq!(bytes(&cause), [number]);
    }
    for (number, cause) in (0..).zip([
        HostStopCause::HostAgentStopped,
        HostStopCause::HostAgentReconnectsRepeatedly,
        HostStopCause::HostNotAnswering,
    ]) {
        assert_eq!(bytes(&cause), [number]);
    }
    assert_eq!(bytes(&PacketRetentionCause::VolumeTooSmall), [0]);
    assert_eq!(bytes(&ClockCause::NotSynchronized), [0]);
    for (number, reason) in (0..).zip([
        AlertCloseReason::Recovered,
        AlertCloseReason::AlertsPaused,
        AlertCloseReason::ThresholdsChanged,
        AlertCloseReason::TargetGone,
        AlertCloseReason::CustomerChanged,
        AlertCloseReason::LargerCause,
    ]) {
        assert_eq!(bytes(&reason), [number]);
        let event = AlertEvent {
            number: 1,
            alert: 2,
            time: 3,
            level: Critical,
            kind: AlertEventKind::Closed(reason),
        };
        assert_eq!(bytes(&event), [1, 2, 6, 1, 2, number]);
    }
    assert_eq!(bytes(&AlertEventKind::Opened), [0]);
    assert_eq!(bytes(&AlertEventKind::LevelChanged), [1]);
}
