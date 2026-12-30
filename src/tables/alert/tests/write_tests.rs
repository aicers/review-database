//! Opening, changing and closing alerts, and their events.

use AlertEventKind::{Closed, LevelChanged, Opened};
use AlertLevel::{Critical, Warning};

use super::*;

#[test]
fn an_alert_of_every_kind_reads_back_as_stored() {
    let mut test = TestStore::new();
    let mut expected = Vec::new();
    for (at, condition) in (0..).zip(conditions()) {
        let new = NewAlert {
            opened: T + at,
            thresholds: thresholds_of(
                &condition,
                AlertThresholds {
                    warning: None,
                    critical: Some(AlertThreshold::at(0.1 + 0.2)),
                },
            ),
            level: if at % 2 == 0 { Warning } else { Critical },
            ..new_alert(condition)
        };
        let number = test.store().alerts_map().open_alert(&new).unwrap();
        let alert = Alert {
            number,
            customer_id: new.customer_id,
            level: new.level,
            highest_level: new.level,
            condition: new.condition,
            thresholds: new.thresholds,
            last_value: new.last_value,
            opened: new.opened,
            closed: None,
        };
        expected.push(alert);
    }
    // One is closed, so that both states are read.
    let first = &mut expected[0];
    let closing = AlertClosing {
        time: T + 100,
        reason: AlertCloseReason::TargetGone,
    };
    let table = test.store().alerts_map();
    table
        .close(first.number, closing.time, closing.reason)
        .unwrap();
    first.closed = Some(closing);

    let assert_stored = |store: &Store| {
        let table = store.alerts_map();
        for alert in &expected {
            let (stored, events) = table.get(alert.number).unwrap().unwrap();
            assert_eq!(&stored, alert);
            assert_eq!(events[0].kind, Opened);
            assert_eq!(
                (events[0].time, events[0].level),
                (alert.opened, alert.level)
            );
            assert_eq!(events.len(), 1 + usize::from(alert.closed.is_some()));
        }
        let all = AlertFilter::new(AlertScope::all());
        let listed = table.list(&all, Direction::Forward, None, usize::MAX);
        assert_eq!(listed.unwrap(), expected);
        assert_eq!(
            table.open_alerts(&AlertScope::all()).unwrap(),
            expected[1..]
        );
    };
    assert_stored(test.store());
    test.reopen();
    assert_stored(test.store());

    test.back_up();
    let dump = test.dump();
    let table = test.store().alerts_map();
    table
        .close(expected[1].number, T, AlertCloseReason::Recovered)
        .unwrap();
    open_at(&table, "later", None, T);
    test.restore();
    assert_eq!(test.dump(), dump);
    assert_stored(test.store());
}

#[test]
fn a_target_has_one_open_alert_of_a_kind() {
    let test = TestStore::new();
    let table = test.store().alerts_map();
    for condition in conditions() {
        let number = table.open_alert(&new_alert(condition.clone())).unwrap();
        test.assert_refused(&AlertError::AlreadyOpen { number }, |store| {
            store.alerts_map().open_alert(&new_alert(condition.clone()))
        });
        table.close(number, T, AlertCloseReason::Recovered).unwrap();
        let next = table.open_alert(&new_alert(condition)).unwrap();
        assert_eq!(next, number + 1);
    }

    // What does not tell targets apart.
    let AlertError::AlreadyOpen { .. } =
        refusal(table.open_alert(&new_alert(AlertCondition::Clock {
            host: "h".to_string(),
            offset_micros: AlertValue::default(),
            cause: ClockCause::NotSynchronized,
        })))
    else {
        panic!("the cause does not make another target");
    };
    let AlertError::AlreadyOpen { .. } =
        refusal(table.open_alert(&new_alert(AlertCondition::NoTraffic {
            target: NoTrafficTarget::Channel {
                customer_id: 7,
                channel_id: 11,
                name: "renamed".to_string(),
            },
        })))
    else {
        panic!("the name does not make another target");
    };
    for condition in [
        AlertCondition::BackupSetOverdue {
            last_completed: None,
        },
        AlertCondition::BackupDeltaOverdue {
            last_completed: Some(T),
        },
        incomplete("h", BackupData::Evidence, Some(T)),
    ] {
        let AlertError::AlreadyOpen { .. } = refusal(table.open_alert(&new_alert(condition)))
        else {
            panic!("the time does not make another target");
        };
    }
}

fn refusal<V: std::fmt::Debug>(result: Result<V>) -> AlertError {
    result.unwrap_err().downcast::<AlertError>().unwrap()
}

#[test]
fn the_same_name_on_two_hosts_is_two_targets() {
    let test = TestStore::new();
    let table = test.store().alerts_map();
    let mut opened = Vec::new();
    for host in ["a", "a.b", "b"] {
        for condition in [
            disk(host, "/"),
            AlertCondition::LinkDown {
                port: port(host, "s", "p"),
            },
            AlertCondition::NoTraffic {
                target: NoTrafficTarget::Port(port(host, "s", "p")),
            },
            AlertCondition::ComponentStopped {
                target: StoppedTarget::DataStore {
                    host: host.to_string(),
                    data_store: "giganto".to_string(),
                    cause: ComponentStopCause::NoAnswer,
                },
            },
        ] {
            opened.push(table.open_alert(&new_alert(condition)).unwrap());
        }
    }
    let open = table.open_alerts(&AlertScope::all()).unwrap();
    assert_eq!(numbers(&open), opened);
}

#[test]
fn one_of_two_concurrent_openings_succeeds() {
    let test = TestStore::new();
    let store = test.store();
    for round in 0..20 {
        let host = format!("h{round}");
        let open = || {
            let host = host.clone();
            Box::new(move || store.alerts_map().open_alert(&new_alert(disk(&host, "/"))))
                as Box<dyn FnOnce() -> Result<u64> + Send>
        };
        let (number, refused): (_, AlertError) = one_succeeded(race([open(), open()]));
        assert_eq!(refused, AlertError::AlreadyOpen { number });
        let (_, events) = store.alerts_map().get(number).unwrap().unwrap();
        assert_eq!(told(&events), [(number, Opened, Warning)]);
    }
    assert_eq!(all_events(&store.alerts_map()).len(), 20);
}

#[test]
fn an_opening_that_is_overtaken_is_decided_anew() {
    let test = TestStore::new();
    let table = test.store().alerts_map();
    hook::before_next_commit(|db| {
        let other = AlertTable::open(db).unwrap();
        assert_eq!(other.open_alert(&new_alert(cpu("h"))).unwrap(), 1);
    });
    let refused = refusal(table.open_alert(&new_alert(cpu("h"))));
    hook::assert_ran();
    assert_eq!(refused, AlertError::AlreadyOpen { number: 1 });
    assert_eq!(all_events(&table).len(), 1);
}

#[test]
fn events_are_the_opening_level_changes_and_closing() {
    let test = TestStore::new();
    let table = test.store().alerts_map();
    let number = open_at(&table, "h", Some(1), T);
    table.change(number, T + 1, &level(Warning)).unwrap();
    table.change(number, T + 2, &level(Critical)).unwrap();
    table.change(number, T + 3, &level(Critical)).unwrap();
    table.change(number, T + 4, &level(Warning)).unwrap();
    let change = AlertChange {
        last_value: Some(T - 7),
        worst: Some(AlertWorst::Percent(99.25)),
        ..AlertChange::default()
    };
    table.change(number, T + 5, &change).unwrap();
    table
        .change(number, T + 6, &AlertChange::default())
        .unwrap();
    let (alert, _) = table.get(number).unwrap().unwrap();
    assert_eq!((alert.level, alert.highest_level), (Warning, Critical));
    assert_eq!(alert.last_value, T - 7);
    let AlertCondition::CpuUsage { percent, .. } = alert.condition else {
        panic!("the kind does not change");
    };
    assert_eq!((percent.opening, percent.worst), (Some(80.5), Some(99.25)));

    table.change(number, T + 7, &level(Critical)).unwrap();
    table
        .close(number, T + 8, AlertCloseReason::AlertsPaused)
        .unwrap();
    let (alert, events) = table.get(number).unwrap().unwrap();
    assert_eq!(alert.level, Critical);
    let expected = [
        (Opened, Warning, T),
        (LevelChanged, Critical, T + 2),
        (LevelChanged, Warning, T + 4),
        (LevelChanged, Critical, T + 7),
        (Closed(AlertCloseReason::AlertsPaused), Critical, T + 8),
    ]
    .into_iter()
    .zip(1..)
    .map(|((kind, level, time), event)| AlertEvent {
        number: event,
        alert: number,
        time,
        level,
        kind,
    })
    .collect::<Vec<_>>();
    assert_eq!(events, expected);
    assert_eq!(all_events(&table), expected);
}

#[allow(clippy::too_many_lines)] // Every kind that has them.
#[test]
fn causes_channels_and_absent_worst_values_can_be_set() {
    let test = TestStore::new();
    let table = test.store().alerts_map();
    let change = |number, change: AlertChange| {
        table.change(number, T + 1, &change).unwrap();
        table.get(number).unwrap().unwrap().0.condition
    };
    let with_cause = |cause| AlertChange {
        cause: Some(cause),
        ..AlertChange::default()
    };
    let with_worst = |worst| AlertChange {
        worst: Some(worst),
        ..AlertChange::default()
    };
    let open = |condition: &AlertCondition| {
        let number = table.open_alert(&new_alert(condition.clone())).unwrap();
        let stored = table.get(number).unwrap().unwrap().0.condition;
        assert_eq!(&stored, condition);
        number
    };

    let clock = |worst, cause| AlertCondition::Clock {
        host: "h".to_string(),
        offset_micros: AlertValue {
            opening: None,
            worst,
        },
        cause,
    };
    let number = open(&clock(None, ClockCause::NotSynchronized));
    assert_eq!(
        change(number, with_worst(AlertWorst::OffsetMicros(0))),
        clock(Some(0), ClockCause::NotSynchronized)
    );
    assert_eq!(
        change(number, with_cause(AlertCause::Clock(ClockCause::Offset))),
        clock(Some(0), ClockCause::Offset)
    );

    let unsent = |worst_records, worst_percent| AlertCondition::UnsentRecords {
        sensor: sensor("h", "s"),
        records: AlertValue {
            opening: Some(1),
            worst: worst_records,
        },
        percent: AlertValue {
            opening: None,
            worst: worst_percent,
        },
    };
    let number = open(&unsent(Some(1), None));
    let records = AlertWorst::UnsentRecords {
        records: Some(5),
        percent: None,
    };
    assert_eq!(change(number, with_worst(records)), unsent(Some(5), None));
    let percent = AlertWorst::UnsentRecords {
        records: None,
        percent: Some(0.5),
    };
    assert_eq!(
        change(number, with_worst(percent)),
        unsent(Some(5), Some(0.5))
    );

    let retention = |worst, cause| AlertCondition::PacketRetention {
        sensor: sensor("h", "s"),
        hours: AlertValue {
            opening: Some(30.0),
            worst: Some(worst),
        },
        cause,
        configured_hours: 168,
    };
    let number = open(&retention(30.0, PacketRetentionCause::VolumeTooSmall));
    let early = PacketRetentionCause::DeletedEarly;
    let both = AlertChange {
        worst: Some(AlertWorst::Hours(12.5)),
        ..with_cause(AlertCause::PacketRetention(early))
    };
    assert_eq!(change(number, both), retention(12.5, early));

    let component = |cause| AlertCondition::ComponentStopped {
        target: StoppedTarget::Component {
            host: "h".to_string(),
            component: "roxyd".to_string(),
            cause,
        },
    };
    let number = open(&component(ComponentStopCause::NotConnected));
    let no_answer = ComponentStopCause::NoAnswer;
    assert_eq!(
        change(number, with_cause(AlertCause::Component(no_answer))),
        component(no_answer)
    );
    let host = |cause| AlertCondition::ComponentStopped {
        target: StoppedTarget::Host {
            host: "h".to_string(),
            cause,
        },
    };
    let number = open(&host(HostStopCause::HostAgentStopped));
    let not_answering = HostStopCause::HostNotAnswering;
    assert_eq!(
        change(number, with_cause(AlertCause::Host(not_answering))),
        host(not_answering)
    );

    let number = open(&storage_loss("h", vec![loss("p", Some(1))]));
    let channels: Vec<_> = (0..10).rev().map(|vlan| loss("p", Some(vlan))).collect();
    let changed = AlertChange {
        channels: Some(channels.clone()),
        ..AlertChange::default()
    };
    assert_eq!(change(number, changed), storage_loss("h", channels));

    let opened = table.open_alerts(&AlertScope::all()).unwrap().len();
    assert_eq!(all_events(&table).len(), opened);
}

#[test]
fn what_an_alert_cannot_hold_is_refused() {
    let test = TestStore::new();
    let table = test.store().alerts_map();
    let number = open_at(&table, "h", None, T);
    let kind = AlertKind::CpuUsage;
    for change in [
        AlertChange {
            worst: Some(AlertWorst::Hours(1.0)),
            ..level(Critical)
        },
        AlertChange {
            cause: Some(AlertCause::Clock(ClockCause::Offset)),
            ..level(Critical)
        },
        AlertChange {
            channels: Some(Vec::new()),
            ..level(Critical)
        },
    ] {
        test.assert_refused(&AlertError::NotOfKind { number, kind }, |store| {
            store.alerts_map().change(number, T, &change)
        });
    }
    for value in [f64::NAN, f64::INFINITY] {
        let change = AlertChange {
            worst: Some(AlertWorst::Percent(value)),
            ..level(Critical)
        };
        test.assert_refused(&AlertError::NotFinite, |store| {
            store.alerts_map().change(number, T, &change)
        });
        let condition = AlertCondition::MemoryUsage {
            host: "h".to_string(),
            percent: AlertValue::new(value),
        };
        test.assert_refused(&AlertError::NotFinite, |store| {
            store.alerts_map().open_alert(&new_alert(condition))
        });
        let mut new = new_alert(cpu("other"));
        new.thresholds.critical = Some(AlertThreshold::at(value));
        test.assert_refused(&AlertError::NotFinite, |store| {
            store.alerts_map().open_alert(&new)
        });
    }

    let channels = vec![loss("p", None); MAX_ALERT_CHANNELS + 1];
    let too_many = AlertError::TooManyChannels { count: 11 };
    test.assert_refused(&too_many, |store| {
        let condition = storage_loss("h", channels.clone());
        store.alerts_map().open_alert(&new_alert(condition))
    });
    let number = table
        .open_alert(&new_alert(storage_loss("h", channels[1..].to_vec())))
        .unwrap();
    test.assert_refused(&too_many, |store| {
        let change = AlertChange {
            channels: Some(channels),
            ..AlertChange::default()
        };
        store.alerts_map().change(number, T, &change)
    });

    for customer_id in [None, Some(2)] {
        let new = NewAlert {
            customer_id,
            ..new_alert(watched_channel(1, 1))
        };
        test.assert_refused(&AlertError::OtherCustomer { customer_id: 1 }, |store| {
            store.alerts_map().open_alert(&new)
        });
    }
}

/// Alerts about the backups have no worst value, no cause and no thresholds.
#[test]
fn an_alert_about_the_backups_holds_a_level_and_a_time() {
    let test = TestStore::new();
    let table = test.store().alerts_map();
    for condition in [
        AlertCondition::BackupSetOverdue {
            last_completed: Some(T),
        },
        AlertCondition::BackupDeltaOverdue {
            last_completed: None,
        },
        incomplete("h", BackupData::Evidence, Some(T)),
    ] {
        let kind = condition.kind();
        for (warning, critical) in [
            (Some(AlertThreshold::switch(true)), None),
            (None, Some(AlertThreshold::at(1.0))),
        ] {
            let new = NewAlert {
                thresholds: AlertThresholds { warning, critical },
                ..new_alert(condition.clone())
            };
            test.assert_refused(&AlertError::ThresholdsNotOfKind { kind }, |store| {
                store.alerts_map().open_alert(&new)
            });
        }

        let number = table.open_alert(&new_alert(condition.clone())).unwrap();
        for change in [
            AlertChange {
                worst: Some(AlertWorst::Percent(1.0)),
                ..level(Critical)
            },
            AlertChange {
                cause: Some(AlertCause::Clock(ClockCause::Offset)),
                ..level(Critical)
            },
        ] {
            test.assert_refused(&AlertError::NotOfKind { number, kind }, |store| {
                store.alerts_map().change(number, T, &change)
            });
        }
        table.change(number, T + 1, &level(Critical)).unwrap();
        let (alert, _) = table.get(number).unwrap().unwrap();
        assert_eq!((alert.level, alert.condition), (Critical, condition));
    }
}

#[test]
fn an_alert_that_is_closed_or_gone_is_not_changed() {
    let test = TestStore::new();
    let table = test.store().alerts_map();
    let closed = open_at(&table, "closed", None, T);
    let aged = open_at(&table, "aged", None, T);
    let of_customer = open_at(&table, "of-customer", Some(1), T);
    for (number, time) in [(closed, T + 2), (aged, T + 1)] {
        table
            .close(number, time, AlertCloseReason::Recovered)
            .unwrap();
    }
    assert!(table.retention_step(T + 2).unwrap());
    assert!(table.customer_deletion_step(1).unwrap());

    let expected = [
        (closed, AlertError::Closed { number: closed }),
        (aged, AlertError::Gone { number: aged }),
        (
            of_customer,
            AlertError::Gone {
                number: of_customer,
            },
        ),
        (99, AlertError::Gone { number: 99 }),
    ];
    for (number, error) in expected {
        test.assert_refused(&error, |store| {
            store.alerts_map().change(number, T, &level(Critical))
        });
        test.assert_refused(&error, |store| {
            let reason = AlertCloseReason::Recovered;
            store.alerts_map().close(number, T, reason)
        });
    }
}

/// An alert that is deleted between the reading and the commit of a change is not
/// brought back, and neither is one that is closed changed.
#[test]
fn a_change_that_is_overtaken_is_decided_anew() {
    let test = TestStore::new();
    let table = test.store().alerts_map();
    let number = open_at(&table, "h", Some(1), T);
    hook::before_next_commit(|db| {
        let other = AlertTable::open(db).unwrap();
        assert!(other.customer_deletion_step(1).unwrap());
    });
    let refused = refusal(table.change(number, T, &level(Critical)));
    hook::assert_ran();
    assert_eq!(refused, AlertError::Gone { number });
    assert_eq!(all_events(&table), Vec::new());

    let number = open_at(&table, "h", Some(1), T);
    hook::before_next_commit(move |db| {
        let other = AlertTable::open(db).unwrap();
        other.close(number, T, AlertCloseReason::Recovered).unwrap();
    });
    let refused = refusal(table.change(number, T, &level(Critical)));
    hook::assert_ran();
    assert_eq!(refused, AlertError::Closed { number });
    let expected = [
        (number, Opened, Warning),
        (number, Closed(AlertCloseReason::Recovered), Warning),
    ];
    assert_eq!(told(&all_events(&table)), expected);
}

#[test]
fn numbers_are_not_assigned_again() {
    let mut test = TestStore::new();
    let table = test.store().alerts_map();
    assert_eq!(open_at(&table, "a", Some(1), T), 1);
    assert_eq!(open_at(&table, "b", Some(1), T), 2);
    assert!(table.customer_deletion_step(1).unwrap());
    assert_eq!(all_events(&table), Vec::new());
    assert_eq!(open_at(&table, "a", Some(1), T), 3);
    assert!(table.customer_deletion_step(1).unwrap());

    test.reopen();
    let table = test.store().alerts_map();
    assert_eq!(open_at(&table, "a", None, T), 4);
    let events = all_events(&table);
    assert_eq!(events.len(), 1);
    assert_eq!((events[0].number, events[0].alert), (4, 4));

    // A backup brings back the last numbers, as the documentation says.
    test.back_up();
    assert_eq!(open_at(&test.store().alerts_map(), "b", None, T), 5);
    test.restore();
    assert_eq!(open_at(&test.store().alerts_map(), "c", None, T), 5);
}

/// A reader that asks for the events after the last number it saw, while others
/// write, gets each exactly once and in order.
#[test]
fn a_reader_that_follows_gets_every_event_once() {
    const WRITERS: usize = 4;
    const ALERTS: usize = 40;

    let test = TestStore::new();
    let store = test.store();
    let expected = WRITERS * ALERTS * 3;
    let seen = std::thread::scope(|scope| {
        let writers: Vec<_> = (0..WRITERS)
            .map(|writer| {
                scope.spawn(move || {
                    let table = store.alerts_map();
                    for alert in 0..ALERTS {
                        let number = open_at(&table, &format!("{writer}-{alert}"), None, T);
                        table.change(number, T, &level(Critical)).unwrap();
                        table.close(number, T, AlertCloseReason::Recovered).unwrap();
                    }
                })
            })
            .collect();
        let table = store.alerts_map();
        let mut seen: Vec<AlertEvent> = Vec::new();
        loop {
            // All that is written by now is read in the round that follows.
            let is_over = writers
                .iter()
                .all(std::thread::ScopedJoinHandle::is_finished);
            loop {
                let last = seen.last().map_or(0, |event| event.number);
                let events = table.events(last, 7).unwrap();
                if events.is_empty() {
                    break;
                }
                seen.extend(events);
            }
            if is_over {
                break seen;
            }
        }
    });
    let read: Vec<_> = seen.iter().map(|event| event.number).collect();
    assert_eq!(read, (1..=expected as u64).collect::<Vec<_>>());
    let mut of_alerts: BTreeMap<u64, Vec<AlertEventKind>> = BTreeMap::new();
    for event in &seen {
        of_alerts.entry(event.alert).or_default().push(event.kind);
    }
    assert_eq!(of_alerts.len(), WRITERS * ALERTS);
    let kinds = [Opened, LevelChanged, Closed(AlertCloseReason::Recovered)];
    assert!(of_alerts.values().all(|of| of == &kinds));
}

#[test]
fn an_alert_outlives_its_watched_channel() {
    let test = TestStore::new();
    let channels = test.store().channels_map();
    let fields = crate::ChannelFields {
        name: "line".to_string(),
        segment: crate::ChannelSegment::Unspecified,
        members: Vec::new(),
        store_all: None,
    };
    let id = channels.add(7, &fields).unwrap();
    let revision = channels.watched(7).unwrap().revision;
    channels.set_watched(7, id, true, revision).unwrap();
    let table = test.store().alerts_map();
    let condition = watched_channel(7, id);
    let number = table.open_alert(&new_alert(condition.clone())).unwrap();

    channels.remove(7, id).unwrap();
    let open = table.open_alerts(&AlertScope::of([7])).unwrap();
    assert_eq!(numbers(&open), [number]);
    assert_eq!(open[0].condition, condition);
    assert_eq!(open[0].condition.host(), None);
    table
        .close(number, T + 1, AlertCloseReason::TargetGone)
        .unwrap();
    let closed = table.closed_alerts(&AlertScope::of([7]), T, 5).unwrap();
    assert_eq!(closed[0].condition, condition);
}
