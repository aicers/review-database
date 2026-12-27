//! Tests of storing: round trips, repeats and end times.

use std::sync::Barrier;

use super::*;

/// Four ports of 129 channels each.
fn large(end: i64) -> SensorMetrics {
    let names = ["0000:3b:00.0", "0000:3b:00.1", "0000:5e:00.0", "enp4s0f1"];
    let channels: Vec<_> = names
        .into_iter()
        .flat_map(|name| {
            (1..=128)
                .chain([4095])
                .map(move |vlan| channel(name, Some(vlan)))
        })
        .collect();
    let mut metrics = metrics(7, end);
    metrics.ports = names.map(port).into();
    metrics.channels = channels.iter().cloned().map(channel_metrics).collect();
    metrics.storage.as_mut().unwrap().channels = (0..)
        .zip(channels)
        .map(|(bytes, channel)| ChannelStorage { channel, bytes })
        .collect();
    metrics
}

/// Metrics whose optional values are all absent, with or without `storage`.
fn unread(end: i64, with_storage: bool) -> SensorMetrics {
    let mut metrics = metrics(7, end);
    metrics.ports = vec![PortMetrics {
        link: LinkState::Unknown,
        link_down: None,
        link_changes: None,
        rx_packets: None,
        rx_bytes: None,
        ierrors: None,
        imissed: None,
        rx_nombuf: None,
        ..port("p")
    }];
    metrics.records.pending_memory_percent = None;
    metrics.records.giganto_name = None;
    metrics.storage = metrics
        .storage
        .filter(|_| with_storage)
        .map(|storage| StorageMetrics {
            device: None,
            total_bytes: None,
            used_bytes: None,
            packet_bytes: None,
            expired_file_bytes: None,
            held_bytes: None,
            first_stored: None,
            oldest_packet: None,
            last_early_deletion: None,
            channels: Vec::new(),
            unknown_channel_bytes: None,
            ..storage
        });
    metrics
}

/// Stores rows of every kind and returns what each source must read back.
#[allow(clippy::too_many_lines)] // Every value of every row.
fn store_every_kind(table: &MetricsTable<'_>) -> Vec<(MetricSource, Vec<MetricMinute>)> {
    let mut expected = Vec::new();
    let messages: Vec<SensorMetrics> = vec![
        metrics(7, BASE + MINUTE),
        large(BASE + 2 * MINUTE),
        unread(BASE + 3 * MINUTE, true),
        unread(BASE + 4 * MINUTE, false),
    ];
    let mut rows = Vec::new();
    for metrics in messages {
        // The caller corrects a clock that is a second slow.
        let end = metrics.end + 1_000_000_000;
        let row = SensorMinute {
            received: end + 1,
            metrics,
        };
        assert_eq!(
            table.store_sensor_minute("h", "piglet", end, &row).unwrap(),
            MetricStoreOutcome::Stored { end }
        );
        rows.push(MetricMinute {
            end,
            values: MetricMinuteValues::Sensor(Box::new(row)),
        });
    }
    expected.push((sensor("h", "piglet"), rows));

    let full = host_minute(Some(A));
    let none = HostMinute::default();
    // Each value alone present, and 0, `false` and an empty list.
    let values = [
        full.clone(),
        none.clone(),
        HostMinute {
            customer_id: None,
            ..full.clone()
        },
        HostMinute {
            customer_id: Some(0),
            ..none.clone()
        },
        HostMinute {
            cpu_usage: Some(0.0),
            ..none.clone()
        },
        HostMinute {
            total_memory: Some(0),
            ..none.clone()
        },
        HostMinute {
            used_memory: Some(0),
            ..none.clone()
        },
        HostMinute {
            filesystems: Some(Vec::new()),
            ..none.clone()
        },
        HostMinute {
            filesystems: Some(vec![FilesystemUsage {
                path: "/data".to_string(),
                device: None,
                total_bytes: None,
                used_bytes: None,
            }]),
            ..none.clone()
        },
        HostMinute {
            clock_synchronized: Some(false),
            ..none.clone()
        },
        HostMinute {
            clock_offset_micros: Some(0),
            ..none
        },
    ];
    let mut polled = Vec::new();
    let mut rows = Vec::new();
    for (minute, values) in (0..).zip(values) {
        let end = BASE + minute * MINUTE;
        polled.push(PolledMinute::Host {
            host: "h".to_string(),
            end,
            values: values.clone(),
        });
        rows.push(MetricMinute {
            end,
            values: MetricMinuteValues::Host(values),
        });
    }
    expected.push((host("h"), rows));
    let mut rows = Vec::new();
    for (minute, (customer_id, answered)) in
        (0..).zip([(None, false), (Some(A), true), (Some(0), false)])
    {
        let end = BASE + minute * MINUTE;
        let values = DataStoreMinute {
            customer_id,
            answered,
        };
        polled.push(PolledMinute::DataStore {
            host: "h".to_string(),
            key: "giganto".to_string(),
            end,
            values,
        });
        rows.push(MetricMinute {
            end,
            values: MetricMinuteValues::DataStore(values),
        });
    }
    expected.push((data_store("h", "giganto"), rows));
    let outcomes = table.store_polled_minutes(&polled).unwrap();
    assert_eq!(outcomes.len(), polled.len());
    assert!(
        outcomes
            .iter()
            .all(|outcome| *outcome != MetricStoreOutcome::Repeat)
    );
    expected
}

fn assert_reads(table: &MetricsTable<'_>, expected: &[(MetricSource, Vec<MetricMinute>)]) {
    for (source, rows) in expected {
        let read = table
            .minutes(source, i64::MIN, i64::MAX, Direction::Forward, None)
            .unwrap();
        assert_eq!(&read, rows, "{source:?}");
    }
}

#[test]
fn rows_read_back_as_stored_also_after_reopening_and_a_restore() {
    let mut f = Fixture::new();
    let expected = store_every_kind(&f.table());
    // One-hour rows with every optional value present, and with none.
    let hours: Vec<_> = expected
        .iter()
        .map(|(source, _)| {
            let [full, empty] = format_tests::hour_values(source);
            (source.clone(), full, empty)
        })
        .collect();
    let first = BASE + HOUR;
    for (source, full, empty) in &hours {
        put_minute(&f.table(), source, BASE + 2 * HOUR, None);
        for (end, row) in [(first, full), (BASE + 2 * HOUR, empty)] {
            let reading = read(&f.table(), source, end);
            f.table().settle_hour(&reading, Some(row)).unwrap();
        }
    }
    let check = |f: &Fixture| {
        for (source, rows) in &expected {
            let read = f
                .table()
                .minutes(source, i64::MIN, first, Direction::Forward, None)
                .unwrap();
            assert_eq!(&read, rows, "{source:?}");
        }
        for (source, full, empty) in &hours {
            let read = f
                .table()
                .hours(source, i64::MIN, i64::MAX, Direction::Forward, None)
                .unwrap();
            let expected =
                [(first, full), (BASE + 2 * HOUR, empty)].map(|(end, values)| MetricHour {
                    end,
                    values: values.clone(),
                });
            assert_eq!(read, expected, "{source:?}");
        }
    };
    check(&f);
    f.reopen();
    check(&f);

    let before = f.dump();
    f.store_mut().backup(true, 1).unwrap();
    let source = sensor("h", "piglet");
    put_minute(&f.table(), &source, BASE + 3 * HOUR, None);
    let mut run = MetricRetentionRun::new(i64::MAX, i64::MAX);
    while !f.table().retention_step(&mut run).unwrap() {}
    assert_eq!(f.table().minute_sources(None).unwrap(), []);
    f.store_mut().restore_from_latest_backup().unwrap();
    check(&f);
    // What tells repeats, the row stored last and the marks are back too.
    assert_eq!(f.dump(), before);
    assert_eq!(
        try_put(&f.table(), &source, BASE + 2 * HOUR, None),
        MetricStoreOutcome::Repeat
    );
}

#[test]
fn a_message_sent_again_is_a_repeat_and_changes_nothing() {
    let mut f = Fixture::new();
    let first = sensor_minute(7, BASE);
    f.table()
        .store_sensor_minute("h", "a", BASE, &first)
        .unwrap();
    let before = f.dump();

    let mut again = first.clone();
    again.received += 1;
    again.metrics.age += Duration::from_secs(60);
    let mut other = again.clone();
    other.metrics.ports.clear();
    let assert_repeats = |f: &Fixture| {
        for (row, end) in [
            (&first, BASE),
            (&first, BASE + 1),
            (&again, BASE),
            (&again, BASE - 5 * HOUR),
            (&other, BASE + HOUR),
        ] {
            let outcome = f.table().store_sensor_minute("h", "a", end, row).unwrap();
            assert_eq!(outcome, MetricStoreOutcome::Repeat);
            assert_eq!(f.dump(), before);
        }
    };
    assert_repeats(&f);
    f.reopen();
    assert_repeats(&f);

    // The same message of another sensor, of the host or not, is none.
    for (host, key) in [("h", "b"), ("i", "a")] {
        assert_eq!(
            f.table()
                .store_sensor_minute(host, key, BASE, &first)
                .unwrap(),
            MetricStoreOutcome::Stored { end: BASE }
        );
    }
    // Nor is one of another start of the process, or with another end.
    for row in [sensor_minute(8, BASE), sensor_minute(7, BASE + 1)] {
        let outcome = f.table().store_sensor_minute("h", "a", BASE, &row).unwrap();
        assert_ne!(outcome, MetricStoreOutcome::Repeat);
    }
}

#[test]
fn a_message_whose_row_was_deleted_is_stored_again() {
    let f = Fixture::new();
    let table = f.table();
    let source = sensor("h", "a");
    put_minute(&table, &source, BASE, None);
    put_minute(&table, &source, BASE + MINUTE, None);
    let mut run = MetricRetentionRun::new(BASE + 1, BASE);
    while !table.retention_step(&mut run).unwrap() {}
    assert_eq!(
        try_put(&table, &source, BASE + MINUTE, None),
        MetricStoreOutcome::Repeat
    );
    put_minute(&table, &source, BASE, None);
    assert_eq!(ends(&table, &source), [BASE, BASE + MINUTE]);
}

#[test]
fn of_the_same_message_from_two_threads_one_is_stored() {
    let f = Fixture::new();
    let table = &f.table();
    for round in 0..50 {
        let end = BASE + round * MINUTE;
        let barrier = &Barrier::new(2);
        let outcomes: Vec<_> = std::thread::scope(|scope| {
            let threads = [0, 1].map(|n| {
                scope.spawn(move || {
                    barrier.wait();
                    table
                        .store_sensor_minute("h", "a", end + n, &sensor_minute(7, end))
                        .unwrap()
                })
            });
            threads.map(|thread| thread.join().unwrap()).into()
        });
        let repeats = outcomes
            .iter()
            .filter(|outcome| **outcome == MetricStoreOutcome::Repeat)
            .count();
        assert_eq!(repeats, 1, "{outcomes:?}");
    }
    assert_eq!(ends(table, &sensor("h", "a")).len(), 50);
}

/// The same with the other message committed at the worst moment.
#[test]
fn a_message_stored_just_before_the_commit_makes_the_other_a_repeat() {
    let f = Fixture::new();
    let table = f.table();
    before_next_commit(|table| {
        put_minute(table, &sensor("h", "a"), BASE, None);
    });
    let outcome = table
        .store_sensor_minute("h", "a", BASE + 5, &sensor_minute(7, BASE))
        .unwrap();
    assert_hook_ran();
    assert_eq!(outcome, MetricStoreOutcome::Repeat);
    assert_eq!(ends(&table, &sensor("h", "a")), [BASE]);
}

#[test]
fn different_messages_with_a_taken_end_time_are_all_stored() {
    let f = Fixture::new();
    let table = f.table();
    let source = sensor("h", "a");
    // The clock of the sensor was set back: the ends of the messages differ, and
    // the caller gives both the same end time.
    let rows = [
        sensor_minute(7, BASE),
        sensor_minute(7, BASE - MINUTE),
        sensor_minute(8, BASE),
    ];
    for (row, end) in rows.iter().zip(BASE..) {
        let outcome = table.store_sensor_minute("h", "a", BASE, row).unwrap();
        assert_eq!(outcome, MetricStoreOutcome::Stored { end });
    }
    let read = table
        .minutes(&source, BASE - 1, BASE + 2, Direction::Forward, None)
        .unwrap();
    let expected: Vec<_> = rows
        .into_iter()
        .zip(BASE..)
        .map(|(row, end)| MetricMinute {
            end,
            values: MetricMinuteValues::Sensor(Box::new(row)),
        })
        .collect();
    assert_eq!(read, expected);
    // The nanosecond after a whole hour belongs to the next one.
    assert_eq!(
        marks(&table),
        [marked(&source, BASE), marked(&source, BASE + HOUR)]
    );
    // Two that arrive at once get different ones too.
    before_next_commit(|table| {
        let outcome = table
            .store_sensor_minute("h", "a", BASE, &sensor_minute(9, BASE))
            .unwrap();
        assert_eq!(outcome, MetricStoreOutcome::Stored { end: BASE + 3 });
    });
    let outcome = table
        .store_sensor_minute("h", "a", BASE, &sensor_minute(10, BASE))
        .unwrap();
    assert_hook_ran();
    assert_eq!(outcome, MetricStoreOutcome::Stored { end: BASE + 4 });
}

#[test]
fn a_second_row_of_a_host_or_a_data_store_at_the_same_time_is_a_repeat() {
    let f = Fixture::new();
    let table = f.table();
    for source in [host("h"), data_store("h", "d")] {
        put_minute(&table, &source, BASE, Some(A));
        let before = f.dump();
        assert_eq!(
            try_put(&table, &source, BASE, Some(B)),
            MetricStoreOutcome::Repeat
        );
        assert_eq!(f.dump(), before);
        put_minute(&table, &source, BASE + 1, Some(B));
    }
    // Also within one call, where the first is stored.
    let row = |values| PolledMinute::Host {
        host: "i".to_string(),
        end: BASE,
        values,
    };
    let outcomes = table
        .store_polled_minutes(&[row(host_minute(Some(A))), row(host_minute(Some(B)))])
        .unwrap();
    assert_eq!(
        outcomes,
        [
            MetricStoreOutcome::Stored { end: BASE },
            MetricStoreOutcome::Repeat
        ]
    );
    assert_eq!(
        table.latest_minute(&host("i")).unwrap().unwrap().values,
        MetricMinuteValues::Host(host_minute(Some(A)))
    );
}

#[test]
fn the_rows_of_many_hosts_are_stored_all_or_none() {
    let f = Fixture::new();
    let table = f.table();
    let rows = |last: i64| -> Vec<PolledMinute> {
        (0..200)
            .map(|n| PolledMinute::Host {
                host: format!("h{n}"),
                end: if n == 199 { last } else { BASE },
                values: host_minute(Some(n)),
            })
            .collect()
    };
    let before = f.dump();
    // The hour of the last row has no end.
    assert!(table.store_polled_minutes(&rows(i64::MAX)).is_err());
    assert_eq!(f.dump(), before);

    // Another row of one of the hosts is stored meanwhile: all are tried again.
    before_next_commit(|table| put_minute(table, &host("h7"), BASE, None));
    let outcomes = table.store_polled_minutes(&rows(BASE)).unwrap();
    assert_hook_ran();
    for (n, outcome) in outcomes.iter().enumerate() {
        let is_repeat = *outcome == MetricStoreOutcome::Repeat;
        assert_eq!(is_repeat, n == 7);
    }
    assert_eq!(table.minute_sources(None).unwrap().len(), 200);
    assert_eq!(table.store_polled_minutes(&[]).unwrap(), []);
}

#[test]
fn late_rows_in_reverse_order_belong_to_their_own_hours() {
    let f = Fixture::new();
    let table = f.table();
    let source = sensor("h", "a");
    put_minute(&table, &source, BASE + 20 * HOUR, None);
    let late: Vec<i64> = (0..120).map(|n| BASE - n * MINUTE).collect();
    for end in &late {
        put_minute(&table, &source, *end, None);
    }
    let mut expected = late;
    expected.reverse();
    expected.push(BASE + 20 * HOUR);
    assert_eq!(ends(&table, &source), expected);
    assert_eq!(
        marks(&table),
        [BASE - HOUR, BASE, BASE + 20 * HOUR].map(|end| marked(&source, end))
    );
    for hour in [BASE - HOUR, BASE] {
        assert_eq!(read(&table, &source, hour).minutes().len(), 60);
    }
}

#[test]
fn an_hour_excludes_its_start_and_includes_its_end() {
    for (end, hour) in [
        (BASE, Some(BASE)),
        (BASE + 1, Some(BASE + HOUR)),
        (BASE + HOUR - 1, Some(BASE + HOUR)),
        (0, Some(0)),
        (1, Some(HOUR)),
        (-1, Some(0)),
        (-HOUR, Some(-HOUR)),
        (-HOUR - 1, Some(-HOUR)),
        (i64::MAX, None),
    ] {
        assert_eq!(metric_hour_end(end), hour, "{end}");
    }
    let first = metric_hour_end(i64::MIN).unwrap();
    assert_eq!(first % HOUR, 0);
    assert!(first - i64::MIN < HOUR);

    let f = Fixture::new();
    let table = f.table();
    let source = host("h");
    put_minute(&table, &source, BASE, None);
    put_minute(&table, &source, BASE + 1, None);
    let hours = [BASE, BASE + HOUR];
    assert_eq!(marks(&table), hours.map(|end| marked(&source, end)));
    for (hour, end) in hours.into_iter().zip([BASE, BASE + 1]) {
        let reading = read(&table, &source, hour);
        let [minute] = reading.minutes() else {
            panic!("the hour has one row");
        };
        assert_eq!(minute.end, end);
        assert!(reading.hour().times().contains(&end));
    }
    assert_eq!(marked(&source, BASE).times(), BASE - HOUR + 1..BASE + 1);
    // The first hour there is starts before the first time.
    put_minute(&table, &source, i64::MIN, None);
    let reading = read(&table, &source, first);
    let [minute] = reading.minutes() else {
        panic!("the hour has one row");
    };
    assert_eq!(minute.end, i64::MIN);
    assert!(reading.hour().times().contains(&minute.end));
    assert_eq!(reading.hour().times(), i64::MIN..first + 1);
}

#[test]
fn every_kind_of_row_is_read_with_its_own_source() {
    let f = Fixture::new();
    let expected = store_every_kind(&f.table());
    assert_reads(&f.table(), &expected);
}
