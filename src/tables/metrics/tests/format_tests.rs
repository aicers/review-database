//! The stored form of the rows, compared with bytes written by hand.

use super::*;

/// One-hour rows for a source: one with every optional value present, and one
/// with none.
#[allow(clippy::too_many_lines)] // Every field of every row.
pub(super) fn hour_values(source: &MetricSource) -> [MetricHourValues; 2] {
    let percent = |mean, max| Some(HourPercent { mean, max });
    match source.kind {
        MetricSourceKind::Sensor(_) => {
            let port = PortHour {
                input_port: "p".to_string(),
                link: LinkState::Down,
                link_down: Some(Duration::new(7, 8)),
                link_changes: Some(9),
                rx_packets: Some(10),
                rx_bytes: Some(11),
                ierrors: Some(12),
                imissed: Some(13),
                rx_nombuf: Some(14),
                ring_dropped: 15,
                duplicates: 16,
                excess_vlan_tags: 17,
                unparsed: 18,
                malformed: 19,
                files_not_stored: 20,
            };
            let full = SensorHour {
                minutes: 60,
                length: Duration::new(120, 4),
                role: SensorRole::Storage,
                ports: vec![port.clone()],
                channels: vec![ChannelHour {
                    channel: channel("p", Some(4095)),
                    rx_packets: 21,
                    rx_bytes: 22,
                    ring_dropped: 23,
                    stored_packets: 24,
                    stored_bytes: 25,
                    not_stored_packets: 26,
                    storing: true,
                }],
                records: RecordHour {
                    created: 27,
                    unsent: 28,
                    not_created: 29,
                    pending_memory_percent: percent(1.0, 2.0),
                    giganto_name: Some("g".to_string()),
                    disconnected_minutes: 30,
                },
                storage: Some(StorageHour {
                    minutes: 31,
                    length: Duration::new(32, 33),
                    written_bytes: 34,
                    usage: percent(2.0, 1.0),
                    actual_retention: Some(35),
                    path: "/".to_string(),
                    device: Some(36),
                    total_bytes: Some(37),
                    used_bytes: Some(38),
                    packet_bytes: Some(39),
                    expired_file_bytes: Some(40),
                    held_bytes: Some(41),
                    retention_hours: 42,
                    first_stored: Some(43),
                    oldest_packet: Some(44),
                    last_early_deletion: Some(45),
                    channels: vec![ChannelStorage {
                        channel: channel("p", None),
                        bytes: 46,
                    }],
                    unknown_channel_bytes: Some(47),
                }),
            };
            let empty = SensorHour {
                ports: vec![PortHour {
                    link_down: None,
                    link_changes: None,
                    rx_packets: None,
                    rx_bytes: None,
                    ierrors: None,
                    imissed: None,
                    rx_nombuf: None,
                    ..port
                }],
                channels: Vec::new(),
                records: RecordHour {
                    pending_memory_percent: None,
                    giganto_name: None,
                    ..full.records.clone()
                },
                storage: None,
                ..full.clone()
            };
            [full, empty].map(|row| MetricHourValues::Sensor(Box::new(row)))
        }
        MetricSourceKind::Host => [
            HostHour {
                customer_id: Some(5),
                minutes: 60,
                cpu_usage: percent(1.0, 2.0),
                memory_usage: percent(2.0, 1.0),
                total_memory: Some(6),
                used_memory: Some(7),
                filesystems: Some(vec![FilesystemHour {
                    path: "/".to_string(),
                    usage: percent(1.0, 1.0),
                    total_bytes: Some(8),
                    used_bytes: Some(9),
                }]),
                clock_synchronized: Some(true),
                clock_offset_micros: Some(-10),
            },
            HostHour {
                minutes: 1,
                ..HostHour::default()
            },
        ]
        .map(MetricHourValues::Host),
        MetricSourceKind::DataStore(_) => [Some(5), None]
            .map(|customer_id| DataStoreHour {
                customer_id,
                minutes: 60,
                unanswered_minutes: 3,
            })
            .map(MetricHourValues::DataStore),
    }
}

/// A sensor minute whose values all differ, so that swapped fields would show.
fn distinct_sensor_minute() -> SensorMinute {
    SensorMinute {
        received: 50,
        metrics: SensorMetrics {
            process_start: 1,
            start: 2,
            end: 3,
            length: Duration::new(60, 4),
            age: Duration::new(5, 6),
            role: SensorRole::Storage,
            ports: vec![PortMetrics {
                input_port: "p".to_string(),
                link: LinkState::Down,
                link_down: Some(Duration::new(7, 8)),
                link_changes: Some(9),
                rx_packets: Some(10),
                rx_bytes: Some(11),
                ierrors: Some(12),
                imissed: Some(13),
                rx_nombuf: Some(14),
                ring_dropped: 15,
                duplicates: 16,
                excess_vlan_tags: 17,
                unparsed: 18,
                malformed: 19,
                files_not_stored: 20,
            }],
            channels: vec![ChannelMetrics {
                channel: channel("p", Some(4095)),
                rx_packets: 21,
                rx_bytes: 22,
                ring_dropped: 23,
                stored_packets: 24,
                stored_bytes: 25,
                not_stored_packets: 26,
                storing: true,
            }],
            records: RecordMetrics {
                created: 27,
                unsent: 28,
                not_created: 29,
                pending_memory_percent: Some(1.0),
                giganto_name: Some("g".to_string()),
                disconnected: true,
            },
            storage: Some(StorageMetrics {
                path: "/".to_string(),
                device: Some(30),
                total_bytes: Some(31),
                used_bytes: Some(32),
                packet_bytes: Some(33),
                expired_file_bytes: Some(34),
                held_bytes: Some(35),
                written_bytes: 36,
                retention_hours: 37,
                first_stored: Some(38),
                oldest_packet: Some(39),
                last_early_deletion: Some(40),
                channels: vec![ChannelStorage {
                    channel: channel("p", None),
                    bytes: 41,
                }],
                unknown_channel_bytes: Some(42),
            }),
        },
    }
}

/// The stored rows of the family `name`.
fn stored(f: &Fixture, name: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
    let (_, rows) = f
        .dump()
        .into_iter()
        .find(|(family, _)| *family == name)
        .unwrap();
    rows.into_iter()
        .map(|(key, value)| (key.into(), value.into()))
        .collect()
}

/// The end time 259 and the end of its hour, in a key: big-endian, with the sign
/// bit flipped.
const TIME: [u8; 8] = [0x80, 0, 0, 0, 0, 0, 1, 3];
const HOUR_END: [u8; 8] = [0x80, 0, 0x03, 0x46, 0x30, 0xb8, 0xa0, 0];
/// The keys of the sources on the host `h`: the name and its terminator, the kind,
/// and the key of the sensor and of the Data Store with its terminator.
const SENSOR_S: &[u8] = b"h\0\0\x01s\0\0";
const HOST_H: &[u8] = b"h\0\0\0";
const DATA_STORE_D: &[u8] = b"h\0\0\x02d\0\0";

#[test]
fn one_minute_rows_are_stored_as_expected() {
    let f = Fixture::new();
    let table = f.table();
    table
        .store_sensor_minute("h", "s", 259, &distinct_sensor_minute())
        .unwrap();
    table
        .store_polled_minutes(&[
            PolledMinute::Host {
                host: "h".to_string(),
                end: 259,
                values: HostMinute {
                    customer_id: Some(5),
                    cpu_usage: Some(1.0),
                    total_memory: Some(6),
                    used_memory: Some(7),
                    filesystems: Some(vec![FilesystemUsage {
                        path: "/".to_string(),
                        device: Some(8),
                        total_bytes: Some(9),
                        used_bytes: Some(300),
                    }]),
                    clock_synchronized: Some(true),
                    clock_offset_micros: Some(-10),
                },
            },
            PolledMinute::Host {
                host: "i".to_string(),
                end: 259,
                values: HostMinute::default(),
            },
            PolledMinute::DataStore {
                host: "h".to_string(),
                key: "d".to_string(),
                end: 259,
                values: DataStoreMinute {
                    customer_id: Some(5),
                    answered: true,
                },
            },
        ])
        .unwrap();
    #[rustfmt::skip]
    let sensor_value: &[u8] = &[
        // received
        100,
        // process_start, start, end, length, age, role
        2, 4, 6, 60, 4, 5, 6, 2,
        // ports
        1, 1, b'p', 1, 1, 7, 8, 1, 9, 1, 10, 1, 11, 1, 12, 1, 13, 1, 14,
        15, 16, 17, 18, 19, 20,
        // channels, whose channel_vlan is 4095
        1, 1, b'p', 1, 0xfb, 0xff, 0x0f, 21, 22, 23, 24, 25, 26, 1,
        // records, whose pending_memory_percent is 1.0
        27, 28, 29, 1, 0, 0, 0x80, 0x3f, 1, 1, b'g', 1,
        // storage
        1, 1, b'/', 1, 30, 1, 31, 1, 32, 1, 33, 1, 34, 1, 35, 36, 37,
        1, 76, 1, 78, 1, 80, 1, 1, b'p', 0, 41, 1, 42,
    ];
    #[rustfmt::skip]
    let host_value: &[u8] = &[
        // customer_id, cpu_usage, total_memory, used_memory
        1, 5, 1, 0, 0, 0x80, 0x3f, 1, 6, 1, 7,
        // filesystems, whose used_bytes is 300
        1, 1, 1, b'/', 1, 8, 1, 9, 1, 0xfb, 0x2c, 0x01,
        // clock_synchronized, clock_offset_micros
        1, 1, 1, 19,
    ];
    assert_eq!(
        stored(&f, "metric minutes"),
        [
            ([HOST_H, &TIME].concat(), host_value.to_vec()),
            ([SENSOR_S, &TIME].concat(), sensor_value.to_vec()),
            ([DATA_STORE_D, &TIME].concat(), vec![1, 5, 1]),
            ([b"i\0\0\0", &TIME[..]].concat(), vec![0; 7]),
        ]
    );
    // The message is the sensor with process_start 1 and end 3.
    let message = [0x80, 0, 0, 0, 0, 0, 0, 1, 0x80, 0, 0, 0, 0, 0, 0, 3];
    assert_eq!(
        stored(&f, "metric messages"),
        [([SENSOR_S, &message].concat(), Vec::new())]
    );
    let sources = [HOST_H, SENSOR_S, DATA_STORE_D, b"i\0\0\0"];
    assert_eq!(
        stored(&f, "metric last stored"),
        sources.map(|source| (source.to_vec(), TIME.to_vec()))
    );
    // The value of a mark is random.
    let marks = stored(&f, "metric marked hours");
    let keys: Vec<_> = marks.iter().map(|(key, _)| key.clone()).collect();
    assert_eq!(keys, sources.map(|source| [&HOUR_END, source].concat()));
    assert!(marks.iter().all(|(_, value)| value.len() == 16));
}

#[test]
fn one_hour_rows_are_stored_as_expected() {
    let f = Fixture::new();
    let table = f.table();
    let sources = [host("h"), sensor("h", "s"), data_store("h", "d")];
    for source in &sources {
        for (end, row) in [259, 259 + HOUR].into_iter().zip(hour_values(source)) {
            put_minute(&table, source, end, None);
            let reading = read(&table, source, metric_hour_end(end).unwrap());
            table.settle_hour(&reading, Some(&row)).unwrap();
        }
    }
    let one = [0, 0, 0x80, 0x3f];
    let two = [0, 0, 0, 0x40];
    #[rustfmt::skip]
    let port = |present: &[u8]| [&[1, 1, b'p', 1][..], present, &[15, 16, 17, 18, 19, 20]].concat();
    #[rustfmt::skip]
    let sensor_full = [
        // minutes, length, role
        &[60, 120, 4, 2][..],
        &port(&[1, 7, 8, 1, 9, 1, 10, 1, 11, 1, 12, 1, 13, 1, 14]),
        // channels, whose channel_vlan is 4095
        &[1, 1, b'p', 1, 0xfb, 0xff, 0x0f, 21, 22, 23, 24, 25, 26, 1],
        // records
        &[27, 28, 29, 1], &one, &two, &[1, 1, b'g', 30],
        // storage: minutes, length, written_bytes, usage, actual_retention, path
        &[1, 31, 32, 33, 34, 1], &two, &one, &[1, 70, 1, b'/'],
        &[1, 36, 1, 37, 1, 38, 1, 39, 1, 40, 1, 41, 42, 1, 86, 1, 88, 1, 90],
        &[1, 1, b'p', 0, 46, 1, 47],
    ].concat();
    let sensor_empty = [
        &[60, 120, 4, 2][..],
        &port(&[0; 7]),
        &[0, 27, 28, 29, 0, 0, 30, 0],
    ]
    .concat();
    #[rustfmt::skip]
    let host_full = [
        // customer_id, minutes, cpu_usage, memory_usage
        &[1, 5, 60, 1][..], &one, &two, &[1], &two, &one,
        // total_memory, used_memory, filesystems
        &[1, 6, 1, 7, 1, 1, 1, b'/', 1], &one, &one, &[1, 8, 1, 9],
        // clock_synchronized, clock_offset_micros
        &[1, 1, 1, 19],
    ].concat();
    let host_empty = vec![0, 1, 0, 0, 0, 0, 0, 0, 0];
    let next_end = [0x80, 0, 0x06, 0x8c, 0x61, 0x71, 0x40, 0];
    let key = |source: &[u8], end: &[u8; 8]| [source, end].concat();
    assert_eq!(
        stored(&f, "metric hours"),
        [
            (key(HOST_H, &HOUR_END), host_full),
            (key(HOST_H, &next_end), host_empty),
            (key(SENSOR_S, &HOUR_END), sensor_full),
            (key(SENSOR_S, &next_end), sensor_empty),
            (key(DATA_STORE_D, &HOUR_END), vec![1, 5, 60, 3]),
            (key(DATA_STORE_D, &next_end), vec![0, 60, 3]),
        ]
    );
}

/// A packet store or a file system can be known while some of its values are not,
/// which is another stored form than having no packet store or file system.
#[test]
fn one_hour_rows_store_the_absent_values_of_a_known_storage() {
    let f = Fixture::new();
    let table = f.table();
    let (sensor, host) = (sensor("h", "s"), host("h"));
    let [MetricHourValues::Sensor(mut sensor_row), _] = hour_values(&sensor) else {
        panic!("the row of a sensor");
    };
    let storage = sensor_row.storage.as_mut().unwrap();
    *storage = StorageHour {
        usage: None,
        actual_retention: None,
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
        ..storage.clone()
    };
    let host_row = HostHour {
        minutes: 1,
        filesystems: Some(vec![FilesystemHour {
            path: "/".to_string(),
            usage: None,
            total_bytes: None,
            used_bytes: None,
        }]),
        ..HostHour::default()
    };
    let rows = [
        (&sensor, MetricHourValues::Sensor(sensor_row)),
        (&host, MetricHourValues::Host(host_row)),
    ];
    for (source, row) in &rows {
        put_minute(&table, source, 259, None);
        let reading = read(&table, source, metric_hour_end(259).unwrap());
        table.settle_hour(&reading, Some(row)).unwrap();
        let read_back = table.latest_hour(source).unwrap().unwrap();
        assert_eq!(read_back.values, *row);
    }
    let hours = stored(&f, "metric hours");
    let [(_, host_value), (_, sensor_value)] = &hours[..] else {
        panic!("two rows: {hours:?}");
    };
    // The file system: path, usage, total_bytes, used_bytes.
    assert_eq!(
        *host_value,
        [0, 1, 0, 0, 0, 0, 1, 1, 1, b'/', 0, 0, 0, 0, 0]
    );
    // The packet store: minutes, length, written_bytes, usage, actual_retention, path,
    // the five sizes with the device before them, retention_hours, the three times,
    // channels and unknown_channel_bytes.
    let storage = [
        &[1, 31, 32, 33, 34, 0, 0, 1, b'/'][..],
        &[0; 6],
        &[42, 0, 0, 0, 0, 0],
    ]
    .concat();
    assert!(sensor_value.ends_with(&storage), "{sensor_value:?}");
}
