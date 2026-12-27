use std::{cell::RefCell, path::Path, time::Duration};

use review_protocol::types::{
    ChannelMetrics, ChannelStorage, LinkState, PacketChannel, PortMetrics, RecordMetrics,
    SensorMetrics, SensorRole, StorageMetrics, node::FilesystemUsage,
};

use super::*;
use crate::{
    Store,
    test::{DbGuard, acquire_db_permit},
};

mod delete_tests;
mod format_tests;
mod hour_tests;
mod read_tests;
mod store_tests;

/// The end of an hour that all tests are around.
const BASE: i64 = 500_000 * HOUR;
const MINUTE: i64 = 60_000_000_000;
/// An empty list of end times.
const NO_TIMES: [i64; 0] = [];
const A: u32 = 1;
const B: u32 = 2;
const FAMILIES: [&str; 5] = [
    crate::tables::METRIC_HOURS,
    crate::tables::METRIC_LAST_STORED,
    crate::tables::METRIC_MARKED_HOURS,
    crate::tables::METRIC_MESSAGES,
    crate::tables::METRIC_MINUTES,
];

type Hook = Box<dyn FnOnce(&MetricsTable<'_>)>;

thread_local! {
    static BEFORE_COMMIT: RefCell<Option<Hook>> = const { RefCell::new(None) };
}

/// Runs the hook of this thread, if there is one, once.
pub(super) fn run_before_commit(table: &MetricsTable<'_>) {
    let hook = BEFORE_COMMIT.with(|hook| hook.borrow_mut().take());
    if let Some(hook) = hook {
        hook(table);
    }
}

/// Has `hook` run before the next commit of this thread, as another writer would.
fn before_next_commit(hook: impl FnOnce(&MetricsTable<'_>) + 'static) {
    BEFORE_COMMIT.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

fn assert_hook_ran() {
    BEFORE_COMMIT.with(|slot| assert!(slot.borrow().is_none(), "the hook did not run"));
}

struct Fixture {
    /// `None` only while it is reopened.
    store: Option<Store>,
    data: tempfile::TempDir,
    backup: tempfile::TempDir,
    _permit: DbGuard<'static>,
}

impl Fixture {
    fn new() -> Self {
        let permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        Self {
            store: Some(open(data.path(), backup.path())),
            data,
            backup,
            _permit: permit,
        }
    }

    fn store(&self) -> &Store {
        self.store.as_ref().unwrap()
    }

    fn store_mut(&mut self) -> &mut Store {
        self.store.as_mut().unwrap()
    }

    fn table(&self) -> MetricsTable<'_> {
        self.store().metrics_map()
    }

    fn reopen(&mut self) {
        self.store = None;
        self.store = Some(open(self.data.path(), self.backup.path()));
    }

    /// Every key and value of the metrics tables.
    fn dump(&self) -> Vec<(&'static str, Vec<RawRow>)> {
        let table = self.table();
        FAMILIES
            .into_iter()
            .map(|name| {
                let cf = table.db.cf_handle(name).unwrap();
                let rows = table.db.iterator_cf(cf, IteratorMode::Start);
                (name, rows.collect::<Result<_, _>>().unwrap())
            })
            .collect()
    }
}

fn open(data: &Path, backup: &Path) -> Store {
    Store::new(data, backup, None).unwrap()
}

fn sensor(host: &str, key: &str) -> MetricSource {
    MetricSource {
        host: host.to_string(),
        kind: MetricSourceKind::Sensor(key.to_string()),
    }
}

fn host(host: &str) -> MetricSource {
    MetricSource {
        host: host.to_string(),
        kind: MetricSourceKind::Host,
    }
}

fn data_store(host: &str, key: &str) -> MetricSource {
    MetricSource {
        host: host.to_string(),
        kind: MetricSourceKind::DataStore(key.to_string()),
    }
}

fn marked(source: &MetricSource, end: i64) -> MarkedMetricHour {
    MarkedMetricHour {
        source: source.clone(),
        end,
    }
}

fn channel(port: &str, channel_vlan: Option<u16>) -> PacketChannel {
    PacketChannel {
        input_port: port.to_string(),
        channel_vlan,
    }
}

fn port(name: &str) -> PortMetrics {
    PortMetrics {
        input_port: name.to_string(),
        link: LinkState::Up,
        link_down: Some(Duration::from_millis(1_500)),
        link_changes: Some(2),
        rx_packets: Some(3_000_000),
        rx_bytes: Some(4_000_000_000),
        ierrors: Some(5),
        imissed: Some(6),
        rx_nombuf: Some(7),
        ring_dropped: 8,
        duplicates: 9,
        excess_vlan_tags: 10,
        unparsed: 11,
        malformed: 12,
        files_not_stored: 13,
    }
}

fn channel_metrics(channel: PacketChannel) -> ChannelMetrics {
    ChannelMetrics {
        channel,
        rx_packets: 1_000_000,
        rx_bytes: 2_000_000_000,
        ring_dropped: 3,
        stored_packets: 999_000,
        stored_bytes: 1_999_000_000,
        not_stored_packets: 4,
        storing: true,
    }
}

/// Metrics of a storing sensor with every optional value present, of the message
/// that ends at `end`.
fn metrics(process_start: i64, end: i64) -> SensorMetrics {
    SensorMetrics {
        process_start,
        start: end - MINUTE,
        end,
        length: Duration::from_nanos(60_000_123_456),
        age: Duration::from_millis(250),
        role: SensorRole::Integrated,
        ports: vec![port("0000:3b:00.0")],
        channels: vec![channel_metrics(channel("0000:3b:00.0", Some(4095)))],
        records: RecordMetrics {
            created: 1_000_001,
            unsent: 2,
            not_created: 3,
            pending_memory_percent: Some(12.5),
            giganto_name: Some("giganto-1".to_string()),
            disconnected: true,
        },
        storage: Some(StorageMetrics {
            path: "/opt/clumit/var/packets".to_string(),
            device: Some(66_305),
            total_bytes: Some(8_000_000_000_001),
            used_bytes: Some(6_000_000_000_002),
            packet_bytes: Some(5_000_000_000_003),
            expired_file_bytes: Some(4),
            held_bytes: Some(1_000_000_000_005),
            written_bytes: 59_000_000_006,
            retention_hours: 168,
            first_stored: Some(end - 7 * HOUR),
            oldest_packet: Some(end - 6 * HOUR),
            last_early_deletion: Some(end - 5 * HOUR),
            channels: vec![ChannelStorage {
                channel: channel("0000:3b:00.0", None),
                bytes: 4_000_000_000_010,
            }],
            unknown_channel_bytes: Some(12),
        }),
    }
}

fn sensor_minute(process_start: i64, end: i64) -> SensorMinute {
    SensorMinute {
        received: end + 250_000_000,
        metrics: metrics(process_start, end),
    }
}

fn host_minute(customer_id: Option<u32>) -> HostMinute {
    HostMinute {
        customer_id,
        cpu_usage: Some(12.25),
        total_memory: Some(64_000_000_000),
        used_memory: Some(16_000_000_000),
        filesystems: Some(vec![FilesystemUsage {
            path: "/".to_string(),
            device: Some(66_306),
            total_bytes: Some(500_000_000_001),
            used_bytes: Some(120_000_000_002),
        }]),
        clock_synchronized: Some(true),
        clock_offset_micros: Some(-1_234),
    }
}

/// Stores a minute of `source` that ends at `end`, for a sensor as the message
/// that says so, and asserts that it is stored there.
fn put_minute(table: &MetricsTable<'_>, source: &MetricSource, end: i64, customer: Option<u32>) {
    assert_eq!(
        try_put(table, source, end, customer),
        MetricStoreOutcome::Stored { end }
    );
}

fn try_put(
    table: &MetricsTable<'_>,
    source: &MetricSource,
    end: i64,
    customer_id: Option<u32>,
) -> MetricStoreOutcome {
    let host = source.host.clone();
    let row = match &source.kind {
        MetricSourceKind::Sensor(key) => {
            let row = sensor_minute(7, end);
            return table.store_sensor_minute(&host, key, end, &row).unwrap();
        }
        MetricSourceKind::Host => PolledMinute::Host {
            host,
            end,
            values: host_minute(customer_id),
        },
        MetricSourceKind::DataStore(key) => PolledMinute::DataStore {
            host,
            key: key.clone(),
            end,
            values: DataStoreMinute {
                customer_id,
                answered: true,
            },
        },
    };
    let outcomes = table.store_polled_minutes(&[row]).unwrap();
    assert_eq!(outcomes.len(), 1);
    outcomes[0]
}

/// A one-hour row of `source` from `minutes` minutes.
fn hour_row(source: &MetricSource, minutes: u32, customer_id: Option<u32>) -> MetricHourValues {
    match source.kind {
        MetricSourceKind::Sensor(_) => MetricHourValues::Sensor(Box::new(SensorHour {
            minutes,
            length: Duration::from_mins(minutes.into()),
            role: SensorRole::Collector,
            ports: Vec::new(),
            channels: Vec::new(),
            records: RecordHour {
                created: 1,
                unsent: 0,
                not_created: 0,
                pending_memory_percent: None,
                giganto_name: None,
                disconnected_minutes: 0,
            },
            storage: None,
        })),
        MetricSourceKind::Host => MetricHourValues::Host(HostHour {
            customer_id,
            minutes,
            ..HostHour::default()
        }),
        MetricSourceKind::DataStore(_) => MetricHourValues::DataStore(DataStoreHour {
            customer_id,
            minutes,
            unanswered_minutes: 0,
        }),
    }
}

fn read(table: &MetricsTable<'_>, source: &MetricSource, hour: i64) -> MetricHourReading {
    table
        .read_marked_hour(&marked(source, hour))
        .unwrap()
        .expect("the hour is marked")
}

/// Settles a marked hour with a row that counts the minutes it has.
fn settle(table: &MetricsTable<'_>, source: &MetricSource, hour: i64, customer: Option<u32>) {
    let reading = read(table, source, hour);
    let minutes = u32::try_from(reading.minutes().len()).unwrap();
    let row = hour_row(source, minutes, customer);
    assert_eq!(
        table.settle_hour(&reading, Some(&row)).unwrap(),
        MetricSettleOutcome::Settled
    );
}

fn settle_without(table: &MetricsTable<'_>, source: &MetricSource, hour: i64) {
    let reading = read(table, source, hour);
    assert_eq!(
        table.settle_hour(&reading, None).unwrap(),
        MetricSettleOutcome::Settled
    );
}

/// The end times of all one-minute rows of `source`.
fn ends(table: &MetricsTable<'_>, source: &MetricSource) -> Vec<i64> {
    table
        .minutes(source, i64::MIN, i64::MAX, Direction::Forward, None)
        .unwrap()
        .into_iter()
        .map(|row| row.end)
        .collect()
}

/// The ends of all one-hour rows of `source`.
fn hour_ends(table: &MetricsTable<'_>, source: &MetricSource) -> Vec<i64> {
    table
        .hours(source, i64::MIN, i64::MAX, Direction::Forward, None)
        .unwrap()
        .into_iter()
        .map(|row| row.end)
        .collect()
}

/// All marked hours.
fn marks(table: &MetricsTable<'_>) -> Vec<MarkedMetricHour> {
    table.marked_hours(i64::MAX, None, usize::MAX).unwrap()
}

fn is_marked(table: &MetricsTable<'_>, source: &MetricSource, hour: i64) -> bool {
    marks(table).contains(&marked(source, hour))
}
