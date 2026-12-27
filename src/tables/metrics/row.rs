//! What the rows of the metrics tables hold.

use std::time::Duration;

use review_protocol::types::{
    ChannelStorage, LinkState, PacketChannel, SensorMetrics, SensorRole, node::FilesystemUsage,
};
use serde::{Deserialize, Serialize};

/// What a metrics row belongs to: a source on a host.
///
/// Two sources are the same only if the host and the kind, with its key, are
/// the same. They sort by host, and on one host the host itself comes first,
/// then its sensors and then its Data Stores.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct MetricSource {
    /// The hostname.
    pub host: String,
    /// The source on the host.
    pub kind: MetricSourceKind,
}

/// The source of a metrics row on its host.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum MetricSourceKind {
    /// The host itself.
    Host,
    /// A sensor, by its agent key. A host can have several.
    Sensor(String),
    /// A Data Store, by its key. A host can have several.
    DataStore(String),
}

/// A one-minute row.
#[derive(Clone, Debug, PartialEq)]
pub struct MetricMinute {
    /// The end time of the row, in nanoseconds since the Unix epoch, UTC. For a
    /// sensor, it can differ from [`SensorMetrics::end`].
    pub end: i64,
    /// What the row holds.
    pub values: MetricMinuteValues,
}

/// What a one-minute row holds, by the kind of its source.
#[derive(Clone, Debug, PartialEq)]
pub enum MetricMinuteValues {
    /// The row of a sensor.
    Sensor(Box<SensorMinute>),
    /// The row of a host.
    Host(HostMinute),
    /// The row of a Data Store.
    DataStore(DataStoreMinute),
}

/// The one-minute row of a sensor.
///
/// It holds no customer: [`SensorCustomerTable`](crate::SensorCustomerTable)
/// tells whose the sensor was.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct SensorMinute {
    /// When the message arrived by the server's clock, in nanoseconds since the
    /// Unix epoch, UTC.
    pub received: i64,
    /// The metrics as received.
    pub metrics: SensorMetrics,
}

/// The one-minute row of a host.
///
/// Each value is `None` on its own if it was not read, which differs from 0 and
/// from an empty list.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct HostMinute {
    // The stored rows are searched by the customer, so it stays the first field.
    /// The customer that the host belonged to at that time, or `None` if it had
    /// none.
    pub customer_id: Option<u32>,
    /// The CPU usage, in percent.
    pub cpu_usage: Option<f32>,
    /// The size of the memory, in bytes.
    pub total_memory: Option<u64>,
    /// The used memory, in bytes.
    pub used_memory: Option<u64>,
    /// The file systems.
    pub filesystems: Option<Vec<FilesystemUsage>>,
    /// Whether the clock is synchronized.
    pub clock_synchronized: Option<bool>,
    /// The offset of the clock, in microseconds.
    pub clock_offset_micros: Option<i64>,
}

/// The one-minute row of a Data Store.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DataStoreMinute {
    // The stored rows are searched by the customer, so it stays the first field.
    /// The customer that the host belonged to at that time, or `None` if it had
    /// none.
    pub customer_id: Option<u32>,
    /// Whether the Data Store answered.
    pub answered: bool,
}

/// A one-minute row to store that the server asked for: that of a host or of a
/// Data Store.
#[derive(Clone, Debug, PartialEq)]
pub enum PolledMinute {
    /// The row of a host.
    Host {
        /// The hostname.
        host: String,
        /// The end time of the row, in nanoseconds since the Unix epoch, UTC.
        end: i64,
        /// What the row holds.
        values: HostMinute,
    },
    /// The row of a Data Store.
    DataStore {
        /// The hostname.
        host: String,
        /// The key of the Data Store.
        key: String,
        /// The end time of the row, in nanoseconds since the Unix epoch, UTC.
        end: i64,
        /// What the row holds.
        values: DataStoreMinute,
    },
}

/// A one-hour row.
#[derive(Clone, Debug, PartialEq)]
pub struct MetricHour {
    /// The end of the hour, in nanoseconds since the Unix epoch, UTC: a whole
    /// hour.
    pub end: i64,
    /// What the row holds.
    pub values: MetricHourValues,
}

/// What a one-hour row holds, by the kind of its source.
///
/// This crate stores the values but does not compute them. The caller forms them
/// from the one-minute rows of the hour in these ways, and the documentation of
/// each field names the one that applies:
///
/// - **Sum**, **number of minutes**: over all minutes of the hour that have the
///   value.
/// - **Mean and maximum**: over the minutes that have the value, each minute
///   counting the same; see [`HourPercent`].
/// - **Last**: the value of the last minute in the hour that has one, by the end
///   time of its row. Each value is taken on its own, so two of them can come
///   from different minutes.
///
/// A value that no minute had is absent (`None`, or without an entry in a list),
/// and never 0.
#[derive(Clone, Debug, PartialEq)]
pub enum MetricHourValues {
    /// The row of a sensor.
    Sensor(Box<SensorHour>),
    /// The row of a host.
    Host(HostHour),
    /// The row of a Data Store.
    DataStore(DataStoreHour),
}

/// The mean and the maximum of a usage over the minutes of an hour that have it,
/// in percent.
///
/// The usage of a memory or a file system in one minute is its used bytes
/// divided by its size, times 100. A minute in which either is absent, or the
/// size is 0, does not have it.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
pub struct HourPercent {
    /// The mean of the minutes.
    pub mean: f32,
    /// The largest value of a minute.
    pub max: f32,
}

/// The one-hour row of a sensor.
///
/// [`MetricHourValues`] describes the ways in which the values are formed. The
/// row holds no customer:
/// [`SensorCustomerTable`](crate::SensorCustomerTable) tells whose the sensor
/// was.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct SensorHour {
    /// The number of minutes the row is computed from.
    pub minutes: u32,
    /// The sum of [`SensorMetrics::length`] of these minutes.
    pub length: Duration,
    /// The last role.
    pub role: SensorRole,
    /// The ports that a minute of the hour had, one entry for each name.
    pub ports: Vec<PortHour>,
    /// The channels that a minute of the hour had, one entry for each
    /// [`PacketChannel`].
    pub channels: Vec<ChannelHour>,
    /// The traffic records.
    pub records: RecordHour,
    /// The packet store. `None` if no minute of the hour had
    /// [`SensorMetrics::storage`].
    pub storage: Option<StorageHour>,
}

/// One input port in a [`SensorHour`]. The fields are those of
/// [`PortMetrics`](review_protocol::types::PortMetrics).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PortHour {
    /// The device name of the port, which tells it from the others.
    pub input_port: String,
    /// The last state of the link.
    pub link: LinkState,
    /// The sum of the times the link was down.
    pub link_down: Option<Duration>,
    /// The sum of the changes of the link state.
    pub link_changes: Option<u64>,
    /// The sum of the packets received.
    pub rx_packets: Option<u64>,
    /// The sum of the bytes received.
    pub rx_bytes: Option<u64>,
    /// The sum of the frames received with an error.
    pub ierrors: Option<u64>,
    /// The sum of the packets dropped because the receive queue was full.
    pub imissed: Option<u64>,
    /// The sum of the failed buffer allocations.
    pub rx_nombuf: Option<u64>,
    /// The sum of the ring drops.
    pub ring_dropped: u64,
    /// The sum of the packets left out as copies.
    pub duplicates: u64,
    /// The sum of the packets with too many VLAN tags.
    pub excess_vlan_tags: u64,
    /// The sum of the frames given up parsing.
    pub unparsed: u64,
    /// The sum of the malformed frames.
    pub malformed: u64,
    /// The sum of the files that could not be stored.
    pub files_not_stored: u64,
}

/// One channel in a [`SensorHour`]. The fields are those of
/// [`ChannelMetrics`](review_protocol::types::ChannelMetrics).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ChannelHour {
    /// The channel, which tells it from the others.
    pub channel: PacketChannel,
    /// The sum of the packets received.
    pub rx_packets: u64,
    /// The sum of the bytes received.
    pub rx_bytes: u64,
    /// The sum of the ring drops.
    pub ring_dropped: u64,
    /// The sum of the packets stored.
    pub stored_packets: u64,
    /// The sum of the bytes stored.
    pub stored_bytes: u64,
    /// The sum of the packets that should have been stored but were not.
    pub not_stored_packets: u64,
    /// Whether the sensor stores packets of the channel: the last value.
    pub storing: bool,
}

/// The traffic records in a [`SensorHour`]. The fields are those of
/// [`RecordMetrics`](review_protocol::types::RecordMetrics).
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct RecordHour {
    /// The sum of the records made.
    pub created: u64,
    /// The sum of the records dropped before they reached the Data Store.
    pub unsent: u64,
    /// The sum of the records not made.
    pub not_created: u64,
    /// The mean and the maximum of the memory that waiting records take.
    pub pending_memory_percent: Option<HourPercent>,
    /// The last server name of the Giganto that the sensor sends to.
    pub giganto_name: Option<String>,
    /// The number of minutes in which the sensor was
    /// [`disconnected`](review_protocol::types::RecordMetrics::disconnected).
    pub disconnected_minutes: u32,
}

/// The packet store in a [`SensorHour`], from the minutes that have
/// [`SensorMetrics::storage`]. The fields are those of
/// [`StorageMetrics`](review_protocol::types::StorageMetrics).
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct StorageHour {
    /// The number of minutes with `storage`, at least one.
    pub minutes: u32,
    /// The sum of [`SensorMetrics::length`] of the minutes with `storage`, for a
    /// rate of [`written_bytes`](Self::written_bytes), which only they have.
    pub length: Duration,
    /// The sum of the bytes written.
    pub written_bytes: u64,
    /// The mean and the maximum of the usage of the file system that holds the
    /// packets.
    pub usage: Option<HourPercent>,
    /// The last actual retention, in nanoseconds: [`SensorMetrics::end`] minus
    /// [`oldest_packet`](Self::oldest_packet) of the same minute. Both are by
    /// the sensor's clock.
    pub actual_retention: Option<i64>,
    /// The last mount point.
    pub path: String,
    /// The last device number.
    pub device: Option<u64>,
    /// The last size of the file system, in bytes.
    pub total_bytes: Option<u64>,
    /// The last used size of the file system, in bytes.
    pub used_bytes: Option<u64>,
    /// The last size of the stored packets, in bytes.
    pub packet_bytes: Option<u64>,
    /// The last size of the expired files, in bytes.
    pub expired_file_bytes: Option<u64>,
    /// The last number of bytes held.
    pub held_bytes: Option<u64>,
    /// The last configured retention period, in hours.
    pub retention_hours: u32,
    /// The last value of the earliest time of all packets ever stored.
    pub first_stored: Option<i64>,
    /// The last time of the oldest packet still stored.
    pub oldest_packet: Option<i64>,
    /// The last time of the latest packet deleted early.
    pub last_early_deletion: Option<i64>,
    /// What the stored packets of each channel take: the last list, as a whole.
    pub channels: Vec<ChannelStorage>,
    /// The last size of the stored packets of unknown channels, in bytes.
    pub unknown_channel_bytes: Option<u64>,
}

/// The one-hour row of a host.
///
/// [`MetricHourValues`] describes the ways in which the values are formed.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct HostHour {
    // The stored rows are searched by the customer, so it stays the first field.
    /// The customer that the host belonged to in the whole hour, or `None` if it
    /// had none: that of all one-minute rows of the hour. If they do not agree,
    /// the hour has no row.
    pub customer_id: Option<u32>,
    /// The number of minutes the row is computed from.
    pub minutes: u32,
    /// The mean and the maximum of the CPU usage.
    pub cpu_usage: Option<HourPercent>,
    /// The mean and the maximum of the memory usage.
    pub memory_usage: Option<HourPercent>,
    /// The last size of the memory, in bytes.
    pub total_memory: Option<u64>,
    /// The last used memory, in bytes.
    pub used_memory: Option<u64>,
    /// The file systems that a minute of the hour had, one entry for each mount
    /// point. `None` if no minute had a list, and empty if all lists were.
    pub filesystems: Option<Vec<FilesystemHour>>,
    /// Whether the clock is synchronized: the last value.
    pub clock_synchronized: Option<bool>,
    /// The last offset of the clock, in microseconds.
    pub clock_offset_micros: Option<i64>,
}

/// One file system in a [`HostHour`].
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct FilesystemHour {
    /// The mount point, which tells it from the others.
    pub path: String,
    /// The mean and the maximum of the usage.
    pub usage: Option<HourPercent>,
    /// The last size, in bytes.
    pub total_bytes: Option<u64>,
    /// The last used size, in bytes.
    pub used_bytes: Option<u64>,
}

/// The one-hour row of a Data Store.
///
/// [`MetricHourValues`] describes the ways in which the values are formed.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DataStoreHour {
    // The stored rows are searched by the customer, so it stays the first field.
    /// The customer that the host belonged to in the whole hour, as in
    /// [`HostHour::customer_id`].
    pub customer_id: Option<u32>,
    /// The number of minutes the row is computed from.
    pub minutes: u32,
    /// The number of minutes in which the Data Store did not answer.
    pub unanswered_minutes: u32,
}
