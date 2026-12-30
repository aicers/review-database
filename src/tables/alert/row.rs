//! What an alert and its events hold.
//!
//! These types are stored. A variant is stored as its place in the enum, so **a
//! new one goes after the last**, and no field is added, removed or moved. The
//! kinds also have a number of their own in the keys of the open alerts, which
//! never changes: see [`AlertKind::number`]. `format_tests` compares the stored
//! form of every kind with bytes written by hand.

use review_protocol::types::{PacketChannel, node::BackupData};
use serde::{Deserialize, Serialize};

use crate::tables::senta_endpoint::KeyWriter;

/// How serious an alert is.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub enum AlertLevel {
    /// The lower level.
    Warning,
    /// The higher level.
    Critical,
}

/// The kind of an alert.
///
/// [`AlertCondition`] tells what an alert of each kind holds.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub enum AlertKind {
    /// The CPU usage of a host is high.
    CpuUsage,
    /// The memory usage of a host is high.
    MemoryUsage,
    /// The usage of a file system of a host is high.
    DiskUsage,
    /// An input port of a sensor has receive errors.
    ReceiveErrors,
    /// Packets are lost at an input port of a sensor.
    CaptureLoss,
    /// A sensor does not store all packets it should.
    StorageLoss,
    /// A sensor has traffic records that it did not send.
    UnsentRecords,
    /// A sensor keeps packets for a shorter time than it should.
    PacketRetention,
    /// The link of an input port of a sensor is down.
    LinkDown,
    /// An input port of a sensor or a watched channel has no traffic.
    NoTraffic,
    /// A component of a host, a Data Store or a host itself has stopped.
    ComponentStopped,
    /// A sensor has no connection to the Data Store.
    NoDataStoreConnection,
    /// The metrics of a sensor or of a host are missing.
    MetricsMissing,
    /// The clock of a host is wrong or not synchronized.
    Clock,
    /// No set, which is a full backup of the installation, was completed for too
    /// long.
    BackupSetOverdue,
    /// No delta, which is a small backup of the installation between two sets, was
    /// completed for too long.
    BackupDeltaOverdue,
    /// Some large data of a host was not whole in any completed set for too long.
    BackupDataIncomplete,
}

impl AlertKind {
    /// Returns the number of the kind in a key. A new kind gets the next one.
    pub(super) fn number(self) -> u8 {
        match self {
            Self::CpuUsage => 0,
            Self::MemoryUsage => 1,
            Self::DiskUsage => 2,
            Self::ReceiveErrors => 3,
            Self::CaptureLoss => 4,
            Self::StorageLoss => 5,
            Self::UnsentRecords => 6,
            Self::PacketRetention => 7,
            Self::LinkDown => 8,
            Self::NoTraffic => 9,
            Self::ComponentStopped => 10,
            Self::NoDataStoreConnection => 11,
            Self::MetricsMissing => 12,
            Self::Clock => 13,
            Self::BackupSetOverdue => 14,
            Self::BackupDeltaOverdue => 15,
            Self::BackupDataIncomplete => 16,
        }
    }

    /// Returns whether an alert of the kind can hold thresholds. The kinds of the
    /// backups have no levels to set.
    pub(super) fn has_thresholds(self) -> bool {
        !matches!(
            self,
            Self::BackupSetOverdue | Self::BackupDeltaOverdue | Self::BackupDataIncomplete
        )
    }
}

/// Returns the number of `data` in a key, which never changes. New data gets the
/// next one.
pub(in crate::tables) fn backup_data_number(data: BackupData) -> u8 {
    match data {
        BackupData::Evidence => 0,
        BackupData::InvestigationAgent => 1,
    }
}

/// A sensor as the target of an alert.
#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub struct AlertSensor {
    /// The hostname.
    pub host: String,
    /// The agent key of the sensor.
    pub sensor: String,
}

/// An input port of a sensor as the target of an alert.
#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub struct AlertPort {
    /// The hostname.
    pub host: String,
    /// The agent key of the sensor.
    pub sensor: String,
    /// The name of the input port.
    pub port: String,
}

/// The value of an alert when it opened, and the worst it had.
///
/// Each is `None` if it is not known, which differs from 0. A worst value that is
/// not known when the alert opens can be set later with
/// [`AlertTable::change`](crate::AlertTable::change). The table does not compare
/// the two: which value is worse is for the caller to tell.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct AlertValue<T> {
    /// The value when the alert opened.
    pub opening: Option<T>,
    /// The worst value so far.
    pub worst: Option<T>,
}

impl<T: Copy> AlertValue<T> {
    /// Returns the value of an alert that opens with `value` as its worst so far.
    #[must_use]
    pub fn new(value: T) -> Self {
        Self {
            opening: Some(value),
            worst: Some(value),
        }
    }
}

/// A channel over the threshold in an alert for storage loss.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AlertChannelLoss {
    /// The channel.
    pub channel: PacketChannel,
    /// The number of packets that were not stored.
    pub lost_packets: u64,
    /// The rate of the loss, in percent.
    pub percent: f64,
}

/// Why a sensor keeps packets for a shorter time than it should.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum PacketRetentionCause {
    /// The volume is too small for the configured period.
    VolumeTooSmall,
    /// Packets were deleted early.
    DeletedEarly,
}

/// Why a component of a host, or a Data Store, counts as stopped.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum ComponentStopCause {
    /// It is not connected.
    NotConnected,
    /// It did not accept its configuration.
    ConfigurationNotAccepted,
    /// It stopped or failed.
    StoppedOrFailed,
    /// It does not answer.
    NoAnswer,
    /// It reconnects repeatedly.
    ReconnectsRepeatedly,
}

/// Why a host itself counts as stopped.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum HostStopCause {
    /// The Host Agent stopped.
    HostAgentStopped,
    /// The Host Agent reconnects repeatedly.
    HostAgentReconnectsRepeatedly,
    /// The host does not answer.
    HostNotAnswering,
}

/// What is wrong with the clock of a host.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum ClockCause {
    /// The clock is not synchronized.
    NotSynchronized,
    /// The clock is off.
    Offset,
}

/// What has no traffic.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum NoTrafficTarget {
    /// An input port of a sensor.
    Port(AlertPort),
    /// A watched channel. It can span several hosts, so the alert has none.
    Channel {
        /// The customer of the channel. The alert must belong to it.
        customer_id: u32,
        /// The ID of the channel.
        channel_id: u32,
        /// The name of the channel when the alert opened. It is not part of what
        /// tells two targets apart.
        name: String,
    },
}

/// What has stopped, and why. The cause is not part of what tells two targets
/// apart.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum StoppedTarget {
    /// A component of a host.
    Component {
        /// The hostname.
        host: String,
        /// The key of the agent or external service, or the package ID of the
        /// core component.
        component: String,
        /// The cause.
        cause: ComponentStopCause,
    },
    /// A Data Store.
    DataStore {
        /// The hostname.
        host: String,
        /// The key of the Data Store.
        data_store: String,
        /// The cause.
        cause: ComponentStopCause,
    },
    /// The host itself.
    Host {
        /// The hostname.
        host: String,
        /// The cause.
        cause: HostStopCause,
    },
}

/// What has no metrics.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum MetricsMissingTarget {
    /// A sensor.
    Sensor(AlertSensor),
    /// The host itself.
    Host {
        /// The hostname.
        host: String,
    },
}

/// The kind of an alert with its target, its values and what else the kind holds.
///
/// Percent and hours can be fractions and are stored as given. None of them can
/// be infinite or not a number.
///
/// Two conditions have the same target if they are of the same kind and name the
/// same host, sensor, port, mount point, component, Data Store, channel or data of a
/// backup. The values, causes, channels over the threshold, times of backups and the
/// names of a watched channel and of the Data Store that a sensor reported do not
/// count. So two conditions for overdue sets have the same target, which is the
/// installation, and so have two for overdue deltas.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub enum AlertCondition {
    /// [`AlertKind::CpuUsage`].
    CpuUsage {
        /// The hostname.
        host: String,
        /// The usage, in percent.
        percent: AlertValue<f64>,
    },
    /// [`AlertKind::MemoryUsage`].
    MemoryUsage {
        /// The hostname.
        host: String,
        /// The usage, in percent.
        percent: AlertValue<f64>,
    },
    /// [`AlertKind::DiskUsage`].
    DiskUsage {
        /// The hostname.
        host: String,
        /// The mount point of the file system.
        mount_point: String,
        /// The usage, in percent.
        percent: AlertValue<f64>,
    },
    /// [`AlertKind::ReceiveErrors`].
    ReceiveErrors {
        /// The input port.
        port: AlertPort,
        /// The rate of the errors, in percent.
        percent: AlertValue<f64>,
    },
    /// [`AlertKind::CaptureLoss`].
    CaptureLoss {
        /// The input port.
        port: AlertPort,
        /// The rate of the loss, in percent.
        percent: AlertValue<f64>,
    },
    /// [`AlertKind::StorageLoss`].
    StorageLoss {
        /// The sensor.
        sensor: AlertSensor,
        /// The rate of the loss, in percent.
        percent: AlertValue<f64>,
        /// Channels over the threshold, at most
        /// [`MAX_ALERT_CHANNELS`](crate::MAX_ALERT_CHANNELS), in the order given.
        channels: Vec<AlertChannelLoss>,
    },
    /// [`AlertKind::UnsentRecords`].
    UnsentRecords {
        /// The sensor.
        sensor: AlertSensor,
        /// The number of records that were not sent.
        records: AlertValue<u64>,
        /// Their share in the records created, in percent. `None` if none was
        /// created.
        percent: AlertValue<f64>,
    },
    /// [`AlertKind::PacketRetention`].
    PacketRetention {
        /// The sensor.
        sensor: AlertSensor,
        /// How long packets are kept, in hours.
        hours: AlertValue<f64>,
        /// The cause.
        cause: PacketRetentionCause,
        /// The retention period configured on the sensor when the alert opened, in
        /// hours.
        configured_hours: u32,
    },
    /// [`AlertKind::LinkDown`].
    LinkDown {
        /// The input port.
        port: AlertPort,
    },
    /// [`AlertKind::NoTraffic`].
    NoTraffic {
        /// The input port or watched channel.
        target: NoTrafficTarget,
    },
    /// [`AlertKind::ComponentStopped`].
    ComponentStopped {
        /// The component, Data Store or host, with the cause.
        target: StoppedTarget,
    },
    /// [`AlertKind::NoDataStoreConnection`].
    NoDataStoreConnection {
        /// The sensor.
        sensor: AlertSensor,
        /// The name of the Data Store that the sensor reported, or `None` if it
        /// reported none.
        data_store: Option<String>,
    },
    /// [`AlertKind::MetricsMissing`].
    MetricsMissing {
        /// The sensor or host.
        target: MetricsMissingTarget,
    },
    /// [`AlertKind::Clock`].
    Clock {
        /// The hostname.
        host: String,
        /// The offset of the clock, in microseconds. `None` if it is unknown.
        offset_micros: AlertValue<i64>,
        /// The cause.
        cause: ClockCause,
    },
    /// [`AlertKind::BackupSetOverdue`].
    BackupSetOverdue {
        /// When the last set was completed, as known when the alert opened, in
        /// nanoseconds since the Unix epoch, UTC. `None` if there was none that
        /// counts.
        last_completed: Option<i64>,
    },
    /// [`AlertKind::BackupDeltaOverdue`].
    BackupDeltaOverdue {
        /// When the last delta was completed, as known when the alert opened, in
        /// nanoseconds since the Unix epoch, UTC. `None` if there was none that
        /// counts.
        last_completed: Option<i64>,
    },
    /// [`AlertKind::BackupDataIncomplete`].
    BackupDataIncomplete {
        /// The hostname.
        host: String,
        /// The large data.
        data: BackupData,
        /// When the last set that held the data whole was completed, as known when
        /// the alert opened, in nanoseconds since the Unix epoch, UTC. `None` if
        /// there was none that counts.
        last_complete: Option<i64>,
    },
}

impl AlertCondition {
    /// Returns the kind of the alert.
    #[must_use]
    pub fn kind(&self) -> AlertKind {
        match self {
            Self::CpuUsage { .. } => AlertKind::CpuUsage,
            Self::MemoryUsage { .. } => AlertKind::MemoryUsage,
            Self::DiskUsage { .. } => AlertKind::DiskUsage,
            Self::ReceiveErrors { .. } => AlertKind::ReceiveErrors,
            Self::CaptureLoss { .. } => AlertKind::CaptureLoss,
            Self::StorageLoss { .. } => AlertKind::StorageLoss,
            Self::UnsentRecords { .. } => AlertKind::UnsentRecords,
            Self::PacketRetention { .. } => AlertKind::PacketRetention,
            Self::LinkDown { .. } => AlertKind::LinkDown,
            Self::NoTraffic { .. } => AlertKind::NoTraffic,
            Self::ComponentStopped { .. } => AlertKind::ComponentStopped,
            Self::NoDataStoreConnection { .. } => AlertKind::NoDataStoreConnection,
            Self::MetricsMissing { .. } => AlertKind::MetricsMissing,
            Self::Clock { .. } => AlertKind::Clock,
            Self::BackupSetOverdue { .. } => AlertKind::BackupSetOverdue,
            Self::BackupDeltaOverdue { .. } => AlertKind::BackupDeltaOverdue,
            Self::BackupDataIncomplete { .. } => AlertKind::BackupDataIncomplete,
        }
    }

    /// Returns the hostname, or `None` for a watched channel, which can span
    /// several hosts, and for overdue backups, which are of the installation.
    #[must_use]
    pub fn host(&self) -> Option<&str> {
        match self {
            Self::CpuUsage { host, .. }
            | Self::MemoryUsage { host, .. }
            | Self::DiskUsage { host, .. }
            | Self::Clock { host, .. }
            | Self::BackupDataIncomplete { host, .. }
            | Self::ReceiveErrors {
                port: AlertPort { host, .. },
                ..
            }
            | Self::CaptureLoss {
                port: AlertPort { host, .. },
                ..
            }
            | Self::LinkDown {
                port: AlertPort { host, .. },
            }
            | Self::NoTraffic {
                target: NoTrafficTarget::Port(AlertPort { host, .. }),
            }
            | Self::StorageLoss {
                sensor: AlertSensor { host, .. },
                ..
            }
            | Self::UnsentRecords {
                sensor: AlertSensor { host, .. },
                ..
            }
            | Self::PacketRetention {
                sensor: AlertSensor { host, .. },
                ..
            }
            | Self::NoDataStoreConnection {
                sensor: AlertSensor { host, .. },
                ..
            }
            | Self::MetricsMissing {
                target:
                    MetricsMissingTarget::Sensor(AlertSensor { host, .. })
                    | MetricsMissingTarget::Host { host },
            }
            | Self::ComponentStopped {
                target:
                    StoppedTarget::Component { host, .. }
                    | StoppedTarget::DataStore { host, .. }
                    | StoppedTarget::Host { host, .. },
            } => Some(host),
            Self::NoTraffic {
                target: NoTrafficTarget::Channel { .. },
            }
            | Self::BackupSetOverdue { .. }
            | Self::BackupDeltaOverdue { .. } => None,
        }
    }

    /// Appends to `key` the kind and the target, so that two conditions give the
    /// same bytes exactly if they have the same target.
    pub(super) fn write_target(&self, key: KeyWriter) -> KeyWriter {
        // What tells the targets of one kind apart where it has several.
        const PORT: u8 = 0;
        const CHANNEL: u8 = 1;
        const COMPONENT: u8 = 0;
        const DATA_STORE: u8 = 1;
        const STOPPED_HOST: u8 = 2;
        const SENSOR: u8 = 0;
        const HOST: u8 = 1;

        let key = key.byte(self.kind().number());
        match self {
            Self::CpuUsage { host, .. }
            | Self::MemoryUsage { host, .. }
            | Self::Clock { host, .. } => key.str(host),
            Self::DiskUsage {
                host, mount_point, ..
            } => key.str(host).str(mount_point),
            Self::ReceiveErrors { port, .. }
            | Self::CaptureLoss { port, .. }
            | Self::LinkDown { port } => port.write(key),
            Self::StorageLoss { sensor, .. }
            | Self::UnsentRecords { sensor, .. }
            | Self::PacketRetention { sensor, .. }
            | Self::NoDataStoreConnection { sensor, .. } => sensor.write(key),
            Self::NoTraffic { target } => match target {
                NoTrafficTarget::Port(port) => port.write(key.byte(PORT)),
                NoTrafficTarget::Channel {
                    customer_id,
                    channel_id,
                    ..
                } => key.byte(CHANNEL).u32(*customer_id).u32(*channel_id),
            },
            Self::ComponentStopped { target } => match target {
                StoppedTarget::Component {
                    host, component, ..
                } => key.byte(COMPONENT).str(host).str(component),
                StoppedTarget::DataStore {
                    host, data_store, ..
                } => key.byte(DATA_STORE).str(host).str(data_store),
                StoppedTarget::Host { host, .. } => key.byte(STOPPED_HOST).str(host),
            },
            Self::MetricsMissing { target } => match target {
                MetricsMissingTarget::Sensor(sensor) => sensor.write(key.byte(SENSOR)),
                MetricsMissingTarget::Host { host } => key.byte(HOST).str(host),
            },
            // The installation is the only target.
            Self::BackupSetOverdue { .. } | Self::BackupDeltaOverdue { .. } => key,
            Self::BackupDataIncomplete { host, data, .. } => {
                key.str(host).byte(backup_data_number(*data))
            }
        }
    }

    /// Returns whether every fraction is a finite number.
    pub(super) fn is_finite(&self) -> bool {
        let finite = |value: &AlertValue<f64>| {
            [value.opening, value.worst]
                .into_iter()
                .flatten()
                .all(f64::is_finite)
        };
        match self {
            Self::CpuUsage { percent, .. }
            | Self::MemoryUsage { percent, .. }
            | Self::DiskUsage { percent, .. }
            | Self::ReceiveErrors { percent, .. }
            | Self::CaptureLoss { percent, .. }
            | Self::UnsentRecords { percent, .. } => finite(percent),
            Self::StorageLoss {
                percent, channels, ..
            } => finite(percent) && channels.iter().all(|loss| loss.percent.is_finite()),
            Self::PacketRetention { hours, .. } => finite(hours),
            Self::LinkDown { .. }
            | Self::NoTraffic { .. }
            | Self::ComponentStopped { .. }
            | Self::NoDataStoreConnection { .. }
            | Self::MetricsMissing { .. }
            | Self::Clock { .. }
            | Self::BackupSetOverdue { .. }
            | Self::BackupDeltaOverdue { .. }
            | Self::BackupDataIncomplete { .. } => true,
        }
    }
}

impl StoppedTarget {
    fn set_cause(&mut self, new: AlertCause) -> bool {
        match (self, new) {
            (
                Self::Component { cause, .. } | Self::DataStore { cause, .. },
                AlertCause::Component(new),
            ) => *cause = new,
            (Self::Host { cause, .. }, AlertCause::Host(new)) => *cause = new,
            _ => return false,
        }
        true
    }
}

impl AlertSensor {
    fn write(&self, key: KeyWriter) -> KeyWriter {
        key.str(&self.host).str(&self.sensor)
    }
}

impl AlertPort {
    fn write(&self, key: KeyWriter) -> KeyWriter {
        key.str(&self.host).str(&self.sensor).str(&self.port)
    }
}

/// The setting of one level of a kind of alert.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
pub struct AlertThreshold {
    /// Whether the level is on.
    pub on: bool,
    /// The value at which the level begins, in the unit that
    /// [`AlertThresholdTable`](crate::AlertThresholdTable) states for the kind.
    /// `None` for a level that has no value to set.
    pub value: Option<f64>,
}

impl AlertThreshold {
    /// Returns a level that is on, with a value.
    #[must_use]
    pub fn at(value: f64) -> Self {
        Self {
            on: true,
            value: Some(value),
        }
    }

    /// Returns a level that is on or off and has no value to set.
    #[must_use]
    pub fn switch(on: bool) -> Self {
        Self { on, value: None }
    }
}

/// The settings of the levels of one kind of alert. A level is `None` if the kind
/// does not have it.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct AlertThresholds {
    /// The warning level.
    pub warning: Option<AlertThreshold>,
    /// The critical level.
    pub critical: Option<AlertThreshold>,
}

/// Why an alert closed.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum AlertCloseReason {
    /// The value is back.
    Recovered,
    /// The alerts of the host were paused.
    AlertsPaused,
    /// The thresholds changed.
    ThresholdsChanged,
    /// The target is gone.
    TargetGone,
    /// The customer of the target changed.
    CustomerChanged,
    /// A larger cause explains it.
    LargerCause,
}

/// When and why an alert closed.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AlertClosing {
    /// The time, in nanoseconds since the Unix epoch, UTC.
    pub time: i64,
    /// The reason.
    pub reason: AlertCloseReason,
}

/// An alert to open.
#[derive(Clone, Debug, PartialEq)]
pub struct NewAlert {
    /// The customer the alert belongs to, or `None`.
    pub customer_id: Option<u32>,
    /// The level.
    pub level: AlertLevel,
    /// The kind, with the target and the values.
    pub condition: AlertCondition,
    /// The thresholds in effect. An alert about the backups has none.
    pub thresholds: AlertThresholds,
    /// The time of the last value, in nanoseconds since the Unix epoch, UTC. It
    /// can come from the clock of a sensor.
    pub last_value: i64,
    /// When the alert opens by the server's clock, in nanoseconds since the Unix
    /// epoch, UTC.
    pub opened: i64,
}

/// A stored alert.
///
/// All times are in nanoseconds since the Unix epoch, UTC.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Alert {
    /// The number that the table assigned. No other alert is ever given the same,
    /// also after this one is deleted, unless a backup is restored: see
    /// [`AlertTable`](crate::AlertTable).
    pub number: u64,
    /// The customer the alert belongs to, or `None`.
    pub customer_id: Option<u32>,
    /// The current level; for a closed alert, the one it closed from.
    pub level: AlertLevel,
    /// The highest level the alert had.
    pub highest_level: AlertLevel,
    /// The kind, with the target and the values.
    pub condition: AlertCondition,
    /// The thresholds in effect when the alert opened.
    pub thresholds: AlertThresholds,
    /// The time of the last value, which tells how old the state of an open alert
    /// is. It can come from the clock of a sensor.
    pub last_value: i64,
    /// When the alert opened, by the server's clock.
    pub opened: i64,
    /// When and why the alert closed, or `None` if it is open.
    pub closed: Option<AlertClosing>,
}

impl Alert {
    /// Returns the place of the alert in the order of
    /// [`AlertTable::list`](crate::AlertTable::list), to go on after it.
    #[must_use]
    pub fn position(&self) -> AlertPosition {
        AlertPosition {
            opened: self.opened,
            number: self.number,
        }
    }
}

/// The place of an alert among all others by the time of opening; those that
/// opened at the same time are in order of their numbers.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub struct AlertPosition {
    /// When the alert opened, in nanoseconds since the Unix epoch, UTC.
    pub opened: i64,
    /// The number of the alert.
    pub number: u64,
}

/// What happened to an alert.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum AlertEventKind {
    /// It opened.
    Opened,
    /// Its level changed.
    LevelChanged,
    /// It closed.
    Closed(AlertCloseReason),
}

/// An event of an alert: its opening, a change of its level, or its closing.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AlertEvent {
    /// The number of the event over all alerts. See
    /// [`AlertTable`](crate::AlertTable) for what it guarantees.
    pub number: u64,
    /// The number of the alert.
    pub alert: u64,
    /// When it happened, in nanoseconds since the Unix epoch, UTC.
    pub time: i64,
    /// The level of the alert after the event; for a closing, the one it closed
    /// from.
    pub level: AlertLevel,
    /// What happened.
    pub kind: AlertEventKind,
}

/// A worst value to set, of the kinds of alert that have it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum AlertWorst {
    /// Percent: CPU, memory and disk usage, receive errors, capture loss and
    /// storage loss.
    Percent(f64),
    /// Unsent traffic records. `None` leaves the worst value as it is.
    UnsentRecords {
        /// The number of records.
        records: Option<u64>,
        /// Their share in the records created, in percent.
        percent: Option<f64>,
    },
    /// Hours: packet retention.
    Hours(f64),
    /// The offset of a clock, in microseconds.
    OffsetMicros(i64),
}

/// A cause to set, of the kinds and targets of alert that have it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AlertCause {
    /// Packet retention.
    PacketRetention(PacketRetentionCause),
    /// Component stopped, for a component or a Data Store.
    Component(ComponentStopCause),
    /// Component stopped, for the host itself.
    Host(HostStopCause),
    /// Clock.
    Clock(ClockCause),
}

/// A change of an open alert. What is `None` stays as it is.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AlertChange {
    /// The level.
    pub level: Option<AlertLevel>,
    /// The worst value.
    pub worst: Option<AlertWorst>,
    /// The time of the last value, in nanoseconds since the Unix epoch, UTC.
    pub last_value: Option<i64>,
    /// The cause.
    pub cause: Option<AlertCause>,
    /// The channels over the threshold of an alert for storage loss, in place of
    /// the earlier ones.
    pub channels: Option<Vec<AlertChannelLoss>>,
}

impl AlertCondition {
    /// Sets the worst value, the cause and the channels that `change` names.
    /// Returns `false`, with the condition possibly changed in part, if it does
    /// not have one of them.
    pub(super) fn apply(&mut self, change: &AlertChange) -> bool {
        change.worst.is_none_or(|worst| self.set_worst(worst))
            && change.cause.is_none_or(|cause| self.set_cause(cause))
            && change.channels.as_ref().is_none_or(|new| match self {
                Self::StorageLoss { channels, .. } => {
                    channels.clone_from(new);
                    true
                }
                _ => false,
            })
    }

    fn set_worst(&mut self, worst: AlertWorst) -> bool {
        match (self, worst) {
            (
                Self::CpuUsage { percent, .. }
                | Self::MemoryUsage { percent, .. }
                | Self::DiskUsage { percent, .. }
                | Self::ReceiveErrors { percent, .. }
                | Self::CaptureLoss { percent, .. }
                | Self::StorageLoss { percent, .. },
                AlertWorst::Percent(value),
            ) => percent.worst = Some(value),
            (
                Self::UnsentRecords {
                    records, percent, ..
                },
                AlertWorst::UnsentRecords {
                    records: new_records,
                    percent: new_percent,
                },
            ) => {
                records.worst = new_records.or(records.worst);
                percent.worst = new_percent.or(percent.worst);
            }
            (Self::PacketRetention { hours, .. }, AlertWorst::Hours(value)) => {
                hours.worst = Some(value);
            }
            (Self::Clock { offset_micros, .. }, AlertWorst::OffsetMicros(value)) => {
                offset_micros.worst = Some(value);
            }
            _ => return false,
        }
        true
    }

    fn set_cause(&mut self, new: AlertCause) -> bool {
        match (self, new) {
            (Self::PacketRetention { cause, .. }, AlertCause::PacketRetention(new)) => *cause = new,
            (Self::ComponentStopped { target }, new) => return target.set_cause(new),
            (Self::Clock { cause, .. }, AlertCause::Clock(new)) => *cause = new,
            _ => return false,
        }
        true
    }
}
