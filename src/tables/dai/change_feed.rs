//! The change feed of device identification (DAI): one list per customer of
//! the changes observations make, of the coverage alerts of its sites and of
//! the devices and the members of privileged groups that come to match a check,
//! numbered in the order they are written.
//!
//! Two column families hold it:
//!
//! - `dai change feed`, keyed by (customer, sequence number): a change with
//!   the time it was recorded and the time it was observed;
//! - `dai change feed heads`, keyed by customer: the customer's last
//!   sequence number, which outlives the changes retention deletes.
//!
//! The history of a device (`dai device changes`) is keyed by device and
//! timed by observation, so a late observation writes an entry in the past.
//! The feed instead numbers what it gets in commit order, so that a reader
//! continues from the last number it saw.
//!
//! # Sequence numbers
//!
//! A change gets the larger of the customer's last number plus 1 and "now"
//! in microseconds, in the transaction that makes the change, which reads
//! the customer's head row for update and writes it back. Two transactions
//! writing changes of one customer therefore conflict, and the one that
//! commits later numbers above the other. The part of "now" keeps a store
//! restored from a backup above the numbers it gave after that backup.
//!
//! A change keeps its number and what it says until retention deletes it, but for
//! the first use of a device by a logon session: if that turns out to be no
//! session of its own, its change gets the time of another use or is deleted (see
//! `host_logon::taken_back`).
//!
//! # Stored rows
//!
//! Rows are stored with `bincode`, which writes the position of a variant
//! and no field names. Adding, removing, reordering or changing a variant or
//! a field of [`FeedChange`] or of an enum it holds can make stored rows
//! unreadable, but for a variant added after the last one. The thirteen kinds are the
//! four of [`push_created`] and
//! [`push_classification`], a new service, a new version of SSH server
//! software, the first use of a device by an account, privileged or not, the
//! conflict of [`Dai::record_conflict`], the observations left out of a slot (see
//! `cut_slot`), the two of a coverage evaluation (see `coverage`) and that of the
//! evaluation of the checks (see `check`), which has two variants:
//! [`FeedChange::CheckMatched`] for a device and
//! [`FeedChange::AccountCheckMatched`] for a member of a privileged group. No device
//! name, account name or identifier value is stored, and no SID but that of the group.
//!
//! What a read adds to a change is not stored: the current ids and names, and whether
//! a detection covers a new service (see `port_alert`).
//!
//! # Self-reports
//!
//! The kinds of [`push_classification`] are written for an observation and for
//! a host state table (see `self_report`), whose observed time is that of the
//! change. What only an endpoint starting or ceasing to report on a device
//! changes is written by neither.
//!
//! # Learning periods
//!
//! Three periods of 7 days hold back a change an observation or a table makes,
//! never the rows it is about, so what is first seen in one is not reported
//! afterwards:
//! that of the customer, from its last-enabled time, for every kind but an
//! opened conflict and the observations left out of a slot; that of the device, from
//! its creation, for services and software; and that of the account, from its first
//! seen time, for the devices it uses. No period holds back an opened conflict, because
//! the same devices would not report it again, nor observations left out, which tell of
//! the collection and not of what is new to it. An evaluation, of the coverage or the
//! checks, heeds only the customer's; see `coverage` and `check`.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result};
use review_protocol::types::DaiObservationKind;
use rocksdb::IteratorMode;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use super::{
    Dai, DaiCurrentIp, DaiIdentifierKind, DaiRead, DaiSettings, DaiTimeRange, KeyReader, KeyWriter,
    Snapshot, Txn,
    account::{AccountRow, account_key},
    cursor::DAY,
    customer_key,
    device::{DeviceRow, IdentifierKind, device_key},
    device_read::{DeviceBinding, current_ips},
    kind_from_number,
    port_alert::EndpointsOfDevices,
    retention::HistoryStarts,
};
use crate::classification::{
    DaiConfidence, DaiDeviceClassification, DaiDeviceRole, DaiDeviceType, DaiInferenceOrigin,
    DaiInferredField, DaiInferredRole, DaiOsFamily,
};

/// The most changes one
/// [`Store::dai_change_feed`](crate::Store::dai_change_feed) call returns.
pub const DAI_CHANGE_FEED_MAX_LIMIT: usize = 500;
/// The most rows one
/// [`Store::dai_change_feed`](crate::Store::dai_change_feed) call examines,
/// matching or not.
pub const DAI_CHANGE_FEED_MAX_EXAMINED: usize = 10_000;
/// The length of each learning period: 7 days.
const LEARNING_PERIOD: i64 = 7 * DAY;
/// The number of nanoseconds in a microsecond.
const NANOS_PER_MICRO: i64 = 1_000;

/// A refusal of a read of the change feed, returned inside `anyhow::Error`
/// so callers can use `downcast_ref`.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum DaiFeedError {
    /// The limit is not between 1 and [`DAI_CHANGE_FEED_MAX_LIMIT`].
    #[error("a change feed read returns 1 to {DAI_CHANGE_FEED_MAX_LIMIT} changes, not {limit}")]
    InvalidLimit { limit: usize },
}

/// The order a change feed is read in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DaiFeedOrder {
    /// By increasing sequence number.
    OldestFirst,
    /// By decreasing sequence number.
    NewestFirst,
}

/// The changes one [`Store::dai_change_feed`](crate::Store::dai_change_feed)
/// call reads.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiFeedRequest {
    pub order: DaiFeedOrder,
    /// The sequence number to continue from in `order`, itself excluded;
    /// `None` starts at the end `order` names.
    pub from: Option<u64>,
    /// The most changes to return, 1 to [`DAI_CHANGE_FEED_MAX_LIMIT`].
    pub limit: usize,
    /// The kinds to return; `None` returns every kind.
    pub kinds: Option<Vec<DaiFeedChangeKind>>,
    /// The recorded times to return, both ends included; `None` returns
    /// every time.
    pub recorded: Option<DaiTimeRange>,
}

/// A page of a customer's change feed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiFeedPage {
    /// The matching changes, in the order asked for.
    pub changes: Vec<DaiFeedEntry>,
    /// The number to continue from: that of the last row examined if any
    /// row, matching or not, lies beyond it, else `None`.
    pub next_number: Option<u64>,
    /// The customer's last sequence number, 0 if it never had a change. It
    /// stays when retention deletes the changes.
    pub last_number: u64,
}

/// A change of a customer's change feed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiFeedEntry {
    /// The sequence number, which increases in the order the customer's
    /// changes are written. Numbers are not consecutive.
    pub number: u64,
    /// When the operation that made the change ran, in nanoseconds since the
    /// UNIX epoch.
    pub recorded_at: i64,
    /// The time of the observation that made the change, in nanoseconds
    /// since the UNIX epoch; a late observation has an old one. A change of
    /// a coverage evaluation, or of one of the checks, has its recorded time, and
    /// [`ObservationsLeftOut`](DaiFeedChange::ObservationsLeftOut) the start of its
    /// slot.
    pub observed_at: i64,
    pub change: DaiFeedChange,
}

/// A device of a change, as it is when the feed is read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiFeedDevice {
    /// The current device id: a stored id that was merged away is followed
    /// to the device it now names.
    pub device: Uuid,
    /// `None` if the device has no name or no row is left of it.
    pub representative_name: Option<String>,
    /// The bindings in effect at the time of the read, as
    /// [`DaiDeviceListRow::current_ips`](crate::DaiDeviceListRow::current_ips)
    /// gives them; empty if no row is left of the device.
    pub current_ips: Vec<DaiCurrentIp>,
}

/// An account of a change, as it is when the feed is read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiFeedAccount {
    /// The current account id: a stored id that was merged away is followed
    /// to the account it now names.
    pub account: Uuid,
    /// The canonical name; `None` if no row is left of the account.
    pub name: Option<String>,
}

/// What changed, with its devices and accounts as they are now.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DaiFeedChange {
    /// An observation created a device, also when it did because the
    /// identifier's evidence aged out on another device.
    NewDevice { device: DaiFeedDevice },
    /// The type of a device changed from one value to another. Not reported if
    /// an endpoint reported exactly one of the two, as when an endpoint is
    /// installed: that is no change of the device.
    DeviceTypeChanged {
        device: DaiFeedDevice,
        before: DaiDeviceType,
        after: DaiDeviceType,
    },
    /// The OS family of a device changed from one value to another, with the
    /// same exception.
    OsChanged {
        device: DaiFeedDevice,
        before: DaiOsFamily,
        after: DaiOsFamily,
    },
    /// The roles of a device changed. A role an endpoint reports is left out if
    /// the device had no self-report before, one it reported if it has none
    /// after.
    RolesChanged {
        device: DaiFeedDevice,
        added: BTreeSet<DaiDeviceRole>,
        removed: BTreeSet<DaiDeviceRole>,
    },
    /// A device offers a service it was not seen offering before.
    ServiceNew {
        device: DaiFeedDevice,
        port: u16,
        /// The IP protocol number.
        protocol: u8,
        /// Whether a detection of the newly opened port is stored, at most 24 hours
        /// before or after the observed time, for an endpoint that was on the
        /// device then or is on it now. The detection often comes after the
        /// change, so a later read can say so where an earlier one did not.
        covered_by_detection: bool,
    },
    /// An SSH server of a device shows a version of a product that none of
    /// the device's SSH servers was seen with before.
    SoftwareVersionNew {
        device: DaiFeedDevice,
        product: String,
        version: String,
    },
    /// An account not privileged then was used on a device for the
    /// first time.
    AccountFirstDevice {
        account: DaiFeedAccount,
        device: DaiFeedDevice,
    },
    /// An account privileged then was used on a device for the first
    /// time.
    PrivilegedAccountFirstDevice {
        account: DaiFeedAccount,
        device: DaiFeedDevice,
    },
    /// Several devices claimed one identifier, or endpoints that are not one
    /// machine share a hardware identifier: an observation, or the report of an
    /// endpoint, created the conflict or added a device to it.
    ConflictOpened {
        /// The id of the conflict, as
        /// [`Store::dai_conflicts`](crate::Store::dai_conflicts) lists it
        /// while it is stored.
        conflict: Uuid,
        identifier_kind: DaiIdentifierKind,
        /// The current devices of the conflict, each once, ordered by the
        /// ids stored; devices merged since are one.
        devices: Vec<DaiFeedDevice>,
    },
    /// An evaluation of the checks found a device that matches one and did
    /// not before.
    CheckMatched {
        check: DaiDeviceCheck,
        device: DaiFeedDevice,
    },
    /// The coverage of a site was below the threshold in three evaluations
    /// in a row.
    CoverageLow {
        /// The site token.
        site: String,
        /// The coverage, a whole percent from 0 to 100.
        percent: u8,
        /// The threshold, a whole percent from 0 to 100.
        threshold: u8,
    },
    /// The coverage of a site reported low is at least 5 points above the
    /// threshold again, or 100 percent.
    CoverageRecovered {
        /// The site token.
        site: String,
        /// The coverage, a whole percent from 0 to 100.
        percent: u8,
        /// The threshold, a whole percent from 0 to 100.
        threshold: u8,
    },
    /// An evaluation of the checks found a member of a privileged group that
    /// matches one and did not before.
    ///
    /// This is a change about an account, not about a device, also if the account
    /// is not known: a reader can keep it from users who may not see accounts. Its
    /// kind is [`DaiFeedChangeKind::CheckMatched`], as that of a device.
    AccountCheckMatched {
        check: DaiDeviceCheck,
        /// The SID of the group. That of the member is never given.
        group: String,
        /// The account of the member; `None` if it was not known when the match was
        /// found.
        account: Option<DaiFeedAccount>,
    },
    /// An agent left observations out of a slot of a sensor and kind because of a
    /// limit over many devices or the whole slot, so what is known of any device
    /// then can be incomplete.
    ///
    /// A sensor and kind gets one such change in 24 hours, however many slots it is
    /// about. [`DaiCollectionStatus::cut_slots`](crate::DaiCollectionStatus::cut_slots)
    /// has all of them. Observations left out only because one device had too many
    /// make none.
    ObservationsLeftOut {
        sensor: String,
        kind: DaiObservationKind,
        slot_start: i64,
        /// How many were left out of the slot as the change was written. A later send
        /// of the slot can make it fewer, and does not change this.
        left_out: u64,
    },
}

/// The kind of a change of the change feed.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum DaiFeedChangeKind {
    NewDevice,
    DeviceTypeChanged,
    OsChanged,
    RolesChanged,
    ServiceNew,
    SoftwareVersionNew,
    AccountFirstDevice,
    PrivilegedAccountFirstDevice,
    ConflictOpened,
    /// Both [`DaiFeedChange::CheckMatched`] and
    /// [`DaiFeedChange::AccountCheckMatched`].
    CheckMatched,
    CoverageLow,
    CoverageRecovered,
    ObservationsLeftOut,
}

/// A check, one of six fixed rules a customer turns on with
/// [`Store::set_dai_check_settings`](crate::Store::set_dai_check_settings).
///
/// All but [`PrivilegedGroupAdded`](Self::PrivilegedGroupAdded) are matched by
/// devices, and only by active ones that are not ignored. A value of the
/// classification counts from the grade floor set on, as does one an operator
/// set; a lower one and a field in conflict count as absent.
///
/// It is stored in the change feed by position: see the module's note on
/// stored rows.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub enum DaiDeviceCheck {
    /// The end-of-support date of the device's OS is today (UTC) or earlier.
    ///
    /// The date is that of the applied pack's row of the OS name and version
    /// or, if there is none, of the OS name alone. Unless an operator set the
    /// value the row was found by, an input seen within the last 30 days has
    /// to give it, and user agents alone do not count beside a recent one of
    /// Windows 10. A match by the same name and version stays without a
    /// recent input. A value an endpoint reported needs no input, only that
    /// the os table it came from is usable, and a match by the same name and
    /// version stays without that too.
    EolOs,
    /// The network sees the device, but no endpoint was seen on it for the
    /// number of days set.
    ///
    /// It is for Windows, Linux and macOS devices that are a workstation, a
    /// server or of no known type, were created at least that many days ago
    /// and were seen since. The first of these steps that applies decides:
    ///
    /// 1. An endpoint of the device sent its latest status report in that time: the
    ///    device has an endpoint.
    /// 2. The device waits to be merged with another, or an endpoint tells that the
    ///    two may be one machine: it is counted as
    ///    [`DaiNotJudgedReason::EndpointUndecided`](crate::DaiNotJudgedReason).
    /// 3. An endpoint without a device reported an address the device held in that
    ///    time, while it held it: the device has an endpoint if at least one such
    ///    address was active at no more than one site in the last 30 days, and is
    ///    counted as [`DaiNotJudgedReason::SiteAmbiguous`](crate::DaiNotJudgedReason)
    ///    otherwise.
    /// 4. An endpoint of another device did, and the site of its report is undecided:
    ///    the device is counted as `SiteAmbiguous`. The site is decided if the
    ///    customer has one site in use, if a stored report of the endpoint has one
    ///    for that time, or if the network-to-site table gives one now.
    /// 5. Otherwise the device matches.
    ///
    /// The third step can still miss a device: if the interface table of an endpoint
    /// never arrived, the endpoint has no device, and a private address it reported
    /// elsewhere, such as at home, may be that of the device.
    EndpointMissing,
    /// The criticality of the device is critical and it has no owner.
    CriticalWithoutOwner,
    /// The type of the device is mobile and one of its current IPs is in a
    /// chosen range of the same site.
    MobileInServerRange,
    /// A member was added to a privileged group of a directory domain within the
    /// number of days set.
    ///
    /// It is matched by the members, once for each group, and never by a device:
    /// [`Store::dai_account_check_matches`](crate::Store::dai_account_check_matches)
    /// lists the matches. A member that is a group matches too, and the privilege an
    /// operator set for its account makes no difference. One that the first complete
    /// group table of the domain brought in has no time of addition and never
    /// matches.
    PrivilegedGroupAdded,
    /// A critical device that was heard before has not been heard for the number of
    /// hours set, although every sensor that heard it was watching.
    ///
    /// It is for devices whose criticality is critical and, if that is set, for those
    /// of the type server. A device is *heard* when it opens a connection or answers
    /// one; what others send to it, and a DNS answer that names it, count for nothing.
    /// The first of these steps that applies decides:
    ///
    /// 1. An endpoint of the device sent its latest status report in the last hours
    ///    set: the device is not silent.
    /// 2. No sensor has heard the device at an address it had, by a binding or fixed by
    ///    an operator: it is counted as
    ///    [`DaiNotJudgedReason::NeverHeard`](crate::DaiNotJudgedReason).
    /// 3. An endpoint of the device sent a status report more than those hours after a
    ///    sensor last heard the device. It was alive then and no sensor heard it, so it
    ///    is counted as
    ///    [`DaiNotJudgedReason::SensorDataMissing`](crate::DaiNotJudgedReason).
    /// 4. Each sensor that heard the device at most 30 days before it was last heard
    ///    has been the customer's since, has not left the site, itself or with a
    ///    channel, and has watched for those hours since the device was last heard: the
    ///    device matches. The time a sensor watched is without its outages, the slots it
    ///    did not deliver and those it left observations out of.
    /// 5. Otherwise the device does not match if it was heard in the last hours set, and
    ///    is counted as `SensorDataMissing` if not.
    ///
    /// A device that matches and can't be judged any more keeps its match, unless it was
    /// heard since. "Checks" in the module documentation of `dai` lists what the check
    /// can miss, and what it can report although the device is well.
    DeviceSilent,
}

/// The stored value of a `dai change feed` row, keyed by (customer, sequence
/// number).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct FeedRow {
    /// The "now" of the operation that wrote the change.
    pub(super) recorded_at: i64,
    /// The time the device's change entry gets: the observation's order-key
    /// time. That of an evaluation, of the coverage or the checks, is its
    /// "now", and that of observations left out the start of their slot.
    pub(super) observed_at: i64,
    pub(super) change: FeedChange,
}

/// A change as stored: [`DaiFeedChange`] with ids for the devices and
/// accounts.
///
/// The variants and their fields are fixed: see the module's note on stored
/// rows.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) enum FeedChange {
    NewDevice {
        device: Uuid,
    },
    DeviceTypeChanged {
        device: Uuid,
        before: DaiDeviceType,
        after: DaiDeviceType,
    },
    OsChanged {
        device: Uuid,
        before: DaiOsFamily,
        after: DaiOsFamily,
    },
    RolesChanged {
        device: Uuid,
        added: BTreeSet<DaiDeviceRole>,
        removed: BTreeSet<DaiDeviceRole>,
    },
    ServiceNew {
        device: Uuid,
        port: u16,
        protocol: u8,
    },
    SoftwareVersionNew {
        device: Uuid,
        product: String,
        version: String,
    },
    AccountFirstDevice {
        account: Uuid,
        device: Uuid,
    },
    PrivilegedAccountFirstDevice {
        account: Uuid,
        device: Uuid,
    },
    ConflictOpened {
        conflict: Uuid,
        identifier_kind: IdentifierKind,
        devices: BTreeSet<Uuid>,
    },
    CheckMatched {
        check: DaiDeviceCheck,
        device: Uuid,
    },
    CoverageLow {
        site: String,
        percent: u8,
        threshold: u8,
    },
    CoverageRecovered {
        site: String,
        percent: u8,
        threshold: u8,
    },
    AccountCheckMatched {
        check: DaiDeviceCheck,
        /// The SID of the group.
        group: String,
        account: Option<Uuid>,
    },
    ObservationsLeftOut {
        sensor: String,
        /// The number of the observation kind.
        kind: u8,
        slot_start: i64,
        left_out: u64,
    },
}

impl FeedChange {
    /// Returns the change that `account`, whose row is `row`, used `device` for the
    /// first time.
    pub(super) fn first_use(row: &AccountRow, account: Uuid, device: Uuid) -> Self {
        if row.is_privileged() {
            Self::PrivilegedAccountFirstDevice { account, device }
        } else {
            Self::AccountFirstDevice { account, device }
        }
    }

    fn kind(&self) -> DaiFeedChangeKind {
        match self {
            Self::NewDevice { .. } => DaiFeedChangeKind::NewDevice,
            Self::DeviceTypeChanged { .. } => DaiFeedChangeKind::DeviceTypeChanged,
            Self::OsChanged { .. } => DaiFeedChangeKind::OsChanged,
            Self::RolesChanged { .. } => DaiFeedChangeKind::RolesChanged,
            Self::ServiceNew { .. } => DaiFeedChangeKind::ServiceNew,
            Self::SoftwareVersionNew { .. } => DaiFeedChangeKind::SoftwareVersionNew,
            Self::AccountFirstDevice { .. } => DaiFeedChangeKind::AccountFirstDevice,
            Self::PrivilegedAccountFirstDevice { .. } => {
                DaiFeedChangeKind::PrivilegedAccountFirstDevice
            }
            Self::ConflictOpened { .. } => DaiFeedChangeKind::ConflictOpened,
            Self::CheckMatched { .. } | Self::AccountCheckMatched { .. } => {
                DaiFeedChangeKind::CheckMatched
            }
            Self::CoverageLow { .. } => DaiFeedChangeKind::CoverageLow,
            Self::CoverageRecovered { .. } => DaiFeedChangeKind::CoverageRecovered,
            Self::ObservationsLeftOut { .. } => DaiFeedChangeKind::ObservationsLeftOut,
        }
    }
}

/// Rows of a feed with their sequence numbers.
type NumberedRows = Vec<(u64, FeedRow)>;

pub(super) fn feed_key(customer: u32, number: u64) -> Vec<u8> {
    KeyWriter::default().u32(customer).u64(number).finish()
}

/// Decodes the key of a `dai change feed` row into its sequence number.
fn decode_feed_key(key: &[u8]) -> Result<u64> {
    let mut reader = KeyReader::new(key);
    reader.u32()?;
    let number = reader.u64()?;
    reader.finish()?;
    Ok(number)
}

/// Returns whether an observation, or an evaluation of the coverage or the
/// checks, at `observed_at` falls before the end of the learning period of a
/// customer with `settings`: 7 days from its last-enabled time. That of a
/// customer never enabled has not ended.
pub(super) fn is_learning(settings: &DaiSettings, observed_at: i64) -> bool {
    settings
        .last_enabled_time
        .is_none_or(|enabled| is_learning_since(enabled, observed_at))
}

/// Returns whether an observation at `observed_at` falls before the end of
/// the learning period that starts at `start`, the creation of a device or
/// the first seen time of an account.
pub(super) fn is_learning_since(start: i64, observed_at: i64) -> bool {
    observed_at < start.saturating_add(LEARNING_PERIOD)
}

/// Returns whether `grade` is medium or higher, as that of a value an
/// operator set, which has none, counts.
fn is_sure(grade: Option<DaiConfidence>) -> bool {
    grade.is_none_or(|grade| grade >= DaiConfidence::Medium)
}

/// Returns the values of `before` and `after` if both have one of grade
/// medium or higher, the two differ, and both or neither is self-reported. A
/// field in conflict has no value.
///
/// A value an endpoint reports in the place of one inferred before, or the other
/// way round, tells of the endpoint and not of a change of the device.
fn changed_value<T: Copy + PartialEq>(
    before: &DaiInferredField<T>,
    after: &DaiInferredField<T>,
) -> Option<(T, T)> {
    let sure = |field: &DaiInferredField<T>| {
        field
            .inferred
            .as_ref()
            .filter(|inferred| is_sure(inferred.grade))
            .map(|inferred| (inferred.value, is_self_reported(inferred.origin)))
    };
    let ((before, was_reported), (after, is_reported)) = (sure(before)?, sure(after)?);
    (before != after && was_reported == is_reported).then_some((before, after))
}

fn is_self_reported(origin: DaiInferenceOrigin) -> bool {
    origin == DaiInferenceOrigin::SelfReport
}

/// Returns the roles of `classification` of grade medium or higher that
/// `other`, the classification it replaces or that replaces it, has not.
///
/// A self-reported one is left out if `other` used no self-report: the endpoint
/// told of it when it came, or no longer does.
fn roles_missing_in(
    classification: &DaiDeviceClassification,
    other: &DaiDeviceClassification,
) -> BTreeSet<DaiDeviceRole> {
    let sure = |entry: &&DaiInferredRole| is_sure(entry.grade);
    let others: BTreeSet<_> = other
        .roles
        .iter()
        .filter(sure)
        .map(|entry| entry.role)
        .collect();
    classification
        .roles
        .iter()
        .filter(sure)
        .filter(|entry| !others.contains(&entry.role))
        .filter(|entry| other.self_report.is_some() || !is_self_reported(entry.origin))
        .map(|entry| entry.role)
        .collect()
}

/// Adds to `changes` that an observation created `device`.
pub(super) fn push_created(changes: &mut Vec<FeedChange>, device: Uuid) {
    changes.push(FeedChange::NewDevice { device });
}

/// Adds to `changes` what an observation, or a host state table, changed of
/// the type, the OS family and the roles of `device`, whose stored
/// classification `before` it replaces by `after`.
///
/// A change that comes only from an endpoint starting or ceasing to report on
/// the device is none: see [`changed_value`] and [`roles_missing_in`].
///
/// It adds nothing if `before` was computed with another pack version, or
/// with none or never while a pack is applied now, since the difference may
/// come from the pack. That does not hold for a device the observation
/// `created`, which had no classification a pack could have changed.
pub(super) fn push_classification(
    changes: &mut Vec<FeedChange>,
    device: Uuid,
    created: bool,
    before: &DaiDeviceClassification,
    after: &DaiDeviceClassification,
) {
    if !created && before.pack_version != after.pack_version {
        return;
    }
    if let Some((before, after)) = changed_value(&before.device_type, &after.device_type) {
        changes.push(FeedChange::DeviceTypeChanged {
            device,
            before,
            after,
        });
    }
    if let Some((before, after)) = changed_value(&before.os_family, &after.os_family) {
        changes.push(FeedChange::OsChanged {
            device,
            before,
            after,
        });
    }
    let added = roles_missing_in(after, before);
    let removed = roles_missing_in(before, after);
    if !added.is_empty() || !removed.is_empty() {
        changes.push(FeedChange::RolesChanged {
            device,
            added,
            removed,
        });
    }
}

impl Dai<'_> {
    /// Appends `changes`, observed at `observed_at`, to the customer's
    /// change feed within `txn`, the transaction that makes them, at `now`.
    ///
    /// It reads the customer's head row for update and writes it back, so
    /// two transactions appending to one feed conflict.
    pub(super) fn append_changes(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        now: i64,
        observed_at: i64,
        changes: Vec<FeedChange>,
    ) -> Result<()> {
        if changes.is_empty() {
            return Ok(());
        }
        let head = customer_key(customer);
        let mut last: u64 = Self::get_row(txn, &self.change_feed_heads, &head)?.unwrap_or_default();
        // A "now" before the epoch has no number of its own.
        let floor = u64::try_from(now.div_euclid(NANOS_PER_MICRO)).unwrap_or_default();
        for change in changes {
            last = last
                .checked_add(1)
                .context("the DAI change feed has no sequence number left")?
                .max(floor);
            Self::put_row(
                txn,
                &self.change_feed,
                &feed_key(customer, last),
                &FeedRow {
                    recorded_at: now,
                    observed_at,
                    change,
                },
            )?;
        }
        Self::put_row(txn, &self.change_feed_heads, &head, &last)
    }

    /// Returns the changes of the first use of a device by an account in the
    /// customer's change feed, with their sequence numbers, as `txn` sees them.
    /// The scan is not tracked.
    pub(super) fn first_uses_in(&self, txn: &Txn<'_>, customer: u32) -> Result<NumberedRows> {
        let mut opts = rocksdb::ReadOptions::default();
        opts.set_iterate_range(rocksdb::PrefixRange(customer_key(customer)));
        let mut rows = Vec::new();
        for entry in txn.iter_rows(&self.change_feed, opts, IteratorMode::Start) {
            let (key, value) = entry.context("cannot read the DAI change feed")?;
            let row: FeedRow = super::super::deserialize(&value)?;
            if matches!(
                row.change,
                FeedChange::AccountFirstDevice { .. }
                    | FeedChange::PrivilegedAccountFirstDevice { .. }
            ) {
                rows.push((decode_feed_key(&key)?, row));
            }
        }
        Ok(rows)
    }

    /// Gives, within `txn`, the change `number` of the customer's change feed the
    /// observed time `observed_at`, or deletes it if that is `None`. It does
    /// nothing if retention has deleted the change.
    pub(super) fn move_change(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        number: u64,
        observed_at: Option<i64>,
    ) -> Result<()> {
        let key = feed_key(customer, number);
        let Some(row) = Self::get_row::<FeedRow>(txn, &self.change_feed, &key)? else {
            return Ok(());
        };
        match observed_at {
            Some(observed_at) if observed_at == row.observed_at => Ok(()),
            Some(observed_at) => {
                let row = FeedRow { observed_at, ..row };
                Self::put_row(txn, &self.change_feed, &key, &row)
            }
            None => Self::delete_row(txn, &self.change_feed, &key),
        }
    }

    /// Returns the page `request` selects of the customer's change feed, at
    /// `now`, as [`Store::dai_change_feed`](crate::Store::dai_change_feed)
    /// describes.
    pub(crate) fn read_change_feed(
        &self,
        customer: u32,
        request: &DaiFeedRequest,
        now: i64,
    ) -> Result<DaiFeedPage> {
        if !(1..=DAI_CHANGE_FEED_MAX_LIMIT).contains(&request.limit) {
            return Err(DaiFeedError::InvalidLimit {
                limit: request.limit,
            }
            .into());
        }
        let snapshot = self.db.snapshot();
        #[cfg(test)]
        super::unknown_fingerprints::run_after_read_snapshot_hook(self.db);
        let last_number =
            Self::value_in(&snapshot, &self.change_feed_heads, &customer_key(customer))?
                .unwrap_or_default();
        let (rows, next_number) = self.feed_rows(&snapshot, customer, request)?;
        let mut reader = FeedReader::new(self, &snapshot, customer, now);
        let changes = rows
            .into_iter()
            .map(|(number, row)| {
                Ok(DaiFeedEntry {
                    number,
                    recorded_at: row.recorded_at,
                    observed_at: row.observed_at,
                    change: reader.public_change(row.change, row.observed_at)?,
                })
            })
            .collect::<Result<_>>()?;
        Ok(DaiFeedPage {
            changes,
            next_number,
            last_number,
        })
    }

    /// Returns the matching rows `request` selects, with their numbers, and
    /// the number to continue from, if rows lie beyond the last one examined.
    fn feed_rows(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        request: &DaiFeedRequest,
    ) -> Result<(NumberedRows, Option<u64>)> {
        let mut opts = rocksdb::ReadOptions::default();
        opts.set_iterate_range(rocksdb::PrefixRange(customer_key(customer)));
        let mode = match request.order {
            DaiFeedOrder::OldestFirst => {
                if let Some(from) = request.from {
                    let Some(first) = from.checked_add(1) else {
                        return Ok((Vec::new(), None));
                    };
                    opts.set_iterate_lower_bound(feed_key(customer, first));
                }
                IteratorMode::Start
            }
            DaiFeedOrder::NewestFirst => {
                if let Some(from) = request.from {
                    // The upper bound is exclusive.
                    opts.set_iterate_upper_bound(feed_key(customer, from));
                }
                IteratorMode::End
            }
        };
        let mut rows = Vec::new();
        let mut last_examined = None;
        for (examined, entry) in snapshot
            .iter_rows(&self.change_feed, opts, mode)
            .enumerate()
        {
            let (key, value) = entry.context("cannot read the DAI change feed")?;
            if rows.len() == request.limit || examined == DAI_CHANGE_FEED_MAX_EXAMINED {
                return Ok((rows, last_examined));
            }
            let number = decode_feed_key(&key)?;
            last_examined = Some(number);
            let row: FeedRow = super::super::deserialize(&value)?;
            if request
                .recorded
                .is_none_or(|range| (range.from..=range.to).contains(&row.recorded_at))
                && request
                    .kinds
                    .as_ref()
                    .is_none_or(|kinds| kinds.contains(&row.change.kind()))
            {
                rows.push((number, row));
            }
        }
        Ok((rows, None))
    }

    /// Returns the current account the stored id `account` names as `snapshot`
    /// holds it, only its id if no row is left of it.
    pub(super) fn feed_account(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        account: Uuid,
    ) -> Result<DaiFeedAccount> {
        let current = self.follow_account_aliases(snapshot, customer, account)?;
        let row: Option<AccountRow> =
            Self::value_in(snapshot, &self.accounts, &account_key(customer, current))?;
        Ok(DaiFeedAccount {
            account: current,
            name: row.map(|row| row.name),
        })
    }

    /// Deletes the changes recorded before their customer's history in
    /// `starts`. The head rows stay, so numbers never start over.
    pub(super) fn expire_change_feed(&self, starts: &HistoryStarts) -> Result<()> {
        self.delete_expired(&self.change_feed, starts, |value| {
            Ok(super::super::deserialize::<FeedRow>(value)?.recorded_at)
        })
    }
}

/// Returns the current device `device` of the row `row`, `None` if none is
/// left of it, and the bindings `bindings`, as a read at `now` gives it.
pub(super) fn feed_device(
    device: Uuid,
    row: Option<&DeviceRow>,
    bindings: &[DeviceBinding],
    now: i64,
) -> DaiFeedDevice {
    DaiFeedDevice {
        device,
        representative_name: row
            .and_then(DeviceRow::representative_name)
            .map(str::to_string),
        current_ips: current_ips(bindings, now),
    }
}

/// The devices and accounts of one read of a change feed, or the devices of
/// one read of the conflicts or of the matches of a check, each read once.
pub(super) struct FeedReader<'r, 'd> {
    dai: &'r Dai<'d>,
    snapshot: &'r Snapshot<'d>,
    customer: u32,
    now: i64,
    /// The devices read so far, by stored id.
    devices: BTreeMap<Uuid, DaiFeedDevice>,
    /// The accounts read so far, by stored id.
    accounts: BTreeMap<Uuid, DaiFeedAccount>,
    /// The endpoints of the devices, read for the first new service.
    endpoints: Option<EndpointsOfDevices>,
}

impl<'r, 'd> FeedReader<'r, 'd> {
    /// Returns a reader of the customer's devices and accounts as `snapshot`
    /// holds them, with the devices' addresses at `now`, that has read none
    /// yet.
    pub(super) fn new(
        dai: &'r Dai<'d>,
        snapshot: &'r Snapshot<'d>,
        customer: u32,
        now: i64,
    ) -> Self {
        Self {
            dai,
            snapshot,
            customer,
            now,
            devices: BTreeMap::new(),
            accounts: BTreeMap::new(),
            endpoints: None,
        }
    }

    /// Returns the current device the stored id `device` names, only its id
    /// if no row is left of it.
    pub(super) fn device(&mut self, device: Uuid) -> Result<DaiFeedDevice> {
        if let Some(found) = self.devices.get(&device) {
            return Ok(found.clone());
        }
        let (dai, snapshot, customer) = (self.dai, self.snapshot, self.customer);
        let current = dai.current_or_same(snapshot, customer, device)?;
        let row: Option<DeviceRow> =
            Dai::value_in(snapshot, &dai.devices, &device_key(customer, current))?;
        let bindings = match row {
            Some(_) => dai.device_bindings_in(snapshot, customer, current)?,
            None => Vec::new(),
        };
        let found = feed_device(current, row.as_ref(), &bindings, self.now);
        self.devices.insert(device, found.clone());
        Ok(found)
    }

    /// Returns the current account the stored id `account` names, only its
    /// id if no row is left of it.
    fn account(&mut self, account: Uuid) -> Result<DaiFeedAccount> {
        if let Some(found) = self.accounts.get(&account) {
            return Ok(found.clone());
        }
        let found = self
            .dai
            .feed_account(self.snapshot, self.customer, account)?;
        self.accounts.insert(account, found.clone());
        Ok(found)
    }

    /// Returns whether a detection covers that `device`, a current one, was first
    /// seen offering `service`, an IP protocol number and a port, at `observed_at`.
    fn is_covered(&mut self, device: Uuid, service: (u8, u16), observed_at: i64) -> Result<bool> {
        let (dai, snapshot, customer) = (self.dai, self.snapshot, self.customer);
        let endpoints = match &mut self.endpoints {
            Some(endpoints) => endpoints,
            none => none.insert(dai.endpoints_of_devices(snapshot, customer)?),
        };
        dai.is_service_covered(
            snapshot,
            customer,
            endpoints,
            (device, service),
            observed_at,
        )
    }

    /// Returns the current devices the stored ids `devices` name, in the
    /// order of the ids, a device several of them name once.
    pub(super) fn get_each_once(&mut self, devices: BTreeSet<Uuid>) -> Result<Vec<DaiFeedDevice>> {
        let mut current: Vec<DaiFeedDevice> = Vec::with_capacity(devices.len());
        for device in devices {
            let found = self.device(device)?;
            if current.iter().all(|held| held.device != found.device) {
                current.push(found);
            }
        }
        Ok(current)
    }

    /// Returns `change`, observed at `observed_at`, with its devices and accounts as
    /// they are now.
    #[allow(clippy::too_many_lines)] // One arm per change.
    fn public_change(&mut self, change: FeedChange, observed_at: i64) -> Result<DaiFeedChange> {
        Ok(match change {
            FeedChange::NewDevice { device } => DaiFeedChange::NewDevice {
                device: self.device(device)?,
            },
            FeedChange::DeviceTypeChanged {
                device,
                before,
                after,
            } => DaiFeedChange::DeviceTypeChanged {
                device: self.device(device)?,
                before,
                after,
            },
            FeedChange::OsChanged {
                device,
                before,
                after,
            } => DaiFeedChange::OsChanged {
                device: self.device(device)?,
                before,
                after,
            },
            FeedChange::RolesChanged {
                device,
                added,
                removed,
            } => DaiFeedChange::RolesChanged {
                device: self.device(device)?,
                added,
                removed,
            },
            FeedChange::ServiceNew {
                device,
                port,
                protocol,
            } => {
                let device = self.device(device)?;
                let service = (protocol, port);
                DaiFeedChange::ServiceNew {
                    covered_by_detection: self.is_covered(device.device, service, observed_at)?,
                    device,
                    port,
                    protocol,
                }
            }
            FeedChange::SoftwareVersionNew {
                device,
                product,
                version,
            } => DaiFeedChange::SoftwareVersionNew {
                device: self.device(device)?,
                product,
                version,
            },
            FeedChange::AccountFirstDevice { account, device } => {
                DaiFeedChange::AccountFirstDevice {
                    account: self.account(account)?,
                    device: self.device(device)?,
                }
            }
            FeedChange::PrivilegedAccountFirstDevice { account, device } => {
                DaiFeedChange::PrivilegedAccountFirstDevice {
                    account: self.account(account)?,
                    device: self.device(device)?,
                }
            }
            FeedChange::ConflictOpened {
                conflict,
                identifier_kind,
                devices,
            } => DaiFeedChange::ConflictOpened {
                conflict,
                identifier_kind: identifier_kind.into(),
                devices: self.get_each_once(devices)?,
            },
            FeedChange::CheckMatched { check, device } => DaiFeedChange::CheckMatched {
                check,
                device: self.device(device)?,
            },
            FeedChange::CoverageLow {
                site,
                percent,
                threshold,
            } => DaiFeedChange::CoverageLow {
                site,
                percent,
                threshold,
            },
            FeedChange::CoverageRecovered {
                site,
                percent,
                threshold,
            } => DaiFeedChange::CoverageRecovered {
                site,
                percent,
                threshold,
            },
            FeedChange::AccountCheckMatched {
                check,
                group,
                account,
            } => DaiFeedChange::AccountCheckMatched {
                check,
                group,
                account: account.map(|account| self.account(account)).transpose()?,
            },
            FeedChange::ObservationsLeftOut {
                sensor,
                kind,
                slot_start,
                left_out,
            } => DaiFeedChange::ObservationsLeftOut {
                sensor,
                kind: kind_from_number(kind)
                    .with_context(|| format!("no DAI observation kind has the number {kind}"))?,
                slot_start,
                left_out,
            },
        })
    }
}
