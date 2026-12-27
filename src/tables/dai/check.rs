//! The checks of device identification (DAI): six fixed rules a customer
//! turns on to be told which devices need attention, and who was added to a
//! privileged group.
//!
//! Four column families hold them:
//!
//! - `dai check settings`, keyed by customer: the settings revision, and for
//!   each check whether it is on, its thresholds and its *baseline number*,
//!   which a save raises when it changes the check;
//! - `dai check matches`, keyed by (customer, check, device): a device that
//!   matches a check, with the first match time and the reason;
//! - `dai check account matches`, which holds the matches of
//!   `privileged_group_added`, the one check that no device matches: see
//!   `account_match`;
//! - `dai check state`, keyed by (customer, check): what the last finished
//!   evaluation of the check found, the baseline number of the last finished
//!   baseline, and the marks of the unfinished ones.
//!
//! What each check of the devices matches is in `judge`, and all that is special to
//! `privileged_group_added` in `account_match`: its matches, their part of the
//! evaluation and their read. This module holds the settings, the evaluation and the
//! reads.
//!
//! # Evaluation
//!
//! [`evaluate_checks`](Dai::evaluate_checks) judges every device from one
//! snapshot and then writes only what differs from the stored matches, in
//! transactions of at most [`DEVICES_PER_TRANSACTION`] devices. A new match
//! goes to the change feed in the transaction that adds its row, unless the
//! evaluation is a *baseline* of the check. What an evaluation found is
//! written last.
//!
//! A baseline that stopped halfway has to be a baseline again next time,
//! also if the learning period is over by then or another evaluation has
//! finished meanwhile. So before it writes any match, an evaluation puts a
//! mark of its own, in one transaction, on the state of every check it is a
//! baseline of, and a check with a mark is a baseline. The mark counts the
//! transactions the evaluation has written matches of the check in. It goes
//! when
//!
//! - the evaluation finishes the check, or
//! - another baseline does whose snapshot has the mark with the same count,
//!   and so all that the marked one has written.
//!
//! In the second case the marked evaluation may still be running, and would
//! go on to judge changed devices again and add matches the other did not
//! see. So an evaluation holds what it began as against the state in every
//! transaction: a baseline whose mark is gone starts over from a new
//! snapshot, and so does an evaluation that is no baseline once the check
//! has become one. Each time it does, another evaluation has got further.
//!
//! # Concurrency
//!
//! Every transaction of an evaluation reads the check settings, the
//! customer's DAI settings, and the rows and matches of the devices it
//! writes for, all for update (for those of `privileged_group_added` see
//! `account_match`):
//!
//! - A save of the check settings, or turning device identification off and
//!   on, starts the evaluation over; turning it off, and so a deletion of
//!   the customer, which removes the settings, stops it. A deletion removes
//!   the matches and states after the settings, when no evaluation can add
//!   one any more.
//! - A check whose state is no longer one the evaluation can go on with, as
//!   described above, starts it over, also if the check was cleared.
//! - A device whose version or whose stored match is no longer the one it was
//!   judged by is judged again in the transaction.
//! - A merge reads the match keys of every merged device for update, so it
//!   conflicts with an evaluation writing one of them.
//!
//! Clearing a check scans for matches until none is left, since a merge can
//! move one to a device whose key was passed already.

mod account_match;
mod judge;

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use anyhow::{Context, Result};
use ipnet::IpNet;
use jiff::civil::Date;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

pub use self::account_match::{DaiAccountMatch, DaiAccountMatchKey};
use self::judge::{Judge, Outcome, SensorPlaces, Subject};
use super::{
    Clock, Dai, DaiDeviceCheck, DaiFeedDevice, DaiPage, DaiPageRequest, DaiRead, DaiSettings,
    KeyReader, KeyWriter, Txn,
    change_feed::{FeedChange, FeedReader, is_learning},
    customer_key,
    device_read::page,
};
use crate::classification::{ClassificationTables, DaiConfidence, Matcher};

/// The least number of days `endpoint_missing` looks back.
pub const DAI_ENDPOINT_MISSING_MIN_DAYS: u32 = 1;
/// The most days `endpoint_missing` looks back.
pub const DAI_ENDPOINT_MISSING_MAX_DAYS: u32 = 30;
/// The least number of days `privileged_group_added` looks back.
pub const DAI_PRIVILEGED_GROUP_ADDED_MIN_DAYS: u32 = 1;
/// The most days `privileged_group_added` looks back.
pub const DAI_PRIVILEGED_GROUP_ADDED_MAX_DAYS: u32 = 30;
/// The most distinct ranges of `mobile_in_server_range`.
pub const DAI_SERVER_RANGES_MAX: usize = 100;
/// The least number of hours after which `device_silent` takes a device for silent.
pub const DAI_DEVICE_SILENT_MIN_HOURS: u32 = 1;
/// The most hours after which `device_silent` takes a device for silent.
pub const DAI_DEVICE_SILENT_MAX_HOURS: u32 = 720;
/// The number of days `endpoint_missing` and `privileged_group_added` look back
/// unless a customer sets another.
const DEFAULT_DAYS: u32 = 7;
/// The number of hours of `device_silent` unless a customer sets another.
const DEFAULT_SILENT_HOURS: u32 = 24;
/// The most devices, or members of a group, one transaction of an evaluation handles.
const DEVICES_PER_TRANSACTION: usize = 100;

impl DaiDeviceCheck {
    /// Every check.
    pub const ALL: [Self; 6] = [
        Self::EolOs,
        Self::EndpointMissing,
        Self::CriticalWithoutOwner,
        Self::MobileInServerRange,
        Self::PrivilegedGroupAdded,
        Self::DeviceSilent,
    ];
    /// The checks that devices match.
    const OF_DEVICES: [Self; 5] = [
        Self::EolOs,
        Self::EndpointMissing,
        Self::CriticalWithoutOwner,
        Self::MobileInServerRange,
        Self::DeviceSilent,
    ];

    /// Returns the byte the keys hold for the check.
    fn number(self) -> u8 {
        match self {
            Self::EolOs => 1,
            Self::EndpointMissing => 2,
            Self::CriticalWithoutOwner => 3,
            Self::MobileInServerRange => 4,
            Self::PrivilegedGroupAdded => 5,
            Self::DeviceSilent => 6,
        }
    }

    /// Returns the least and the most days the check looks back, `None` if it has no
    /// such threshold.
    fn day_limits(self) -> Option<(u32, u32)> {
        match self {
            Self::EndpointMissing => {
                Some((DAI_ENDPOINT_MISSING_MIN_DAYS, DAI_ENDPOINT_MISSING_MAX_DAYS))
            }
            Self::PrivilegedGroupAdded => Some((
                DAI_PRIVILEGED_GROUP_ADDED_MIN_DAYS,
                DAI_PRIVILEGED_GROUP_ADDED_MAX_DAYS,
            )),
            Self::EolOs
            | Self::CriticalWithoutOwner
            | Self::MobileInServerRange
            | Self::DeviceSilent => None,
        }
    }
}

/// The least grade of a classification value a check takes into account.
///
/// A value below it counts as absent, as a field in conflict does. A value an
/// operator set has no grade and always counts.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum DaiGradeFloor {
    #[default]
    Medium,
    High,
}

impl DaiGradeFloor {
    fn confidence(self) -> DaiConfidence {
        match self {
            Self::Medium => DaiConfidence::Medium,
            Self::High => DaiConfidence::High,
        }
    }
}

/// The settings of [`DaiDeviceCheck::EolOs`].
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaiEolOsSettings {
    pub enabled: bool,
    pub grade_floor: DaiGradeFloor,
}

/// The settings of [`DaiDeviceCheck::EndpointMissing`].
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaiEndpointMissingSettings {
    pub enabled: bool,
    /// The number of days without an endpoint after which a device matches,
    /// [`DAI_ENDPOINT_MISSING_MIN_DAYS`] to
    /// [`DAI_ENDPOINT_MISSING_MAX_DAYS`].
    pub days: u32,
    pub grade_floor: DaiGradeFloor,
}

/// The settings of [`DaiDeviceCheck::CriticalWithoutOwner`].
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaiCriticalWithoutOwnerSettings {
    pub enabled: bool,
}

/// The settings of [`DaiDeviceCheck::MobileInServerRange`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaiMobileInServerRangeSettings {
    pub enabled: bool,
    /// Up to [`DAI_SERVER_RANGES_MAX`] ranges. Their order, repeated ones
    /// and the host bits of a network make no difference; stored ones are
    /// ordered, each once and without host bits.
    pub ranges: Vec<DaiServerRange>,
    pub grade_floor: DaiGradeFloor,
}

/// A network of a site that holds servers.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct DaiServerRange {
    /// The site token.
    pub site: String,
    pub network: IpNet,
}

/// The settings of [`DaiDeviceCheck::PrivilegedGroupAdded`].
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaiPrivilegedGroupAddedSettings {
    pub enabled: bool,
    /// The number of days after its addition in which a member matches,
    /// [`DAI_PRIVILEGED_GROUP_ADDED_MIN_DAYS`] to
    /// [`DAI_PRIVILEGED_GROUP_ADDED_MAX_DAYS`].
    pub days: u32,
}

/// The settings of [`DaiDeviceCheck::DeviceSilent`].
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaiDeviceSilentSettings {
    pub enabled: bool,
    /// The number of hours the sensors have to have watched since they last heard a
    /// device before it matches, [`DAI_DEVICE_SILENT_MIN_HOURS`] to
    /// [`DAI_DEVICE_SILENT_MAX_HOURS`].
    pub hours: u32,
    /// Whether devices of the type server are judged too, and not only critical ones.
    pub include_servers: bool,
    /// The least grade of the type server. It makes no difference without
    /// `include_servers`.
    pub grade_floor: DaiGradeFloor,
}

/// Which of the six checks a customer has on, with their thresholds.
///
/// The [`Default`] is what a customer that never saved any has: `eol_os` and
/// `critical_without_owner` on, `endpoint_missing` off with 7 days,
/// `mobile_in_server_range` off without a range, `privileged_group_added` on
/// with 7 days, `device_silent` on with 24 hours for critical devices only, and every
/// grade floor medium.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaiChecks {
    pub eol_os: DaiEolOsSettings,
    pub endpoint_missing: DaiEndpointMissingSettings,
    pub critical_without_owner: DaiCriticalWithoutOwnerSettings,
    pub mobile_in_server_range: DaiMobileInServerRangeSettings,
    pub privileged_group_added: DaiPrivilegedGroupAddedSettings,
    pub device_silent: DaiDeviceSilentSettings,
}

impl Default for DaiChecks {
    fn default() -> Self {
        Self {
            eol_os: DaiEolOsSettings {
                enabled: true,
                grade_floor: DaiGradeFloor::Medium,
            },
            endpoint_missing: DaiEndpointMissingSettings {
                enabled: false,
                days: DEFAULT_DAYS,
                grade_floor: DaiGradeFloor::Medium,
            },
            critical_without_owner: DaiCriticalWithoutOwnerSettings { enabled: true },
            mobile_in_server_range: DaiMobileInServerRangeSettings {
                enabled: false,
                ranges: Vec::new(),
                grade_floor: DaiGradeFloor::Medium,
            },
            privileged_group_added: DaiPrivilegedGroupAddedSettings {
                enabled: true,
                days: DEFAULT_DAYS,
            },
            device_silent: DaiDeviceSilentSettings {
                enabled: true,
                hours: DEFAULT_SILENT_HOURS,
                include_servers: false,
                grade_floor: DaiGradeFloor::Medium,
            },
        }
    }
}

impl DaiChecks {
    /// Returns whether `check` is on.
    #[must_use]
    pub fn is_enabled(&self, check: DaiDeviceCheck) -> bool {
        match check {
            DaiDeviceCheck::EolOs => self.eol_os.enabled,
            DaiDeviceCheck::EndpointMissing => self.endpoint_missing.enabled,
            DaiDeviceCheck::CriticalWithoutOwner => self.critical_without_owner.enabled,
            DaiDeviceCheck::MobileInServerRange => self.mobile_in_server_range.enabled,
            DaiDeviceCheck::PrivilegedGroupAdded => self.privileged_group_added.enabled,
            DaiDeviceCheck::DeviceSilent => self.device_silent.enabled,
        }
    }

    /// Returns whether `check` has other settings in `other`, both being
    /// [`normalized`](Self::normalized).
    fn differs(&self, other: &Self, check: DaiDeviceCheck) -> bool {
        match check {
            DaiDeviceCheck::EolOs => self.eol_os != other.eol_os,
            DaiDeviceCheck::EndpointMissing => self.endpoint_missing != other.endpoint_missing,
            DaiDeviceCheck::CriticalWithoutOwner => {
                self.critical_without_owner != other.critical_without_owner
            }
            DaiDeviceCheck::MobileInServerRange => {
                self.mobile_in_server_range != other.mobile_in_server_range
            }
            DaiDeviceCheck::PrivilegedGroupAdded => {
                self.privileged_group_added != other.privileged_group_added
            }
            DaiDeviceCheck::DeviceSilent => self.device_silent != other.device_silent,
        }
    }

    /// Returns the checks with the ranges in the form they are stored in.
    fn normalized(&self) -> Self {
        let mut checks = self.clone();
        let ranges = &mut checks.mobile_in_server_range.ranges;
        for range in ranges.iter_mut() {
            range.network = range.network.trunc();
        }
        ranges.sort_unstable();
        ranges.dedup();
        checks
    }

    /// Checks the thresholds against their limits.
    fn check_limits(&self) -> Result<(), DaiCheckError> {
        for (check, days) in [
            (DaiDeviceCheck::EndpointMissing, self.endpoint_missing.days),
            (
                DaiDeviceCheck::PrivilegedGroupAdded,
                self.privileged_group_added.days,
            ),
        ] {
            if let Some((least, most)) = check.day_limits()
                && !(least..=most).contains(&days)
            {
                return Err(DaiCheckError::DaysOutOfRange { check, days });
            }
        }
        let hours = self.device_silent.hours;
        if !(DAI_DEVICE_SILENT_MIN_HOURS..=DAI_DEVICE_SILENT_MAX_HOURS).contains(&hours) {
            return Err(DaiCheckError::HoursOutOfRange { hours });
        }
        let count = self.mobile_in_server_range.ranges.len();
        if count > DAI_SERVER_RANGES_MAX {
            return Err(DaiCheckError::TooManyRanges { count });
        }
        Ok(())
    }
}

/// The check settings of a customer.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DaiCheckSettings {
    /// Raised by one by every save; 0 if there was none.
    pub revision: u64,
    pub checks: DaiChecks,
}

/// A refusal of a save of check settings, returned inside `anyhow::Error` so
/// callers can use `downcast_ref`. A refused save changes nothing.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum DaiCheckError {
    /// The expected revision is not the stored one.
    #[error("the expected revision is not the stored revision {stored}")]
    StaleRevision { stored: u64 },
    /// The number of days is not [`DAI_ENDPOINT_MISSING_MIN_DAYS`] to
    /// [`DAI_ENDPOINT_MISSING_MAX_DAYS`] for `EndpointMissing`, or not
    /// [`DAI_PRIVILEGED_GROUP_ADDED_MIN_DAYS`] to
    /// [`DAI_PRIVILEGED_GROUP_ADDED_MAX_DAYS`] for `PrivilegedGroupAdded`.
    #[error("the days of check {check:?} are out of range: {days}{}", day_range(*check))]
    DaysOutOfRange { check: DaiDeviceCheck, days: u32 },
    /// There are more than [`DAI_SERVER_RANGES_MAX`] distinct ranges.
    #[error("mobile_in_server_range takes at most {DAI_SERVER_RANGES_MAX} ranges, not {count}")]
    TooManyRanges { count: usize },
    /// The customer has no site of the token a range the save adds names.
    #[error("no site has token {site:?}")]
    UnknownRangeSite { site: String },
    /// The save turns on a check that has no source.
    #[error("check {check:?} cannot be turned on without a source")]
    NoSource { check: DaiDeviceCheck },
    /// The number of hours of `DeviceSilent` is not [`DAI_DEVICE_SILENT_MIN_HOURS`] to
    /// [`DAI_DEVICE_SILENT_MAX_HOURS`].
    #[error(
        "the hours of check DeviceSilent are out of range: {hours} is not \
         {DAI_DEVICE_SILENT_MIN_HOURS} to {DAI_DEVICE_SILENT_MAX_HOURS}"
    )]
    HoursOutOfRange { hours: u32 },
}

/// Returns the text that names the days `check` takes, empty if it takes none.
fn day_range(check: DaiDeviceCheck) -> String {
    check
        .day_limits()
        .map_or_else(String::new, |(least, most)| {
            format!(" is not {least} to {most}")
        })
}

/// Why a device matches a check.
///
/// It is stored by position, so a change of a variant or a field can make
/// stored rows unreadable.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum DaiCheckReason {
    /// The end-of-support row the device matches by.
    EolOs {
        os_name: String,
        /// The version of the row; `None` if the row covers every version.
        os_version: Option<String>,
        /// The end-of-support date.
        eol: Date,
    },
    /// The period no endpoint was seen in when the device first matched,
    /// both ends included, in nanoseconds since the UNIX epoch.
    EndpointMissing { from: i64, to: i64 },
    /// The device is critical and has no owner; there is nothing to add.
    CriticalWithoutOwner,
    /// An address of the device and the range of the same site holding it.
    MobileInServerRange {
        /// The site token of the address and of the range.
        site: String,
        ip: IpAddr,
        network: IpNet,
    },
    /// When a sensor last heard the device, in nanoseconds since the UNIX epoch.
    DeviceSilent { last_heard: i64 },
}

/// Why a check could not judge a device.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub enum DaiNotJudgedReason {
    /// `eol_os`: the device has neither an OS family nor an OS name.
    OsUnknown,
    /// `eol_os`: no end-of-support row covers what is known of the OS, or
    /// the evidence for the row found is not good enough.
    VersionUnknown,
    /// `endpoint_missing`: an endpoint reported an address of the device, but may
    /// have been at another site. Either it has no device, and each such address was
    /// active at two or more sites, or it is on another device, and the site of its
    /// report is undecided.
    SiteAmbiguous,
    /// `endpoint_missing`: the device waits to be merged with another, or an endpoint
    /// tells that the two may be one machine, so an endpoint of the other may be its
    /// own.
    EndpointUndecided,
    /// `device_silent`: no sensor has heard the device at an address it had, so there is
    /// no time to count from.
    NeverHeard,
    /// `device_silent`: the device was last heard long enough ago, but a sensor that
    /// heard it has not watched for as long since, is not the customer's any more or has
    /// left the site; or an endpoint of the device sent a status report long after a
    /// sensor last heard it. The silence tells nothing then.
    SensorDataMissing,
}

/// What the last finished evaluation of a check found.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaiCheckEvaluation {
    /// The time the evaluation was made at.
    pub evaluated_at: i64,
    /// The number of devices that matched; for `privileged_group_added` that of the
    /// members, one added to several groups counted once.
    pub matches: usize,
    /// The number of devices not judged, by reason; a reason that applied to
    /// none is absent.
    pub not_judged: BTreeMap<DaiNotJudgedReason, usize>,
}

/// A check of a customer as it is when it is read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiCheckStatus {
    pub check: DaiDeviceCheck,
    pub enabled: bool,
    /// Whether the check has what it judges by now.
    pub has_source: bool,
    /// The last finished evaluation; `None` for a check that is off, and
    /// after an evaluation found it off or without a source, until the next
    /// one that judges it finishes.
    pub last_evaluation: Option<DaiCheckEvaluation>,
}

/// The checks of a customer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiCustomerChecks {
    /// The settings, with the revision a save takes.
    pub settings: DaiCheckSettings,
    /// Each of the six checks, in the order of [`DaiDeviceCheck::ALL`].
    pub statuses: Vec<DaiCheckStatus>,
}

/// The place of a match in the list of a check's matches: that of the latest
/// first match time first, then by device id.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaiCheckMatchKey {
    pub first_matched_at: i64,
    pub device: Uuid,
}

/// A device that matches a check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiCheckMatch {
    /// The device as [`Store::dai_change_feed`](crate::Store::dai_change_feed)
    /// gives it.
    pub device: DaiFeedDevice,
    /// When an evaluation first found the match, in nanoseconds since the
    /// UNIX epoch. A device that stopped matching and matches again starts
    /// over.
    pub first_matched_at: i64,
    pub reason: DaiCheckReason,
}

/// The stored value of a `dai check settings` row.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct CheckSettingsRow {
    revision: u64,
    /// As [`DaiChecks::normalized`] gives them.
    checks: DaiChecks,
    /// The baseline number of each check; one without an entry has 0.
    baselines: BTreeMap<DaiDeviceCheck, u64>,
}

impl CheckSettingsRow {
    pub(super) fn baseline(&self, check: DaiDeviceCheck) -> u64 {
        self.baselines.get(&check).copied().unwrap_or_default()
    }

    fn public(self) -> DaiCheckSettings {
        DaiCheckSettings {
            revision: self.revision,
            checks: self.checks,
        }
    }
}

/// The stored value of a `dai check matches` row.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct MatchRow {
    pub(super) first_matched_at: i64,
    pub(super) reason: DaiCheckReason,
}

impl MatchRow {
    /// Returns the match of a device that two devices with these matches of one check
    /// were merged into: the one with the earliest first time, `self` if they are equal.
    ///
    /// The device was heard whenever one of the two was, so a match of `device_silent`
    /// gets the later of their times. With the earlier one, the device would look heard
    /// since it matched, and lose the match if it can't be judged.
    fn merged(self, other: Self) -> Self {
        let (mut first, second) = if other.first_matched_at < self.first_matched_at {
            (other, self)
        } else {
            (self, other)
        };
        if let (
            DaiCheckReason::DeviceSilent { last_heard },
            DaiCheckReason::DeviceSilent {
                last_heard: of_second,
            },
        ) = (&mut first.reason, &second.reason)
        {
            *last_heard = (*last_heard).max(*of_second);
        }
        first
    }
}

/// The stored value of a `dai check state` row.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct StateRow {
    /// The baseline number the last finished baseline used; `None` if none
    /// has finished.
    pub(super) baseline: Option<u64>,
    /// The marks of the baselines that began and have not finished: the
    /// random id of each, with the number of transactions it has written
    /// matches of the check in. The check is a baseline while there is one.
    pub(super) unfinished: BTreeMap<Uuid, u64>,
    /// `None` if no evaluation has finished.
    pub(super) evaluation: Option<DaiCheckEvaluation>,
}

pub(super) fn check_key(customer: u32, check: DaiDeviceCheck) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .byte(check.number())
        .finish()
}

pub(super) fn match_key(customer: u32, check: DaiDeviceCheck, device: Uuid) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .byte(check.number())
        .uuid(device)
        .finish()
}

/// Decodes the key of a `dai check matches` row into its device.
fn decode_match_key(key: &[u8]) -> Result<Uuid> {
    let mut reader = KeyReader::new(key);
    reader.u32()?;
    reader.byte()?;
    let device = reader.uuid()?;
    reader.finish()?;
    Ok(device)
}

/// What an evaluation began with, which every transaction of it holds
/// against what is stored by then.
struct Run {
    /// The mark of its unfinished baselines, another for each snapshot.
    id: Uuid,
    customer: u32,
    now: i64,
    last_enabled_time: Option<i64>,
    /// Whether `now` is in the customer's learning period.
    learning: bool,
    settings: CheckSettingsRow,
    /// Whether the customer has one site in use, which `endpoint_missing` goes by.
    has_single_site: bool,
    /// Whose the sensors are and which sites they were in, which `device_silent` goes by.
    sensors: SensorPlaces,
    matcher: Matcher,
}

/// How an evaluation goes on after one of its transactions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    /// Nothing the evaluation began with has changed.
    Continue,
    /// They changed, or the state of a check did in a way the evaluation
    /// cannot go on with: it starts over.
    Restart,
    /// Device identification is off.
    Stop,
}

/// What an evaluation found for a device from its snapshot.
struct Judged {
    /// The device's version; `None` if only a match is left of it.
    version: Option<u64>,
    /// The stored match it was judged with.
    stored: Option<MatchRow>,
    outcome: Outcome,
}

impl Judged {
    /// Returns whether the stored match is not what the outcome asks for.
    fn is_pending(&self, now: i64) -> bool {
        self.outcome.row(self.stored.as_ref(), now) != self.stored
    }
}

impl Outcome {
    /// Returns the match row of a device with this outcome whose stored one
    /// is `stored`, at `now`; `None` if it does not match.
    fn row(&self, stored: Option<&MatchRow>, now: i64) -> Option<MatchRow> {
        let Self::Match(reason) = self else {
            return None;
        };
        Some(MatchRow {
            first_matched_at: stored.map_or(now, |stored| stored.first_matched_at),
            reason: reason.clone(),
        })
    }
}

#[cfg(test)]
pub(super) type CheckHook = Box<dyn FnOnce(&rocksdb::OptimisticTransactionDB) -> Result<()>>;

/// A point of an evaluation a test can act at.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CheckPoint {
    /// The snapshot is taken and nothing is written.
    Begun,
    /// The baselines are marked and no match is written.
    Marked,
    /// A transaction writing matches is about to commit.
    Committing,
    /// A transaction writing matches has committed.
    Written,
    /// The state of a check has been written.
    StateWritten,
}

#[cfg(test)]
thread_local! {
    /// The hooks the tests run in the thread that set them, each once, at
    /// the next point it names. A hook that fails ends the evaluation.
    static HOOKS: std::cell::RefCell<Vec<(CheckPoint, CheckHook)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Sets a hook the next evaluation in this thread runs at `point`.
#[cfg(test)]
pub(super) fn set_check_hook(point: CheckPoint, hook: CheckHook) {
    HOOKS.with(|cell| cell.borrow_mut().push((point, hook)));
}

/// Runs, and clears, the first hook set in this thread for `point`, if any.
#[cfg(test)]
fn run_check_hook(point: CheckPoint, db: &rocksdb::OptimisticTransactionDB) -> Result<()> {
    let hook = HOOKS.with(|cell| {
        let mut hooks = cell.borrow_mut();
        let index = hooks.iter().position(|(at, _)| *at == point)?;
        Some(hooks.remove(index).1)
    });
    hook.map_or(Ok(()), |hook| hook(db))
}

impl Dai<'_> {
    // ---- Settings ----

    /// Returns the customer's check settings as `reader` sees them, the
    /// defaults if it saved none.
    pub(super) fn check_settings_in(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
    ) -> Result<CheckSettingsRow> {
        Ok(
            Self::value_in(reader, &self.check_settings, &customer_key(customer))?
                .unwrap_or_default(),
        )
    }

    /// Returns whether `check` has what it judges by at `now`: for `eol_os`
    /// an end-of-support row in `tables`, for `endpoint_missing` an endpoint
    /// address of the customer last seen within 30 days, for
    /// `privileged_group_added` what
    /// [`has_member_source`](Self::has_member_source) says.
    fn check_has_source(
        &self,
        check: DaiDeviceCheck,
        tables: &ClassificationTables,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        now: i64,
    ) -> Result<bool> {
        match check {
            DaiDeviceCheck::EolOs => Ok(tables.has_eol_rows()),
            DaiDeviceCheck::EndpointMissing => {
                self.has_recent_endpoint_history(reader, customer, now)
            }
            DaiDeviceCheck::CriticalWithoutOwner
            | DaiDeviceCheck::MobileInServerRange
            | DaiDeviceCheck::DeviceSilent => Ok(true),
            DaiDeviceCheck::PrivilegedGroupAdded => self.has_member_source(reader, customer, now),
        }
    }

    /// Replaces the customer's check settings, given the expected revision,
    /// at the time `clock` gives, as
    /// [`Store::set_dai_check_settings`](crate::Store::set_dai_check_settings)
    /// describes, and returns the stored ones.
    pub(crate) fn set_check_settings(
        &self,
        customer: u32,
        expected_revision: u64,
        checks: &DaiChecks,
        clock: &dyn Clock,
    ) -> Result<DaiCheckSettings> {
        let checks = checks.normalized();
        let packs = self
            .packs
            .context("the DAI tables were opened without the classification packs")?;
        self.write(|txn| {
            // Serializes the save with a removal of a site and with a
            // deletion of the customer.
            self.lock_customer(txn, customer)?;
            let now = clock.now()?;
            let key = customer_key(customer);
            let mut row: CheckSettingsRow =
                Self::get_row(txn, &self.check_settings, &key)?.unwrap_or_default();
            if row.revision != expected_revision {
                return Err(DaiCheckError::StaleRevision {
                    stored: row.revision,
                }
                .into());
            }
            checks.check_limits()?;
            let sites = self.sites_in(txn, customer)?;
            let stored_ranges = &row.checks.mobile_in_server_range.ranges;
            for range in &checks.mobile_in_server_range.ranges {
                if !stored_ranges.contains(range)
                    && !sites.iter().any(|site| site.token == range.site)
                {
                    return Err(DaiCheckError::UnknownRangeSite {
                        site: range.site.clone(),
                    }
                    .into());
                }
            }
            for check in DaiDeviceCheck::ALL {
                if checks.is_enabled(check) && !row.checks.is_enabled(check) {
                    let tables = packs.tables_for(self.db, txn)?;
                    if !self.check_has_source(check, &tables, txn, customer, now)? {
                        return Err(DaiCheckError::NoSource { check }.into());
                    }
                }
                if checks.differs(&row.checks, check) {
                    let baseline = row.baselines.entry(check).or_default();
                    *baseline = baseline.wrapping_add(1);
                }
            }
            row.revision = row.revision.wrapping_add(1);
            row.checks.clone_from(&checks);
            Self::put_row(txn, &self.check_settings, &key, &row)?;
            Ok(row.public())
        })
    }

    // ---- Evaluation ----

    /// Evaluates the checks of the customer at `now`, as
    /// [`Store::evaluate_dai_checks`](crate::Store::evaluate_dai_checks)
    /// describes.
    pub(crate) fn evaluate_checks(&self, customer: u32, now: i64) -> Result<()> {
        while self.evaluate_from_snapshot(customer, now)? == Step::Restart {}
        Ok(())
    }

    /// Evaluates every check of the customer from one snapshot, until the
    /// settings are found changed or device identification off.
    fn evaluate_from_snapshot(&self, customer: u32, now: i64) -> Result<Step> {
        let (snapshot, tables) = self
            .packs
            .context("the DAI tables were opened without the classification packs")?
            .snapshot_with_tables(self.db);
        let dai_settings: DaiSettings =
            Self::value_in(&snapshot, &self.settings, &customer_key(customer))?.unwrap_or_default();
        if !dai_settings.device_account_identification {
            return Ok(Step::Stop);
        }
        let run = Run {
            id: uuid::Builder::from_random_bytes(rand::random()).into_uuid(),
            customer,
            now,
            last_enabled_time: dai_settings.last_enabled_time,
            learning: is_learning(&dai_settings, now),
            settings: self.check_settings_in(&snapshot, customer)?,
            has_single_site: self
                .sites_in_use_in(&snapshot, customer)?
                .single_site
                .is_some(),
            sensors: self.sensor_places_in(&snapshot, customer)?,
            matcher: Matcher::new(tables),
        };
        #[cfg(test)]
        run_check_hook(CheckPoint::Begun, self.db)?;
        let subjects: Vec<Subject> = self
            .devices_in(&snapshot, customer)?
            .into_iter()
            .map(|(device, row)| Subject::new(device, row))
            .collect();
        let judge = Judge::new(self, &snapshot, &run);
        let mut judged = BTreeSet::new();
        for check in DaiDeviceCheck::ALL {
            if run.settings.checks.is_enabled(check)
                && self.check_has_source(check, run.matcher.tables(), &snapshot, customer, now)?
            {
                judged.insert(check);
            }
        }
        let step = self.mark_baselines(&run, &judged, &snapshot)?;
        if step != Step::Continue {
            return Ok(step);
        }
        #[cfg(test)]
        run_check_hook(CheckPoint::Marked, self.db)?;
        for check in DaiDeviceCheck::ALL {
            let step = if !judged.contains(&check) {
                self.clear_check(&run, check)?
            } else if check == DaiDeviceCheck::PrivilegedGroupAdded {
                self.evaluate_members(&run, &snapshot)?
            } else {
                self.evaluate_check(&run, check, &judge, &subjects)?
            };
            if step != Step::Continue {
                return Ok(step);
            }
        }
        // A save after the last transaction, or during an evaluation that
        // had nothing to write, is seen here.
        self.read(|txn| self.step_of(txn, &run))
    }

    /// Returns how `run` goes on, by the settings `txn` reads for update.
    fn step_of(&self, txn: &Txn<'_>, run: &Run) -> Result<Step> {
        let Some(settings) = self
            .stored_settings(txn, run.customer)?
            .filter(|settings| settings.device_account_identification)
        else {
            return Ok(Step::Stop);
        };
        let checks: CheckSettingsRow =
            Self::get_row(txn, &self.check_settings, &customer_key(run.customer))?
                .unwrap_or_default();
        Ok(
            if checks.revision == run.settings.revision
                && settings.last_enabled_time == run.last_enabled_time
            {
                Step::Continue
            } else {
                Step::Restart
            },
        )
    }

    /// Returns how `run` goes on with `check`, which it began as a `baseline`
    /// or not, by what `txn` reads for update, with the state of the check.
    fn step_of_check(
        &self,
        txn: &Txn<'_>,
        run: &Run,
        check: DaiDeviceCheck,
        baseline: bool,
    ) -> Result<(Step, StateRow)> {
        let step = self.step_of(txn, run)?;
        let state: Option<StateRow> =
            Self::get_row(txn, &self.check_state, &check_key(run.customer, check))?;
        let holds = if baseline {
            // Without its mark, a later baseline has finished or the check
            // was cleared, and nothing would tell that this one is halfway.
            state
                .as_ref()
                .is_some_and(|state| state.unfinished.contains_key(&run.id))
        } else {
            !run.is_baseline(check, state.as_ref())
        };
        let step = if step == Step::Continue && !holds {
            Step::Restart
        } else {
            step
        };
        Ok((step, state.unwrap_or_default()))
    }

    /// Puts, in one transaction, the mark of `run` on the state of every
    /// check it is a baseline of by `snapshot`, so that each stays one until
    /// a baseline that saw as much has finished.
    ///
    /// Only the checks `judged`, which the run evaluates, get a state if
    /// they had none; the others are about to lose theirs. If one of `judged`
    /// lost its state since the snapshot, it was cleared with the matches the
    /// run takes to be stored, and the run starts over.
    fn mark_baselines(
        &self,
        run: &Run,
        judged: &BTreeSet<DaiDeviceCheck>,
        snapshot: &(impl DaiRead + ?Sized),
    ) -> Result<Step> {
        let mut baselines = Vec::new();
        for check in DaiDeviceCheck::ALL {
            let key = check_key(run.customer, check);
            let seen: Option<StateRow> = Self::value_in(snapshot, &self.check_state, &key)?;
            if run.is_baseline(check, seen.as_ref()) {
                baselines.push((key, seen.is_some(), judged.contains(&check)));
            }
        }
        if baselines.is_empty() {
            return Ok(Step::Continue);
        }
        self.write_if(|txn| {
            let step = self.step_of(txn, run)?;
            if step != Step::Continue {
                return Ok((step, false));
            }
            let mut changed = false;
            for (key, had_state, is_judged) in &baselines {
                let stored: Option<StateRow> = Self::get_row(txn, &self.check_state, key)?;
                if stored.is_none() && *is_judged && *had_state {
                    return Ok((Step::Restart, false));
                }
                if let Some(mut state) = stored.or_else(|| is_judged.then(StateRow::default)) {
                    state.unfinished.insert(run.id, 0);
                    Self::put_row(txn, &self.check_state, key, &state)?;
                    changed = true;
                }
            }
            Ok((step, changed))
        })
    }

    /// Evaluates `check`, which is on and has a source: judges `subjects`
    /// with `judge`, writes the matches that differ, then the state.
    fn evaluate_check(
        &self,
        run: &Run,
        check: DaiDeviceCheck,
        judge: &Judge<'_, '_, impl DaiRead>,
        subjects: &[Subject],
    ) -> Result<Step> {
        let prefix = check_key(run.customer, check);
        let state: Option<StateRow> = Self::value_in(judge.reader, &self.check_state, &prefix)?;
        let baseline = run.is_baseline(check, state.as_ref());
        // The marks this evaluation makes up for if it is a baseline.
        let seen = state.unwrap_or_default().unfinished;
        let mut stored = Self::matches_in(self, judge.reader, run.customer, check)?;
        let mut judged = BTreeMap::new();
        for subject in subjects {
            let stored = stored.remove(&subject.device);
            let outcome = judge.judge(check, subject, stored.as_ref())?;
            if stored.is_some() || outcome != Outcome::NoMatch {
                let version = Some(subject.row.version);
                judged.insert(
                    subject.device,
                    Judged {
                        version,
                        stored,
                        outcome,
                    },
                );
            }
        }
        judged.extend(stored.into_iter().map(|(device, stored)| {
            let left = Judged {
                version: None,
                stored: Some(stored),
                outcome: Outcome::NoMatch,
            };
            (device, left)
        }));

        let pending: Vec<Uuid> = judged
            .iter()
            .filter(|(_, judged)| judged.is_pending(run.now))
            .map(|(device, _)| *device)
            .collect();
        for devices in pending.chunks(DEVICES_PER_TRANSACTION) {
            let (step, outcomes) = self.write_matches(run, check, baseline, devices, &judged)?;
            if step != Step::Continue {
                return Ok(step);
            }
            for (device, outcome) in outcomes {
                if let Some(judged) = judged.get_mut(&device) {
                    judged.outcome = outcome;
                }
            }
            #[cfg(test)]
            run_check_hook(CheckPoint::Written, self.db)?;
        }

        let mut not_judged = BTreeMap::new();
        for judged in judged.values() {
            if let Outcome::NotJudged(reason) = judged.outcome {
                *not_judged.entry(reason).or_default() += 1;
            }
        }
        self.finish_check(run, check, baseline, &seen, &not_judged)
    }

    /// Writes that `run` finished `check` with the devices `not_judged`. If it was a
    /// `baseline`, its mark goes, and so does each of the marks `seen` in its snapshot
    /// that has not moved since.
    fn finish_check(
        &self,
        run: &Run,
        check: DaiDeviceCheck,
        baseline: bool,
        seen: &BTreeMap<Uuid, u64>,
        not_judged: &BTreeMap<DaiNotJudgedReason, usize>,
    ) -> Result<Step> {
        let step = self.write_if(|txn| {
            let (step, mut state) = self.step_of_check(txn, run, check, baseline)?;
            if step == Step::Continue {
                if baseline {
                    state.unfinished.remove(&run.id);
                    // One that has written since the snapshot stays.
                    state
                        .unfinished
                        .retain(|mark, written| seen.get(mark) != Some(written));
                    state.baseline = Some(run.settings.baseline(check));
                }
                state.evaluation = Some(DaiCheckEvaluation {
                    evaluated_at: run.now,
                    // Counted as stored: a merge or another evaluation may
                    // have changed them.
                    matches: self.count_matches(txn, run.customer, check)?,
                    not_judged: not_judged.clone(),
                });
                Self::put_row(
                    txn,
                    &self.check_state,
                    &check_key(run.customer, check),
                    &state,
                )?;
            }
            Ok((step, step == Step::Continue))
        })?;
        #[cfg(test)]
        run_check_hook(CheckPoint::StateWritten, self.db)?;
        Ok(step)
    }

    /// Returns the number of devices that match `check`, or, for
    /// `privileged_group_added`, of members, as `txn` sees them.
    fn count_matches(&self, txn: &Txn<'_>, customer: u32, check: DaiDeviceCheck) -> Result<usize> {
        if check == DaiDeviceCheck::PrivilegedGroupAdded {
            return self.count_matching_members(txn, customer);
        }
        Ok(Self::scan(&self.check_matches, txn, &check_key(customer, check))?.len())
    }

    /// Writes, in one transaction, the matches of `devices` as `judged` has
    /// them, and returns the outcome of each device it judged again or found
    /// gone.
    ///
    /// Each new match is appended to the change feed unless the evaluation is
    /// a `baseline`, which counts the transaction in its mark instead.
    fn write_matches(
        &self,
        run: &Run,
        check: DaiDeviceCheck,
        baseline: bool,
        devices: &[Uuid],
        judged: &BTreeMap<Uuid, Judged>,
    ) -> Result<(Step, Vec<(Uuid, Outcome)>)> {
        let customer = run.customer;
        self.write_if(|txn| {
            let (step, mut state) = self.step_of_check(txn, run, check, baseline)?;
            if step != Step::Continue {
                return Ok(((step, Vec::new()), false));
            }
            let judge = Judge::new(self, txn, run);
            let mut outcomes = Vec::new();
            let mut added = Vec::new();
            for &device in devices {
                let Some(before) = judged.get(&device) else {
                    continue;
                };
                let key = match_key(customer, check, device);
                let stored: Option<MatchRow> = Self::get_row(txn, &self.check_matches, &key)?;
                let Some(row) = self.device_in(txn, customer, device)? else {
                    // Merged away meanwhile, its matches with it.
                    if stored.is_some() {
                        Self::delete_row(txn, &self.check_matches, &key)?;
                    }
                    outcomes.push((device, Outcome::NoMatch));
                    continue;
                };
                let again = if before.version == Some(row.version) && before.stored == stored {
                    None
                } else {
                    Some(judge.judge(check, &Subject::new(device, row), stored.as_ref())?)
                };
                let next = again
                    .as_ref()
                    .unwrap_or(&before.outcome)
                    .row(stored.as_ref(), run.now);
                match &next {
                    Some(next) if stored.as_ref() != Some(next) => {
                        Self::put_row(txn, &self.check_matches, &key, next)?;
                        if stored.is_none() {
                            added.push(FeedChange::CheckMatched { check, device });
                        }
                    }
                    None if stored.is_some() => {
                        Self::delete_row(txn, &self.check_matches, &key)?;
                    }
                    _ => {}
                }
                outcomes.extend(again.map(|outcome| (device, outcome)));
            }
            if baseline {
                let written = state.unfinished.entry(run.id).or_default();
                *written = written.wrapping_add(1);
                Self::put_row(txn, &self.check_state, &check_key(customer, check), &state)?;
            } else {
                self.append_changes(txn, customer, run.now, run.now, added)?;
            }
            #[cfg(test)]
            run_check_hook(CheckPoint::Committing, self.db)?;
            Ok(((Step::Continue, outcomes), true))
        })
    }

    /// Deletes the state and then the matches of `check`, which is off or
    /// has no source.
    ///
    /// The state goes in the first transaction, so that the next evaluation
    /// with a source is a baseline even if this one stops halfway.
    fn clear_check(&self, run: &Run, check: DaiDeviceCheck) -> Result<Step> {
        let prefix = check_key(run.customer, check);
        let of_members = check == DaiDeviceCheck::PrivilegedGroupAdded;
        let matches = if of_members {
            &self.check_account_matches
        } else {
            &self.check_matches
        };
        loop {
            let (step, left) = self.write_if(|txn| {
                let step = self.step_of(txn, run)?;
                if step != Step::Continue {
                    return Ok(((step, false), false));
                }
                let has_state =
                    Self::get_row::<StateRow>(txn, &self.check_state, &prefix)?.is_some();
                if has_state {
                    Self::delete_row(txn, &self.check_state, &prefix)?;
                }
                let mut opts = rocksdb::ReadOptions::default();
                opts.set_iterate_range(rocksdb::PrefixRange(prefix.as_slice()));
                let keys = txn
                    .iter_rows(matches, opts, rocksdb::IteratorMode::Start)
                    .take(DEVICES_PER_TRANSACTION)
                    .map(|entry| Ok(entry.context("cannot read DAI check matches")?.0))
                    .collect::<Result<Vec<_>>>()?;
                for key in &keys {
                    if !of_members {
                        self.device_in(txn, run.customer, decode_match_key(key)?)?;
                    }
                    Self::delete_row(txn, matches, key)?;
                }
                Ok(((step, !keys.is_empty()), has_state || !keys.is_empty()))
            })?;
            if step != Step::Continue || !left {
                return Ok(step);
            }
            #[cfg(test)]
            run_check_hook(CheckPoint::Written, self.db)?;
        }
    }

    /// Moves, within `txn`, the matches of the devices `absorbed` to
    /// `survivor`. If several devices have a match of one check, the one with
    /// the earliest first time stays, the survivor's if they are equal; see
    /// [`MatchRow::merged`].
    pub(super) fn merge_check_matches(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        survivor: Uuid,
        absorbed: &[Uuid],
    ) -> Result<()> {
        for check in DaiDeviceCheck::OF_DEVICES {
            let target = match_key(customer, check, survivor);
            let kept: Option<MatchRow> = Self::get_row(txn, &self.check_matches, &target)?;
            let mut merged = kept.clone();
            for &device in absorbed {
                // Read for update also where there is none, so that the merge
                // conflicts with an evaluation adding one.
                let key = match_key(customer, check, device);
                let Some(row) = Self::get_row::<MatchRow>(txn, &self.check_matches, &key)? else {
                    continue;
                };
                Self::delete_row(txn, &self.check_matches, &key)?;
                merged = Some(match merged {
                    Some(earlier) => earlier.merged(row),
                    None => row,
                });
            }
            if let Some(row) = merged.filter(|row| kept.as_ref() != Some(row)) {
                Self::put_row(txn, &self.check_matches, &target, &row)?;
            }
        }
        Ok(())
    }

    /// Deletes the customer's matches and states. Its settings and DAI
    /// settings are gone already, so no evaluation adds any more.
    pub(super) fn delete_customer_checks(&self, customer: u32) -> Result<()> {
        for map in [
            &self.check_matches,
            &self.check_account_matches,
            &self.check_state,
        ] {
            self.delete_prefix(map, &customer_key(customer))?;
        }
        Ok(())
    }

    // ---- Reads ----

    /// Returns the stored matches of `check`, on or off, as `reader` sees
    /// them.
    pub(super) fn matches_in(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        check: DaiDeviceCheck,
    ) -> Result<BTreeMap<Uuid, MatchRow>> {
        Self::scan(&self.check_matches, reader, &check_key(customer, check))?
            .into_iter()
            .map(|(key, value)| Ok((decode_match_key(&key)?, super::super::deserialize(&value)?)))
            .collect()
    }

    /// Returns the checks that are on by `settings` and that `device`
    /// matches, as `reader` sees them. `privileged_group_added` is never one of them.
    pub(super) fn device_checks_in(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        device: Uuid,
        settings: &CheckSettingsRow,
    ) -> Result<BTreeSet<DaiDeviceCheck>> {
        let mut checks = BTreeSet::new();
        for check in DaiDeviceCheck::OF_DEVICES {
            if settings.checks.is_enabled(check)
                && reader
                    .value(&self.check_matches, &match_key(customer, check, device))
                    .context("cannot read DAI check matches")?
                    .is_some()
            {
                checks.insert(check);
            }
        }
        Ok(checks)
    }

    /// Returns the customer's checks at `now`, as
    /// [`Store::dai_checks`](crate::Store::dai_checks) describes.
    pub(crate) fn customer_checks(&self, customer: u32, now: i64) -> Result<DaiCustomerChecks> {
        let (snapshot, tables) = self
            .packs
            .context("the DAI tables were opened without the classification packs")?
            .snapshot_with_tables(self.db);
        let settings = self.check_settings_in(&snapshot, customer)?;
        let statuses = DaiDeviceCheck::ALL
            .into_iter()
            .map(|check| {
                let enabled = settings.checks.is_enabled(check);
                let state: Option<StateRow> = if enabled {
                    Self::value_in(&snapshot, &self.check_state, &check_key(customer, check))?
                } else {
                    None
                };
                Ok(DaiCheckStatus {
                    check,
                    enabled,
                    has_source: self.check_has_source(check, &tables, &snapshot, customer, now)?,
                    last_evaluation: state.and_then(|state| state.evaluation),
                })
            })
            .collect::<Result<_>>()?;
        Ok(DaiCustomerChecks {
            settings: settings.public(),
            statuses,
        })
    }

    /// Returns the page `request` selects of the devices that match `check`,
    /// at `now`, as
    /// [`Store::dai_check_matches`](crate::Store::dai_check_matches)
    /// describes.
    pub(crate) fn check_match_list(
        &self,
        customer: u32,
        check: DaiDeviceCheck,
        request: &DaiPageRequest<DaiCheckMatchKey>,
        now: i64,
    ) -> Result<DaiPage<DaiCheckMatch>> {
        let snapshot = self.db.snapshot();
        let mut rows = Vec::new();
        if self
            .check_settings_in(&snapshot, customer)?
            .checks
            .is_enabled(check)
        {
            rows.extend(
                self.matches_in(&snapshot, customer, check)?
                    .into_iter()
                    .map(|(device, row)| ((Reverse(row.first_matched_at), device), (device, row))),
            );
            rows.sort_unstable_by_key(|(key, _)| *key);
        }
        let selected = page(
            rows,
            &DaiPageRequest {
                from: request
                    .from
                    .map(|key| (Reverse(key.first_matched_at), key.device)),
                direction: request.direction,
                limit: request.limit,
            },
        );
        let mut reader = FeedReader::new(self, &snapshot, customer, now);
        let rows = selected
            .rows
            .into_iter()
            .map(|(device, row)| {
                Ok(DaiCheckMatch {
                    device: reader.device(device)?,
                    first_matched_at: row.first_matched_at,
                    reason: row.reason,
                })
            })
            .collect::<Result<_>>()?;
        Ok(DaiPage {
            rows,
            has_more: selected.has_more,
            total: selected.total,
        })
    }
}

impl Run {
    /// Returns whether an evaluation of `check` that finds the state `state`
    /// is a baseline, which adds matches without reporting them.
    fn is_baseline(&self, check: DaiDeviceCheck, state: Option<&StateRow>) -> bool {
        self.learning
            || state.is_none_or(|state| {
                !state.unfinished.is_empty()
                    || state.baseline != Some(self.settings.baseline(check))
            })
    }
}
