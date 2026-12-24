//! The values a classification pack and the classification of a device are
//! written in.

use std::{fmt, str::FromStr};

use jiff::civil::Date;
use serde::{Deserialize, Serialize};
use strum_macros::{Display, EnumString};
use thiserror::Error;

/// The number of digits of the date of a written [`PackVersion`].
const DATE_DIGITS: usize = 8;

/// The type of a device.
///
/// Its text, the same in a pack file, through `Display` and through
/// `FromStr`, is the variant's name in snake case.
#[derive(
    Clone,
    Copy,
    Debug,
    Deserialize,
    Display,
    EnumString,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    Serialize,
)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum DaiDeviceType {
    Workstation,
    Server,
    Mobile,
    Printer,
    Network,
    Iot,
    Media,
    Voip,
}

/// The family of an operating system.
///
/// Its text, the same in a pack file, through `Display` and through
/// `FromStr`, is the variant's name in lowercase.
#[derive(
    Clone,
    Copy,
    Debug,
    Deserialize,
    Display,
    EnumString,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    Serialize,
)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum DaiOsFamily {
    Windows,
    Macos,
    Ios,
    Android,
    Linux,
    Bsd,
    Chromeos,
    Embedded,
}

impl DaiOsFamily {
    /// Every OS family.
    pub(super) const ALL: [Self; 8] = [
        Self::Windows,
        Self::Macos,
        Self::Ios,
        Self::Android,
        Self::Linux,
        Self::Bsd,
        Self::Chromeos,
        Self::Embedded,
    ];
}

/// A role a device plays in its network.
///
/// Its text, the same in a pack file, through `Display` and through
/// `FromStr`, is the variant's name in snake case.
#[derive(
    Clone,
    Copy,
    Debug,
    Deserialize,
    Display,
    EnumString,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    Serialize,
)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum DaiDeviceRole {
    DomainController,
    DnsServer,
    DhcpServer,
    Printer,
    IotCandidate,
    /// Never yielded by a rule of a pack.
    SharedIpOwner,
}

/// How sure an inferred value is, ordered from the lowest grade.
///
/// Its text, the same in a pack file, through `Display` and through
/// `FromStr`, is the variant's name in lowercase.
#[derive(
    Clone,
    Copy,
    Debug,
    Deserialize,
    Display,
    EnumString,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    Serialize,
)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum DaiConfidence {
    Low,
    Medium,
    High,
}

/// What an inferred value comes from.
///
/// Its text, the same through `Display`, `FromStr` and serde, is the
/// variant's name in snake case.
#[derive(
    Clone,
    Copy,
    Debug,
    Deserialize,
    Display,
    EnumString,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    Serialize,
)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum DaiInferenceOrigin {
    /// A rule of the applied classification pack.
    Pack,
    /// A value an operator set on the device.
    DeviceOperator,
    /// A value an operator set on a fingerprint.
    FingerprintOperator,
    /// What an endpoint on the device reports of its host.
    // Last: the classifications of devices are stored by position.
    SelfReport,
}

/// A kind of input a value is inferred from.
///
/// The kinds are ordered as they are declared. The text of a kind, the same
/// through `Display`, `FromStr` and serde, is the variant's name in snake
/// case.
#[derive(
    Clone,
    Copy,
    Debug,
    Deserialize,
    Display,
    EnumString,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    Serialize,
)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum DaiInputKind {
    Oui,
    Dhcp,
    DhcpVendorClass,
    Mdns,
    Syn,
    Ssdp,
    UserAgent,
    SshBanner,
    Service,
    DhcpServer,
    Role,
}

/// The version of a classification pack: a date and a number within it,
/// written `YYYYMMDD.N`, such as `20261218.1`.
///
/// Versions compare by date and then by number, both as numbers, so
/// `20261218.10` is newer than `20261218.9`. A version has one written form:
/// its number has no leading zero.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct PackVersion {
    // The order of the fields is the order versions compare in.
    date: u32,
    number: u16,
}

/// The error of a text or a date that is not that of a [`PackVersion`].
#[derive(Clone, Debug, Eq, Error, PartialEq)]
#[error("invalid classification pack version \"{0}\", expected YYYYMMDD.N")]
pub struct PackVersionError(String);

impl PackVersion {
    /// Creates the version numbered `number` of `date`, the decimal number
    /// `YYYYMMDD`.
    ///
    /// # Errors
    ///
    /// Returns an error if `date` is not a calendar date.
    pub fn new(date: u32, number: u16) -> Result<Self, PackVersionError> {
        if is_calendar_date(date) {
            Ok(Self { date, number })
        } else {
            Err(PackVersionError(format!("{date:08}.{number}")))
        }
    }

    /// Returns the date as the decimal number `YYYYMMDD`.
    #[must_use]
    pub fn date(self) -> u32 {
        self.date
    }

    /// Returns the number within the date.
    #[must_use]
    pub fn number(self) -> u16 {
        self.number
    }

    /// Returns the key of the version's rows, which sorts as versions do.
    pub(super) fn key(self) -> [u8; 6] {
        let [d0, d1, d2, d3] = self.date.to_be_bytes();
        let [n0, n1] = self.number.to_be_bytes();
        [d0, d1, d2, d3, n0, n1]
    }
}

fn is_calendar_date(date: u32) -> bool {
    let (Ok(year), Ok(month), Ok(day)) = (
        i16::try_from(date / 10_000),
        i8::try_from(date / 100 % 100),
        i8::try_from(date % 100),
    ) else {
        return false;
    };
    Date::new(year, month, day).is_ok()
}

impl fmt::Display for PackVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:08}.{}", self.date, self.number)
    }
}

impl FromStr for PackVersion {
    type Err = PackVersionError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let is_digits = |part: &str| part.bytes().all(|b| b.is_ascii_digit());
        text.split_once('.')
            .filter(|(date, number)| {
                date.len() == DATE_DIGITS
                    && is_digits(date)
                    && is_digits(number)
                    && (*number == "0" || !number.starts_with('0'))
            })
            .and_then(|(date, number)| Self::new(date.parse().ok()?, number.parse().ok()?).ok())
            .ok_or_else(|| PackVersionError(text.to_owned()))
    }
}

impl TryFrom<String> for PackVersion {
    type Error = PackVersionError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<PackVersion> for String {
    fn from(version: PackVersion) -> Self {
        version.to_string()
    }
}
