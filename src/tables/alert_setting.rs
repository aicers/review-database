//! The revisions of the settings of the alerts.
//!
//! The `alert setting revisions` table has one row for each unit of settings that
//! was ever written, or that belonged to a host that was removed. The row holds
//! the unit's revision, 16 random bytes, and outlives the content of the unit. As
//! a revision is no counter, one of a restored backup never passes for a later
//! one.
//!
//! **Every transaction that changes a unit reads the unit's row for update and
//! writes it.** So any two of them conflict, and the one that commits later is
//! decided anew.

use std::{fmt, str::FromStr};

use anyhow::{Context, Result};
use data_encoding::HEXLOWER_PERMISSIVE;
use rocksdb::{OptimisticTransactionDB, SnapshotWithThreadMode};
use thiserror::Error;

use super::{
    senta_endpoint::KeyWriter,
    txn::{Txn, get_for_update, put},
};
use crate::Map;

const REVISION_LEN: usize = 16;

/// The revision of a unit of settings: of the alert thresholds of the
/// installation or of a host, of the watched channels of a customer, or of the
/// alert pause of a host.
///
/// It changes with every accepted write of the unit, and is never used again for
/// the same unit. It has no order: two revisions are the same or not. The
/// default value is the revision of a unit that nothing was ever written to.
///
/// To hand a revision to somebody who states it later, format it as text and
/// parse that again.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct AlertSettingRevision([u8; REVISION_LEN]);

impl fmt::Display for AlertSettingRevision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", data_encoding::HEXLOWER.encode(&self.0))
    }
}

/// A text that is no [`AlertSettingRevision`].
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("a revision of alert settings has 32 hexadecimal digits")]
pub struct InvalidAlertSettingRevision;

impl FromStr for AlertSettingRevision {
    type Err = InvalidAlertSettingRevision;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        HEXLOWER_PERMISSIVE
            .decode(text.as_bytes())
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .map(Self)
            .ok_or(InvalidAlertSettingRevision)
    }
}

/// The refusal of a write to a unit of settings because the unit was written, or
/// its host or a watched channel of it removed, after the revision that the write
/// states. Nothing was written.
///
/// It is returned inside the `anyhow::Error` of the refusing method, so a caller
/// can `downcast_ref` it. The caller reads the unit again.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("the alert settings have changed since they were read")]
pub struct AlertSettingChanged {
    /// The revision that the unit has now.
    pub current: AlertSettingRevision,
}

/// The content of a unit of settings with its revision, both as of one moment.
#[derive(Clone, Debug, PartialEq)]
pub struct AlertSetting<T> {
    /// The content.
    pub value: T,
    /// The revision, to be stated by a write that is based on the content.
    pub revision: AlertSettingRevision,
}

/// A unit of settings with a revision of its own.
#[derive(Clone, Copy, Debug)]
pub(super) enum Unit<'a> {
    InstallationThresholds,
    HostThresholds(&'a str),
    WatchedChannels(u32),
    Pause(&'a str),
}

impl Unit<'_> {
    fn key(self) -> Vec<u8> {
        let key = KeyWriter::default();
        match self {
            Self::InstallationThresholds => key.byte(0),
            Self::HostThresholds(host) => key.byte(1).str(host),
            Self::WatchedChannels(customer_id) => key.byte(2).u32(customer_id),
            Self::Pause(host) => key.byte(3).str(host),
        }
        .finish()
    }
}

/// The `alert setting revisions` table.
#[derive(Clone)]
pub(super) struct Revisions<'d>(Map<'d>);

impl<'d> Revisions<'d> {
    pub(super) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        Map::open(db, super::ALERT_SETTING_REVISIONS).map(Self)
    }

    /// Returns the revision of `unit` in `snapshot`.
    pub(super) fn get(
        &self,
        snapshot: &SnapshotWithThreadMode<'_, OptimisticTransactionDB>,
        unit: Unit<'_>,
    ) -> Result<AlertSettingRevision> {
        let row = snapshot
            .get_cf(self.0.cf, unit.key())
            .context("cannot read a revision of alert settings")?;
        decode(row.as_deref())
    }

    /// Refuses, within `txn`, a write of `unit` that is not based on its current
    /// revision. In any case, `txn` conflicts with any other write of the unit
    /// from here on.
    pub(super) fn check(
        &self,
        txn: &Txn<'_>,
        unit: Unit<'_>,
        based_on: AlertSettingRevision,
    ) -> Result<()> {
        let current = self.lock(txn, unit)?;
        if current == based_on {
            Ok(())
        } else {
            Err(AlertSettingChanged { current }.into())
        }
    }

    /// Returns the revision of `unit`, so that `txn` conflicts with any other
    /// write of the unit from here on.
    pub(super) fn lock(&self, txn: &Txn<'_>, unit: Unit<'_>) -> Result<AlertSettingRevision> {
        decode(get_for_update(txn, &self.0, &unit.key())?.as_deref())
    }

    /// Gives `unit` a new revision within `txn` and returns it.
    pub(super) fn renew(&self, txn: &Txn<'_>, unit: Unit<'_>) -> Result<AlertSettingRevision> {
        let revision = AlertSettingRevision(rand::random());
        put(txn, &self.0, &unit.key(), &revision.0)?;
        Ok(revision)
    }
}

fn decode(row: Option<&[u8]>) -> Result<AlertSettingRevision> {
    row.map_or_else(
        || Ok(AlertSettingRevision::default()),
        |row| {
            row.try_into()
                .map(AlertSettingRevision)
                .context("a revision of alert settings is not 16 bytes")
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_revision_is_read_back_from_its_text() {
        let revision = AlertSettingRevision(*b"\x00\x01\x02\x03\xfc\xfd\xfe\xff89abcdef");
        assert_eq!(revision.to_string(), "00010203fcfdfeff3839616263646566");
        assert_eq!(revision.to_string().parse(), Ok(revision));
        assert_eq!(
            AlertSettingRevision::default().to_string().parse(),
            Ok(AlertSettingRevision::default())
        );
        for text in ["", "00", "0001020304050607080910111213141516", "zz"] {
            assert_eq!(
                text.parse::<AlertSettingRevision>(),
                Err(InvalidAlertSettingRevision)
            );
        }
    }
}
