//! The current ids and names of devices and accounts, by ids a caller kept.

use anyhow::Result;
use thiserror::Error;
use uuid::Uuid;

use super::{
    Dai,
    account::{AccountRow, account_key},
    device::{DeviceRow, device_key},
};

/// The most device ids, and the most account ids, one
/// [`Store::dai_names_by_id`](crate::Store::dai_names_by_id) call takes.
pub const DAI_NAMES_BY_ID_MAX_IDS: usize = 100;

/// A refusal of a whole by-id name read, returned inside `anyhow::Error` so
/// callers can use `downcast_ref`.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum DaiNamesByIdError {
    /// The call has more than [`DAI_NAMES_BY_ID_MAX_IDS`] device ids.
    #[error("a by-id name read takes at most {DAI_NAMES_BY_ID_MAX_IDS} device ids, not {count}")]
    TooManyDevices { count: usize },
    /// The call has more than [`DAI_NAMES_BY_ID_MAX_IDS`] account ids.
    #[error("a by-id name read takes at most {DAI_NAMES_BY_ID_MAX_IDS} account ids, not {count}")]
    TooManyAccounts { count: usize },
}

/// The names of the devices and accounts asked for.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DaiNames {
    /// One entry per device id given, in their order.
    pub devices: Vec<DaiNameById>,
    /// One entry per account id given, in their order.
    pub accounts: Vec<DaiNameById>,
}

/// What a device or account id names now.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiNameById {
    /// The id asked for.
    pub requested: Uuid,
    /// The current id, following the alias of an id merged away; `None` if
    /// `requested` names nothing of the customer.
    pub current: Option<Uuid>,
    /// The representative name of the device, `None` if it has none, or the
    /// canonical name of the account.
    pub name: Option<String>,
}

impl DaiNameById {
    /// Returns the entry of `requested`, which leads to `current`, if that
    /// is stored.
    fn new(requested: Uuid, current: Option<(Uuid, Option<String>)>) -> Self {
        let (current, name) = current.map_or((None, None), |(id, name)| (Some(id), name));
        Self {
            requested,
            current,
            name,
        }
    }
}

impl Dai<'_> {
    /// Returns the current ids and names of the customer's `devices` and
    /// `accounts`, as [`Store::dai_names_by_id`](crate::Store::dai_names_by_id)
    /// describes.
    pub(crate) fn names_by_id(
        &self,
        customer: u32,
        devices: &[Uuid],
        accounts: &[Uuid],
    ) -> Result<DaiNames> {
        if devices.len() > DAI_NAMES_BY_ID_MAX_IDS {
            return Err(DaiNamesByIdError::TooManyDevices {
                count: devices.len(),
            }
            .into());
        }
        if accounts.len() > DAI_NAMES_BY_ID_MAX_IDS {
            return Err(DaiNamesByIdError::TooManyAccounts {
                count: accounts.len(),
            }
            .into());
        }
        let snapshot = self.db.snapshot();
        let devices = devices
            .iter()
            .map(|&requested| {
                let id = self.current_or_same(&snapshot, customer, requested)?;
                let row: Option<DeviceRow> =
                    Self::value_in(&snapshot, &self.devices, &device_key(customer, id))?;
                let current = row.map(|row| (id, row.representative_name().map(str::to_string)));
                Ok(DaiNameById::new(requested, current))
            })
            .collect::<Result<_>>()?;
        let accounts = accounts
            .iter()
            .map(|&requested| {
                let id = self.follow_account_aliases(&snapshot, customer, requested)?;
                let row: Option<AccountRow> =
                    Self::value_in(&snapshot, &self.accounts, &account_key(customer, id))?;
                Ok(DaiNameById::new(
                    requested,
                    row.map(|row| (id, Some(row.name))),
                ))
            })
            .collect::<Result<_>>()?;
        Ok(DaiNames { devices, accounts })
    }
}
