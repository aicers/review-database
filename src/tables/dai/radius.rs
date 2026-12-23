//! RADIUS accounting generations and their account products.

use std::{collections::HashMap, net::IpAddr};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Dai, KeyWriter, Txn, customer_key,
    device::{EvidenceRow, device_prefix},
    observation::IdHash,
    retention::HistoryStarts,
};

pub(super) const RADIUS_TRANSITIONS: usize = 64;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct RadiusRecord {
    pub(super) evidence: EvidenceRow,
    pub(super) hash: IdHash,
    pub(super) last_seen: i64,
    /// The immutable first-application decision, rewritten only by account merge.
    pub(super) account: Option<Uuid>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct RadiusSession {
    pub(super) records: Vec<RadiusRecord>,
    /// The cap boundary closes the generation without being a kept transition.
    pub(super) closing: Option<RadiusRecord>,
    pub(super) latest: i64,
    pub(super) capped: bool,
    pub(super) ips: Vec<IpAddr>,
    pub(super) bindings: Vec<Vec<u8>>,
    pub(super) account_bindings: Vec<Vec<u8>>,
    pub(super) device_accounts: Vec<Vec<u8>>,
    /// Generations sharing device-account keys; replay follows only these peers.
    pub(super) device_peers: Vec<Vec<u8>>,
}

impl RadiusSession {
    pub(super) fn all_records(&self) -> impl Iterator<Item = &RadiusRecord> {
        self.records.iter().chain(self.closing.iter())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct RadiusAccountRow {
    pub(super) end: Option<i64>,
    pub(super) account: Uuid,
    pub(super) end_estimated: bool,
    pub(super) session: Vec<u8>,
    pub(super) last: i64,
    pub(super) inactivity: i64,
    pub(super) device: Option<Uuid>,
    pub(super) mac: Option<String>,
    pub(super) nas_id: String,
    pub(super) nas_port: u32,
    pub(super) nas_port_id: String,
}

impl RadiusAccountRow {
    pub(super) fn effective_end(&self) -> i64 {
        self.end
            .unwrap_or_else(|| self.last.saturating_add(self.inactivity))
    }
}

pub(super) fn device_account_key(
    customer: u32,
    device: Uuid,
    start: i64,
    account: Uuid,
) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .uuid(device)
        .i64(start)
        .uuid(account)
        .finish()
}

impl Dai<'_> {
    pub(super) fn radius_account_referenced(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        account: Uuid,
    ) -> Result<bool> {
        for map in [&self.account_bindings, &self.device_accounts] {
            for (_, value) in Self::scan(map, txn, &customer_key(customer))? {
                if super::super::deserialize::<RadiusAccountRow>(&value)?.account == account {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Returns whether, as `txn` sees them, `account` has a `dai device
    /// accounts` interval on `device` that starts at, continues through or
    /// ends at `time`. The scan is not tracked.
    pub(super) fn has_device_account_at(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        (device, account): (Uuid, Uuid),
        time: i64,
    ) -> Result<bool> {
        let from = device_prefix(customer, device);
        let to = KeyWriter::default()
            .u32(customer)
            .uuid(device)
            .i64(time.saturating_add(1))
            .finish();
        // The interval, if any, is most likely one of the latest.
        for (_, value) in Self::scan_range(&self.device_accounts, txn, &from, &to)?
            .into_iter()
            .rev()
        {
            let row: RadiusAccountRow = super::super::deserialize(&value)?;
            if row.account == account && time <= row.effective_end() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn repoint_radius_accounts(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        merged: &HashMap<Uuid, Uuid>,
    ) -> Result<()> {
        for (map, device_accounts) in [
            (&self.account_bindings, false),
            (&self.device_accounts, true),
        ] {
            for (key, _) in Self::scan(map, txn, &customer_key(customer))? {
                let Some(mut row) = Self::get_row::<RadiusAccountRow>(txn, map, &key)? else {
                    continue;
                };
                if let Some(survivor) = merged.get(&row.account) {
                    row.account = *survivor;
                    let target = if device_accounts {
                        // Account is the final UUID component of the key.
                        let mut target = key.to_vec();
                        target.truncate(target.len() - 16);
                        target.extend_from_slice(survivor.as_bytes());
                        target
                    } else {
                        key.to_vec()
                    };
                    self.touch_account(txn, customer, *survivor)?;
                    self.put_radius_account(txn, map, &target, &row)?;
                    if target.as_slice() != key.as_ref() {
                        Self::delete_row(txn, map, &key)?;
                    }
                }
            }
        }
        for (key, _) in Self::scan(&self.radius_sessions, txn, &customer_key(customer))? {
            let Some(mut row) = Self::get_row::<RadiusSession>(txn, &self.radius_sessions, &key)?
            else {
                continue;
            };
            for reference in &mut row.device_accounts {
                if let Some(bytes) = reference.get(reference.len().saturating_sub(16)..)
                    && let Ok(account) = Uuid::from_slice(bytes)
                    && let Some(survivor) = merged.get(&account)
                {
                    reference.truncate(reference.len() - 16);
                    reference.extend_from_slice(survivor.as_bytes());
                }
            }
            for record in row.records.iter_mut().chain(row.closing.iter_mut()) {
                if let Some(survivor) = record.account.and_then(|id| merged.get(&id)) {
                    record.account = Some(*survivor);
                    self.touch_account(txn, customer, *survivor)?;
                }
            }
            Self::put_row(txn, &self.radius_sessions, &key, &row)?;
        }
        Ok(())
    }

    pub(super) fn put_radius_account(
        &self,
        txn: &Txn<'_>,
        map: &crate::Map<'_>,
        key: &[u8],
        row: &RadiusAccountRow,
    ) -> Result<()> {
        if let Some(old) = Self::get_row::<RadiusAccountRow>(txn, map, key)? {
            if old.session != row.session {
                // Keep the losing generation discoverable when the winner is
                // shortened or removed. No customer-wide reverse scan is needed.
                for (session, peer) in [(&old.session, &row.session), (&row.session, &old.session)]
                {
                    if let Some(mut stored) =
                        Self::get_row::<RadiusSession>(txn, &self.radius_sessions, session)?
                        && !stored.device_peers.contains(peer)
                    {
                        stored.device_peers.push(peer.clone());
                        Self::put_row(txn, &self.radius_sessions, session, &stored)?;
                    }
                }
            }
            if old.end.unwrap_or(i64::MAX) > row.end.unwrap_or(i64::MAX) {
                return Ok(());
            }
        }
        Self::put_row(txn, map, key, row)
    }

    pub(super) fn move_radius_devices(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        choose: impl Fn(&RadiusAccountRow) -> Option<Uuid>,
    ) -> Result<()> {
        for (key, _) in Self::scan(&self.device_accounts, txn, &customer_key(customer))? {
            let Some(mut row) =
                Self::get_row::<RadiusAccountRow>(txn, &self.device_accounts, &key)?
            else {
                continue;
            };
            let Some(device) = choose(&row) else { continue };
            if row.device == Some(device) {
                continue;
            }
            row.device = Some(device);
            // The start follows the customer's device UUID in the component key.
            let mut reader = super::KeyReader::new(&key);
            reader.u32()?;
            reader.uuid()?;
            let start = reader.i64()?;
            let target = device_account_key(customer, device, start, row.account);
            self.touch_account(txn, customer, row.account)?;
            self.put_radius_account(txn, &self.device_accounts, &target, &row)?;
            Self::delete_row(txn, &self.device_accounts, &key)?;
            if let Some(mut session) =
                Self::get_row::<RadiusSession>(txn, &self.radius_sessions, &row.session)?
            {
                for reference in &mut session.device_accounts {
                    if reference.as_slice() == key.as_ref() {
                        reference.clone_from(&target);
                    }
                }
                Self::put_row(txn, &self.radius_sessions, &row.session, &session)?;
            }
        }
        Ok(())
    }

    /// Deletes the account products that ended, and the session state whose
    /// latest record is, before their customer's history in `starts`, and
    /// writes the estimated end of every product with none that is past it at
    /// `now`.
    pub(super) fn apply_radius_retention(&self, now: i64, starts: &HistoryStarts) -> Result<()> {
        for map in [&self.account_bindings, &self.device_accounts] {
            let keys = self.scan_keys(map, &[])?;
            for key in keys {
                let customer = super::KeyReader::new(&key).u32()?;
                self.write(|txn| {
                    let Some(mut row) = Self::get_row::<RadiusAccountRow>(txn, map, &key)? else {
                        return Ok(());
                    };
                    let end = row.effective_end();
                    if end < starts.of(customer) {
                        Self::delete_row(txn, map, &key)?;
                    } else if row.end.is_none() && end <= now {
                        row.end = Some(end);
                        row.end_estimated = true;
                        self.touch_account(txn, customer, row.account)?;
                        Self::put_row(txn, map, &key, &row)?;
                    }
                    Ok(())
                })?;
            }
        }
        self.delete_expired(&self.radius_sessions, starts, |value| {
            Ok(super::super::deserialize::<RadiusSession>(value)?.latest)
        })
    }
}
