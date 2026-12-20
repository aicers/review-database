//! Operator declarations and permanent interval history for binding replay.
use std::{collections::BTreeSet, net::IpAddr};

use anyhow::Result;
use serde::{Deserialize, Serialize};

use super::{
    Dai, DaiConfigError, DaiRead, DaiSettings, Txn,
    binding::Bindings,
    customer_key,
    device::{address_key, decode_address_key},
};

/// An operator-declared shared address and its replacement memo.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiSharedIpEntry {
    pub site: String,
    pub ip: IpAddr,
    pub memo: String,
}

/// A shared address with its original declaration time in nanoseconds.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaiSharedIp {
    pub site: String,
    pub ip: IpAddr,
    pub memo: String,
    pub declared_at: i64,
}

/// The shared address set, ordered by site token then IP, and its revision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiSharedIps {
    pub entries: Vec<DaiSharedIp>,
    pub revision: u64,
}

/// The declaration value; the address and site live in its key.
#[derive(Deserialize, Serialize)]
pub(super) struct SharedIpRow {
    memo: String,
    pub(super) declared_at: i64,
}

impl Dai<'_> {
    pub(super) fn shared_entries(
        &self,
        read: &impl DaiRead,
        customer: u32,
    ) -> Result<Vec<DaiSharedIp>> {
        let mut entries = Self::scan(&self.shared_ips, read, &customer_key(customer))?
            .into_iter()
            .map(|(key, value)| {
                let (_, site, ip) = decode_address_key(&key)?;
                let row: SharedIpRow = super::super::deserialize(&value)?;
                Ok(DaiSharedIp {
                    site,
                    ip,
                    memo: row.memo,
                    declared_at: row.declared_at,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        entries.sort_unstable_by(|a, b| (&a.site, a.ip).cmp(&(&b.site, b.ip)));
        Ok(entries)
    }

    pub(crate) fn shared_ips(&self, customer: u32) -> Result<DaiSharedIps> {
        let snapshot = self.db.snapshot();
        Ok(DaiSharedIps {
            entries: self.shared_entries(&snapshot, customer)?,
            revision: Self::value_in::<DaiSettings>(
                &snapshot,
                &self.settings,
                &customer_key(customer),
            )?
            .unwrap_or_default()
            .shared_ip_revision,
        })
    }

    pub(super) fn shared_intervals(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        site: &str,
        ip: IpAddr,
    ) -> Result<Vec<(i64, Option<i64>)>> {
        Ok(Self::get_row(
            txn,
            &self.shared_ip_history,
            &address_key(customer, site, ip),
        )?
        .unwrap_or_default())
    }

    pub(crate) fn replace_shared_ips(
        &self,
        customer: u32,
        expected: u64,
        entries: &[DaiSharedIpEntry],
        now: i64,
    ) -> Result<u64> {
        self.write(|txn| {
            self.lock_customer(txn, customer)?;
            let mut settings = self.stored_settings(txn, customer)?.unwrap_or_default();
            if settings.shared_ip_revision != expected {
                return Err(DaiConfigError::StaleRevision {
                    stored: settings.shared_ip_revision,
                }
                .into());
            }
            let sites = self.sites_in(txn, customer)?;
            let mut seen = BTreeSet::new();
            for entry in entries {
                if !sites.iter().any(|site| site.token == entry.site) {
                    return Err(DaiConfigError::UnknownSharedIpSite {
                        site: entry.site.clone(),
                    }
                    .into());
                }
                if entry.ip.is_unspecified() {
                    return Err(DaiConfigError::UnspecifiedSharedIp {
                        site: entry.site.clone(),
                    }
                    .into());
                }
                if !seen.insert((&entry.site, entry.ip)) {
                    return Err(DaiConfigError::DuplicateSharedIp {
                        site: entry.site.clone(),
                        ip: entry.ip,
                    }
                    .into());
                }
            }
            let old = self.shared_entries(txn, customer)?;
            for entry in &old {
                if seen.contains(&(&entry.site, entry.ip)) {
                    continue;
                }
                let key = address_key(customer, &entry.site, entry.ip);
                let lock = self.lock_ip_state(txn, customer, &entry.site, entry.ip)?;
                let mut history = self.shared_intervals(txn, customer, &entry.site, entry.ip)?;
                if let Some((_, end)) = history.last_mut() {
                    *end = Some(now);
                }
                Self::put_row(txn, &self.shared_ip_history, &key, &history)?;
                Self::delete_row(txn, &self.shared_ips, &key)?;
                let stored = self.bindings_in(txn, customer, &entry.site, entry.ip)?;
                let mut current = Bindings(stored.clone(), history);
                // Already-applied evidence at or after undeclaration can now
                // bind again; restore it in the same transaction as the history.
                self.replay_bindings(
                    txn,
                    customer,
                    (&entry.site, entry.ip),
                    &mut current,
                    i64::MIN,
                    now,
                )?;
                self.write_bindings(txn, customer, &entry.site, entry.ip, &stored, &current.0)?;
                self.write_ip_state(txn, &lock)?;
            }
            for entry in entries {
                let previous = old
                    .iter()
                    .find(|old| old.site == entry.site && old.ip == entry.ip);
                let key = address_key(customer, &entry.site, entry.ip);
                if previous.is_none() {
                    let lock = self.lock_ip_state(txn, customer, &entry.site, entry.ip)?;
                    let mut history =
                        self.shared_intervals(txn, customer, &entry.site, entry.ip)?;
                    history.push((now, None));
                    Self::put_row(txn, &self.shared_ip_history, &key, &history)?;
                    let stored = self.bindings_in(txn, customer, &entry.site, entry.ip)?;
                    let mut current = Bindings(stored.clone(), history);
                    // A declaration can precede evidence already applied. Replay
                    // restores the last pre-declaration lease and strong time too.
                    self.replay_bindings(
                        txn,
                        customer,
                        (&entry.site, entry.ip),
                        &mut current,
                        i64::MIN,
                        now,
                    )?;
                    current.enforce_shared();
                    self.write_bindings(txn, customer, &entry.site, entry.ip, &stored, &current.0)?;
                    self.write_ip_state(txn, &lock)?;
                }
                Self::put_row(
                    txn,
                    &self.shared_ips,
                    &key,
                    &SharedIpRow {
                        memo: entry.memo.clone(),
                        declared_at: previous.map_or(now, |old| old.declared_at),
                    },
                )?;
            }
            settings.shared_ip_revision = settings.shared_ip_revision.wrapping_add(1);
            self.put_settings(txn, customer, &settings)?;
            Ok(settings.shared_ip_revision)
        })
    }
}
