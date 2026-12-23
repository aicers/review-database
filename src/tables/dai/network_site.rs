//! The network-to-site table: the site of the addresses endpoints report.
//!
//! `dai network sites` holds one row per customer, the whole table with its
//! revision, so a read of the row gives the entries and the revision of one
//! replacement, and a replacement writes them together.
//!
//! A replacement takes the customer's guard, as does the removal of a site,
//! so of the two racing each other the later is checked again: no entry
//! names a site that is not stored. The deletion of the customer reads the
//! guard too and deletes the sites with the table, and a customer without a
//! stored site is refused even an empty table, so a replacement racing the
//! deletion never leaves a table behind.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use anyhow::Result;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{Dai, DaiConfigError, DaiRead, customer_key};

/// The most rows a customer's network-to-site table has.
pub const DAI_NETWORK_SITES_MAX_ROWS: usize = 1_000;

/// A row of a customer's network-to-site table: the site of the addresses of
/// `network` that an endpoint reports.
// Part of a stored value: its fields are stored in this order.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaiNetworkSite {
    /// The network, `IPv4` or `IPv6`; its host bits are cleared when stored.
    pub network: IpNet,
    /// The endpoint whose reports the row is for, or `None` for those of every
    /// endpoint that has no matching row of its own.
    pub server: Option<Uuid>,
    /// The token of the site.
    pub site: String,
}

/// A customer's network-to-site table and its revision.
// The stored value of a `dai network sites` row: its fields are stored in
// this order.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaiNetworkSites {
    /// The rows, ordered by network, `IPv4` before `IPv6`, and then by
    /// `server`, the one without a `server` first.
    pub rows: Vec<DaiNetworkSite>,
    /// The revision of the table: 0 until its first replacement, and
    /// incremented by every replacement and by nothing else.
    pub revision: u64,
}

impl DaiNetworkSites {
    /// Returns the site of `ip` as `endpoint` reports it: that of the row with
    /// the longest matching prefix among the rows of `endpoint`, or, only if
    /// none of them matches, among the rows without a `server`.
    pub(super) fn site_of(&self, endpoint: Uuid, ip: IpAddr) -> Option<&str> {
        self.longest_match(Some(endpoint), ip)
            .or_else(|| self.longest_match(None, ip))
    }

    fn longest_match(&self, server: Option<Uuid>, ip: IpAddr) -> Option<&str> {
        self.rows
            .iter()
            .filter(|row| row.server == server && row.network.contains(&ip))
            .max_by_key(|row| row.network.prefix_len())
            .map(|row| row.site.as_str())
    }
}

impl Dai<'_> {
    /// Returns the customer's network-to-site table as `reader` sees it.
    pub(super) fn network_sites_in(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
    ) -> Result<DaiNetworkSites> {
        Ok(
            Self::value_in(reader, &self.network_sites, &customer_key(customer))?
                .unwrap_or_default(),
        )
    }

    /// Returns the customer's network-to-site table and its revision.
    pub(crate) fn network_sites(&self, customer: u32) -> Result<DaiNetworkSites> {
        self.read(|txn| self.network_sites_in(txn, customer))
    }

    /// Replaces the customer's network-to-site table with `rows`, given its
    /// expected revision, and returns the new revision.
    pub(crate) fn replace_network_sites(
        &self,
        customer: u32,
        expected_revision: u64,
        rows: &[DaiNetworkSite],
    ) -> Result<u64> {
        let key = customer_key(customer);
        self.write(|txn| {
            self.lock_customer(txn, customer)?;
            let stored: DaiNetworkSites =
                Self::get_row(txn, &self.network_sites, &key)?.unwrap_or_default();
            if stored.revision != expected_revision {
                return Err(DaiConfigError::StaleRevision {
                    stored: stored.revision,
                }
                .into());
            }
            if rows.len() > DAI_NETWORK_SITES_MAX_ROWS {
                return Err(DaiConfigError::TooManyNetworkSites { count: rows.len() }.into());
            }
            let sites = self.sites_in(txn, customer)?;
            let mut endpoints = BTreeSet::new();
            let mut sorted = BTreeMap::new();
            for row in rows {
                let network = row.network.trunc();
                if !sites.iter().any(|site| site.token == row.site) {
                    return Err(DaiConfigError::UnknownNetworkSite {
                        network,
                        server: row.server,
                        site: row.site.clone(),
                    }
                    .into());
                }
                if let Some(server) = row.server
                    && !endpoints.contains(&server)
                {
                    if !self.is_endpoint_of(txn, customer, server)? {
                        return Err(
                            DaiConfigError::NotEndpointOfCustomer { network, server }.into()
                        );
                    }
                    endpoints.insert(server);
                }
                if sorted
                    .insert((network, row.server), row.site.as_str())
                    .is_some()
                {
                    return Err(DaiConfigError::DuplicateNetworkSite {
                        network,
                        server: row.server,
                    }
                    .into());
                }
            }
            // A row would have been refused for its site; an empty table has
            // none to refuse.
            if sites.is_empty() {
                return Err(DaiConfigError::NoStoredSite.into());
            }
            let table = DaiNetworkSites {
                rows: sorted
                    .into_iter()
                    .map(|((network, server), site)| DaiNetworkSite {
                        network,
                        server,
                        site: site.to_string(),
                    })
                    .collect(),
                revision: stored.revision.wrapping_add(1),
            };
            #[cfg(test)]
            super::run_after_checks_hook(self.db);
            Self::put_row(txn, &self.network_sites, &key, &table)?;
            Ok(table.revision)
        })
    }
}
