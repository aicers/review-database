//! Observed bodies, independent of binding evidence and device change history.

use std::net::IpAddr;

use anyhow::Result;
use review_protocol::types::{DaiObservationBody, DaiObservationKind};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Dai, KeyWriter, Txn,
    device::device_prefix,
    hash::{identifier_hash, prefix_hash},
    observation::body_kind,
};

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub(super) struct ObservedRow {
    pub body: DaiObservationBody,
    pub first_seen: i64,
    pub last_seen: i64,
}

impl ObservedRow {
    pub(super) fn widen(&mut self, other: &Self) {
        self.first_seen = self.first_seen.min(other.first_seen);
        self.last_seen = self.last_seen.max(other.last_seen);
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub(super) struct AttributeRow {
    pub observed: ObservedRow,
    pub site: String,
    pub ip: IpAddr,
}

impl AttributeRow {
    pub(super) fn widen(&mut self, other: &Self) {
        let later = match (&self.observed.body, &other.observed.body) {
            (
                DaiObservationBody::Dhcpv6Lease { time, .. },
                DaiObservationBody::Dhcpv6Lease {
                    time: other_time, ..
                },
            ) => other_time > time,
            _ => other.observed.last_seen > self.observed.last_seen,
        };
        if later {
            if matches!(other.observed.body, DaiObservationBody::Dhcpv6Lease { .. }) {
                self.observed.body.clone_from(&other.observed.body);
            }
            self.site.clone_from(&other.site);
            self.ip = other.ip;
        }
        self.observed.widen(&other.observed);
    }
}

pub(super) fn mac_text(mac: [u8; 6]) -> String {
    mac.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub(super) fn fingerprint_prefix(customer: u32, mac: &str) -> Vec<u8> {
    KeyWriter::default().u32(customer).str(mac).finish()
}

pub(super) fn attribute_key(
    customer: u32,
    device: Uuid,
    body: &DaiObservationBody,
) -> Result<Vec<u8>> {
    Ok(KeyWriter::default()
        .u32(customer)
        .uuid(device)
        .dai_kind(body_kind(body))
        .hash(&prefix_hash(body)?)
        .finish())
}

impl Dai<'_> {
    /// Stores the DHCP fingerprint `row` of `mac`, widening the times of a
    /// row with the same body, and returns whether it added a row.
    pub(super) fn write_fingerprint(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        mac: &str,
        row: &ObservedRow,
    ) -> Result<bool> {
        let mut key = fingerprint_prefix(customer, mac);
        key.extend_from_slice(&identifier_hash(&row.body)?);
        let stored = Self::get_row::<ObservedRow>(txn, &self.fingerprints, &key)?;
        let added = stored.is_none();
        let mut merged = stored.unwrap_or_else(|| row.clone());
        merged.widen(row);
        Self::put_row(txn, &self.fingerprints, &key, &merged)?;
        if let Some(device) = self
            .identifier_in(txn, customer, &super::device::Identifier::mac(mac))?
            .and_then(|row| row.device)
        {
            self.widen_unknown_fingerprint(txn, customer, device, &merged)?;
        }
        Ok(added)
    }

    /// Stores the observed attribute `row` of `device`, widening the times of
    /// a row with the same body, and returns whether it added a row.
    pub(super) fn write_attribute(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        device: Uuid,
        row: &AttributeRow,
    ) -> Result<bool> {
        // Serializes insertions with operator merge and split scans.
        self.lock_device(txn, customer, device)?;
        let key = attribute_key(customer, device, &row.observed.body)?;
        let stored = Self::get_row::<AttributeRow>(txn, &self.attributes, &key)?;
        let added = stored.is_none();
        let mut merged = stored.unwrap_or_else(|| row.clone());
        merged.widen(row);
        Self::put_row(txn, &self.attributes, &key, &merged)?;
        self.widen_unknown_fingerprint(txn, customer, device, &merged.observed)?;
        Ok(added)
    }

    pub(super) fn merge_attributes(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        from: Uuid,
        to: Uuid,
    ) -> Result<()> {
        for (key, _) in Self::scan(&self.attributes, txn, &device_prefix(customer, from))? {
            if let Some(row) = Self::get_row::<AttributeRow>(txn, &self.attributes, &key)? {
                self.write_attribute(txn, customer, to, &row)?;
                Self::delete_row(txn, &self.attributes, &key)?;
            }
        }
        Ok(())
    }
}

/// A DHCP fingerprint observed for a MAC identifier held by a device.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiDhcpFingerprint {
    /// The MAC identifier, in colon-separated lowercase hexadecimal.
    pub mac: String,
    /// The observed DHCP fingerprint body.
    pub body: DaiObservationBody,
    /// The first sighting, in nanoseconds since the UNIX epoch.
    pub first_seen: i64,
    /// The last sighting, in nanoseconds since the UNIX epoch.
    pub last_seen: i64,
}

/// An observed device attribute attached through an address.
///
/// `DHCPv6` prefixes attach through their DUID MAC owner; other attributes
/// attach through a covering address binding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiObservedAttribute {
    /// The observation kind.
    pub kind: DaiObservationKind,
    /// The body as received. What is inferred from it is kept apart, in the
    /// device's [`DaiDeviceClassification`](crate::DaiDeviceClassification).
    pub body: DaiObservationBody,
    /// The site token of the attachment address.
    pub site: String,
    /// The IP address through which the attribute was attached.
    pub ip: IpAddr,
    /// The first sighting, in nanoseconds since the UNIX epoch.
    pub first_seen: i64,
    /// The last sighting, in nanoseconds since the UNIX epoch.
    pub last_seen: i64,
}
