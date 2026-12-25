//! The MAC addresses the endpoints reported (`dai host macs`), keyed by
//! (customer, MAC, endpoint).
//!
//! An endpoint reports its adapters in its interface table (see `host_state`).
//! [`table_macs`] gives those of a table that identify the host. A row holds
//! the first and the last time an endpoint reported a MAC, and is written in
//! the transaction that stores or confirms the table. The processing of the
//! endpoint does so too, for a table stored before there were such rows. The
//! last time moves only by more than 1 hour, as that of a confirmation does.
//!
//! "Reported lately" is within [`REPORTED_AGE`] by the last time. The rows of a
//! MAC are found without reading any other, those of an endpoint only by its
//! table or by a scan of the customer's.
//!
//! The reads here scan without tracking. A transaction that adds a row of an
//! endpoint, or has one hold for a time it did not, writes the identifier row of
//! the MAC, unchanged. The application of evidence reads that for update before it
//! scans the rows of the MAC, and so conflicts (see `mac_choice`). Others that
//! decide from the rows of a MAC do not: the transaction that adds one reads
//! nothing they write, so it might as well have come after them.
//!
//! No error message or log line here holds a MAC.

use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

use anyhow::Result;
use review_protocol::types::DaiHostInterfaceRow;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Dai, DaiRead, KeyReader, KeyWriter, Txn,
    apply::arp::is_virtual_mac,
    cursor::DAY,
    customer_key,
    device::{DeviceRow, Identifier, IdentifierRow, device_key, identifier_key, valid_mac},
    endpoint::{ReportRow, endpoint_key},
    host_state::CONFIRMATION_STEP,
    retention::HistoryStarts,
};

/// How long before "now" the last time of a row counts as lately: 30 days.
pub(super) const REPORTED_AGE: i64 = 30 * DAY;
/// The bit of the first byte of a MAC that tells it is locally administered.
const LOCALLY_ADMINISTERED_BIT: u8 = 0x02;
/// The types of the interfaces whose MACs count, as the endpoints send them.
const TYPE_ETHERNET: &str = "ethernet";
const TYPE_WIFI: &str = "wifi";

/// A MAC address that endpoints of a device and endpoints of other devices
/// reported.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiSharedMac {
    /// The MAC address, as lowercase colon-separated hex.
    pub mac: String,
    /// The endpoints of the device that reported it, in id order.
    pub endpoints: Vec<Uuid>,
    /// The endpoints of other devices that reported it, in id order.
    pub others: Vec<DaiMacEndpoint>,
}

/// An endpoint of another device that reported a MAC address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaiMacEndpoint {
    /// The endpoint.
    pub endpoint: Uuid,
    /// Its device.
    pub device: Uuid,
}

/// The type of the adapter a MAC is of.
///
/// It is stored by position: a type is added at the end only.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) enum Adapter {
    Ethernet,
    Wifi,
}

/// The stored value of a `dai host macs` row.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct HostMacRow {
    /// The first time the endpoint reported the MAC.
    pub(super) first: i64,
    /// The last time it did, up to 1 hour before the latest one.
    pub(super) last: i64,
    pub(super) adapter: Adapter,
}

/// Returns the MACs of the interface table `rows` that identify its host, with
/// the adapter of each.
///
/// Those of rows of another type do not, nor do values that are no unicast MAC,
/// virtual router MACs, and the locally administered MACs of `wifi` rows, which
/// are random. A MAC of rows of both types is that of the `ethernet` one.
pub(super) fn table_macs(rows: &[DaiHostInterfaceRow]) -> BTreeMap<String, Adapter> {
    let mut macs = BTreeMap::new();
    for row in rows {
        let adapter = match row.r#type.as_deref() {
            Some(TYPE_ETHERNET) => Adapter::Ethernet,
            Some(TYPE_WIFI) => Adapter::Wifi,
            _ => continue,
        };
        let Some(bytes) = row.mac else {
            continue;
        };
        let [first, ..] = bytes;
        let random = adapter == Adapter::Wifi && first & LOCALLY_ADMINISTERED_BIT != 0;
        if random || is_virtual_mac(bytes) {
            continue;
        }
        let Some(mac) = valid_mac(&bytes) else {
            continue;
        };
        match macs.entry(mac) {
            Entry::Vacant(entry) => {
                entry.insert(adapter);
            }
            Entry::Occupied(mut entry) => {
                if adapter == Adapter::Ethernet {
                    entry.insert(adapter);
                }
            }
        }
    }
    macs
}

/// Returns the prefix of the keys of the rows of `mac`.
fn mac_prefix(customer: u32, mac: &str) -> Vec<u8> {
    KeyWriter::default().u32(customer).str(mac).finish()
}

pub(super) fn host_mac_key(customer: u32, mac: &str, endpoint: Uuid) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .str(mac)
        .uuid(endpoint)
        .finish()
}

/// Returns the MAC and the endpoint of a `dai host macs` key.
pub(super) fn decode_host_mac_key(key: &[u8]) -> Result<(String, Uuid)> {
    let mut reader = KeyReader::new(key);
    reader.u32()?;
    let mac = reader.str()?;
    let endpoint = reader.uuid()?;
    reader.finish()?;
    Ok((mac, endpoint))
}

impl Dai<'_> {
    /// Records within `txn` that `endpoint` reported `macs` at `time`, the time
    /// its interface table was confirmed.
    pub(super) fn record_host_macs(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
        macs: &BTreeMap<String, Adapter>,
        time: i64,
    ) -> Result<()> {
        for (mac, &adapter) in macs {
            let key = host_mac_key(customer, mac, endpoint);
            let stored: Option<HostMacRow> = Self::get_row(txn, &self.host_macs, &key)?;
            let row = stored.map_or(
                HostMacRow {
                    first: time,
                    last: time,
                    adapter,
                },
                |stored| HostMacRow {
                    last: if time.saturating_sub(stored.last) > CONFIRMATION_STEP {
                        time
                    } else {
                        stored.last
                    },
                    adapter,
                    ..stored
                },
            );
            if stored != Some(row) {
                Self::put_row(txn, &self.host_macs, &key, &row)?;
            }
            // Whether the endpoint has the MAC at a time it did not have it at.
            if stored.is_none_or(|stored| row.last.saturating_sub(stored.last) > REPORTED_AGE) {
                self.touch_identifier(txn, customer, &Identifier::mac(mac))?;
            }
        }
        Ok(())
    }

    /// Writes, within `txn`, the row of `id` as it is, so that whoever read it for
    /// update conflicts: deleting it again where there is none, since a delete is
    /// a write too and leaves no row behind.
    fn touch_identifier(&self, txn: &Txn<'_>, customer: u32, id: &Identifier) -> Result<()> {
        match self.identifier_in(txn, customer, id)? {
            Some(row) => self.put_identifier(txn, customer, id, &row),
            None => Self::delete_row(txn, &self.identifiers, &identifier_key(customer, id)),
        }
    }

    /// Returns the endpoints that ever reported `mac`, by the stored rows, each
    /// with the last time it did.
    pub(super) fn mac_reporters(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        mac: &str,
    ) -> Result<BTreeMap<Uuid, i64>> {
        Ok(self
            .mac_rows(reader, customer, mac)?
            .into_iter()
            .map(|(endpoint, row)| (endpoint, row.last))
            .collect())
    }

    /// Returns the rows of `mac` by endpoint.
    pub(super) fn mac_rows(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        mac: &str,
    ) -> Result<BTreeMap<Uuid, HostMacRow>> {
        Self::scan(&self.host_macs, reader, &mac_prefix(customer, mac))?
            .into_iter()
            .map(|(key, value)| {
                let row = super::super::deserialize(&value)?;
                Ok((decode_host_mac_key(&key)?.1, row))
            })
            .collect()
    }

    /// Returns the MACs each of `endpoints` ever reported, by the stored rows,
    /// with the row of each. It scans the rows of the customer.
    pub(super) fn macs_of_endpoints(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        endpoints: &BTreeSet<Uuid>,
    ) -> Result<BTreeMap<Uuid, Vec<(String, HostMacRow)>>> {
        let mut macs: BTreeMap<Uuid, Vec<(String, HostMacRow)>> = BTreeMap::new();
        for (key, value) in Self::scan(&self.host_macs, reader, &customer_key(customer))? {
            let (mac, endpoint) = decode_host_mac_key(&key)?;
            if endpoints.contains(&endpoint) {
                let row = super::super::deserialize(&value)?;
                macs.entry(endpoint).or_default().push((mac, row));
            }
        }
        Ok(macs)
    }

    /// Returns whether one of `endpoints` lately reported `mac` at `now`, reading
    /// their rows of it for update within `txn`.
    pub(super) fn is_lately_reported(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        mac: &str,
        endpoints: &[Uuid],
        now: i64,
    ) -> Result<bool> {
        let oldest = now.saturating_sub(REPORTED_AGE);
        for &endpoint in endpoints {
            let key = host_mac_key(customer, mac, endpoint);
            if Self::get_row::<HostMacRow>(txn, &self.host_macs, &key)?
                .is_some_and(|row| row.last >= oldest)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Returns whether no other endpoint than `endpoint` lately reported `mac`
    /// at `now`.
    ///
    /// Those of `own`, the endpoints of its device, do not count, nor do those
    /// whose latest report is older than the first one of `endpoint`: the
    /// machine was reinstalled since.
    pub(super) fn is_sole_reporter(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        mac: &str,
        endpoint: Uuid,
        own: &[Uuid],
        now: i64,
    ) -> Result<bool> {
        let oldest = now.saturating_sub(REPORTED_AGE);
        let report = |endpoint: Uuid| -> Result<Option<ReportRow>> {
            Self::value_in(
                reader,
                &self.endpoint_reports,
                &endpoint_key(customer, endpoint),
            )
        };
        let mut first_report = None;
        for (other, last) in self.mac_reporters(reader, customer, mac)? {
            if last < oldest || other == endpoint || own.contains(&other) {
                continue;
            }
            let first = match first_report {
                Some(first) => first,
                None => *first_report.insert(report(endpoint)?.map(|row| row.first_received_at)),
            };
            let latest = report(other)?.map(|row| row.received_at);
            if !matches!((latest, first), (Some(latest), Some(first)) if latest < first) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Returns whether endpoints of two or more devices lately reported `mac` at
    /// `now`, by the rule of [`shared_macs`](Self::shared_macs): each endpoint
    /// counts for the device it is on now, and one without a device not at all.
    ///
    /// It reads the rows of `mac` only, and those of the endpoints in them.
    pub(super) fn is_lately_shared(
        &self,
        reader: &impl DaiRead,
        customer: u32,
        mac: &str,
        now: i64,
    ) -> Result<bool> {
        let oldest = now.saturating_sub(REPORTED_AGE);
        let mut reporters = self.mac_reporters(reader, customer, mac)?;
        reporters.retain(|_, last| *last >= oldest);
        if reporters.len() < 2 {
            return Ok(false);
        }
        let mut found = None;
        for endpoint in reporters.into_keys() {
            let Some(device) = self.endpoint_device_in(reader, customer, endpoint)? else {
                continue;
            };
            if *found.get_or_insert(device) != device {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Returns, as [`Store::dai_shared_macs`](crate::Store::dai_shared_macs)
    /// describes, the MACs that endpoints of the device `device` names and
    /// endpoints of others lately reported at `now`.
    pub(crate) fn shared_macs(
        &self,
        customer: u32,
        device: Uuid,
        now: i64,
    ) -> Result<Vec<DaiSharedMac>> {
        let snapshot = self.db.snapshot();
        let Some(current) = self.current_device_in(&snapshot, customer, device)? else {
            return Ok(Vec::new());
        };
        let row: Option<DeviceRow> =
            Self::value_in(&snapshot, &self.devices, &device_key(customer, current))?;
        let own: BTreeSet<Uuid> = match row {
            Some(row) => row.endpoints()?.into_iter().collect(),
            None => BTreeSet::new(),
        };
        if own.is_empty() {
            return Ok(Vec::new());
        }
        let oldest = now.saturating_sub(REPORTED_AGE);
        let mut reporters: BTreeMap<String, Vec<Uuid>> = BTreeMap::new();
        for (key, value) in Self::scan(&self.host_macs, &snapshot, &customer_key(customer))? {
            let row: HostMacRow = super::super::deserialize(&value)?;
            if row.last >= oldest {
                let (mac, endpoint) = decode_host_mac_key(&key)?;
                reporters.entry(mac).or_default().push(endpoint);
            }
        }
        let mut shared = Vec::new();
        for (mac, reporters) in reporters {
            let (endpoints, rest): (Vec<Uuid>, Vec<Uuid>) = reporters
                .into_iter()
                .partition(|endpoint| own.contains(endpoint));
            if endpoints.is_empty() {
                continue;
            }
            let mut others = Vec::new();
            for endpoint in rest {
                let key = identifier_key(customer, &Identifier::endpoint(endpoint));
                let held: Option<IdentifierRow> =
                    Self::value_in(&snapshot, &self.identifiers, &key)?;
                if let Some(device) = held.and_then(|row| row.device) {
                    others.push(DaiMacEndpoint { endpoint, device });
                }
            }
            if !others.is_empty() {
                shared.push(DaiSharedMac {
                    mac,
                    endpoints,
                    others,
                });
            }
        }
        Ok(shared)
    }

    /// Deletes the rows whose last time is before their customer's history in
    /// `starts`.
    pub(super) fn expire_host_macs(&self, starts: &HistoryStarts) -> Result<()> {
        self.delete_expired(&self.host_macs, starts, |value| {
            Ok(super::super::deserialize::<HostMacRow>(value)?.last)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(kind: Option<&str>, mac: Option<[u8; 6]>) -> DaiHostInterfaceRow {
        DaiHostInterfaceRow {
            name: "if0".to_string(),
            r#type: kind.map(str::to_string),
            mac,
            up: None,
            address: None,
            prefix_len: None,
            dhcp: None,
            default_route: None,
        }
    }

    #[test]
    fn only_macs_that_identify_the_host_count() {
        let universal = [0x00, 0x50, 0x56, 1, 2, 3];
        let local = [0x52, 0x54, 0x00, 1, 2, 3];
        for (kind, mac, counts) in [
            (Some("ethernet"), Some(universal), true),
            (Some("wifi"), Some(universal), true),
            (Some("virtual"), Some(universal), false),
            (Some("loopback"), Some(universal), false),
            (Some("Ethernet"), Some(universal), false),
            (Some(""), Some(universal), false),
            (None, Some(universal), false),
            (Some("ethernet"), None, false),
            (Some("ethernet"), Some([0; 6]), false),
            (Some("ethernet"), Some([0xff; 6]), false),
            (Some("ethernet"), Some([0x01, 0, 0, 0, 0, 1]), false),
            (Some("ethernet"), Some([0, 0, 0x5e, 0, 1, 7]), false),
            (Some("wifi"), Some([0, 0, 0x0c, 7, 0xac, 1]), false),
            (Some("ethernet"), Some(local), true),
            (Some("wifi"), Some(local), false),
        ] {
            let macs = table_macs(&[row(kind, mac)]);
            assert_eq!(macs.len(), usize::from(counts), "{kind:?} {mac:?}");
        }
    }

    #[test]
    fn a_mac_of_both_types_is_of_the_ethernet_adapter() {
        let mac = Some([0x00, 0x50, 0x56, 1, 2, 3]);
        let rows = [row(Some("ethernet"), mac), row(Some("wifi"), mac)];
        let reversed: Vec<_> = rows.iter().rev().cloned().collect();
        for rows in [rows.as_slice(), &reversed] {
            let expected = BTreeMap::from([("00:50:56:01:02:03".to_string(), Adapter::Ethernet)]);
            assert_eq!(table_macs(rows), expected);
        }
    }

    #[test]
    fn keys_round_trip() {
        let endpoint = Uuid::from_u128(7);
        let key = host_mac_key(4, "00:50:56:01:02:03", endpoint);
        assert!(key.starts_with(&mac_prefix(4, "00:50:56:01:02:03")));
        assert_eq!(
            decode_host_mac_key(&key).unwrap(),
            ("00:50:56:01:02:03".to_string(), endpoint)
        );
    }
}
