//! The detections of newly opened ports (`dai host port alerts`), by which the change
//! feed tells that a detection already covers a new service.
//!
//! An endpoint sends its listening ports about once an hour, and a detection model
//! reports one that was not open before as a `HostStateChange` of the table
//! `listening_port`. The sensors see the same port as a new service of the device
//! ([`FeedChange::ServiceNew`](super::change_feed::FeedChange)). The store of the
//! detection adds an empty row keyed by (customer, endpoint, IP protocol number, port,
//! time), in its own transaction. No address is stored.
//!
//! A new service is *covered* if there is a row of its protocol and port at most
//! [`COVERING_AGE`] before or after it, for an endpoint that was on its device then or
//! is on it now ([`EndpointsOfDevices`]). It is decided at each read of the feed, since
//! the detection often comes after the service. Who had an endpoint when is what its
//! identifier says at the read: a split moves it, a detachment leaves it with the
//! device before.
//!
//! # Concurrency
//!
//! The transaction that adds a row reads the DAI settings of the customer for update.
//! A deletion of the customer removes them before it scans the rows, so none is added
//! after that scan.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result};
use review_protocol::types::{
    Detail, DetectionEvent, HostStateChange, HostStateChangeDetail, raw_event::HostStateValue,
};
use rocksdb::IteratorMode;
use uuid::Uuid;

use super::{
    Dai, DaiRead, KeyReader, KeyWriter, Snapshot, Txn,
    cursor::DAY,
    device::{IdentifierKind, IdentifierRow, decode_identifier_key},
    retention::HistoryStarts,
};

/// The host state table of the listening ports.
const LISTENING_PORT: &str = "listening_port";
/// The IP protocol number of each protocol a listening port can have.
const PROTOCOLS: [(&str, u8); 2] = [("tcp", 6), ("udp", 17)];
/// The longest time between a new service and a detection that covers it: 24 hours.
const COVERING_AGE: i64 = DAY;

/// A newly opened port, as a detection tells of it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PortAlert {
    /// The IP protocol number.
    protocol: u8,
    port: u16,
    /// The time of the detection.
    time: i64,
}

impl PortAlert {
    /// Returns the port that `event` says was opened, or `None` if it is another
    /// detection or does not give the protocol and the port.
    pub(crate) fn of(event: &DetectionEvent) -> Option<Self> {
        let Detail::HostStateChange(detail) = &event.detail else {
            return None;
        };
        if detail.table != LISTENING_PORT || detail.change != HostStateChange::Added {
            return None;
        }
        let HostStateValue::Text(protocol) = key_field(detail, "protocol")? else {
            return None;
        };
        let HostStateValue::Int(port) = key_field(detail, "port")? else {
            return None;
        };
        Some(Self {
            protocol: PROTOCOLS
                .iter()
                .find(|(name, _)| name == protocol)
                .map(|(_, number)| *number)?,
            port: u16::try_from(*port).ok()?,
            time: i64::try_from(event.time.as_nanosecond()).ok()?,
        })
    }
}

/// Returns the field `name` of the key of the row that changed.
fn key_field<'e>(detail: &'e HostStateChangeDetail, name: &str) -> Option<&'e HostStateValue> {
    detail
        .key
        .iter()
        .find(|(field, _)| field == name)
        .map(|(_, value)| value)
}

/// Returns the start of the keys of the rows of a port of `endpoint`.
fn port_key(customer: u32, endpoint: Uuid, (protocol, port): (u8, u16)) -> KeyWriter {
    KeyWriter::default()
        .u32(customer)
        .uuid(endpoint)
        .byte(protocol)
        .u16(port)
}

/// Decodes the time of the key of a `dai host port alerts` row.
fn decode_time(key: &[u8]) -> Result<i64> {
    let mut reader = KeyReader::new(key);
    reader.u32()?;
    reader.uuid()?;
    reader.byte()?;
    reader.u16()?;
    let time = reader.i64()?;
    reader.finish()?;
    Ok(time)
}

/// The endpoints that are or were on each device of a customer, as one read of the
/// change feed sees them.
pub(super) struct EndpointsOfDevices {
    /// The owners of each endpoint id.
    owners: BTreeMap<Uuid, IdentifierRow>,
    /// The endpoints that name each current device as an owner, now or earlier.
    by_device: BTreeMap<Uuid, BTreeSet<Uuid>>,
}

impl Dai<'_> {
    /// Adds `alert` of `endpoint` within `txn`, the transaction that stores its
    /// detection, unless the customer has device identification off.
    pub(crate) fn add_port_alert(
        &self,
        txn: &Txn<'_>,
        (customer, endpoint): (u32, Uuid),
        alert: &PortAlert,
    ) -> Result<()> {
        let is_on = self
            .stored_settings(txn, customer)?
            .is_some_and(|settings| settings.device_account_identification);
        if !is_on {
            return Ok(());
        }
        let key = port_key(customer, endpoint, (alert.protocol, alert.port))
            .i64(alert.time)
            .finish();
        Self::put_row(txn, &self.host_port_alerts, &key, &())
    }

    /// Returns the endpoints of each of the customer's devices as `snapshot` holds
    /// them.
    pub(super) fn endpoints_of_devices(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
    ) -> Result<EndpointsOfDevices> {
        let prefix = KeyWriter::default()
            .u32(customer)
            .byte(IdentifierKind::EndpointId.number())
            .finish();
        let mut found = EndpointsOfDevices {
            owners: BTreeMap::new(),
            by_device: BTreeMap::new(),
        };
        for (key, value) in Self::scan(&self.identifiers, snapshot, &prefix)? {
            let endpoint = Uuid::parse_str(&decode_identifier_key(&key)?.1.value)
                .context("an endpoint id of a DAI device is not a UUID")?;
            let mut row: IdentifierRow = super::super::deserialize(&value)?;
            for owner in &mut row.earlier_owners {
                owner.device = self.current_or_same(snapshot, customer, owner.device)?;
            }
            let earlier = row.earlier_owners.iter().map(|owner| owner.device);
            for device in earlier.chain(row.device) {
                found.by_device.entry(device).or_default().insert(endpoint);
            }
            found.owners.insert(endpoint, row);
        }
        Ok(found)
    }

    /// Returns whether a detection covers that the current device `device` was seen
    /// offering `service`, an IP protocol number and a port, for the first time at
    /// `observed_at`.
    pub(super) fn is_service_covered(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        endpoints: &EndpointsOfDevices,
        (device, service): (Uuid, (u8, u16)),
        observed_at: i64,
    ) -> Result<bool> {
        for endpoint in endpoints.by_device.get(&device).into_iter().flatten() {
            let is_its_own = endpoints.owners.get(endpoint).is_some_and(|row| {
                row.device == Some(device) || row.owner_at(observed_at) == Some(device)
            });
            if !is_its_own {
                continue;
            }
            let key = |time| port_key(customer, *endpoint, service).i64(time).finish();
            let first = observed_at.saturating_sub(COVERING_AGE);
            let mut opts = rocksdb::ReadOptions::default();
            // A longer key orders after the last one, and no row has it.
            let mut end = key(observed_at.saturating_add(COVERING_AGE));
            end.push(0);
            opts.set_iterate_range(key(first)..end);
            if let Some(entry) = snapshot
                .iter_rows(&self.host_port_alerts, opts, IteratorMode::Start)
                .next()
            {
                entry.context("cannot read DAI host port alerts")?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Deletes the rows whose time is before their customer's history in `starts`.
    pub(super) fn expire_port_alerts(&self, starts: &HistoryStarts) -> Result<()> {
        self.delete_where(&self.host_port_alerts, |key, _| {
            Ok(decode_time(key)? < starts.of_key(key)?)
        })
    }
}
