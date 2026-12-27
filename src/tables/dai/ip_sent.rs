//! When a sensor last recorded something that an address itself sent.
//!
//! `dai ip activity` also moves when somebody else tries to reach an address, so a
//! device that is down but still asked for looks active there. `dai ip sent`, keyed by
//! (customer, site, address, sensor), holds the latest time of what the address sent
//! itself. Two observations tell that, and no others:
//!
//! - an `IpActivity` with the side `Client`: the address opened a connection;
//! - a `Service`, which an agent only reports when the server answered.
//!
//! Both kinds are always collected. A kind that a customer can turn off, such as
//! `ArpPair`, is none of them: turning it off would make the devices heard only through
//! it look silent.
//!
//! A finished send widens the rows, so they don't wait for the resolver. The site is
//! the one the observation is stored at. Only the check `DeviceSilent` reads them.

use std::{collections::BTreeMap, net::IpAddr};

use anyhow::Result;
use review_protocol::types::{DaiObservation, DaiObservationBody, DaiObservationKind, DaiSide};

use super::{Dai, DaiRead, KeyReader, KeyWriter, Txn, device::address_key};

/// The kinds of the observations that tell what an address sent itself.
pub(super) const SENT_KINDS: [DaiObservationKind; 2] =
    [DaiObservationKind::Service, DaiObservationKind::IpActivity];

/// The latest time at which each (site, address) sent something in the observations of
/// one send.
#[derive(Debug, Default)]
pub(super) struct SentTimes(BTreeMap<(String, IpAddr), i64>);

impl SentTimes {
    /// Adds `observation`, stored at `site`, if it tells that an address sent something.
    pub(super) fn add(&mut self, site: &str, observation: &DaiObservation) {
        if let Some(ip) = sender(&observation.body) {
            let time = observation.last_seen;
            self.0
                .entry((site.to_string(), ip))
                .and_modify(|last| *last = time.max(*last))
                .or_insert(time);
        }
    }
}

/// Returns the address that sent something itself by an observation of `body`, if one
/// did.
fn sender(body: &DaiObservationBody) -> Option<IpAddr> {
    match body {
        DaiObservationBody::IpActivity {
            ip,
            side: DaiSide::Client,
        } => Some(*ip),
        DaiObservationBody::Service { server_ip, .. } => Some(*server_ip),
        _ => None,
    }
}

pub(super) fn ip_sent_key(customer: u32, site: &str, ip: IpAddr, sensor: &str) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .str(site)
        .ip(ip)
        .str(sensor)
        .finish()
}

impl Dai<'_> {
    /// Widens, within `txn`, the rows of the customer and `sensor` by `sent`, what one
    /// send tells. It writes each row at most once, and none that has a later time.
    pub(super) fn widen_ip_sent(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        sensor: &str,
        sent: &SentTimes,
    ) -> Result<()> {
        for ((site, ip), time) in &sent.0 {
            let key = ip_sent_key(customer, site, *ip, sensor);
            if Self::get_row::<i64>(txn, &self.ip_sent, &key)?.is_none_or(|last| last < *time) {
                Self::put_row(txn, &self.ip_sent, &key, time)?;
            }
        }
        Ok(())
    }

    /// Returns each sensor that recorded something `ip` sent at the customer's `site`,
    /// with the latest time of it, as `reader` sees them.
    pub(super) fn sent_by_sensor(
        &self,
        reader: &(impl DaiRead + ?Sized),
        (customer, site, ip): (u32, &str, IpAddr),
    ) -> Result<Vec<(String, i64)>> {
        let prefix = address_key(customer, site, ip);
        Self::scan(&self.ip_sent, reader, &prefix)?
            .into_iter()
            .map(|(key, value)| {
                let mut key = KeyReader::new(&key);
                key.u32()?;
                key.str()?;
                key.ip()?;
                let sensor = key.str()?;
                key.finish()?;
                Ok((sensor, super::super::deserialize(&value)?))
            })
            .collect()
    }
}
