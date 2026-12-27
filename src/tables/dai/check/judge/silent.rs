//! What `device_silent` matches: a device that was heard before and has not been heard
//! while the sensors that heard it were watching.
//!
//! When a device was heard is in `dai ip sent` (see `ip_sent`), and how long a sensor has
//! watched is in `watched_time`. Whenever it can't be told whether a device is silent or
//! its sensor wasn't looking, the device is not judged.

use std::{
    cell::OnceCell,
    collections::{BTreeMap, btree_map::Entry},
    net::IpAddr,
};

use anyhow::{Context, Result};
use uuid::Uuid;

use super::{Judge, Outcome, Subject, sure};
use crate::{
    classification::DaiDeviceType,
    tables::dai::{
        Dai, DaiCheckReason, DaiCriticality, DaiNotJudgedReason, DaiRead, SensorSite, Snapshot,
        cursor::DAY,
        device::{
            AliasRow, FixedIpEndRow, FixedIpRow, address_key, alias_key, fixed_ip_end_device,
        },
        sensor_only,
        sensor_owner::SensorOwners,
    },
};

/// The number of nanoseconds in an hour.
const HOUR: i64 = 60 * 60 * 1_000_000_000;
/// How long before the last time a device was heard at all a sensor may have heard it
/// last and still be one of its sensors: 30 days.
const SENSOR_AGE: i64 = 30 * DAY;

/// Whose each sensor is and which sites the sensors of a customer were in, as the
/// snapshot of an evaluation holds them.
pub(in crate::tables::dai::check) struct SensorPlaces {
    owners: SensorOwners,
    /// Where a sensor is before the first row of its history.
    default_site: SensorSite,
    /// The assignments of each sensor of the customer that has any, each with its
    /// effective time, in time order.
    histories: BTreeMap<String, Vec<(i64, SensorSite)>>,
}

impl SensorPlaces {
    /// Returns whether `sensor` has been the customer's from `since` on without a break.
    fn has_belonged(&self, sensor: &str, customer: u32, since: i64) -> bool {
        self.owners.belongs_to(sensor, customer) && self.owners.since(sensor) <= since
    }

    /// Returns whether `sensor`, or a channel of it, left `site` after `since` and by
    /// `now`.
    fn has_left(&self, sensor: &str, site: &str, since: i64, now: i64) -> bool {
        let Some(rows) = self.histories.get(sensor) else {
            return false;
        };
        let (before, after) = rows.split_at(rows.partition_point(|(time, _)| *time <= since));
        let mut current = before.last().map_or(&self.default_site, |(_, row)| row);
        for (_, next) in after.iter().take_while(|(time, _)| *time <= now) {
            if leaves(current, next, site) {
                return true;
            }
            current = next;
        }
        false
    }
}

/// Returns whether the sensor or a channel of it is in `site` by the assignment `before`
/// and no longer is by `after`, the next one.
///
/// A channel that is not listed is in the site of the sensor. So one that is listed for
/// another site for the first time leaves that site.
fn leaves(before: &SensorSite, after: &SensorSite, site: &str) -> bool {
    if before.site == site && after.site != site {
        return true;
    }
    before
        .channels
        .iter()
        .chain(&after.channels)
        .any(|channel| {
            let is_there = |row: &SensorSite| {
                row.channel_site(&channel.input_port, channel.channel_vlan) == site
            };
            is_there(before) && !is_there(after)
        })
}

/// When each sensor last heard a device at each site, by the sensor and the site.
#[derive(Debug, Default)]
struct Heard(BTreeMap<String, BTreeMap<String, i64>>);

impl Heard {
    fn add(&mut self, sensor: &str, site: &str, time: i64) {
        self.0
            .entry(sensor.to_string())
            .or_default()
            .entry(site.to_string())
            .and_modify(|last| *last = time.max(*last))
            .or_insert(time);
    }

    /// Returns when the device was last heard, by any sensor.
    fn last(&self) -> Option<i64> {
        self.0.values().flat_map(BTreeMap::values).copied().max()
    }
}

/// What is stored of an address a device has or had.
struct Address {
    /// The sensors that heard it, each with the latest time.
    sent: Vec<(String, i64)>,
    /// Until when another device had it: the latest effective end of a binding of
    /// another one, or time until which it was fixed for one, or the end of time if it
    /// still is. `None` if none had it.
    others_until: Option<i64>,
}

impl<R: DaiRead + ?Sized> Judge<'_, '_, R> {
    /// Judges `subject` by the steps that
    /// [`DaiDeviceCheck::DeviceSilent`](crate::DaiDeviceCheck::DeviceSilent) lists.
    pub(super) fn device_silent(
        &self,
        subject: &Subject,
        stored: Option<&DaiCheckReason>,
    ) -> Result<Outcome> {
        if !self.is_to_be_heard(subject)? {
            return Ok(Outcome::NoMatch);
        }
        let row = &subject.row;
        let hours = i64::from(self.run.settings.checks.device_silent.hours) * HOUR;
        let from = self.run.now.saturating_sub(hours);
        if self.is_reported_since(row, from)? {
            return Ok(Outcome::NoMatch);
        }
        let heard = self.heard(subject)?;
        let Some(last_heard) = heard.last() else {
            return Ok(kept_or(DaiNotJudgedReason::NeverHeard, None, stored));
        };
        let missing = || {
            kept_or(
                DaiNotJudgedReason::SensorDataMissing,
                Some(last_heard),
                stored,
            )
        };
        // One sent exactly the hours after it tells nothing yet.
        let late = last_heard.saturating_add(hours).saturating_add(1);
        if self.is_reported_since(row, late)? {
            return Ok(missing());
        }
        if self.have_watched(&heard, last_heard, hours)? {
            return Ok(Outcome::Match(DaiCheckReason::DeviceSilent { last_heard }));
        }
        Ok(if last_heard > from {
            Outcome::NoMatch
        } else {
            missing()
        })
    }

    /// Returns whether `subject` is one of the devices the settings choose.
    fn is_to_be_heard(&self, subject: &Subject) -> Result<bool> {
        if subject.row.criticality == Some(DaiCriticality::Critical) {
            return Ok(true);
        }
        let settings = &self.run.settings.checks.device_silent;
        if !settings.include_servers {
            return Ok(false);
        }
        let device_type = &self.classification(subject)?.device_type;
        Ok(sure(device_type, settings.grade_floor).map(|v| v.value) == Some(DaiDeviceType::Server))
    }

    /// Returns whether each sensor of a device that was `heard` so, last at
    /// `last_heard`, was in a place to hear it since and has watched for `hours`
    /// nanoseconds.
    ///
    /// A sensor can hear a device at several sites. It has to have stayed at each since
    /// it heard the device there: the device may be alive at the one it left.
    fn have_watched(&self, heard: &Heard, last_heard: i64, hours: i64) -> Result<bool> {
        let (places, now) = (&self.run.sensors, self.run.now);
        let oldest = last_heard.saturating_sub(SENSOR_AGE);
        for (sensor, sites) in &heard.0 {
            let Some(latest) = sites.values().copied().max().filter(|time| *time >= oldest) else {
                continue;
            };
            let has_stayed = places.has_belonged(sensor, self.run.customer, latest)
                && !sites
                    .iter()
                    .filter(|(_, time)| **time >= oldest)
                    .any(|(site, time)| places.has_left(sensor, site, *time, now));
            if !has_stayed || self.watched_since(sensor, last_heard)? < hours {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Returns how long `sensor` has watched since `time`, in nanoseconds.
    fn watched_since(&self, sensor: &str, time: i64) -> Result<i64> {
        if let Some(watched) = self.watched.borrow().get(sensor) {
            return Ok(watched.as_ref().map_or(0, |watched| watched.since(time)));
        }
        let watched = self
            .dai
            .watched_time_in(self.reader, self.run.customer, sensor)?;
        let since = watched.as_ref().map_or(0, |watched| watched.since(time));
        self.watched
            .borrow_mut()
            .insert(sensor.to_string(), watched);
        Ok(since)
    }

    /// Returns when each sensor last heard `subject`, at the addresses of its bindings
    /// and at those fixed for it.
    fn heard(&self, subject: &Subject) -> Result<Heard> {
        let bindings =
            self.dai
                .device_bindings_in(self.reader, self.run.customer, subject.device)?;
        // When the latest binding of each address of the device started.
        let mut starts: BTreeMap<(&str, IpAddr), i64> = BTreeMap::new();
        for (site, ip, start, _) in &bindings {
            starts
                .entry((site, *ip))
                .and_modify(|latest| *latest = (*latest).max(*start))
                .or_insert(*start);
        }
        let mut heard = Heard::default();
        for (site, ip) in &subject.row.fixed_ips {
            let at = (self.run.customer, site.as_str(), *ip);
            for (sensor, time) in self.dai.sent_by_sensor(self.reader, at)? {
                heard.add(&sensor, site, time);
            }
        }
        let mut addresses: BTreeMap<(&str, IpAddr), Address> = BTreeMap::new();
        for (site, ip, start, binding) in &bindings {
            let address = match addresses.entry((site, *ip)) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => entry.insert(self.address(subject.device, site, *ip)?),
            };
            let end = binding.effective_end();
            // Whether what the address sent since the end is not the device's: another
            // one had it, or the device went on to another address. The end alone does
            // not tell, as a binding also ends when its evidence is not renewed.
            let is_left = OnceCell::new();
            let is_left = || {
                *is_left.get_or_init(|| {
                    address.others_until.is_some_and(|until| until > end)
                        || starts.iter().any(|(other, latest)| {
                            *other != (site.as_str(), *ip)
                                && other.1.is_ipv4() == ip.is_ipv4()
                                && *latest >= end
                        })
                })
            };
            for (sensor, time) in address.sent.iter().filter(|(_, time)| time >= start) {
                let time = if *time > end && is_left() { end } else { *time };
                heard.add(sensor, site, time);
            }
        }
        Ok(heard)
    }

    /// Returns what is stored of the address `ip` at `site` that `device` has or had.
    fn address(&self, device: Uuid, site: &str, ip: IpAddr) -> Result<Address> {
        let (dai, customer) = (self.dai, self.run.customer);
        let sent = dai.sent_by_sensor(self.reader, (customer, site, ip))?;
        let key = address_key(customer, site, ip);
        let fixed: Option<FixedIpRow> = Dai::value_in(self.reader, &dai.fixed_ips, &key)?;
        let others_until = if fixed.is_some_and(|holder| holder != device) {
            Some(i64::MAX)
        } else {
            dai.address_bindings(self.reader, customer, site, ip)?
                .into_iter()
                .filter(|(_, binding)| binding.device != device)
                .map(|(_, binding)| binding.effective_end())
                .max()
                .max(self.fixed_for_others_until(device, &key)?)
        };
        Ok(Address { sent, others_until })
    }

    /// Returns the latest time until which the address of the key `address` was fixed for
    /// a device other than `device` that it no longer is fixed for.
    fn fixed_for_others_until(&self, device: Uuid, address: &[u8]) -> Result<Option<i64>> {
        let mut until = None;
        for (key, value) in Dai::scan(&self.dai.fixed_ip_ends, self.reader, address)? {
            let holder = fixed_ip_end_device(&key)?;
            let alias = alias_key(self.run.customer, holder);
            let merged: Option<AliasRow> = Dai::value_in(self.reader, &self.dai.aliases, &alias)?;
            if merged.map_or(holder, |alias| alias.current) != device {
                let end: FixedIpEndRow = super::super::super::super::deserialize(&value)?;
                until = until.max(Some(end));
            }
        }
        Ok(until)
    }
}

/// Returns the outcome of a device that can't be judged because of `reason` and was last
/// heard at `last_heard`: the stored match, if it has one and was not heard since.
fn kept_or(
    reason: DaiNotJudgedReason,
    last_heard: Option<i64>,
    stored: Option<&DaiCheckReason>,
) -> Outcome {
    match stored {
        Some(kept @ DaiCheckReason::DeviceSilent { last_heard: before })
            if last_heard <= Some(*before) =>
        {
            Outcome::Match(kept.clone())
        }
        _ => Outcome::NotJudged(reason),
    }
}

impl Dai<'_> {
    /// Returns whose each sensor is and which sites the customer's were in, as
    /// `snapshot` holds them.
    pub(in crate::tables::dai::check) fn sensor_places_in(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
    ) -> Result<SensorPlaces> {
        let names = self.nodes()?.sensor_names_in_snapshot(snapshot)?;
        let default_site = self
            .sites_in(snapshot, customer)?
            .into_iter()
            .find(|site| site.is_default)
            .map_or_else(String::new, |site| site.token);
        Ok(SensorPlaces {
            owners: self
                .sensor_owners_in(snapshot, names)
                .context("cannot read whose the sensors are")?,
            default_site: sensor_only(&default_site),
            histories: self.sensor_histories(snapshot, customer)?,
        })
    }
}
