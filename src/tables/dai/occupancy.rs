//! Which device used which IP address when: the answer to the device occupancy
//! request of an engine that judges the time series of a policy by device.
//!
//! "Which device used an IP when" in the module documentation of `dai` has the
//! rules. [`rules`] divides the time between two bindings, [`line`] reads the
//! bindings of an address and has its time line, and this module finds the
//! devices of a call, applies rule 8, which looks at all addresses of a device,
//! and makes the answer.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    net::IpAddr,
};

use anyhow::{Context, Result};
use review_protocol::types::{
    DeviceOccupancies, DeviceOccupancyAnswer, DeviceOccupancyRequest, MAX_DEVICE_OCCUPANCIES,
    MAX_OCCUPANCY_HISTORY_NANOS, MAX_OCCUPANCY_IPS, Occupancy,
};
use thiserror::Error;
use uuid::Uuid;

use super::{
    Dai,
    device::{decode_device_binding_key, device_prefix},
    resolve::after_compared_time,
};
use crate::PolicySite;

mod line;
mod rules;

use line::{Held, Line, Period, Reads};
use rules::{Range, clip, without};

/// A refusal of a device occupancy request.
///
/// It is returned inside the `anyhow::Error` of
/// [`Store::dai_device_occupancies`](crate::Store::dai_device_occupancies), so a
/// caller can `downcast_ref` it. Of several that apply, the first in this order is
/// returned.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum DaiDeviceOccupancyError {
    /// No time series generation policy has the ID.
    #[error("no time series generation policy has ID {policy}")]
    PolicyNotFound { policy: u32 },
    /// The policy belongs to another customer.
    #[error("time series generation policy {policy} belongs to another customer")]
    PolicyOfOtherCustomer { policy: u32 },
    /// The request has more than
    /// [`MAX_OCCUPANCY_IPS`] IPs.
    #[error("a device occupancy request takes at most {MAX_OCCUPANCY_IPS} IPs, not {count}")]
    TooManyIps { count: usize },
    /// The history starts more than
    /// [`MAX_OCCUPANCY_HISTORY_NANOS`] before the window.
    #[error("the history starts at {history_from}, too long before the window's start {start}")]
    HistoryTooLong { history_from: i64, start: i64 },
    /// The window does not end after its start, or the history starts after the
    /// window does.
    #[error("no valid times: history from {history_from}, window from {start} to {end}")]
    InvalidTimes {
        history_from: i64,
        start: i64,
        end: i64,
    },
}

/// Checks the limits and the times of `request`.
fn check(request: &DeviceOccupancyRequest) -> Result<(), DaiDeviceOccupancyError> {
    let history_from = request.history_from;
    let (start, end) = (request.window.start, request.window.end);
    if request.ips.len() > MAX_OCCUPANCY_IPS {
        return Err(DaiDeviceOccupancyError::TooManyIps {
            count: request.ips.len(),
        });
    }
    let history = i128::from(start) - i128::from(history_from);
    if history > i128::from(MAX_OCCUPANCY_HISTORY_NANOS) {
        return Err(DaiDeviceOccupancyError::HistoryTooLong {
            history_from,
            start,
        });
    }
    if end <= start || history < 0 {
        return Err(DaiDeviceOccupancyError::InvalidTimes {
            history_from,
            start,
            end,
        });
    }
    Ok(())
}

/// Returns the periods of `history`, the site history of a policy, one for
/// neighboring rows of the same site.
fn periods(history: &[PolicySite]) -> Vec<Period> {
    let mut periods: Vec<Period> = Vec::with_capacity(history.len());
    for row in history {
        if let Some(last) = periods.last_mut() {
            if last.site == row.site {
                continue;
            }
            last.to = row.effective_time;
        }
        periods.push(Period {
            from: row.effective_time,
            to: i64::MAX,
            site: row.site.clone(),
        });
    }
    periods
}

/// A device of an answer, as far as it is stored for the device itself.
struct Known {
    ipv6_since: Option<i64>,
    fixed_ipv6: Vec<IpAddr>,
    /// The addresses it can have time of in the days of the call.
    ips: BTreeSet<IpAddr>,
}

impl Dai<'_> {
    /// Returns which device used which IP address when, as
    /// [`Store::dai_device_occupancies`](crate::Store::dai_device_occupancies)
    /// describes.
    pub(crate) fn device_occupancies(
        &self,
        customer: u32,
        request: &DeviceOccupancyRequest,
        now: i64,
    ) -> Result<DeviceOccupancyAnswer> {
        let snapshot = self.db.snapshot();
        let policy = self
            .policies()?
            .get_in_snapshot(&snapshot, request.policy)?
            .ok_or(DaiDeviceOccupancyError::PolicyNotFound {
                policy: request.policy,
            })?;
        if policy.customer_id != customer {
            return Err(DaiDeviceOccupancyError::PolicyOfOtherCustomer {
                policy: request.policy,
            }
            .into());
        }
        check(request)?;
        let view = self.customer_view(&snapshot, customer)?;
        if !view.settings.device_account_identification {
            return Ok(DeviceOccupancyAnswer {
                enabled: false,
                settled: true,
                devices: Vec::new(),
            });
        }

        let window = (request.window.start, request.window.end);
        let last = window.1.saturating_sub(1);
        let periods = periods(&policy.site_history);
        let sites: BTreeSet<&str> = periods
            .iter()
            .filter(|period| clip((period.from, period.to), window).is_some())
            .map(|period| period.site.as_str())
            .collect();
        let collections = self.collections(&snapshot, &view)?;
        let settled = sites
            .into_iter()
            .all(|site| after_compared_time(&view, &collections, site, last, now).is_none());

        let end_site = periods
            .iter()
            .rev()
            .find(|period| period.from <= last)
            .map(|period| period.site.clone())
            .context("the time series generation policy has no site in the window")?;
        let mut call = Call {
            reads: Reads::new(
                (self, &snapshot),
                (customer, now),
                periods,
                end_site,
                window,
                request.history_from,
            ),
            asked: request.ips.iter().copied().collect(),
            range: (request.history_from, window.1),
            lines: BTreeMap::new(),
        };
        Ok(DeviceOccupancyAnswer {
            enabled: true,
            settled,
            devices: call.devices()?,
        })
    }
}

/// One call, with every line it read.
struct Call<'a> {
    reads: Reads<'a>,
    asked: BTreeSet<IpAddr>,
    /// The asked range, from the start of the history to the end of the window.
    range: Range,
    lines: BTreeMap<IpAddr, Line>,
}

impl Call<'_> {
    /// Returns the entries of the answer, in the order of the device ids.
    fn devices(&mut self) -> Result<Vec<DeviceOccupancies>> {
        let mut devices = BTreeSet::new();
        for ip in self.asked.clone() {
            let window = self.reads.window;
            let held = &self.read(ip)?.held;
            devices.extend(
                held.iter()
                    .filter(|held| is_within(held, window))
                    .map(|held| held.device),
            );
        }
        let mut entries = Vec::with_capacity(devices.len());
        for device in devices {
            let known = self.known(device)?;
            let held = self.held_by(device, &known.ips)?;
            // Rule 8 can have taken all it had of the asked addresses.
            let is_asked = held.iter().any(|(ip, held)| {
                self.asked.contains(ip)
                    && held.iter().any(|held| is_within(held, self.reads.window))
            });
            if !is_asked {
                continue;
            }
            let mut occupancies: Vec<Occupancy> = held
                .iter()
                .flat_map(|(ip, held)| self.occupancies(*ip, device, held))
                .collect();
            let truncated = occupancies.len() > MAX_DEVICE_OCCUPANCIES;
            if truncated {
                occupancies.sort_unstable_by_key(|occupancy| {
                    (Reverse((occupancy.end, occupancy.start)), occupancy.ip)
                });
                occupancies.truncate(MAX_DEVICE_OCCUPANCIES);
                occupancies.sort_unstable_by_key(|occupancy| (occupancy.ip, occupancy.start));
            }
            entries.push(DeviceOccupancies {
                device,
                ipv6_since: known.ipv6_since,
                fixed_ipv6: known.fixed_ipv6,
                occupancies,
                truncated,
            });
        }
        Ok(entries)
    }

    /// Returns the line of `ip`, read at least up to the days of the call.
    fn begin(&mut self, ip: IpAddr) -> Result<&mut Line> {
        match self.lines.entry(ip) {
            Entry::Occupied(entry) => Ok(entry.into_mut()),
            Entry::Vacant(entry) => Ok(entry.insert(self.reads.begin(ip)?)),
        }
    }

    /// Returns whether [`Line::reaches`] can hold for `device` and the line of
    /// `ip`. Most addresses a device had long ago need not be begun then.
    fn may_reach(&mut self, ip: IpAddr, device: Uuid) -> Result<bool> {
        Ok(self.lines.contains_key(&ip) || self.reads.may_reach(ip, device)?)
    }

    /// Returns the line of `ip`, reading what was not read of it before.
    fn read(&mut self, ip: IpAddr) -> Result<&mut Line> {
        self.begin(ip)?;
        let line = self.lines.get_mut(&ip).context("the line was not kept")?;
        line.finish(&mut self.reads)?;
        Ok(line)
    }

    /// Reads what is stored of `device`.
    ///
    /// Of its bindings, only the keys in the device index are read here. Their
    /// values are read with the line of the address, as far as the line needs
    /// them.
    fn known(&mut self, device: Uuid) -> Result<Known> {
        let reads = &self.reads;
        let (customer, snapshot) = (reads.customer, reads.snapshot);
        let (from, days) = (reads.range.0, reads.days);
        let mut ipv6_since: Option<i64> = None;
        // The addresses it certainly has.
        let mut ips: BTreeSet<IpAddr> = self
            .asked
            .iter()
            .filter(|ip| {
                self.lines
                    .get(ip)
                    .is_some_and(|line| line.held.iter().any(|held| held.device == device))
            })
            .copied()
            .collect();
        // Each address it had at a site of the policy, with whether it can have a
        // claim there that starts within the days of the call or after them.
        let mut had: BTreeMap<IpAddr, bool> = BTreeMap::new();
        let prefix = device_prefix(customer, device);
        for (key, _) in Dai::scan(&reads.dai.device_bindings, snapshot, &prefix)? {
            let (_, _, site, ip, start) = decode_device_binding_key(&key)?;
            if ip.is_ipv6() {
                ipv6_since = Some(ipv6_since.map_or(start, |since| since.min(start)));
            }
            let last_claim = reads
                .periods
                .iter()
                .filter(|period| period.site == site && start < period.to)
                .map(|period| start.max(period.from))
                .max();
            if let Some(last_claim) = last_claim {
                *had.entry(ip).or_default() |= last_claim >= from;
            }
        }
        for (ip, is_later) in had {
            // Without such a claim, only the last one before the days counts.
            if is_later
                || self.may_reach(ip, device)? && self.begin(ip)?.reaches(from, device, days)
            {
                ips.insert(ip);
            }
        }
        let fixed_ips = self.reads.fixed_ips(device)?;
        let reads = &self.reads;
        let mut fixed_ipv6 = Vec::new();
        for (site, ip) in fixed_ips {
            if ip.is_ipv6() && site == reads.end_site {
                fixed_ipv6.push(ip);
            }
            if reads.periods.iter().any(|period| period.site == site) {
                ips.insert(ip);
            }
        }
        Ok(Known {
            ipv6_since,
            fixed_ipv6,
            ips,
        })
    }

    /// Returns the time `device` has of each of `ips`, all addresses it can have
    /// time of, in the days of the call, after rule 8.
    fn held_by(
        &mut self,
        device: Uuid,
        ips: &BTreeSet<IpAddr>,
    ) -> Result<BTreeMap<IpAddr, Vec<Held>>> {
        let mut all = Vec::new();
        for ip in ips {
            let of_device = self.read(*ip)?.held.iter().filter(|h| h.device == device);
            all.extend(of_device.map(|held| (*ip, held.clone())));
        }
        all.sort_unstable_by_key(|(ip, held)| (held.start, *ip));
        let mut done: BTreeMap<IpAddr, Vec<Held>> = BTreeMap::new();
        for (ip, mut held) in all {
            // The day the claim starts on is never taken out.
            let days = self.reads.days;
            let inherited = (i64::MIN, days.start(days.of(held.start)));
            if held.times.iter().any(|at| clip(*at, inherited).is_some()) {
                let mut taken = Vec::new();
                for (other, earlier) in &done {
                    if *other == ip || other.is_ipv6() != ip.is_ipv6() {
                        continue;
                    }
                    let had: Vec<Range> = earlier
                        .iter()
                        .filter(|earlier| earlier.start < held.start)
                        .flat_map(|earlier| &earlier.times)
                        .filter_map(|time| clip(*time, inherited))
                        .filter(|had| held.times.iter().any(|at| clip(*at, *had).is_some()))
                        .collect();
                    if !had.is_empty()
                        && let Some(line) = self.lines.get_mut(other)
                        && line.was_given_up(&mut self.reads, device, held.start)?
                    {
                        taken.extend(had);
                    }
                }
                held.times = without(held.times, &taken);
            }
            done.entry(ip).or_default().push(held);
        }
        Ok(done)
    }

    /// Returns the occupancies of `ip` by `device`, which has the time `held` of
    /// it, in the asked range, in order.
    fn occupancies(&self, ip: IpAddr, device: Uuid, held: &[Held]) -> Vec<Occupancy> {
        let Some(line) = self.lines.get(&ip) else {
            return Vec::new();
        };
        let mut occupancies: Vec<Occupancy> = Vec::new();
        let mut add = |(start, end): Range, bound: bool, shared_adapter: bool| {
            if start >= end {
                return;
            }
            if let Some(last) = occupancies.last_mut()
                && last.end == start
                && last.bound == bound
                && last.shared_adapter == shared_adapter
            {
                last.end = end;
                return;
            }
            occupancies.push(Occupancy {
                ip,
                start,
                end,
                bound,
                mixed: Vec::new(),
                shared_adapter,
            });
        };
        for held in held {
            for time in &held.times {
                let Some((mut start, end)) = clip(*time, self.range) else {
                    continue;
                };
                for (bound, of) in &line.bound {
                    if *of == device
                        && let Some((from, to)) = clip(*bound, (start, end))
                    {
                        add((start, from), false, held.shared_adapter);
                        add((from, to), true, held.shared_adapter);
                        start = to;
                    }
                }
                add((start, end), false, held.shared_adapter);
            }
        }
        let days = self.reads.days;
        for occupancy in &mut occupancies {
            let of_range = days.of(occupancy.start)..=days.last(occupancy.start, occupancy.end);
            occupancy.mixed = line
                .mixed
                .range(of_range)
                .map(|day| days.start(*day))
                .collect();
        }
        occupancies
    }
}

/// Returns whether `held` has any time in `range`.
fn is_within(held: &Held, range: Range) -> bool {
    held.times.iter().any(|time| clip(*time, range).is_some())
}
