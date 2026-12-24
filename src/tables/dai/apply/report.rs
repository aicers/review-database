//! The reports of endpoints as binding evidence: how they apply when their rows
//! are stored and when a recomputation replays them, and what sensor evidence
//! makes of those stored before it.
//!
//! `endpoint_binding` decides which reports count and stores their rows;
//! `host_evidence` has the rows, and [`Bindings::report`] the rules.

use std::net::IpAddr;

use anyhow::Result;
use uuid::Uuid;

use super::{Address, Addresses, Env, Replayed};
use crate::tables::dai::{
    Dai, Txn,
    address_site::evidence_mac,
    binding::Bindings,
    device::{EvidenceRow, OrderKey},
    host_evidence::{Reports, RowEnd, report_order},
    observation::DaiCounterKind,
};

/// A time at which a stored report is applied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::tables::dai) struct ReportTime {
    pub(in crate::tables::dai) time: i64,
    pub(in crate::tables::dai) confirmed: bool,
    /// Whether it only extends what is open, as the end of a period that ended
    /// before the time reports are applied at now.
    pub(in crate::tables::dai) extends_only: bool,
}

/// What of the reports of an endpoint at an address is applied now. The rows
/// that hold them are stored already.
#[derive(Clone, Copy, Debug)]
pub(in crate::tables::dai) enum ReportsApplied<'t> {
    /// The reports of these times, in order.
    At(&'t [ReportTime]),
    /// That the endpoint has had the address at another site since this time.
    Moved(i64),
}

/// Applies to `bindings` the report `at` of `endpoint`, one of `reports`.
pub(super) fn apply_report(
    bindings: &mut Bindings,
    reports: &Reports,
    endpoint: Uuid,
    at: ReportTime,
) {
    let Some(device) = reports.device_at(endpoint, at.time) else {
        return;
    };
    if at.extends_only {
        bindings.extend_by_report(at.time, device, at.confirmed);
    } else {
        let reporting = reports.reporting_at(at.time);
        bindings.report(at.time, (device, endpoint), at.confirmed, &reporting);
    }
}

/// Applies to `bindings` that `endpoint` has had the address at another site
/// since `time`: that closes the self-report binding of its device, unless
/// another endpoint of the device still reports the address here.
pub(super) fn apply_move(bindings: &mut Bindings, reports: &Reports, endpoint: Uuid, time: i64) {
    if let Some(device) = reports.device_at(endpoint, time)
        && !reports.is_reported_by_another(device, endpoint, time)
    {
        bindings.leave(time, device);
    }
}

/// Returns what a recomputation from `from` on replays of `reports`.
pub(super) fn replayed_reports(reports: &Reports, from: i64) -> Result<Vec<(OrderKey, Replayed)>> {
    let mut replayed = Vec::new();
    for row in reports.iter() {
        let endpoint = row.endpoint;
        let moved = match row.end {
            Some(RowEnd::Moved(time)) if time >= from => Some(time),
            _ => None,
        };
        if row.last < from && moved.is_none() {
            continue;
        }
        let order = report_order(endpoint, row.last)?;
        for time in row.times().skip_while(|time| *time < from) {
            let at = ReportTime {
                time,
                confirmed: row.confirmed,
                extends_only: row.only_extends(time),
            };
            let event = Replayed::Report { endpoint, at };
            replayed.push((OrderKey { time, ..order }, event));
        }
        if let Some(time) = moved {
            replayed.push((OrderKey { time, ..order }, Replayed::Moved { endpoint }));
        }
    }
    Ok(replayed)
}

impl Env<'_> {
    /// Makes the reports at `address`, that of (`site`, `ip`), confirmed that
    /// its evidence row `row`, last seen at `last_seen`, confirms, whether or not
    /// it is binding evidence, and notes that the bindings are to be derived
    /// again if there are any.
    pub(super) fn confirm_reports(
        &self,
        address: &mut Address,
        site: &str,
        ip: IpAddr,
        row: &EvidenceRow,
        last_seen: i64,
    ) -> Result<()> {
        let Some(mac) = evidence_mac(&row.body) else {
            return Ok(());
        };
        let seen = (row.first_seen, last_seen);
        if self
            .dai
            .confirm_reports(self.txn, (self.customer, site, ip), &mac, seen)?
        {
            let from = address.confirmed_from;
            address.confirmed_from = Some(from.map_or(seen.0, |from| from.min(seen.0)));
            address.written = true;
        }
        Ok(())
    }

    /// Derives again the bindings of each of `addresses` of which reports became
    /// confirmed since they last were.
    pub(super) fn rebind_confirmed(&self, addresses: &mut Addresses) -> Result<()> {
        for ((site, ip), address) in &mut addresses.0 {
            if let Some(from) = address.confirmed_from {
                self.recompute_address(address, site, *ip, from, None)?;
            }
        }
        Ok(())
    }

    /// Applies `applied`, reports of `endpoint`, at (`site`, `ip`).
    ///
    /// They are applied in order. If one is earlier than what was applied here
    /// last, as that of another endpoint at the same time may be, the bindings
    /// are recomputed instead. One that only extends what is open has that done
    /// only if a report was applied last, whose effect depends on who else reports
    /// the address: after evidence of a sensor it extends what is there.
    fn apply_reports(
        &self,
        (site, ip): (&str, IpAddr),
        endpoint: Uuid,
        applied: ReportsApplied<'_>,
    ) -> Result<()> {
        let mut addresses = Addresses::default();
        let address = self.address(&mut addresses, site, ip)?;
        address.written = true;
        let reports = self.dai.reports_in(self.txn, (self.customer, site, ip))?;
        self.dai
            .keep_report_owners(self.txn, self.customer, &reports)?;
        let latest = address.lock.current;
        let after_report = latest.is_some_and(|latest| latest.is_report());
        let mut is_late = |time| -> Result<bool> {
            let order = report_order(endpoint, time)?;
            address.lock.raise(order);
            Ok(latest.is_some_and(|latest| order < latest))
        };
        match applied {
            ReportsApplied::Moved(time) => {
                if is_late(time)? {
                    self.recompute_address(address, site, ip, time, None)?;
                } else {
                    apply_move(&mut address.bindings, &reports, endpoint, time);
                }
            }
            ReportsApplied::At(times) => {
                let mut late = None;
                for at in times {
                    if is_late(at.time)? && (after_report || !at.extends_only) {
                        late.get_or_insert(at.time);
                    }
                }
                if let Some(time) = late {
                    self.recompute_address(address, site, ip, time, None)?;
                } else {
                    for &at in times {
                        apply_report(&mut address.bindings, &reports, endpoint, at);
                    }
                }
                let unused = times
                    .iter()
                    .filter(|at| {
                        !at.extends_only
                            && reports.device_at(endpoint, at.time).is_some_and(|device| {
                                address.bindings.is_held_against(device, at.time)
                            })
                    })
                    .count();
                if unused > 0 {
                    self.dai.add_counter(
                        self.txn,
                        self.customer,
                        DaiCounterKind::ReportNotUsed,
                        self.now,
                        u64::try_from(unused)?,
                    )?;
                }
            }
        }
        self.flush(addresses)
    }
}

impl Dai<'_> {
    /// Applies `applied`, reports of `endpoint` whose rows `txn` has stored, at
    /// the (customer, site, IP) `address` at `now`, and writes its bindings and
    /// its IP state.
    pub(in crate::tables::dai) fn apply_reports(
        &self,
        txn: &Txn<'_>,
        (customer, site, ip): (u32, &str, IpAddr),
        endpoint: Uuid,
        applied: ReportsApplied<'_>,
        now: i64,
    ) -> Result<()> {
        Env::for_replay(self, txn, customer, now)?.apply_reports((site, ip), endpoint, applied)
    }
}
