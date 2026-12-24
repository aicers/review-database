//! Which of the addresses an endpoint reports count, at which site, and the rows
//! that hold these *reports* (see `host_evidence`).
//!
//! [`Dai::bind_reported_addresses`] is the last step of the processing of
//! endpoints (see `endpoint`) and part of its transaction. It goes by the periods
//! in `dai endpoint addresses`, and stores and applies reports 15 minutes late
//! ([`APPLY_DELAY`]): the evidence of the sensors arrives up to about 13 minutes
//! after it was seen, and evidence of the same time comes first. Where later
//! evidence was applied already, the reports are applied at the time of that.
//!
//! For each address of each endpoint, given its *apply time*:
//!
//! - a period that covers the apply time is a report then, and so are the times
//!   since the last stored one, if the row continues ([`Stretch`]);
//! - a period that ended before only has the row extended to its end, and what is
//!   open then, which the row records for recomputations;
//! - an address that does not count, or whose site is unknown, is left out, and
//!   its row is not continued.
//!
//! A row is written if the apply time is more than 15 minutes after its last
//! time, or if something about the reports changed. The step decides from what is
//! stored, so running it again at the same time writes nothing. The one thing
//! kept in memory ([`DaiEndpointReportTimes::bound_until`]) only saves looking
//! at periods that ended long ago.
//!
//! No error message or log line here holds a MAC or a host name.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use anyhow::{Result, bail};
use ipnet::IpNet;
use review_protocol::types::{
    DaiHostInterfaceRow, DaiHostOsFamily, DaiHostRows, DaiHostTable, DaiHostTableId,
};
use uuid::Uuid;

use super::{
    Dai, DaiEndpointAddress, DaiEndpointReportTimes, Txn,
    address_site::{AddressSite, SiteRules},
    apply::{ReportTime, ReportsApplied},
    auto_merge::Sighting,
    customer_key,
    endpoint::{EndpointRow, decode_address_of},
    host_evidence::{CONFIRMING_AGE, REPORT_STEP, REPORTING_AGE, Report, RowEnd, mac_times},
    host_mac::HostMacRow,
};

/// How long before "now" reports are applied: 15 minutes.
pub(super) const APPLY_DELAY: i64 = REPORT_STEP;
/// How long before a report the interface table may have been confirmed at most
/// to be *fresh*, that is to decide which addresses count: 3 hours.
const TABLE_FRESH_AGE: i64 = 3 * REPORTING_AGE;
/// The types of the interfaces whose addresses count, as the endpoints send
/// them.
const COUNTED_TYPES: [&str; 4] = ["ethernet", "wifi", "ppp", "tunnel"];
/// The type of an interface whose addresses count only on the default route,
/// like those of a bond or a bridge, and not those of a container bridge.
pub(super) const TYPE_VIRTUAL: &str = "virtual";
pub(super) const TYPE_WIFI: &str = "wifi";
/// The roles of a server in its domain, as the endpoints send them.
pub(super) const SERVER_ROLES: [&str; 3] = ["server", "member_server", "domain_controller"];
/// The prefix length of the network the addresses of an `IPv6` interface share.
const V6_SUBNET_LEN: u8 = 64;

/// The periods an endpoint reported each address in, by first time.
type Periods = BTreeMap<IpAddr, Vec<DaiEndpointAddress>>;

/// The interface table of an endpoint, if it is of the endpoint itself.
pub(super) struct Interfaces {
    taken_at: i64,
    confirmed_at: i64,
    rows: Vec<DaiHostInterfaceRow>,
}

impl Interfaces {
    fn is_fresh(&self, time: i64) -> bool {
        self.confirmed_at >= time.saturating_sub(TABLE_FRESH_AGE)
    }

    /// Returns the addresses of the table that count.
    fn counted(&self) -> impl Iterator<Item = IpAddr> {
        self.rows
            .iter()
            .filter(|row| match row.r#type.as_deref() {
                Some(TYPE_VIRTUAL) => row.default_route == Some(true),
                Some(kind) => COUNTED_TYPES.contains(&kind),
                None => false,
            })
            .filter_map(|row| row.address)
    }

    /// Returns whether `ip` counts by the table, or `None` if the table, though
    /// fresh, does not tell that of `time`.
    fn counts(&self, ip: IpAddr, time: i64) -> Option<bool> {
        if self.rows.iter().any(|row| row.address == Some(ip)) {
            return Some(self.counted().any(|counted| counted == ip));
        }
        match ip {
            // The table leaves out temporary addresses.
            IpAddr::V6(_) => {
                let subnet = IpNet::new(ip, V6_SUBNET_LEN).ok()?;
                Some(self.counted().any(|counted| subnet.contains(&counted)))
            }
            // The endpoint may have had the address before it took the table.
            IpAddr::V4(_) if time < self.taken_at => None,
            IpAddr::V4(_) => Some(false),
        }
    }

    /// Returns whether `ip`, reported at `time`, counts by the table for linking a
    /// DUID (see `duid_link`), or `None` if the table is not fresh then or does not
    /// tell that of `time`.
    ///
    /// Unlike for a binding, `time` can be long ago: the endpoint may have changed
    /// networks since, so that a table taken later without anything of the address
    /// tells nothing for an `IPv6` one either.
    pub(super) fn counts_for_link(&self, ip: IpAddr, time: i64) -> Option<bool> {
        if !self.is_fresh(time) {
            return None;
        }
        let has_address = || self.rows.iter().any(|row| row.address == Some(ip));
        self.counts(ip, time)
            .filter(|counts| *counts || self.taken_at <= time || has_address())
    }

    /// Returns whether `ip` is a static address on the default route.
    fn is_static(&self, ip: IpAddr) -> bool {
        self.rows.iter().any(|row| {
            row.address == Some(ip) && row.dhcp == Some(false) && row.default_route == Some(true)
        })
    }

    fn has_wifi(&self) -> bool {
        self.rows
            .iter()
            .any(|row| row.r#type.as_deref() == Some(TYPE_WIFI))
    }
}

/// An endpoint whose addresses are bound.
struct Subject {
    endpoint: Uuid,
    /// Its device now.
    device: Uuid,
    interfaces: Option<Interfaces>,
    is_server: bool,
}

/// How far the reports of an endpoint reach from a stored one on without a gap
/// between two periods of more than 60 minutes.
struct Stretch {
    end: i64,
}

impl Stretch {
    /// Returns how far `periods`, by first time, reach from a report at `from`.
    fn of(periods: &[DaiEndpointAddress], from: i64) -> Self {
        let mut end = from;
        for period in periods {
            if period.last_seen <= end {
                continue;
            }
            if period.first_seen.saturating_sub(end) > REPORTING_AGE {
                break;
            }
            end = period.last_seen;
        }
        Self { end }
    }
}

/// The row of an endpoint at an address that its next report may continue, and
/// the site it is at.
struct Current {
    site: String,
    row: Report,
}

/// The periods in which any endpoint of a customer reported some addresses.
///
/// The table is by endpoint, so they are read by a scan of the customer's rows, once
/// and only when first needed: if an endpoint has no fresh interface table.
pub(super) struct Reporters {
    customer: u32,
    /// The addresses.
    wanted: BTreeSet<IpAddr>,
    periods: std::cell::OnceCell<BTreeMap<IpAddr, Vec<(Uuid, DaiEndpointAddress)>>>,
}

impl Reporters {
    /// Returns those of the addresses `wanted`, reading nothing yet.
    pub(super) fn new(customer: u32, wanted: BTreeSet<IpAddr>) -> Self {
        Self {
            customer,
            wanted,
            periods: std::cell::OnceCell::new(),
        }
    }

    /// Returns the endpoints that reported `ip`, one of the addresses, at `time`.
    pub(super) fn at(
        &self,
        dai: &Dai<'_>,
        txn: &Txn<'_>,
        ip: IpAddr,
        time: i64,
    ) -> Result<impl Iterator<Item = Uuid>> {
        let periods = if let Some(periods) = self.periods.get() {
            periods
        } else {
            let mut periods: BTreeMap<IpAddr, Vec<(Uuid, DaiEndpointAddress)>> = BTreeMap::new();
            let prefix = customer_key(self.customer);
            for (key, value) in Dai::scan(&dai.endpoint_addresses, txn, &prefix)? {
                let (endpoint, period) = decode_address_of(&key, &value)?;
                if self.wanted.contains(&period.ip) {
                    periods
                        .entry(period.ip)
                        .or_default()
                        .push((endpoint, period));
                }
            }
            self.periods.get_or_init(|| periods)
        };
        Ok(periods
            .get(&ip)
            .into_iter()
            .flatten()
            .filter(move |(_, period)| covers(period, time))
            .map(|(endpoint, _)| *endpoint))
    }
}

/// What one run of the step reads once.
struct Step<'s> {
    dai: &'s Dai<'s>,
    txn: &'s Txn<'s>,
    customer: u32,
    rules: SiteRules,
    /// The MACs of the endpoints whose addresses are bound.
    macs: BTreeMap<Uuid, Vec<(String, HostMacRow)>>,
    /// Who reported the addresses the endpoints reported.
    reporters: Reporters,
    now: i64,
}

impl Dai<'_> {
    /// Stores and applies, within `txn` at `now`, the reports of `endpoints` that
    /// are not yet, as the module documentation describes, and returns whether it
    /// wrote anything. `times` tells which periods were done with before.
    pub(super) fn bind_reported_addresses(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoints: impl Iterator<Item = Uuid>,
        times: &DaiEndpointReportTimes,
        now: i64,
    ) -> Result<bool> {
        let mut reported: Vec<(Uuid, Periods)> = Vec::new();
        for endpoint in endpoints {
            // One that never was on a device has no row either.
            let id = super::device::Identifier::endpoint(endpoint);
            if self.identifier_in(txn, customer, &id)?.is_none() {
                continue;
            }
            let bound_until = times.bound_until(customer, endpoint);
            let mut periods = Periods::new();
            for period in self.address_periods_in(txn, customer, endpoint)? {
                periods.entry(period.ip).or_default().push(period);
            }
            periods.retain(|_, periods| {
                let done = |end: i64| {
                    bound_until.is_some_and(|until| end.saturating_add(REPORT_STEP) < until)
                };
                periods.iter().any(|period| !done(period.last_seen))
            });
            if !periods.is_empty() {
                reported.push((endpoint, periods));
            }
        }
        if reported.is_empty() {
            return Ok(false);
        }

        let ids = reported.iter().map(|(endpoint, _)| *endpoint).collect();
        let step = Step {
            dai: self,
            txn,
            customer,
            rules: self.site_rules_in(txn, customer)?,
            macs: self.macs_of_endpoints(txn, customer, &ids)?,
            reporters: Reporters::new(
                customer,
                reported
                    .iter()
                    .flat_map(|(_, periods)| periods.keys().copied())
                    .collect(),
            ),
            now,
        };
        let mut wrote = false;
        for (endpoint, periods) in reported {
            let subject = step.subject(endpoint)?;
            for (ip, periods) in periods {
                wrote |= match &subject {
                    Some(subject) => step.bind(subject, ip, &periods)?,
                    None => step.leave_out(step.current(endpoint, ip)?, ip)?,
                };
            }
        }
        Ok(wrote)
    }

    /// Returns the interface table of `endpoint`, whose row is `row`, unless there is
    /// none or it may be of another machine with the same key.
    pub(super) fn own_interfaces(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
        row: &EndpointRow,
    ) -> Result<Option<Interfaces>> {
        match self.own_table(txn, customer, (endpoint, DaiHostTable::Interface), row)? {
            Some((taken_at, confirmed_at, DaiHostRows::Interface(rows))) => Ok(Some(Interfaces {
                taken_at,
                confirmed_at,
                rows,
            })),
            Some(_) => bail!("the interface table of an endpoint has rows of another one"),
            None => Ok(None),
        }
    }

    /// Returns when the table `table` of `endpoint`, whose row is `row`, was taken and
    /// last confirmed, and its rows, unless there is none or it may be of another
    /// machine with the same key.
    fn own_table(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        (endpoint, table): (Uuid, DaiHostTable),
        row: &EndpointRow,
    ) -> Result<Option<(i64, i64, DaiHostRows)>> {
        let id = DaiHostTableId { endpoint, table };
        let Some(head) = self
            .host_table_head_in(txn, customer, id)?
            .filter(|head| row.is_table_its_own(head.confirmed_at))
        else {
            return Ok(None);
        };
        let rows = self.host_table_rows(txn, customer, id)?;
        Ok(Some((head.taken_at, head.confirmed_at, rows)))
    }
}

impl Step<'_> {
    /// Returns the time before which no report is applied now.
    fn base(&self) -> i64 {
        self.now.saturating_sub(APPLY_DELAY)
    }

    /// Returns `endpoint` with what decides which of its addresses count, or
    /// `None` if none does: it is on no device, or its key counted as duplicated
    /// at the time of the reports.
    fn subject(&self, endpoint: Uuid) -> Result<Option<Subject>> {
        let (dai, txn, customer) = (self.dai, self.txn, self.customer);
        let Some(device) = dai.device_of_endpoint(txn, customer, endpoint)? else {
            return Ok(None);
        };
        let row = dai.endpoint_in(txn, customer, endpoint)?;
        if row
            .key_duplicated_until
            .is_some_and(|until| self.base() < until)
        {
            return Ok(None);
        }
        let interfaces = dai.own_interfaces(txn, customer, endpoint, &row)?;
        let is_server = match row.os_family {
            Some(DaiHostOsFamily::Windows) => {
                match dai.own_table(txn, customer, (endpoint, DaiHostTable::Os), &row)? {
                    Some((_, _, DaiHostRows::Os(rows))) => rows
                        .first()
                        .and_then(|row| row.domain_role.as_deref())
                        .is_some_and(|role| SERVER_ROLES.contains(&role)),
                    Some(_) => bail!("the os table of an endpoint has rows of another one"),
                    None => false,
                }
            }
            Some(DaiHostOsFamily::Linux) => {
                interfaces.as_ref().is_some_and(|table| !table.has_wifi())
            }
            _ => false,
        };
        Ok(Some(Subject {
            endpoint,
            device,
            interfaces,
            is_server,
        }))
    }

    /// Returns the row of `endpoint` at `ip` that its next report may continue,
    /// reading the IP state of `ip` at every site for update.
    fn current(&self, endpoint: Uuid, ip: IpAddr) -> Result<Option<Current>> {
        let mut latest: Option<Current> = None;
        for site in self.rules.sites() {
            self.dai.lock_ip_state(self.txn, self.customer, site, ip)?;
            let rows = self.dai.report_rows(self.txn, (self.customer, site, ip))?;
            if let Some(&row) = rows.iter().rfind(|row| row.endpoint == endpoint)
                && latest.as_ref().is_none_or(|it| it.row.first < row.first)
            {
                latest = Some(Current {
                    site: site.clone(),
                    row,
                });
            }
        }
        Ok(latest.filter(|current| current.row.end.is_none()))
    }

    /// Stores and applies the reports of `ip` by `subject`, which reported it in
    /// `periods`, and returns whether anything was written.
    fn bind(&self, subject: &Subject, ip: IpAddr, periods: &[DaiEndpointAddress]) -> Result<bool> {
        let current = self.current(subject.endpoint, ip)?;
        let base = self.base();
        // Whether there is a report at `base` or later, or only a row to extend.
        let recent = periods.iter().any(|period| period.last_seen >= base);
        if !recent
            && current
                .as_ref()
                .is_none_or(|it| Stretch::of(periods, it.row.last).end <= it.row.last)
        {
            return Ok(false);
        }
        let macs = self.macs_at(subject.endpoint, base);
        let (dai, txn) = (self.dai, self.txn);
        let site =
            match dai.own_address_site(txn, &self.rules, subject.endpoint, &macs, ip, base)? {
                AddressSite::Site(site) => site,
                AddressSite::NotInternal => return self.leave_out(current, ip),
                AddressSite::Unknown => {
                    let recorded = periods.iter().any(|period| covers(period, base))
                        && self.counts(subject, ip, base)?
                        && dai.record_unknown_own_address(txn, &self.rules, ip, self.now)?;
                    let left = self.leave_out(current, ip)?;
                    return Ok(recorded || left);
                }
            };

        let applied = dai.lock_ip_state(txn, self.customer, &site, ip)?.stored;
        let time = applied.map_or(base, |order| order.time.max(base));
        if periods.iter().any(|period| covers(period, time)) {
            if !self.counts(subject, ip, time)? {
                return self.leave_out(current, ip);
            }
            return self.report(subject, ip, periods, current, &site, time);
        }
        let Some(current) = current.filter(|it| it.site == site) else {
            return Ok(false);
        };
        let ended: Vec<DaiEndpointAddress> = periods
            .iter()
            .copied()
            .filter(|period| period.last_seen < time)
            .collect();
        let end = Stretch::of(&ended, current.row.last).end;
        if end <= current.row.last || time.saturating_sub(current.row.last) <= REPORT_STEP {
            return Ok(false);
        }
        if !self.counts(subject, ip, end)? {
            return self.leave_out(Some(current), ip);
        }
        self.extend_to_end(subject, ip, current, end)?;
        Ok(true)
    }

    /// Stores and applies the report of `ip` at `site` by `subject` at `time`,
    /// which one of `periods` covers, and those since the last one of `current`
    /// if it continues that.
    fn report(
        &self,
        subject: &Subject,
        ip: IpAddr,
        periods: &[DaiEndpointAddress],
        current: Option<Current>,
        site: &str,
        time: i64,
    ) -> Result<bool> {
        let mut continued = None;
        if let Some(current) = current {
            let row = current.row;
            let end = Stretch::of(periods, row.last).end;
            if end < time {
                // The periods in between are too far apart.
                if row.last < end {
                    let old = Current {
                        site: current.site.clone(),
                        row,
                    };
                    self.extend_to_end(subject, ip, old, end)?;
                }
            } else if current.site == site {
                continued = Some(row);
            }
            if current.site != site {
                self.move_away(&current.site, ip, row, time)?;
            }
        } else {
            self.move_away_left_out(subject.endpoint, ip, site, time)?;
        }
        let from = continued.map_or(time, |row| row.last);
        let sightings = self.sightings(subject, site, ip, from)?;
        let confirmed = |time| self.is_confirmed(subject, ip, &sightings, time);
        let report = ReportTime {
            time,
            confirmed: confirmed(time),
            extends_only: false,
        };
        let mut times = Vec::new();
        if let Some(row) = continued {
            if time <= row.last
                || report.confirmed == row.confirmed && time.saturating_sub(row.last) <= REPORT_STEP
            {
                return Ok(false);
            }
            times.extend(missed(row, time, confirmed));
        }
        times.push(report);
        self.store(subject.endpoint, (site, ip), continued, &times)?;
        Ok(true)
    }

    /// Extends the reports of `current`, a row of `subject` at `ip`, to `end`, the
    /// later end of the periods it holds, and what is open then.
    ///
    /// If the report at the end is not confirmed as those before it are, it is a
    /// row of its own, which like any such end only extends what is open.
    fn extend_to_end(
        &self,
        subject: &Subject,
        ip: IpAddr,
        current: Current,
        end: i64,
    ) -> Result<()> {
        let Current { site, row } = current;
        let sightings = self.sightings(subject, &site, ip, row.last)?;
        let confirmed = |time| self.is_confirmed(subject, ip, &sightings, time);
        let mut times: Vec<ReportTime> = missed(row, end, confirmed).collect();
        times.push(ReportTime {
            time: end,
            confirmed: confirmed(end),
            extends_only: true,
        });
        self.store(subject.endpoint, (&site, ip), Some(row), &times)
    }

    /// Stores the reports `times` of `endpoint` at (`site`, `ip`), which continue
    /// `row` if there is one, in rows that are all confirmed or not at all, and
    /// applies them.
    fn store(
        &self,
        endpoint: Uuid,
        (site, ip): (&str, IpAddr),
        row: Option<Report>,
        times: &[ReportTime],
    ) -> Result<()> {
        let address = (self.customer, site, ip);
        let mut rows: Vec<Report> = row.into_iter().collect();
        for at in times {
            match rows.last_mut() {
                Some(row) if row.confirmed == at.confirmed => row.add(at.time, at.extends_only),
                _ => rows.push(Report {
                    endpoint,
                    first: at.time,
                    last: at.time,
                    confirmed: at.confirmed,
                    end: None,
                    extends_after: at.extends_only.then(|| at.time.saturating_sub(1)),
                }),
            }
        }
        for stored in &rows {
            self.dai.put_report(self.txn, address, stored)?;
            if row.is_none_or(|row| row.first != stored.first) {
                // A merge or a split of the device finds its reports by a scan.
                if let Some(device) =
                    self.dai
                        .device_of_endpoint(self.txn, self.customer, endpoint)?
                {
                    self.dai.lock_device(self.txn, self.customer, device)?;
                }
            }
        }
        let applied = ReportsApplied::At(times);
        self.dai
            .apply_reports(self.txn, address, endpoint, applied, self.now)
    }

    /// Ends, as `move_away` does, the rows of `endpoint` at `ip` at other sites that
    /// were not continued because the address was left out, if a binding they
    /// started can still be open at `time`: the site is often unknown for a while
    /// when it changes.
    fn move_away_left_out(&self, endpoint: Uuid, ip: IpAddr, site: &str, time: i64) -> Result<()> {
        let since = time.saturating_sub(REPORTING_AGE);
        for other in self.rules.sites().iter().filter(|other| *other != site) {
            let rows = self.dai.report_rows(self.txn, (self.customer, other, ip))?;
            if let Some(row) = rows.into_iter().rfind(|row| row.endpoint == endpoint)
                && row.end == Some(RowEnd::LeftOut)
                && row.last >= since
            {
                self.move_away(other, ip, row, time)?;
            }
        }
        Ok(())
    }

    /// Ends `row`, a row at (`site`, `ip`), because the endpoint has had the
    /// address at another site since `time`, or since the last time of the row if
    /// that is later, as where later evidence was applied at the old site.
    fn move_away(&self, site: &str, ip: IpAddr, row: Report, time: i64) -> Result<()> {
        let address = (self.customer, site, ip);
        // It may have been extended since it was read.
        let rows = self.dai.report_rows(self.txn, address)?;
        let latest = rows.into_iter().rfind(|it| it.endpoint == row.endpoint);
        let row = latest.unwrap_or(row);
        let time = time.max(row.last);
        let row = Report {
            end: Some(RowEnd::Moved(time)),
            ..row
        };
        self.dai.put_report(self.txn, address, &row)?;
        let applied = ReportsApplied::Moved(time);
        self.dai
            .apply_reports(self.txn, address, row.endpoint, applied, self.now)
    }

    /// Has the row `current` at `ip` not continued, and returns whether there is
    /// one.
    fn leave_out(&self, current: Option<Current>, ip: IpAddr) -> Result<bool> {
        let Some(Current { site, row }) = current else {
            return Ok(false);
        };
        let lock = self.dai.lock_ip_state(self.txn, self.customer, &site, ip)?;
        let row = Report {
            end: Some(RowEnd::LeftOut),
            ..row
        };
        self.dai
            .put_report(self.txn, (self.customer, &site, ip), &row)?;
        self.dai.write_ip_state(self.txn, &lock)?;
        Ok(true)
    }

    // ---- What a report is ----

    /// Returns whether `ip`, which `subject` reported at `time`, counts.
    fn counts(&self, subject: &Subject, ip: IpAddr, time: i64) -> Result<bool> {
        let by_table = subject
            .interfaces
            .as_ref()
            .filter(|table| table.is_fresh(time))
            .and_then(|table| table.counts(ip, time));
        if let Some(counts) = by_table {
            return Ok(counts);
        }
        // Nothing tells whose address it is but that no one else reports it.
        for endpoint in self.reporters.at(self.dai, self.txn, ip, time)? {
            if endpoint != subject.endpoint
                && self
                    .dai
                    .device_of_endpoint(self.txn, self.customer, endpoint)?
                    != Some(subject.device)
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Returns whether a report of `ip` by `subject` at `time` is confirmed, given
    /// `sightings`, those of its MACs there: a sensor saw one within the hour
    /// before, or it is a server and the address is static.
    fn is_confirmed(
        &self,
        subject: &Subject,
        ip: IpAddr,
        sightings: &[Sighting],
        time: i64,
    ) -> bool {
        let is_static = subject.is_server
            && subject
                .interfaces
                .as_ref()
                .is_some_and(|table| table.is_fresh(time) && table.is_static(ip));
        let since = time.saturating_sub(CONFIRMING_AGE);
        is_static || {
            let macs = self.macs_at(subject.endpoint, time);
            sightings
                .iter()
                .any(|seen| seen.first <= time && seen.last >= since && macs.contains(&seen.mac))
        }
    }

    /// Returns the sightings of the MACs of `subject` at (`site`, `ip`) that can
    /// confirm a report at `from` or later.
    fn sightings(
        &self,
        subject: &Subject,
        site: &str,
        ip: IpAddr,
        from: i64,
    ) -> Result<Vec<Sighting>> {
        let macs: BTreeSet<String> = self
            .macs
            .get(&subject.endpoint)
            .into_iter()
            .flatten()
            .map(|(mac, _)| mac.clone())
            .collect();
        let since = from.saturating_sub(CONFIRMING_AGE);
        let address = (self.customer, site, ip);
        self.dai
            .sightings(self.txn, address, &macs, since, i64::MIN)
    }

    /// Returns the MACs `endpoint` had at `time`.
    fn macs_at(&self, endpoint: Uuid, time: i64) -> BTreeSet<String> {
        self.macs
            .get(&endpoint)
            .into_iter()
            .flatten()
            .filter(|(_, row)| {
                let (from, until) = mac_times(row.first, row.last);
                (from..=until).contains(&time)
            })
            .map(|(mac, _)| mac.clone())
            .collect()
    }
}

/// Returns whether `period` covers `time`.
fn covers(period: &DaiEndpointAddress, time: i64) -> bool {
    (period.first_seen..=period.last_seen).contains(&time)
}

/// Returns the reports [`Report::missed`] between `row` and the one at `time`.
/// `confirmed` tells whether one later than `row` is; the others are as `row`.
fn missed(
    row: Report,
    time: i64,
    confirmed: impl Fn(i64) -> bool,
) -> impl Iterator<Item = ReportTime> {
    row.missed(time).map(move |time| ReportTime {
        time,
        confirmed: if time <= row.last {
            row.confirmed
        } else {
            confirmed(time)
        },
        extends_only: false,
    })
}
