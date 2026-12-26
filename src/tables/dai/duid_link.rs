//! The DUIDs of `DHCPv6` clients that endpoints showed to be their own.
//!
//! Many clients send a DUID that holds no MAC, or that of an adapter they no longer
//! have, so that their leases bind nothing by a MAC. If an endpoint reports the
//! address of such a lease soon after the lease was given, the DUID is its own: the
//! endpoint *supports* it. `dai duid devices` remembers that ([`DuidRow`]), and later
//! Replies with the DUID that a MAC gives no device go to the device of the endpoint
//! (see `apply::lease`, which uses the link and stores the endpoint with the
//! evidence). Machines installed from one image can have one DUID, so one that two
//! endpoints supported *overlaps*, and is not used for as long as its row exists.
//!
//! A *Reply* is an O31 Reply for an address with a positive valid lifetime. It is
//! *without a device by MAC* if its DUID holds no MAC, or if no device held that at
//! its time and no endpoint was chosen for it, and always if it has a stored
//! endpoint or neighbor discovery showed its device ([`Dai::has_device_by_mac`]),
//! also if a device got the MAC since: an endpoint installed later can link its DUID
//! all the same.
//!
//! # Linking
//!
//! [`Dai::link_duids`] is a step of the processing of endpoints (see `endpoint`) and
//! part of its transaction. An endpoint supports the DUID of a Reply without a device
//! by MAC if it reported the address at a time `p` such that
//!
//! - `p` is not before the Reply and at most 2 hours after it;
//! - no other O31 record of the site and address is between the two in the order in
//!   which evidence is applied, nor at `p` after the Reply;
//! - `p` is after the time until which the key of the endpoint counted as duplicated;
//! - the address counts as the endpoint's own at the latest such `p`, by the rules of
//!   `endpoint_binding` and [`Interfaces::counts_for_link`].
//!
//! A `p` that Replies of different sites would give different DUIDs gives none.
//!
//! Support is never taken back, and is decided from what is stored, so that it mostly
//! does not matter when an endpoint is processed. It can matter above all in these cases:
//!
//! - Another device starts to report the address too, and no fresh interface table tells
//!   whose it is. A processing before that links by the earlier reports, while a first
//!   one after it asks only the latest and links nothing.
//! - An interface table is taken between two reports of the address that both qualify for
//!   one Reply, and has neither the address nor one that counts in its /64. It tells
//!   nothing of the earlier report, so that a processing of that alone links if no other
//!   device reported the address then, while a first one of both asks only the later, for
//!   which the table says no, and links nothing.
//! - The key is marked as duplicated after the reports. A processing before the mark
//!   was stored links, while a first one after it leaves the reports out.
//! - The devices of endpoints that reported the address at the same time change later,
//!   and no fresh interface table tells whose it is.
//!   [`IdentifierRow::owner_at`](super::device::IdentifierRow::owner_at) gives those
//!   the rows tell now. After a merge, or once the other endpoint got its first device
//!   and that is the same, a first processing links, and so does one with an emptied
//!   record, while one before did not. After a split a first one links nothing, while
//!   one before did.
//!
//! What is kept in memory of an address ([`LinksSeen`]) saves looking again at reports
//! handled: the last reported time looked at, which is at most 15 minutes before "now",
//! as the evidence of the sensors comes up to about 13 minutes late. A Reply applied
//! later than that leaves a sign for its address in `dai late dhcpv6 replies`
//! ([`LateReplies`]), and so does an empty one that had a device by MAC and that
//! neighbor discovery decides later than that. It is another one after each such Reply,
//! and each endpoint has the one it last saw in memory, so that all that reported the
//! address look at it again, whichever is processed first.
//!
//! With an emptied record, all stored reports are decided again by what is stored then.
//! That can link a DUID that the record kept leaves without a link, as after such a
//! merge, or if the table that rejected the address was replaced by one that does not
//! tell of the time of the report.
//!
//! # Concurrency
//!
//! The scans of the evidence are not tracked. The step reads for update, before it
//! scans them, the IP state of the address at each site, which whoever adds evidence
//! writes, and before it takes a MAC for one without a device its identifier row.
//! Whoever decides by the row of a DUID reads it for update, also if there is none.
//!
//! No error message or log line here holds a DUID or a MAC.

use std::{
    cell::OnceCell,
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use anyhow::{Context, Result};
use review_protocol::types::{DaiDhcpv6Msg, DaiObservationBody, DaiObservationKind};
use rocksdb::IteratorMode;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Dai, DaiEndpointReportTimes, DaiSite, FIVE_MINUTES, KeyWriter, Txn,
    cursor::{DAY, slot_floor},
    customer_key,
    device::{EvidenceRow, Identifier, OrderKey, decode_evidence_key, evidence_key_prefix},
    endpoint::EndpointRow,
    endpoint_binding::{APPLY_DELAY, Interfaces, Reporters},
    lease::Decision,
    mac_choice::MacChoice,
    observed::mac_text,
    retention::HistoryStarts,
};

/// How long after a Reply a report of its address links the DUID at most: 2 hours.
const LINK_AGE: i64 = 24 * FIVE_MINUTES;
/// The least time by which the time of last use of a link moves: one day.
const LAST_USED_STEP: i64 = DAY;
/// The time after which a sign of late Replies is deleted: 30 days.
const SIGN_AGE: i64 = 30 * DAY;

// ---- Rows ----

/// The stored value of a `dai duid devices` row, keyed by (customer, DUID).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct DuidRow {
    /// The endpoint that supported the DUID first.
    pub(super) endpoint: Uuid,
    /// Whether another endpoint supported it too.
    pub(super) overlaps: bool,
    /// The latest time at which an endpoint supported it or a Reply was bound through
    /// it, up to a day earlier than that.
    pub(super) last_used: i64,
}

impl DuidRow {
    /// Returns the row once `endpoint`, if given, supported the DUID at `time`, or a
    /// Reply was bound through it then.
    fn used(self, endpoint: Option<Uuid>, time: i64) -> Self {
        let moves = time >= self.last_used.saturating_add(LAST_USED_STEP);
        Self {
            endpoint: self.endpoint,
            overlaps: self.overlaps || endpoint.is_some_and(|it| it != self.endpoint),
            last_used: if moves { time } else { self.last_used },
        }
    }
}

/// The stored value of a `dai late dhcpv6 replies` row, keyed by (customer, IP): the
/// sign that Replies without a device by MAC were applied, or became such, when reports
/// of their time could have been handled before.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct LateReplies {
    /// When the latest one was applied or became one.
    written: i64,
    /// How many there were, so that each leaves another sign.
    count: u64,
}

/// Returns the key of the `dai duid devices` row of `duid`.
fn duid_key(customer: u32, duid: &[u8]) -> Vec<u8> {
    let mut key = customer_key(customer);
    key.extend_from_slice(duid);
    key
}

fn late_replies_key(customer: u32, ip: IpAddr) -> Vec<u8> {
    KeyWriter::default().u32(customer).ip(ip).finish()
}

/// The first and last times, both included, of reports of an address, in order.
type Spans = Vec<(i64, i64)>;

/// What of the addresses of an endpoint was looked at when it was last processed.
#[derive(Clone, Debug, Default)]
pub(super) struct LinksSeen(BTreeMap<IpAddr, AddressSeen>);

#[derive(Clone, Copy, Debug)]
struct AddressSeen {
    /// The last time the endpoint reported the address of those looked at.
    until: i64,
    /// The sign of late Replies there was then.
    late: Option<LateReplies>,
}

// ---- Replies ----

/// An O31 Reply for an address with a positive valid lifetime.
pub(super) struct Reply<'b> {
    pub(super) time: i64,
    ip: IpAddr,
    pub(super) duid: &'b [u8],
    pub(super) mac: Option<[u8; 6]>,
}

impl<'b> Reply<'b> {
    /// Returns the Reply `body` is, or `None` if it is none.
    pub(super) fn of(body: &'b DaiObservationBody) -> Option<Self> {
        match body {
            DaiObservationBody::Dhcpv6Lease {
                time,
                msg: DaiDhcpv6Msg::Reply,
                duid,
                duid_mac,
                ip,
                prefix_len: None,
                valid_lifetime,
                ..
            } if *valid_lifetime > 0 => Some(Self {
                time: *time,
                ip: *ip,
                duid,
                mac: *duid_mac,
            }),
            _ => None,
        }
    }
}

/// The times, both included, at which a report of the address links the DUID of a
/// Reply, by the evidence of the Reply's site alone.
struct Window {
    from: i64,
    to: i64,
    duid: Vec<u8>,
}

impl Window {
    /// Returns the latest time in the window at which the endpoint reported the
    /// address, by `spans`, and none of `windows` gives another DUID.
    fn latest(&self, windows: &[Self], spans: &[(i64, i64)]) -> Option<i64> {
        let mut time = self.to;
        loop {
            time = spans
                .iter()
                .filter(|(first, _)| *first <= time)
                .map(|(_, last)| time.min(*last))
                .max()
                .filter(|time| self.from <= *time)?;
            let other = windows
                .iter()
                .filter(|it| it.duid != self.duid && (it.from..=it.to).contains(&time))
                .map(|it| it.from)
                .min();
            match other {
                Some(from) => time = from.checked_sub(1)?,
                None => return Some(time),
            }
        }
    }
}

/// Returns the times of the evidence that decides about reports in `spans`, which are
/// in order: from 2 hours before each to its end, as ranges that do not overlap.
fn evidence_ranges(spans: &[(i64, i64)]) -> Spans {
    let mut ranges = Spans::new();
    for (first, last) in spans {
        let from = first.saturating_sub(LINK_AGE);
        match ranges.last_mut() {
            Some((_, end)) if from <= *end => *end = (*end).max(*last),
            _ => ranges.push((from, *last)),
        }
    }
    ranges
}

// ---- Linking ----

/// An endpoint with new reports.
struct Subject {
    endpoint: Uuid,
    row: EndpointRow,
    /// The new reports of each address that has any.
    news: Vec<(IpAddr, Spans)>,
    /// Its interface table, read when first needed.
    interfaces: OnceCell<Option<Interfaces>>,
}

/// What one run of the step reads once.
struct Step<'s> {
    dai: &'s Dai<'s>,
    txn: &'s Txn<'s>,
    customer: u32,
    sites: Vec<DaiSite>,
    reporters: Reporters,
}

impl Dai<'_> {
    /// Records, within `txn` at `now`, which DUIDs those of `endpoints` that have a
    /// device support by the reports `times` does not know as handled, as the module
    /// documentation describes. Returns what is to be recorded in `times` once `txn`
    /// is committed, and whether it wrote anything.
    pub(super) fn link_duids(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoints: impl Iterator<Item = Uuid>,
        times: &DaiEndpointReportTimes,
        now: i64,
    ) -> Result<(Vec<(Uuid, LinksSeen)>, bool)> {
        let base = now.saturating_sub(APPLY_DELAY);
        let mut handled = Vec::new();
        let mut subjects = Vec::new();
        for endpoint in endpoints {
            if self.device_of_endpoint(txn, customer, endpoint)?.is_none() {
                continue;
            }
            let row = self.endpoint_in(txn, customer, endpoint)?;
            let known = times.links_seen(customer, endpoint);
            let duplicated_until = row.key_duplicated_until;
            let (seen, news) =
                self.new_reports(txn, customer, endpoint, (known, duplicated_until), base)?;
            handled.push((endpoint, seen));
            if !news.is_empty() {
                subjects.push(Subject {
                    endpoint,
                    row,
                    news,
                    interfaces: OnceCell::new(),
                });
            }
        }
        if subjects.is_empty() {
            return Ok((handled, false));
        }

        let wanted: BTreeSet<IpAddr> = subjects
            .iter()
            .flat_map(|subject| subject.news.iter().map(|(ip, _)| *ip))
            .collect();
        let step = Step {
            dai: self,
            txn,
            customer,
            sites: self.sites_in(txn, customer)?,
            reporters: Reporters::new(customer, wanted),
        };
        let mut wrote = false;
        for subject in &subjects {
            for (ip, spans) in &subject.news {
                wrote |= step.link(subject, *ip, spans)?;
            }
        }
        Ok((handled, wrote))
    }

    /// Returns what is looked at now of the addresses `endpoint` reported up to
    /// `base`, and the reports of each that were not yet, by `known`, and are after the
    /// time until which its key counted as duplicated.
    ///
    /// All reports of an address are new if a late Reply arrived for it since.
    fn new_reports(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
        (known, duplicated_until): (Option<&LinksSeen>, Option<i64>),
        base: i64,
    ) -> Result<(LinksSeen, Vec<(IpAddr, Spans)>)> {
        let mut periods: BTreeMap<IpAddr, Spans> = BTreeMap::new();
        for period in self.address_periods_in(txn, customer, endpoint)? {
            if period.first_seen <= base {
                periods
                    .entry(period.ip)
                    .or_default()
                    .push((period.first_seen, period.last_seen.min(base)));
            }
        }
        let mut seen = LinksSeen::default();
        let mut news = Vec::new();
        for (ip, mut spans) in periods {
            // Before the evidence is read.
            let key = late_replies_key(customer, ip);
            let late: Option<LateReplies> = Self::get_row(txn, &self.late_dhcpv6_replies, &key)?;
            let until = known
                .and_then(|known| known.0.get(&ip))
                .filter(|seen| late.is_none() || late == seen.late)
                .map(|seen| seen.until);
            let latest = spans.iter().map(|(_, last)| *last).max();
            if let Some(until) = latest.max(until) {
                seen.0.insert(ip, AddressSeen { until, late });
            }
            if let Some(after) = until.max(duplicated_until) {
                spans.retain_mut(|(first, last)| {
                    *first = (*first).max(after.saturating_add(1));
                    first <= last
                });
            }
            if !spans.is_empty() {
                news.push((ip, spans));
            }
        }
        Ok((seen, news))
    }

    /// Returns whether `reply`, whose evidence row is `row`, has a device by its MAC, or
    /// an endpoint was chosen for that: any device held the MAC at its time, as the
    /// identifier row, read for update within `txn`, tells now. One decided by a link or
    /// by neighbor discovery has none, whatever became of the MAC.
    pub(super) fn has_device_by_mac(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        reply: &Reply<'_>,
        row: &EvidenceRow,
    ) -> Result<bool> {
        if let Some(Decision::Endpoint(_) | Decision::Ndp(_)) = row.decision() {
            return Ok(false);
        }
        let Some(mac) = reply.mac else {
            return Ok(false);
        };
        if matches!(row.choice, Some(MacChoice::Endpoint(_))) {
            return Ok(true);
        }
        let held = self.identifier_in(txn, customer, &Identifier::mac(&mac_text(mac)))?;
        Ok(held.is_some_and(|row| row.owner_at(reply.time).is_some()))
    }

    // ---- Using a link ----

    /// Returns the endpoint `duid` is linked to, or `None` if it is to none or
    /// overlaps, reading its row for update within `txn`.
    pub(super) fn linked_endpoint_in(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        duid: &[u8],
    ) -> Result<Option<Uuid>> {
        let row: Option<DuidRow> =
            Self::get_row(txn, &self.duid_devices, &duid_key(customer, duid))?;
        Ok(row.filter(|row| !row.overlaps).map(|row| row.endpoint))
    }

    /// Returns whether `duid` overlaps or is linked to another endpoint than `endpoint`
    /// now, reading its row for update within `txn`. One without a row is neither.
    pub(super) fn is_linked_otherwise(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        duid: &[u8],
        endpoint: Uuid,
    ) -> Result<bool> {
        let row: Option<DuidRow> =
            Self::get_row(txn, &self.duid_devices, &duid_key(customer, duid))?;
        Ok(row.is_some_and(|row| row.overlaps || row.endpoint != endpoint))
    }

    /// Records within `txn` that `reply` goes to the device of the endpoint its DUID
    /// is linked to, also if it takes that over from another Reply of its lease, if
    /// that moves the time of last use by a day.
    pub(super) fn use_link(&self, txn: &Txn<'_>, customer: u32, reply: &Reply<'_>) -> Result<()> {
        let key = duid_key(customer, reply.duid);
        if let Some(stored) = Self::get_row::<DuidRow>(txn, &self.duid_devices, &key)? {
            let row = stored.used(None, reply.time);
            if row != stored {
                Self::put_row(txn, &self.duid_devices, &key, &row)?;
            }
        }
        Ok(())
    }

    /// Leaves, within `txn`, another sign for the address of `reply`, a Reply without
    /// a device by MAC that was applied for the first time, or became one, at `now`, if
    /// the reports of its time may have been handled by now.
    pub(super) fn sign_late_reply(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        reply: &Reply<'_>,
        now: i64,
    ) -> Result<()> {
        if reply.time > now.saturating_sub(APPLY_DELAY) {
            return Ok(());
        }
        let key = late_replies_key(customer, reply.ip);
        let stored: Option<LateReplies> = Self::get_row(txn, &self.late_dhcpv6_replies, &key)?;
        let sign = LateReplies {
            written: now,
            count: stored.map_or(1, |stored| stored.count.wrapping_add(1)),
        };
        Self::put_row(txn, &self.late_dhcpv6_replies, &key, &sign)
    }

    // ---- Retention ----

    /// Deletes the links last used before their customer's history, and the signs of
    /// late Replies 30 days after they were written.
    pub(super) fn apply_duid_retention(&self, now: i64, starts: &HistoryStarts) -> Result<()> {
        self.delete_expired(&self.duid_devices, starts, |value| {
            Ok(super::super::deserialize::<DuidRow>(value)?.last_used)
        })?;
        let oldest = now.saturating_sub(SIGN_AGE);
        self.delete_where(&self.late_dhcpv6_replies, |_, value| {
            Ok(super::super::deserialize::<LateReplies>(value)?.written < oldest)
        })
    }
}

impl Step<'_> {
    /// Records the DUIDs that `subject` supports by its reports of `ip` in `spans`,
    /// and returns whether that wrote anything.
    fn link(&self, subject: &Subject, ip: IpAddr, spans: &[(i64, i64)]) -> Result<bool> {
        let mut windows = Vec::new();
        for range in evidence_ranges(spans) {
            for site in &self.sites {
                self.add_windows(&site.token, ip, range, spans, &mut windows)?;
            }
        }
        let mut reported: Vec<(i64, &[u8])> = windows
            .iter()
            .filter_map(|window| Some((window.latest(&windows, spans)?, window.duid.as_slice())))
            .collect();
        // The latest first: once one counts, the earlier ones of its DUID add nothing.
        reported.sort_unstable_by(|a, b| b.cmp(a));
        let mut wrote = false;
        for (time, duid) in reported {
            let key = duid_key(self.customer, duid);
            let stored: Option<DuidRow> = Dai::get_row(self.txn, &self.dai.duid_devices, &key)?;
            let row = stored.map_or(
                DuidRow {
                    endpoint: subject.endpoint,
                    overlaps: false,
                    last_used: time,
                },
                |stored| stored.used(Some(subject.endpoint), time),
            );
            if stored != Some(row) && self.counts(subject, ip, time)? {
                Dai::put_row(self.txn, &self.dai.duid_devices, &key, &row)?;
                wrote = true;
            }
        }
        Ok(wrote)
    }

    /// Adds to `windows` that of each Reply without a device by MAC at (`site`, `ip`)
    /// whose time is in `range` and which one of the reports in `spans` can support.
    fn add_windows(
        &self,
        site: &str,
        ip: IpAddr,
        range: (i64, i64),
        spans: &[(i64, i64)],
        windows: &mut Vec<Window>,
    ) -> Result<()> {
        let records = self.o31_records(site, ip, range)?;
        for (nth, (order, row)) in records.iter().enumerate() {
            let Some(reply) = Reply::of(&row.body).filter(|reply| !reply.duid.is_empty()) else {
                continue;
            };
            let next = records.get(nth.saturating_add(1));
            let from = order.time;
            // One at the time of the report lies between too.
            let to = next.map_or(i64::MAX, |(next, _)| next.time.saturating_sub(1));
            let to = to.min(from.saturating_add(LINK_AGE));
            let is_reported = spans
                .iter()
                .any(|(first, last)| from.max(*first) <= to.min(*last));
            if !is_reported
                || self
                    .dai
                    .has_device_by_mac(self.txn, self.customer, &reply, row)?
            {
                continue;
            }
            windows.push(Window {
                from,
                to,
                duid: reply.duid.to_vec(),
            });
        }
        Ok(())
    }

    /// Returns the O31 records at (`site`, `ip`) whose time is in the range from
    /// `from` to `to`, in order, reading the IP state of the address for update first.
    ///
    /// The rows are keyed by their last seen time, which can be before or after the
    /// time in the body, but is in the same slot.
    fn o31_records(
        &self,
        site: &str,
        ip: IpAddr,
        (from, to): (i64, i64),
    ) -> Result<Vec<(OrderKey, EvidenceRow)>> {
        let (dai, txn, customer) = (self.dai, self.txn, self.customer);
        dai.lock_ip_state(txn, customer, site, ip)?;
        let slot_after = slot_floor(to)?.saturating_add(FIVE_MINUTES);
        let low = evidence_key_prefix(customer, site, ip, slot_floor(from)?);
        let high = evidence_key_prefix(customer, site, ip, slot_after);
        let mut opts = rocksdb::ReadOptions::default();
        opts.set_iterate_range(low..high);
        let mut records = Vec::new();
        for entry in txn.iterator_cf_opt(dai.evidence.cf, opts, IteratorMode::Start) {
            let (key, value) = entry.context("cannot read DAI evidence")?;
            let decoded = decode_evidence_key(&key)?;
            if decoded.kind != DaiObservationKind::Dhcpv6Lease {
                continue;
            }
            let row: EvidenceRow = super::super::deserialize(&value)?;
            let order = row.order(&decoded.hash);
            if (from..=to).contains(&order.time) {
                records.push((order, row));
            }
        }
        records.sort_unstable_by_key(|(order, _)| *order);
        Ok(records)
    }

    /// Returns whether `ip`, which `subject` reported at `time`, counts as its own: by
    /// its interface table if that tells, else if no endpoint that was on another
    /// device then, or on none, reported it at that time.
    fn counts(&self, subject: &Subject, ip: IpAddr, time: i64) -> Result<bool> {
        let (dai, txn, customer) = (self.dai, self.txn, self.customer);
        let interfaces = if let Some(interfaces) = subject.interfaces.get() {
            interfaces
        } else {
            let read = dai.own_interfaces(txn, customer, subject.endpoint, &subject.row)?;
            subject.interfaces.get_or_init(|| read)
        };
        let by_table = interfaces
            .as_ref()
            .and_then(|table| table.counts_for_link(ip, time));
        if let Some(counts) = by_table {
            return Ok(counts);
        }
        let device_of = |endpoint| -> Result<Option<Uuid>> {
            let held = dai.identifier_in(txn, customer, &Identifier::endpoint(endpoint))?;
            Ok(held.and_then(|row| row.owner_at(time)))
        };
        let own = device_of(subject.endpoint)?;
        for endpoint in self.reporters.at(dai, txn, ip, time)? {
            if endpoint != subject.endpoint {
                let other = device_of(endpoint)?;
                if other.is_none() || other != own {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn window(from: i64, to: i64, duid: u8) -> Window {
        Window {
            from,
            to,
            duid: vec![duid],
        }
    }

    #[test]
    fn the_latest_time_is_reported_and_of_one_duid() {
        let latest = |windows: &[Window], spans: &[(i64, i64)]| {
            windows
                .first()
                .and_then(|first| first.latest(windows, spans))
        };
        let own = || window(10, 20, 1);
        for (spans, expected) in [
            (&[(5, 30)][..], Some(20)),
            (&[(5, 15)], Some(15)),
            (&[(20, 30)], Some(20)),
            (&[(21, 30)], None),
            (&[(5, 9)], None),
            (&[(0, 10)], Some(10)),
            (&[(5, 12), (14, 15), (25, 30)], Some(15)),
        ] {
            assert_eq!(latest(&[own()], spans), expected, "{spans:?}");
        }
        // Another DUID at the same time gives neither, and the same one does not matter.
        let all = [(0, 50)];
        assert_eq!(latest(&[own(), window(15, 30, 2)], &all), Some(14));
        assert_eq!(latest(&[own(), window(15, 30, 1)], &all), Some(20));
        assert_eq!(latest(&[own(), window(5, 30, 2)], &all), None);
        assert_eq!(latest(&[own(), window(5, 18, 2)], &all), Some(20));
        assert_eq!(latest(&[own(), window(5, 18, 2)], &[(0, 18)]), None);
        let three = [own(), window(18, 30, 2), window(13, 17, 3)];
        assert_eq!(latest(&three, &all), Some(12));
        assert_eq!(latest(&three, &[(13, 50)]), None);
    }

    #[test]
    fn evidence_is_read_from_two_hours_before_each_report() {
        let hour = LINK_AGE / 2;
        assert_eq!(evidence_ranges(&[]), []);
        assert_eq!(
            evidence_ranges(&[(3 * hour, 4 * hour), (6 * hour, 6 * hour)]),
            [(hour, 6 * hour)]
        );
        assert_eq!(
            evidence_ranges(&[(3 * hour, 4 * hour), (6 * hour + 1, 9 * hour)]),
            [(hour, 4 * hour), (4 * hour + 1, 9 * hour)]
        );
    }

    #[test]
    fn a_link_moves_by_a_day_and_overlaps_with_a_second_endpoint_at_once() {
        let [a, b] = [1, 2].map(Uuid::from_u128);
        let row = DuidRow {
            endpoint: a,
            overlaps: false,
            last_used: 5,
        };
        assert_eq!(row.used(Some(a), 5 + DAY - 1), row);
        assert_eq!(row.used(None, 4), row);
        assert_eq!(row.used(None, 5 + DAY).last_used, 5 + DAY);
        let shared = DuidRow {
            overlaps: true,
            ..row
        };
        assert_eq!(row.used(Some(b), 0), shared);
        assert_eq!(shared.used(Some(a), 6), shared);
    }
}
