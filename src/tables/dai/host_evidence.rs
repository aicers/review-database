//! The binding evidence that does not come from sensors (`dai host evidence`),
//! keyed by (customer, site, IP, first time, kind, identifier hash).
//!
//! There are two. The *report* is an enrolled endpoint's own statement that it has
//! an address. The *machine account of a domain controller*
//! ([`DcMachine`]) is a computer account that a domain controller authenticated at
//! an address: it is to the bindings what a verified O4 is, applies once, at its
//! first time, and none of the rules on reports concerns it.
//!
//! One row of reports holds a continuous stretch of the reports of
//! one endpoint, all of them *confirmed* or none; see `endpoint_binding`, which
//! writes the rows, for what that means. The device a report is of is not
//! stored. It is the one that held the endpoint id at the time of the report, so
//! a merge, a split or a detachment changes no row.
//!
//! A row stands for a report at its first time, every [`REPORT_STEP`] after it,
//! and at its last time ([`Report::times`]). These are what a recomputation of
//! the address applies, in order with the evidence of the sensors. A row that was
//! extended to the end of a period that had ended says from when on its reports
//! only extend what is open ([`Report::extends_after`]): opening or closing a
//! binding there is no more up to a recomputation than to the step. A device
//! *reports* an address at a time if a row of an endpoint that is on it then
//! covers any of the [`REPORTING_AGE`] up to it, and reports it confirmed if the
//! latest such row is ([`Reports::reporting_at`]).
//!
//! A row whose stretch must not be continued says why ([`RowEnd`]). Only one
//! the endpoint left for another site has an effect of its own, at the time of
//! that.
//!
//! The rows of an address belong to it like its evidence: a transaction that
//! decides from them reads the address's `dai ip state` row for update first,
//! and one that writes one writes that row too (see `device`).

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::IpAddr,
};

use anyhow::{Context, Result};
use review_protocol::types::DaiObservationKind;
use rocksdb::IteratorMode;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Dai, DaiRead, FIVE_MINUTES, KeyReader, KeyWriter, ROWS_PER_TRANSACTION, Snapshot, Txn,
    address_site::evidence_mac,
    device::{
        EvidenceRow, Identifier, IdentifierRow, OrderKey, address_key, decode_evidence_key,
        evidence_key_prefix, identifier_key,
    },
    device_retention::Locks,
    hash::{dc_machine_hash, endpoint_hash},
    host::within,
    host_mac::REPORTED_AGE,
    lease::Decision,
    mac_choice::MacChoice,
    observation::IdHash,
    observed::mac_text,
    retention::HistoryStarts,
};

/// The time between two reports a row stands for, and by how much the time of a
/// report has to be later than the stored last one to be written: 15 minutes.
pub(super) const REPORT_STEP: i64 = 3 * FIVE_MINUTES;
/// The time after a report in which its endpoint counts as still reporting the
/// address: 60 minutes.
pub(super) const REPORTING_AGE: i64 = 12 * FIVE_MINUTES;
/// The time after a sensor last saw a MAC of an endpoint at an address in which
/// that confirms its reports: 1 hour.
pub(super) const CONFIRMING_AGE: i64 = 12 * FIVE_MINUTES;
/// How much later than a report a MAC may first have been in the endpoint's
/// interface table to count as one it had then: 1 hour.
const MAC_LEAD: i64 = 12 * FIVE_MINUTES;
/// The time before and after an answer that the reports have to cover for it to
/// be certain, and the longest gap they may have: 1 hour.
const CERTAINTY_MARGIN: i64 = 12 * FIVE_MINUTES;

// ---- Rows ----

/// The stored value of a `dai host evidence` row.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct HostEvidenceRow {
    pub(super) last: i64,
    pub(super) body: HostEvidenceBody,
}

/// What a `dai host evidence` row is evidence of.
///
/// It is stored by position: a variant is added at the end only.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) enum HostEvidenceBody {
    /// The endpoint reported the address.
    EndpointReport {
        endpoint: Uuid,
        confirmed: bool,
        /// Why the row is not to be continued; `None` while it may be.
        end: Option<RowEnd>,
        /// See [`Report::extends_after`].
        extends_after: Option<i64>,
    },
    /// A domain controller gave a ticket to a machine account at the address.
    DcMachineAccount {
        /// The endpoint of the domain controller.
        dc: Uuid,
        /// The machine account, as the value of its identifier.
        account: String,
    },
}

/// A machine account in the log of a domain controller, with what its key holds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct DcMachine {
    /// The endpoint of the domain controller.
    pub(super) dc: Uuid,
    /// The machine account, as the value of its identifier.
    pub(super) account: String,
    pub(super) first: i64,
    pub(super) last: i64,
}

impl DcMachine {
    /// Returns when it is applied among the evidence of its address.
    pub(super) fn order(&self) -> Result<OrderKey> {
        let hash = dc_machine_hash(self.dc, &self.account)?;
        Ok(OrderKey::of_dc_machine(self.first, &hash))
    }
}

/// A decoded `dai host evidence` row.
enum HostEvidence {
    Report(Report),
    DcMachine(DcMachine),
}

/// Why a row of reports is not continued.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) enum RowEnd {
    /// The address was left out since: it did not count or its site was unknown.
    LeftOut,
    /// The address was at another site from this time on.
    Moved(i64),
}

/// A row of reports with what its key holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Report {
    pub(super) endpoint: Uuid,
    pub(super) first: i64,
    pub(super) last: i64,
    pub(super) confirmed: bool,
    pub(super) end: Option<RowEnd>,
    /// The time after which its reports only extend what is open, because the row
    /// was extended to the end of a period that had ended; `None` if there are
    /// none such. It is before `first` if that holds for the whole row.
    pub(super) extends_after: Option<i64>,
}

impl Report {
    /// Returns the times the row stands for a report at, in order.
    ///
    /// Of those that only extend what is open there is one, the last time.
    pub(super) fn times(&self) -> impl Iterator<Item = i64> + use<> {
        let (first, last) = (self.first, self.last);
        let full = self.extends_after.unwrap_or(last);
        std::iter::successors(Some(first), |time| time.checked_add(REPORT_STEP))
            .take_while(move |time| *time < full)
            .chain((first <= full).then_some(full))
            .chain((full < last).then_some(last))
    }

    /// Returns whether its report at `time` only extends what is open.
    pub(super) fn only_extends(&self, time: i64) -> bool {
        self.extends_after.is_some_and(|after| after < time)
    }

    /// Adds the report at `time`, which only extends what is open or not, to the
    /// row. One that does more may be among those that only extended so far.
    pub(super) fn add(&mut self, time: i64, only_extends: bool) {
        if only_extends {
            self.extends_after.get_or_insert(self.last);
        } else {
            self.extends_after = (time < self.last).then_some(time);
        }
        self.last = self.last.max(time);
    }

    /// Returns the times a caller that ran in time would have applied reports at
    /// between the last one of the row and the one at `time`, which continues it:
    /// those the row then stands for, except in the 15 minutes before `time`.
    ///
    /// They include those that only extended what was open, as the end of a period
    /// that was thought to be the last.
    pub(super) fn missed(&self, time: i64) -> impl Iterator<Item = i64> + use<> {
        let from = self.extends_after.unwrap_or(self.last).saturating_add(1);
        let until = time.saturating_sub(REPORT_STEP);
        Self {
            last: time,
            extends_after: None,
            ..*self
        }
        .times()
        .filter(move |at| (from..=until).contains(at))
    }

    /// Returns the rows `self` becomes once the reports from `from` to `to` are
    /// confirmed, or `None` if that changes nothing.
    fn confirmed_within(&self, from: i64, to: i64) -> Option<Vec<Self>> {
        if self.confirmed || to < self.first || self.last < from {
            return None;
        }
        let mut parts: Vec<Self> = Vec::new();
        for time in self.times() {
            let confirmed = (from..=to).contains(&time);
            match parts.last_mut() {
                Some(part) if part.confirmed == confirmed => part.last = time,
                _ => parts.push(Self {
                    first: time,
                    last: time,
                    confirmed,
                    end: None,
                    extends_after: None,
                    ..*self
                }),
            }
        }
        // Only the last one can be continued, or was left for another site, and
        // holds the time that only extends what is open.
        let part = parts.last_mut()?;
        part.end = self.end;
        part.extends_after = self.extends_after;
        parts.iter().any(|part| part.confirmed).then_some(parts)
    }
}

/// The devices that report an address at a time, each with whether it reports
/// it confirmed.
pub(super) type Reporting = BTreeMap<Uuid, bool>;

/// The reports stored at an address, with the ownership of the endpoint ids.
#[derive(Clone, Debug, Default)]
pub(super) struct Reports {
    /// The rows of each endpoint, by first time. Those of one endpoint do not
    /// overlap.
    rows: BTreeMap<Uuid, Vec<Report>>,
    owners: BTreeMap<Uuid, IdentifierRow>,
}

impl Reports {
    /// Returns `rows`, those of an address by first time, with the ownership of the
    /// endpoint ids `owner` gives.
    fn of(
        rows: Vec<Report>,
        owner: impl Fn(Uuid) -> Result<Option<IdentifierRow>>,
    ) -> Result<Self> {
        let mut reports = Self::default();
        for row in rows {
            reports.rows.entry(row.endpoint).or_default().push(row);
        }
        for &endpoint in reports.rows.keys() {
            if let Some(owner) = owner(endpoint)? {
                reports.owners.insert(endpoint, owner);
            }
        }
        Ok(reports)
    }

    /// Returns every row, in no particular order.
    pub(super) fn iter(&self) -> impl Iterator<Item = &Report> {
        self.rows.values().flatten()
    }

    /// Returns the first time of the earliest row.
    pub(super) fn first(&self) -> Option<i64> {
        self.rows
            .values()
            .filter_map(|rows| rows.first())
            .map(|row| row.first)
            .min()
    }

    /// Returns the device `endpoint`, which has a row, was on at `time`.
    pub(super) fn device_at(&self, endpoint: Uuid, time: i64) -> Option<Uuid> {
        self.owners.get(&endpoint)?.owner_at(time)
    }

    /// Returns the latest row of `endpoint` that covers any of the 60 minutes up
    /// to `time`.
    fn latest_of(&self, endpoint: Uuid, time: i64) -> Option<&Report> {
        let rows = self.rows.get(&endpoint)?;
        let started = rows.partition_point(|row| row.first <= time);
        rows.get(..started)?
            .last()
            .filter(|row| row.last >= time.saturating_sub(REPORTING_AGE))
    }

    /// Returns the devices that report the address at `time`.
    ///
    /// Of two endpoints of one device whose rows reach equally far, a confirmed
    /// one decides.
    pub(super) fn reporting_at(&self, time: i64) -> Reporting {
        let mut latest: BTreeMap<Uuid, (i64, bool)> = BTreeMap::new();
        for &endpoint in self.rows.keys() {
            if let Some(row) = self.latest_of(endpoint, time)
                && let Some(device) = self.device_at(endpoint, time)
            {
                let reached = (row.last.min(time), row.confirmed);
                latest
                    .entry(device)
                    .and_modify(|stored| *stored = reached.max(*stored))
                    .or_insert(reached);
            }
        }
        latest
            .into_iter()
            .map(|(device, (_, confirmed))| (device, confirmed))
            .collect()
    }

    /// Returns whether an endpoint of `device` other than `endpoint` reports the
    /// address at `time`.
    pub(super) fn is_reported_by_another(&self, device: Uuid, endpoint: Uuid, time: i64) -> bool {
        self.rows.keys().any(|&other| {
            other != endpoint
                && self.device_at(other, time) == Some(device)
                && self.latest_of(other, time).is_some()
        })
    }

    /// Returns the parts of the confirmed rows during which the endpoint was on
    /// one device, each as the device, its first and its last time.
    fn confirmed_spans(&self) -> Vec<(Uuid, i64, i64)> {
        let mut spans = Vec::new();
        for row in self.iter().filter(|row| row.confirmed) {
            let Some(owner) = self.owners.get(&row.endpoint) else {
                continue;
            };
            let mut from = row.first;
            // The holder leaves an identifier at `left`, itself excluded.
            for left in owner.earlier_owners.iter().map(|owner| owner.left) {
                if from < left && left <= row.last {
                    if let Some(device) = owner.owner_at(from) {
                        spans.push((device, from, left.saturating_sub(1)));
                    }
                    from = left;
                }
            }
            if let Some(device) = owner.owner_at(from) {
                spans.push((device, from, row.last));
            }
        }
        spans
    }
}

/// Returns whether `spans`, in any order, reach from `start` to `end` without a
/// gap of more than [`CERTAINTY_MARGIN`], both included.
///
/// If `end` is later than `now`, it is enough that they reach the last hour
/// before `now`: what is reported later is not known yet.
fn cover(mut spans: Vec<(i64, i64)>, (start, end): (i64, i64), now: i64) -> bool {
    spans.sort_unstable();
    let end = if end > now {
        now.saturating_sub(CERTAINTY_MARGIN)
    } else {
        end
    };
    let mut covered: Option<i64> = None;
    for (first, last) in spans {
        covered = match covered {
            Some(reached) if first <= reached.saturating_add(CERTAINTY_MARGIN) => {
                Some(reached.max(last))
            }
            // Nothing that ended before the start leads up to it.
            Some(reached) if reached >= start => break,
            _ if first <= start => Some(last),
            _ => return false,
        };
    }
    covered.is_some_and(|reached| reached >= start.max(end))
}

// ---- Keys ----

/// Returns the key of a row of `kind`: `EndpointReport` for one of reports, and
/// `DcLog` for a machine account of a domain controller.
fn host_evidence_key(
    (customer, site, ip): (u32, &str, IpAddr),
    first: i64,
    kind: DaiObservationKind,
    hash: &IdHash,
) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .str(site)
        .ip(ip)
        .i64(first)
        .dai_kind(kind)
        .hash(hash)
        .finish()
}

/// Decodes the customer, site, IP and first time of a `dai host evidence` key.
pub(super) fn decode_host_evidence_key(key: &[u8]) -> Result<(u32, String, IpAddr, i64)> {
    let mut reader = KeyReader::new(key);
    let customer = reader.u32()?;
    let site = reader.str()?;
    let ip = reader.ip()?;
    let first = reader.i64()?;
    reader.dai_kind()?;
    reader.hash()?;
    reader.finish()?;
    Ok((customer, site, ip, first))
}

fn decode_row(key: &[u8], value: &[u8]) -> Result<HostEvidence> {
    let (_, _, _, first) = decode_host_evidence_key(key)?;
    let HostEvidenceRow { last, body } = super::super::deserialize(value)?;
    Ok(match body {
        HostEvidenceBody::EndpointReport {
            endpoint,
            confirmed,
            end,
            extends_after,
        } => HostEvidence::Report(Report {
            endpoint,
            first,
            last,
            confirmed,
            end,
            extends_after,
        }),
        HostEvidenceBody::DcMachineAccount { dc, account } => HostEvidence::DcMachine(DcMachine {
            dc,
            account,
            first,
            last,
        }),
    })
}

impl Dai<'_> {
    // ---- Reading ----

    /// Returns the rows at (`customer`, `site`, `ip`) as `reader` sees them that
    /// `selected` selects, by first time.
    fn host_evidence_at<T>(
        &self,
        reader: &(impl DaiRead + ?Sized),
        (customer, site, ip): (u32, &str, IpAddr),
        selected: impl Fn(HostEvidence) -> Option<T>,
    ) -> Result<Vec<T>> {
        let prefix = address_key(customer, site, ip);
        reader
            .iter_rows(&self.host_evidence, within(&prefix), IteratorMode::Start)
            .filter_map(|entry| {
                entry
                    .context("cannot read DAI host evidence")
                    .and_then(|(key, value)| decode_row(&key, &value))
                    .map(&selected)
                    .transpose()
            })
            .collect()
    }

    /// Returns the rows of reports at the (customer, site, IP) `address` as
    /// `reader` sees them, by first time.
    pub(super) fn report_rows(
        &self,
        reader: &(impl DaiRead + ?Sized),
        address: (u32, &str, IpAddr),
    ) -> Result<Vec<Report>> {
        self.host_evidence_at(reader, address, |row| match row {
            HostEvidence::Report(report) => Some(report),
            HostEvidence::DcMachine(_) => None,
        })
    }

    /// Returns the machine accounts domain controllers logged at the (customer,
    /// site, IP) `address` as `reader` sees them, by first time.
    pub(super) fn dc_machine_rows(
        &self,
        reader: &(impl DaiRead + ?Sized),
        address: (u32, &str, IpAddr),
    ) -> Result<Vec<DcMachine>> {
        self.host_evidence_at(reader, address, |row| match row {
            HostEvidence::Report(_) => None,
            HostEvidence::DcMachine(machine) => Some(machine),
        })
    }

    /// Returns the first time of the earliest report at (`customer`, `site`,
    /// `ip`), reading no later row.
    pub(super) fn first_report(
        &self,
        txn: &Txn<'_>,
        (customer, site, ip): (u32, &str, IpAddr),
    ) -> Result<Option<i64>> {
        let prefix = address_key(customer, site, ip);
        for entry in txn.iter_rows(&self.host_evidence, within(&prefix), IteratorMode::Start) {
            let (key, value) = entry.context("cannot read DAI host evidence")?;
            if let HostEvidence::Report(report) = decode_row(&key, &value)? {
                return Ok(Some(report.first));
            }
        }
        Ok(None)
    }

    /// Returns the reports at `address`, the ownership of the endpoint ids read
    /// for update within `txn`, after the caller read the IP state for update.
    pub(super) fn reports_in(
        &self,
        txn: &Txn<'_>,
        address: (u32, &str, IpAddr),
    ) -> Result<Reports> {
        Reports::of(self.report_rows(txn, address)?, |endpoint| {
            self.identifier_in(txn, address.0, &Identifier::endpoint(endpoint))
        })
    }

    /// Writes back within `txn` the identifier row of each endpoint of `reports`
    /// that was on another device before, unchanged.
    ///
    /// A transaction that applies reports may bind an earlier owner, which
    /// retention keeps only while it has such a binding. This makes retention
    /// removing that owner conflict, as for a MAC.
    pub(super) fn keep_report_owners(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        reports: &Reports,
    ) -> Result<()> {
        for (&endpoint, row) in &reports.owners {
            if !row.earlier_owners.is_empty() {
                self.put_identifier(txn, customer, &Identifier::endpoint(endpoint), row)?;
            }
        }
        Ok(())
    }

    // ---- Writing ----

    /// Stores `row` at `address` within `txn`. The caller has read the IP state
    /// of the address for update and writes it.
    pub(super) fn put_report(
        &self,
        txn: &Txn<'_>,
        address: (u32, &str, IpAddr),
        row: &Report,
    ) -> Result<()> {
        let hash = endpoint_hash(row.endpoint)?;
        let value = HostEvidenceRow {
            last: row.last,
            body: HostEvidenceBody::EndpointReport {
                endpoint: row.endpoint,
                confirmed: row.confirmed,
                end: row.end,
                extends_after: row.extends_after,
            },
        };
        let key = host_evidence_key(
            address,
            row.first,
            DaiObservationKind::EndpointReport,
            &hash,
        );
        Self::put_row(txn, &self.host_evidence, &key, &value)
    }

    /// Stores `machine` at `address` within `txn`, and returns whether that
    /// changed anything. The same account logged by the same domain controller
    /// from the same time on, as in a repeated send, is one row with the later last
    /// time. The caller has read the IP state of the address for update and
    /// writes it.
    pub(super) fn put_dc_machine(
        &self,
        txn: &Txn<'_>,
        address: (u32, &str, IpAddr),
        machine: &DcMachine,
    ) -> Result<bool> {
        let hash = dc_machine_hash(machine.dc, &machine.account)?;
        let key = host_evidence_key(address, machine.first, DaiObservationKind::DcLog, &hash);
        if Self::get_row::<HostEvidenceRow>(txn, &self.host_evidence, &key)?
            .is_some_and(|stored| stored.last >= machine.last)
        {
            return Ok(false);
        }
        let value = HostEvidenceRow {
            last: machine.last,
            body: HostEvidenceBody::DcMachineAccount {
                dc: machine.dc,
                account: machine.account.clone(),
            },
        };
        Self::put_row(txn, &self.host_evidence, &key, &value)?;
        Ok(true)
    }

    /// Makes confirmed, within `txn`, the reports at `address` that sensor
    /// evidence there carrying `mac` confirms, seen from `first` to `last`, and
    /// returns whether there were any.
    ///
    /// They are those from its first time to 1 hour after its last, of endpoints
    /// that had the MAC then. A row of which only some are is split. The caller
    /// has read the IP state of the address for update, writes it, and derives
    /// the bindings again.
    pub(super) fn confirm_reports(
        &self,
        txn: &Txn<'_>,
        address: (u32, &str, IpAddr),
        mac: &str,
        (first, last): (i64, i64),
    ) -> Result<bool> {
        let until = last.saturating_add(CONFIRMING_AGE);
        let mut rows = self.report_rows(txn, address)?;
        rows.retain(|row| !row.confirmed && row.first <= until && first <= row.last);
        if rows.is_empty() {
            return Ok(false);
        }
        let reporters = self.mac_rows(txn, address.0, mac)?;
        let mut changed = false;
        for row in rows {
            let Some(held) = reporters.get(&row.endpoint) else {
                continue;
            };
            let (had_from, had_until) = mac_times(held.first, held.last);
            let confirmed = row.confirmed_within(first.max(had_from), until.min(had_until));
            for part in confirmed.iter().flatten() {
                self.put_report(txn, address, part)?;
                changed = true;
            }
        }
        Ok(changed)
    }

    // ---- Certainty ----

    /// Returns whether the reports of `device`, a current device, make an answer
    /// that names it for `address` over `[from, to]` certain at `now`: its
    /// confirmed ones reach from 1 hour before to 1 hour after without a gap of
    /// more than 1 hour, and nothing shows another device there meanwhile: no
    /// confirmed report, and no evidence of a sensor that is of another one or that
    /// carries a shared MAC without telling whose it is. An O31 Reply whose device was
    /// decided by the endpoint its DUID was linked to, or by neighbor discovery, is of
    /// that one, whatever MAC its DUID holds. It is of none if an exclusion ended the
    /// decision before it, or if nothing decided its device, and then shows nothing.
    ///
    /// Unconfirmed reports of other devices show nothing: a PC at home can have
    /// the address of a server.
    pub(super) fn is_certain_by_reports(
        &self,
        snapshot: &Snapshot<'_>,
        address: (u32, &str, IpAddr),
        device: Uuid,
        (from, to): (i64, i64),
        now: i64,
    ) -> Result<bool> {
        let (customer, site, ip) = address;
        let start = from.saturating_sub(CERTAINTY_MARGIN);
        let end = to.saturating_add(CERTAINTY_MARGIN);
        let holder = |id: &Identifier| -> Result<Option<IdentifierRow>> {
            Self::value_in(snapshot, &self.identifiers, &identifier_key(customer, id))
        };
        let rows = self.report_rows(snapshot, address)?;
        if !rows.iter().any(|row| row.confirmed) {
            return Ok(false);
        }
        let reports = Reports::of(rows, |id| holder(&Identifier::endpoint(id)))?;
        let (own, others): (Vec<_>, Vec<_>) = reports
            .confirmed_spans()
            .into_iter()
            .partition(|(of, ..)| *of == device);
        if others
            .iter()
            .any(|(_, first, last)| *first <= end && start <= *last)
        {
            return Ok(false);
        }
        let own = own.into_iter().map(|(_, first, last)| (first, last));
        if !cover(own.collect(), (start, end), now) {
            return Ok(false);
        }

        // An observation is first and last seen in one slot.
        let low = evidence_key_prefix(customer, site, ip, start);
        let high = evidence_key_prefix(customer, site, ip, end.saturating_add(FIVE_MINUTES));
        let shown = Self::range_where(
            snapshot,
            &self.evidence,
            (&low, &high),
            false,
            1,
            |key, value| {
                let row: EvidenceRow = super::super::deserialize(value)?;
                if row.exclusion_end.is_some() || row.first_seen > end {
                    return Ok(false);
                }
                let decision = row.decision();
                // Of the device of the endpoint stored with it, whatever MAC it
                // carries, if any.
                if let Some(Decision::Endpoint(endpoint)) = decision {
                    let held = holder(&Identifier::endpoint(endpoint))?;
                    let of = held.and_then(|held| held.owner_at(row.time()));
                    return Ok(of != Some(device));
                }
                // Of the device of the O37 that decided it, and of none once its MAC was
                // excluded, whatever MAC its DUID holds.
                if let Some(Decision::Ndp(step)) = decision {
                    let mac = mac_text(step.mac);
                    let (at, time) = ((customer, site, mac.as_str()), row.time());
                    if self.was_ndp_excluded(snapshot, at, (step.seen, time))? {
                        return Ok(false);
                    }
                    let by = (Some(step.choice), mac.as_str());
                    let of = self.evidence_device_in(snapshot, customer, by, (time, time))?;
                    return Ok(step.choice == MacChoice::Undecided || of != Some(device));
                }
                // Of none, also if its DUID holds a MAC, whether or not a device got that
                // since.
                if row.reply.is_some() && decision.is_none() {
                    return Ok(false);
                }
                let Some(mac) = evidence_mac(&row.body) else {
                    return Ok(false);
                };
                let hash = decode_evidence_key(key)?.hash;
                let choice = self.choice_in(snapshot, (customer, site), &row, &hash)?;
                if choice == Some(MacChoice::Undecided) {
                    return Ok(true);
                }
                let times = (row.time(), row.first_seen);
                let of = self.evidence_device_in(snapshot, customer, (choice, &mac), times)?;
                Ok(of != Some(device))
            },
        )?;
        Ok(shown.is_empty())
    }

    // ---- Merges and splits ----

    /// Returns the addresses at which one of `endpoints` has reports, by the
    /// addresses it reported in the last 30 days, with the first time of its
    /// earliest row at each.
    ///
    /// No binding tells of an address several devices reported and none was
    /// given, but whether one is can change when an endpoint changes its device.
    pub(super) fn addresses_reported_by(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoints: &[Uuid],
    ) -> Result<BTreeMap<(String, IpAddr), i64>> {
        let mut found = BTreeMap::new();
        if endpoints.is_empty() {
            return Ok(found);
        }
        let sites = self.sites_in(txn, customer)?;
        for &endpoint in endpoints {
            let ips: BTreeSet<IpAddr> = self
                .address_periods_in(txn, customer, endpoint)?
                .into_iter()
                .map(|period| period.ip)
                .collect();
            for ip in ips {
                for site in &sites {
                    let rows = self.report_rows(txn, (customer, &site.token, ip))?;
                    if let Some(row) = rows.iter().find(|row| row.endpoint == endpoint) {
                        found
                            .entry((site.token.clone(), ip))
                            .and_modify(|first: &mut i64| *first = row.first.min(*first))
                            .or_insert(row.first);
                    }
                }
            }
        }
        Ok(found)
    }

    // ---- Retention ----

    /// Deletes every row whose last time is before its customer's history,
    /// except one that reaches the start of a stored binding of its address that
    /// has no end or ended within that history, which a recomputation may still
    /// replay.
    pub(super) fn delete_old_host_evidence(&self, starts: &HistoryStarts) -> Result<()> {
        let last = |value: &[u8]| -> Result<i64> {
            Ok(super::super::deserialize::<HostEvidenceRow>(value)?.last)
        };
        let rows = self.scan_rows(&self.host_evidence, &[], |key, value| {
            Ok(last(value)? < starts.of_key(key)?)
        })?;
        for chunk in rows.chunks(ROWS_PER_TRANSACTION) {
            self.write(|txn| {
                let mut locks = Locks::default();
                let mut replayed_from = HashMap::new();
                for (key, _) in chunk {
                    let (customer, site, ip, _) = decode_host_evidence_key(key)?;
                    locks.lock(self, txn, customer, &site, ip)?;
                    let long_ago = starts.of(customer);
                    let address = (customer, site, ip);
                    if !replayed_from.contains_key(&address) {
                        let from = self.replayed_from(txn, customer, &address.1, ip, long_ago)?;
                        replayed_from.insert(address.clone(), from);
                    }
                    let Some(row) =
                        Self::get_row::<HostEvidenceRow>(txn, &self.host_evidence, key)?
                    else {
                        continue;
                    };
                    let from = replayed_from.get(&address).copied().flatten();
                    if row.last < long_ago && from.is_none_or(|from| row.last < from) {
                        Self::delete_row(txn, &self.host_evidence, key)?;
                    }
                }
                locks.write(self, txn)
            })?;
        }
        Ok(())
    }
}

/// Returns from when to when, both included, an endpoint that reported a MAC
/// from `first` to `last` counts as having it.
pub(super) fn mac_times(first: i64, last: i64) -> (i64, i64) {
    (
        first.saturating_sub(MAC_LEAD),
        last.saturating_add(REPORTED_AGE),
    )
}

/// Returns the order key of the report of `endpoint` at `time`.
pub(super) fn report_order(endpoint: Uuid, time: i64) -> Result<OrderKey> {
    Ok(OrderKey::of_report(time, &endpoint_hash(endpoint)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: i64 = 60 * 1_000_000_000;
    const E1: Uuid = Uuid::from_u128(1);
    const E2: Uuid = Uuid::from_u128(2);
    const A: Uuid = Uuid::from_u128(101);
    const B: Uuid = Uuid::from_u128(102);

    fn row(endpoint: Uuid, first: i64, last: i64, confirmed: bool) -> Report {
        Report {
            endpoint,
            first: first * MINUTE,
            last: last * MINUTE,
            confirmed,
            end: None,
            extends_after: None,
        }
    }

    fn on(device: Uuid) -> IdentifierRow {
        IdentifierRow {
            device: Some(device),
            last_confirmed: 0,
            earlier_owners: Vec::new(),
        }
    }

    fn reports(rows: &[Report], owners: &[(Uuid, IdentifierRow)]) -> Reports {
        let mut reports = Reports {
            owners: owners.iter().cloned().collect(),
            ..Reports::default()
        };
        for row in rows {
            reports.rows.entry(row.endpoint).or_default().push(*row);
        }
        reports
    }

    #[test]
    fn a_row_stands_for_a_report_every_fifteen_minutes_and_at_its_last_time() {
        let times = |first, last| -> Vec<i64> {
            row(E1, first, last, true)
                .times()
                .map(|time| time / MINUTE)
                .collect()
        };
        assert_eq!(times(3, 3), [3]);
        assert_eq!(times(0, 14), [0, 14]);
        assert_eq!(times(0, 15), [0, 15]);
        assert_eq!(times(0, 40), [0, 15, 30, 40]);
    }

    /// Returns the times of `row` in minutes, each with whether it only extends.
    fn times_of(row: &Report) -> Vec<(i64, bool)> {
        row.times()
            .map(|time| (time / MINUTE, row.only_extends(time)))
            .collect()
    }

    #[test]
    fn a_row_extended_to_the_end_of_a_period_only_extends_there() {
        let mut row = row(E1, 0, 20, false);
        row.add(32 * MINUTE, true);
        assert_eq!(
            times_of(&row),
            [(0, false), (15, false), (20, false), (32, true)],
            "none at 30, at which nothing was applied"
        );
        // The endpoint is back: the row stands for a report at 30 like for others.
        let missed: Vec<i64> = row.missed(60 * MINUTE).map(|at| at / MINUTE).collect();
        assert_eq!(missed, [30, 45]);
        row.add(30 * MINUTE, false);
        assert_eq!(
            (row.last, row.extends_after),
            (32 * MINUTE, Some(30 * MINUTE))
        );
        row.add(45 * MINUTE, false);
        assert_eq!((row.last, row.extends_after), (45 * MINUTE, None));
    }

    #[test]
    fn the_end_of_a_period_only_extends_also_once_it_is_confirmed_alone() {
        let mut whole = row(E1, 0, 20, false);
        whole.add(32 * MINUTE, true);
        let parts = whole.confirmed_within(25 * MINUTE, 90 * MINUTE).unwrap();
        let times: Vec<_> = parts.iter().map(times_of).collect();
        assert_eq!(
            times,
            [vec![(0, false), (15, false), (20, false)], vec![(32, true)]]
        );
        assert_eq!((parts[0].confirmed, parts[1].confirmed), (false, true));
        // Continued, it is a report like others.
        let missed: Vec<i64> = parts[1].missed(60 * MINUTE).map(|at| at / MINUTE).collect();
        assert_eq!(missed, [32]);
    }

    #[test]
    fn confirming_some_reports_of_a_row_splits_it() {
        let whole = Report {
            end: Some(RowEnd::LeftOut),
            ..row(E1, 0, 70, false)
        };
        let parts = |from: i64, to: i64| {
            whole
                .confirmed_within(from * MINUTE, to * MINUTE)
                .map(|parts| {
                    parts
                        .iter()
                        .map(|p| (p.first / MINUTE, p.last / MINUTE, p.confirmed, p.end))
                        .collect::<Vec<_>>()
                })
        };
        let end = whole.end;
        assert_eq!(
            parts(16, 45),
            Some(vec![
                (0, 15, false, None),
                (30, 45, true, None),
                (60, 70, false, end)
            ])
        );
        assert_eq!(
            parts(61, 90),
            Some(vec![(0, 60, false, None), (70, 70, true, end)])
        );
        assert_eq!(parts(-5, 70), Some(vec![(0, 70, true, end)]));
        // None in between two reports, before, after, or of a confirmed row.
        assert_eq!(parts(16, 29), None);
        assert_eq!(parts(-9, -1), None);
        assert_eq!(parts(71, 99), None);
        assert_eq!(row(E1, 0, 70, true).confirmed_within(0, 70 * MINUTE), None);
    }

    #[test]
    fn a_device_reports_an_address_for_an_hour() {
        let found = reports(
            &[row(E1, 0, 30, true), row(E1, 45, 50, false)],
            &[(E1, on(A))],
        );
        let at = |minute: i64| found.reporting_at(minute * MINUTE);
        assert_eq!(at(-1), Reporting::new());
        assert_eq!(at(0), Reporting::from([(A, true)]));
        assert_eq!(at(44), Reporting::from([(A, true)]));
        assert_eq!(at(45), Reporting::from([(A, false)]));
        assert_eq!(at(110), Reporting::from([(A, false)]));
        assert_eq!(
            found.reporting_at(110 * MINUTE + 1),
            Reporting::new(),
            "after the hour"
        );
    }

    #[test]
    fn a_device_with_several_endpoints_counts_once_by_its_latest_report() {
        let rows = [row(E1, 0, 20, true), row(E2, 10, 40, false)];
        let one = reports(&rows, &[(E1, on(A)), (E2, on(A))]);
        assert_eq!(one.reporting_at(15 * MINUTE), Reporting::from([(A, true)]));
        assert_eq!(one.reporting_at(30 * MINUTE), Reporting::from([(A, false)]));
        assert!(one.is_reported_by_another(A, E1, 30 * MINUTE));
        assert!(!one.is_reported_by_another(A, E1, 5 * MINUTE));
        let two = reports(&rows, &[(E1, on(A)), (E2, on(B))]);
        assert_eq!(
            two.reporting_at(30 * MINUTE),
            Reporting::from([(A, true), (B, false)])
        );
        assert!(!two.is_reported_by_another(A, E1, 30 * MINUTE));
    }

    #[test]
    fn a_confirmed_row_is_of_each_device_the_endpoint_was_on() {
        let moved = IdentifierRow {
            earlier_owners: vec![super::super::device::EarlierOwner {
                device: A,
                left: 30 * MINUTE,
            }],
            ..on(B)
        };
        let found = reports(&[row(E1, 0, 60, true)], &[(E1, moved)]);
        assert_eq!(
            found.confirmed_spans(),
            [(A, 0, 30 * MINUTE - 1), (B, 30 * MINUTE, 60 * MINUTE)]
        );
    }

    #[test]
    fn reports_cover_a_time_without_a_gap_over_an_hour() {
        let covers = |spans: &[(i64, i64)], start: i64, end: i64, now: i64| {
            let spans = spans.iter().map(|(a, b)| (a * MINUTE, b * MINUTE));
            cover(
                spans.collect(),
                (start * MINUTE, end * MINUTE),
                now * MINUTE,
            )
        };
        let far = 10_000;
        assert!(covers(&[(0, 120)], 0, 120, far));
        assert!(!covers(&[(1, 120)], 0, 120, far));
        assert!(!covers(&[(0, 119)], 0, 120, far));
        assert!(covers(&[(100, 200), (0, 40)], 0, 200, far));
        assert!(!covers(&[(101, 200), (0, 40)], 0, 200, far));
        // The start can lie in a gap, and what came before a longer one not.
        assert!(covers(&[(0, 40), (100, 200)], 70, 200, far));
        assert!(!covers(&[(0, 40), (101, 200)], 70, 200, far));
        assert!(covers(&[(0, 40), (150, 300)], 150, 300, far));
        // A longer gap after the end does not count.
        assert!(covers(&[(0, 120), (500, 600)], 0, 120, far));
        assert!(!covers(&[], 0, 1, far));
        // Close to now.
        assert!(covers(&[(0, 100)], 0, 161, 160));
        assert!(!covers(&[(0, 100)], 0, 160, 160));
        assert!(!covers(&[(0, 100)], 0, 162, 161));
        // A time the reports do not reach.
        assert!(!covers(&[(0, 100)], 101, 221, 160));
    }
}
