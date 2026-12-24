//! The logon sessions of endpoints: who was logged on to a host, from when to
//! when.
//!
//! - `dai logon sessions`, by (customer, endpoint, start, hash of the session
//!   number): each session ([`SessionRow`]);
//! - `dai account sessions`, by (customer, account, start, endpoint, hash of the
//!   session number): an empty row for each session, which finds those of an
//!   account. If the second start of a session names another account, that has a
//!   row for the session too, so that a merge or the expiry of it finds it.
//!
//! A session belongs to its endpoint, so no change of a device touches it. A
//! `start` that names an account makes it (see `host_logon`), and
//! [`EndpointSessions`] decides when it ends, by the rules
//! [`Store::apply_dai_host_observations`](crate::Store::apply_dai_host_observations)
//! describes. They are not applied step by step: whenever something becomes
//! known of an endpoint, its sessions that can be concerned are read, and
//! `timeline` decides all their ends anew from what is known by then. The result
//! therefore does not depend on the order in which it became known.
//!
//! What is known is the starts of the sessions, the `end`s that wait or close a
//! session, the last boot of a Windows endpoint, and the end each session has,
//! which keeps the effect of what is known no longer. An `end` that closes no
//! session is a waiting observation (see `host`); the row of a session names
//! those that close it, with the number each has, so that they can wait again.
//! That a session is expired is not stored, but told by [`SessionRow::end_at`].
//!
//! Which two starts are one logon is decided anew too, when a start arrives that
//! can be one with others. That can change the second start of a session, make a
//! session of its own of one, or make one session of two. The row of a session
//! therefore holds all that its second start told, and the device it was counted
//! on, so that the counts follow ([`Recount`]).
//!
//! # Which sessions are read
//!
//! Those that started within [`SESSION_AGE`] before or after a record: an
//! earlier one is expired by then, and a later start ends nothing within its 30
//! days. A session of two starts counts from the later one and has the other in
//! its key, at most a minute before, so the range is a minute longer on both
//! sides.
//!
//! # Concurrency
//!
//! The scans here are not tracked. Whoever changes the sessions or the `end`s of
//! an endpoint reads its row in `dai endpoints` for update before it reads them,
//! and writes it ([`Dai::touch_endpoint`]), so two of them conflict. They also
//! read the customer's guard for update, and the application of a `start` writes
//! the row of its account, so either conflicts with a merge of accounts or is
//! seen by it. Retention deletes only sessions that are older than any record;
//! one deleted meanwhile is not written again.

use std::{collections::BTreeSet, net::IpAddr};

use anyhow::Result;
use review_protocol::types::{
    DaiHostLogonPhase, DaiHostLogonWay, DaiHostObservationBody, DaiHostOsFamily, DaiHostSession,
    DaiHostTable, DaiHostTableId, DaiObservationKind,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Dai, DaiEndpointReportTimes, KeyReader, KeyWriter, ROWS_PER_TRANSACTION, Txn,
    account::account_key,
    cursor::DAY,
    endpoint_link::TableStamp,
    host::{ObservationId, ObservationRow, State},
    observation::IdHash,
    retention::HistoryStarts,
};

mod timeline;

pub(super) use timeline::Recount;
use timeline::{End, EndState, Timeline};

/// One minute, in nanoseconds.
const MINUTE: i64 = 60 * 1_000_000_000;
/// The time after its start a session ends by at the latest: 30 days.
pub(super) const SESSION_AGE: i64 = 30 * DAY;
/// How far from a record a session it concerns can have started.
pub(super) const READ_AGE: i64 = SESSION_AGE + MINUTE;
/// How long after its start a session whose logoff is not known counts as open to
/// a resolve: 10 hours.
const PRESENT_AGE: i64 = 10 * 60 * MINUTE;
/// How long an `end` that closes no session waits: 24 hours.
const WAITING_AGE: i64 = DAY;

/// What a logon session ended by.
///
/// The variants are in the order in which they apply at the same time. They are
/// stored by position: a reason is added at the end only.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub enum DaiLogonEndReason {
    /// The endpoint recorded the logoff.
    Logoff,
    /// The endpoint was rebooted; the end is an estimate.
    Reboot,
    /// Another session with the same number started; the end is an estimate.
    Reused,
    /// Nothing ended it within 30 days; the end is an estimate.
    Expired,
}

impl DaiLogonEndReason {
    /// Returns whether the end is an estimate, as every one but a logoff is.
    #[must_use]
    pub fn is_estimate(self) -> bool {
        self != Self::Logoff
    }
}

// ---- Rows ----

/// The other start of a logon that made two sessions.
///
/// It holds what a session of its own would: a start that arrives later can make
/// it one, when its observation may be deleted already. Its `linked_session` is
/// the number of the session it is in.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct SecondStart {
    pub(super) number: DaiHostSession,
    pub(super) start: i64,
    pub(super) account: Uuid,
    pub(super) way: DaiHostLogonWay,
    pub(super) remote_ip: Option<IpAddr>,
    pub(super) remote_subject: Option<String>,
}

/// An `end` that closes a session, as the row of the session names it.
///
/// It holds the number as well: of a session with two an `end` has one, and the
/// observation can be deleted before the `end` is displaced.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct Closer {
    number: DaiHostSession,
    slot_start: i64,
    hash: IdHash,
    send_id: u64,
}

/// The end of a session.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct EndRow {
    pub(super) time: i64,
    pub(super) reason: DaiLogonEndReason,
    /// The `end`s of this time that close the session, for a logoff only.
    closers: Vec<Closer>,
}

/// The stored value of a `dai logon sessions` row.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct SessionRow {
    pub(super) account: Uuid,
    pub(super) system: DaiHostOsFamily,
    pub(super) way: DaiHostLogonWay,
    pub(super) number: DaiHostSession,
    /// The `linked_session` its `start` gave.
    pub(super) linked: Option<DaiHostSession>,
    /// The other start of the logon, once it joined the session.
    pub(super) second: Option<SecondStart>,
    pub(super) remote_ip: Option<IpAddr>,
    /// The subject of the remote IP when the `start` was applied.
    pub(super) remote_subject: Option<String>,
    /// The device its logon was counted on; `None` if the endpoint had none.
    pub(super) counted_on: Option<Uuid>,
    /// The end, unless none is known; see [`end_at`](Self::end_at).
    pub(super) end: Option<EndRow>,
}

impl SessionRow {
    /// Returns the time the rules for the end count from: the later start of the
    /// session, whose key has `start`.
    fn later_start(&self, start: i64) -> i64 {
        let second = self.second.as_ref();
        second.map_or(start, |second| second.start.max(start))
    }

    /// Returns the accounts the session names: its own, and that of its second
    /// start, which is the same but for records that contradict each other.
    pub(super) fn accounts(&self) -> BTreeSet<Uuid> {
        let second = self.second.as_ref().map(|second| second.account);
        [self.account].into_iter().chain(second).collect()
    }

    /// Returns the end at `now` of the session, whose key has `start`, or `None`
    /// if it is open.
    pub(super) fn end_at(&self, start: i64, now: i64) -> Option<(i64, DaiLogonEndReason)> {
        if let Some(end) = &self.end {
            return Some((end.time, end.reason));
        }
        let expiry = self.later_start(start).saturating_add(SESSION_AGE);
        (expiry <= now).then_some((expiry, DaiLogonEndReason::Expired))
    }

    /// Returns until when, itself excluded, a resolve takes the account of the
    /// session, whose key has `start`, for logged on: its logoff, or 10 hours after
    /// its start, or its estimated end if that is earlier.
    ///
    /// A missed logoff would otherwise name somebody who left days ago. An
    /// estimated end that becomes known only shortens the time.
    pub(super) fn present_until(&self, start: i64) -> i64 {
        let limit = start.saturating_add(PRESENT_AGE);
        match &self.end {
            Some(end) if end.reason.is_estimate() => end.time.min(limit),
            Some(end) => end.time,
            None => limit,
        }
    }
}

/// Returns the number of the session `body` tells the start or the end of, with
/// the time of that, if it is of `phase` and has both.
///
/// A number of another operating system than the record is of is none.
pub(super) fn session_record(
    body: &DaiHostObservationBody,
    of_phase: DaiHostLogonPhase,
) -> Option<(DaiHostSession, i64)> {
    let DaiHostObservationBody::Logon {
        os,
        phase,
        session: Some(number),
        time: Some(time),
        ..
    } = body
    else {
        return None;
    };
    (*phase == of_phase && system_of(*number) == *os).then_some((*number, *time))
}

fn system_of(number: DaiHostSession) -> DaiHostOsFamily {
    match number {
        DaiHostSession::Windows { .. } => DaiHostOsFamily::Windows,
        DaiHostSession::Linux { .. } => DaiHostOsFamily::Linux,
    }
}

impl EndRow {
    /// Returns the end at `time` by `reason`, which the `end`s `closers` told, if
    /// it is a logoff.
    fn new(time: i64, reason: DaiLogonEndReason, mut closers: Vec<Closer>) -> Self {
        closers.sort_unstable_by_key(|closer| (closer.slot_start, closer.hash, closer.send_id));
        Self {
            time,
            reason,
            closers,
        }
    }
}

// ---- Keys ----

/// Returns the prefix of the keys of the sessions of `endpoint` that started at
/// `start`, and the first key of those that started then or later.
pub(super) fn session_start_key(customer: u32, endpoint: Uuid, start: i64) -> KeyWriter {
    KeyWriter::default().u32(customer).uuid(endpoint).i64(start)
}

pub(super) fn session_key(customer: u32, endpoint: Uuid, start: i64, hash: &IdHash) -> Vec<u8> {
    session_start_key(customer, endpoint, start)
        .hash(hash)
        .finish()
}

/// Decodes a `dai logon sessions` key into its customer, endpoint, start and
/// hash.
pub(super) fn decode_session_key(key: &[u8]) -> Result<(u32, Uuid, i64, IdHash)> {
    let mut reader = KeyReader::new(key);
    let customer = reader.u32()?;
    let endpoint = reader.uuid()?;
    let start = reader.i64()?;
    let hash = reader.hash()?;
    reader.finish()?;
    Ok((customer, endpoint, start, hash))
}

fn account_session_key(
    customer: u32,
    account: Uuid,
    start: i64,
    endpoint: Uuid,
    hash: &IdHash,
) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .uuid(account)
        .i64(start)
        .uuid(endpoint)
        .hash(hash)
        .finish()
}

/// Decodes a `dai account sessions` key into its start, endpoint and hash.
pub(super) fn decode_account_session_key(key: &[u8]) -> Result<(i64, Uuid, IdHash)> {
    let mut reader = KeyReader::new(key);
    reader.u32()?;
    reader.uuid()?;
    let start = reader.i64()?;
    let endpoint = reader.uuid()?;
    let hash = reader.hash()?;
    reader.finish()?;
    Ok((start, endpoint, hash))
}

/// Returns the ranges of start times, both ends included, in which the sessions
/// that records of `times` can concern started, none overlapping another.
fn ranges_around(mut times: Vec<i64>) -> Vec<(i64, i64)> {
    times.sort_unstable();
    let mut ranges: Vec<(i64, i64)> = Vec::new();
    for time in times {
        let (from, to) = (time.saturating_sub(READ_AGE), time.saturating_add(READ_AGE));
        match ranges.last_mut() {
            Some((_, last)) if from <= *last => *last = to,
            _ => ranges.push((from, to)),
        }
    }
    ranges
}

// ---- The sessions of an endpoint ----

/// The sessions of an endpoint that what is being applied can concern, read
/// once, with the `end`s that count.
pub(super) struct EndpointSessions<'a> {
    dai: &'a Dai<'a>,
    txn: &'a Txn<'a>,
    customer: u32,
    endpoint: Uuid,
    now: i64,
    timeline: Timeline,
    /// The observations that waited for too long.
    dropped: Vec<(ObservationId, ObservationRow)>,
}

impl<'a> EndpointSessions<'a> {
    /// Reads, at `now`, the sessions of `endpoint` that records of `times` can
    /// concern, and the `end`s that wait there. `last_boot` is that of the usable
    /// os table of a Windows endpoint.
    ///
    /// The caller has read the row of the endpoint in `dai endpoints` for update
    /// within `txn`.
    pub(super) fn around(
        dai: &'a Dai<'a>,
        txn: &'a Txn<'a>,
        (customer, endpoint): (u32, Uuid),
        times: Vec<i64>,
        last_boot: Option<i64>,
        now: i64,
    ) -> Result<Self> {
        Self::read(
            dai,
            txn,
            (customer, endpoint),
            ranges_around(times),
            last_boot,
            now,
        )
    }

    fn read(
        dai: &'a Dai<'a>,
        txn: &'a Txn<'a>,
        (customer, endpoint): (u32, Uuid),
        read: Vec<(i64, i64)>,
        last_boot: Option<i64>,
        now: i64,
    ) -> Result<Self> {
        let mut timeline = Timeline {
            last_boot,
            ..Timeline::default()
        };
        for &(from, to) in &read {
            let from = session_start_key(customer, endpoint, from).finish();
            let to = session_start_key(customer, endpoint, to.saturating_add(1)).finish();
            for (key, value) in Dai::scan_range(&dai.logon_sessions, txn, &from, &to)? {
                let (_, _, start, hash) = decode_session_key(&key)?;
                let row = super::super::deserialize(&value)?;
                timeline.add_stored((customer, endpoint), (start, hash), row);
            }
        }
        timeline.read = read;
        let mut dropped = Vec::new();
        for (id, row) in dai.waiting_logon_observations(txn, customer, endpoint)? {
            if !row.is_waiting_at(now) {
                dropped.push((id, row));
            } else if let Some((number, time)) = session_record(&row.body, DaiHostLogonPhase::End) {
                timeline.ends.push(End {
                    id,
                    number,
                    time,
                    state: EndState::Waiting(row),
                });
            }
        }
        Ok(Self {
            dai,
            txn,
            customer,
            endpoint,
            now,
            timeline,
            dropped,
        })
    }

    /// Returns whether a session has the start of `number` at `time`.
    pub(super) fn has_start(&self, number: DaiHostSession, time: i64) -> bool {
        self.timeline.has_start(number, time)
    }

    /// Adds the start at `time` that no session has, given as `row`, the session
    /// it would make alone, with the current device of the endpoint in
    /// `counted_on`. It makes one, or joins another as its second start.
    ///
    /// Returns what the caller has to change in the counts.
    pub(super) fn add_start(&mut self, time: i64, row: SessionRow) -> Result<Recount> {
        self.timeline.add_start(time, row)
    }

    /// Adds the unapplied observation `id`, stored as `row`, which tells the end
    /// of the session `number` at `time`.
    pub(super) fn add_end(
        &mut self,
        id: ObservationId,
        row: ObservationRow,
        (number, time): (DaiHostSession, i64),
    ) {
        self.timeline.ends.push(End {
            id,
            number,
            time,
            state: EndState::Unapplied(row),
        });
    }

    /// Decides the ends and writes what changed: the sessions, and the states of
    /// the `end`s. Returns whether anything did.
    pub(super) fn finish(mut self) -> Result<bool> {
        let closing = self.timeline.settle();
        let (dai, txn) = (self.dai, self.txn);
        let mut changed = !self.dropped.is_empty() || !self.timeline.removed.is_empty();
        let index = |account, start, hash| {
            account_session_key(self.customer, account, start, self.endpoint, hash)
        };
        // First: the start of a removed session can be in the key of a new one.
        for (start, hash, row) in &self.timeline.removed {
            let key = session_key(self.customer, self.endpoint, *start, hash);
            Dai::delete_row(txn, &dai.logon_sessions, &key)?;
            for account in row.accounts() {
                Dai::delete_row(txn, &dai.account_sessions, &index(account, *start, hash))?;
            }
        }
        for session in &self.timeline.sessions {
            if session.stored.as_ref() == Some(&session.row) {
                continue;
            }
            changed = true;
            let (start, hash) = (session.start, &session.hash);
            let key = session_key(self.customer, self.endpoint, start, hash);
            let stored: Option<SessionRow> = Dai::get_row(txn, &dai.logon_sessions, &key)?;
            if session.stored.is_some() && stored.is_none() {
                // Retention deleted it since.
                continue;
            }
            let before = session.stored.as_ref().map(SessionRow::accounts);
            let before = before.unwrap_or_default();
            let after = session.row.accounts();
            for &account in before.difference(&after) {
                Dai::delete_row(txn, &dai.account_sessions, &index(account, start, hash))?;
            }
            for &account in after.difference(&before) {
                Dai::put_row(
                    txn,
                    &dai.account_sessions,
                    &index(account, start, hash),
                    &(),
                )?;
            }
            Dai::put_row(txn, &dai.logon_sessions, &key, &session.row)?;
        }
        for (end, closes) in self.timeline.ends.into_iter().zip(closing) {
            match (end.state, closes) {
                (EndState::Unapplied(row), true) => {
                    dai.mark_host_observation(txn, &end.id, State::Unapplied, row)?;
                }
                (EndState::Waiting(row), true) => {
                    dai.mark_host_observation(txn, &end.id, State::Waiting, row)?;
                }
                (EndState::Unapplied(_) | EndState::Closing(_), false) => {
                    dai.wait_host_observation(txn, &end.id, self.now)?;
                }
                (EndState::Waiting(_), false) | (EndState::Closing(_), true) => continue,
            }
            changed = true;
        }
        for (id, row) in self.dropped {
            dai.mark_host_observation(txn, &id, State::Waiting, row)?;
        }
        Ok(changed)
    }
}

impl Closer {
    /// Returns the observation of `endpoint` that it names.
    fn observation(&self, customer: u32, endpoint: Uuid) -> ObservationId {
        ObservationId {
            customer,
            kind: match system_of(self.number) {
                DaiHostOsFamily::Windows => DaiObservationKind::WindowsLogon,
                DaiHostOsFamily::Linux => DaiObservationKind::LinuxLogon,
            },
            slot_start: self.slot_start,
            endpoint,
            hash: self.hash,
            send_id: self.send_id,
        }
    }
}

impl ObservationRow {
    /// Returns whether the observation is a logon `end` that waits and still counts
    /// at `now`. A record of the log of a domain controller that waits does so
    /// without a limit of its own.
    pub(super) fn is_waiting_at(&self, now: i64) -> bool {
        matches!(self.body, DaiHostObservationBody::Logon { .. })
            && self
                .waiting_since
                .is_some_and(|since| now <= since.saturating_add(WAITING_AGE))
    }
}

// ---- Reboots ----

/// An os table whose last boot the sessions of its endpoint went by.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct RebootSeen {
    table: TableStamp,
    /// The last boot of the table; `None` if it has none or was not usable.
    last_boot: Option<i64>,
}

impl Dai<'_> {
    /// Ends, within `txn` at `now`, the sessions of each of `endpoints` from
    /// before the last boot of its usable os table, and returns the tables to be
    /// recorded in `times` once `txn` is committed, and whether it wrote
    /// anything.
    ///
    /// A table that `times` holds is skipped. Every session that was applied
    /// since went by it already, as it did if only its confirmation is new and it
    /// was usable all the time.
    pub(super) fn end_sessions_by_reboot(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoints: &[Uuid],
        times: &DaiEndpointReportTimes,
        now: i64,
    ) -> Result<(Vec<(Uuid, RebootSeen)>, bool)> {
        let mut followed = Vec::new();
        let mut changed = false;
        for &endpoint in endpoints {
            let id = DaiHostTableId {
                endpoint,
                table: DaiHostTable::Os,
            };
            let Some(head) = self.host_table_head_in(txn, customer, id)? else {
                continue;
            };
            let table = TableStamp::from(&head);
            let seen = times.reboot_seen(customer, endpoint);
            if seen.is_some_and(|seen| seen.table == table) {
                continue;
            }
            let row = self.endpoint_in(txn, customer, endpoint)?;
            let last_boot = if row.is_usable(head.confirmed_at, now) {
                self.host_last_boot(txn, customer, endpoint)?
            } else {
                None
            };
            let is_new = seen.is_none_or(|seen| {
                seen.last_boot != last_boot || !row.is_usable(seen.table.confirmed_at, now)
            });
            if let Some(boot) = last_boot
                && is_new
            {
                let read = vec![(boot.saturating_sub(READ_AGE), boot)];
                let at = (customer, endpoint);
                if EndpointSessions::read(self, txn, at, read, last_boot, now)?.finish()? {
                    self.touch_endpoint(txn, customer, endpoint)?;
                    changed = true;
                }
            }
            followed.push((endpoint, RebootSeen { table, last_boot }));
        }
        Ok((followed, changed))
    }

    // ---- Accounts ----

    /// Returns the sessions of `account` that started in `[from, to]`, each with
    /// its start, in the order of that, as `txn` sees them. One whose second start
    /// only names the account is none of it. The scan is not tracked.
    pub(super) fn sessions_of_account(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        account: Uuid,
        (from, to): (i64, i64),
    ) -> Result<Vec<(i64, SessionRow)>> {
        let key = |start| {
            let key = KeyWriter::default().u32(customer).uuid(account);
            key.i64(start).finish()
        };
        let (from, to) = (key(from), key(to.saturating_add(1)));
        let mut sessions = Vec::new();
        for (index, _) in Self::scan_range(&self.account_sessions, txn, &from, &to)? {
            let (start, endpoint, hash) = decode_account_session_key(&index)?;
            let key = session_key(customer, endpoint, start, &hash);
            // Retention can delete one between the two reads.
            let row: Option<SessionRow> = Self::value_in(txn, &self.logon_sessions, &key)?;
            if let Some(row) = row.filter(|row| row.account == account) {
                sessions.push((start, row));
            }
        }
        Ok(sessions)
    }

    /// Moves, within `txn`, the sessions of `account` to the account `survivor`
    /// it is merged into.
    ///
    /// The caller has read the row of `account` for update.
    pub(super) fn repoint_account_sessions(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        account: Uuid,
        survivor: Uuid,
    ) -> Result<()> {
        for (index, _) in Self::scan(&self.account_sessions, txn, &account_key(customer, account))?
        {
            let (start, endpoint, hash) = decode_account_session_key(&index)?;
            let key = session_key(customer, endpoint, start, &hash);
            let Some(mut row) = Self::get_row::<SessionRow>(txn, &self.logon_sessions, &key)?
            else {
                // Retention deleted it since the scan, with its index row.
                continue;
            };
            let second = row.second.as_mut().map(|second| &mut second.account);
            for named in [&mut row.account].into_iter().chain(second) {
                if *named == account {
                    *named = survivor;
                }
            }
            Self::put_row(txn, &self.logon_sessions, &key, &row)?;
            Self::delete_row(txn, &self.account_sessions, &index)?;
            let index = account_session_key(customer, survivor, start, endpoint, &hash);
            Self::put_row(txn, &self.account_sessions, &index, &())?;
        }
        Ok(())
    }

    // ---- Retention ----

    /// Deletes the sessions that started before their customer's history in
    /// `starts`, in both tables.
    pub(super) fn expire_logon_sessions(&self, starts: &HistoryStarts) -> Result<()> {
        let keys: Vec<Box<[u8]>> = self
            .scan_rows(&self.logon_sessions, &[], |key, _| {
                let (customer, _, start, _) = decode_session_key(key)?;
                Ok(start < starts.of(customer))
            })?
            .into_iter()
            .map(|(key, _)| key)
            .collect();
        for chunk in keys.chunks(ROWS_PER_TRANSACTION) {
            self.write(|txn| {
                for key in chunk {
                    // For the accounts, which a merge may have changed since.
                    let Some(row) = Self::get_row::<SessionRow>(txn, &self.logon_sessions, key)?
                    else {
                        continue;
                    };
                    let (customer, endpoint, start, hash) = decode_session_key(key)?;
                    Self::delete_row(txn, &self.logon_sessions, key)?;
                    for account in row.accounts() {
                        let index = account_session_key(customer, account, start, endpoint, &hash);
                        Self::delete_row(txn, &self.account_sessions, &index)?;
                    }
                }
                Ok(())
            })?;
        }
        Ok(())
    }
}
