//! Reads of the logon sessions of endpoints and of the network logons to a
//! device.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, HashMap, hash_map::Entry},
    net::IpAddr,
};

use anyhow::{Context, Result};
use review_protocol::types::{DaiHostLogonWay, DaiHostOsFamily};
use rocksdb::{Direction, IteratorMode, ReadOptions};
use uuid::Uuid;

use super::{
    Dai, DaiPage, DaiPageRequest, DaiRead, DaiTimeRange, KeyWriter, Snapshot,
    account::{LogonKey, LogonProtocol, LogonRow, account_key, decode_logon_key},
    account_read::{DAI_ACCOUNT_LOGON_DAYS, DAI_ACCOUNT_LOGON_MAX_ROWS, DaiLogon, DaiLogonKey},
    administrator::AdministratorReads,
    cursor::date_of,
    customer_key,
    device::{DeviceRow, device_key},
    device_read::page,
    host::{after_prefix, within},
    logon_session::{
        DaiLogonEndReason, READ_AGE, SessionRow, decode_account_session_key, decode_session_key,
        session_key, session_start_key,
    },
    observation::IdHash,
};

/// The maximum number of logon sessions per page.
pub const DAI_LOGON_SESSION_MAX_ROWS: usize = 100;
/// What the subject of a device starts with, before its id.
const DEVICE_SUBJECT: &str = "dev:";

/// What identifies a logon session: a cursor, ordered by start descending, then
/// endpoint and session ascending.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct DaiLogonSessionKey {
    /// When the session started, in nanoseconds since the UNIX epoch.
    pub start: i64,
    /// The endpoint it is a session of.
    pub endpoint: Uuid,
    /// The hash of its session number, which tells it from others that started
    /// there at the same time.
    pub session: [u8; 16],
}

impl DaiLogonSessionKey {
    fn sort_key(&self) -> (Reverse<i64>, Uuid, [u8; 16]) {
        (Reverse(self.start), self.endpoint, self.session)
    }
}

impl Ord for DaiLogonSessionKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.sort_key().cmp(&other.sort_key())
    }
}

impl PartialOrd for DaiLogonSessionKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// The session of an account at the console of an endpoint or from remote.
/// Times are in nanoseconds since the UNIX epoch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiLogonSession {
    /// The start and the endpoint, and the cursor of the session.
    pub key: DaiLogonSessionKey,
    /// The device the endpoint is on now; `None` if it has none.
    pub device: Option<Uuid>,
    /// The account.
    pub account: Uuid,
    /// The operating system of the endpoint.
    pub system: DaiHostOsFamily,
    /// How the account logged on: at the console, through a remote desktop or
    /// over SSH.
    pub way: DaiHostLogonWay,
    /// The address it logged on from; `None` if the record has none.
    pub remote_ip: Option<IpAddr>,
    /// The subject of `remote_ip` when the logon was applied, the current device
    /// for one merged away since; `None` without a `remote_ip`.
    pub remote_subject: Option<String>,
    /// When it ended; `None` while it is open.
    pub end: Option<i64>,
    /// What it ended by; `None` while it is open.
    pub end_reason: Option<DaiLogonEndReason>,
    /// Whether the account is an administrator of the host by the user and group tables
    /// that the endpoint has now, not by those of the time of the session; `None` if it
    /// is not found there and the usable group table is missing or partial, or does not
    /// tell the members of a group whose members are administrators.
    pub is_administrator: Option<bool>,
}

/// A cursor of the network logons of a device, ordered as those of an account
/// and then by account ascending.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct DaiDeviceLogonKey {
    /// The date, source, target and protocol of the logon.
    pub logon: DaiLogonKey,
    /// The account.
    pub account: Uuid,
}

/// The daily network logons of an account on a device.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiDeviceLogon {
    /// The account.
    pub account: Uuid,
    /// The counts and times, as [`Store::dai_account_logons`] gives them. The
    /// target is the device the endpoint was on when the logons were applied,
    /// which may have been merged into the requested one since.
    ///
    /// [`Store::dai_account_logons`]: crate::Store::dai_account_logons
    pub logon: DaiLogon,
}

#[cfg(test)]
thread_local! {
    static PRESENT_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Returns how often the sessions of an endpoint were read for a resolve since the
/// last call.
#[cfg(test)]
pub(super) fn take_present_reads() -> usize {
    PRESENT_READS.with(std::cell::Cell::take)
}

/// A session with the device-independent part of what a read returns of it.
type KeyedSession = (DaiLogonSessionKey, SessionRow);

impl Dai<'_> {
    /// Returns the sessions of the endpoints now on the device `device` names,
    /// as [`Store::dai_device_sessions`](crate::Store::dai_device_sessions)
    /// describes.
    pub(crate) fn device_sessions(
        &self,
        customer: u32,
        device: Uuid,
        range: DaiTimeRange,
        request: &DaiPageRequest<DaiLogonSessionKey>,
        now: i64,
    ) -> Result<Option<DaiPage<DaiLogonSession>>> {
        let snapshot = self.db.snapshot();
        let Some(current) = self.current_device_in(&snapshot, customer, device)? else {
            return Ok(None);
        };
        let key = device_key(customer, current);
        let Some(row) = Self::value_in::<DeviceRow>(&snapshot, &self.devices, &key)? else {
            return Ok(None);
        };
        let mut sessions = Vec::new();
        for endpoint in row.endpoints()? {
            let bounds = start_bounds(range, now);
            for (start, session, row) in
                self.sessions_started(&snapshot, customer, endpoint, bounds)?
            {
                push_overlapping(&mut sessions, (start, endpoint, session), row, range, now);
            }
        }
        self.session_page(&snapshot, customer, sessions, request, now)
            .map(Some)
    }

    /// Returns the sessions of `endpoint` that started in `[from, past)`, each as its
    /// start, the hash of its session number and its row, in the order of start.
    fn sessions_started(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        endpoint: Uuid,
        (from, past): (i64, i64),
    ) -> Result<Vec<(i64, IdHash, SessionRow)>> {
        let key = |start| session_start_key(customer, endpoint, start).finish();
        Self::rows_between(snapshot, &self.logon_sessions, (&key(from), &key(past)))?
            .into_iter()
            .map(|(key, value)| {
                let (_, _, start, session) = decode_session_key(&key)?;
                Ok((start, session, super::super::deserialize(&value)?))
            })
            .collect()
    }

    /// Returns the accounts that the sessions of `endpoint` tell were logged on at a
    /// time of `[from, to]`, as stored, each with the start of the latest such
    /// session; see [`SessionRow::present_until`].
    pub(super) fn accounts_present(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        endpoint: Uuid,
        (from, to): (i64, i64),
    ) -> Result<BTreeMap<Uuid, i64>> {
        #[cfg(test)]
        PRESENT_READS.with(|reads| reads.set(reads.get() + 1));
        // One that ended by a logoff can have lasted for 30 days.
        let bounds = (from.saturating_sub(READ_AGE), to.saturating_add(1));
        let mut accounts = BTreeMap::new();
        for (start, _, row) in self.sessions_started(snapshot, customer, endpoint, bounds)? {
            if start.max(from) < row.present_until(start) {
                // They are in the order of start.
                accounts.insert(row.account, start);
            }
        }
        Ok(accounts)
    }

    /// Returns the sessions of the account `account` names, as
    /// [`Store::dai_account_sessions`](crate::Store::dai_account_sessions)
    /// describes.
    pub(crate) fn account_sessions(
        &self,
        customer: u32,
        account: Uuid,
        range: DaiTimeRange,
        request: &DaiPageRequest<DaiLogonSessionKey>,
        now: i64,
    ) -> Result<Option<DaiPage<DaiLogonSession>>> {
        let snapshot = self.db.snapshot();
        let Some(current) = self.current_account_in(&snapshot, customer, account)? else {
            return Ok(None);
        };
        let key = |start| {
            KeyWriter::default()
                .u32(customer)
                .uuid(current)
                .i64(start)
                .finish()
        };
        let bounds = start_bounds(range, now);
        let mut sessions = Vec::new();
        for (index, _) in Self::rows_between(
            &snapshot,
            &self.account_sessions,
            (&key(bounds.0), &key(bounds.1)),
        )? {
            let (start, endpoint, session) = decode_account_session_key(&index)?;
            let key = session_key(customer, endpoint, start, &session);
            let row: SessionRow = Self::value_in(&snapshot, &self.logon_sessions, &key)?
                .context("a DAI account session has no session")?;
            if row.account != current {
                // Only its second start names the account.
                continue;
            }
            push_overlapping(&mut sessions, (start, endpoint, session), row, range, now);
        }
        self.session_page(&snapshot, customer, sessions, request, now)
            .map(Some)
    }

    /// Returns the page of `sessions` that `request` selects, each with the
    /// current device of its endpoint and whether its account administers the host.
    fn session_page(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        mut sessions: Vec<KeyedSession>,
        request: &DaiPageRequest<DaiLogonSessionKey>,
        now: i64,
    ) -> Result<DaiPage<DaiLogonSession>> {
        sessions.sort_unstable_by_key(|(key, _)| *key);
        let sessions = sessions.into_iter().map(|(key, row)| (key, (key, row)));
        let request = DaiPageRequest {
            limit: request.limit.min(DAI_LOGON_SESSION_MAX_ROWS),
            ..request.clone()
        };
        let selected = page(sessions.collect(), &request);
        let mut devices: HashMap<Uuid, Option<Uuid>> = HashMap::new();
        let mut administrators = AdministratorReads::new(self, snapshot, customer, now);
        let mut rows = Vec::with_capacity(selected.rows.len());
        for (key, row) in selected.rows {
            let device = match devices.entry(key.endpoint) {
                Entry::Occupied(entry) => *entry.get(),
                Entry::Vacant(entry) => {
                    *entry.insert(self.endpoint_device_in(snapshot, customer, key.endpoint)?)
                }
            };
            let end = row.end_at(key.start, now);
            let remote_subject = row
                .remote_subject
                .map(|subject| self.current_subject(snapshot, customer, subject))
                .transpose()?;
            rows.push(DaiLogonSession {
                key,
                device,
                account: row.account,
                system: row.system,
                way: row.way,
                remote_ip: row.remote_ip,
                remote_subject,
                end: end.map(|(time, _)| time),
                end_reason: end.map(|(_, reason)| reason),
                is_administrator: administrators.is_administrator(key.endpoint, row.account)?,
            });
        }
        Ok(DaiPage {
            rows,
            has_more: selected.has_more,
            total: selected.total,
        })
    }

    /// Returns `subject`, with a device merged away replaced by the current one.
    fn current_subject(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        subject: String,
    ) -> Result<String> {
        Ok(match device_of(&subject) {
            Some(device) => {
                let current = self.current_or_same(snapshot, customer, device)?;
                format!("{DEVICE_SUBJECT}{current}")
            }
            None => subject,
        })
    }

    /// Returns the network logons of the device `device` names, as
    /// [`Store::dai_device_network_logons`](crate::Store::dai_device_network_logons)
    /// describes.
    pub(crate) fn device_network_logons(
        &self,
        customer: u32,
        device: Uuid,
        request: &DaiPageRequest<DaiDeviceLogonKey>,
        now: i64,
    ) -> Result<Option<DaiPage<DaiDeviceLogon>>> {
        let snapshot = self.db.snapshot();
        let Some(current) = self.current_device_in(&snapshot, customer, device)? else {
            return Ok(None);
        };
        let key = device_key(customer, current);
        if Self::value_in::<DeviceRow>(&snapshot, &self.devices, &key)?.is_none() {
            return Ok(None);
        }
        // Whether each device found as a target is the requested one now.
        let mut targets: HashMap<Uuid, bool> = HashMap::new();
        let mut rows = Vec::new();
        for (key, row) in self.recent_logons(&snapshot, customer, now)? {
            if key.protocol != LogonProtocol::WindowsNetwork.number() {
                continue;
            }
            let Some(target) = device_of(&key.target) else {
                continue;
            };
            let is_requested = match targets.entry(target) {
                Entry::Occupied(entry) => *entry.get(),
                Entry::Vacant(entry) => {
                    *entry.insert(self.current_or_same(&snapshot, customer, target)? == current)
                }
            };
            if !is_requested {
                continue;
            }
            let account = key.account;
            let logon = DaiLogon {
                key: DaiLogonKey {
                    date: key.date,
                    source: key.source,
                    target: key.target,
                    protocol: key.protocol,
                },
                success: row.success,
                failure: row.failure,
                unknown: row.unknown,
                first_seen: row.first_seen,
                last_seen: row.last_seen,
            };
            let key = DaiDeviceLogonKey {
                logon: logon.key.clone(),
                account,
            };
            rows.push((key, DaiDeviceLogon { account, logon }));
        }
        rows.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        let request = DaiPageRequest {
            limit: request.limit.min(DAI_ACCOUNT_LOGON_MAX_ROWS),
            ..request.clone()
        };
        Ok(Some(page(rows, &request)))
    }

    /// Returns the logon rows of the customer's accounts of the
    /// [`DAI_ACCOUNT_LOGON_DAYS`] UTC dates up to that of `now`, in key order.
    ///
    /// The rows of an account are in the order of their date, so it reads of each
    /// account those of the dates only and at most two others.
    fn recent_logons(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        now: i64,
    ) -> Result<Vec<(LogonKey, LogonRow)>> {
        let today = date_of(now)?;
        let oldest = today.saturating_sub(DAI_ACCOUNT_LOGON_DAYS - 1);
        let prefix = customer_key(customer);
        let mut logons = Vec::new();
        let mut from = Some(prefix.clone());
        while let Some(start) = from.take() {
            let mode = IteratorMode::From(&start, Direction::Forward);
            for entry in snapshot.iter_rows(&self.logons, within(&prefix), mode) {
                let (key, value) = entry.context("cannot read DAI logons")?;
                let (_, logon) = decode_logon_key(&key)?;
                let of_account = account_key(customer, logon.account);
                if logon.date < oldest {
                    let dated = KeyWriter::default().u32(customer).uuid(logon.account);
                    from = Some(dated.date(oldest).finish());
                    break;
                }
                if logon.date > today {
                    from = after_prefix(of_account);
                    break;
                }
                logons.push((logon, super::super::deserialize(&value)?));
            }
        }
        Ok(logons)
    }

    /// Returns the rows of `map` whose keys are in `[from, to)`, in key order.
    fn rows_between(
        snapshot: &Snapshot<'_>,
        map: &crate::Map<'_>,
        (from, to): (&[u8], &[u8]),
    ) -> Result<Vec<super::RawRow>> {
        if from >= to {
            return Ok(Vec::new());
        }
        let mut opts = ReadOptions::default();
        opts.set_iterate_range(from.to_vec()..to.to_vec());
        snapshot
            .iter_rows(map, opts, IteratorMode::Start)
            .map(|entry| entry.context("cannot read DAI logon sessions"))
            .collect()
    }
}

/// Returns the first start of a session that can overlap `range` as of `now`, and
/// the first one after those that do.
///
/// One that is open now can overlap a range after now.
fn start_bounds(range: DaiTimeRange, now: i64) -> (i64, i64) {
    (
        range.from.min(now).saturating_sub(READ_AGE),
        range.to.saturating_add(1),
    )
}

/// Adds the session `row` to `sessions` if it overlaps `range` as of `now`.
fn push_overlapping(
    sessions: &mut Vec<KeyedSession>,
    (start, endpoint, session): (i64, Uuid, IdHash),
    row: SessionRow,
    range: DaiTimeRange,
    now: i64,
) {
    let end = row.end_at(start, now).map_or(i64::MAX, |(end, _)| end);
    if range.overlaps(start, end) {
        let key = DaiLogonSessionKey {
            start,
            endpoint,
            session,
        };
        sessions.push((key, row));
    }
}

/// Returns the device `subject` names, if it names one.
pub(super) fn device_of(subject: &str) -> Option<Uuid> {
    Uuid::parse_str(subject.strip_prefix(DEVICE_SUBJECT)?).ok()
}
