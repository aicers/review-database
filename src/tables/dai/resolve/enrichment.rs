//! Optional account and address history reads for resolve.
use std::{
    cell::{Cell, RefCell},
    cmp::Reverse,
    collections::{
        BTreeMap,
        btree_map::Entry::{Occupied, Vacant},
    },
    net::IpAddr,
};

use anyhow::Result;
use uuid::Uuid;

use super::{DaiAccountEvidenceSource, DaiPastIp, DaiResolvedAccount, ResolveContext};
use crate::tables::dai::{
    Dai, KeyReader, Snapshot,
    account::{
        AccountEvidenceSource, AccountRow, account_evidence_range, account_key,
        decode_account_evidence_key,
    },
    device::{address_key, device_prefix},
    radius::RadiusAccountRow,
    shared_ip::SharedIpRow,
    view::in_effect_at,
};

const ACCOUNT_LOOKBACK: i64 = 10 * 60 * 60 * 1_000_000_000;
const PAST_LOOKBACK: i64 = 14 * 24 * 60 * 60 * 1_000_000_000;
const ACCOUNT_LIMIT: usize = 16;
const PAST_LIMIT: usize = 64;

/// An account of a list being collected.
struct Entry {
    row: DaiResolvedAccount,
    /// The start of its latest logon session that counts, if it has one. Those that
    /// have one come first.
    session: Option<i64>,
    /// The latest time of its other evidence.
    latest: Option<i64>,
}

type Entries = BTreeMap<Uuid, Entry>;
type Accounts = Vec<DaiResolvedAccount>;
/// The accounts logged on to an endpoint, each with the start of its latest session.
type Present = BTreeMap<Uuid, i64>;

/// What the account lists of one call are read through, each part of them once.
pub(super) struct AccountReads<'a> {
    snapshot: &'a Snapshot<'a>,
    customer: u32,
    /// The list of each address over each time range.
    by_address: RefCell<BTreeMap<(String, IpAddr, i64, i64), Accounts>>,
    /// The list of each endpoint asked about over each time range.
    by_endpoint: RefCell<BTreeMap<(Uuid, i64, i64), Accounts>>,
    /// The accounts logged on to each endpoint in each time range.
    present: RefCell<BTreeMap<(Uuid, i64, i64), Present>>,
}

impl<'a> AccountReads<'a> {
    pub(super) fn new(snapshot: &'a Snapshot<'a>, customer: u32) -> Self {
        Self {
            snapshot,
            customer,
            by_address: RefCell::default(),
            by_endpoint: RefCell::default(),
            present: RefCell::default(),
        }
    }
}

/// Returns the list of `entries`: those with a session first, by its start, then
/// the others by their latest evidence, newest first and of one time by id.
fn listed(entries: Entries) -> Accounts {
    let mut entries: Vec<_> = entries.into_values().collect();
    entries.sort_unstable_by_key(|entry| {
        let latest = entry.latest.filter(|_| entry.session.is_none());
        (Reverse(entry.session), Reverse(latest), entry.row.account)
    });
    entries.truncate(ACCOUNT_LIMIT);
    entries.into_iter().map(|entry| entry.row).collect()
}

impl Dai<'_> {
    /// Adds to `entries` that `source` shows `account` at `time`, for a
    /// `LogonSession` the start of the session, and returns the current account, or
    /// `None` if there is none any more.
    fn add_resolved_account(
        &self,
        reads: &AccountReads<'_>,
        entries: &mut Entries,
        account: Uuid,
        time: i64,
        source: DaiAccountEvidenceSource,
    ) -> Result<Option<Uuid>> {
        let (snapshot, customer) = (reads.snapshot, reads.customer);
        let Some(id) = self.current_account_in(snapshot, customer, account)? else {
            return Ok(None);
        };
        let entry = match entries.entry(id) {
            Occupied(entry) => entry.into_mut(),
            Vacant(entry) => {
                let key = account_key(customer, id);
                let Some(row) = Self::value_in::<AccountRow>(snapshot, &self.accounts, &key)?
                else {
                    return Ok(None);
                };
                entry.insert(Entry {
                    row: DaiResolvedAccount {
                        account: id,
                        local: self.local_account_in(snapshot, customer, &row)?,
                        kind: row.kind.into(),
                        privileged: row.is_privileged(),
                        name: row.name,
                        evidence_sources: Vec::new(),
                    },
                    session: None,
                    latest: None,
                })
            }
        };
        let shown = if source == DaiAccountEvidenceSource::LogonSession {
            &mut entry.session
        } else {
            &mut entry.latest
        };
        *shown = (*shown).max(Some(time));
        let sources = &mut entry.row.evidence_sources;
        if !sources.contains(&source) {
            sources.push(source);
            sources.sort_unstable();
        }
        Ok(Some(id))
    }

    /// Adds to `entries` the accounts of the logon sessions of `endpoints` that were
    /// open at a time of `[from, to]`.
    fn add_present_accounts(
        &self,
        reads: &AccountReads<'_>,
        entries: &mut Entries,
        endpoints: &[Uuid],
        (from, to): (i64, i64),
    ) -> Result<()> {
        let mut present = reads.present.borrow_mut();
        for &endpoint in endpoints {
            let accounts = match present.entry((endpoint, from, to)) {
                Occupied(entry) => entry.into_mut(),
                Vacant(entry) => entry.insert(self.accounts_present(
                    reads.snapshot,
                    reads.customer,
                    endpoint,
                    (from, to),
                )?),
            };
            for (&account, &start) in &*accounts {
                let source = DaiAccountEvidenceSource::LogonSession;
                self.add_resolved_account(reads, entries, account, start, source)?;
            }
        }
        Ok(())
    }

    /// Adds to `entries` the accounts of the RADIUS sessions of `device` that overlap
    /// `[from, to]`.
    fn add_device_accounts(
        &self,
        reads: &AccountReads<'_>,
        entries: &mut Entries,
        device: Uuid,
        (from, to): (i64, i64),
    ) -> Result<()> {
        for (key, value) in Self::scan(
            &self.device_accounts,
            reads.snapshot,
            &device_prefix(reads.customer, device),
        )? {
            let mut reader = KeyReader::new(&key);
            reader.u32()?;
            reader.uuid()?;
            let start = reader.i64()?;
            reader.uuid()?;
            reader.finish()?;
            let row: RadiusAccountRow = super::super::super::deserialize(&value)?;
            if start <= to && row.effective_end() > from {
                self.add_resolved_account(
                    reads,
                    entries,
                    row.account,
                    row.effective_end().min(to),
                    DaiAccountEvidenceSource::RadiusSession,
                )?;
            }
        }
        Ok(())
    }

    /// Returns the accounts of an answer that names `device` for `endpoint` over
    /// `[from, to]`: those logged on to `endpoints`, which are the ones of the device
    /// and `endpoint`, and then those of the RADIUS sessions of the device.
    pub(super) fn resolve_endpoint_accounts(
        &self,
        reads: &AccountReads<'_>,
        endpoint: Uuid,
        (from, to): (i64, i64),
        (device, endpoints): (Uuid, &[Uuid]),
    ) -> Result<Vec<DaiResolvedAccount>> {
        let key = (endpoint, from, to);
        if let Some(rows) = reads.by_endpoint.borrow().get(&key) {
            return Ok(rows.clone());
        }
        let mut entries = Entries::new();
        self.add_present_accounts(reads, &mut entries, endpoints, (from, to))?;
        self.add_device_accounts(reads, &mut entries, device, (from, to))?;
        let rows = listed(entries);
        reads.by_endpoint.borrow_mut().insert(key, rows.clone());
        Ok(rows)
    }

    /// Returns the accounts of an answer for (`site`, `ip`) over `[from, to]`, whose
    /// subject is `on`, a device with its endpoints, or the address itself.
    #[allow(clippy::too_many_lines)]
    pub(super) fn resolve_accounts(
        &self,
        reads: &AccountReads<'_>,
        (site, ip): (&str, IpAddr),
        (from, to): (i64, i64),
        on: Option<(Uuid, &[Uuid])>,
        shared: bool,
    ) -> Result<Vec<DaiResolvedAccount>> {
        let key = (site.to_string(), ip, from, to);
        if let Some(rows) = reads.by_address.borrow().get(&key) {
            return Ok(rows.clone());
        }
        let (snapshot, customer) = (reads.snapshot, reads.customer);
        let device = on.map(|(device, _)| device);
        let mut entries = Entries::new();
        for (key, value) in Self::scan(
            &self.account_bindings,
            snapshot,
            &address_key(customer, site, ip),
        )? {
            let mut reader = KeyReader::new(&key);
            reader.u32()?;
            reader.str()?;
            reader.ip()?;
            let start = reader.i64()?;
            reader.finish()?;
            let row: RadiusAccountRow = super::super::super::deserialize(&value)?;
            if start <= to && row.effective_end() > from {
                self.add_resolved_account(
                    reads,
                    &mut entries,
                    row.account,
                    row.effective_end().min(to),
                    DaiAccountEvidenceSource::RadiusSession,
                )?;
            }
        }
        if let Some((device, endpoints)) = on {
            self.add_present_accounts(reads, &mut entries, endpoints, (from, to))?;
            self.add_device_accounts(reads, &mut entries, device, (from, to))?;
        }
        if !shared {
            #[cfg(test)]
            if let Some(hook) = INDEX_READ.with(|cell| cell.borrow_mut().take()) {
                hook(self.db);
            }
            let bindings = self
                .address_bindings(snapshot, customer, site, ip)?
                .into_iter()
                .map(|(start, mut row)| {
                    row.device = self.current_or_same(snapshot, customer, row.device)?;
                    Ok((start, row))
                })
                .collect::<Result<Vec<_>>>()?;
            let since = from.saturating_sub(ACCOUNT_LOOKBACK);
            let (low, high) = account_evidence_range(customer, (site, ip), (since, to));
            let entries = RefCell::new(&mut entries);
            let seen = RefCell::new(std::collections::BTreeSet::new());
            // The time and account of the last new one, whose other sources at the
            // same time follow it.
            let last = Cell::new(None);
            Self::range_where(
                snapshot,
                &self.account_evidence,
                (&low, &high),
                true,
                // One more, which only ends the read.
                ACCOUNT_LIMIT + 1,
                |key, _| {
                    let row = decode_account_evidence_key(key)?;
                    let (time, account) = (row.time, row.account);
                    if seen.borrow().len() == ACCOUNT_LIMIT && last.get() != Some((time, account)) {
                        return Ok(true);
                    }
                    let matches = match device {
                        Some(device) => bindings.iter().any(|(start, row)| {
                            row.device == device && in_effect_at(*start, row, time)
                        }),
                        None => !bindings
                            .iter()
                            .any(|(start, row)| in_effect_at(*start, row, time)),
                    };
                    if !matches {
                        return Ok(false);
                    }
                    let source = match row.source {
                        AccountEvidenceSource::Kerberos => DaiAccountEvidenceSource::Kerberos,
                        AccountEvidenceSource::Ntlm => DaiAccountEvidenceSource::Ntlm,
                        AccountEvidenceSource::DcKerberos => DaiAccountEvidenceSource::DcKerberos,
                    };
                    let id = self.add_resolved_account(
                        reads,
                        &mut entries.borrow_mut(),
                        account,
                        time,
                        source,
                    )?;
                    let is_new = id.is_some_and(|id| seen.borrow_mut().insert(id));
                    if is_new {
                        last.set(Some((time, account)));
                    }
                    Ok(is_new)
                },
            )?;
        }
        let rows = listed(entries);
        reads.by_address.borrow_mut().insert(key, rows.clone());
        Ok(rows)
    }

    pub(super) fn resolve_past_ips(
        &self,
        context: &ResolveContext<'_>,
        site: &str,
        ip: IpAddr,
        until: i64,
        device: Uuid,
    ) -> Result<Vec<DaiPastIp>> {
        let since = until.saturating_sub(PAST_LOOKBACK);
        let mut rows = Vec::new();
        for (stored_site, stored_ip, start, row) in
            self.device_bindings_in(context.snapshot, context.view.customer, device)?
        {
            if (stored_site == site && stored_ip == ip)
                || start >= until
                || row.effective_end() <= since
            {
                continue;
            }
            if Self::value_in::<SharedIpRow>(
                context.snapshot,
                &self.shared_ips,
                &address_key(context.view.customer, &stored_site, stored_ip),
            )?
            .is_some_and(|row| row.declared_at <= context.now)
            {
                continue;
            }
            rows.push(DaiPastIp {
                site: stored_site,
                ip: stored_ip,
                start: start.max(since),
                end: row.effective_end().min(until),
            });
        }
        rows.sort_unstable_by(|a, b| {
            (Reverse(a.end), Reverse(a.start), &a.site, a.ip).cmp(&(
                Reverse(b.end),
                Reverse(b.start),
                &b.site,
                b.ip,
            ))
        });
        rows.truncate(PAST_LIMIT);
        Ok(rows)
    }
}

#[cfg(test)]
thread_local! {
    static INDEX_READ: RefCell<Option<crate::tables::dai::TestHook>> = const { RefCell::new(None) };
}

/// Sets a one-shot hook before a resolve account index read.
#[cfg(test)]
pub(in crate::tables::dai) fn set_index_read_hook(hook: crate::tables::dai::TestHook) {
    INDEX_READ.with(|cell| *cell.borrow_mut() = Some(hook));
}
