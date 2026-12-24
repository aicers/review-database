//! Optional account and address history reads for resolve.
use std::{
    cell::{Cell, RefCell},
    cmp::Reverse,
    collections::BTreeMap,
    net::IpAddr,
};

use anyhow::Result;
use uuid::Uuid;

use super::{DaiAccountEvidenceSource, DaiPastIp, DaiResolvedAccount, ResolveContext};
use crate::tables::dai::{
    Dai, KeyReader,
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
pub(super) type AccountCache = BTreeMap<(String, IpAddr, i64, i64), Vec<DaiResolvedAccount>>;
type Entries = BTreeMap<Uuid, (i64, DaiResolvedAccount)>;

impl Dai<'_> {
    fn add_resolved_account(
        &self,
        context: &ResolveContext<'_>,
        entries: &mut Entries,
        account: Uuid,
        time: i64,
        source: DaiAccountEvidenceSource,
    ) -> Result<Option<Uuid>> {
        let customer = context.view.customer;
        let Some(id) = self.current_account_in(context.snapshot, customer, account)? else {
            return Ok(None);
        };
        if let Some((latest, row)) = entries.get_mut(&id) {
            *latest = (*latest).max(time);
            if !row.evidence_sources.contains(&source) {
                row.evidence_sources.push(source);
                row.evidence_sources.sort_unstable();
            }
        } else if let Some(row) = Self::value_in::<AccountRow>(
            context.snapshot,
            &self.accounts,
            &account_key(customer, id),
        )? {
            entries.insert(
                id,
                (
                    time,
                    DaiResolvedAccount {
                        account: id,
                        kind: row.kind.into(),
                        privileged: row.is_privileged(),
                        name: row.name,
                        evidence_sources: vec![source],
                    },
                ),
            );
        }
        Ok(Some(id))
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn resolve_accounts(
        &self,
        context: &ResolveContext<'_>,
        site: &str,
        ip: IpAddr,
        (from, to): (i64, i64),
        device: Option<Uuid>,
        shared: bool,
    ) -> Result<Vec<DaiResolvedAccount>> {
        let key = (site.to_string(), ip, from, to);
        if let Some(rows) = context.accounts.borrow().get(&key) {
            return Ok(rows.clone());
        }
        let customer = context.view.customer;
        let snapshot = context.snapshot;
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
                    context,
                    &mut entries,
                    row.account,
                    row.effective_end().min(to),
                    DaiAccountEvidenceSource::RadiusSession,
                )?;
            }
        }
        if let Some(device) = device {
            for (key, value) in Self::scan(
                &self.device_accounts,
                snapshot,
                &device_prefix(customer, device),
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
                        context,
                        &mut entries,
                        row.account,
                        row.effective_end().min(to),
                        DaiAccountEvidenceSource::RadiusSession,
                    )?;
                }
            }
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
                        context,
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
        let mut rows: Vec<_> = entries.into_values().collect();
        rows.sort_unstable_by_key(|(time, row)| (Reverse(*time), row.account));
        let rows: Vec<_> = rows
            .into_iter()
            .take(ACCOUNT_LIMIT)
            .map(|(_, row)| row)
            .collect();
        context.accounts.borrow_mut().insert(key, rows.clone());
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
