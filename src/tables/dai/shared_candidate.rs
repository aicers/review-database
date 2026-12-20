//! Daily OS diversity and operator-reviewed shared-address candidates.
use std::{collections::BTreeSet, net::IpAddr};

use anyhow::{Context, Result};
use review_protocol::types::{DaiObservationBody, DaiSide, DaiSoftwareSource};
use serde::{Deserialize, Serialize};

use super::{
    Dai, Txn,
    classify::Classifier,
    customer_key,
    device::{address_key, decode_address_key},
};
use crate::classification::DaiOsFamily;

const DAY: i64 = 86_400_000_000_000;
/// The minimum number of OS families seen on a UTC date to raise a candidate.
const SHARED_IP_FAMILY_THRESHOLD: usize = 3;

/// The operator review state of a shared-IP candidate.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DaiSharedIpCandidateState {
    Open,
    Dismissed,
}

/// A shared-address suggestion; dates are UTC days since the Unix epoch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiSharedIpCandidate {
    pub site: String,
    pub ip: IpAddr,
    /// The earliest UTC date on which this address reached the threshold.
    pub first_date: i64,
    /// The latest UTC date on which this address reached the threshold.
    pub last_date: i64,
    /// All counted families of `last_date`, unchanged by earlier late dates.
    pub os_families: BTreeSet<DaiOsFamily>,
    pub state: DaiSharedIpCandidateState,
    /// The first dismissal time in nanoseconds since the Unix epoch.
    pub dismissed_at: Option<i64>,
}

/// A refusal to dismiss a shared-IP candidate.
#[derive(Debug, thiserror::Error)]
pub enum DaiSharedIpCandidateError {
    /// No candidate exists at the supplied address.
    #[error("no shared IP candidate exists at the address")]
    NotFound,
}

#[derive(Deserialize, Serialize)]
struct CandidateRow {
    first_date: i64,
    last_date: i64,
    os_families: BTreeSet<DaiOsFamily>,
    state: DaiSharedIpCandidateState,
    dismissed_at: Option<i64>,
}

#[cfg(test)]
thread_local! {
    // Runs once after retention reads a candidate, before deciding its expiry.
    static CANDIDATE_READ: std::cell::RefCell<Option<super::TestHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(super) fn set_candidate_read_hook(hook: super::TestHook) {
    CANDIDATE_READ.with(|cell| *cell.borrow_mut() = Some(hook));
}

impl Dai<'_> {
    pub(super) fn count_ip_os(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        site: &str,
        body: &DaiObservationBody,
        first_seen: i64,
        classifier: &Classifier,
    ) -> Result<()> {
        let ip = match body {
            DaiObservationBody::SoftwareString {
                ip,
                side: DaiSide::Client,
                source: DaiSoftwareSource::HttpUserAgent,
                ..
            }
            | DaiObservationBody::SynFingerprint { ip, .. } => *ip,
            _ => return Ok(()),
        };
        let key = address_key(customer, site, ip);
        // Read the declaration for update, including an absent row. A concurrent
        // declaration conflicts even when no device or binding exists here.
        if Self::get_row::<super::shared_ip::SharedIpRow>(txn, &self.shared_ips, &key)?.is_some() {
            return Ok(());
        }
        let matcher = classifier.matcher(self, txn)?;
        let mut inputs = matcher.inputs();
        match body {
            DaiObservationBody::SoftwareString {
                side, source, text, ..
            } => inputs.add_software(*side, *source, text),
            _ => inputs.add_body(body),
        }
        let families = inputs.os_families();
        if families.is_empty() {
            return Ok(());
        }
        let date = first_seen.div_euclid(DAY);
        let mut daily_key = key.clone();
        daily_key.extend_from_slice(&date.to_be_bytes());
        let mut stored: BTreeSet<DaiOsFamily> =
            Self::get_row(txn, &self.ip_os_families, &daily_key)?.unwrap_or_default();
        stored.extend(families);
        Self::put_row(txn, &self.ip_os_families, &daily_key, &stored)?;
        if stored.len() < SHARED_IP_FAMILY_THRESHOLD {
            return Ok(());
        }
        let mut candidate: CandidateRow = Self::get_row(txn, &self.shared_ip_candidates, &key)?
            .unwrap_or(CandidateRow {
                first_date: date,
                last_date: date,
                os_families: stored.clone(),
                state: DaiSharedIpCandidateState::Open,
                dismissed_at: None,
            });
        if candidate.state == DaiSharedIpCandidateState::Dismissed {
            return Ok(());
        }
        candidate.first_date = candidate.first_date.min(date);
        if date >= candidate.last_date {
            candidate.last_date = date;
            candidate.os_families = stored;
        }
        Self::put_row(txn, &self.shared_ip_candidates, &key, &candidate)
    }

    pub(crate) fn shared_candidates(
        &self,
        customer: u32,
        include_dismissed: bool,
    ) -> Result<Vec<DaiSharedIpCandidate>> {
        let snapshot = self.db.snapshot();
        let sites = self.sites_in(&snapshot, customer)?;
        let mut result = Vec::new();
        for (key, value) in Self::scan(
            &self.shared_ip_candidates,
            &snapshot,
            &customer_key(customer),
        )? {
            let (_, site, ip) = decode_address_key(&key)?;
            let row: CandidateRow = super::super::deserialize(&value)?;
            if !sites.iter().any(|s| s.token == site)
                || (!include_dismissed && row.state == DaiSharedIpCandidateState::Dismissed)
            {
                continue;
            }
            result.push(DaiSharedIpCandidate {
                site,
                ip,
                first_date: row.first_date,
                last_date: row.last_date,
                os_families: row.os_families,
                state: row.state,
                dismissed_at: row.dismissed_at,
            });
        }
        result.sort_unstable_by(|a, b| {
            b.last_date
                .cmp(&a.last_date)
                .then_with(|| (&a.site, a.ip).cmp(&(&b.site, b.ip)))
        });
        Ok(result)
    }

    pub(crate) fn dismiss_shared_candidate(
        &self,
        customer: u32,
        site: &str,
        ip: IpAddr,
        now: i64,
    ) -> Result<()> {
        self.write(|txn| {
            let key = address_key(customer, site, ip);
            let mut row: CandidateRow = Self::get_row(txn, &self.shared_ip_candidates, &key)?
                .ok_or(DaiSharedIpCandidateError::NotFound)?;
            if row.state == DaiSharedIpCandidateState::Open {
                row.state = DaiSharedIpCandidateState::Dismissed;
                row.dismissed_at = Some(now);
                Self::put_row(txn, &self.shared_ip_candidates, &key, &row)?;
            }
            Ok(())
        })
    }

    pub(super) fn retain_shared_candidates(&self, now: i64) -> Result<()> {
        self.delete_where(&self.ip_os_families, |key, _| {
            let bytes = key
                .get(key.len().saturating_sub(8)..)
                .context("invalid daily OS key")?;
            let date = i64::from_be_bytes(bytes.try_into()?);
            Ok(date < now.div_euclid(DAY).saturating_sub(7))
        })?;
        self.delete_where(&self.shared_ip_candidates, |_, value| {
            let row: CandidateRow = super::super::deserialize(value)?;
            #[cfg(test)]
            if let Some(hook) = CANDIDATE_READ.with(|cell| cell.borrow_mut().take()) {
                hook(self.db);
            }
            Ok(match row.state {
                DaiSharedIpCandidateState::Open => {
                    row.last_date < now.div_euclid(DAY).saturating_sub(30)
                }
                DaiSharedIpCandidateState::Dismissed => row
                    .dismissed_at
                    .is_some_and(|time| time < now.saturating_sub(365 * DAY)),
            })
        })
    }
}
