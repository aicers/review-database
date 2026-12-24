//! Resolve by endpoint id: the device an enrolled endpoint was on at a time or at
//! the end of a window, whatever its addresses were.
//!
//! The device is the one that held the `EndpointId` then, by the stored ownership
//! history. No address decides it, so there is no evidence gap and no ambiguity.
//! The bindings of the device tell only the site, and those of it that are the
//! endpoint's are found by [`Dai::is_binding_of`].

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    net::IpAddr,
    rc::Rc,
};

use anyhow::Result;
use review_protocol::types::DaiObservationKind;
use uuid::Uuid;

use super::{
    DAI_RESOLVE_MAX_ITEMS, DaiCertainty, DaiEvidenceSource, DaiResolveError, DaiResolveItemError,
    DaiResolveWhen, DaiResolvedAccount, enrichment::AccountReads, site_name,
};
use crate::{
    classification::DaiClassificationSummary,
    tables::dai::{
        Dai, DaiCriticality, DaiDeviceCheck, Snapshot,
        check::CheckSettingsRow,
        conflict::ConflictRow,
        cursor::DAY,
        device::{
            BindingRow, DeviceRow, Identifier, IdentifierKind, IdentifierRow, device_key,
            identifier_key,
        },
        device_read::DeviceBinding,
        host_evidence::{REPORTING_AGE, Report, mac_times},
        host_mac::{HostMacRow, host_mac_key},
        view::CustomerView,
    },
};

/// The time before the end of the mark of a duplicated key in which an answer is
/// of low certainty also once the mark is over: 24 hours. When it began is not
/// stored, but it lasts at least that long.
const DUPLICATED_KEY_TAIL: i64 = DAY;

/// One item of a resolve of endpoints.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaiEndpointResolveItem {
    /// The endpoint.
    pub endpoint: Uuid,
    /// The time or window.
    pub when: DaiResolveWhen,
}

/// The device an endpoint was on.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiResolvedEndpoint {
    /// `dev:<device id>`.
    pub subject: String,
    /// The current device.
    pub device: Uuid,
    /// The representative name, if it has one.
    pub device_name: Option<String>,
    /// The site of the endpoint's bindings at the times asked about; `None` if there
    /// is none, or if they are at more than one.
    pub site: Option<String>,
    /// The site's display name for a multi-site customer at a non-default site;
    /// `None` if that site is no longer stored.
    pub site_name: Option<String>,
    /// The certainty, whatever that of the endpoint's bindings is.
    pub certainty: DaiCertainty,
    /// `EndpointReport` alone.
    pub evidence_sources: Vec<DaiEvidenceSource>,
    /// The type, OS, vendor and roles, of any origin, the device has now.
    pub classification: DaiClassificationSummary,
    /// The criticality an operator set of the device, as it is now; `None` if it is
    /// not set, which is not the same as normal.
    pub criticality: Option<DaiCriticality>,
    /// The checks the device matched when they were last evaluated, without those
    /// that are off now, in the order of [`DaiDeviceCheck::ALL`].
    pub checks: BTreeSet<DaiDeviceCheck>,
}

/// The answer to one item of a resolve of endpoints.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiEndpointResolveAnswer {
    /// The device; `None` for an unknown endpoint, which does not exist, is another
    /// customer's or had no device.
    pub device: Option<DaiResolvedEndpoint>,
    /// Current accounts; present exactly when requested, and empty for an unknown
    /// endpoint.
    pub accounts: Option<Vec<DaiResolvedAccount>>,
}

/// The reports at each (site, IP) read so far.
type AddressReports = BTreeMap<(String, IpAddr), Rc<[Report]>>;

/// The state every item of one call reads.
struct EndpointContext<'a> {
    snapshot: &'a Snapshot<'a>,
    view: CustomerView,
    check_settings: CheckSettingsRow,
    /// `None` if no accounts are wanted.
    accounts: Option<AccountReads<'a>>,
    now: i64,
    /// The bindings of each device.
    bindings: RefCell<BTreeMap<Uuid, Rc<[DeviceBinding]>>>,
    reports: RefCell<AddressReports>,
}

impl Dai<'_> {
    /// Resolves `items` for the customer at `now`, as
    /// [`Store::dai_resolve_endpoints`](crate::Store::dai_resolve_endpoints)
    /// describes.
    pub(crate) fn resolve_endpoints(
        &self,
        customer: u32,
        items: &[DaiEndpointResolveItem],
        with_accounts: bool,
        now: i64,
    ) -> Result<Vec<Result<DaiEndpointResolveAnswer, DaiResolveItemError>>> {
        if items.len() > DAI_RESOLVE_MAX_ITEMS {
            return Err(DaiResolveError::TooManyItems { count: items.len() }.into());
        }
        let snapshot = self.db.snapshot();
        let context = EndpointContext {
            snapshot: &snapshot,
            view: self.customer_view(&snapshot, customer)?,
            check_settings: self.check_settings_in(&snapshot, customer)?,
            accounts: with_accounts.then(|| AccountReads::new(&snapshot, customer)),
            now,
            bindings: RefCell::default(),
            reports: RefCell::default(),
        };
        items
            .iter()
            .map(|item| match item.when.bounds() {
                Ok(times) => self
                    .resolve_endpoint(&context, item.endpoint, times)
                    .map(Ok),
                Err(error) => Ok(Err(error)),
            })
            .collect()
    }

    /// Returns the answer for `endpoint` over `[from, to]`.
    fn resolve_endpoint(
        &self,
        context: &EndpointContext<'_>,
        endpoint: Uuid,
        (from, to): (i64, i64),
    ) -> Result<DaiEndpointResolveAnswer> {
        let (snapshot, customer) = (context.snapshot, context.view.customer);
        let Some((device, row)) = self.endpoint_device_at(snapshot, customer, endpoint, to)? else {
            return Ok(DaiEndpointResolveAnswer {
                device: None,
                accounts: context.accounts.as_ref().map(|_| Vec::new()),
            });
        };
        let accounts = match &context.accounts {
            Some(reads) => {
                let mut endpoints = row.endpoints()?;
                if !endpoints.contains(&endpoint) {
                    endpoints.push(endpoint);
                }
                let on = (device, endpoints.as_slice());
                Some(self.resolve_endpoint_accounts(reads, endpoint, (from, to), on)?)
            }
            None => None,
        };
        let site = self.endpoint_site(context, endpoint, device, (from, to))?;
        let certain = !self.is_endpoint_doubtful(context, endpoint, (from, to))?;
        Ok(DaiEndpointResolveAnswer {
            device: Some(DaiResolvedEndpoint {
                subject: format!("dev:{device}"),
                device,
                device_name: row.representative_name().map(str::to_string),
                site_name: site
                    .as_deref()
                    .and_then(|site| site_name(&context.view, site)),
                site,
                certainty: if certain {
                    DaiCertainty::High
                } else {
                    DaiCertainty::Low
                },
                evidence_sources: vec![DaiEvidenceSource::Observation(
                    DaiObservationKind::EndpointReport,
                )],
                classification: self.classification_summary(snapshot, customer, device)?,
                criticality: row.criticality,
                checks: self.device_checks_in(
                    snapshot,
                    customer,
                    device,
                    &context.check_settings,
                )?,
            }),
            accounts,
        })
    }

    /// Returns the current device, with its row, of the one that held the id of
    /// `endpoint` at `time`, or `None` if none did.
    fn endpoint_device_at(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        endpoint: Uuid,
        time: i64,
    ) -> Result<Option<(Uuid, DeviceRow)>> {
        let key = identifier_key(customer, &Identifier::endpoint(endpoint));
        let held: Option<IdentifierRow> = Self::value_in(snapshot, &self.identifiers, &key)?;
        let Some(device) = held.and_then(|row| row.owner_at(time)) else {
            return Ok(None);
        };
        let Some(device) = self.current_device_in(snapshot, customer, device)? else {
            return Ok(None);
        };
        let row = Self::value_in(snapshot, &self.devices, &device_key(customer, device))?;
        Ok(row.map(|row| (device, row)))
    }

    // ---- The site ----

    /// Returns the one site of the bindings of `device` that are those of `endpoint`
    /// at a time of `[from, to]`, or `None` if there are none or at several sites.
    fn endpoint_site(
        &self,
        context: &EndpointContext<'_>,
        endpoint: Uuid,
        device: Uuid,
        (from, to): (i64, i64),
    ) -> Result<Option<String>> {
        let bindings = match context.bindings.borrow_mut().entry(device) {
            Entry::Occupied(entry) => Rc::clone(entry.get()),
            Entry::Vacant(entry) => {
                let customer = context.view.customer;
                let rows = self.device_bindings_in(context.snapshot, customer, device)?;
                Rc::clone(entry.insert(rows.into()))
            }
        };
        let mut found: Option<&str> = None;
        for (site, ip, start, row) in bindings.iter() {
            if found == Some(site) {
                continue;
            }
            // The times asked about at which it is in effect.
            let first = from.max(*start);
            let last = to.min(row.effective_end().saturating_sub(1));
            if first > last
                || !self.is_binding_of(context, endpoint, (site, *ip), row, (first, last))?
            {
                continue;
            }
            if found.is_some() {
                return Ok(None);
            }
            found = Some(site);
        }
        Ok(found.map(str::to_string))
    }

    /// Returns whether the binding `row` of (`site`, `ip`), in effect over the closed
    /// `[first, last]`, is one of `endpoint` at a time of that: it goes with the
    /// endpoint, the endpoint had the MAC it was started by, or it reported the
    /// address in the hour before.
    ///
    /// A MAC for which another endpoint was chosen, or none could be, does not tell
    /// which one was there.
    fn is_binding_of(
        &self,
        context: &EndpointContext<'_>,
        endpoint: Uuid,
        (site, ip): (&str, IpAddr),
        row: &BindingRow,
        (first, last): (i64, i64),
    ) -> Result<bool> {
        let (snapshot, customer) = (context.snapshot, context.view.customer);
        if row.carrier() == Identifier::endpoint(endpoint) {
            return Ok(true);
        }
        let evidence = &row.evidence_identifier;
        if evidence.kind == IdentifierKind::Mac && row.endpoint.is_none() && !row.shared_mac {
            let key = host_mac_key(customer, &evidence.value, endpoint);
            let held: Option<HostMacRow> = Self::value_in(snapshot, &self.host_macs, &key)?;
            if let Some(held) = held {
                let (had_from, had_until) = mac_times(held.first, held.last);
                if had_from <= last && first <= had_until {
                    return Ok(true);
                }
            }
        }
        let reports = match context.reports.borrow_mut().entry((site.to_string(), ip)) {
            Entry::Occupied(entry) => Rc::clone(entry.get()),
            Entry::Vacant(entry) => {
                let rows = self.report_rows(snapshot, (customer, site, ip))?;
                Rc::clone(entry.insert(rows.into()))
            }
        };
        Ok(reports.iter().any(|report| {
            report.endpoint == endpoint
                && report.first <= last
                && first <= report.last.saturating_add(REPORTING_AGE)
        }))
    }

    // ---- The certainty ----

    /// Returns whether it is in doubt that `endpoint` is the machine it was enrolled
    /// on over `[from, to]`: its key counts as duplicated now or did then, or an
    /// identifier it has now is in an open or acknowledged conflict, whichever device
    /// holds it.
    fn is_endpoint_doubtful(
        &self,
        context: &EndpointContext<'_>,
        endpoint: Uuid,
        (from, to): (i64, i64),
    ) -> Result<bool> {
        let (snapshot, customer) = (context.snapshot, context.view.customer);
        let Some(row) = self.endpoint_seen_by(snapshot, customer, endpoint)? else {
            return Ok(false);
        };
        if row.key_duplicated_until.is_some_and(|until| {
            context.now < until || from < until && until.saturating_sub(DUPLICATED_KEY_TAIL) <= to
        }) {
            return Ok(true);
        }
        let account =
            self.machine_account_seen_by(snapshot, customer, endpoint, &row, context.now)?;
        for id in row.identifiers().into_iter().chain(account) {
            let key = identifier_key(customer, &id);
            if Self::value_in::<ConflictRow>(snapshot, &self.conflicts, &key)?
                .is_some_and(|conflict| conflict.lowers_certainty())
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
