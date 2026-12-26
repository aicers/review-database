//! Resolve: the subject an IP address at a site names at a time or over a
//! window, with the evidence gap and its explanation.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use anyhow::Result;
use review_protocol::types::{DaiNeighborClaim, DaiObservationBody, DaiObservationKind};
use thiserror::Error;
use uuid::Uuid;

use super::{
    Dai, DaiActiveAnswer, DaiCriticality, DaiDeviceCheck, DaiLocalAccount, DaiNetworkSites,
    FIVE_MINUTES, Snapshot,
    check::CheckSettingsRow,
    conflict::ConflictRow,
    device::{
        ArpDecision, BindingRow, DeviceRow, address_key, decode_evidence_key, device_key,
        evidence_key_prefix,
    },
    kind_from_number,
    observed::mac_text,
    view::{
        CustomerView, DaiComparedValue, Gap, SensorCollection, gap_kinds, in_effect_at,
        reported_end,
    },
};
use crate::{ChannelMember, classification::DaiClassificationSummary};

mod endpoint;
mod enrichment;

pub use endpoint::{DaiEndpointResolveAnswer, DaiEndpointResolveItem, DaiResolvedEndpoint};
use enrichment::AccountReads;
#[cfg(test)]
pub(super) use enrichment::set_index_read_hook;

/// The most items one [`Store::dai_resolve`](crate::Store::dai_resolve) or
/// [`Store::dai_resolve_endpoints`](crate::Store::dai_resolve_endpoints) call takes.
pub const DAI_RESOLVE_MAX_ITEMS: usize = 1_000;
/// The most evidence rows an explanation lists per binding.
pub const DAI_EXPLANATION_EVIDENCE_ROWS: usize = 10;
/// How long before a time a device was seen at most to disagree with a `DHCPv6` lease
/// then: 1 hour.
const DISAGREEING_AGE: i64 = 12 * FIVE_MINUTES;

/// When a resolve item asks about: a time or a closed window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DaiResolveWhen {
    /// The time `t`, in nanoseconds since the UNIX epoch.
    At(i64),
    /// The closed window `[from, to]`; `from` must not be after `to`.
    Window { from: i64, to: i64 },
}

impl DaiResolveWhen {
    /// Returns the first and the last time asked about.
    fn bounds(self) -> Result<(i64, i64), DaiResolveItemError> {
        match self {
            Self::At(time) => Ok((time, time)),
            Self::Window { from, to } if from > to => {
                Err(DaiResolveItemError::InvertedWindow { from, to })
            }
            Self::Window { from, to } => Ok((from, to)),
        }
    }
}

/// One item of a resolve call.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiResolveItem {
    /// The site token. An item gives at most one of a site token, sensors and
    /// channels; with none, it uses the customer's one site in use.
    pub site: Option<String>,
    /// The sensors whose site history chooses the site; empty for none.
    ///
    /// A sensor stands for its own site and the sites of its listed channels,
    /// so one with a channel in another site names no single site.
    ///
    /// An entry that has the form of a UUID and is no sensor of the customer
    /// is an endpoint id. For an address in one of the customer's internal
    /// networks its site is the customer's one site in use, or the one the
    /// network-to-site table gives now, whatever time the item asks about.
    pub sensors: Vec<String>,
    /// The capture channels whose site history chooses the site; empty for
    /// none.
    ///
    /// The site of a channel is its own if a site listed exactly this one, else
    /// that of its sensor, which is never taken as an endpoint id.
    pub channels: Vec<ChannelMember>,
    /// The IP address.
    pub ip: IpAddr,
    /// The time or window.
    pub when: DaiResolveWhen,
}

/// A refusal of a whole resolve call.
///
/// It is returned inside the `anyhow::Error` of
/// [`Store::dai_resolve`](crate::Store::dai_resolve) and
/// [`Store::dai_resolve_endpoints`](crate::Store::dai_resolve_endpoints), so a caller
/// can `downcast_ref` it.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum DaiResolveError {
    /// The call has more than [`DAI_RESOLVE_MAX_ITEMS`] items.
    #[error("a resolve takes at most {DAI_RESOLVE_MAX_ITEMS} items, not {count}")]
    TooManyItems { count: usize },
}

/// Why one resolve item has no answer.
///
/// An item of
/// [`Store::dai_resolve_endpoints`](crate::Store::dai_resolve_endpoints) names no site,
/// so [`InvertedWindow`](Self::InvertedWindow) is the only one it can get.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum DaiResolveItemError {
    /// The item gives more than one of a site token, sensors and channels,
    /// whichever they are.
    #[error("the item gives more than one of a site token, sensors and channels")]
    SiteAndSensors,
    /// The sensors, the sensors and endpoints, or the channels name more than
    /// one site over the item's time or window. One sensor does if a channel of
    /// it is in another site than its own.
    #[error("the sensors or channels name more than one site")]
    SiteAmbiguous,
    /// The site token is not one of the customer's sites.
    #[error("no site has token {site:?}")]
    UnknownSite { site: String },
    /// The item has no site token, sensors or channels and the customer is
    /// multi-site.
    #[error("the customer is multi-site, so the item needs a site token, sensors or channels")]
    SiteRequired,
    /// No site can be chosen: the customer has no site at all, or a sensor, also
    /// that of a channel, has no history at the item's time or its window's
    /// start and there is no default site, or the site of an endpoint id among
    /// the sensors is unknown.
    ///
    /// The last happens to an address in an internal network of a multi-site
    /// customer when no row of the network-to-site table matches it, or when
    /// the endpoint is unknown or another customer's. Such an item is never
    /// answered from the default site.
    #[error("no site can be chosen for the item")]
    NoSite,
    /// The window's `from` is after its `to`.
    #[error("the window starts at {from}, after its end {to}")]
    InvertedWindow { from: i64, to: i64 },
}

/// The kind of a resolve answer; always `Ip` while device identification is
/// off.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DaiSubjectKind {
    /// One device.
    Device,
    /// No device: the IP address itself.
    Ip,
    /// Two or more devices over the window.
    Ambiguous,
    /// The evidence for the time is not complete yet, or was skipped.
    EvidenceGap,
}

/// What decided a resolve answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DaiEvidenceSource {
    /// A binding started by an observation of the kind, or by a report of an
    /// endpoint, `EndpointReport`.
    Observation(DaiObservationKind),
    /// The device an operator fixed at the address.
    OperatorFixedIp,
}

/// An evidence row an explanation lists: the kind, last seen time and
/// sensor of an observation applied at the address, and nothing of its
/// body.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiEvidenceRef {
    pub kind: DaiObservationKind,
    pub last_seen: i64,
    pub sensor: String,
}

/// A binding that decided a resolve answer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiDecidingBinding {
    /// The current device of the binding.
    pub device: Uuid,
    pub start: i64,
    /// The effective end; `None` while the binding is open.
    pub end: Option<i64>,
    /// Whether `end` is an estimate rather than a stored close.
    pub end_estimated: bool,
    /// The kind of the observation that started the binding, `EndpointReport` for
    /// a report of an endpoint; `None` for a kind number no kind has.
    pub evidence_kind: Option<DaiObservationKind>,
    /// Whether the evidence that started the binding carried a MAC that endpoints
    /// of several devices had, and whose it was is not decided: `device` is the
    /// one that held the MAC then, and another may have used the address. See "MACs
    /// several devices share" in the module documentation of `dai`.
    pub shared_adapter: bool,
    /// Whether the binding is of a `DHCPv6` lease whose device neighbor discovery
    /// showed: `evidence_kind` is `Dhcpv6Lease`, but an answer that rests on it is of
    /// low certainty unless confirmed reports of endpoints make it high. See "`DHCPv6`
    /// leases" in the module documentation of `dai`.
    pub device_by_ndp: bool,
    /// Up to [`DAI_EXPLANATION_EVIDENCE_ROWS`] evidence rows at the address
    /// last seen within the binding and at or before the time (within the
    /// window), newest first.
    pub evidence: Vec<DaiEvidenceRef>,
}

/// A cause of an evidence gap, or of the low certainty of a device.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DaiGapCause {
    /// The time (a window's end) is after the site's compared time, which
    /// `value` of `sensor` set to `time`.
    AfterComparedTime {
        sensor: String,
        value: DaiComparedValue,
        time: i64,
    },
    /// The time (a part of the window) lies in a range the sensor's pair of
    /// the kind skipped by the catch-up limit, or had not delivered when the
    /// customer lost the sensor, `[start, end)`.
    SkippedByCatchup {
        sensor: String,
        kind: DaiObservationKind,
        start: i64,
        end: i64,
    },
    /// The time (a part of the window) lies in slots of the sensor's pair of the
    /// kind of which observations were left out because of a limit over many
    /// devices or a whole slot, `[start, end)`: those that follow each other
    /// without a break.
    ///
    /// It alone makes an evidence gap only of an answer that is the IP address. A
    /// device stays the answer, with low certainty, and an ambiguous answer stays as
    /// it is.
    ObservationsLeftOut {
        sensor: String,
        kind: DaiObservationKind,
        /// The start of the first slot that the time or window overlaps.
        start: i64,
        /// The end of the last one, excluded.
        end: i64,
        /// How many observations were left out of these slots.
        left_out: u64,
    },
}

/// The explanation of a resolve answer.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DaiExplanation {
    /// The values valid at the item time (window end), for IP and evidence gap answers.
    pub active_answers: Vec<DaiActiveAnswer>,
    /// The bindings that decided the answer, in start order.
    pub bindings: Vec<DaiDecidingBinding>,
    /// The causes of an evidence gap; empty if there is none.
    ///
    /// [`DaiGapCause::ObservationsLeftOut`] can be there although the answer is a
    /// device, whose certainty it makes low, or ambiguous. Any other cause is there
    /// only if the answer is an evidence gap.
    pub gap_causes: Vec<DaiGapCause>,
}

/// The trust level of a device resolve answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DaiCertainty {
    /// Continuous, unexpired lease or open RADIUS evidence, or continuous
    /// confirmed reports of an endpoint of the device while nothing shows another
    /// device, without conflicts, dismissed ones aside, without a slot of which
    /// observations were left out ([`DaiGapCause::ObservationsLeftOut`]), and without
    /// a binding started by evidence of which it could not be told which device it is
    /// of. A `DHCPv6` lease whose device neighbor discovery showed is no such lease,
    /// and one whose address neighbor discovery showed another device to claim is not
    /// either.
    High,
    /// All other device answers, including device evidence gaps.
    Low,
}

/// Request-wide optional resolve details.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DaiResolveOptions {
    /// Includes the deciding evidence explanation.
    pub with_explanation: bool,
    /// Includes up to 16 current accounts and their sources, those logged on to an
    /// answered device first.
    pub with_accounts: bool,
    /// Includes up to 64 other device bindings in the preceding 14 days.
    pub with_past_ips: bool,
}

/// A source of account evidence, in display order.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum DaiAccountEvidenceSource {
    /// A RADIUS account binding or device session.
    RadiusSession,
    /// An accepted Kerberos logon.
    Kerberos,
    /// A successful NTLM logon.
    Ntlm,
    /// A Kerberos ticket in the log of a domain controller.
    DcKerberos,
    /// A logon session of an endpoint of the device that was open.
    LogonSession,
}

/// A current account seen for the resolved subject.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiResolvedAccount {
    pub account: Uuid,
    /// The canonical name; of a local account only NAME, without its endpoint.
    pub name: String,
    /// The endpoint and its current device, if the account is local to one; `None`
    /// for a domain account.
    pub local: Option<DaiLocalAccount>,
    pub kind: super::account_read::DaiAccountKind,
    /// The effective privilege, as [`DaiAccountListRow::privileged`](crate::DaiAccountListRow::privileged).
    pub privileged: bool,
    pub evidence_sources: Vec<DaiAccountEvidenceSource>,
}

/// A device binding clipped to the past IP range.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiPastIp {
    pub site: String,
    pub ip: IpAddr,
    pub start: i64,
    pub end: i64,
}

/// The answer to one resolve item.
///
/// While the customer has device identification off, it has an IP subject,
/// `multi_site`, `site` and `site_name`, and nothing of devices, owners,
/// accounts or evidence: the lists are empty, `shared_adapter` is `false` and
/// the other fields are `None`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiResolveAnswer {
    /// Current accounts; present exactly when requested.
    pub accounts: Option<Vec<DaiResolvedAccount>>,
    /// Other past device addresses; present exactly when requested.
    pub past_ips: Option<Vec<DaiPastIp>>,
    /// Whether the customer uses multiple sites.
    pub multi_site: bool,
    /// The device certainty; absent for IP and ambiguous subjects.
    pub certainty: Option<DaiCertainty>,
    /// Whether `subject` names a device and at least one of the bindings that
    /// decided it has [`DaiDecidingBinding::shared_adapter`], so that another
    /// device may have used the address. It does not depend on whether an
    /// explanation was asked for.
    pub shared_adapter: bool,
    pub kind: DaiSubjectKind,
    /// `dev:<device id>` for a device; otherwise `ip:<site token>/<IP>` for
    /// a multi-site customer and the IP in one of its internal networks,
    /// else `ip:<IP>`, whether device identification is on or off. For an
    /// evidence gap it is the id the evidence so far gives.
    pub subject: String,
    /// The site the item was resolved at.
    pub site: String,
    /// The site's display name for a multi-site customer at a non-default
    /// site; `None` if that site is no longer stored.
    pub site_name: Option<String>,
    /// The representative name when `subject` names a device, if it has one.
    pub device_name: Option<String>,
    /// The current owner of a currently declared shared address, if it exists.
    pub owner_device: Option<Uuid>,
    /// The owner's representative name, absent when unnamed or unowned.
    pub owner_device_name: Option<String>,
    /// The type, OS, vendor and roles, of any origin, the device has now, when
    /// `subject` names one.
    pub classification: Option<DaiClassificationSummary>,
    /// The criticality an operator set of the device `subject` names, as it
    /// is now; `None` if it is not set, which is not the same as normal, or
    /// if `subject` names no device.
    pub criticality: Option<DaiCriticality>,
    /// The checks the device `subject` names matched when they were last
    /// evaluated, without those that are off now, in the order of
    /// [`DaiDeviceCheck::ALL`]; empty if `subject` names no device.
    pub checks: BTreeSet<DaiDeviceCheck>,
    /// The current devices the evidence gives, in id order.
    pub devices: Vec<Uuid>,
    /// The distinct sources of the bindings and fixed IP that decided it,
    /// observation kinds in kind number order and the fixed IP last; empty
    /// for an IP subject.
    pub evidence_sources: Vec<DaiEvidenceSource>,
    /// The explanation, if one was asked for; empty while device identification
    /// is off.
    pub explanation: Option<DaiExplanation>,
}

/// What gives the endpoint ids among the items' sensors their sites, of a
/// customer without a single site in use.
#[derive(Default)]
struct EndpointSites {
    /// The ids that are endpoints of the customer.
    own: BTreeSet<Uuid>,
    table: DaiNetworkSites,
}

impl EndpointSites {
    /// Returns the site of `ip` as `endpoint` reports it, or `None` if the
    /// table gives none or `endpoint` is not the customer's.
    fn site_of(&self, endpoint: Uuid, ip: IpAddr) -> Option<&str> {
        self.own
            .contains(&endpoint)
            .then(|| self.table.site_of(endpoint, ip))
            .flatten()
    }
}

/// The state every item of one resolve call reads.
struct ResolveContext<'a> {
    snapshot: &'a Snapshot<'a>,
    view: CustomerView,
    endpoint_sites: EndpointSites,
    collections: BTreeMap<String, SensorCollection>,
    /// The customer's gaps of the gap kinds.
    gaps: Vec<Gap>,
    /// The sensors with cut slots of the gap kinds, each with the kind.
    cut_pairs: Vec<(String, DaiObservationKind)>,
    options: DaiResolveOptions,
    check_settings: CheckSettingsRow,
    accounts: AccountReads<'a>,
    now: i64,
}

impl Dai<'_> {
    /// Resolves `items` for the customer at `now`, as
    /// [`Store::dai_resolve`](crate::Store::dai_resolve) describes.
    pub(crate) fn resolve(
        &self,
        customer: u32,
        items: &[DaiResolveItem],
        options: DaiResolveOptions,
        now: i64,
    ) -> Result<Vec<Result<DaiResolveAnswer, DaiResolveItemError>>> {
        if items.len() > DAI_RESOLVE_MAX_ITEMS {
            return Err(DaiResolveError::TooManyItems { count: items.len() }.into());
        }
        let snapshot = self.db.snapshot();
        let view = self.customer_view(&snapshot, customer)?;
        let endpoint_sites = self.endpoint_sites(&snapshot, &view, items)?;
        if !view.settings.device_account_identification {
            return Ok(items
                .iter()
                .map(|item| {
                    let (site, _) = place(&view, &endpoint_sites, item)?;
                    Ok(ip_answer(&view, site, item.ip, options))
                })
                .collect());
        }
        let collections = self.collections(&snapshot, &view)?;
        let gap_kinds = gap_kinds(&view.settings);
        let gaps = self
            .customer_gaps(&snapshot, &view)?
            .into_iter()
            .filter(|gap| gap_kinds.contains(&gap.kind))
            .collect();
        let mut cut_pairs = self.customer_cut_pairs(&snapshot, &view)?;
        cut_pairs.retain(|(_, kind)| gap_kinds.contains(kind));
        let check_settings = self.check_settings_in(&snapshot, customer)?;
        let context = ResolveContext {
            snapshot: &snapshot,
            view,
            endpoint_sites,
            collections,
            gaps,
            cut_pairs,
            options,
            check_settings,
            accounts: AccountReads::new(&snapshot, customer),
            now,
        };
        items
            .iter()
            .map(|item| self.resolve_item(&context, item))
            .collect()
    }

    /// Reads what gives the endpoint ids that `items` name for internal
    /// addresses their sites. It reads nothing if no item needs it, as when
    /// the customer has one site in use.
    fn endpoint_sites(
        &self,
        snapshot: &Snapshot<'_>,
        view: &CustomerView,
        items: &[DaiResolveItem],
    ) -> Result<EndpointSites> {
        if view.single_site.is_some() {
            return Ok(EndpointSites::default());
        }
        let named: BTreeSet<Uuid> = items
            .iter()
            .filter(|item| view.is_internal(item.ip))
            .flat_map(|item| &item.sensors)
            .filter_map(|sensor| view.endpoint_named(sensor))
            .collect();
        let mut own = BTreeSet::new();
        for endpoint in named {
            if self.is_endpoint_of(snapshot, view.customer, endpoint)? {
                own.insert(endpoint);
            }
        }
        if own.is_empty() {
            return Ok(EndpointSites::default());
        }
        Ok(EndpointSites {
            own,
            table: self.network_sites_in(snapshot, view.customer)?,
        })
    }

    /// Resolves one item of a customer with device identification on; the outer
    /// error is a database failure, the inner one the item's own.
    // Keep the deciding evidence and its optional explanation in one calculation.
    #[allow(clippy::too_many_lines)]
    fn resolve_item(
        &self,
        context: &ResolveContext<'_>,
        item: &DaiResolveItem,
    ) -> Result<Result<DaiResolveAnswer, DaiResolveItemError>> {
        let view = &context.view;
        let (site, (from, to)) = match place(view, &context.endpoint_sites, item) {
            Ok(placed) => placed,
            Err(error) => return Ok(Err(error)),
        };
        let when = if from == to {
            DaiResolveWhen::At(from)
        } else {
            item.when
        };
        let snapshot = context.snapshot;
        let customer = view.customer;

        let shared_row = Self::value_in::<super::shared_ip::SharedIpRow>(
            snapshot,
            &self.shared_ips,
            &address_key(customer, &site, item.ip),
        )?
        .filter(|entry| entry.declared_at <= context.now);
        let shared = shared_row.is_some();
        let owner = match shared_row.and_then(|row| row.owner_device) {
            Some(id) => {
                Self::value_in::<DeviceRow>(snapshot, &self.devices, &device_key(customer, id))?
                    .map(|row| (id, row))
            }
            None => None,
        };
        let owner_device = owner.as_ref().map(|(id, _)| *id);
        let owner_device_name = owner
            .as_ref()
            .and_then(|(_, row)| row.representative_name().map(str::to_string));
        // The bindings in effect at the time or anywhere in the window.
        let bindings: Vec<(i64, BindingRow)> = self
            .address_bindings(snapshot, customer, &site, item.ip)?
            .into_iter()
            .filter(|(start, row)| {
                !shared
                    && match when {
                        DaiResolveWhen::At(time) => in_effect_at(*start, row, time),
                        DaiResolveWhen::Window { from, to } => {
                            *start <= to && row.effective_end() > from
                        }
                    }
            })
            .collect();
        let deciding: Vec<(i64, BindingRow)> = match when {
            // Bindings of one address do not overlap; of two that do, the
            // later start is the one in effect.
            DaiResolveWhen::At(_) => bindings.into_iter().last().into_iter().collect(),
            DaiResolveWhen::Window { .. } => bindings,
        };
        let uncovered = !covers(&deciding, from, to);
        let mut devices = BTreeSet::new();
        let mut kinds = BTreeSet::new();
        for (_, row) in &deciding {
            devices.insert(self.current_or_same(snapshot, customer, row.device)?);
            kinds.insert(row.evidence_kind);
        }
        let mut sources: Vec<DaiEvidenceSource> = kinds
            .into_iter()
            .filter_map(kind_from_number)
            .map(DaiEvidenceSource::Observation)
            .collect();
        if !shared
            && uncovered
            && let Some(fixed) = Self::value_in::<super::device::FixedIpRow>(
                snapshot,
                &self.fixed_ips,
                &address_key(customer, &site, item.ip),
            )?
        {
            devices.insert(self.current_or_same(snapshot, customer, fixed)?);
            sources.push(DaiEvidenceSource::OperatorFixedIp);
        }

        let mut kind = match devices.len() {
            0 => DaiSubjectKind::Ip,
            1 => DaiSubjectKind::Device,
            _ => DaiSubjectKind::Ambiguous,
        };
        // The device the subject names, also once the answer is found to be
        // an evidence gap.
        let device = (kind == DaiSubjectKind::Device)
            .then(|| devices.first().copied())
            .flatten();
        let device_row = match device {
            Some(device) => {
                Self::value_in::<DeviceRow>(snapshot, &self.devices, &device_key(customer, device))?
            }
            None => None,
        };
        let device_name = device_row
            .as_ref()
            .and_then(|row| row.representative_name().map(str::to_string));
        let criticality = device_row.as_ref().and_then(|row| row.criticality);
        let (classification, checks) = match device {
            Some(device) => (
                Some(self.classification_summary(snapshot, customer, device)?),
                self.device_checks_in(snapshot, customer, device, &context.check_settings)?,
            ),
            None => (None, BTreeSet::new()),
        };
        let site_name = site_name(view, &site);
        let subject = match device {
            Some(device) => format!("dev:{device}"),
            None => ip_subject(view, &site, item.ip),
        };

        let accounts = if context.options.with_accounts {
            Some(if kind == DaiSubjectKind::Ambiguous {
                Vec::new()
            } else {
                let endpoints = match &device_row {
                    Some(row) => row.endpoints()?,
                    None => Vec::new(),
                };
                self.resolve_accounts(
                    &context.accounts,
                    (&site, item.ip),
                    (from, to),
                    device.map(|device| (device, endpoints.as_slice())),
                    shared,
                )?
            })
        } else {
            None
        };
        let past_ips = if context.options.with_past_ips {
            Some(match device {
                Some(device) => self.resolve_past_ips(context, &site, item.ip, from, device)?,
                None => Vec::new(),
            })
        } else {
            None
        };
        let mut gap_causes = gap_causes(context, &site, from, to);
        let left_out =
            self.slots_left_out_at(snapshot, view, &context.cut_pairs, &site, (from, to))?;
        let is_cut = !left_out.is_empty();
        if !gap_causes.is_empty() || (is_cut && kind == DaiSubjectKind::Ip) {
            kind = DaiSubjectKind::EvidenceGap;
        }
        gap_causes.extend(
            left_out
                .into_iter()
                .map(|slots| DaiGapCause::ObservationsLeftOut {
                    sensor: slots.sensor,
                    kind: slots.kind,
                    start: slots.start,
                    end: slots.end,
                    left_out: slots.left_out,
                }),
        );

        let explanation = if context.options.with_explanation {
            // A time lists the evidence up to it, a window the evidence in
            // it.
            let since = match when {
                DaiResolveWhen::At(_) => i64::MIN,
                DaiResolveWhen::Window { from, .. } => from,
            };
            let mut explained = Vec::with_capacity(deciding.len());
            for (start, row) in &deciding {
                let span = ((*start).max(since), to);
                explained.push(self.explain_binding(context, &site, item.ip, *start, row, span)?);
            }
            Some(DaiExplanation {
                active_answers: if matches!(kind, DaiSubjectKind::Ip | DaiSubjectKind::EvidenceGap)
                {
                    self.active_answers_at(snapshot, customer, &site, item.ip, to)?
                } else {
                    Vec::new()
                },
                bindings: explained,
                gap_causes,
            })
        } else {
            None
        };

        // What was left out may have shown another device, so nothing makes the answer
        // certain.
        let mut disputed = is_cut;
        if !disputed
            && let Some(device) = devices.first()
            && let Some(row) = Self::value_in::<DeviceRow>(
                snapshot,
                &self.devices,
                &device_key(customer, *device),
            )?
        {
            for id in &row.identifiers {
                if Self::value_in::<ConflictRow>(
                    snapshot,
                    &self.conflicts,
                    &super::device::identifier_key(customer, id),
                )?
                .is_some_and(|conflict| conflict.lowers_certainty())
                {
                    disputed = true;
                    break;
                }
            }
        }
        let certainty_with = |static_ip| {
            certainty(
                kind,
                subject.starts_with("dev:"),
                &deciding,
                (from, to),
                context.now,
                disputed,
                static_ip,
            )
        };
        let mut certainty = certainty_with(false);
        // Neighbor discovery and the reports are read only if they can make a
        // difference.
        if let Some(device) = device
            && certainty_with(true) == Some(DaiCertainty::High)
            && self.is_claimed_by_another(
                snapshot,
                (customer, &site, item.ip),
                device,
                &deciding,
                (from, to),
            )?
        {
            certainty = Some(DaiCertainty::Low);
        } else if certainty == Some(DaiCertainty::Low)
            && certainty_with(true) == Some(DaiCertainty::High)
            && let Some(device) = device
        {
            let address = (customer, site.as_str(), item.ip);
            let period = (from, to);
            if self.is_certain_by_reports(snapshot, address, device, period, context.now)? {
                certainty = Some(DaiCertainty::High);
            }
        }
        Ok(Ok(DaiResolveAnswer {
            accounts,
            past_ips,
            multi_site: view.multi_site,
            certainty,
            shared_adapter: device.is_some() && has_undecided(&deciding),
            kind,
            subject,
            site,
            site_name,
            device_name,
            owner_device,
            owner_device_name,
            classification,
            criticality,
            checks,
            devices: devices.into_iter().collect(),
            evidence_sources: sources,
            explanation,
        }))
    }

    /// Returns whether neighbor discovery showed another device than `device`, the
    /// current one of all of `bindings`, to use the (customer, site, IP) `address` at a
    /// time from `from` to `to` at which one of the bindings of a `DHCPv6` lease was in
    /// effect whose device the client id told.
    ///
    /// It did at a time if one other device was seen with `Claimed` in two different
    /// slots within the hour up to it. O37s that were excluded or capped do not count.
    fn is_claimed_by_another(
        &self,
        snapshot: &Snapshot<'_>,
        (customer, site, ip): (u32, &str, IpAddr),
        device: Uuid,
        bindings: &[(i64, BindingRow)],
        (from, to): (i64, i64),
    ) -> Result<bool> {
        let leased: Vec<(i64, i64)> = bindings
            .iter()
            .filter(|(_, row)| {
                kind_from_number(row.evidence_kind) == Some(DaiObservationKind::Dhcpv6Lease)
                    && !row.device_by_ndp
            })
            .map(|(start, row)| {
                let last = row.effective_end().saturating_sub(1);
                (from.max(*start), to.min(last))
            })
            .collect();
        let (Some(first), Some(last)) = (
            leased.iter().map(|(first, _)| *first).min(),
            leased.iter().map(|(_, last)| *last).max(),
        ) else {
            return Ok(false);
        };
        // An observation is first and last seen in one slot.
        let low = evidence_key_prefix(customer, site, ip, first.saturating_sub(DISAGREEING_AGE));
        let high = evidence_key_prefix(customer, site, ip, last.saturating_add(FIVE_MINUTES));
        let claimed = Self::range_where(
            snapshot,
            &self.evidence,
            (&low, &high),
            false,
            usize::MAX,
            |key, value| {
                Ok(
                    decode_evidence_key(key)?.kind == DaiObservationKind::NeighborDiscovery
                        && claimed_mac(&super::super::deserialize(value)?).is_some(),
                )
            },
        )?;
        // The first and last time each device was seen in each slot.
        let mut seen: BTreeMap<Uuid, BTreeMap<i64, (i64, i64)>> = BTreeMap::new();
        for (key, value) in claimed {
            let row: super::device::EvidenceRow = super::super::deserialize(&value)?;
            let Some(mac) = claimed_mac(&row) else {
                continue;
            };
            let time = row.first_seen;
            let of =
                self.evidence_device_in(snapshot, customer, (row.choice, &mac), (time, time))?;
            let Some(of) = of else {
                continue;
            };
            let of = self.current_or_same(snapshot, customer, of)?;
            if of == device {
                continue;
            }
            let last = decode_evidence_key(&key)?.last_seen;
            seen.entry(of)
                .or_default()
                .entry(row.slot_start)
                .and_modify(|(first, until)| {
                    *first = time.min(*first);
                    *until = last.max(*until);
                })
                .or_insert((time, last));
        }
        // Two neighboring slots reach as far as any two around them.
        Ok(seen.values().any(|slots| {
            slots
                .values()
                .zip(slots.values().skip(1))
                .any(|((_, earlier), (later, _))| {
                    let until = earlier.saturating_add(DISAGREEING_AGE);
                    leased
                        .iter()
                        .any(|(first, last)| *later.max(first) <= until.min(*last))
                })
        }))
    }

    /// Returns the explanation of the binding of (`site`, `ip`) starting at
    /// `start`, listing its evidence rows last seen within the closed span
    /// `(since, until)`, which lies at or after `start`.
    fn explain_binding(
        &self,
        context: &ResolveContext<'_>,
        site: &str,
        ip: IpAddr,
        start: i64,
        row: &BindingRow,
        (since, until): (i64, i64),
    ) -> Result<DaiDecidingBinding> {
        let customer = context.view.customer;
        let snapshot = context.snapshot;
        // Last seen within the binding, `[start, effective end)`, and within
        // `[since, until]`.
        let past = row.effective_end().min(until.saturating_add(1));
        let mut evidence = Vec::new();
        if since < past {
            let low = evidence_key_prefix(customer, site, ip, since);
            let high = evidence_key_prefix(customer, site, ip, past);
            // An "ARP exclusion end" row records a close, not evidence.
            for (key, value) in Self::range_where(
                snapshot,
                &self.evidence,
                (&low, &high),
                true,
                DAI_EXPLANATION_EVIDENCE_ROWS,
                |_, value| {
                    Ok(
                        super::super::deserialize::<super::device::EvidenceRow>(value)?
                            .exclusion_end
                            .is_none(),
                    )
                },
            )? {
                let key = decode_evidence_key(&key)?;
                let stored: super::device::EvidenceRow = super::super::deserialize(&value)?;
                evidence.push(DaiEvidenceRef {
                    kind: key.kind,
                    last_seen: key.last_seen,
                    sensor: stored.sensor,
                });
            }
        }
        let (end, end_estimated) = reported_end(row, context.now);
        Ok(DaiDecidingBinding {
            device: self.current_or_same(snapshot, customer, row.device)?,
            start,
            end,
            end_estimated,
            evidence_kind: kind_from_number(row.evidence_kind),
            shared_adapter: row.shared_mac,
            device_by_ndp: row.device_by_ndp,
            evidence,
        })
    }
}

/// Returns the MAC of `row` if it is a `Claimed` O37 that was decided as evidence.
fn claimed_mac(row: &super::device::EvidenceRow) -> Option<String> {
    match &row.body {
        DaiObservationBody::NeighborDiscovery {
            mac,
            claim: DaiNeighborClaim::Claimed,
            ..
        } if row.exclusion_end.is_none() => {
            row.arp.and_then(ArpDecision::by_sighting)?;
            Some(mac_text(*mac))
        }
        _ => None,
    }
}

/// Returns whether one of `bindings` was started by evidence with a MAC endpoints of
/// several devices had, and whose it was is not decided.
fn has_undecided(bindings: &[(i64, BindingRow)]) -> bool {
    bindings.iter().any(|(_, row)| row.shared_mac)
}

/// Returns the site `item` is resolved at, and the first and the last time it
/// asks about.
fn place(
    view: &CustomerView,
    endpoint_sites: &EndpointSites,
    item: &DaiResolveItem,
) -> Result<(String, (i64, i64)), DaiResolveItemError> {
    let (from, to) = item.when.bounds()?;
    let given = [
        item.site.is_some(),
        !item.sensors.is_empty(),
        !item.channels.is_empty(),
    ];
    if given.into_iter().filter(|is_given| *is_given).count() > 1 {
        return Err(DaiResolveItemError::SiteAndSensors);
    }
    let site = if let Some(site) = &item.site {
        if !view.has_site(site) {
            return Err(DaiResolveItemError::UnknownSite { site: site.clone() });
        }
        site.clone()
    } else if item.sensors.is_empty() && item.channels.is_empty() {
        if view.multi_site {
            return Err(DaiResolveItemError::SiteRequired);
        }
        view.single_site
            .clone()
            .ok_or(DaiResolveItemError::NoSite)?
    } else {
        let internal = view.is_internal(item.ip);
        let mut candidates = BTreeSet::new();
        for sensor in &item.sensors {
            if internal && let Some(endpoint) = view.endpoint_named(sensor) {
                let site = view
                    .single_site
                    .as_deref()
                    .or_else(|| endpoint_sites.site_of(endpoint, item.ip))
                    .ok_or(DaiResolveItemError::NoSite)?;
                candidates.insert(site);
                continue;
            }
            let sites = view
                .sites_during(sensor, from, to)
                .ok_or(DaiResolveItemError::NoSite)?;
            candidates.extend(sites);
        }
        for channel in &item.channels {
            let sites = view
                .channel_sites_during(channel, from, to)
                .ok_or(DaiResolveItemError::NoSite)?;
            candidates.extend(sites);
        }
        if candidates.len() > 1 {
            return Err(DaiResolveItemError::SiteAmbiguous);
        }
        candidates
            .first()
            .map(|site| (*site).to_string())
            .ok_or(DaiResolveItemError::NoSite)?
    };
    Ok((site, (from, to)))
}

/// Returns the answer for `ip` at `site` of a customer with device
/// identification off: the IP subject, with nothing DAI stores about devices
/// and addresses.
fn ip_answer(
    view: &CustomerView,
    site: String,
    ip: IpAddr,
    options: DaiResolveOptions,
) -> DaiResolveAnswer {
    DaiResolveAnswer {
        accounts: options.with_accounts.then(Vec::new),
        past_ips: options.with_past_ips.then(Vec::new),
        multi_site: view.multi_site,
        certainty: None,
        shared_adapter: false,
        kind: DaiSubjectKind::Ip,
        subject: ip_subject(view, &site, ip),
        site_name: site_name(view, &site),
        site,
        device_name: None,
        owner_device: None,
        owner_device_name: None,
        classification: None,
        criticality: None,
        checks: BTreeSet::new(),
        devices: Vec::new(),
        evidence_sources: Vec::new(),
        explanation: options.with_explanation.then(DaiExplanation::default),
    }
}

/// Computes device certainty centrally. `static_ip` tells whether the reports of
/// the device's endpoints make the answer certain, whatever started its bindings.
///
/// `disputed` tells whether the answer is uncertain anyway: because of a conflict over
/// an identifier of the device, or as observations were left out of a slot asked about.
///
/// Neither makes an answer certain that rests on a binding started by evidence
/// with a MAC endpoints of several devices had, if whose it was is not decided.
fn certainty(
    kind: DaiSubjectKind,
    device_subject: bool,
    bindings: &[(i64, BindingRow)],
    (from, to): (i64, i64),
    now: i64,
    disputed: bool,
    static_ip: bool,
) -> Option<DaiCertainty> {
    if !device_subject || kind == DaiSubjectKind::Ambiguous {
        return None;
    }
    if kind != DaiSubjectKind::Device
        || disputed
        || has_undecided(bindings)
        || !covers(bindings, from, to)
    {
        return Some(DaiCertainty::Low);
    }
    if static_ip {
        return Some(DaiCertainty::High);
    }
    let high = bindings.iter().all(|(_, row)| {
        let last = to.min(row.effective_end().saturating_sub(1));
        let supported = match kind_from_number(row.evidence_kind) {
            Some(DaiObservationKind::DhcpLease | DaiObservationKind::Dhcpv6Lease) => {
                !row.device_by_ndp && row.lease_end.is_some_and(|end| last < end)
            }
            Some(DaiObservationKind::RadiusSession) => true,
            _ => false,
        };
        supported && (!reported_end(row, now).1 || last <= row.last_strong)
    });
    Some(if high {
        DaiCertainty::High
    } else {
        DaiCertainty::Low
    })
}

/// Returns the display name of `site` for a multi-site customer at a non-default
/// site, or `None` if that site is no longer stored.
fn site_name(view: &CustomerView, site: &str) -> Option<String> {
    view.sites
        .iter()
        .find(|stored| {
            view.multi_site && view.default_site.as_deref() != Some(site) && stored.token == site
        })
        .map(|stored| stored.name.clone())
}

/// Returns the causes of an evidence gap of an item at `site` over
/// `[from, to]` (a time `t` is `[t, t]`), whatever it would answer without them.
fn gap_causes(context: &ResolveContext<'_>, site: &str, from: i64, to: i64) -> Vec<DaiGapCause> {
    let view = &context.view;
    let mut causes = Vec::new();
    causes.extend(after_compared_time(
        view,
        &context.collections,
        site,
        to,
        context.now,
    ));
    let past_to = to.saturating_add(1);
    for gap in &context.gaps {
        let lo = gap.start.max(from);
        let hi = gap.end.min(past_to);
        if view.gap_in_site_during(gap, site, lo, hi) {
            causes.push(DaiGapCause::SkippedByCatchup {
                sensor: gap.sensor.clone(),
                kind: gap.kind,
                start: gap.start,
                end: gap.end,
            });
        }
    }
    causes
}

/// Returns the cause of an evidence gap that `time` is after the compared time of
/// `site` then, if it is.
pub(super) fn after_compared_time(
    view: &CustomerView,
    collections: &BTreeMap<String, SensorCollection>,
    site: &str,
    time: i64,
    now: i64,
) -> Option<DaiGapCause> {
    view.select(collections, site, time, now)
        .compared
        .filter(|compared| time > compared.time)
        .map(|compared| DaiGapCause::AfterComparedTime {
            sensor: compared.sensor,
            value: compared.value,
            time: compared.time,
        })
}

/// Returns whether the bindings `bindings`, each in effect over `[start,
/// effective end)`, cover every time of the closed window `[from, to]`.
fn covers(bindings: &[(i64, BindingRow)], from: i64, to: i64) -> bool {
    let mut spans: Vec<(i64, i64)> = bindings
        .iter()
        .map(|(start, row)| (*start, row.effective_end()))
        .collect();
    spans.sort_unstable();
    let mut covered_to = from;
    for (start, end) in spans {
        if start > covered_to {
            return false;
        }
        covered_to = covered_to.max(end);
        if covered_to > to {
            return true;
        }
    }
    false
}

/// Returns the IP subject id of `ip` at `site`: `ip:<site>/<IP>` for a
/// multi-site customer and `ip` in one of its internal networks, else
/// `ip:<IP>`, whether device identification is on or off.
fn ip_subject(view: &CustomerView, site: &str, ip: IpAddr) -> String {
    site_ip_subject(view.multi_site && view.is_internal(ip), site, ip)
}

/// Returns the IP subject id of `ip` at `site`: `ip:<site>/<IP>` if
/// `scoped`, else `ip:<IP>`.
///
/// The subjects stored with logons are scoped only while device identification
/// is on, unlike those of [`ip_subject`].
pub(super) fn site_ip_subject(scoped: bool, site: &str, ip: IpAddr) -> String {
    if scoped {
        format!("ip:{site}/{ip}")
    } else {
        format!("ip:{ip}")
    }
}

#[cfg(test)]
mod certainty_tests {
    use super::super::device::Identifier;
    use super::*;

    fn binding(kind: DaiObservationKind) -> BindingRow {
        BindingRow {
            end: None,
            device: Uuid::nil(),
            evidence_kind: super::super::kind_number(kind),
            evidence_identifier: Identifier::mac("02:00:00:00:00:09"),
            server_id: None,
            last_strong: 10,
            inactivity: 100,
            end_estimated: false,
            exclusion_close: false,
            tentative: false,
            device_by_ndp: false,
            lease_end: Some(50),
            dhcpv6_client: None,
            endpoint: None,
            shared_mac: false,
        }
    }

    #[test]
    fn certainty_checks_leases_coverage_tails_conflicts_and_subjects() {
        for kind in [
            DaiObservationKind::DhcpLease,
            DaiObservationKind::Dhcpv6Lease,
            DaiObservationKind::RadiusSession,
        ] {
            let rows = [(0, binding(kind))];
            assert_eq!(
                certainty(
                    DaiSubjectKind::Device,
                    true,
                    &rows,
                    (0, 49),
                    20,
                    false,
                    false
                ),
                Some(DaiCertainty::High)
            );
            assert_eq!(
                certainty(
                    DaiSubjectKind::Device,
                    true,
                    &rows,
                    (0, 49),
                    20,
                    true,
                    false
                ),
                Some(DaiCertainty::Low)
            );
            assert_eq!(
                certainty(
                    DaiSubjectKind::Device,
                    true,
                    &rows,
                    (-1, 49),
                    20,
                    false,
                    false
                ),
                Some(DaiCertainty::Low)
            );
            assert_eq!(
                certainty(
                    DaiSubjectKind::Device,
                    true,
                    &rows,
                    (11, 11),
                    200,
                    false,
                    false
                ),
                Some(DaiCertainty::Low)
            );
            assert_eq!(
                certainty(
                    DaiSubjectKind::EvidenceGap,
                    true,
                    &rows,
                    (0, 0),
                    20,
                    false,
                    false
                ),
                Some(DaiCertainty::Low)
            );
            for kind in [
                DaiSubjectKind::Ip,
                DaiSubjectKind::EvidenceGap,
                DaiSubjectKind::Ambiguous,
            ] {
                assert_eq!(
                    certainty(kind, false, &rows, (0, 0), 20, false, false),
                    None
                );
            }
        }
    }

    #[test]
    fn certainty_for_gap_and_ambiguous_windows_depends_on_the_subject() {
        let rows = [(0, binding(DaiObservationKind::DhcpLease))];
        for (kind, device_subject, expected) in [
            (DaiSubjectKind::EvidenceGap, true, Some(DaiCertainty::Low)),
            (DaiSubjectKind::EvidenceGap, false, None),
            (DaiSubjectKind::Ambiguous, false, None),
        ] {
            assert_eq!(
                certainty(kind, device_subject, &rows, (0, 20), 20, false, false),
                expected,
                "{kind:?}, device_subject={device_subject}"
            );
        }
    }

    #[test]
    fn certainty_rejects_expired_leases_and_weak_bindings() {
        for kind in [
            DaiObservationKind::DhcpLease,
            DaiObservationKind::Dhcpv6Lease,
        ] {
            let mut row = binding(kind);
            for expiry in [None, Some(0), Some(49)] {
                row.lease_end = expiry;
                assert_eq!(
                    certainty(
                        DaiSubjectKind::Device,
                        true,
                        &[(0, row.clone())],
                        (49, 49),
                        50,
                        false,
                        false
                    ),
                    Some(DaiCertainty::Low)
                );
            }
        }
        let arp = binding(DaiObservationKind::ArpPair);
        assert_eq!(
            certainty(
                DaiSubjectKind::Device,
                true,
                &[(0, arp.clone())],
                (0, 0),
                20,
                false,
                false
            ),
            Some(DaiCertainty::Low)
        );
        assert_eq!(
            certainty(
                DaiSubjectKind::Device,
                true,
                &[(0, arp.clone())],
                (0, 20),
                20,
                false,
                false
            ),
            Some(DaiCertainty::Low)
        );
        let mut dhcp = binding(DaiObservationKind::DhcpLease);
        dhcp.end = Some(10);
        assert_eq!(
            certainty(
                DaiSubjectKind::Device,
                true,
                &[(0, dhcp), (10, arp)],
                (0, 20),
                20,
                false,
                false
            ),
            Some(DaiCertainty::Low)
        );
        assert_eq!(
            certainty(DaiSubjectKind::Device, true, &[], (0, 20), 20, false, false),
            Some(DaiCertainty::Low)
        );
    }
}
