//! Slot application: turning a sensor's queued (`dai pending`) observations
//! into devices, bindings and device attributes.
//!
//! One call takes up to `max_count` pending rows of one (sensor, slot) in
//! apply order, applies them by the rules of
//! [`Store::apply_dai_slot`](crate::Store::apply_dai_slot), deletes them,
//! recomputes the earliest pending slot of every (sensor, kind) it took rows
//! of, and sets the sensor's resolver point, all in one optimistic
//! transaction retried from the start on a commit conflict.
//!
//! The rules read only the pending row (body, first seen, last seen), never
//! `dai observations` or the summaries.

mod choice;
mod dhcpv6;
mod lease;
mod logon;
mod radius;
mod report;
mod sighting;
mod ticket;

use std::{
    cell::{Cell, OnceCell, RefCell},
    collections::{BTreeMap, BTreeSet, HashMap},
    net::IpAddr,
};

use anyhow::{Context, Result, bail};
use review_protocol::types::{
    DaiChannel, DaiDhcpMsg, DaiObservationBody, DaiObservationKind, DaiSide, DaiSoftwareSource,
};
use uuid::Uuid;

pub(super) mod arp;
pub(super) mod ndp;

use self::{
    arp::{ArpSwitch, LeaseSwitch, LiveStep, Pair, Says},
    lease::{LeaseSpan, LeaseWindow, NewSwitch, leases_of, step_of},
    sighting::{LeasedAddress, LeasedBefore},
};
pub(super) use self::{
    choice::ChoiceSeen,
    report::{ReportTime, ReportsApplied},
    ticket::TicketApplied,
};
use super::{
    Dai, DaiSettings, FIVE_MINUTES, KINDS, KeyWriter, SensorSite, Txn,
    binding::{Bindings, Claim, NewBinding},
    change_feed::{FeedChange, is_learning, is_learning_since},
    classify::Classifier,
    cursor::{decode_pair_key, pair_key},
    customer_key,
    device::{
        ArpDecision, BindingRow, ChangeSource, DeviceEdits, EarlierOwner, EvidenceRow, Identifier,
        IdentifierKind, IdentifierRow, IpStateLock, NameSource, OrderKey, SeenTimes, ServiceRow,
        address_key, decode_evidence_key, evidence_key, is_binding_evidence, machine_account,
        resolver_point_key, secs_to_nanos, service_key, software_key, valid_mac,
    },
    host_evidence::{DcMachine, report_order},
    kind_number,
    lease::{LeaseRecord, ReplyRow},
    observation::{DaiCounterKind, IdHash, SeenRow, body_kind, decode_pending_key, merge_body},
    view::sites_in_use,
};
use crate::{EXCLUSIVE, HostNetworkGroup, OwnedNetworkTable};

/// The default number of pending rows one
/// [`Store::apply_dai_slot`](crate::Store::apply_dai_slot) call applies.
pub const DAI_APPLY_DEFAULT_MAX_COUNT: usize = 500;
/// The Kerberos message type of an AS-REP.
const KRB_AS_REP: u8 = 11;
/// The Kerberos pre-authentication type of an encrypted timestamp.
const KRB_PREAUTH_ENC_TIMESTAMP: u8 = 2;
/// The binding evidence kinds whose bindings a verified O4's machine
/// account attaches to and extends.
const MACHINE_ACCOUNT_BINDING_KINDS: [DaiObservationKind; 4] = [
    DaiObservationKind::DhcpLease,
    DaiObservationKind::RadiusSession,
    DaiObservationKind::Dhcpv6Lease,
    DaiObservationKind::EndpointReport,
];

/// A sensor with pending observations and its earliest pending slot start,
/// any kind.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiPendingHead {
    /// The sensor name.
    pub sensor: String,
    /// The earliest slot start among the sensor's pending observations, in
    /// nanoseconds since the UNIX epoch.
    pub slot_start: i64,
}

#[cfg(test)]
thread_local! {
    /// A hook the tests run once, in the thread that set it, right before
    /// the next slot application in that thread commits.
    static BEFORE_APPLY_COMMIT: std::cell::RefCell<Option<super::TestHook>> =
        const { std::cell::RefCell::new(None) };
    /// A hook the tests run once, in the thread that set it, in the next
    /// slot application in that thread, right after its scan of the slot's
    /// pending rows.
    static APPLY_SCANNED: std::cell::RefCell<Option<super::TestHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Sets the hook the next slot application in this thread runs before it
/// commits.
#[cfg(test)]
pub(super) fn set_before_apply_commit_hook(hook: super::TestHook) {
    BEFORE_APPLY_COMMIT.with(|cell| *cell.borrow_mut() = Some(hook));
}

/// Sets the hook the next slot application in this thread runs after its
/// scan of the slot's pending rows.
#[cfg(test)]
pub(super) fn set_apply_scanned_hook(hook: super::TestHook) {
    APPLY_SCANNED.with(|cell| *cell.borrow_mut() = Some(hook));
}

/// Returns the byte a `dai software strings` key holds for `side`.
pub(super) fn side_number(side: DaiSide) -> u8 {
    match side {
        DaiSide::Client => 0,
        DaiSide::Server => 1,
    }
}

/// Returns the byte a `dai software strings` key holds for `source`.
pub(super) fn software_source_number(source: DaiSoftwareSource) -> u8 {
    match source {
        DaiSoftwareSource::Ssh => 0,
        DaiSoftwareSource::HttpUserAgent => 1,
        DaiSoftwareSource::TlsCertSubject => 2,
    }
}

/// Returns the machine account of `body` if it is a verified O4 under
/// `settings`: an AS-REP, accepted, of pre-authentication type 2, whose
/// realm is, ignoring ASCII case, one of the customer's confirmed realms and
/// whose `cname` is one component of at least two characters ending in `$`.
fn verified_machine_account(body: &DaiObservationBody, settings: &DaiSettings) -> Option<String> {
    let DaiObservationBody::Kerberos {
        realm,
        msg_type,
        accepted,
        preauth,
        ..
    } = body
    else {
        return None;
    };
    if *msg_type != KRB_AS_REP || !*accepted || *preauth != KRB_PREAUTH_ENC_TIMESTAMP {
        return None;
    }
    if !settings
        .kerberos_preauth_realms
        .iter()
        .any(|confirmed| confirmed.eq_ignore_ascii_case(realm))
    {
        return None;
    }
    machine_account(body)
}

/// The site an observation is applied at.
enum SiteOf {
    Site(String),
    /// A relayed O1 or O31 of a multi-site customer whose relay site table has no
    /// entry for it.
    RelayUnknown,
    /// The customer has no default site.
    None,
}

/// An address an application reads or writes: its IP state, read for
/// update, and its bindings as stored and as the application leaves them.
struct Address {
    lock: IpStateLock,
    stored: BTreeMap<i64, BindingRow>,
    bindings: Bindings,
    /// Whether the application wrote an evidence row of the address.
    written: bool,
    /// The first time of the earliest evidence that made reports of the address
    /// confirmed since its bindings were last derived again.
    confirmed_from: Option<i64>,
    /// What its evidence has, once read.
    facts: OnceCell<EvidenceFacts>,
    /// Its leases, once read, until an O31 row is written.
    leases: OnceCell<Vec<LeaseSpan>>,
    /// The evidence its leases showed devices by before the application changed any, once
    /// noted (see `sighting`).
    leased: LeasedBefore,
    /// The evidence rows of its leases that were applied or decided, each with the number
    /// of the observation that did that last.
    recorded: BTreeMap<OrderKey, u64>,
    /// The time from which on whether an O20 or O37 switches a binding is
    /// decided anew, because an endpoint was chosen again for evidence then.
    chosen_from: Option<i64>,
}

impl Address {
    /// Notes that the application wrote the evidence row `row` of the address.
    fn wrote(&mut self, row: &EvidenceRow) {
        self.written = true;
        if let Some(facts) = self.facts.get_mut() {
            facts.add(row);
        }
        if LeaseRecord::of(&row.body).is_some() {
            self.leases.take();
        }
    }
}

/// The addresses one application touched, keyed by (site, IP).
#[derive(Default)]
struct Addresses(HashMap<(String, IpAddr), Address>);

/// The evidence row an application wrote.
struct Indexed {
    /// The row of the same slot, kind and identifier hash the application
    /// merged into, with its last seen time, if there was one.
    stored: Option<(i64, EvidenceRow)>,
    /// The key of the row written.
    key: Vec<u8>,
    /// The row written.
    row: EvidenceRow,
}

/// How a verified O4, or a machine account a domain controller logged, is applied.
#[derive(Clone, Copy, Eq, PartialEq)]
enum O4Mode {
    /// Replayed by a recomputation: it moves the binding's last strong
    /// evidence time unless its machine account belongs to another device
    /// (as applying it in order would, attaching an unowned account first),
    /// and writes nothing else.
    Replay,
    /// Applied: it attaches its machine account, records a conflict and
    /// confirms; `extend` tells whether it also moves the binding's last
    /// strong evidence time, which a late O4 does not: the recomputation
    /// already moved it, or, for the same O4 applied again, nothing does.
    Live { extend: bool },
}

/// What one application reads once: the customer, its settings, its relay
/// site table, whether it is multi-site, its internal networks, and the
/// sensor's assignment at the slot start.
struct Env<'e> {
    dai: &'e Dai<'e>,
    txn: &'e Txn<'e>,
    customer: u32,
    settings: DaiSettings,
    relays: HashMap<(IpAddr, IpAddr), String>,
    multi_site: bool,
    internal: Vec<HostNetworkGroup>,
    /// The site of the sensor and those of its listed channels, or `None` if the
    /// customer has no default site.
    assignment: Option<SensorSite>,
    now: i64,
    classifier: Classifier,
    /// How many observations were applied.
    applied: Cell<u64>,
    /// The sites and MACs O37s had excluded.
    excluded: RefCell<BTreeSet<(String, [u8; 6])>>,
}

/// One pending row being applied.
struct Pending<'p> {
    sensor: &'p str,
    slot_start: i64,
    kind: DaiObservationKind,
    hash: &'p IdHash,
    /// The channel the observation names, which decides its site only: evidence
    /// of one site is merged whatever its channel.
    channel: Option<&'p DaiChannel>,
    order: OrderKey,
    row: &'p SeenRow,
}

/// An evidence row of the same slot, kind and identifier hash as a pending
/// observation, as found before applying it.
struct Found {
    key: Box<[u8]>,
    last_seen: i64,
    row: EvidenceRow,
}

/// What a recomputation replays at a time.
enum Replayed {
    /// An evidence row with its last seen time.
    Evidence(i64, Box<EvidenceRow>),
    /// A report of the endpoint.
    Report { endpoint: Uuid, at: ReportTime },
    /// The endpoint had the address at another site from then on.
    Moved { endpoint: Uuid },
    /// A machine account a domain controller logged.
    DcMachine(DcMachine),
}

impl<'e> Env<'e> {
    /// Reads, within `txn`, what an application of `sensor`'s slot starting
    /// at `slot_start` for `customer` reads once: first the customer's guard
    /// for update, without incrementing it, then the settings, the sites,
    /// the relay site table and the sensor's assignment.
    fn new(
        dai: &'e Dai<'e>,
        txn: &'e Txn<'e>,
        customer: u32,
        sensor: &str,
        slot_start: i64,
        now: i64,
    ) -> Result<Self> {
        txn.get_for_update_cf(dai.guard.cf, customer_key(customer), EXCLUSIVE)
            .map_err(anyhow::Error::from)?;
        let settings = dai.stored_settings(txn, customer)?.unwrap_or_default();
        let multi_site = dai.is_multi_site_in(txn, customer)?;
        let relays = dai
            .relay_entries(txn, customer)?
            .into_iter()
            .map(|entry| ((entry.dhcp_server, entry.giaddr), entry.site))
            .collect();
        let assignment = dai.assignment_at(txn, customer, sensor, slot_start)?;
        let internal = OwnedNetworkTable::open(dai.db)
            .context("customer network table must be present")?
            .get_with(txn, customer)?
            .map_or_else(Vec::new, |set| set.internal_groups());
        Ok(Self {
            dai,
            txn,
            customer,
            settings,
            relays,
            multi_site,
            internal,
            assignment,
            now,
            classifier: Classifier::new(now),
            applied: Cell::new(0),
            excluded: RefCell::default(),
        })
    }

    /// Reads, within `txn`, what replaying the binding evidence of an
    /// address of `customer` reads: the customer's guard for update, without
    /// incrementing it, and the settings. A replay applies no observation
    /// at a site, so it reads no site.
    fn for_replay(dai: &'e Dai<'e>, txn: &'e Txn<'e>, customer: u32, now: i64) -> Result<Self> {
        txn.get_for_update_cf(dai.guard.cf, customer_key(customer), EXCLUSIVE)
            .map_err(anyhow::Error::from)?;
        let settings = dai.stored_settings(txn, customer)?.unwrap_or_default();
        Ok(Self {
            dai,
            txn,
            customer,
            settings,
            relays: HashMap::new(),
            multi_site: false,
            internal: Vec::new(),
            assignment: None,
            now,
            classifier: Classifier::new(now),
            applied: Cell::new(0),
            excluded: RefCell::default(),
        })
    }

    /// Returns the site an observation of `body` that names `channel` is applied
    /// at.
    fn site_of(&self, body: &DaiObservationBody, channel: Option<&DaiChannel>) -> SiteOf {
        let relay = match body {
            DaiObservationBody::DhcpLease {
                server_ip, giaddr, ..
            } if !giaddr.is_unspecified() => Some((*server_ip, *giaddr)),
            DaiObservationBody::Dhcpv6Lease {
                server_ip,
                link_addr: Some(link),
                ..
            } if !link.is_unspecified() => Some((*server_ip, *link)),
            _ => None,
        };
        if let Some((server, link)) = relay {
            if (!matches!(body, DaiObservationBody::Dhcpv6Lease { .. }) || !server.is_multicast())
                && let Some(site) = self.relays.get(&(server, link))
            {
                return SiteOf::Site(site.clone());
            }
            if self.multi_site {
                return SiteOf::RelayUnknown;
            }
        }
        match &self.assignment {
            Some(assignment) => SiteOf::Site(assignment.observation_site(channel).to_string()),
            None => SiteOf::None,
        }
    }

    /// Returns the inactivity time, in nanoseconds, of a binding an ACK with
    /// `lease_secs` starts.
    fn inactivity(&self, lease_secs: Option<u32>) -> i64 {
        match lease_secs {
            Some(lease) if lease != 0 => secs_to_nanos(
                u64::from(lease).saturating_mul(u64::from(self.settings.inactivity_multiplier)),
            ),
            _ => secs_to_nanos(self.settings.no_lease_inactivity_secs),
        }
    }

    /// Returns the address (`site`, `ip`), reading its IP state for update
    /// and then its bindings the first time.
    ///
    /// Retention removes an IP state whose order key is old enough even
    /// while a binding of the address and the evidence a recomputation may
    /// replay are kept. An address that has stored bindings but no IP state
    /// therefore takes, as the order key it decides lateness from, the
    /// latest order key among its stored binding evidence, machine accounts of
    /// domain controllers and reports, so late binding evidence still replays what
    /// came after it.
    fn address<'a>(
        &self,
        addresses: &'a mut Addresses,
        site: &str,
        ip: IpAddr,
    ) -> Result<&'a mut Address> {
        let key = (site.to_string(), ip);
        if !addresses.0.contains_key(&key) {
            let mut lock = self.dai.lock_ip_state(self.txn, self.customer, site, ip)?;
            let stored = self.dai.bindings_in(self.txn, self.customer, site, ip)?;
            if lock.current.is_none() && !stored.is_empty() {
                for (order, _, _) in self.stored_evidence(site, ip)?.replayed {
                    lock.raise(order);
                }
                let address = (self.customer, site, ip);
                for row in self.dai.report_rows(self.txn, address)? {
                    lock.raise(report_order(row.endpoint, row.last)?);
                }
                for machine in self.dai.dc_machine_rows(self.txn, address)? {
                    lock.raise(machine.order()?);
                }
            }
            let bindings = Bindings(
                stored.clone(),
                self.dai
                    .shared_intervals(self.txn, self.customer, site, ip)?,
            );
            addresses.0.insert(
                key.clone(),
                Address {
                    lock,
                    stored,
                    bindings,
                    written: false,
                    confirmed_from: None,
                    facts: OnceCell::new(),
                    leases: OnceCell::new(),
                    leased: LeasedBefore::new(),
                    recorded: BTreeMap::new(),
                    chosen_from: None,
                },
            );
        }
        Ok(addresses
            .0
            .get_mut(&key)
            .expect("the address was inserted above"))
    }

    /// Writes the bindings and IP states of every address the application
    /// changed, and what the leases there show.
    fn flush(&self, addresses: Addresses) -> Result<()> {
        let mut leased = Vec::new();
        for ((site, ip), mut address) in addresses.0 {
            if self
                .stored_evidence(&site, ip)?
                .replayed
                .iter()
                .any(|(_, _, r)| matches!(r.body, DaiObservationBody::RadiusSession { .. }))
            {
                self.recompute_address(&mut address, &site, ip, i64::MIN, None)?;
            }
            let changed = self.dai.write_bindings(
                self.txn,
                self.customer,
                &site,
                ip,
                &address.stored,
                &address.bindings.0,
            )?;
            if changed || address.written || address.lock.current != address.lock.stored {
                self.dai.write_ip_state(self.txn, &address.lock)?;
            }
            leased.extend(LeasedAddress::of(site, ip, address));
        }
        self.record_sightings(&leased)
    }

    /// Applies one pending row, and appends what it changed to the
    /// customer's change feed unless the observation falls in the customer's
    /// learning period. A conflict it opened is appended even then.
    ///
    /// What a replay it causes changes is not among them.
    fn apply(&self, addresses: &mut Addresses, pending: &Pending<'_>) -> Result<()> {
        let site = match self.site_of(&pending.row.body, pending.channel) {
            SiteOf::Site(site) => site,
            SiteOf::RelayUnknown => {
                return self.dai.add_counter(
                    self.txn,
                    self.customer,
                    DaiCounterKind::RelaySiteUnknown,
                    self.now,
                    1,
                );
            }
            SiteOf::None => {
                tracing::warn!(
                    "deleting a pending DAI observation of sensor {:?} unapplied: customer {} \
                     has no default site",
                    pending.sensor,
                    self.customer
                );
                return self.dai.add_counter(
                    self.txn,
                    self.customer,
                    DaiCounterKind::NotApplied,
                    self.now,
                    1,
                );
            }
        };
        self.applied.set(self.applied.get().saturating_add(1));
        let mut edits = DeviceEdits::default();
        // The changes other than those of the devices edited.
        let mut found = Vec::new();
        let row = pending.row;
        self.dai.count_ip_os(
            self.txn,
            self.customer,
            &site,
            &row.body,
            row.first_seen,
            &self.classifier,
        )?;
        match &row.body {
            DaiObservationBody::DhcpLease { .. } => {
                self.apply_lease(addresses, &mut edits, &site, pending)?;
            }
            DaiObservationBody::Kerberos { client_ip, .. } => {
                let indexed =
                    self.apply_kerberos(addresses, &mut edits, &site, *client_ip, pending)?;
                found.extend(self.apply_account(addresses, &site, pending, Some(indexed))?);
            }
            DaiObservationBody::Ntlm { ip, .. } => {
                let indexed = self.apply_ntlm(addresses, &mut edits, &site, *ip, pending)?;
                found.extend(self.apply_account(addresses, &site, pending, Some(indexed))?);
            }
            DaiObservationBody::AccountString { .. } => {
                found.extend(self.apply_account(addresses, &site, pending, None)?);
            }
            DaiObservationBody::DhcpServer { .. }
            | DaiObservationBody::Service { .. }
            | DaiObservationBody::SoftwareString { .. }
            | DaiObservationBody::DnsName { .. }
            | DaiObservationBody::MdnsAdvert { .. }
            | DaiObservationBody::SynFingerprint { .. }
            | DaiObservationBody::NbnsLlmnrName { .. }
            | DaiObservationBody::SsdpAdvert { .. } => {
                found = self.apply_attribute(addresses, &mut edits, &site, pending)?;
            }
            DaiObservationBody::ArpPair { .. } | DaiObservationBody::NeighborDiscovery { .. } => {
                self.apply_pair(addresses, &mut edits, &site, pending)?;
            }
            DaiObservationBody::RadiusSession { .. } => {
                found.extend(self.apply_radius(addresses, &mut edits, &site, pending)?);
            }
            DaiObservationBody::Dhcpv6Lease { .. } => {
                self.apply_dhcpv6(addresses, &mut edits, &site, pending)?;
            }
            DaiObservationBody::IpActivity { .. } => {}
            DaiObservationBody::DhcpFingerprint { mac, .. } => {
                self.apply_fingerprint(&mut edits, *mac, row)?;
            }
        }
        self.rebind_confirmed(addresses)?;
        let observed_at = pending.order.time;
        let mut changes = edits.flush_collecting(
            self.dai,
            self.txn,
            self.customer,
            ChangeSource::Observation(kind_number(pending.kind)),
            observed_at,
            &self.classifier,
        )?;
        if is_learning(&self.settings, observed_at) {
            return Ok(());
        }
        changes.extend(found);
        self.dai
            .append_changes(self.txn, self.customer, self.now, observed_at, changes)
    }

    /// Stores the DHCP fingerprint `row` of `mac`, which needs no binding.
    fn apply_fingerprint(
        &self,
        edits: &mut DeviceEdits,
        mac: [u8; 6],
        row: &SeenRow,
    ) -> Result<()> {
        let mac = super::observed::mac_text(mac);
        let observed = super::observed::ObservedRow {
            body: row.body.clone(),
            first_seen: row.first_seen,
            last_seen: row.last_seen,
        };
        if self
            .dai
            .write_fingerprint(self.txn, self.customer, &mac, &observed)?
            && let Some(device) = self.dai.fingerprint_holder(self.txn, self.customer, &mac)?
        {
            self.inputs_changed(edits, device)?;
        }
        Ok(())
    }

    /// Applies an O5 at (`site`, `ip`): indexes its evidence and confirms
    /// the device of its covering binding. Returns its evidence row as
    /// indexed.
    fn apply_ntlm(
        &self,
        addresses: &mut Addresses,
        edits: &mut DeviceEdits,
        site: &str,
        ip: IpAddr,
        pending: &Pending<'_>,
    ) -> Result<Indexed> {
        let (first, last) = (pending.row.first_seen, pending.row.last_seen);
        let address = self.address(addresses, site, ip)?;
        let indexed = self.index_evidence(address, site, ip, pending, false)?;
        if let Some(device) = covering_device(address, first, last) {
            self.touch(edits, device, first, last)?;
        }
        Ok(indexed)
    }

    /// Records that `account` used `device` from `first` to `last`, as an
    /// observation at `observed_at` shows, and returns the change it is that
    /// it had not before. That is none in the account's learning period.
    fn account_use(
        &self,
        account: Uuid,
        device: Uuid,
        (first, last): (i64, i64),
        observed_at: i64,
    ) -> Result<Option<FeedChange>> {
        self.dai.use_account_device(
            self.txn,
            self.customer,
            (account, device),
            (first, last),
            observed_at,
        )
    }

    /// Returns whether an observation at `observed_at` falls in the learning
    /// period of `device`, as every one does if the device has no row.
    fn is_device_learning(
        &self,
        edits: &mut DeviceEdits,
        device: Uuid,
        observed_at: i64,
    ) -> Result<bool> {
        Ok(edits
            .get(self.dai, self.txn, self.customer, device)?
            .is_none_or(|edit| is_learning_since(edit.row.created, observed_at)))
    }

    /// Applies an address-bound attribute or name through its covering binding,
    /// and returns the changes that the device's services and SSH server
    /// software it had not shown before are. Those are none in the device's
    /// learning period.
    fn apply_attribute(
        &self,
        addresses: &mut Addresses,
        edits: &mut DeviceEdits,
        site: &str,
        pending: &Pending<'_>,
    ) -> Result<Vec<FeedChange>> {
        let row = pending.row;
        let (first, last) = (row.first_seen, row.last_seen);
        let observed_at = pending.order.time;
        let mut changes = Vec::new();
        match &row.body {
            DaiObservationBody::DhcpServer { server_ip, .. } => {
                let address = self.address(addresses, site, *server_ip)?;
                if let Some(device) = covering_device(address, first, last)
                    && let Some(edit) = edits.get(self.dai, self.txn, self.customer, device)?
                {
                    edit.touch(first, last);
                    edit.set_dhcp_server(last);
                }
            }
            DaiObservationBody::Service {
                server_ip,
                port,
                proto,
                external_client,
            } => {
                let address = self.address(addresses, site, *server_ip)?;
                if let Some(device) = covering_device(address, first, last) {
                    self.touch(edits, device, first, last)?;
                    if self.widen_service(device, *port, *proto, *external_client, first, last)? {
                        self.inputs_changed(edits, device)?;
                        if !self.is_device_learning(edits, device, observed_at)? {
                            changes.push(FeedChange::ServiceNew {
                                device,
                                port: *port,
                                protocol: *proto,
                            });
                        }
                    }
                }
            }
            DaiObservationBody::SoftwareString {
                ip,
                side,
                source,
                text,
            } => {
                let address = self.address(addresses, site, *ip)?;
                if let Some(device) = covering_device(address, first, last) {
                    self.touch(edits, device, first, last)?;
                    let key = software_key(
                        self.customer,
                        device,
                        side_number(*side),
                        software_source_number(*source),
                        text,
                    );
                    if self.widen_times(device, &key, first, last)? {
                        self.inputs_changed(edits, device)?;
                        if (*side, *source) == (DaiSide::Server, DaiSoftwareSource::Ssh)
                            && !self.is_device_learning(edits, device, observed_at)?
                        {
                            let versions = self.dai.new_ssh_server_versions(
                                self.txn,
                                self.customer,
                                device,
                                self.classifier.matcher(self.dai, self.txn)?,
                                text,
                            )?;
                            changes.extend(versions.into_iter().map(|(product, version)| {
                                FeedChange::SoftwareVersionNew {
                                    device,
                                    product,
                                    version,
                                }
                            }));
                        }
                    }
                }
            }
            DaiObservationBody::DnsName { ip, .. }
            | DaiObservationBody::MdnsAdvert { ip, .. }
            | DaiObservationBody::SynFingerprint { ip, .. }
            | DaiObservationBody::NbnsLlmnrName { ip, .. }
            | DaiObservationBody::SsdpAdvert { ip, .. } => {
                self.apply_observed(addresses, edits, site, *ip, row)?;
            }
            _ => {}
        }
        Ok(changes)
    }

    fn apply_observed(
        &self,
        addresses: &mut Addresses,
        edits: &mut DeviceEdits,
        site: &str,
        ip: IpAddr,
        row: &SeenRow,
    ) -> Result<()> {
        use review_protocol::types::{DaiDnsNameSource, DaiLocalNameSource};

        use super::observed::{AttributeRow, ObservedRow, mac_text};
        let (first, last) = (row.first_seen, row.last_seen);
        let address = self.address(addresses, site, ip)?;
        let Some(device) = covering_device(address, first, last) else {
            return Ok(());
        };
        let mut attribute = false;
        let mut touch = true;
        let name = match &row.body {
            DaiObservationBody::DnsName { name, source, .. } => Some((
                name,
                match source {
                    DaiDnsNameSource::Query => NameSource::DnsQuery,
                    DaiDnsNameSource::Canonical => NameSource::DnsCanonical,
                    DaiDnsNameSource::Ptr => NameSource::DnsPtr,
                },
            )),
            DaiObservationBody::MdnsAdvert {
                host,
                services,
                txt,
                ..
            } => {
                attribute = !services.is_empty() || !txt.is_empty();
                Some((host, NameSource::Mdns))
            }
            DaiObservationBody::NbnsLlmnrName { name, source, .. } => Some((
                name,
                match source {
                    DaiLocalNameSource::Nbns => NameSource::Nbns,
                    DaiLocalNameSource::Llmnr => NameSource::Llmnr,
                },
            )),
            DaiObservationBody::SynFingerprint { mac, .. } => {
                attribute = true;
                touch = false;
                if let Some(mac) = mac
                    && let Some(edit) = edits.get(self.dai, self.txn, self.customer, device)?
                {
                    touch = edit
                        .row
                        .identifiers
                        .contains(&Identifier::mac(&mac_text(*mac)));
                }
                None
            }
            DaiObservationBody::SsdpAdvert { .. } => {
                attribute = true;
                None
            }
            _ => None,
        };
        if touch {
            self.touch(edits, device, first, last)?;
        }
        if let Some((name, source)) = name
            && !name.is_empty()
            && let Some(edit) = edits.get(self.dai, self.txn, self.customer, device)?
        {
            edit.add_name(name, source, last);
        }
        if attribute {
            let added = self.dai.write_attribute(
                self.txn,
                self.customer,
                device,
                &AttributeRow {
                    observed: ObservedRow {
                        body: row.body.clone(),
                        first_seen: first,
                        last_seen: last,
                    },
                    site: site.to_string(),
                    ip,
                },
            )?;
            if added {
                self.inputs_changed(edits, device)?;
            }
        }
        Ok(())
    }

    /// Widens the first and last seen times of `device` and returns it to
    /// active if it is not seen.
    fn touch(&self, edits: &mut DeviceEdits, device: Uuid, first: i64, last: i64) -> Result<()> {
        if let Some(edit) = edits.get(self.dai, self.txn, self.customer, device)? {
            edit.touch(first, last);
        }
        Ok(())
    }

    /// Has `device` computed again when the edits are written.
    fn inputs_changed(&self, edits: &mut DeviceEdits, device: Uuid) -> Result<()> {
        if let Some(edit) = edits.get(self.dai, self.txn, self.customer, device)? {
            edit.mark_inputs_changed();
        }
        Ok(())
    }

    /// Writes the evidence row of `pending` at (`site`, `ip`), merging it
    /// into the row of the same slot, kind and identifier hash if there is
    /// one, which keeps the decisions it recorded, whose it is among them, and
    /// returns what it wrote and the row it merged into.
    fn index_evidence(
        &self,
        address: &mut Address,
        site: &str,
        ip: IpAddr,
        pending: &Pending<'_>,
        verified: bool,
    ) -> Result<Indexed> {
        let existing = self.find_evidence(site, ip, pending)?;
        self.store_evidence(address, site, ip, pending, verified, existing)
    }

    /// Returns the evidence row of the same slot, kind and identifier hash
    /// as `pending` at (`site`, `ip`), with its key and last seen time, if
    /// there is one.
    fn find_evidence(
        &self,
        site: &str,
        ip: IpAddr,
        pending: &Pending<'_>,
    ) -> Result<Option<Found>> {
        let prefix = || KeyWriter::default().u32(self.customer).str(site).ip(ip);
        let from = prefix().i64(pending.slot_start).finish();
        let to = prefix()
            .i64(pending.slot_start.saturating_add(FIVE_MINUTES))
            .finish();
        for (key, _) in Dai::scan_range(&self.dai.evidence, self.txn, &from, &to)? {
            let decoded = decode_evidence_key(&key)?;
            if decoded.kind != pending.kind || decoded.hash != *pending.hash {
                continue;
            }
            let Some(stored) = Dai::get_row::<EvidenceRow>(self.txn, &self.dai.evidence, &key)?
            else {
                continue;
            };
            if stored.slot_start == pending.slot_start {
                return Ok(Some(Found {
                    key,
                    last_seen: decoded.last_seen,
                    row: stored,
                }));
            }
        }
        Ok(None)
    }

    /// Writes the evidence row of `pending` at (`site`, `ip`), merging it
    /// into `existing`, the row [`find_evidence`](Self::find_evidence)
    /// returned, if there is one, which keeps the decisions it recorded.
    fn store_evidence(
        &self,
        address: &mut Address,
        site: &str,
        ip: IpAddr,
        pending: &Pending<'_>,
        verified: bool,
        existing: Option<Found>,
    ) -> Result<Indexed> {
        let row = pending.row;
        let tells_of_lease = matches!(
            pending.kind,
            DaiObservationKind::Dhcpv6Lease | DaiObservationKind::NeighborDiscovery
        );
        if tells_of_lease {
            self.note_leases(address, site, ip)?;
        }
        let (merged, last_seen) = if let Some(found) = &existing {
            let stored = &found.row;
            Dai::delete_row(self.txn, &self.dai.evidence, &found.key)?;
            (
                EvidenceRow {
                    slot_start: pending.slot_start,
                    sensor: pending.sensor.to_string(),
                    body: merge_body(&stored.body, &row.body),
                    first_seen: stored.first_seen.min(row.first_seen),
                    verified: stored.verified || verified,
                    logon: stored.logon.clone(),
                    arp: stored.arp,
                    exclusion_end: None,
                    choice: stored.choice,
                    duid_endpoint: stored.duid_endpoint,
                    reply: stored.reply,
                },
                found.last_seen.max(row.last_seen),
            )
        } else {
            // Whose a Reply is `decide_reply` decides once it is stored.
            let reply = match (LeaseRecord::of(&row.body), &row.body) {
                (
                    Some((LeaseRecord::Given, _)),
                    DaiObservationBody::Dhcpv6Lease { valid_lifetime, .. },
                ) => Some(ReplyRow {
                    inactivity: self.inactivity(Some(*valid_lifetime)),
                    step: None,
                }),
                _ => None,
            };
            (
                EvidenceRow {
                    slot_start: pending.slot_start,
                    sensor: pending.sensor.to_string(),
                    body: row.body.clone(),
                    first_seen: row.first_seen,
                    verified,
                    logon: None,
                    arp: None,
                    exclusion_end: None,
                    choice: self.choose(&row.body, row.first_seen)?,
                    duid_endpoint: None,
                    reply,
                },
                row.last_seen,
            )
        };
        let key = evidence_key(
            self.customer,
            site,
            ip,
            last_seen,
            pending.kind,
            pending.hash,
        );
        Dai::put_row(self.txn, &self.dai.evidence, &key, &merged)?;
        address.wrote(&merged);
        let is_as_before = existing.as_ref().is_some_and(|found| {
            (found.last_seen, found.row.first_seen) == (last_seen, merged.first_seen)
        });
        if tells_of_lease && !is_as_before {
            self.note_recorded(address, merged.order(pending.hash));
        }
        self.confirm_reports(address, site, ip, &merged, last_seen)?;
        Ok(Indexed {
            stored: existing.map(|found| (found.last_seen, found.row)),
            key,
            row: merged,
        })
    }

    /// Applies an O1.
    fn apply_lease(
        &self,
        addresses: &mut Addresses,
        edits: &mut DeviceEdits,
        site: &str,
        pending: &Pending<'_>,
    ) -> Result<()> {
        let DaiObservationBody::DhcpLease {
            time,
            msg,
            ip,
            chaddr,
            server_id,
            hostname,
            lease_secs,
            ..
        } = &pending.row.body
        else {
            return Ok(());
        };
        let time = *time;
        let mac = valid_mac(chaddr);
        let address = self.address(addresses, site, *ip)?;
        let indexed = self.index_evidence(address, site, *ip, pending, false)?;
        let existed = indexed.stored.is_some();
        let choice = indexed.row.choice;

        // The identifier steps, which concern the holder of the MAC, and then the
        // device the evidence is of.
        let claim = match (msg, &mac) {
            (DaiDhcpMsg::Ack, Some(mac)) => {
                let holder = self.ack_identifier(edits, mac, time)?;
                self.claim_of(choice, mac, time, || Ok(Some(holder)))?
            }
            _ => None,
        };

        // The binding steps. Late evidence recomputes unless it is the same
        // message applied again, which the bindings already reflect.
        if is_binding_evidence(&pending.row.body, false) {
            let late = address
                .lock
                .current
                .is_some_and(|latest| pending.order < latest);
            if late {
                if !existed {
                    self.recompute_address(address, site, *ip, time, None)?;
                }
            } else {
                match (msg, &mac, claim) {
                    (DaiDhcpMsg::Ack, Some(_), Some(claim)) => address.bindings.ack(
                        time,
                        &NewBinding {
                            claim,
                            server_id: *server_id,
                            lease_end: lease_secs.map(|secs| {
                                time.saturating_add(i64::from(secs).saturating_mul(1_000_000_000))
                            }),
                        },
                        || self.inactivity(*lease_secs),
                    ),
                    (DaiDhcpMsg::Ack, None, _) => address.bindings.invalid_ack(time),
                    (DaiDhcpMsg::Release | DaiDhcpMsg::Decline, _, _) => {
                        address.bindings.release(time, mac.as_deref(), *server_id);
                    }
                    // An ACK of no device binds nothing.
                    (DaiDhcpMsg::Ack | DaiDhcpMsg::InformAck, _, _) => {}
                }
                address.lock.raise(pending.order);
            }
        }

        if *msg == DaiDhcpMsg::InformAck && !existed {
            self.decide_switches_after(address, site, *ip, &indexed.row, pending.order)?;
        }

        // The other effects.
        let hostname = hostname.as_deref().filter(|name| !name.is_empty());
        let confirmed = match (msg, &mac) {
            (DaiDhcpMsg::Ack, _) => claim.map(|claim| claim.device),
            (DaiDhcpMsg::InformAck, Some(mac)) => {
                let bound = address
                    .bindings
                    .open_at(time)
                    .and_then(|start| address.bindings.get(start))
                    .filter(|binding| binding.evidence_identifier == Identifier::mac(mac))
                    .map(|binding| (binding.device, binding.endpoint));
                if bound.is_some() {
                    let id = Identifier::mac(mac);
                    if let Some(mut row) = self.dai.identifier_in(self.txn, self.customer, &id)?
                        && time > row.last_confirmed
                    {
                        row.last_confirmed = time;
                        self.dai
                            .put_identifier(self.txn, self.customer, &id, &row)?;
                    }
                }
                match bound {
                    None => None,
                    // The MAC that started the binding is all there is to go by.
                    Some((device, None)) if !indexed.row.has_shared_mac() => Some(device),
                    Some(_) => self.claim(choice, mac, time)?.map(|claim| claim.device),
                }
            }
            _ => None,
        };
        if let Some(device) = confirmed
            && let Some(edit) = edits.get(self.dai, self.txn, self.customer, device)?
        {
            edit.touch(time, time);
            if let Some(name) = hostname {
                edit.add_name(name, NameSource::Dhcp, time);
            }
        }
        Ok(())
    }

    /// Recomputes the bindings of `address`, that of (`site`, `ip`), for `row`,
    /// evidence with the order key `order` that binds nothing and is new or was new
    /// at a later time, if it carries a shared MAC and is late: from it on the stored
    /// rows decide whether an O20 or O37 switches a binding, those applied before it
    /// included, as in every later recomputation.
    fn decide_switches_after(
        &self,
        address: &mut Address,
        site: &str,
        ip: IpAddr,
        row: &EvidenceRow,
        order: OrderKey,
    ) -> Result<()> {
        let late = address.lock.current.is_some_and(|latest| order < latest);
        if late && row.has_shared_mac() {
            self.recompute_address(address, site, ip, order.time, None)?;
        }
        Ok(())
    }

    /// Runs the identifier steps of an ACK with the MAC `mac` at `time`
    /// (device creation, evidence aging and the MAC's last confirmed time),
    /// and returns the device that holds the MAC at `time` once they ran, which
    /// the ACK applies to unless another endpoint was using the MAC.
    ///
    /// A MAC an import removed from its device, which no device holds since,
    /// binds the device that held it at `time` if one did; from the removal
    /// on, the ACK creates a device, which holds the MAC from the removal on.
    fn ack_identifier(&self, edits: &mut DeviceEdits, mac: &str, time: i64) -> Result<Uuid> {
        let id = Identifier::mac(mac);
        let Some(mut row) = self.dai.identifier_in(self.txn, self.customer, &id)? else {
            let (device, _) = edits.create(&id, time);
            let row = IdentifierRow {
                device: Some(device),
                last_confirmed: time,
                earlier_owners: Vec::new(),
            };
            self.dai
                .put_identifier(self.txn, self.customer, &id, &row)?;
            return Ok(device);
        };
        let Some(holder) = row.device else {
            let owner = if let Some(owner) = row.owner_at(time) {
                owner
            } else {
                let (device, _) = edits.create(&id, time);
                row.device = Some(device);
                device
            };
            // Written even when unchanged: the ACK binds an earlier owner,
            // which retention keeps only while it has such a binding.
            row.last_confirmed = row.last_confirmed.max(time);
            self.dai
                .put_identifier(self.txn, self.customer, &id, &row)?;
            return Ok(owner);
        };
        let aging = secs_to_nanos(self.settings.evidence_aging_secs);
        if time > row.last_confirmed.saturating_add(aging) {
            let old = holder;
            let keeps = edits
                .get(self.dai, self.txn, self.customer, old)?
                .is_some_and(|edit| edit.row.keeps_identifiers());
            row.last_confirmed = time;
            if keeps {
                self.dai
                    .put_identifier(self.txn, self.customer, &id, &row)?;
                return Ok(old);
            }
            let (device, edit) = edits.create(&id, time);
            edit.relate(old);
            if let Some(old_edit) = edits.get(self.dai, self.txn, self.customer, old)? {
                old_edit.remove_identifier(&id);
                old_edit.relate(device);
            }
            row.earlier_owners.push(EarlierOwner {
                device: old,
                left: time,
            });
            row.device = Some(device);
            self.dai
                .put_identifier(self.txn, self.customer, &id, &row)?;
            return Ok(device);
        }
        let owner = row.owner_at(time).unwrap_or(holder);
        if time > row.last_confirmed {
            row.last_confirmed = time;
            self.dai
                .put_identifier(self.txn, self.customer, &id, &row)?;
        } else if owner != holder {
            // The ACK may bind an earlier owner, which retention keeps only
            // while it has such a binding; writing the row, unchanged, makes
            // retention removing that owner conflict with this application.
            self.dai
                .put_identifier(self.txn, self.customer, &id, &row)?;
        }
        Ok(owner)
    }

    /// Applies an O4 at (`site`, `ip`), and returns its evidence row as
    /// indexed.
    fn apply_kerberos(
        &self,
        addresses: &mut Addresses,
        edits: &mut DeviceEdits,
        site: &str,
        ip: IpAddr,
        pending: &Pending<'_>,
    ) -> Result<Indexed> {
        let body = &pending.row.body;
        let (first, last) = (pending.row.first_seen, pending.row.last_seen);
        let account = verified_machine_account(body, &self.settings);
        let verified = account.is_some();
        let address = self.address(addresses, site, ip)?;
        let indexed = self.index_evidence(address, site, ip, pending, verified)?;
        // Whether this slot's row of the same O4 already was binding
        // evidence: one first applied unverified is not reflected in the
        // bindings yet.
        let existed = indexed
            .stored
            .as_ref()
            .is_some_and(|(_, stored)| stored.verified);
        let Some(account) = account else {
            if let Some(device) = covering_device(address, first, last) {
                self.touch(edits, device, first, last)?;
            }
            return Ok(indexed);
        };
        let late = address
            .lock
            .current
            .is_some_and(|latest| pending.order < latest);
        if late {
            // The replay moves the bindings only, this O4 among them; its
            // remaining effects apply against the recomputed bindings. The
            // same O4 applied again changes no binding.
            if !existed {
                self.recompute_address(address, site, ip, pending.order.time, None)?;
            }
            self.verified_o4(
                &mut address.bindings,
                edits,
                &account,
                first,
                last,
                O4Mode::Live { extend: false },
            )?;
        } else {
            self.verified_o4(
                &mut address.bindings,
                edits,
                &account,
                first,
                last,
                O4Mode::Live { extend: true },
            )?;
            address.lock.raise(pending.order);
        }
        Ok(indexed)
    }

    /// Records that the second device of `devices` claimed `id`, which the
    /// first holds, in a verified O4, or a ticket a domain controller logged, seen
    /// from `first` to `last`, and appends the conflict this opened, if any, to the
    /// customer's change feed.
    ///
    /// It is appended during the learning period too: the same devices do not
    /// report the conflict again.
    fn open_conflict(
        &self,
        id: &Identifier,
        devices: [Uuid; 2],
        first: i64,
        last: i64,
    ) -> Result<()> {
        let opened = self.dai.record_conflict(
            self.txn,
            self.customer,
            id,
            devices,
            (first, last),
            self.now,
        )?;
        // The time of an O4's order key is its first seen time.
        self.dai.append_changes(
            self.txn,
            self.customer,
            self.now,
            first,
            opened.into_iter().collect(),
        )
    }

    /// Applies a verified O4 of the machine account `account`, or a ticket for it
    /// that a domain controller logged, seen from `first` to `last` to the
    /// `bindings` as `mode` says.
    fn verified_o4(
        &self,
        bindings: &mut Bindings,
        edits: &mut DeviceEdits,
        account: &str,
        first: i64,
        last: i64,
        mode: O4Mode,
    ) -> Result<()> {
        let id = Identifier {
            kind: IdentifierKind::MachineAccount,
            value: account.to_string(),
        };
        // A declaration truncates the binding, not the observation. Require
        // coverage up to that boundary, then keep the end capped there.
        let covering = bindings.covering(first, last).or_else(|| {
            bindings
                .1
                .iter()
                .find(|(start, _)| first < *start && *start <= last)
                .and_then(|(start, _)| bindings.covering(first, start.saturating_sub(1)))
        });
        let Some(start) = covering else {
            // Shared addresses suppress bindings, not confirmation of an
            // already-owned machine account. Never attach an unowned one
            // without a binding identifying its device.
            if mode != O4Mode::Replay
                && bindings
                    .1
                    .iter()
                    .any(|(start, end)| *start <= last && end.is_none_or(|end| first < end))
                && let Some(mut row) = self.dai.identifier_in(self.txn, self.customer, &id)?
                && let Some(device) = row.device
            {
                if last > row.last_confirmed {
                    row.last_confirmed = last;
                    self.dai
                        .put_identifier(self.txn, self.customer, &id, &row)?;
                }
                self.touch(edits, device, first, last)?;
            }
            return Ok(());
        };
        let Some(binding) = bindings.get(start) else {
            return Ok(());
        };
        let device = binding.device;
        let attaches = MACHINE_ACCOUNT_BINDING_KINDS
            .into_iter()
            .any(|kind| binding.evidence_kind == kind_number(kind))
            // What neighbor discovery showed is too weak for a machine account.
            && !binding.device_by_ndp;
        let live = mode != O4Mode::Replay;
        if attaches {
            let stored = self.dai.identifier_in(self.txn, self.customer, &id)?;
            // An account no device holds is attached like an unowned one,
            // keeping its history.
            let (stored, earlier_owners) = match stored {
                Some(row) if row.device.is_none() => (None, row.earlier_owners),
                other => (other, Vec::new()),
            };
            let owned = match stored {
                None if live => {
                    let row = IdentifierRow {
                        device: Some(device),
                        last_confirmed: last,
                        earlier_owners,
                    };
                    self.dai
                        .put_identifier(self.txn, self.customer, &id, &row)?;
                    if let Some(edit) = edits.get(self.dai, self.txn, self.customer, device)? {
                        edit.add_identifier(&id);
                    }
                    self.dai.set_machine_account_device(
                        self.txn,
                        self.customer,
                        &id.value,
                        device,
                    )?;
                    true
                }
                // Applied in order, the O4 would attach the unowned account
                // and then extend; the replay writes no identifier, but the
                // binding moves the same.
                None => true,
                Some(mut row) if row.device == Some(device) => {
                    if live && last > row.last_confirmed {
                        row.last_confirmed = last;
                        self.dai
                            .put_identifier(self.txn, self.customer, &id, &row)?;
                    }
                    true
                }
                Some(row) => {
                    if live && let Some(holder) = row.device {
                        self.open_conflict(&id, [holder, device], first, last)?;
                    }
                    false
                }
            };
            if owned && mode != (O4Mode::Live { extend: false }) {
                bindings.extend_seen(start, first, last);
            }
        }
        if live {
            self.touch(edits, device, first, last)?;
        }
        Ok(())
    }

    /// Recomputes the bindings `bindings` of (`site`, `ip`) for a late
    /// observation at `time`: deletes the bindings starting at or after the
    /// replay start and derives them again by replaying the binding evidence,
    /// the "ARP exclusion end" rows, the machine accounts domain controllers
    /// logged and the reports of the address from it, in order-key order.
    /// RADIUS replay also reconstructs account products and touches the devices
    /// its records apply to. It creates no device or account and changes no O20
    /// or O37 decision state. The caller applies the late record's remaining
    /// identifier effects against the result. It writes back the identifier row
    /// of each replayed ACK, O20, O37 or report that binds an earlier owner, so
    /// retention removing that owner conflicts with it.
    ///
    /// Evidence that carries a MAC is of the device its stored result gives,
    /// see `mac_choice`; the replay chooses no endpoint anew. An O31 Reply is of the
    /// device its stored decision gives, see `lease`; the replay decides none and
    /// reads no link.
    ///
    /// Whether an O20 or O37 switches a binding, or a `Confirmed` O37 opens one
    /// because of an earlier one, is replayed as recorded, unless a report of
    /// the address, evidence there with a MAC shared then, or `chosen_from`, if
    /// given, is at or before it: then the evidence decides it again
    /// ([`ArpSwitch::Sighted`]), and what it decides is recorded. Whether an O37
    /// switches the binding of a lease that neighbor discovery gave its device is
    /// decided again only in the `window`, if one is given, and from `chosen_from` on. The
    /// window can have the evidence decide the other O37s in it again too (see
    /// [`LeaseWindow`]). The return value tells whether that changed an evidence
    /// row, and which O37s switched a binding that the Replies after them may not follow
    /// yet. `noted` gets the evidence of the leases as it was before, unless it has it.
    ///
    /// A binding a detachment ended keeps that end: if the replay has one of the
    /// same device and identifier open at that time, that ends it too, before
    /// anything later is replayed (see
    /// [`detachment_ends`](Self::detachment_ends)).
    ///
    /// `live`, if given, is the order key of the late observation and the
    /// step that applies it, which runs in its place in the order, against
    /// the bindings the replay derived up to it, instead of its replay.
    #[allow(clippy::too_many_lines)] // Replay each binding evidence kind in one ordered pass.
    fn recompute(
        &self,
        (bindings, noted): (&mut Bindings, &LeasedBefore),
        site: &str,
        ip: IpAddr,
        time: i64,
        (chosen_from, window): (Option<i64>, Option<LeaseWindow>),
        mut live: Option<LiveStep<'_>>,
    ) -> Result<Recomputed> {
        bindings.1 = self
            .dai
            .shared_intervals(self.txn, self.customer, site, ip)?;
        let AddressEvidence {
            replayed: mut events,
            facts,
        } = self.stored_evidence(site, ip)?;
        let shared_from = facts.shared_from;
        let window = window
            .or_else(|| chosen_from.map(LeaseWindow::chosen_from))
            .filter(|_| facts.has_replies());
        // The first time and the end of each lease.
        let mut spans: Vec<(i64, i64)> = Vec::new();
        if facts.has_replies() {
            events.sort_unstable_by_key(|(order, ..)| *order);
            noted.get_or_init(|| sighting::lease_evidence(&events));
            let leases = leases_of(&events);
            spans.extend(leases.iter().map(|lease| (lease.start, lease.end)));
        }
        let lease_start = |time: i64| {
            let mut spans = spans.iter();
            spans
                .find(|(start, end)| (*start..*end).contains(&time))
                .map(|(start, _)| *start)
        };
        let mut radius = self.radius_replay(site, ip, &mut events)?;
        let from = if events
            .iter()
            .any(|(_, _, row)| matches!(row.body, DaiObservationBody::RadiusSession { .. }))
        {
            i64::MIN
        } else {
            replay_start(bindings, &events, time)
        };
        let mut archived = self
            .archived_radius_bindings(bindings, site, ip, &radius)
            .into_iter()
            .filter(|(start, _)| *start >= from)
            .peekable();
        let mut ends = self.detachment_ends(bindings, from)?.into_iter().peekable();
        // The start of the first binding that is not tentative: retention may have
        // deleted what was before that one, and nothing before a later one.
        let first_settled = bindings.first_not_tentative();
        let removed = bindings.split_off(from);
        let kept = |start: i64, device: Uuid, kind: DaiObservationKind| {
            removed.get(&(start, device, kind_number(kind)))
        };
        let reports = self.dai.reports_in(self.txn, (self.customer, site, ip))?;
        self.dai
            .keep_report_owners(self.txn, self.customer, &reports)?;
        // From when on the stored evidence decides whether an O20 or O37 switches a
        // binding.
        let sighted_from = [reports.first(), shared_from, chosen_from]
            .into_iter()
            .flatten()
            .min();
        let sightings = if sighted_from.is_some() || window.is_some() {
            let since = from.saturating_sub(arp::ARP_CANDIDATE_AGE);
            let live = live.as_ref().map(|(order, _)| *order);
            self.arp_sightings(&events, since, live)?
        } else {
            Vec::new()
        };
        // Whether something of the time the replay starts at closed the binding
        // before: it then finds that one closed already.
        let displaced = bindings.displaced_at(from).is_some();
        let history = self.settings.history_start(self.now);
        let mut done = Recomputed::default();
        events.retain(|(order, _, _)| order.time >= from);
        let mut events: Vec<(OrderKey, Replayed)> = events
            .into_iter()
            .map(|(order, last, row)| (order, Replayed::Evidence(last, Box::new(row))))
            .collect();
        for machine in self
            .dai
            .dc_machine_rows(self.txn, (self.customer, site, ip))?
        {
            if machine.first >= from {
                events.push((machine.order()?, Replayed::DcMachine(machine)));
            }
        }
        events.extend(report::replayed_reports(&reports, from)?);
        // Stable: an endpoint can leave for another site at the time of its last
        // report here, which has the same key and comes first.
        events.sort_by_key(|(order, _)| *order);
        let last_o37s = last_o37s(&events);
        // Only RADIUS replay touches devices; O4 replay contributes no device edits.
        let mut edits = DeviceEdits::default();
        for (order, event) in events {
            while archived
                .peek()
                .is_some_and(|(start, _)| *start < order.time)
            {
                if let Some((start, row)) = archived.next() {
                    if let Some(open) = bindings.open_at(start) {
                        bindings.close(open, start);
                    }
                    bindings.0.insert(start, row);
                }
            }
            while let Some(end) = ends.next_if(|(time, ..)| *time <= order.time) {
                end_detached(bindings, &end);
            }
            bindings.enforce_shared();
            let (last_seen, row) = match event {
                Replayed::Evidence(last_seen, row) => (last_seen, row),
                Replayed::Report { endpoint, at } => {
                    report::apply_report(bindings, &reports, endpoint, at);
                    bindings.enforce_shared();
                    Self::radius_displaced(&mut radius, bindings, order.time);
                    continue;
                }
                Replayed::Moved { endpoint } => {
                    report::apply_move(bindings, &reports, endpoint, order.time);
                    Self::radius_displaced(&mut radius, bindings, order.time);
                    continue;
                }
                Replayed::DcMachine(DcMachine {
                    account,
                    first,
                    last,
                    ..
                }) => {
                    let mode = O4Mode::Replay;
                    self.verified_o4(bindings, &mut edits, &account, first, last, mode)?;
                    bindings.enforce_shared();
                    Self::radius_displaced(&mut radius, bindings, order.time);
                    continue;
                }
            };
            // What decides whether an O20 or O37 switches a binding, unless that is as
            // recorded.
            let sighted = sighted_from
                .is_some_and(|from| from <= order.time)
                .then_some(ArpSwitch::Sighted {
                    sightings: &sightings,
                    order,
                    slot: row.slot_start,
                });
            if let Some((live_order, step)) = &mut live
                && order == *live_order
            {
                let own = (order, row.slot_start);
                let rows = lease_start(order.time).map(|start| (&sightings[..], own, start));
                let lease = LeaseSwitch {
                    recorded: false,
                    rows,
                };
                if step(bindings, sighted, lease)?
                    && let Some(pair) = Pair::of(&row.body)
                {
                    let taken = step_of(&row, pair.mac_bytes());
                    done.switches.push((order, taken));
                }
                bindings.enforce_shared();
                Self::radius_displaced(&mut radius, bindings, order.time);
                live = None;
                continue;
            }
            if let Some(end) = &row.exclusion_end {
                let kind = body_kind(&row.body);
                arp::replay_exclusion_end(bindings, kind, &end.mac, row.first_seen);
                continue;
            }
            match &row.body {
                DaiObservationBody::DhcpLease {
                    time,
                    msg,
                    chaddr,
                    server_id,
                    lease_secs,
                    ..
                } => {
                    let mac = valid_mac(chaddr);
                    match (msg, &mac) {
                        (DaiDhcpMsg::Ack, Some(mac)) => {
                            // Without a device, as if none held the MAC then, the
                            // ACK binds nothing.
                            let Some(claim) = self.claim(row.choice, mac, *time)? else {
                                continue;
                            };
                            let kept = kept(*time, claim.device, DaiObservationKind::DhcpLease)
                                .map(|row| row.inactivity);
                            bindings.ack(
                                *time,
                                &NewBinding {
                                    claim,
                                    server_id: *server_id,
                                    lease_end: lease_secs.map(|secs| {
                                        time.saturating_add(
                                            i64::from(secs).saturating_mul(1_000_000_000),
                                        )
                                    }),
                                },
                                || kept.unwrap_or_else(|| self.inactivity(*lease_secs)),
                            );
                        }
                        (DaiDhcpMsg::Ack, None) => bindings.invalid_ack(*time),
                        (DaiDhcpMsg::Release | DaiDhcpMsg::Decline, _) => {
                            bindings.release(*time, mac.as_deref(), *server_id);
                        }
                        (DaiDhcpMsg::InformAck, _) => {}
                    }
                }
                DaiObservationBody::RadiusSession { .. } => {
                    if let Some(device) =
                        self.replay_radius(&mut radius, bindings, ip, (order, &row))?
                    {
                        self.touch(&mut edits, device, order.time, order.time)?;
                    }
                }
                DaiObservationBody::Dhcpv6Lease { time, .. } => {
                    // The exclusions of before the history are forgotten, so that a
                    // decision by neighbor discovery of then binds only what it did.
                    let is_forgotten = *time < history
                        && row.ndp_step().is_some()
                        && !removed.iter().any(|((start, ..), row)| {
                            row.device_by_ndp && (*start..row.effective_end()).contains(time)
                        });
                    self.bind_dhcpv6(bindings, site, &row, is_forgotten)?;
                }
                DaiObservationBody::Kerberos { .. } => {
                    if let Some(account) = machine_account(&row.body) {
                        self.verified_o4(
                            bindings,
                            &mut edits,
                            &account,
                            row.first_seen,
                            last_seen,
                            O4Mode::Replay,
                        )?;
                    }
                }
                DaiObservationBody::ArpPair { .. }
                | DaiObservationBody::NeighborDiscovery { .. } => {
                    let Some(pair) = Pair::of(&row.body) else {
                        continue;
                    };
                    let Some(recorded) = row.arp.and_then(ArpDecision::by_sighting) else {
                        continue;
                    };
                    let mac = pair.mac();
                    let Some(claim) = self.claim(row.choice, &mac, row.first_seen)? else {
                        continue;
                    };
                    let kind = body_kind(&row.body);
                    let kept = kept(row.first_seen, claim.device, kind);
                    // Whether it switches the binding of a lease, or one that followed.
                    let anew = window
                        .filter(|_| pair.says == Says::Claimed)
                        .and_then(|window| {
                            window.switches(
                                bindings.arp_target(row.first_seen, &claim),
                                bindings,
                                ((order, row.slot_start), recorded),
                                &claim,
                                (&sightings, lease_start(order.time)),
                            )
                        });
                    let sighted = sighted.or_else(|| {
                        let decide = window.is_some_and(|window| window.has_rows_decide(order));
                        (decide && pair.is_o37()).then_some(ArpSwitch::Sighted {
                            sightings: &sightings,
                            order,
                            slot: row.slot_start,
                        })
                    });
                    let switch = match anew {
                        Some(switched) => ArpSwitch::Recorded(switched),
                        None => sighted.unwrap_or(ArpSwitch::Recorded(recorded)),
                    };
                    let lease = LeaseSwitch {
                        recorded: anew.unwrap_or(recorded),
                        rows: None,
                    };
                    let bound = self.bind_pair(
                        bindings,
                        pair.says,
                        &claim,
                        (row.first_seen, last_seen),
                        (switch, lease),
                        || kept.map_or_else(|| self.inactivity(None), |row| row.inactivity),
                    )?;
                    // Of several at one time, any but the last may not be what started
                    // the binding.
                    if let Some(stored) = kept
                        && first_settled.is_none_or(|start| row.first_seen <= start)
                        && last_o37s.contains(&order)
                    {
                        let seen = (row.first_seen, last_seen);
                        ndp::restore_forgotten(
                            bindings,
                            (pair.says, recorded),
                            &claim,
                            seen,
                            stored,
                            history,
                        );
                    }
                    if anew == Some(true)
                        && window.is_some_and(|window| window.is_to_follow(recorded))
                    {
                        done.switches.push((order, step_of(&row, pair.mac_bytes())));
                    }
                    let decided =
                        (sighted.is_some() || anew.is_some()) && !(displaced && order.time == from);
                    if decided && bound.by_sighting != recorded {
                        let key =
                            evidence_key(self.customer, site, ip, last_seen, kind, &order.hash);
                        let row = EvidenceRow {
                            arp: Some(ArpDecision::evidence(&row.body, bound.by_sighting)),
                            ..*row
                        };
                        Dai::put_row(self.txn, &self.dai.evidence, &key, &row)?;
                        done.rewritten = true;
                    }
                }
                _ => {}
            }
            bindings.enforce_shared();
            Self::radius_displaced(&mut radius, bindings, order.time);
        }
        for (start, row) in archived {
            if let Some(open) = bindings.open_at(start) {
                bindings.close(open, start);
            }
            bindings.0.insert(start, row);
        }
        for end in ends {
            end_detached(bindings, &end);
        }
        bindings.enforce_shared();
        self.derive_replayed_radius_devices(&mut edits, &radius)?;
        edits.flush(
            self.dai,
            self.txn,
            self.customer,
            ChangeSource::Observation(kind_number(DaiObservationKind::RadiusSession)),
            self.now,
            &self.classifier,
        )?;
        self.finish_radius_replay(radius, bindings, site, ip)?;
        // The late observation is always among the evidence replayed; should
        // it not be, it applies after everything else.
        if let Some((_, step)) = live {
            step(bindings, None, LeaseSwitch::default())?;
        }
        Ok(done)
    }

    /// Recomputes the bindings of `address`, that of (`site`, `ip`), as
    /// [`recompute`](Self::recompute) does for a late observation at `time`, or
    /// from the earliest evidence on that made reports confirmed since the last
    /// time if that is earlier.
    fn recompute_address(
        &self,
        address: &mut Address,
        site: &str,
        ip: IpAddr,
        time: i64,
        live: Option<LiveStep<'_>>,
    ) -> Result<()> {
        self.recompute_window(address, site, ip, time, None, live)?;
        Ok(())
    }

    /// Does as [`recompute_address`](Self::recompute_address), deciding anew in
    /// `window` whether O37s switch the bindings of leases, and returns those the Replies
    /// after them may not follow yet, in order.
    fn recompute_window(
        &self,
        address: &mut Address,
        site: &str,
        ip: IpAddr,
        time: i64,
        window: Option<LeaseWindow>,
        live: Option<LiveStep<'_>>,
    ) -> Result<Vec<NewSwitch>> {
        let from = address.confirmed_from.take();
        let time = from.map_or(time, |from| from.min(time));
        let anew = (address.chosen_from, window);
        let state = (&mut address.bindings, &address.leased);
        let done = self.recompute(state, site, ip, time, anew, live)?;
        address.written |= done.rewritten;
        Ok(done.switches)
    }

    /// Returns the ends that detachments of endpoints gave the bindings of
    /// `bindings` starting at or after `from`, by time.
    ///
    /// No evidence tells of a detachment, but the identifier it moved does: it
    /// left the device of the binding that goes with it exactly when that ended.
    /// Nothing else gives a binding such an end unless evidence of that time
    /// does, which the replay meets as well.
    fn detachment_ends(&self, bindings: &Bindings, from: i64) -> Result<Vec<DetachmentEnd>> {
        let mut ends = Vec::new();
        for row in bindings.0.range(from..).map(|(_, row)| row) {
            let Some(end) = row.end.filter(|_| !row.end_estimated) else {
                continue;
            };
            let id = row.carrier();
            let left = self
                .dai
                .identifier_in(self.txn, self.customer, &id)?
                .is_some_and(|held| {
                    held.earlier_owners
                        .iter()
                        .any(|owner| owner.device == row.device && owner.left == end)
                });
            if left {
                ends.push((end, row.device, id));
            }
        }
        ends.sort_unstable();
        Ok(ends)
    }

    /// Returns what a recomputation needs of the evidence stored at (`site`,
    /// `ip`).
    ///
    /// The caller has read the address's IP state for update.
    fn stored_evidence(&self, site: &str, ip: IpAddr) -> Result<AddressEvidence> {
        let mut evidence = AddressEvidence::default();
        for (key, value) in Dai::scan(
            &self.dai.evidence,
            self.txn,
            &address_key(self.customer, site, ip),
        )? {
            let decoded = decode_evidence_key(&key)?;
            let row: EvidenceRow = super::super::deserialize(&value)?;
            evidence.facts.add(&row);
            if row.is_replayed() {
                let order = row.order(&decoded.hash);
                evidence.replayed.push((order, decoded.last_seen, row));
            }
        }
        Ok(evidence)
    }

    /// Widens the `dai services` row of (`device`, `port`, `proto`) by an
    /// observation from `first` to `last`, and returns whether it added the
    /// row.
    fn widen_service(
        &self,
        device: Uuid,
        port: u16,
        proto: u8,
        external_client: bool,
        first: i64,
        last: i64,
    ) -> Result<bool> {
        let key = service_key(self.customer, device, port, proto);
        let stored: Option<ServiceRow> = Dai::get_row(self.txn, &self.dai.services, &key)?;
        let row = match &stored {
            Some(stored) => ServiceRow {
                external_client: stored.external_client || external_client,
                first_seen: stored.first_seen.min(first),
                last_seen: stored.last_seen.max(last),
                removed: stored.removed,
            },
            None => ServiceRow {
                external_client,
                first_seen: first,
                last_seen: last,
                removed: false,
            },
        };
        if stored.as_ref() != Some(&row) {
            Dai::put_row(self.txn, &self.dai.services, &key, &row)?;
        }
        if stored.is_none() {
            self.dai.lock_device(self.txn, self.customer, device)?;
        }
        Ok(stored.is_none())
    }

    /// Widens the `dai software strings` row of `device` under `key` by an
    /// observation from `first` to `last`, and returns whether it added the
    /// row.
    fn widen_times(&self, device: Uuid, key: &[u8], first: i64, last: i64) -> Result<bool> {
        let stored: Option<SeenTimes> = Dai::get_row(self.txn, &self.dai.software, key)?;
        let row = stored.map_or(
            SeenTimes {
                first_seen: first,
                last_seen: last,
            },
            |stored| SeenTimes {
                first_seen: stored.first_seen.min(first),
                last_seen: stored.last_seen.max(last),
            },
        );
        if stored != Some(row) {
            Dai::put_row(self.txn, &self.dai.software, key, &row)?;
        }
        if stored.is_none() {
            self.dai.lock_device(self.txn, self.customer, device)?;
        }
        Ok(stored.is_none())
    }
}

/// Returns the start of the replay of the evidence `events` of an address for a late
/// observation at `time`: that of `bindings`, unless an O37 may have met there a binding
/// that ended at that very time. What a `Confirmed` or `Tentative` opens depends on the
/// binding it met, and an O37 of the device of that one confirmed it before another took
/// the address, so the replay then starts with that binding.
fn replay_start(bindings: &Bindings, events: &[StoredEvidence], time: i64) -> i64 {
    let mut start = bindings.replay_start(time);
    let Some(mut before) = bindings.displaced_at(start) else {
        return start;
    };
    let dependent: BTreeSet<i64> = events
        .iter()
        .filter(|(_, _, row)| Pair::of(&row.body).is_some_and(|pair| pair.says != Says::Arp))
        .map(|(order, ..)| order.time)
        .collect();
    while dependent.contains(&start) {
        start = before;
        let Some(earlier) = bindings.displaced_at(start) else {
            break;
        };
        before = earlier;
    }
    start
}

/// Returns the last O37 that is evidence of each MAC at each first seen time in
/// `events`, which are in order.
fn last_o37s(events: &[(OrderKey, Replayed)]) -> BTreeSet<OrderKey> {
    let last: BTreeMap<(i64, String), OrderKey> = events
        .iter()
        .filter_map(|(order, event)| {
            let Replayed::Evidence(_, row) = event else {
                return None;
            };
            row.arp.and_then(ArpDecision::by_sighting)?;
            let pair = Pair::of(&row.body).filter(|pair| pair.says != Says::Arp)?;
            Some(((order.time, pair.mac()), *order))
        })
        .collect();
    last.into_values().collect()
}

/// An evidence row with its order key and last seen time.
type StoredEvidence = (OrderKey, i64, EvidenceRow);

/// The evidence stored at an address, as a recomputation needs it.
#[derive(Default)]
struct AddressEvidence {
    /// The binding evidence and the "ARP exclusion end" rows, in no particular
    /// order.
    replayed: Vec<StoredEvidence>,
    facts: EvidenceFacts,
}

/// What the evidence stored at an address has.
#[derive(Clone, Copy, Debug, Default)]
struct EvidenceFacts {
    /// The time of the earliest evidence with a MAC that was shared then, whether
    /// or not it is binding evidence.
    shared_from: Option<i64>,
    /// The time of the first Reply for the address, if there is one, so that it has
    /// leases.
    replies_from: Option<i64>,
}

impl EvidenceFacts {
    /// Counts the evidence row `row`.
    fn add(&mut self, row: &EvidenceRow) {
        if row.has_shared_mac() {
            let from = self.shared_from.get_or_insert(row.time());
            *from = row.time().min(*from);
        }
        if row.reply.is_some() {
            let from = self.replies_from.get_or_insert(row.time());
            *from = row.time().min(*from);
        }
    }

    /// Returns whether there is a Reply for the address.
    fn has_replies(&self) -> bool {
        self.replies_from.is_some()
    }
}

/// What a recomputation changed other than the bindings.
#[derive(Default)]
struct Recomputed {
    /// Whether it changed an evidence row.
    rewritten: bool,
    /// The O37s that switch a binding of a lease, or the one another of them opened, in
    /// order: those that did not before and, if what is before them changed, all in the
    /// window.
    switches: Vec<NewSwitch>,
}

/// When a detachment of an endpoint ended a binding, the device of that and the
/// identifier the binding goes with.
type DetachmentEnd = (i64, Uuid, Identifier);

/// Ends the binding of `bindings` open at the time of `end` as that says, if it
/// is one of the same device and identifier.
fn end_detached(bindings: &mut Bindings, (time, device, id): &DetachmentEnd) {
    if let Some(start) = bindings.open_at(*time)
        && bindings
            .get(start)
            .is_some_and(|row| row.device == *device && row.carrier() == *id)
    {
        bindings.close(start, *time);
    }
}

/// Returns the device of the binding of `address` in effect over the whole
/// of `[first, last]`, if any.
fn covering_device(address: &Address, first: i64, last: i64) -> Option<Uuid> {
    address
        .bindings
        .covering(first, last)
        .and_then(|start| address.bindings.get(start))
        .map(|binding| binding.device)
}

impl Dai<'_> {
    /// Applies up to `max_count` pending observations of `sensor`'s slot
    /// starting at `slot_start`, as
    /// [`Store::apply_dai_slot`](crate::Store::apply_dai_slot) describes,
    /// and returns the sensor's resolver point.
    pub(crate) fn apply_slot(
        &self,
        sensor: &str,
        slot_start: i64,
        max_count: usize,
        now: i64,
    ) -> Result<Option<i64>> {
        if max_count == 0 {
            bail!("the number of pending DAI observations to apply must be at least 1");
        }
        self.write(|txn| self.apply_attempt(txn, sensor, slot_start, max_count, now))
    }

    /// Derives `bindings`, the bindings of (`site`, `ip`) of `customer`,
    /// again from the binding in effect at `time` on, as the recomputation
    /// for a late observation at `time` does, by the ownership the
    /// identifier rows have within `txn`.
    ///
    /// An operation that changes which device held an identifier at a time
    /// replays the addresses whose bindings that identifier started or
    /// extended, so that a later recomputation reproduces the bindings it
    /// leaves. The caller has read the address's IP state for update, and writes
    /// it if this changed a binding or, as the return value tells, an evidence
    /// row.
    pub(super) fn replay_bindings(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        address: (&str, IpAddr),
        bindings: &mut Bindings,
        time: i64,
        now: i64,
    ) -> Result<bool> {
        let (site, ip) = address;
        let env = Env::for_replay(self, txn, customer, now)?;
        let state = (bindings, &LeasedBefore::new());
        let done = env.recompute(state, site, ip, time, (None, None), None)?;
        Ok(done.rewritten)
    }

    /// Runs one attempt of [`apply_slot`](Self::apply_slot) within `txn`.
    fn apply_attempt(
        &self,
        txn: &Txn<'_>,
        sensor: &str,
        slot_start: i64,
        max_count: usize,
        now: i64,
    ) -> Result<Option<i64>> {
        // Every write that adds a pending row writes its pair's earliest
        // pending row, so reading them all for update before the untracked
        // scan below makes a store adding a row the scan misses conflict
        // with this attempt; otherwise an observation decided before the
        // missed row would never be decided again.
        self.resolver_point_in(txn, sensor)?;

        // The rows of the slot, by the order key of their scanned content;
        // each taken row is read again for update below. Rows that differ only
        // in channel can have one order key, and their row keys order them, so
        // that the order does not depend on how many rows a call takes.
        let prefix = KeyWriter::default().str(sensor).i64(slot_start).finish();
        let mut candidates = Vec::new();
        for (key, value) in Self::scan(&self.pending, txn, &prefix)? {
            let (_, _, _, hash, _) = decode_pending_key(&key)?;
            let row: SeenRow = super::super::deserialize(&value)?;
            candidates.push((OrderKey::of(&row.body, row.first_seen, &hash), key));
        }
        candidates.sort_unstable();
        candidates.truncate(max_count);
        #[cfg(test)]
        if let Some(hook) = APPLY_SCANNED.with(|cell| cell.borrow_mut().take()) {
            hook(self.db);
        }

        let customer = self.customer_sensors_in(txn)?.customer(sensor);
        let env = match customer {
            Some(customer) => Some(Env::new(self, txn, customer, sensor, slot_start, now)?),
            None => None,
        };

        let mut taken = Vec::new();
        for (_, key) in candidates {
            let Some(row) = Self::get_row::<SeenRow>(txn, &self.pending, &key)? else {
                continue;
            };
            let (_, _, kind, hash, channel) = decode_pending_key(&key)?;
            let order = OrderKey::of(&row.body, row.first_seen, &hash);
            taken.push((order, key, kind, hash, channel, row));
        }
        taken.sort_unstable_by(|(a, a_key, ..), (b, b_key, ..)| (a, a_key).cmp(&(b, b_key)));

        let mut kinds = BTreeSet::new();
        let mut addresses = Addresses::default();
        let mut of_others = 0_usize;
        for (order, key, kind, hash, channel, row) in &taken {
            Self::delete_row(txn, &self.pending, key)?;
            super::super::confirmation_release::removed_pending(self.db, txn, key)?;
            kinds.insert(*kind);
            if customer.is_some_and(|customer| customer != row.customer_id) {
                of_others += 1;
                continue;
            }
            if let Some(env) = &env {
                env.apply(
                    &mut addresses,
                    &Pending {
                        sensor,
                        slot_start,
                        kind: *kind,
                        hash,
                        channel: channel.as_ref(),
                        order: *order,
                        row,
                    },
                )?;
            }
        }
        if env.is_none() && !taken.is_empty() {
            tracing::warn!(
                "deleting {} pending DAI observations of sensor {sensor:?} unapplied: it is not \
                 a customer sensor",
                taken.len()
            );
        }
        if of_others > 0 {
            tracing::warn!(
                "deleting {of_others} pending DAI observations of sensor {sensor:?} unapplied: \
                 they are of a customer the sensor belonged to before"
            );
        }
        if let Some(env) = &env {
            env.flush(addresses)?;
        }
        for kind in kinds {
            self.recompute_earliest_pending(txn, sensor, kind)?;
        }
        let point = self.write_resolver_point(txn, sensor)?;
        #[cfg(test)]
        if let Some(hook) = BEFORE_APPLY_COMMIT.with(|cell| cell.borrow_mut().take()) {
            hook(self.db);
        }
        Ok(point)
    }

    /// Returns, within `txn`, the resolver point of `sensor`: the earliest
    /// slot start among its `dai earliest pending` rows, each read for
    /// update, or `None`, "caught up", if it has none.
    pub(super) fn resolver_point_in(&self, txn: &Txn<'_>, sensor: &str) -> Result<Option<i64>> {
        let mut point: Option<i64> = None;
        for kind in KINDS {
            if let Some(slot_start) =
                Self::get_row::<i64>(txn, &self.earliest_pending, &pair_key(sensor, kind))?
            {
                point = Some(point.map_or(slot_start, |point| point.min(slot_start)));
            }
        }
        Ok(point)
    }

    /// Writes, within `txn`, the resolver point of `sensor` as
    /// [`resolver_point_in`](Self::resolver_point_in) computes it, and
    /// returns it.
    pub(super) fn write_resolver_point(&self, txn: &Txn<'_>, sensor: &str) -> Result<Option<i64>> {
        let point = self.resolver_point_in(txn, sensor)?;
        let key = resolver_point_key(sensor);
        Self::get_row::<Option<i64>>(txn, &self.resolver_points, &key)?;
        Self::put_row(txn, &self.resolver_points, &key, &point)?;
        Ok(point)
    }

    /// Returns, ordered by sensor name, every sensor with `dai earliest
    /// pending` rows and the earliest of them.
    pub(crate) fn pending_heads(&self) -> Result<Vec<DaiPendingHead>> {
        let mut heads: BTreeMap<String, i64> = BTreeMap::new();
        for (key, value) in self.scan_rows(&self.earliest_pending, &[], |_, _| Ok(true))? {
            let (sensor, _) = decode_pair_key(&key)?;
            let slot_start: i64 = super::super::deserialize(&value)?;
            heads
                .entry(sensor)
                .and_modify(|earliest| *earliest = (*earliest).min(slot_start))
                .or_insert(slot_start);
        }
        Ok(heads
            .into_iter()
            .map(|(sensor, slot_start)| DaiPendingHead { sensor, slot_start })
            .collect())
    }

    /// Returns, within `txn`, whether the customer is multi-site: under the
    /// current site table two or more sites are in use, those of its sensors
    /// and of its listed channels; see [`sites_in_use`].
    pub(crate) fn is_multi_site_in(&self, txn: &Txn<'_>, customer_id: u32) -> Result<bool> {
        let sites = self.sites_in(txn, customer_id)?;
        let sensors = self.customer_sensors(txn, customer_id, &sites, &[])?;
        Ok(sites_in_use(&sites, &sensors).0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Store, test::acquire_db_permit};

    /// A recomputation replays a verified O4 against bindings of every
    /// evidence kind; only those its machine account attaches to are
    /// extended. Nothing in this crate creates a RADIUS or `DHCPv6` binding
    /// a recomputation would keep, so the replay is driven directly.
    #[test]
    fn a_replayed_verified_o4_extends_bindings_of_the_attaching_kinds_only() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let store = Store::new(data.path(), backup.path(), None).unwrap();
        let dai = store.states.dai();
        for (kind, extends) in [
            (DaiObservationKind::DhcpLease, true),
            (DaiObservationKind::RadiusSession, true),
            (DaiObservationKind::Dhcpv6Lease, true),
            (DaiObservationKind::EndpointReport, true),
            (DaiObservationKind::ArpPair, false),
            (DaiObservationKind::NeighborDiscovery, false),
        ] {
            let row = BindingRow {
                end: None,
                device: Uuid::nil(),
                evidence_kind: kind_number(kind),
                evidence_identifier: Identifier::mac("02:00:00:00:00:01"),
                endpoint: None,
                shared_mac: false,
                server_id: None,
                last_strong: 0,
                inactivity: 100,
                end_estimated: false,
                exclusion_close: false,
                tentative: false,
                device_by_ndp: false,
                lease_end: None,
                dhcpv6_client: None,
            };
            let mut bindings = Bindings(BTreeMap::from([(0, row)]), Vec::new());
            dai.read(|txn| {
                Env::for_replay(&dai, txn, 1, 0)?.verified_o4(
                    &mut bindings,
                    &mut DeviceEdits::default(),
                    "HOST1$@CORP.EXAMPLE",
                    10,
                    20,
                    O4Mode::Replay,
                )
            })
            .unwrap();
            let last_strong = bindings.get(0).unwrap().last_strong;
            assert_eq!(last_strong, if extends { 20 } else { 0 }, "{kind:?}");
        }
    }
}
