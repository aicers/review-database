//! What the tables an endpoint sends of itself make of its device: its first
//! one, the MACs, the machine account, the host name and the classification,
//! and which other devices are the same machine.
//!
//! [`Dai::follow_host_tables`] is a step of the processing of endpoints (see
//! `endpoint`), followed only by those that end sessions (see `logon_session`)
//! and bind addresses (see `endpoint_binding`), and part of its transaction. It
//! goes by the interface, os and hardware tables as they are stored (see
//! `host_state`), and only for an endpoint one of whose tables was stored or
//! confirmed since it last did, that is on another device since, as after a
//! detachment, whose wait for its first device is over, or that the record in
//! memory does not know, as after a restart. Going by the same tables again
//! changes nothing.
//!
//! For all endpoints one after the other, it
//!
//! 1. gives an endpoint without a device one ([`Dai::first_device`]), has the
//!    device computed again if the os and hardware tables of its endpoints are
//!    not those it was computed with ([`Dai::follow_state_tables`]), and gives
//!    it what no other one holds ([`Dai::attach`]);
//! 2. records a conflict over each machine account another device holds;
//! 3. decides what follows from each MAC another device holds (see
//!    `auto_merge`).
//!
//! The changes have the source `HostState` at the time the tables were
//! confirmed: those of the second part of step 1 when the later one of the os
//! and hardware tables used was, the others when the later one of the interface
//! and os tables was. Only the conflicts and the changes of the type, the OS
//! family and the roles of a device are written to the change feed.
//!
//! No error message or log line here holds a MAC, a host name or an account.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};
use review_protocol::types::{
    DaiHostOsFamily, DaiHostOsRow, DaiHostRows, DaiHostTable, DaiHostTableId,
};
use uuid::Uuid;

use super::{
    Dai, DaiEndpointReportTimes, DaiRead, DaiVdiState, Txn,
    auto_merge::{Claimant, Fit},
    cursor::DAY,
    device::{DeviceEdits, Identifier, IdentifierKind, NameSource},
    duplicate_candidate::DevicePair,
    endpoint::{EndpointRow, ReportRow, endpoint_key},
    host_mac::{Adapter, table_macs},
    host_state::HeadRow,
    operator::normalize_machine_account,
};

/// How long after its first usable interface table was received an endpoint
/// waits for evidence that a device is its own: 24 hours.
const FIRST_DEVICE_WAIT: i64 = DAY;
/// The most characters of the host name in a machine account.
const ACCOUNT_NAME_CHARS: usize = 15;
/// The roles of a host in its domain with which it has a machine account there,
/// as the endpoints send them.
const DOMAIN_ROLES: [&str; 3] = ["member_workstation", "member_server", "domain_controller"];

/// What tells the state of a stored table from the others it had.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct TableStamp {
    taken_at: i64,
    pub(super) confirmed_at: i64,
    content_hash: String,
}

impl From<&HeadRow> for TableStamp {
    fn from(head: &HeadRow) -> Self {
        Self {
            taken_at: head.taken_at,
            confirmed_at: head.confirmed_at,
            content_hash: head.content_hash.clone(),
        }
    }
}

/// The tables of an endpoint that were gone by last, and its device after that.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct TablesSeen {
    interface: Option<TableStamp>,
    os: Option<TableStamp>,
    hardware: Option<TableStamp>,
    device: Option<Uuid>,
    /// Until when the endpoint waits for its first device, itself excluded.
    waits_until: Option<i64>,
}

/// A usable interface table.
struct Interfaces {
    macs: BTreeMap<String, Adapter>,
    confirmed_at: i64,
}

/// A usable os table.
struct Os {
    row: Option<DaiHostOsRow>,
    host_name: String,
    confirmed_at: i64,
}

/// An endpoint to go by the tables of.
struct Subject {
    endpoint: Uuid,
    row: EndpointRow,
    interfaces: Option<Interfaces>,
    os: Option<Os>,
    /// The host name sent with the usable table taken later, if not empty.
    host_name: Option<String>,
    /// When the latest report of the endpoint was received.
    last_report: i64,
}

impl Subject {
    /// Returns when the usable tables were last confirmed, or `None` without
    /// one.
    fn confirmed_at(&self) -> Option<i64> {
        let interfaces = self.interfaces.as_ref().map(|table| table.confirmed_at);
        interfaces.max(self.os.as_ref().map(|table| table.confirmed_at))
    }

    /// Returns the machine account the os table gives the endpoint, with when
    /// that was confirmed.
    fn machine_account(&self) -> Option<(Identifier, i64)> {
        let os = self.os.as_ref()?;
        let id = endpoint_machine_account(&self.row, &os.host_name, os.row.as_ref()?)?;
        Some((id, os.confirmed_at))
    }
}

/// What becomes of an endpoint without a device.
enum First {
    /// It is on this device now, which was there before.
    On(Uuid),
    /// It is on this device, which was created for it.
    Created(Uuid),
    /// It waits until this time, itself excluded.
    Waits(i64),
    /// It has no usable interface table.
    None,
}

/// An endpoint with its device and what other devices hold of it.
struct Linked {
    claimant: Claimant,
    device: Uuid,
    /// The MACs of the endpoint each other device holds.
    held: BTreeMap<Uuid, Vec<String>>,
    /// The machine account of the endpoint that another device holds, that
    /// device, and when the os table was confirmed.
    account: Option<(Identifier, Uuid, i64)>,
}

/// Returns the machine account that its usable os table, sent with `host_name`
/// and holding `os`, gives the endpoint whose row is `row`; only a Windows one has
/// any.
fn endpoint_machine_account(
    row: &EndpointRow,
    host_name: &str,
    os: &DaiHostOsRow,
) -> Option<Identifier> {
    if row.os_family != Some(DaiHostOsFamily::Windows) {
        return None;
    }
    Some(Identifier {
        kind: IdentifierKind::MachineAccount,
        value: machine_account(host_name, os)?,
    })
}

/// Returns the machine account of the host `host_name` in the domain `os`
/// names, or `None` if it has none there or the domain is a `NetBIOS` name.
fn machine_account(host_name: &str, os: &DaiHostOsRow) -> Option<String> {
    let role = os.domain_role.as_deref()?;
    let domain = os.domain.as_deref()?;
    if !DOMAIN_ROLES.contains(&role) || !domain.contains('.') {
        return None;
    }
    let label = host_name.split('.').next()?;
    let name: String = label.chars().take(ACCOUNT_NAME_CHARS).collect();
    normalize_machine_account(&format!("{name}$@{domain}")).ok()
}

impl Dai<'_> {
    /// Goes, within `txn` at `now`, by the tables of those of `reported`, the
    /// endpoints to process with the time of the latest report of each, that
    /// `seen` does not hold as gone by, and returns these with what is to be
    /// recorded in it once `txn` is committed.
    pub(super) fn follow_host_tables(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        reported: &BTreeMap<Uuid, i64>,
        seen: &DaiEndpointReportTimes,
        now: i64,
    ) -> Result<Vec<(Uuid, TablesSeen)>> {
        let mut followed = Vec::new();
        let mut linked = Vec::new();
        for (&endpoint, &last_report) in reported {
            let head =
                |table| self.host_table_head_in(txn, customer, DaiHostTableId { endpoint, table });
            let (interface, os) = (head(DaiHostTable::Interface)?, head(DaiHostTable::Os)?);
            let hardware = head(DaiHostTable::Hardware)?;
            let has_state = os.is_some() || hardware.is_some();
            let mut tables = TablesSeen {
                interface: interface.as_ref().map(TableStamp::from),
                os: os.as_ref().map(TableStamp::from),
                hardware: hardware.as_ref().map(TableStamp::from),
                device: self.device_of_endpoint(txn, customer, endpoint)?,
                waits_until: None,
            };
            if let Some(before) = seen.tables_seen(customer, endpoint)
                && (&before.interface, &before.os) == (&tables.interface, &tables.os)
                && before.hardware == tables.hardware
                && before.device == tables.device
                && before.waits_until.is_none_or(|until| now < until)
            {
                continue;
            }
            let reported = (endpoint, last_report);
            let subject = self.subject(txn, customer, reported, (interface, os), now)?;
            let mut edits = DeviceEdits::default();
            if let Some(device) = tables.device {
                self.follow_state_tables(txn, customer, device, now)?;
            } else {
                match self.first_device(txn, customer, &subject, now, &mut edits)? {
                    First::On(device) => {
                        if has_state && let Some(time) = subject.confirmed_at() {
                            // Written first, so that what the tables change
                            // of the classification has its own time.
                            let edits = std::mem::take(&mut edits);
                            self.flush_table_changes(txn, customer, edits, time, now)?;
                            self.follow_state_tables(txn, customer, device, now)?;
                        }
                        tables.device = Some(device);
                    }
                    First::Created(device) => tables.device = Some(device),
                    First::Waits(until) => tables.waits_until = Some(until),
                    First::None => {}
                }
            }
            if let Some(device) = tables.device {
                linked.push(self.attach(txn, customer, subject, device, now, edits)?);
            }
            followed.push((endpoint, tables));
        }
        for subject in &linked {
            self.dispute_account(txn, customer, subject, now)?;
        }
        for subject in &linked {
            for (&other, held) in &subject.held {
                if let Some(pair) = DevicePair::new(subject.device, other) {
                    let claimant = &subject.claimant;
                    let fit = self.assess(txn, customer, claimant, other, held, now)?;
                    self.settle_pair(txn, customer, pair, claimant.endpoint, fit, now)?;
                }
            }
        }
        Ok(followed)
    }

    /// Returns the endpoint whose latest report was received at `last_report`
    /// with what of its interface and its os table, whose heads are `heads`, is
    /// usable at `now`.
    ///
    /// The MACs of the interface table are recorded within `txn`, which does
    /// nothing unless it was stored before they were.
    fn subject(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        (endpoint, last_report): (Uuid, i64),
        heads: (Option<HeadRow>, Option<HeadRow>),
        now: i64,
    ) -> Result<Subject> {
        let row = self.endpoint_in(txn, customer, endpoint)?;
        let usable = |head: &HeadRow| row.is_usable(head.confirmed_at, now);
        let interface = heads.0.filter(usable);
        let os = heads.1.filter(usable);
        let host_name = [&interface, &os]
            .into_iter()
            .flatten()
            .max_by_key(|head| head.taken_at)
            .map(|head| head.host_name.clone())
            .filter(|name| !name.is_empty());
        let rows = |table| self.host_table_rows(txn, customer, DaiHostTableId { endpoint, table });
        let interfaces = match interface {
            Some(head) => {
                let DaiHostRows::Interface(rows) = rows(DaiHostTable::Interface)? else {
                    bail!("the interface table of an endpoint has rows of another one");
                };
                let macs = table_macs(&rows);
                self.record_host_macs(txn, customer, endpoint, &macs, head.confirmed_at)?;
                self.receive_interfaces(txn, customer, endpoint, now)?;
                Some(Interfaces {
                    macs,
                    confirmed_at: head.confirmed_at,
                })
            }
            None => None,
        };
        let os = match os {
            Some(head) => {
                let DaiHostRows::Os(rows) = rows(DaiHostTable::Os)? else {
                    bail!("the os table of an endpoint has rows of another one");
                };
                Some(Os {
                    row: rows.into_iter().next(),
                    host_name: head.host_name,
                    confirmed_at: head.confirmed_at,
                })
            }
            None => None,
        };
        Ok(Subject {
            endpoint,
            // As receiving the interfaces may have changed it.
            row: self.endpoint_in(txn, customer, endpoint)?,
            interfaces,
            os,
            host_name,
            last_report,
        })
    }

    /// Returns the machine account that the os table of `endpoint`, whose row is
    /// `row`, gives it as `reader` sees them, or `None` if that is not usable at
    /// `now` or gives none.
    pub(super) fn machine_account_seen_by(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        endpoint: Uuid,
        row: &EndpointRow,
        now: i64,
    ) -> Result<Option<Identifier>> {
        let id = DaiHostTableId {
            endpoint,
            table: DaiHostTable::Os,
        };
        let Some(head) = self
            .host_table_head_seen_by(reader, customer, id)?
            .filter(|head| row.is_usable(head.confirmed_at, now))
        else {
            return Ok(None);
        };
        let DaiHostRows::Os(rows) = self.host_table_rows(reader, customer, id)? else {
            bail!("the os table of an endpoint has rows of another one");
        };
        Ok(rows
            .first()
            .and_then(|os| endpoint_machine_account(row, &head.host_name, os)))
    }

    /// Returns the MACs of the interface table of `endpoint`, whose row is
    /// `row`, if that is usable at `now`, and none otherwise.
    pub(super) fn usable_macs(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
        row: &EndpointRow,
        now: i64,
    ) -> Result<BTreeMap<String, Adapter>> {
        let id = DaiHostTableId {
            endpoint,
            table: DaiHostTable::Interface,
        };
        let usable = self
            .host_table_head_in(txn, customer, id)?
            .is_some_and(|head| row.is_usable(head.confirmed_at, now));
        if !usable {
            return Ok(BTreeMap::new());
        }
        match self.host_table_rows(txn, customer, id)? {
            DaiHostRows::Interface(rows) => Ok(table_macs(&rows)),
            _ => bail!("the interface table of an endpoint has rows of another one"),
        }
    }

    // ---- The first device ----

    /// Puts the endpoint of `subject`, which has no device, on its first one
    /// within `txn` at `now`, leaving the change in `edits`. The first of these
    /// that matches decides:
    ///
    /// 1. the device of the virtual desktop it was before it was reset
    ///    ([`former_desktop`](Self::former_desktop));
    /// 2. of the devices that hold a MAC of it and meet all conditions of
    ///    `auto_merge`, the one created first;
    /// 3. none yet, for up to 24 hours after its first usable interface table
    ///    was received, if one lacks only evidence to compare;
    /// 4. a new one.
    fn first_device(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        subject: &Subject,
        now: i64,
        edits: &mut DeviceEdits,
    ) -> Result<First> {
        let Some(interfaces) = &subject.interfaces else {
            return Ok(First::None);
        };
        let time = interfaces.confirmed_at;
        let endpoint = subject.endpoint;
        let mut held: BTreeMap<Uuid, Vec<String>> = BTreeMap::new();
        for mac in interfaces.macs.keys() {
            let row = self.identifier_in(txn, customer, &Identifier::mac(mac))?;
            if let Some(device) = row.and_then(|row| row.device) {
                held.entry(device).or_default().push(mac.clone());
            }
        }
        let mut found = self.former_desktop(txn, customer, subject, &held)?;
        if found.is_none() {
            let claimant = Claimant {
                endpoint,
                row: subject.row.clone(),
                device: None,
            };
            let mut fitting = Vec::new();
            let mut waits = false;
            for (&device, macs) in &held {
                match self.assess(txn, customer, &claimant, device, macs, now)? {
                    Fit::Fits { .. } => fitting.push(device),
                    Fit::Undecided { otherwise } => waits |= otherwise,
                    Fit::Unrelated | Fit::Unfit => {}
                }
            }
            found = self.created_first(txn, customer, fitting)?;
            if found.is_none() && waits {
                let received = subject.row.interfaces_received.unwrap_or(now);
                let until = received.saturating_add(FIRST_DEVICE_WAIT);
                if now < until {
                    return Ok(First::Waits(until));
                }
            }
        }
        let device = if let Some(device) = found {
            device
        } else {
            let (device, edit) = edits.create(&Identifier::endpoint(endpoint), time);
            // Also without a MAC: the entry of its creation has all values.
            edit.mark_inputs_changed();
            device
        };
        self.put_endpoint_on(txn, customer, endpoint, device, time, edits)?;
        edits
            .existing(self, txn, customer, device)?
            .touch(time, time.max(subject.last_report));
        Ok(if found.is_some() {
            First::On(device)
        } else {
            First::Created(device)
        })
    }

    /// Returns the device of the virtual desktop (VDI) that the endpoint of
    /// `subject` was before it was reset, which gave it a new id, or `None`.
    ///
    /// It is one of `held`, the devices with the MACs of the endpoint each
    /// holds, and holds one of an `ethernet` adapter. It has endpoints, all of
    /// them VDIs whose latest report is older than the first of this one. Of
    /// several, it is the one created first.
    fn former_desktop(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        subject: &Subject,
        held: &BTreeMap<Uuid, Vec<String>>,
    ) -> Result<Option<Uuid>> {
        let (Some(interfaces), Some(first_report)) =
            (&subject.interfaces, subject.row.first_report)
        else {
            return Ok(None);
        };
        if subject.row.vdi != DaiVdiState::Yes {
            return Ok(None);
        }
        let mut former = Vec::new();
        'devices: for (&device, macs) in held {
            if !macs
                .iter()
                .any(|mac| interfaces.macs.get(mac) == Some(&Adapter::Ethernet))
            {
                continue;
            }
            let Some(row) = self.device_in(txn, customer, device)? else {
                continue;
            };
            let endpoints = row.endpoints()?;
            for &endpoint in &endpoints {
                let key = endpoint_key(customer, endpoint);
                let latest = Self::get_row::<ReportRow>(txn, &self.endpoint_reports, &key)?;
                if self.endpoint_in(txn, customer, endpoint)?.vdi != DaiVdiState::Yes
                    || latest.is_none_or(|report| report.received_at >= first_report)
                {
                    continue 'devices;
                }
            }
            if !endpoints.is_empty() {
                former.push(device);
            }
        }
        self.created_first(txn, customer, former)
    }

    /// Returns the one of `devices` that was created first, and of several the
    /// one with the smallest id.
    fn created_first(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        devices: Vec<Uuid>,
    ) -> Result<Option<Uuid>> {
        let mut first = None;
        for device in devices {
            if let Some(row) = self.device_in(txn, customer, device)? {
                let key = (row.created, device);
                if first.is_none_or(|first| key < first) {
                    first = Some(key);
                }
            }
        }
        Ok(first.map(|(_, device)| device))
    }

    // ---- What a device gets ----

    /// Gives `device`, that of the endpoint of `subject`, the MACs and the
    /// machine account of the endpoint that no device holds, and its host name,
    /// writing `edits` within `txn` at `now`, and returns what others hold.
    fn attach(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        subject: Subject,
        device: Uuid,
        now: i64,
        mut edits: DeviceEdits,
    ) -> Result<Linked> {
        let account = subject.machine_account();
        let confirmed_at = subject.confirmed_at();
        let edit = edits.existing(self, txn, customer, device)?;
        let mut held: BTreeMap<Uuid, Vec<String>> = BTreeMap::new();
        if let Some(interfaces) = subject.interfaces {
            for mac in interfaces.macs.into_keys() {
                let id = Identifier::mac(&mac);
                let time = interfaces.confirmed_at;
                if let Some(holder) =
                    self.hold_identifier(txn, customer, edit, device, &id, time)?
                {
                    held.entry(holder).or_default().push(mac);
                }
            }
        }
        let mut disputed = None;
        if let Some((id, time)) = account {
            match self.hold_identifier(txn, customer, edit, device, &id, time)? {
                Some(holder) => disputed = Some((id, holder, time)),
                None => self.set_machine_account_device(txn, customer, &id.value, device)?,
            }
        }
        if let (Some(name), Some(time)) = (&subject.host_name, confirmed_at) {
            // The tables can be confirmed no later than the name the endpoint
            // gave before was last seen, as when a snapshot arrives late. The
            // new name still has to count as the later one.
            let former = subject.row.host_name.as_ref().filter(|it| *it != name);
            let after_former = former.and_then(|former| {
                let mut names = edit.row.names.iter();
                names
                    .find(|held| held.source == NameSource::Host && held.value == *former)
                    .map(|held| held.last_seen.saturating_add(1))
            });
            let seen = after_former.map_or(time, |after| time.max(after));
            edit.add_name(name, NameSource::Host, seen);
            self.record_host_name(txn, customer, subject.endpoint, name)?;
        }
        if let Some(time) = confirmed_at {
            self.flush_table_changes(txn, customer, edits, time, now)?;
        }
        Ok(Linked {
            claimant: Claimant {
                endpoint: subject.endpoint,
                row: subject.row,
                device: Some(device),
            },
            device,
            held,
            account: disputed,
        })
    }

    /// Records within `txn` at `now` the conflict over the machine account of
    /// `linked` that another device holds, if there is one and the two devices
    /// are not about to be merged, as for a sensor's observation of it.
    fn dispute_account(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        linked: &Linked,
        now: i64,
    ) -> Result<()> {
        let Some((id, holder, time)) = &linked.account else {
            return Ok(());
        };
        let Some(pair) = DevicePair::new(linked.device, *holder) else {
            return Ok(());
        };
        let claimant = &linked.claimant;
        let fit = match linked.held.get(holder) {
            Some(held) => Some(self.assess(txn, customer, claimant, *holder, held, now)?),
            None => None,
        };
        if self.will_be_queued(txn, customer, pair, claimant.endpoint, fit.as_ref())? {
            return Ok(());
        }
        let devices = [*holder, linked.device];
        let opened = self.record_conflict(txn, customer, id, devices, (*time, *time), now)?;
        self.append_changes(txn, customer, now, *time, opened.into_iter().collect())
    }

    /// Queues `pair` within `txn` at `now`, deleting its open candidate, if an
    /// endpoint of `endpoints`, those on its devices, now finds that all
    /// conditions hold, and returns whether one did.
    pub(super) fn queue_if_it_fits(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        pair: DevicePair,
        endpoints: &BTreeSet<Uuid>,
        now: i64,
    ) -> Result<bool> {
        for &endpoint in endpoints {
            let fit = self.assess_pair(txn, customer, pair, endpoint, now)?;
            if matches!(fit, Fit::Fits { .. }) {
                self.settle_pair(txn, customer, pair, endpoint, fit, now)?;
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(role: Option<&str>, domain: Option<&str>) -> DaiHostOsRow {
        DaiHostOsRow {
            name: None,
            version: None,
            build: None,
            last_boot: None,
            kernel_release: None,
            edition: None,
            install_time: None,
            domain: domain.map(str::to_string),
            domain_role: role.map(str::to_string),
        }
    }

    #[test]
    fn a_machine_account_takes_a_role_and_a_dns_domain() {
        let dns = Some("corp.example");
        let expected = Some("PC1$@CORP.EXAMPLE");
        for (role, domain, expected) in [
            (Some("member_workstation"), dns, expected),
            (Some("member_server"), dns, expected),
            (Some("domain_controller"), dns, expected),
            (Some("standalone_workstation"), dns, None),
            (Some("standalone_server"), dns, None),
            (Some("Member_Server"), dns, None),
            (Some(""), dns, None),
            (None, dns, None),
            (Some("member_server"), Some("CORP"), None),
            (Some("member_server"), Some(""), None),
            (Some("member_server"), None, None),
        ] {
            let found = machine_account("pc1", &os(role, domain));
            assert_eq!(found.as_deref(), expected, "{role:?} {domain:?}");
        }
    }

    #[test]
    fn the_host_name_of_a_machine_account_is_its_first_label_cut_to_fifteen() {
        let row = os(Some("member_server"), Some("Corp.Example"));
        for (host_name, expected) in [
            ("pc1.corp.example", Some("PC1$@CORP.EXAMPLE")),
            ("fifteen-chars-x", Some("FIFTEEN-CHARS-X$@CORP.EXAMPLE")),
            ("fifteen-chars-xy", Some("FIFTEEN-CHARS-X$@CORP.EXAMPLE")),
            (
                "fifteen-chars-xy.corp.example",
                Some("FIFTEEN-CHARS-X$@CORP.EXAMPLE"),
            ),
            ("", None),
            (".corp.example", None),
        ] {
            let found = machine_account(host_name, &row);
            assert_eq!(found.as_deref(), expected, "{host_name}");
        }
    }
}
