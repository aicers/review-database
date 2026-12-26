//! Endpoints: what enrolled endpoints report of themselves, and the device
//! each of them is on.
//!
//! An endpoint is on the device that holds its id, an identifier of kind
//! [`IdentifierKind::EndpointId`]. It also reports the hardware it runs on,
//! which gives up to two *hardware identifiers* ([`Hardware`]). They find the
//! device of a reinstalled machine, whose endpoint has a new id.
//!
//! # Tables
//!
//! - `dai endpoint reports`, by (customer, endpoint): the latest report
//!   ([`ReportRow`]), without its addresses;
//! - `dai endpoint addresses`, by (customer, endpoint, IP, first seen): the
//!   last time of each period in which the endpoint reported the address. The
//!   periods are those of the endpoint IP history, which is keyed by address;
//! - `dai endpoints`, by (customer, endpoint): what the processing took over
//!   of the reports, which report it processed last, the VDI state, the
//!   marks, and what `domain_controller` keeps ([`EndpointRow`]);
//! - `dai endpoint hardware`, by (customer, identifier kind, value, endpoint):
//!   an empty row for each hardware identifier an endpoint has now, which finds
//!   the endpoints of the same hardware without reading any other.
//!
//! [`Dai::store_endpoint_report`] writes the first two and nothing else: it
//! runs for each report of each endpoint. [`Dai::process_endpoints`] does the
//! rest from the stored reports, and is the only writer of the fourth.
//!
//! # Processing a report again
//!
//! A report is processed once. [`EndpointRow::processed`] holds the time of the
//! last one, which tells it from any other of its endpoint, and an endpoint
//! whose stored report is that one is left alone, but for its addresses, whatever
//! happened since to other endpoints, devices and conflicts. Its time still goes to the report
//! times in memory, which a restart empties. Only a changed VDI state of the
//! endpoint itself has its report processed once more
//! ([`Dai::set_endpoint_vdi`]).
//!
//! # Hardware
//!
//! Only an endpoint that is known not to be a virtual desktop (VDI) has
//! hardware identifiers. What `dai endpoints` holds is the hardware last taken
//! over, so a VDI state changed by a re-approval counts from the change on
//! ([`EndpointRow::current_hardware`]), and the next processing takes the
//! identifiers off the device or puts them on it.
//!
//! Two endpoints have the same hardware if both have an SMBIOS identifier and
//! it is equal, or if at least one has none and their machine id hashes are
//! equal. The identifier compared is the one they *share*
//! ([`Hardware::shared_with`]).
//!
//! # Addresses
//!
//! The last step of the processing binds the addresses the endpoints reported;
//! see `endpoint_binding`. It looks at all endpoints given, whether or not their
//! report was processed before, since reports apply 15 minutes late.
//!
//! A step before it chooses again which endpoint was using a MAC that several
//! devices share, for the evidence of the last hour (see `apply::choice`). It
//! comes first so that a report is applied to the bindings that follow. The one in
//! between links the DUIDs of `DHCPv6` leases of these addresses to the endpoints
//! (see `duid_link`), once the devices of the endpoints and MACs and the endpoints
//! chosen for shared MACs are as this processing leaves them.
//!
//! # Transactions
//!
//! Every write reads the customer's guard, without incrementing it, and its
//! settings for update, as a store of host observations does, so that one
//! racing a settings save or the deletion of the customer conflicts with it.
//! The processing reads each endpoint row, identifier row, conflict and device
//! it decides from for update, so that one racing a merge, a split or a
//! re-approval does too. It does not track the reports: one that arrives
//! meanwhile is processed next time, as the row then holds the time of the one
//! before. Nor does it track the scan of the hardware table: only another
//! processing of the customer adds rows to that, and two at the same time only
//! find later what they missed of each other.
//!
//! The retention that takes a VDI off its device reads the settings the same way
//! in the transaction that does so, so a longer history period saved meanwhile
//! keeps the endpoint where it is.
//!
//! # Losing the report times
//!
//! The report times that tell clones apart are in memory only. A clone without
//! a device leaves no conflict and no device behind, so its row keeps what was
//! found ([`AliveMark`]). Otherwise its next report after a restart, or the same
//! one after its VDI state changed there and back between two calls, would no
//! longer show the turns and would link it.
//!
//! No error message or log line here holds a hardware identifier.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::IpAddr,
    ops::RangeInclusive,
};

use anyhow::{Context, Result, bail};
use review_protocol::types::{DaiHostOsFamily, DaiObservationKind};
use rocksdb::IteratorMode;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Dai, DaiRead, KeyReader, KeyWriter, ROWS_PER_TRANSACTION, Txn,
    apply::ChoiceSeen,
    binding::Bindings,
    classify::Classifier,
    conflict::ConflictRow,
    cursor::DAY,
    customer_key,
    device::{
        Activity, ChangeKind, ChangeSource, DeviceEdit, DeviceEdits, DeviceRow, Identifier,
        IdentifierKind, IdentifierRow, Origin, Verdict, decode_device_binding_key, device_prefix,
        identifier_key,
    },
    device_retention::NOT_SEEN_AGE,
    duid_link::LinksSeen,
    endpoint_binding::APPLY_DELAY,
    endpoint_link::TablesSeen,
    kind_number,
    logon_session::RebootSeen,
    retention::HistoryStarts,
};
use crate::{
    EXCLUSIVE, SentaEndpoint,
    classification::DaiOperatorClassification,
    tables::senta_endpoint::{next_period, trust},
    types::FromKeyValue,
};

/// The most endpoints one
/// [`Store::process_dai_endpoints`](crate::Store::process_dai_endpoints) call
/// takes.
pub const DAI_PROCESS_MAX_ENDPOINTS: usize = 50;
/// The time before "now" in which the order of the reports of two endpoints
/// tells that they are alive at the same time: 30 minutes.
const ALIVE_WINDOW: i64 = 30 * 60 * 1_000_000_000;
/// The number of times the reports have to come from the other endpoint than
/// the one before, the first one counted: A, B, A, B.
const ALIVE_TURNS: usize = 4;
/// How long after a `DuplicateKey` event the key counts as duplicated: 24
/// hours.
const DUPLICATED_KEY_AGE: i64 = DAY;
/// The least time by which a report moves the last seen time of a device: one
/// day.
const LAST_SEEN_STEP: i64 = DAY;
/// The time after its end a period of an address is kept: 30 days.
const ADDRESS_AGE: i64 = 30 * DAY;
/// How long after it was last confirmed a host state table is usable: 30 days.
const TABLE_AGE: i64 = 30 * DAY;
/// The fewest characters of a usable serial number.
const MIN_SERIAL_CHARS: usize = 4;
/// SMBIOS UUIDs that firmware vendors ship unset.
const UNUSABLE_UUIDS: [Uuid; 4] = [
    Uuid::nil(),
    Uuid::max(),
    Uuid::from_u128(0x0300_0200_0400_0500_0006_0007_0008_0009),
    Uuid::from_u128(0x1234_5678_1234_5678_90ab_cdde_efaa_bbcc),
];
/// Serial numbers that firmware vendors ship unset, in lowercase.
const UNUSABLE_SERIALS: [&str; 9] = [
    "to be filled by o.e.m.",
    "default string",
    "system serial number",
    "not specified",
    "not applicable",
    "none",
    "unknown",
    "0123456789",
    "123456789",
];

// ---- Public types ----

/// The state of the audit policy an endpoint reports.
///
/// It is stored by position: adding a state is possible only at the end, and
/// none can be removed or moved.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum DaiAuditPolicyState {
    /// The endpoint applied the audit policy.
    Applied,
    /// A group policy (GPO) manages the audit policy.
    ManagedByGpo,
    /// The audit policy is off.
    Off,
    /// Any other state.
    Other,
}

/// Whether an endpoint is a virtual desktop (VDI).
///
/// It is stored by position: adding a state is possible only at the end, and
/// none can be removed or moved.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum DaiVdiState {
    /// It is not known: the endpoint was approved before the state was stored.
    #[default]
    Unknown,
    /// The endpoint is a VDI.
    Yes,
    /// The endpoint is not a VDI.
    No,
}

/// The hardware an endpoint reports, as it reports it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaiEndpointHardware {
    /// The hash of the machine id.
    pub machine_id_hash: [u8; 32],
    /// The SMBIOS UUID; `None` for none.
    pub smbios_uuid: Option<String>,
    /// The SMBIOS serial number; `None` for none.
    pub smbios_serial: Option<String>,
}

/// What device identification takes from a status report of an endpoint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiEndpointReport {
    /// The endpoint.
    pub endpoint: Uuid,
    /// When the report was received, in nanoseconds since the UNIX epoch.
    ///
    /// This tells the report from the others of the endpoint: one with the time
    /// of the report processed last counts as that one, and is not processed.
    pub received_at: i64,
    /// The hardware the endpoint runs on.
    pub hardware: DaiEndpointHardware,
    /// The state of the audit policy.
    pub audit_policy: DaiAuditPolicyState,
    /// The OS family of the endpoint.
    pub os_family: DaiHostOsFamily,
    /// The IP addresses of the endpoint, in any order.
    pub addresses: Vec<IpAddr>,
}

/// An endpoint with a stored status report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaiReportedEndpoint {
    /// The endpoint.
    pub endpoint: Uuid,
    /// When its latest report was received, in nanoseconds since the UNIX
    /// epoch.
    pub received_at: i64,
}

/// A period in which an endpoint reported an IP address without a gap of more
/// than 15 minutes. Times are in nanoseconds since the UNIX epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaiEndpointAddress {
    /// The address.
    pub ip: IpAddr,
    /// When the address was first reported in the period.
    pub first_seen: i64,
    /// When the address was last reported in the period.
    pub last_seen: i64,
}

/// An endpoint of a device. Times are in nanoseconds since the UNIX epoch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiDeviceEndpoint {
    /// The endpoint.
    pub endpoint: Uuid,
    /// The host name it gave when it last connected; `None` if it is not
    /// enrolled any more.
    pub host_name: Option<String>,
    /// When its first report was received; `None` before one was processed.
    pub first_report: Option<i64>,
    /// When its latest report was received; `None` if none is stored.
    pub last_report: Option<i64>,
    /// Whether it is a VDI.
    pub vdi: DaiVdiState,
    /// The state of its audit policy; `None` before a report was processed.
    pub audit_policy: Option<DaiAuditPolicyState>,
    /// Its OS family; `None` before a report was processed.
    pub os_family: Option<DaiHostOsFamily>,
    /// Until when its key counts as duplicated, itself excluded; `None` if it
    /// never did. A time that has passed stays.
    pub key_duplicated_until: Option<i64>,
}

/// What [`Store::process_dai_endpoints`](crate::Store::process_dai_endpoints)
/// keeps in memory between its calls: the times of the reports of the last 30
/// minutes, by which it tells that two endpoints are alive at the same time, and
/// the interface, os and hardware tables it last went by of each endpoint, with
/// its device then, the last boot its sessions were ended by, up to when it
/// bound the addresses of each, the MACs, periods and device of each when it
/// last looked whether evidence is of another endpoint than chosen, and up to when it
/// looked at the reports of each address of each for the `DHCPv6` client ids (DUIDs)
/// that are its own, with the sign of late Replies there was then.
///
/// The caller starts with an empty one, keeps it, and passes the same one to
/// every call, for all customers. It need not be stored. Losing it only delays
/// what the report times show until the reports have come in that order again,
/// and has the tables and the addresses of every endpoint gone by once more, which
/// changes nothing. Only evidence that a MAC or a period first seen more than an
/// hour before could decide otherwise is not looked at again then. For the links of
/// DUIDs, it has all stored reports of every endpoint, those of up to 30 days, looked
/// at once more. The links there were already stay, but a DUID that a second endpoint is
/// found to support then overlaps. Whether that gives the same links as the record kept,
/// so that later leases go to the same devices, depends on whether the address periods
/// and the evidence are still stored, the interface table still says the same of the
/// address, and no device got the MAC in the DUID since. A DUID that the record kept
/// leaves without a link can be linked then, for example:
///
/// - if endpoints that reported an address at the same time came to be on one device
///   after their reports were handled, as by a merge; see "When the time of processing
///   matters" in the module documentation of `dai`;
/// - if a report was handled and rejected by the interface table, as one that lists the
///   address on an interface that does not count, and a table taken after the report
///   replaced that one, which has neither the address nor one that counts in its /64.
///   The new table decides nothing about the report, which then links the DUID if no
///   endpoint of another device, or of none, reported the address at that time.
///
/// Reports processed before are added to it without being processed again.
#[derive(Clone, Debug, Default)]
pub struct DaiEndpointReportTimes {
    reports: HashMap<u32, HashMap<Uuid, BTreeSet<i64>>>,
    tables: HashMap<u32, HashMap<Uuid, TablesSeen>>,
    reboots: HashMap<u32, HashMap<Uuid, RebootSeen>>,
    /// The time up to which the reports of each endpoint were applied.
    bound: HashMap<u32, HashMap<Uuid, i64>>,
    choices: HashMap<u32, HashMap<Uuid, ChoiceSeen>>,
    links: HashMap<u32, HashMap<Uuid, LinksSeen>>,
}

impl DaiEndpointReportTimes {
    /// Adds that `endpoint` of `customer` reported at `time`.
    fn add(&mut self, customer: u32, endpoint: Uuid, time: i64) {
        self.reports
            .entry(customer)
            .or_default()
            .entry(endpoint)
            .or_default()
            .insert(time);
    }

    /// Forgets the reports of `customer` before the 30 minutes up to `now`.
    fn forget_old(&mut self, customer: u32, now: i64) {
        let oldest = now.saturating_sub(ALIVE_WINDOW);
        if let Some(endpoints) = self.reports.get_mut(&customer) {
            endpoints.retain(|_, times| {
                times.retain(|time| *time >= oldest);
                !times.is_empty()
            });
        }
    }

    /// Forgets the reports of `customer`.
    fn forget_customer(&mut self, customer: u32) {
        self.reports.remove(&customer);
        self.tables.remove(&customer);
        self.reboots.remove(&customer);
        self.bound.remove(&customer);
        self.choices.remove(&customer);
        self.links.remove(&customer);
    }

    /// Returns which reports of `endpoint` of `customer` were looked at for the DUIDs
    /// it supports.
    pub(super) fn links_seen(&self, customer: u32, endpoint: Uuid) -> Option<&LinksSeen> {
        self.links.get(&customer)?.get(&endpoint)
    }

    /// Returns what was known of `endpoint` of `customer` when the processing last
    /// looked whether to choose endpoints again.
    pub(super) fn choice_seen(&self, customer: u32, endpoint: Uuid) -> Option<&ChoiceSeen> {
        self.choices.get(&customer)?.get(&endpoint)
    }

    /// Returns the os table of `endpoint` of `customer` that its sessions last
    /// went by.
    pub(super) fn reboot_seen(&self, customer: u32, endpoint: Uuid) -> Option<&RebootSeen> {
        self.reboots.get(&customer)?.get(&endpoint)
    }

    /// Returns up to when the reports of `endpoint` of `customer` were applied.
    pub(super) fn bound_until(&self, customer: u32, endpoint: Uuid) -> Option<i64> {
        self.bound.get(&customer)?.get(&endpoint).copied()
    }

    /// Returns what the tables of `endpoint` of `customer` last gone by were, and
    /// its device.
    pub(super) fn tables_seen(&self, customer: u32, endpoint: Uuid) -> Option<&TablesSeen> {
        self.tables.get(&customer)?.get(&endpoint)
    }

    /// Returns the time of the latest report of `endpoint` of `customer`.
    fn latest(&self, customer: u32, endpoint: Uuid) -> Option<i64> {
        self.reports.get(&customer)?.get(&endpoint)?.last().copied()
    }

    /// Returns until when, itself included, `a` and `b` count as alive at the
    /// same time if neither reports again, or `None` if they do not at `now`.
    ///
    /// They do if their reports in the 30 minutes up to `now`, that long ago
    /// included, came in the order A, B, A, B, or B, A, B, A, possibly with
    /// more in between. Two of one time count in the order of the endpoint ids.
    fn alive_together(&self, customer: u32, a: Uuid, b: Uuid, now: i64) -> Option<i64> {
        let endpoints = self.reports.get(&customer)?;
        let oldest = now.saturating_sub(ALIVE_WINDOW);
        let mut reports: Vec<(i64, Uuid)> = [a, b]
            .into_iter()
            .filter_map(|endpoint| Some((endpoint, endpoints.get(&endpoint)?)))
            .flat_map(|(endpoint, times)| times.range(oldest..).map(move |time| (*time, endpoint)))
            .collect();
        reports.sort_unstable();
        // The time of the last report of each turn.
        let mut turns: Vec<(Uuid, i64)> = Vec::new();
        for (time, endpoint) in reports {
            match turns.last_mut() {
                Some((last, end)) if *last == endpoint => *end = time,
                _ => turns.push((endpoint, time)),
            }
        }
        let (_, end) = turns.iter().rev().nth(ALIVE_TURNS - 1)?;
        Some(end.saturating_add(ALIVE_WINDOW))
    }
}

// ---- Rows ----

/// The stored value of a `dai endpoint reports` row: the latest report,
/// without its addresses.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct ReportRow {
    pub(super) received_at: i64,
    /// When the first report stored was received, which the later ones keep:
    /// the processing may see only the latest of several.
    pub(super) first_received_at: i64,
    pub(super) hardware: DaiEndpointHardware,
    pub(super) audit_policy: DaiAuditPolicyState,
    pub(super) os_family: DaiHostOsFamily,
}

/// The values of the hardware identifiers of an endpoint, `None` for one it
/// has not.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Hardware {
    machine_id_hash: Option<String>,
    smbios: Option<String>,
}

impl Hardware {
    /// Returns the hardware identifiers `reported` gives an endpoint of the
    /// VDI state `vdi`: none unless it is known not to be a VDI.
    fn of(reported: &DaiEndpointHardware, vdi: DaiVdiState) -> Self {
        if vdi != DaiVdiState::No {
            return Self::default();
        }
        Self {
            machine_id_hash: Some(data_encoding::HEXLOWER.encode(&reported.machine_id_hash)),
            smbios: smbios_value(
                reported.smbios_uuid.as_deref(),
                reported.smbios_serial.as_deref(),
            ),
        }
    }

    /// Returns the hardware identifiers.
    fn identifiers(&self) -> BTreeSet<Identifier> {
        [
            (IdentifierKind::MachineIdHash, &self.machine_id_hash),
            (IdentifierKind::Smbios, &self.smbios),
        ]
        .into_iter()
        .filter_map(|(kind, value)| {
            Some(Identifier {
                kind,
                value: value.clone()?,
            })
        })
        .collect()
    }

    /// Returns the identifier an endpoint of this hardware shares with one of
    /// `other`, or `None` if the two are not the same hardware.
    fn shared_with(&self, other: &Self) -> Option<Identifier> {
        let (kind, mine, theirs) = if self.smbios.is_some() && other.smbios.is_some() {
            (IdentifierKind::Smbios, &self.smbios, &other.smbios)
        } else {
            (
                IdentifierKind::MachineIdHash,
                &self.machine_id_hash,
                &other.machine_id_hash,
            )
        };
        let value = mine.clone()?;
        (Some(&value) == theirs.as_ref()).then_some(Identifier { kind, value })
    }
}

/// Returns the value of the SMBIOS identifier of `uuid` and `serial`, or
/// `None` without a usable UUID.
fn smbios_value(uuid: Option<&str>, serial: Option<&str>) -> Option<String> {
    let uuid = Uuid::parse_str(uuid?.trim()).ok()?;
    if UNUSABLE_UUIDS.contains(&uuid) {
        return None;
    }
    Some(match serial.and_then(usable_serial) {
        Some(serial) => format!("{uuid}/{serial}"),
        None => uuid.to_string(),
    })
}

/// Returns `serial` without surrounding whitespace, or `None` if it does not
/// tell one machine from another.
fn usable_serial(serial: &str) -> Option<&str> {
    let serial = serial.trim();
    let lower = serial.to_lowercase();
    let mut chars = lower.chars();
    let first = chars.next()?;
    let usable = serial.chars().count() >= MIN_SERIAL_CHARS
        && chars.any(|other| other != first)
        && !UNUSABLE_SERIALS.contains(&lower.as_str());
    usable.then_some(serial)
}

/// That an endpoint without a device was found alive at the same time as
/// another one with the same hardware.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct AliveMark {
    /// When the latest report of the endpoint was received by then. Neither it
    /// nor an earlier one puts the endpoint on a device any more.
    pub(super) report: i64,
    /// The latest time until when, itself included, the reports found show it
    /// for any such endpoint, whatever is received later.
    pub(super) until: i64,
}

/// The stored value of a `dai endpoints` row.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct EndpointRow {
    /// When the first report was received; `None` until one is processed.
    pub(super) first_report: Option<i64>,
    /// The hardware last taken over; see
    /// [`current_hardware`](Self::current_hardware).
    pub(super) hardware: Hardware,
    pub(crate) vdi: DaiVdiState,
    pub(super) audit_policy: Option<DaiAuditPolicyState>,
    pub(super) os_family: Option<DaiHostOsFamily>,
    /// Until when the endpoint's key counts as duplicated, itself excluded.
    pub(super) key_duplicated_until: Option<i64>,
    /// Whether an operator placed the endpoint on its device, by a merge or a
    /// split: no rule moves it then.
    pub(super) placed_by_operator: bool,
    /// The last time the endpoint was found alive at the same time as another
    /// while it had no device, on the hardware it has now.
    pub(super) alive_mark: Option<AliveMark>,
    /// When the report processed last was received; `None` if none was, or if
    /// the VDI state changed since. The stored report is not processed again
    /// while it is that one.
    pub(super) processed: Option<i64>,
    /// When the first usable interface table was received; `None` until one is.
    pub(super) interfaces_received: Option<i64>,
    /// When devices were merged without an operator because of this endpoint,
    /// those of the last 30 days as of the latest one.
    pub(super) merges: Vec<i64>,
    /// The host name the endpoint gave its device last; `None` until it gives
    /// one.
    pub(super) host_name: Option<String>,
    /// Whether an operator denied that the endpoint is a domain controller; see
    /// `domain_controller` for this and the next four.
    pub(super) dc_denied: bool,
    /// When the endpoint was first a confirmed domain controller.
    pub(super) dc_first_confirmed: Option<i64>,
    /// The last seen time of the latest record of its domain controller log that
    /// was applied or waits, up to an hour earlier than that.
    pub(super) dc_last_seen: Option<i64>,
    /// Whether ticket records of the endpoint were used while `HostState` was off.
    pub(super) dc_used_unchecked: bool,
    /// The SIDs of the domains for which a group table or a record of the log of the
    /// endpoint was used, the one used last at the end; see `privileged_member`.
    pub(super) dc_domains: Vec<String>,
}

impl EndpointRow {
    /// Returns whether a table confirmed at `confirmed_at` is of the endpoint
    /// itself: its key last counted as duplicated before that.
    pub(super) fn is_table_its_own(&self, confirmed_at: i64) -> bool {
        self.key_duplicated_until
            .is_none_or(|until| confirmed_at > until)
    }

    /// Returns whether a table confirmed at `confirmed_at` is *usable* at
    /// `now`.
    pub(super) fn is_usable(&self, confirmed_at: i64, now: i64) -> bool {
        confirmed_at >= now.saturating_sub(TABLE_AGE) && self.is_table_its_own(confirmed_at)
    }

    /// Returns the hardware the endpoint has now, or `None` if it is not known
    /// to be no VDI, whatever was taken over before that changed.
    fn current_hardware(&self) -> Option<&Hardware> {
        (self.vdi == DaiVdiState::No).then_some(&self.hardware)
    }

    /// Returns the hardware identifiers the endpoint has now.
    pub(super) fn identifiers(&self) -> BTreeSet<Identifier> {
        self.current_hardware()
            .map_or_else(BTreeSet::new, Hardware::identifiers)
    }

    /// Returns the identifier the endpoint shares with `other`, or `None` if
    /// the two do not have the same hardware.
    fn shared_with(&self, other: &Self) -> Option<Identifier> {
        self.current_hardware()?
            .shared_with(other.current_hardware()?)
    }

    /// Returns whether a report received at `received_at` and processed at `now`
    /// may be of another machine: the endpoint's key counted as duplicated at
    /// the earlier of the two times.
    ///
    /// The time of the report decides, so that a report left out while the mark
    /// lasted is not used when a changed VDI state has it processed again after
    /// it.
    fn may_be_of_another(&self, received_at: i64, now: i64) -> bool {
        self.key_duplicated_until
            .is_some_and(|until| received_at.min(now) < until)
    }

    /// Returns whether the endpoint, whose report received at `received_at` is
    /// processed at `now`, was found alive at the same time as another before,
    /// by reports that still tell so.
    fn was_alive_with_another(&self, received_at: i64, now: i64) -> bool {
        self.alive_mark
            .is_some_and(|mark| received_at <= mark.report || now <= mark.until)
    }
}

/// Another endpoint with the same hardware as one.
struct SameHardware {
    endpoint: Uuid,
    row: EndpointRow,
    /// The identifier the two share.
    shared: Identifier,
}

// ---- Keys ----

/// Returns the key of the endpoint's row in `dai endpoint reports` and `dai
/// endpoints`, and the prefix of its rows in `dai endpoint addresses`.
pub(super) fn endpoint_key(customer: u32, endpoint: Uuid) -> Vec<u8> {
    KeyWriter::default().u32(customer).uuid(endpoint).finish()
}

/// Decodes the key of a `dai endpoint reports` or `dai endpoints` row.
pub(super) fn decode_endpoint_key(key: &[u8]) -> Result<(u32, Uuid)> {
    let mut reader = KeyReader::new(key);
    let customer = reader.u32()?;
    let endpoint = reader.uuid()?;
    reader.finish()?;
    Ok((customer, endpoint))
}

/// Returns the prefix of the `dai endpoint addresses` keys of (`customer`,
/// `endpoint`, `ip`).
fn address_prefix(customer: u32, endpoint: Uuid, ip: IpAddr) -> KeyWriter {
    KeyWriter::default().u32(customer).uuid(endpoint).ip(ip)
}

/// Decodes a `dai endpoint addresses` row.
pub(super) fn decode_address(key: &[u8], value: &[u8]) -> Result<DaiEndpointAddress> {
    Ok(decode_address_of(key, value)?.1)
}

/// Decodes a `dai endpoint addresses` row with its endpoint.
pub(super) fn decode_address_of(key: &[u8], value: &[u8]) -> Result<(Uuid, DaiEndpointAddress)> {
    let mut reader = KeyReader::new(key);
    reader.u32()?;
    let endpoint = reader.uuid()?;
    let ip = reader.ip()?;
    let first_seen = reader.i64()?;
    reader.finish()?;
    let last_seen = super::super::deserialize(value)?;
    Ok((
        endpoint,
        DaiEndpointAddress {
            ip,
            first_seen,
            last_seen,
        },
    ))
}

/// Returns the key of the `dai endpoint hardware` row of `endpoint` for `id`.
/// Without its last component it is the key [`identifier_key`] gives, so that
/// one is the prefix of the rows of `id`.
fn hardware_key(customer: u32, id: &Identifier, endpoint: Uuid) -> Vec<u8> {
    let mut key = identifier_key(customer, id);
    key.extend_from_slice(endpoint.as_bytes());
    key
}

/// Returns the endpoint of a `dai endpoint hardware` key.
fn decode_hardware_key(key: &[u8]) -> Result<Uuid> {
    let mut reader = KeyReader::new(key);
    reader.u32()?;
    reader.byte()?;
    reader.str()?;
    let endpoint = reader.uuid()?;
    reader.finish()?;
    Ok(endpoint)
}

/// The source of the changes a report makes to a device.
fn report_source() -> ChangeSource {
    ChangeSource::Observation(kind_number(DaiObservationKind::EndpointReport))
}

impl Dai<'_> {
    // ---- Storing ----

    /// Returns the row of the enrolled endpoint `endpoint` as `reader` sees it,
    /// not read for update: it is rewritten whenever the endpoint connects.
    pub(super) fn senta_endpoint_in(
        &self,
        reader: &(impl DaiRead + ?Sized),
        endpoint: Uuid,
    ) -> Result<Option<SentaEndpoint>> {
        let key = trust::keys::endpoint(endpoint);
        reader
            .value(&self.senta_endpoints, &key)
            .context("cannot read the senta endpoints")?
            .map(|value| SentaEndpoint::from_key_value(&key, &value))
            .transpose()
    }

    /// Stores `report`, as
    /// [`Store::store_dai_endpoint_report`](crate::Store::store_dai_endpoint_report)
    /// describes.
    ///
    /// It runs for every report of every endpoint, so it reads and writes no
    /// device, identifier or binding.
    pub(crate) fn store_endpoint_report(&self, report: &DaiEndpointReport) -> Result<()> {
        let addresses: BTreeSet<IpAddr> = report.addresses.iter().copied().collect();
        self.write_if(|txn| {
            let Some(endpoint) = self.senta_endpoint_in(txn, report.endpoint)? else {
                return Ok(((), false));
            };
            let customer = endpoint.customer_id;
            if !self
                .host_settings(txn, customer)?
                .device_account_identification
            {
                return Ok(((), false));
            }
            // Read for update before the scans below, which are not tracked:
            // two stores of one endpoint conflict on it.
            let key = endpoint_key(customer, report.endpoint);
            let stored: Option<ReportRow> = Self::get_row(txn, &self.endpoint_reports, &key)?;
            let row = ReportRow {
                received_at: report.received_at,
                first_received_at: stored.map_or(report.received_at, |row| row.first_received_at),
                hardware: report.hardware.clone(),
                audit_policy: report.audit_policy,
                os_family: report.os_family,
            };
            Self::put_row(txn, &self.endpoint_reports, &key, &row)?;
            for ip in &addresses {
                let prefix = address_prefix(customer, report.endpoint, *ip).finish();
                let latest = Self::scan(&self.endpoint_addresses, txn, &prefix)?
                    .into_iter()
                    .map(|(key, value)| decode_address(&key, &value))
                    .collect::<Result<Vec<_>>>()?
                    .into_iter()
                    .max_by_key(|period| period.last_seen)
                    .map(|period| (period.first_seen, period.last_seen));
                if let Some((first, last)) = next_period(latest, report.received_at) {
                    let key = address_prefix(customer, report.endpoint, *ip)
                        .i64(first)
                        .finish();
                    Self::put_row(txn, &self.endpoint_addresses, &key, &last)?;
                }
            }
            #[cfg(test)]
            super::run_before_commit_hook(self.db);
            Ok(((), true))
        })
    }

    /// Returns the endpoint row of `endpoint`, read for update within `txn`,
    /// or that of an endpoint nothing is known of if there is none.
    pub(super) fn endpoint_in(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
    ) -> Result<EndpointRow> {
        let key = endpoint_key(customer, endpoint);
        Ok(Self::get_row(txn, &self.endpoints, &key)?.unwrap_or_default())
    }

    /// Returns the endpoint row of `endpoint` as `reader` sees it, not read for
    /// update, or `None` if there is none.
    pub(super) fn endpoint_seen_by(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        endpoint: Uuid,
    ) -> Result<Option<EndpointRow>> {
        Self::value_in(reader, &self.endpoints, &endpoint_key(customer, endpoint))
    }

    /// Writes, within `txn`, the endpoint row of `endpoint` as it is, so that
    /// whoever read it for update conflicts: deleting it again where there is
    /// none, since a delete is a write too and leaves no row behind.
    pub(super) fn touch_endpoint(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
    ) -> Result<()> {
        let key = endpoint_key(customer, endpoint);
        let value = txn
            .get_for_update_cf(self.endpoints.cf, &key, super::EXCLUSIVE)
            .context("cannot read DAI tables")?;
        match value {
            Some(value) => txn
                .put_cf(self.endpoints.cf, key, value)
                .context("cannot write DAI tables"),
            None => Self::delete_row(txn, &self.endpoints, &key),
        }
    }

    /// Changes, within `txn`, the endpoint row of `endpoint` as `change` says,
    /// writing it only if that changes a value, and returns whether it did.
    pub(super) fn change_endpoint(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
        change: impl FnOnce(&mut EndpointRow),
    ) -> Result<bool> {
        let stored = self.endpoint_in(txn, customer, endpoint)?;
        let mut row = stored.clone();
        change(&mut row);
        if row == stored {
            return Ok(false);
        }
        let key = endpoint_key(customer, endpoint);
        Self::put_row(txn, &self.endpoints, &key, &row)?;
        Ok(true)
    }

    /// Records within `txn` that an interface table of `endpoint` that is usable
    /// was received at `received`, unless one was before.
    pub(super) fn receive_interfaces(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
        received: i64,
    ) -> Result<()> {
        self.change_endpoint(txn, customer, endpoint, |row| {
            row.interfaces_received.get_or_insert(received);
        })
        .map(|_| ())
    }

    /// Records within `txn` that `name` is the host name `endpoint` gave its
    /// device last.
    pub(super) fn record_host_name(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
        name: &str,
    ) -> Result<()> {
        self.change_endpoint(txn, customer, endpoint, |row| {
            row.host_name = Some(name.to_string());
        })
        .map(|_| ())
    }

    /// Records within `txn` that two devices were merged at `now` without an
    /// operator because of `endpoint`, and forgets the merges before `oldest`.
    pub(super) fn record_automatic_merge(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
        now: i64,
        oldest: i64,
    ) -> Result<()> {
        self.change_endpoint(txn, customer, endpoint, |row| {
            row.merges.retain(|time| *time >= oldest);
            row.merges.push(now);
        })
        .map(|_| ())
    }

    /// Stores within `txn` whether `endpoint` is a VDI, whatever the
    /// customer's settings.
    ///
    /// If that changes the state, the stored report counts as not processed:
    /// it gives the endpoint other hardware now.
    pub(crate) fn set_endpoint_vdi(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
        vdi: bool,
    ) -> Result<()> {
        let vdi = if vdi {
            DaiVdiState::Yes
        } else {
            DaiVdiState::No
        };
        self.change_endpoint(txn, customer, endpoint, |row| {
            if row.vdi != vdi {
                row.vdi = vdi;
                row.processed = None;
            }
        })
        .map(|_| ())
    }

    /// Returns the endpoint row of `endpoint`, or `None` if there is none.
    #[cfg(test)]
    pub(crate) fn endpoint_row(
        &self,
        customer: u32,
        endpoint: Uuid,
    ) -> Result<Option<EndpointRow>> {
        self.endpoint_seen_by(&self.db.snapshot(), customer, endpoint)
    }

    /// Records within `txn` that an operator placed `endpoint` on its device.
    pub(super) fn place_by_operator(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
    ) -> Result<()> {
        self.change_endpoint(txn, customer, endpoint, |row| row.placed_by_operator = true)
            .map(|_| ())
    }

    /// Records at `now` that a `DuplicateKey` event of `endpoint` happened at
    /// `happened_at`, as
    /// [`Store::record_dai_duplicate_key`](crate::Store::record_dai_duplicate_key)
    /// describes.
    pub(crate) fn record_duplicate_key(
        &self,
        endpoint: Uuid,
        happened_at: i64,
        now: i64,
    ) -> Result<()> {
        let until = happened_at.saturating_add(DUPLICATED_KEY_AGE);
        if until <= now {
            return Ok(());
        }
        self.write_if(|txn| {
            let Some(enrolled) = self.senta_endpoint_in(txn, endpoint)? else {
                return Ok(((), false));
            };
            let customer = enrolled.customer_id;
            if !self
                .host_settings(txn, customer)?
                .device_account_identification
            {
                return Ok(((), false));
            }
            let changed = self.change_endpoint(txn, customer, endpoint, |row| {
                row.key_duplicated_until = row.key_duplicated_until.max(Some(until));
            })?;
            Ok(((), changed))
        })
    }

    // ---- Processing ----

    /// Processes `endpoints` of the customer at `now` in one transaction, and
    /// releases the records of their domain controller logs in further ones, as
    /// [`Store::process_dai_endpoints`](crate::Store::process_dai_endpoints)
    /// describes, adding the times of their reports to `times`.
    ///
    /// With device identification off it only does the latter.
    ///
    /// Only the reports not processed yet go through the steps, and only the
    /// endpoints whose tables or device changed through those of
    /// `endpoint_link`. The last boot of a new os table ends the sessions from
    /// before it, also of an endpoint without a report. Then the endpoints using
    /// shared MACs are chosen again where something new of those that reported can
    /// change it, the DUIDs they show to be their own are linked to them (see
    /// `duid_link`), and their addresses go through the step of `endpoint_binding`.
    /// Without anything to write nothing is committed. The steps run one after the
    /// other over all of them, so that an endpoint is linked and separated by what
    /// the others report now, in whatever order they are given.
    pub(crate) fn process_endpoints(
        &self,
        customer: u32,
        endpoints: &[Uuid],
        times: &mut DaiEndpointReportTimes,
        now: i64,
    ) -> Result<()> {
        if endpoints.len() > DAI_PROCESS_MAX_ENDPOINTS {
            bail!(
                "at most {DAI_PROCESS_MAX_ENDPOINTS} endpoints are processed at once, not {}",
                endpoints.len()
            );
        }
        let done = self.write_if(|txn| {
            if !self
                .host_settings(txn, customer)?
                .device_account_identification
            {
                times.forget_customer(customer);
                return Ok((None, false));
            }
            let mut reports = BTreeMap::new();
            let mut reported = BTreeMap::new();
            for &endpoint in endpoints {
                let key = endpoint_key(customer, endpoint);
                if let Some(row) = Self::value_in::<ReportRow>(txn, &self.endpoint_reports, &key)? {
                    times.add(customer, endpoint, row.received_at);
                    reported.insert(endpoint, row.received_at);
                    let processed = self.endpoint_in(txn, customer, endpoint)?.processed;
                    if processed != Some(row.received_at) {
                        reports.insert(endpoint, row);
                    }
                }
            }
            times.forget_old(customer, now);
            let mut devices_before = BTreeMap::new();
            for &endpoint in reported.keys() {
                let device = self.endpoint_device_in(txn, customer, endpoint)?;
                devices_before.insert(endpoint, device);
            }

            for (&endpoint, report) in &reports {
                self.take_over_report(txn, customer, endpoint, report, now)?;
            }
            for (&endpoint, report) in &reports {
                self.link_reinstalled(txn, customer, endpoint, report.received_at, times, now)?;
            }
            for (&endpoint, report) in &reports {
                self.separate_clones(txn, customer, endpoint, report.received_at, times, now)?;
            }
            for (&endpoint, report) in &reports {
                self.see_device(txn, customer, endpoint, report.received_at, now)?;
            }
            let seen = self.follow_host_tables(txn, customer, &reported, times, now)?;
            let (reboots, ended) =
                self.end_sessions_by_reboot(txn, customer, endpoints, times, now)?;
            let followed = seen.iter().map(|(endpoint, _)| *endpoint).collect();
            let (choices, chose) =
                self.choose_again(txn, customer, &devices_before, &followed, times, now)?;
            let bound: Vec<Uuid> = reported.into_keys().collect();
            let reporting = bound.iter().copied();
            let (links, linked) = self.link_duids(txn, customer, reporting.clone(), times, now)?;
            let wrote = self.bind_reported_addresses(txn, customer, reporting, times, now)?;
            #[cfg(test)]
            super::run_before_commit_hook(self.db);
            let changed = ended || chose || linked || wrote;
            let any = !reports.is_empty() || !seen.is_empty() || changed;
            Ok((Some((seen, reboots, bound, choices, links)), any))
        })?;
        let Some((seen, reboots, bound, choices, links)) = done else {
            // The records wait whether device identification is on or off, and are
            // deleted at the same age.
            return self.release_dc_log(customer, endpoints, now);
        };
        // Only what was committed counts as done.
        for (endpoint, tables) in seen {
            times
                .tables
                .entry(customer)
                .or_default()
                .insert(endpoint, tables);
        }
        for (endpoint, reboot) in reboots {
            times
                .reboots
                .entry(customer)
                .or_default()
                .insert(endpoint, reboot);
        }
        for (endpoint, choice) in choices {
            times
                .choices
                .entry(customer)
                .or_default()
                .insert(endpoint, choice);
        }
        for (endpoint, link) in links {
            times
                .links
                .entry(customer)
                .or_default()
                .insert(endpoint, link);
        }
        for endpoint in bound {
            times
                .bound
                .entry(customer)
                .or_default()
                .insert(endpoint, now.saturating_sub(APPLY_DELAY));
        }
        self.release_dc_log(customer, endpoints, now)
    }

    /// Returns the current device of `endpoint`, or `None` if it has none,
    /// reading the identifier and the device for update within `txn`.
    pub(super) fn device_of_endpoint(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
    ) -> Result<Option<Uuid>> {
        let held = self.identifier_in(txn, customer, &Identifier::endpoint(endpoint))?;
        let Some(device) = held.and_then(|row| row.device) else {
            return Ok(None);
        };
        // A deletion of the customer in progress deletes the devices first.
        Ok(self
            .device_in(txn, customer, device)?
            .is_some()
            .then_some(device))
    }

    /// Takes `report` of `endpoint` over into its endpoint row, which holds it
    /// as processed from then on, within `txn` at `now`, and changes its device
    /// if its hardware changed.
    ///
    /// If the endpoint's key counted as duplicated when the report was received,
    /// that may be of another machine, and the hardware stays as it is.
    fn take_over_report(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
        report: &ReportRow,
        now: i64,
    ) -> Result<()> {
        let mut changed = None;
        self.change_endpoint(txn, customer, endpoint, |row| {
            row.processed = Some(report.received_at);
            row.first_report.get_or_insert(report.first_received_at);
            row.audit_policy = Some(report.audit_policy);
            row.os_family = Some(report.os_family);
            let hardware = Hardware::of(&report.hardware, row.vdi);
            if !row.may_be_of_another(report.received_at, now) && row.hardware != hardware {
                let old = std::mem::replace(&mut row.hardware, hardware.clone());
                row.alive_mark = None;
                changed = Some((old, hardware));
            }
        })?;
        match changed {
            Some((old, new)) => {
                self.change_hardware(txn, customer, endpoint, (&old, &new), report, now)
            }
            None => Ok(()),
        }
    }

    /// Changes the hardware of `endpoint`, which `report` changed from `old` to
    /// `new`, in the hardware table and on the endpoint's device, if it has one,
    /// within `txn` at `now`. The device follows the endpoint id.
    fn change_hardware(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
        (old, new): (&Hardware, &Hardware),
        report: &ReportRow,
        now: i64,
    ) -> Result<()> {
        let time = report.received_at;
        let (before, after) = (old.identifiers(), new.identifiers());
        for id in before.difference(&after) {
            let key = hardware_key(customer, id, endpoint);
            Self::delete_row(txn, &self.endpoint_hardware, &key)?;
        }
        for id in after.difference(&before) {
            let key = hardware_key(customer, id, endpoint);
            Self::put_row(txn, &self.endpoint_hardware, &key, &())?;
        }

        let Some(device) = self.device_of_endpoint(txn, customer, endpoint)? else {
            return Ok(());
        };
        let mut edits = DeviceEdits::default();
        let edit = edits.existing(self, txn, customer, device)?;
        let mut of_others = BTreeSet::new();
        for other in edit.row.endpoints()? {
            if other != endpoint {
                of_others.extend(self.endpoint_in(txn, customer, other)?.identifiers());
            }
        }
        for id in before.difference(&after) {
            if of_others.contains(id) {
                continue;
            }
            if let Some(mut row) = self.identifier_in(txn, customer, id)?
                && row.device == Some(device)
            {
                row.release(time);
                self.put_identifier(txn, customer, id, &row)?;
                edit.remove_identifier(id);
            }
        }
        let mut disputed = BTreeSet::new();
        for id in after.difference(&before) {
            let Some(holder) = self.hold_identifier(txn, customer, edit, device, id, time)? else {
                continue;
            };
            let Some(held_by) = self.device_in(txn, customer, holder)? else {
                continue;
            };
            for other in held_by.endpoints()? {
                let other = self.endpoint_in(txn, customer, other)?;
                if let Some(shared) = other
                    .current_hardware()
                    .and_then(|hardware| new.shared_with(hardware))
                {
                    disputed.insert((shared, holder));
                }
            }
        }
        edits.flush(
            self,
            txn,
            customer,
            report_source(),
            time,
            &Classifier::new(now),
        )?;
        for (shared, holder) in disputed {
            self.dispute_hardware(txn, customer, &shared, [holder, device], time, now)?;
        }
        Ok(())
    }

    /// Gives `id` at `time`, within `txn`, to `device`, whose edit is `edit`,
    /// unless another device holds it, which is returned then. An identifier
    /// that left its last holder belongs to `device` from then on.
    pub(super) fn hold_identifier(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        edit: &mut DeviceEdit,
        device: Uuid,
        id: &Identifier,
        time: i64,
    ) -> Result<Option<Uuid>> {
        let mut row = self
            .identifier_in(txn, customer, id)?
            .unwrap_or(IdentifierRow {
                device: None,
                last_confirmed: time,
                earlier_owners: Vec::new(),
            });
        match row.device {
            Some(holder) if holder != device => return Ok(Some(holder)),
            Some(_) => {}
            None => {
                row.device = Some(device);
                row.last_confirmed = row.last_confirmed.max(time);
                self.put_identifier(txn, customer, id, &row)?;
            }
        }
        edit.add_identifier(id);
        Ok(None)
    }

    /// Records within `txn`, at `now`, the conflict over `id`, a hardware
    /// identifier that endpoints of `devices` share, seen in a report at
    /// `time`, and appends it to the customer's change feed if that opened it.
    fn dispute_hardware(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        id: &Identifier,
        devices: [Uuid; 2],
        time: i64,
        now: i64,
    ) -> Result<()> {
        let opened = self.record_conflict(txn, customer, id, devices, (time, time), now)?;
        self.append_changes(txn, customer, now, time, opened.into_iter().collect())
    }

    /// Returns the other endpoints with the same hardware as `endpoint`, whose
    /// row is `row`, in id order, each read for update within `txn`.
    ///
    /// It reads only endpoints that have one of its hardware identifiers.
    fn same_hardware_in(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
        row: &EndpointRow,
    ) -> Result<Vec<SameHardware>> {
        let mut found = BTreeSet::new();
        for id in row.identifiers() {
            let prefix = identifier_key(customer, &id);
            for (key, _) in Self::scan(&self.endpoint_hardware, txn, &prefix)? {
                found.insert(decode_hardware_key(&key)?);
            }
        }
        found.remove(&endpoint);
        let mut same = Vec::new();
        for other in found {
            let other_row = self.endpoint_in(txn, customer, other)?;
            if let Some(shared) = row.shared_with(&other_row) {
                same.push(SameHardware {
                    endpoint: other,
                    row: other_row,
                    shared,
                });
            }
        }
        Ok(same)
    }

    /// Puts `endpoint`, which has no device, on the device of another endpoint
    /// with the same hardware, within `txn` at `now`: it was reinstalled, which
    /// gave it a new id. Its report is of `time`.
    ///
    /// It stays without a device if it is alive at the same time as any
    /// endpoint with the same hardware, also by what was found before `times`
    /// was lost, if an operator placed it, or if its key
    /// counted as duplicated when the report was received. An endpoint with
    /// which it shares an identifier under an open or acknowledged conflict does
    /// not count. Of several devices, that of the endpoint that reported last is
    /// taken.
    fn link_reinstalled(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
        time: i64,
        times: &DaiEndpointReportTimes,
        now: i64,
    ) -> Result<()> {
        if self.device_of_endpoint(txn, customer, endpoint)?.is_some() {
            return Ok(());
        }
        let row = self.endpoint_in(txn, customer, endpoint)?;
        if row.placed_by_operator
            || row.may_be_of_another(time, now)
            || row.was_alive_with_another(time, now)
        {
            return Ok(());
        }
        let same = self.same_hardware_in(txn, customer, endpoint, &row)?;
        if same.iter().any(|other| {
            times
                .alive_together(customer, endpoint, other.endpoint, now)
                .is_some()
        }) {
            return Ok(());
        }
        let mut latest: Option<(Option<i64>, Uuid, Uuid)> = None;
        for other in same {
            let key = identifier_key(customer, &other.shared);
            if Self::get_row::<ConflictRow>(txn, &self.conflicts, &key)?
                .is_some_and(|conflict| conflict.lowers_certainty())
            {
                continue;
            }
            if let Some(device) = self.device_of_endpoint(txn, customer, other.endpoint)? {
                let key = endpoint_key(customer, other.endpoint);
                let reported = Self::value_in::<ReportRow>(txn, &self.endpoint_reports, &key)?
                    .map(|report| report.received_at);
                latest = latest.max(Some((reported, other.endpoint, device)));
            }
        }
        let Some((_, _, device)) = latest else {
            return Ok(());
        };
        let mut edits = DeviceEdits::default();
        self.put_endpoint_on(txn, customer, endpoint, device, time, &mut edits)?;
        edits.flush(
            self,
            txn,
            customer,
            report_source(),
            time,
            &Classifier::new(now),
        )
    }

    /// Puts `endpoint`, which has no device, on `device` at `time` within
    /// `txn`, leaving the change of the device in `edits`.
    ///
    /// The device gets the endpoint id and those hardware identifiers of the
    /// endpoint that no device holds. One that another device holds stays there,
    /// without a conflict: many virtual machines made from one template would
    /// otherwise become one.
    pub(super) fn put_endpoint_on(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
        device: Uuid,
        time: i64,
        edits: &mut DeviceEdits,
    ) -> Result<()> {
        let hardware = self.endpoint_in(txn, customer, endpoint)?.identifiers();
        let edit = edits.existing(self, txn, customer, device)?;
        let id = Identifier::endpoint(endpoint);
        if let Some(holder) = self.hold_identifier(txn, customer, edit, device, &id, time)? {
            bail!("endpoint {endpoint} is on DAI device {holder} already");
        }
        for id in &hardware {
            self.hold_identifier(txn, customer, edit, device, id, time)?;
        }
        Ok(())
    }

    /// Finds, within `txn` at `now`, the endpoints with the same hardware that
    /// are alive at the same time as `endpoint`, whose report is of `time`: the
    /// hardware was cloned.
    ///
    /// Of two on one device the one enrolled later is detached, unless an
    /// operator placed it. A conflict over the identifier they share then names
    /// the devices the two are on. While one has none there is no conflict, and
    /// only the row of that one keeps what was found.
    fn separate_clones(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
        time: i64,
        times: &DaiEndpointReportTimes,
        now: i64,
    ) -> Result<()> {
        let row = self.endpoint_in(txn, customer, endpoint)?;
        for other in self.same_hardware_in(txn, customer, endpoint, &row)? {
            let Some(until) = times.alive_together(customer, endpoint, other.endpoint, now) else {
                continue;
            };
            let mine = self.device_of_endpoint(txn, customer, endpoint)?;
            let theirs = self.device_of_endpoint(txn, customer, other.endpoint)?;
            let (Some(mut mine), Some(mut theirs)) = (mine, theirs) else {
                for (endpoint, device) in [(endpoint, mine), (other.endpoint, theirs)] {
                    if device.is_none()
                        && let Some(report) = times.latest(customer, endpoint)
                    {
                        self.mark_alive(txn, customer, endpoint, AliveMark { report, until })?;
                    }
                }
                continue;
            };
            if mine == theirs {
                let enrolled = |endpoint| -> Result<(Option<i64>, Uuid)> {
                    let row = self.senta_endpoint_in(txn, endpoint)?;
                    Ok((row.map(|row| row.enrolled_at), endpoint))
                };
                if enrolled(endpoint)? > enrolled(other.endpoint)? {
                    if !row.placed_by_operator {
                        mine = self.detach_endpoint(txn, customer, mine, endpoint, now)?;
                    }
                } else if !other.row.placed_by_operator {
                    theirs = self.detach_endpoint(txn, customer, theirs, other.endpoint, now)?;
                }
            }
            self.dispute_hardware(txn, customer, &other.shared, [mine, theirs], time, now)?;
        }
        Ok(())
    }

    /// Extends the mark of `endpoint`, which has no device, by `mark` within
    /// `txn`, writing only if that changes it.
    ///
    /// The later of each of the two times is kept: a report of the other
    /// endpoint can show for longer that the two are alive, without a new report
    /// of this one, and so can another clone with the same report of this one.
    fn mark_alive(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
        mark: AliveMark,
    ) -> Result<()> {
        self.change_endpoint(txn, customer, endpoint, |row| {
            row.alive_mark = Some(row.alive_mark.map_or(mark, |stored| AliveMark {
                report: stored.report.max(mark.report),
                until: stored.until.max(mark.until),
            }));
        })
        .map(|_| ())
    }

    /// Moves `endpoint` from `original` to a new device at `now` within `txn`,
    /// and returns the new one.
    ///
    /// The new device holds the endpoint id from `now` on, and the MACs of
    /// `original` that this endpoint and no other ever reported. Everything but
    /// the open bindings [`end_bindings`](Self::end_bindings) ends stays with
    /// `original`, the endpoint's hardware identifiers included. Both devices
    /// get one change entry of kind split, naming the other.
    pub(super) fn detach_endpoint(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        original: Uuid,
        endpoint: Uuid,
        now: i64,
    ) -> Result<Uuid> {
        let mut edits = DeviceEdits::default();
        let mut moved = vec![Identifier::endpoint(endpoint)];
        for id in &edits
            .existing(self, txn, customer, original)?
            .row
            .identifiers
        {
            if id.kind == IdentifierKind::Mac
                && self
                    .mac_reporters(txn, customer, &id.value)?
                    .into_keys()
                    .eq([endpoint])
            {
                moved.push(id.clone());
            }
        }
        let new = edits.new_id(self, txn, customer)?;
        for id in &moved {
            let mut row = self
                .identifier_in(txn, customer, id)?
                .filter(|row| row.device == Some(original))
                .context("the DAI device to detach from does not hold the identifier")?;
            row.release(now);
            row.device = Some(new);
            row.last_confirmed = row.last_confirmed.max(now);
            self.put_identifier(txn, customer, id, &row)?;
        }
        self.end_bindings(txn, customer, original, &moved, now)?;

        let edit = edits.insert(
            new,
            DeviceRow {
                identifiers: Vec::new(),
                names: Vec::new(),
                dhcp_server_seen: None,
                first_seen: Some(now),
                last_seen: Some(now),
                created: now,
                verdict: Verdict::Observed,
                activity: Activity::Active,
                origin: Origin::Observation,
                operator_asset_id: None,
                tags: Vec::new(),
                owner: None,
                criticality: None,
                memo: String::new(),
                fixed_ips: BTreeSet::new(),
                operator_classification: DaiOperatorClassification::default(),
                version: 0,
            },
            false,
        );
        for id in &moved {
            edit.add_identifier(id);
        }
        edit.mark(ChangeKind::Split, original);
        let edit = edits.existing(self, txn, customer, original)?;
        for id in &moved {
            edit.remove_identifier(id);
        }
        edit.mark(ChangeKind::Split, new);
        edits.flush(
            self,
            txn,
            customer,
            ChangeSource::Automatic,
            now,
            &Classifier::new(now),
        )?;
        Ok(new)
    }

    /// Ends at `now`, within `txn`, the open bindings of `device` that go with one
    /// of the identifiers `moved`, which leave the device, as if their end had been
    /// observed.
    ///
    /// They are not moved: the next evidence opens a binding of the device that
    /// holds the identifier then. The caller writes the row of `device`, which
    /// every writer that adds a binding of it writes too, so that the untracked
    /// scan here misses none.
    fn end_bindings(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        device: Uuid,
        moved: &[Identifier],
        now: i64,
    ) -> Result<()> {
        let mut addresses = BTreeSet::new();
        for (key, _) in Self::scan(&self.device_bindings, txn, &device_prefix(customer, device))? {
            let (_, _, site, ip, _) = decode_device_binding_key(&key)?;
            addresses.insert((site, ip));
        }
        for (site, ip) in addresses {
            let lock = self.lock_ip_state(txn, customer, &site, ip)?;
            let stored = self.bindings_in(txn, customer, &site, ip)?;
            let mut current = Bindings(stored.clone(), Vec::new());
            for (start, row) in &stored {
                if row.device == device
                    && moved.contains(&row.carrier())
                    && now < row.effective_end()
                {
                    current.close(*start, now);
                }
            }
            if self.write_bindings(txn, customer, &site, ip, &stored, &current.0)? {
                self.write_ip_state(txn, &lock)?;
            }
        }
        Ok(())
    }

    /// Moves, within `txn` at `now`, the last seen time of the device of
    /// `endpoint`, if it has one, to `time`, that of its report, unless that is
    /// less than a day later, and makes a device that is not seen active.
    ///
    /// A device last seen longer ago than one becomes "not seen" by stays so
    /// if the report does not move that time: the report, processed again for a
    /// changed VDI state, is as old.
    fn see_device(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
        time: i64,
        now: i64,
    ) -> Result<()> {
        let Some(device) = self.device_of_endpoint(txn, customer, endpoint)? else {
            return Ok(());
        };
        let mut edits = DeviceEdits::default();
        let edit = edits.existing(self, txn, customer, device)?;
        match edit.row.last_seen {
            Some(last) if time < last.saturating_add(LAST_SEEN_STEP) => {
                if edit.row.activity == Activity::NotSeen
                    && last >= now.saturating_sub(NOT_SEEN_AGE)
                {
                    edit.set_activity(Activity::Active);
                }
            }
            _ => edit.touch(time, time),
        }
        edits.flush(
            self,
            txn,
            customer,
            report_source(),
            time,
            &Classifier::new(now),
        )
    }

    // ---- Splits ----

    /// Returns what a split of `chosen` moves from a device that holds `held`,
    /// and the endpoints among it, read for update within `txn`.
    ///
    /// The hardware identifiers of a chosen endpoint go with it, except those
    /// that an endpoint that stays has too.
    pub(super) fn split_with_hardware(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        held: &[Identifier],
        chosen: &[Identifier],
    ) -> Result<(Vec<Identifier>, Vec<Uuid>)> {
        let mut moving = Vec::new();
        let mut of_moving = BTreeSet::new();
        let mut of_staying = BTreeSet::new();
        for id in held {
            if id.kind != IdentifierKind::EndpointId {
                continue;
            }
            let endpoint = Uuid::parse_str(&id.value)
                .context("an endpoint id of a DAI device is not a UUID")?;
            let row = self.endpoint_in(txn, customer, endpoint)?;
            if chosen.contains(id) {
                // Also those a changed VDI state takes away from it next.
                of_moving.extend(row.hardware.identifiers());
                moving.push(endpoint);
            } else {
                of_staying.extend(row.identifiers());
            }
        }
        let mut all = chosen.to_vec();
        for id in of_moving.difference(&of_staying) {
            if held.contains(id) && !all.contains(id) {
                all.push(id.clone());
            }
        }
        Ok((all, moving))
    }

    // ---- Reading ----

    /// Returns the customer's endpoints with a stored report, in id order, as
    /// [`Store::dai_reported_endpoints`](crate::Store::dai_reported_endpoints)
    /// describes.
    pub(crate) fn reported_endpoints(&self, customer: u32) -> Result<Vec<DaiReportedEndpoint>> {
        let snapshot = self.db.snapshot();
        Self::scan(&self.endpoint_reports, &snapshot, &customer_key(customer))?
            .into_iter()
            .map(|(key, value)| {
                let (_, endpoint) = decode_endpoint_key(&key)?;
                let row: ReportRow = super::super::deserialize(&value)?;
                Ok(DaiReportedEndpoint {
                    endpoint,
                    received_at: row.received_at,
                })
            })
            .collect()
    }

    /// Returns the periods of the addresses `endpoint` reported, as
    /// [`Store::dai_endpoint_addresses`](crate::Store::dai_endpoint_addresses)
    /// describes.
    pub(crate) fn endpoint_address_periods(
        &self,
        customer: u32,
        endpoint: Uuid,
    ) -> Result<Vec<DaiEndpointAddress>> {
        self.address_periods_in(&self.db.snapshot(), customer, endpoint)
    }

    /// Returns the periods of the addresses `endpoint` reported as `reader` sees
    /// them, by address and first time.
    pub(super) fn address_periods_in(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        endpoint: Uuid,
    ) -> Result<Vec<DaiEndpointAddress>> {
        let prefix = endpoint_key(customer, endpoint);
        Self::scan(&self.endpoint_addresses, reader, &prefix)?
            .into_iter()
            .map(|(key, value)| decode_address(&key, &value))
            .collect()
    }

    /// Returns the periods in which `endpoint` reported `ip` as `reader` sees them,
    /// by first time, reading no other row.
    pub(super) fn address_periods_of(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        endpoint: Uuid,
        ip: IpAddr,
    ) -> Result<Vec<DaiEndpointAddress>> {
        let prefix = address_prefix(customer, endpoint, ip).finish();
        Self::scan(&self.endpoint_addresses, reader, &prefix)?
            .into_iter()
            .map(|(key, value)| decode_address(&key, &value))
            .collect()
    }

    /// Returns the endpoints of the device `device` names, as
    /// [`Store::dai_device_endpoints`](crate::Store::dai_device_endpoints)
    /// describes.
    pub(crate) fn device_endpoints(
        &self,
        customer: u32,
        device: Uuid,
    ) -> Result<Vec<DaiDeviceEndpoint>> {
        let snapshot = self.db.snapshot();
        let Some(current) = self.current_device_in(&snapshot, customer, device)? else {
            return Ok(Vec::new());
        };
        let key = super::device::device_key(customer, current);
        let Some(row) = Self::value_in::<DeviceRow>(&snapshot, &self.devices, &key)? else {
            return Ok(Vec::new());
        };
        let mut endpoints = row.endpoints()?;
        endpoints.sort_unstable();
        endpoints
            .into_iter()
            .map(|endpoint| {
                let key = endpoint_key(customer, endpoint);
                let row = self
                    .endpoint_seen_by(&snapshot, customer, endpoint)?
                    .unwrap_or_default();
                let report: Option<ReportRow> =
                    Self::value_in(&snapshot, &self.endpoint_reports, &key)?;
                Ok(DaiDeviceEndpoint {
                    endpoint,
                    host_name: self
                        .senta_endpoint_in(&snapshot, endpoint)?
                        .map(|enrolled| enrolled.host_name),
                    first_report: row.first_report,
                    last_report: report.map(|report| report.received_at),
                    vdi: row.vdi,
                    audit_policy: row.audit_policy,
                    os_family: row.os_family,
                    key_duplicated_until: row.key_duplicated_until,
                })
            })
            .collect()
    }

    /// Returns the current device of `endpoint`, as
    /// [`Store::dai_endpoint_device`](crate::Store::dai_endpoint_device)
    /// describes.
    pub(crate) fn endpoint_device(&self, customer: u32, endpoint: Uuid) -> Result<Option<Uuid>> {
        self.endpoint_device_in(&self.db.snapshot(), customer, endpoint)
    }

    /// Returns the current device of `endpoint` as `reader` sees it, or `None`
    /// if it has none.
    pub(super) fn endpoint_device_in(
        &self,
        reader: &impl DaiRead,
        customer: u32,
        endpoint: Uuid,
    ) -> Result<Option<Uuid>> {
        let key = identifier_key(customer, &Identifier::endpoint(endpoint));
        let held: Option<IdentifierRow> = Self::value_in(reader, &self.identifiers, &key)?;
        Ok(held.and_then(|row| row.device))
    }

    /// Returns until when the key of `endpoint` counts as duplicated, itself
    /// excluded, as `reader` sees it, or `None` if it never did.
    pub(super) fn key_duplicated_until(
        &self,
        reader: &impl DaiRead,
        customer: u32,
        endpoint: Uuid,
    ) -> Result<Option<i64>> {
        Ok(self
            .endpoint_seen_by(reader, customer, endpoint)?
            .and_then(|row| row.key_duplicated_until))
    }

    /// Returns the number of the customer's Windows endpoints whose latest
    /// report was received in `received` and says that the audit policy is off.
    pub(super) fn windows_audit_policy_off(
        &self,
        reader: &impl DaiRead,
        customer: u32,
        received: RangeInclusive<i64>,
    ) -> Result<usize> {
        let mut count = 0;
        for (_, value) in Self::scan(&self.endpoint_reports, reader, &customer_key(customer))? {
            let row: ReportRow = super::super::deserialize(&value)?;
            if row.os_family == DaiHostOsFamily::Windows
                && row.audit_policy == DaiAuditPolicyState::Off
                && received.contains(&row.received_at)
            {
                count += 1;
            }
        }
        Ok(count)
    }

    /// Returns the number of the customer's endpoints whose latest report was
    /// received in `received` and that have no device because they never sent an
    /// interface table.
    pub(super) fn count_without_interfaces(
        &self,
        reader: &impl DaiRead,
        customer: u32,
        received: RangeInclusive<i64>,
    ) -> Result<usize> {
        let mut count = 0;
        for (key, value) in Self::scan(&self.endpoint_reports, reader, &customer_key(customer))? {
            let row: ReportRow = super::super::deserialize(&value)?;
            if !received.contains(&row.received_at) {
                continue;
            }
            let (_, endpoint) = decode_endpoint_key(&key)?;
            let id = identifier_key(customer, &Identifier::endpoint(endpoint));
            let held: Option<IdentifierRow> = Self::value_in(reader, &self.identifiers, &id)?;
            if held.and_then(|row| row.device).is_none()
                && !self.has_interface_table(reader, customer, endpoint)?
            {
                count += 1;
            }
        }
        Ok(count)
    }

    // ---- Retention and deletion ----

    /// Deletes the periods of the addresses that ended more than 30 days
    /// before `now`, and takes the VDI endpoints whose latest report is older
    /// than their customer's history, from its start in `starts` on, off their
    /// devices. The other rows stay as long as their endpoint.
    pub(super) fn apply_endpoint_retention(&self, now: i64, starts: &HistoryStarts) -> Result<()> {
        let oldest = now.saturating_sub(ADDRESS_AGE);
        self.delete_where(&self.endpoint_addresses, |_, value| {
            Ok(super::super::deserialize::<i64>(value)? < oldest)
        })?;

        let mut expired = Vec::new();
        for entry in self.db.iterator_cf(self.endpoints.cf, IteratorMode::Start) {
            let (key, value) = entry.context("cannot read DAI tables")?;
            let row: EndpointRow = super::super::deserialize(&value)?;
            if row.vdi != DaiVdiState::Yes {
                continue;
            }
            let (customer, endpoint) = decode_endpoint_key(&key)?;
            // An endpoint taken off its device before is left alone.
            let left = !row.placed_by_operator
                && self
                    .read(|txn| Ok(self.device_of_endpoint(txn, customer, endpoint)?.is_none()))?;
            if !left {
                expired.push((customer, endpoint));
            }
        }
        for chunk in expired.chunks(ROWS_PER_TRANSACTION) {
            self.write(|txn| {
                for &(customer, endpoint) in chunk {
                    self.expire_vdi(txn, customer, endpoint, now, starts.of(customer))?;
                }
                #[cfg(test)]
                super::run_before_commit_hook(self.db);
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Takes the endpoint `endpoint` off its device at `now`, within `txn`, if
    /// it is a VDI whose latest report was received before `history_start`, and
    /// forgets that an operator placed it.
    ///
    /// It reads the customer's guard for update, without incrementing it, so
    /// `txn` conflicts with the customer's deletion.
    fn expire_vdi(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
        now: i64,
        history_start: i64,
    ) -> Result<()> {
        txn.get_for_update_cf(self.guard.cf, customer_key(customer), EXCLUSIVE)
            .context("cannot read the DAI site policy guard")?;
        if self.endpoint_in(txn, customer, endpoint)?.vdi != DaiVdiState::Yes {
            return Ok(());
        }
        // For update: a report that arrives meanwhile keeps it where it is.
        let key = endpoint_key(customer, endpoint);
        if Self::get_row::<ReportRow>(txn, &self.endpoint_reports, &key)?
            .is_none_or(|report| report.received_at >= history_start)
        {
            return Ok(());
        }
        self.change_endpoint(txn, customer, endpoint, |row| {
            row.placed_by_operator = false;
        })?;
        let Some(device) = self.device_of_endpoint(txn, customer, endpoint)? else {
            return Ok(());
        };
        let id = Identifier::endpoint(endpoint);
        if let Some(mut row) = self.identifier_in(txn, customer, &id)? {
            row.release(now);
            self.put_identifier(txn, customer, &id, &row)?;
        }
        let mut edits = DeviceEdits::default();
        edits
            .existing(self, txn, customer, device)?
            .remove_identifier(&id);
        edits.flush(
            self,
            txn,
            customer,
            ChangeSource::Expiry,
            now,
            &Classifier::new(now),
        )
    }

    /// Deletes the customer's rows of the four tables, of the reported MACs, of
    /// the queued and blocked pairs, of the duplicate candidates, of the linked DUIDs,
    /// of what their leases showed and of the signs of late `DHCPv6` Replies.
    ///
    /// The customer's settings and devices are gone by now, so nothing stores
    /// or processes another report or table of it, and nothing merges or splits
    /// its devices, which would add a blocked pair or move one to another key.
    /// Before that, the processing may have committed a candidate that the
    /// deletion of the settings did not see, or a link. The sites are gone too, so no
    /// Reply is applied any more, which would leave a sign or tell of a device.
    pub(super) fn delete_customer_endpoint_rows(&self, customer: u32) -> Result<()> {
        let prefix = customer_key(customer);
        for map in [
            &self.endpoint_reports,
            &self.endpoint_addresses,
            &self.endpoints,
            &self.endpoint_hardware,
            &self.host_macs,
            &self.merge_queue,
            &self.merge_blocks,
            &self.duplicate_candidates,
            &self.duid_devices,
            &self.duid_sightings,
            &self.late_dhcpv6_replies,
        ] {
            self.delete_prefix(map, &prefix)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: &str = "4c4c4544-0042-3510-8052-b4c04f595931";
    const MINUTE: i64 = 60 * 1_000_000_000;

    fn reported(machine: u8, uuid: Option<&str>, serial: Option<&str>) -> DaiEndpointHardware {
        DaiEndpointHardware {
            machine_id_hash: [machine; 32],
            smbios_uuid: uuid.map(str::to_string),
            smbios_serial: serial.map(str::to_string),
        }
    }

    fn smbios(uuid: &str, serial: Option<&str>) -> Option<String> {
        Hardware::of(&reported(1, Some(uuid), serial), DaiVdiState::No).smbios
    }

    #[test]
    fn identifiers_have_their_documented_values() {
        let hardware = Hardware::of(
            &reported(0xab, Some(&UUID.to_uppercase()), Some(" SN-0042 ")),
            DaiVdiState::No,
        );
        let expected = BTreeSet::from([
            Identifier {
                kind: IdentifierKind::MachineIdHash,
                value: "ab".repeat(32),
            },
            Identifier {
                kind: IdentifierKind::Smbios,
                value: format!("{UUID}/SN-0042"),
            },
        ]);
        assert_eq!(hardware.identifiers(), expected);
        assert_eq!(
            [
                IdentifierKind::EndpointId,
                IdentifierKind::MachineIdHash,
                IdentifierKind::Smbios
            ]
            .map(IdentifierKind::number),
            [4, 5, 6]
        );
        // An endpoint that is a VDI, or may be one, has none.
        for vdi in [DaiVdiState::Yes, DaiVdiState::Unknown] {
            let none = Hardware::of(&reported(1, Some(UUID), None), vdi);
            assert_eq!(none.identifiers(), BTreeSet::new(), "{vdi:?}");
        }
    }

    #[test]
    fn unusable_uuids_leave_no_smbios() {
        for uuid in [
            "",
            "not a uuid",
            "4c4c4544-0042-3510-8052",
            "00000000-0000-0000-0000-000000000000",
            "ffffffff-ffff-ffff-ffff-ffffffffffff",
            "03000200-0400-0500-0006-000700080009",
            "12345678-1234-5678-90ab-cddeefaabbcc",
        ] {
            for uuid in [uuid.to_string(), uuid.to_uppercase()] {
                assert_eq!(smbios(&uuid, None), None, "{uuid}");
                assert_eq!(smbios(&uuid, Some("SN-0042")), None, "{uuid}");
            }
        }
        // A serial number alone is none either.
        let alone = Hardware::of(&reported(1, None, Some("SN-0042")), DaiVdiState::No);
        assert_eq!(alone.smbios, None);
        assert_eq!(alone.identifiers().len(), 1);
    }

    #[test]
    fn unusable_serial_numbers_leave_the_uuid_alone() {
        for serial in [
            "",
            "abc",
            " abc ",
            "0000",
            "XXXXXXXX",
            "aAaA",
            "To be filled by O.E.M.",
            "Default string",
            "System Serial Number",
            "Not Specified",
            "Not Applicable",
            "None",
            "Unknown",
            "0123456789",
            "123456789",
        ] {
            for serial in [
                serial.to_string(),
                serial.to_uppercase(),
                serial.to_lowercase(),
                format!("  {serial}\n"),
            ] {
                assert_eq!(
                    smbios(UUID, Some(&serial)).as_deref(),
                    Some(UUID),
                    "{serial:?}"
                );
            }
        }
        for serial in ["abcd", "0001", "None1", "1234567890"] {
            assert_eq!(smbios(UUID, Some(serial)), Some(format!("{UUID}/{serial}")));
        }
    }

    #[test]
    fn same_hardware_compares_smbios_first() {
        let other = "4c4c4544-0042-3510-8052-000000000001";
        let of = |machine, uuid| Hardware::of(&reported(machine, uuid, None), DaiVdiState::No);
        let smbios = Some(IdentifierKind::Smbios);
        let machine = Some(IdentifierKind::MachineIdHash);
        for (a, b, shared) in [
            // On both sides only the SMBIOS identifier counts.
            ((1, Some(UUID)), (1, Some(UUID)), smbios),
            ((1, Some(UUID)), (2, Some(UUID)), smbios),
            ((1, Some(UUID)), (1, Some(other)), None),
            ((1, Some(UUID)), (2, Some(other)), None),
            // On one side or none the machine id hash does.
            ((1, Some(UUID)), (1, None), machine),
            ((1, Some(UUID)), (2, None), None),
            ((1, None), (1, None), machine),
            ((1, None), (2, None), None),
        ] {
            let (a, b) = (of(a.0, a.1), of(b.0, b.1));
            assert_eq!(a.shared_with(&b).map(|id| id.kind), shared, "{a:?} {b:?}");
            assert_eq!(b.shared_with(&a), a.shared_with(&b));
            if let Some(id) = a.shared_with(&b) {
                assert!(a.identifiers().contains(&id) && b.identifiers().contains(&id));
            }
        }
        // Whatever was taken over, both have to be known not to be a VDI.
        let states = [DaiVdiState::No, DaiVdiState::Yes, DaiVdiState::Unknown];
        for (mine, theirs) in states
            .iter()
            .flat_map(|a| states.iter().map(move |b| (a, b)))
        {
            let row = |vdi: &DaiVdiState| EndpointRow {
                hardware: of(1, Some(UUID)),
                vdi: *vdi,
                ..EndpointRow::default()
            };
            assert_eq!(
                row(mine).shared_with(&row(theirs)).is_some(),
                (*mine, *theirs) == (DaiVdiState::No, DaiVdiState::No),
                "{mine:?} {theirs:?}"
            );
        }
    }

    /// Returns whether endpoints 1 and 2 are alive together at minute `now`
    /// after reports of (endpoint, minute).
    fn together(reports: &[(u128, i64)], now: i64) -> bool {
        together_until(reports, now).is_some()
    }

    /// Returns the minute until which they are.
    fn together_until(reports: &[(u128, i64)], now: i64) -> Option<i64> {
        let mut times = DaiEndpointReportTimes::default();
        for (endpoint, minute) in reports {
            times.add(1, Uuid::from_u128(*endpoint), minute * MINUTE);
        }
        let [a, b] = [1, 2].map(Uuid::from_u128);
        let found = times.alive_together(1, a, b, now * MINUTE);
        assert_eq!(times.alive_together(1, b, a, now * MINUTE), found);
        assert_eq!(times.alive_together(2, a, b, now * MINUTE), None);
        // What is forgotten does not count anyway.
        times.forget_old(1, now * MINUTE);
        assert_eq!(times.alive_together(1, a, b, now * MINUTE), found);
        found.map(|until| until / MINUTE)
    }

    #[test]
    fn alive_together_takes_two_turns_of_each_within_the_window() {
        assert!(!together(&[(1, 0)], 0));
        assert!(!together(&[(1, 0), (2, 5), (1, 10)], 10));
        assert!(together(&[(1, 0), (2, 5), (1, 10), (2, 15)], 15));
        assert!(together(&[(2, 0), (1, 5), (2, 10), (1, 15)], 15));
        // More in between, of the two or of others.
        assert!(!together(&[(1, 0), (1, 1), (2, 5), (2, 6), (1, 10)], 10));
        assert!(together(
            &[(1, 0), (1, 1), (2, 5), (3, 6), (1, 10), (3, 12), (2, 15)],
            15
        ));
        // The first of the four exactly 30 minutes ago counts, and later not.
        let turns = [(1, 0), (2, 5), (1, 10), (2, 30)];
        assert!(together(&turns, 30));
        assert!(!together(&turns, 31));
        // The last report of the first of the last four turns decides.
        assert_eq!(together_until(&turns, 30), Some(30));
        let turns = [(1, 0), (2, 5), (2, 7), (1, 10), (2, 15), (1, 20)];
        assert_eq!(together_until(&turns, 20), Some(37));
    }
}
