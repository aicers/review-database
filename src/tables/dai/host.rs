//! Host evidence: what an agent extracts from the records endpoints produce
//! and sends for a customer.
//!
//! An endpoint is no DAI sensor. Its observations are stored part by part,
//! without staging, and the tables here are read by nothing that reads the
//! sensors' cursors, sends, pending observations or resolver points.
//!
//! # Observations
//!
//! `dai host observations` holds one row per (customer, kind, slot start,
//! endpoint, body, send id), the body standing in the key as its hash. The
//! row is in one of three states ([`State`]), and its key holds the state
//! after the customer, so that a reader of one state reads no row of another:
//! the applied rows can be millions. The components that follow are in the
//! order the state is read in:
//!
//! - *unapplied*: slot start, kind, endpoint, body hash, send id, the order
//!   the observations are applied in;
//! - *waiting*: kind, endpoint, slot start, body hash, send id, for the
//!   lookup of what waits at one endpoint. A domain controller can have
//!   hundreds of thousands of its log records (O13) waiting, which the lookup
//!   of the logon `end`s waiting there must not read;
//! - *applied*: kind, endpoint, slot start, body hash, send id, for the
//!   count of the endpoints of a kind.
//!
//! A change of state moves the row to its other key within one transaction.
//! Whoever needs a row in whatever state it is ([`Dai::host_observation_in`])
//! reads its key of each state for update, so a move racing it conflicts.
//!
//! Two kinds of observations wait: the end of a logon that closes no session,
//! for 24 hours (see `logon_session`), and a record of the log of an endpoint
//! that is not known to be a domain controller or not, until it is (see
//! `domain_controller`). At a domain controller a change of a group that every domain
//! has also waits until its group table tells the domain (see `privileged_member`).
//!
//! # Status and gaps
//!
//! `dai host status` holds the extractor of each customer that collects host
//! evidence and its last status, and `dai host gaps` the time ranges whose
//! records may be missing. A write of either reads the customer's guard and
//! settings for update, as does a store of observations, so a settings save
//! or a customer's deletion racing it conflicts.
//!
//! The state tables endpoints report of themselves are in `host_state`. What the
//! applied logons and tickets do is in `host_logon`, the accounts they name in
//! `host_account`, and the sessions of the logons in `logon_session`.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    ops::Range,
};

use anyhow::{Context, Result, bail};
use review_protocol::types::{
    DaiHostObservation, DaiHostObservationBatch, DaiHostObservationBody, DaiHostOsFamily,
    DaiHostRecordTime, DaiHostStatus, DaiObservationKind, HostAccountName,
};
use rocksdb::{Direction, IteratorMode, PrefixRange, ReadOptions};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Dai, DaiRead, DaiSettings, DaiTimeRange, DaiUnknownSiteNetwork, HOST_KINDS, KeyReader,
    KeyWriter, ROWS_PER_TRANSACTION, Txn,
    address_site::AddressSource,
    cursor::DAY,
    customer_key,
    domain_controller::{DaiDomainController, Released},
    hash::host_body_hash,
    host_logon::HostLogons,
    kind_from_number, kind_number,
    observation::{
        CounterSubject, DaiBatchError, DaiCounterKind, IdHash, MAX_STRING_LEN, check_part,
        check_slot_start, decode_counter_key,
    },
    privileged_member::needs_group_table,
    retention::HistoryStarts,
    status::DaiDailyCount,
};
use crate::EXCLUSIVE;

/// The default number of observations one
/// [`Store::apply_dai_host_observations`](crate::Store::apply_dai_host_observations)
/// call applies.
pub const DAI_HOST_APPLY_DEFAULT_MAX_COUNT: usize = 500;
/// The host kinds whose observations are sent in batches, in the order of
/// their numbers.
const BATCH_KINDS: [DaiObservationKind; 3] = [
    DaiObservationKind::DcLog,
    DaiObservationKind::WindowsLogon,
    DaiObservationKind::LinuxLogon,
];
/// The host kinds whose observations are logons.
const LOGON_KINDS: [DaiObservationKind; 2] = [
    DaiObservationKind::WindowsLogon,
    DaiObservationKind::LinuxLogon,
];
/// The time after its receipt an observation is kept, in any state: 7 days. The
/// end of a logon that began to wait late is kept until it has waited.
const OBSERVATION_AGE: i64 = 7 * DAY;
/// The time before "now" in which an endpoint whose observations were
/// received, or whose host state was confirmed, is counted: 24 hours.
pub(super) const ENDPOINT_COUNT_AGE: i64 = DAY;

// ---- Public types ----

/// A customer with unapplied host observations and the earliest slot start
/// among them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaiHostBacklog {
    /// The customer.
    pub customer_id: u32,
    /// The earliest slot start among the customer's unapplied observations,
    /// in nanoseconds since the UNIX epoch.
    pub slot_start: i64,
}

/// The extractor of a customer's host evidence, with its last status.
///
/// Times are in nanoseconds since the UNIX epoch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiHostExtractor {
    /// The agent that is or last was the extractor, as the caller named it.
    pub agent: String,
    /// Since when the agent that sent the last status has received records
    /// without a break; `None` while it was not extracting, and before the
    /// first status.
    pub extracting_since: Option<i64>,
    /// The time of the last record of each host kind that has one, in the
    /// order of the kind numbers.
    pub last_record_time: Vec<DaiHostRecordTime>,
    /// The time up to which everything the extractor received has been stored
    /// here; `None` until a status with `extracting_since` is stored.
    pub stored_until: Option<i64>,
    /// When the last status was received; `None` before the first one.
    pub received_at: Option<i64>,
}

/// The number of endpoints with recent evidence of a host kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaiHostEndpointCount {
    /// The host kind.
    pub kind: DaiObservationKind,
    /// The number of distinct endpoints whose observations of the kind were
    /// received in the 24 hours before "now" or, for `HostState`, that have a
    /// stored table whose [`confirmed_at`](crate::DaiHostState::confirmed_at)
    /// is within them or later.
    pub endpoints: usize,
}

/// A count of a date and an endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaiEndpointDailyCount {
    /// The date, days since the UNIX epoch in UTC.
    pub date: i32,
    /// The endpoint.
    pub endpoint: Uuid,
    /// The count.
    pub count: u64,
}

/// The collection status of a customer's host evidence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiHostCollectionStatus {
    /// The extractor and its last status; `None` if the customer has no
    /// status row.
    pub extractor: Option<DaiHostExtractor>,
    /// The earliest slot start among the unapplied observations, in
    /// nanoseconds since the UNIX epoch; `None` if there is none.
    pub earliest_unapplied: Option<i64>,
    /// The number of endpoints of each of `DcLog` (O13), `WindowsLogon`
    /// (O14), `LinuxLogon` (O15) and `HostState` (O16), in this order.
    pub endpoints: Vec<DaiHostEndpointCount>,
    /// The networks of the endpoints' own addresses whose site was unknown in
    /// the 24 hours before "now", those with the most addresses first, at most
    /// [`DAI_UNKNOWN_SITE_MAX_NETWORKS`](crate::DAI_UNKNOWN_SITE_MAX_NETWORKS).
    /// A row of the network-to-site table gives such a network a site.
    pub unknown_site_endpoint_networks: Vec<DaiUnknownSiteNetwork>,
    /// The same of the addresses in the records of servers, such as the
    /// client of a logon.
    pub unknown_site_record_networks: Vec<DaiUnknownSiteNetwork>,
    /// The number of Windows endpoints whose latest status report was received
    /// in the 24 hours before "now" and says that the audit policy is off, so
    /// that they log no logon.
    pub windows_audit_policy_off: usize,
    /// The account creations refused by the daily cap of new accounts per
    /// endpoint, 200, or 10,000 while it is a confirmed domain controller, per
    /// date and endpoint, in date and then endpoint id order.
    pub account_cap_exceeded: Vec<DaiEndpointDailyCount>,
    /// The logons that are in no logon count, because their endpoint had no device
    /// when they were applied, per UTC date of the application, in date order.
    pub logons_without_device: Vec<DaiDailyCount>,
    /// The number of pairs of devices waiting to be merged by
    /// [`Store::merge_dai_queued_devices`](crate::Store::merge_dai_queued_devices).
    pub queued_merges: usize,
    /// The number of endpoints whose latest status report was received in the 24
    /// hours before "now" and that have no device because they never sent an
    /// interface table.
    pub endpoints_without_interfaces: usize,
    /// The reports of endpoints of their own addresses that were not used
    /// because a sensor's binding gave the address to another device, per date,
    /// in date order. One is counted per address about every 15 minutes. The report
    /// at the end of a period that had already ended before the time reports are
    /// applied at is not counted: it only extends what is open.
    pub reports_not_used: Vec<DaiDailyCount>,
    /// The endpoints that are or once were a confirmed domain controller, that an
    /// operator denied to be one, or whose ticket records were used while
    /// `HostState` was off, in id order.
    pub domain_controllers: Vec<DaiDomainController>,
}

/// Why the host records of a time range may be missing.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum DaiHostGapCause {
    /// No agent was receiving the records.
    Interrupted,
    /// The extractor discarded what it received, because its queue was full.
    Dropped,
}

/// A time range whose host records may be missing, both ends included, in
/// nanoseconds since the UNIX epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaiHostGap {
    /// The start of the range.
    pub start: i64,
    /// The end of the range.
    pub end: i64,
    /// Why the records may be missing.
    pub cause: DaiHostGapCause,
}

// ---- Rows ----

/// The state of a stored observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum State {
    /// Not yet applied; the backlog.
    Unapplied,
    /// The end of a logon that closes no session yet, or a record of the log of a
    /// domain controller not yet known to be one, or whose domain is not known.
    Waiting,
    /// Applied.
    Applied,
}

impl State {
    /// Every state.
    const ALL: [Self; 3] = [Self::Unapplied, Self::Waiting, Self::Applied];

    /// Returns the byte a key holds for the state.
    fn number(self) -> u8 {
        match self {
            Self::Unapplied => 0,
            Self::Waiting => 1,
            Self::Applied => 2,
        }
    }
}

/// What identifies a stored observation, whatever its state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ObservationId {
    pub(super) customer: u32,
    pub(super) kind: DaiObservationKind,
    pub(super) slot_start: i64,
    pub(super) endpoint: Uuid,
    pub(super) hash: IdHash,
    pub(super) send_id: u64,
}

impl ObservationId {
    /// Returns the key of the observation in `state`.
    pub(super) fn key(&self, state: State) -> Vec<u8> {
        let key = KeyWriter::default().u32(self.customer).byte(state.number());
        match state {
            State::Unapplied => key
                .i64(self.slot_start)
                .dai_kind(self.kind)
                .uuid(self.endpoint),
            State::Waiting | State::Applied => key
                .dai_kind(self.kind)
                .uuid(self.endpoint)
                .i64(self.slot_start),
        }
        .hash(&self.hash)
        .u64(self.send_id)
        .finish()
    }

    /// Decodes a `dai host observations` key into the observation and its
    /// state.
    pub(super) fn decode(key: &[u8]) -> Result<(Self, State)> {
        let mut reader = KeyReader::new(key);
        let customer = reader.u32()?;
        let number = reader.byte()?;
        let state = State::ALL
            .into_iter()
            .find(|state| state.number() == number)
            .with_context(|| format!("no state of a DAI host observation has number {number}"))?;
        let (kind, slot_start, endpoint) = match state {
            State::Unapplied => {
                let slot_start = reader.i64()?;
                (reader.dai_kind()?, slot_start, reader.uuid()?)
            }
            State::Waiting | State::Applied => {
                let kind = reader.dai_kind()?;
                let endpoint = reader.uuid()?;
                (kind, reader.i64()?, endpoint)
            }
        };
        let id = Self {
            customer,
            kind,
            slot_start,
            endpoint,
            hash: reader.hash()?,
            send_id: reader.u64()?,
        };
        reader.finish()?;
        Ok((id, state))
    }
}

/// The stored value of a `dai host observations` row.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct ObservationRow {
    pub(super) body: DaiHostObservationBody,
    pub(super) first_seen: i64,
    pub(super) last_seen: i64,
    pub(super) count: u32,
    /// When the part that brought the observation was received.
    pub(super) received_at: i64,
    /// When the observation began to wait; set in [`State::Waiting`] only.
    pub(super) waiting_since: Option<i64>,
}

/// The stored value of a `dai host status` row.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
struct StatusRow {
    agent: String,
    /// The `extracting_since` of the last status.
    extracting_since: Option<i64>,
    /// The last `extracting_since` a status had, which statuses without one
    /// leave: what tells a new interruption from one already recorded.
    last_extracting_since: Option<i64>,
    /// The time of the last record per kind number.
    last_record_time: BTreeMap<u8, i64>,
    stored_until: Option<i64>,
    received_at: Option<i64>,
}

impl From<StatusRow> for DaiHostExtractor {
    fn from(row: StatusRow) -> Self {
        Self {
            agent: row.agent,
            extracting_since: row.extracting_since,
            last_record_time: row
                .last_record_time
                .into_iter()
                .filter_map(|(number, time)| {
                    kind_from_number(number).map(|kind| DaiHostRecordTime { kind, time })
                })
                .collect(),
            stored_until: row.stored_until,
            received_at: row.received_at,
        }
    }
}

/// The stored value of a `dai host gaps` row.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct GapRow {
    end: i64,
    cause: DaiHostGapCause,
}

// ---- Keys ----

/// Returns the prefix of the keys of the customer's observations in `state`.
fn state_prefix(customer: u32, state: State) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .byte(state.number())
        .finish()
}

/// Returns the prefix of the keys of the observations of `kind` of `endpoint`
/// that wait.
fn waiting_prefix(customer: u32, kind: DaiObservationKind, endpoint: Uuid) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .byte(State::Waiting.number())
        .dai_kind(kind)
        .uuid(endpoint)
        .finish()
}

fn gap_key(customer: u32, start: i64) -> Vec<u8> {
    KeyWriter::default().u32(customer).i64(start).finish()
}

/// Returns the first key after every key that starts with `prefix`, or `None`
/// if no key is.
pub(super) fn after_prefix(mut prefix: Vec<u8>) -> Option<Vec<u8>> {
    while let Some(last) = prefix.pop() {
        if let Some(next) = last.checked_add(1) {
            prefix.push(next);
            return Some(prefix);
        }
    }
    None
}

/// Returns read options that keep an iterator within the keys starting with
/// `prefix`.
pub(super) fn within(prefix: &[u8]) -> ReadOptions {
    let mut opts = ReadOptions::default();
    opts.set_iterate_range(PrefixRange(prefix));
    opts
}

// ---- Checks ----

/// Why an observation is not stored.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Refusal {
    BodyKind,
    SeenTime,
    RecordTime,
    LongString,
    Disabled,
    Endpoint,
}

impl Refusal {
    /// Returns the refusal as a log line states it.
    fn reason(self) -> &'static str {
        match self {
            Self::BodyKind => "the body does not match the batch kind",
            Self::SeenTime => "the first or last seen time is outside the slot",
            Self::RecordTime => "the record time is outside the slot",
            Self::LongString => "a string of the body is longer than 512 bytes",
            Self::Disabled => "device identification or the kind is off for the customer",
            Self::Endpoint => "the endpoint is unknown or belongs to another customer",
        }
    }
}

/// Returns the kind of the observations `body` belongs to.
fn body_kind(body: &DaiHostObservationBody) -> DaiObservationKind {
    match body {
        DaiHostObservationBody::DcKerberos { .. }
        | DaiHostObservationBody::DcGroupMember { .. } => DaiObservationKind::DcLog,
        DaiHostObservationBody::Logon {
            os: DaiHostOsFamily::Windows,
            ..
        } => DaiObservationKind::WindowsLogon,
        DaiHostObservationBody::Logon {
            os: DaiHostOsFamily::Linux,
            ..
        }
        | DaiHostObservationBody::Sudo { .. } => DaiObservationKind::LinuxLogon,
    }
}

/// Returns the record time `body` carries, if any.
fn body_time(body: &DaiHostObservationBody) -> Option<i64> {
    match body {
        DaiHostObservationBody::DcGroupMember { time, .. }
        | DaiHostObservationBody::Logon { time, .. } => *time,
        DaiHostObservationBody::DcKerberos { .. } | DaiHostObservationBody::Sudo { .. } => None,
    }
}

/// Returns whether a string of `body` is longer than [`MAX_STRING_LEN`]
/// bytes.
fn has_long_string(body: &DaiHostObservationBody) -> bool {
    let long = |text: &str| text.len() > MAX_STRING_LEN;
    let long_account = |account: &HostAccountName| {
        long(&account.name)
            || account.domain.as_deref().is_some_and(long)
            || account.sid.as_deref().is_some_and(long)
    };
    match body {
        DaiHostObservationBody::DcKerberos { account, .. }
        | DaiHostObservationBody::Logon { account, .. } => long_account(account),
        DaiHostObservationBody::DcGroupMember {
            group_sid,
            member_sid,
            actor,
            ..
        } => long(group_sid) || long(member_sid) || long_account(actor),
        DaiHostObservationBody::Sudo { account, target } => long_account(account) || long(target),
    }
}

/// Returns why `observation` is refused for what it holds from a batch of
/// `kind` whose slot is `slot`, or `None` if it is not.
fn content_refusal(
    observation: &DaiHostObservation,
    kind: DaiObservationKind,
    slot: &Range<i64>,
) -> Option<Refusal> {
    if body_kind(&observation.body) != kind {
        Some(Refusal::BodyKind)
    } else if !slot.contains(&observation.first_seen) || !slot.contains(&observation.last_seen) {
        Some(Refusal::SeenTime)
    } else if body_time(&observation.body).is_some_and(|time| !slot.contains(&time)) {
        Some(Refusal::RecordTime)
    } else if has_long_string(&observation.body) {
        Some(Refusal::LongString)
    } else {
        None
    }
}

/// The observations of a part that are refused: how many of each endpoint for
/// each reason.
type Refused = BTreeMap<(Uuid, Refusal), u32>;

impl Dai<'_> {
    // ---- Storing ----

    /// Stores one part of a batch of host observations received at `now`, as
    /// [`Store::store_dai_host_observations`](crate::Store::store_dai_host_observations)
    /// describes, and returns the number of observations refused.
    pub(crate) fn store_host_observations(
        &self,
        batch: &DaiHostObservationBatch,
        now: i64,
    ) -> Result<u32> {
        if !BATCH_KINDS.contains(&batch.kind) {
            return Err(DaiBatchError::HostKind { kind: batch.kind }.into());
        }
        let slot = batch.slot_start..check_slot_start(batch.slot_start)?;
        check_part(batch.part, batch.part_count)?;

        // What does not depend on the database is decided once, not in each
        // attempt.
        let mut refused = Refused::new();
        let mut accepted = Vec::with_capacity(batch.observations.len());
        for observation in &batch.observations {
            if let Some(refusal) = content_refusal(observation, batch.kind, &slot) {
                *refused.entry((observation.endpoint, refusal)).or_default() += 1;
                continue;
            }
            let id = ObservationId {
                customer: batch.customer_id,
                kind: batch.kind,
                slot_start: batch.slot_start,
                endpoint: observation.endpoint,
                hash: host_body_hash(&observation.body)?,
                send_id: batch.send_id,
            };
            accepted.push((id, observation));
        }
        let refused_by_state = self.write_if(|txn| {
            self.store_host_attempt(txn, batch.customer_id, batch.kind, &accepted, now)
        })?;
        refused.extend(refused_by_state);

        for ((endpoint, refusal), count) in &refused {
            tracing::warn!(
                "refusing {count} DAI host observations of customer {}, kind {}, slot {}, \
                 endpoint {endpoint}: {}",
                batch.customer_id,
                kind_number(batch.kind),
                batch.slot_start,
                refusal.reason()
            );
        }
        Ok(refused.values().sum())
    }

    /// Stores, within `txn`, the observations of `accepted`, all of
    /// `customer` and `kind`, that are not stored yet, and returns those
    /// refused for the state of the database, and whether to commit.
    fn store_host_attempt(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        kind: DaiObservationKind,
        accepted: &[(ObservationId, &DaiHostObservation)],
        now: i64,
    ) -> Result<(Refused, bool)> {
        let settings = self.host_settings(txn, customer)?;
        let enabled = settings.device_account_identification && settings.is_kind_enabled(kind);
        let mut own_endpoints: HashMap<Uuid, bool> = HashMap::new();
        let mut refused = Refused::new();
        let mut written = false;
        for (id, observation) in accepted {
            // First, so that a repeat of a part that was stored is answered
            // as the part was, whatever changed since.
            if self.host_observation_in(txn, id)?.is_some() {
                continue;
            }
            let own = if let Some(own) = own_endpoints.get(&id.endpoint) {
                *own
            } else {
                let own = self.is_endpoint_of(txn, customer, id.endpoint)?;
                own_endpoints.insert(id.endpoint, own);
                own
            };
            let refusal = if !enabled {
                Refusal::Disabled
            } else if !own {
                Refusal::Endpoint
            } else {
                let row = ObservationRow {
                    body: observation.body.clone(),
                    first_seen: observation.first_seen,
                    last_seen: observation.last_seen,
                    count: observation.count,
                    received_at: now,
                    waiting_since: None,
                };
                Self::put_row(
                    txn,
                    &self.host_observations,
                    &id.key(State::Unapplied),
                    &row,
                )?;
                written = true;
                continue;
            };
            *refused.entry((id.endpoint, refusal)).or_default() += 1;
        }
        #[cfg(test)]
        if written {
            super::run_before_commit_hook(self.db);
        }
        Ok((refused, written))
    }

    /// Returns whether `endpoint` is an enrolled endpoint of the customer as
    /// `reader` sees it.
    ///
    /// Its row is not read for update: it is rewritten whenever the endpoint
    /// connects.
    pub(super) fn is_endpoint_of(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        endpoint: Uuid,
    ) -> Result<bool> {
        Ok(self
            .senta_endpoint_in(reader, endpoint)?
            .is_some_and(|row| row.customer_id == customer))
    }

    /// Returns the customer's settings within `txn`, reading its guard,
    /// without incrementing it, and the settings for update, so that a
    /// settings save or a customer's deletion racing `txn` conflicts with it.
    pub(super) fn host_settings(&self, txn: &Txn<'_>, customer: u32) -> Result<DaiSettings> {
        Ok(self
            .stored_host_settings(txn, customer)?
            .unwrap_or_default())
    }

    /// Returns what [`host_settings`](Self::host_settings) does, or `None` if
    /// the customer has no stored settings, as once it is deleted.
    pub(super) fn stored_host_settings(
        &self,
        txn: &Txn<'_>,
        customer: u32,
    ) -> Result<Option<DaiSettings>> {
        txn.get_for_update_cf(self.guard.cf, customer_key(customer), EXCLUSIVE)
            .context("cannot read the DAI site policy guard")?;
        self.stored_settings(txn, customer)
    }

    // ---- States ----

    /// Returns the observation `id` with its state, or `None` if it is not
    /// stored.
    ///
    /// Its key of each state it is not found in is read for update too, so
    /// that `txn` conflicts with a move of the observation racing it.
    pub(super) fn host_observation_in(
        &self,
        txn: &Txn<'_>,
        id: &ObservationId,
    ) -> Result<Option<(State, ObservationRow)>> {
        for state in State::ALL {
            if let Some(row) = Self::get_row(txn, &self.host_observations, &id.key(state))? {
                return Ok(Some((state, row)));
            }
        }
        Ok(None)
    }

    /// Moves, within `txn`, the observation `id` from the state `from` to the
    /// state `to`, where it is stored as `row`.
    fn move_host_observation(
        &self,
        txn: &Txn<'_>,
        id: &ObservationId,
        (from, to): (State, State),
        row: &ObservationRow,
    ) -> Result<()> {
        Self::delete_row(txn, &self.host_observations, &id.key(from))?;
        Self::put_row(txn, &self.host_observations, &id.key(to), row)
    }

    /// Makes the unapplied or applied observation `id` wait from `now` on,
    /// within `txn`, and returns whether it did: `false` if the observation is
    /// not stored or waits already, which keeps the time it began to.
    pub(super) fn wait_host_observation(
        &self,
        txn: &Txn<'_>,
        id: &ObservationId,
        now: i64,
    ) -> Result<bool> {
        let Some((from, mut row)) = self.host_observation_in(txn, id)? else {
            return Ok(false);
        };
        if from == State::Waiting {
            return Ok(false);
        }
        row.waiting_since = Some(now);
        self.move_host_observation(txn, id, (from, State::Waiting), &row)?;
        Ok(true)
    }

    /// Marks, within `txn`, the observation `id`, read as `row` in the state
    /// `from`, as applied, unless it was deleted since.
    pub(super) fn mark_host_observation(
        &self,
        txn: &Txn<'_>,
        id: &ObservationId,
        from: State,
        mut row: ObservationRow,
    ) -> Result<()> {
        let stored: Option<ObservationRow> =
            Self::get_row(txn, &self.host_observations, &id.key(from))?;
        if stored.is_none() {
            return Ok(());
        }
        row.waiting_since = None;
        self.move_host_observation(txn, id, (from, State::Applied), &row)
    }

    /// Returns the waiting logon observations of the customer's `endpoint` as
    /// `txn` sees them, in the order of slot start, kind, body hash and send id.
    /// Those of the log of a domain controller are not read.
    ///
    /// The scan is not tracked; the functions that change the state of an
    /// observation read it for update.
    pub(super) fn waiting_logon_observations(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
    ) -> Result<Vec<(ObservationId, ObservationRow)>> {
        let mut waiting: Vec<(ObservationId, ObservationRow)> = Vec::new();
        for kind in LOGON_KINDS {
            let prefix = waiting_prefix(customer, kind, endpoint);
            for (key, value) in Self::scan(&self.host_observations, txn, &prefix)? {
                let (id, _) = ObservationId::decode(&key)?;
                waiting.push((id, super::super::deserialize(&value)?));
            }
        }
        // Stable: those of one slot stay in the order of their kinds and hashes.
        waiting.sort_by_key(|(id, _)| id.slot_start);
        Ok(waiting)
    }

    /// Makes unapplied again, within `txn`, those of the records of the log of
    /// `endpoint` that wait which `released` says, which is asked only if there are any.
    /// It looks at up to `max_count` of them after the key `last`, the earliest slots
    /// first. Returns how many it made unapplied, and the key of the last one it looked
    /// at if there are more after it and any are to be released.
    ///
    /// The scan is not tracked. An application that has another one wait read the
    /// os table of the endpoint, its group table if it waits for that, and the settings
    /// for update, by which `released` decides, so one that commits after them conflicts.
    pub(super) fn release_dc_records(
        &self,
        txn: &Txn<'_>,
        (customer, endpoint): (u32, Uuid),
        last: Option<&[u8]>,
        max_count: usize,
        released: impl FnOnce() -> Result<Released>,
    ) -> Result<(usize, Option<Box<[u8]>>)> {
        let prefix = waiting_prefix(customer, DaiObservationKind::DcLog, endpoint);
        // The first key after `last` is that with a zero byte more.
        let start = last.map_or_else(|| prefix.clone(), |last| [last, &[0]].concat());
        let mut rows = txn.iter_rows(
            &self.host_observations,
            within(&prefix),
            IteratorMode::From(&start, Direction::Forward),
        );
        let keys = rows
            .by_ref()
            .take(max_count)
            .map(|entry| entry.map(|(key, _)| key))
            .collect::<Result<Vec<_>, _>>()
            .context("cannot read DAI host observations")?;
        let more = rows
            .next()
            .transpose()
            .context("cannot read DAI host observations")?
            .is_some();
        drop(rows);
        if keys.is_empty() {
            return Ok((0, None));
        }
        let released = released()?;
        if released == Released::None {
            return Ok((0, None));
        }
        let mut count = 0;
        for key in &keys {
            let Some(mut row) = Self::get_row::<ObservationRow>(txn, &self.host_observations, key)?
            else {
                // Retention deleted it since the scan.
                continue;
            };
            if released == Released::NeedingNoGroupTable && needs_group_table(&row) {
                continue;
            }
            row.waiting_since = None;
            let (id, _) = ObservationId::decode(key)?;
            let states = (State::Waiting, State::Unapplied);
            self.move_host_observation(txn, &id, states, &row)?;
            count += 1;
        }
        Ok((count, keys.into_iter().next_back().filter(|_| more)))
    }

    // ---- Applying ----

    /// Applies up to `max_count` of the customer's unapplied observations at
    /// `now`, as
    /// [`Store::apply_dai_host_observations`](crate::Store::apply_dai_host_observations)
    /// describes, and returns whether any are left.
    pub(crate) fn apply_host_observations(
        &self,
        customer: u32,
        max_count: usize,
        now: i64,
    ) -> Result<bool> {
        if max_count == 0 {
            bail!("the number of DAI host observations to apply must be at least 1");
        }
        let prefix = state_prefix(customer, State::Unapplied);
        self.write_if(|txn| {
            let mut rows = txn.iter_rows(
                &self.host_observations,
                within(&prefix),
                IteratorMode::Start,
            );
            let keys = rows
                .by_ref()
                .take(max_count)
                .map(|entry| entry.map(|(key, _)| key))
                .collect::<Result<Vec<_>, _>>()
                .context("cannot read DAI host observations")?;
            let left = rows
                .next()
                .transpose()
                .context("cannot read DAI host observations")?
                .is_some();
            drop(rows);
            if keys.is_empty() {
                return Ok((left, false));
            }

            let mut observations = Vec::with_capacity(keys.len());
            for key in keys {
                // The scan is not tracked, and this read is: of two
                // applications that scanned one row, the later to commit
                // conflicts.
                if let Some(row) = Self::get_row(txn, &self.host_observations, &key)? {
                    observations.push((ObservationId::decode(&key)?.0, row));
                }
            }
            // Before anything is applied: it reads the customer's guard.
            let mut logons = HostLogons::new(self, txn, customer, &observations, now)?;
            let applied = !observations.is_empty();
            for (id, row) in observations {
                let done = match &mut logons {
                    Some(logons) => logons.apply(&id, &row)?,
                    None => true,
                };
                if done {
                    let states = (State::Unapplied, State::Applied);
                    self.move_host_observation(txn, &id, states, &row)?;
                }
            }
            if let Some(logons) = logons {
                logons.finish()?;
            }
            #[cfg(test)]
            super::run_before_commit_hook(self.db);
            Ok((left, applied))
        })
    }

    /// Returns every customer with unapplied observations and the earliest
    /// slot start among them, in customer order.
    ///
    /// It reads one key per customer that has observations: the unapplied
    /// ones, in slot order, come first among a customer's.
    pub(crate) fn host_backlog(&self) -> Result<Vec<DaiHostBacklog>> {
        let snapshot = self.db.snapshot();
        let mut backlog = Vec::new();
        let mut from = Some(Vec::new());
        while let Some(start) = from {
            let Some(entry) = snapshot
                .iter_rows(
                    &self.host_observations,
                    ReadOptions::default(),
                    IteratorMode::From(&start, Direction::Forward),
                )
                .next()
            else {
                break;
            };
            let (key, _) = entry.context("cannot read DAI host observations")?;
            let (id, state) = ObservationId::decode(&key)?;
            if state == State::Unapplied {
                backlog.push(DaiHostBacklog {
                    customer_id: id.customer,
                    slot_start: id.slot_start,
                });
            }
            from = after_prefix(customer_key(id.customer));
        }
        Ok(backlog)
    }

    // ---- Status and gaps ----

    /// Records `agent` as the extractor of the customer, as
    /// [`Store::record_dai_host_extractor`](crate::Store::record_dai_host_extractor)
    /// describes.
    pub(crate) fn record_host_extractor(&self, customer: u32, agent: &str) -> Result<()> {
        let key = customer_key(customer);
        self.write_if(|txn| {
            if !self.host_settings(txn, customer)?.collects_host_evidence() {
                return Ok(((), false));
            }
            let stored: Option<StatusRow> = Self::get_row(txn, &self.host_status, &key)?;
            if stored.as_ref().is_some_and(|row| row.agent == agent) {
                return Ok(((), false));
            }
            let row = StatusRow {
                agent: agent.to_string(),
                ..stored.unwrap_or_default()
            };
            Self::put_row(txn, &self.host_status, &key, &row)?;
            #[cfg(test)]
            super::run_before_commit_hook(self.db);
            Ok(((), true))
        })
    }

    /// Stores `status`, received from the extractor `agent` at `now`, as
    /// [`Store::store_dai_host_status`](crate::Store::store_dai_host_status)
    /// describes.
    pub(crate) fn store_host_status(
        &self,
        agent: &str,
        status: &DaiHostStatus,
        now: i64,
    ) -> Result<()> {
        let customer = status.customer_id;
        let key = customer_key(customer);
        self.write_if(|txn| {
            if !self.host_settings(txn, customer)?.collects_host_evidence() {
                return Ok(((), false));
            }
            let mut row: StatusRow =
                Self::get_row(txn, &self.host_status, &key)?.unwrap_or_default();

            if let Some(since) = status.extracting_since {
                if let Some(stored_until) = row.stored_until
                    && since > stored_until
                    && row.last_extracting_since != Some(since)
                {
                    let gap = GapRow {
                        end: since,
                        cause: DaiHostGapCause::Interrupted,
                    };
                    self.add_host_gap(txn, customer, stored_until, gap)?;
                }
                row.last_extracting_since = Some(since);
                row.stored_until = Some(status.stored_until);
            }
            for range in &status.dropped {
                if range.start <= range.end {
                    let gap = GapRow {
                        end: range.end,
                        cause: DaiHostGapCause::Dropped,
                    };
                    self.add_host_gap(txn, customer, range.start, gap)?;
                }
            }

            let mut last_record_time: BTreeMap<u8, i64> = BTreeMap::new();
            for last in &status.last_record_time {
                if HOST_KINDS.contains(&last.kind) {
                    last_record_time
                        .entry(kind_number(last.kind))
                        .and_modify(|time| *time = (*time).max(last.time))
                        .or_insert(last.time);
                }
            }
            row.last_record_time.extend(last_record_time);
            row.agent = agent.to_string();
            row.extracting_since = status.extracting_since;
            row.received_at = Some(now);
            Self::put_row(txn, &self.host_status, &key, &row)?;
            #[cfg(test)]
            super::run_before_commit_hook(self.db);
            Ok(((), true))
        })
    }

    /// Adds, within `txn`, the gap `gap` starting at `start` to the
    /// customer's gaps. Of two with one start the one with the later end
    /// stays, and of two that also end together the dropped one, whose cause
    /// the extractor stated.
    fn add_host_gap(&self, txn: &Txn<'_>, customer: u32, start: i64, gap: GapRow) -> Result<()> {
        let key = gap_key(customer, start);
        let stored: Option<GapRow> = Self::get_row(txn, &self.host_gaps, &key)?;
        let stays = stored.is_some_and(|stored| {
            stored.end > gap.end
                || (stored.end == gap.end
                    && (stored.cause == gap.cause || stored.cause == DaiHostGapCause::Dropped))
        });
        if stays {
            return Ok(());
        }
        Self::put_row(txn, &self.host_gaps, &key, &gap)
    }

    // ---- Reading ----

    /// Returns the collection status of the customer's host evidence at
    /// `now`, as
    /// [`Store::dai_host_collection_status`](crate::Store::dai_host_collection_status)
    /// describes.
    pub(crate) fn host_collection_status(
        &self,
        customer: u32,
        now: i64,
    ) -> Result<DaiHostCollectionStatus> {
        let snapshot = self.db.snapshot();
        let extractor =
            Self::value_in::<StatusRow>(&snapshot, &self.host_status, &customer_key(customer))?
                .map(DaiHostExtractor::from);
        let is_recent = |row: &ObservationRow| {
            (now.saturating_sub(ENDPOINT_COUNT_AGE)..=now).contains(&row.received_at)
        };
        let recent =
            |value: &[u8]| -> Result<bool> { Ok(is_recent(&super::super::deserialize(value)?)) };

        let mut earliest_unapplied = None;
        let mut endpoints: BTreeMap<u8, BTreeSet<Uuid>> = BTreeMap::new();
        // When the latest record of the log of each endpoint left to apply was seen.
        let mut dc_records: HashMap<Uuid, i64> = HashMap::new();
        for state in [State::Unapplied, State::Waiting] {
            for entry in snapshot.iter_rows(
                &self.host_observations,
                within(&state_prefix(customer, state)),
                IteratorMode::Start,
            ) {
                let (key, value) = entry.context("cannot read DAI host observations")?;
                let (id, _) = ObservationId::decode(&key)?;
                if state == State::Unapplied && earliest_unapplied.is_none() {
                    earliest_unapplied = Some(id.slot_start);
                }
                let row: ObservationRow = super::super::deserialize(&value)?;
                if id.kind == DaiObservationKind::DcLog {
                    let latest = dc_records.entry(id.endpoint).or_insert(row.last_seen);
                    *latest = row.last_seen.max(*latest);
                }
                if is_recent(&row) {
                    endpoints
                        .entry(kind_number(id.kind))
                        .or_default()
                        .insert(id.endpoint);
                }
            }
        }

        let mut counts = Vec::with_capacity(HOST_KINDS.len());
        for kind in BATCH_KINDS {
            let mut endpoints = endpoints.remove(&kind_number(kind)).unwrap_or_default();
            self.add_applied_endpoints(&snapshot, customer, kind, recent, &mut endpoints)?;
            counts.push(DaiHostEndpointCount {
                kind,
                endpoints: endpoints.len(),
            });
        }
        counts.push(DaiHostEndpointCount {
            kind: DaiObservationKind::HostState,
            endpoints: self.count_host_state_endpoints(&snapshot, customer, now)?,
        });
        Ok(DaiHostCollectionStatus {
            extractor,
            earliest_unapplied,
            endpoints: counts,
            unknown_site_endpoint_networks: self.unknown_site_networks(
                &snapshot,
                customer,
                AddressSource::Endpoint,
                now,
            )?,
            unknown_site_record_networks: self.unknown_site_networks(
                &snapshot,
                customer,
                AddressSource::ServerRecord,
                now,
            )?,
            windows_audit_policy_off: self.windows_audit_policy_off(
                &snapshot,
                customer,
                now.saturating_sub(ENDPOINT_COUNT_AGE)..=now,
            )?,
            account_cap_exceeded: self.refused_host_accounts(&snapshot, customer)?,
            logons_without_device: self.daily_counts(
                &snapshot,
                customer,
                DaiCounterKind::LogonsWithoutDevice,
            )?,
            queued_merges: self.count_queued_pairs(&snapshot, customer)?,
            endpoints_without_interfaces: self.count_without_interfaces(
                &snapshot,
                customer,
                now.saturating_sub(ENDPOINT_COUNT_AGE)..=now,
            )?,
            reports_not_used: self.daily_counts(
                &snapshot,
                customer,
                DaiCounterKind::ReportNotUsed,
            )?,
            domain_controllers: self.domain_controllers(&snapshot, customer, &dc_records, now)?,
        })
    }

    /// Returns the customer's account creations refused by the daily cap of an
    /// endpoint, in date and then endpoint order.
    fn refused_host_accounts(
        &self,
        reader: &impl DaiRead,
        customer: u32,
    ) -> Result<Vec<DaiEndpointDailyCount>> {
        let prefix = KeyWriter::default()
            .u32(customer)
            .byte(DaiCounterKind::HostAccountCapExceeded.number())
            .finish();
        let mut counts = Vec::new();
        for (key, value) in Self::scan(&self.counters, reader, &prefix)? {
            if let (_, _, date, CounterSubject::Endpoint(endpoint)) = decode_counter_key(&key)? {
                counts.push(DaiEndpointDailyCount {
                    date,
                    endpoint,
                    count: super::super::deserialize(&value)?,
                });
            }
        }
        counts.sort_unstable_by_key(|count| (count.date, count.endpoint));
        Ok(counts)
    }

    /// Returns the customer's counts of the counter `kind`, which counts for the
    /// whole customer, in date order.
    fn daily_counts(
        &self,
        reader: &impl DaiRead,
        customer: u32,
        kind: DaiCounterKind,
    ) -> Result<Vec<DaiDailyCount>> {
        let prefix = KeyWriter::default()
            .u32(customer)
            .byte(kind.number())
            .finish();
        Self::scan(&self.counters, reader, &prefix)?
            .into_iter()
            .map(|(key, value)| {
                let (_, _, date, _) = decode_counter_key(&key)?;
                let count = super::super::deserialize(&value)?;
                Ok(DaiDailyCount { date, count })
            })
            .collect()
    }

    /// Adds to `endpoints` each endpoint of the customer with an applied
    /// observation of `kind` whose value `recent` selects.
    ///
    /// The applied observations can be millions, so it goes from endpoint to
    /// endpoint and reads the rows of each, the latest slots first, only up
    /// to the first one selected.
    fn add_applied_endpoints(
        &self,
        reader: &impl DaiRead,
        customer: u32,
        kind: DaiObservationKind,
        recent: impl Fn(&[u8]) -> Result<bool>,
        endpoints: &mut BTreeSet<Uuid>,
    ) -> Result<()> {
        let of_kind = || {
            KeyWriter::default()
                .u32(customer)
                .byte(State::Applied.number())
                .dai_kind(kind)
        };
        let prefix = of_kind().finish();
        let mut from = Some(prefix.clone());
        while let Some(start) = from {
            let Some(entry) = reader
                .iter_rows(
                    &self.host_observations,
                    within(&prefix),
                    IteratorMode::From(&start, Direction::Forward),
                )
                .next()
            else {
                break;
            };
            let (key, _) = entry.context("cannot read DAI host observations")?;
            let endpoint = ObservationId::decode(&key)?.0.endpoint;
            let of_endpoint = of_kind().uuid(endpoint).finish();
            if !endpoints.contains(&endpoint) {
                for entry in reader.iter_rows(
                    &self.host_observations,
                    within(&of_endpoint),
                    IteratorMode::End,
                ) {
                    let (_, value) = entry.context("cannot read DAI host observations")?;
                    if recent(&value)? {
                        endpoints.insert(endpoint);
                        break;
                    }
                }
            }
            from = after_prefix(of_endpoint);
        }
        Ok(())
    }

    /// Returns the customer's gaps that overlap `range`, in the order of
    /// their start.
    pub(crate) fn host_gaps(&self, customer: u32, range: DaiTimeRange) -> Result<Vec<DaiHostGap>> {
        let snapshot = self.db.snapshot();
        let mut gaps = Vec::new();
        for (key, value) in Self::scan(&self.host_gaps, &snapshot, &customer_key(customer))? {
            let mut reader = KeyReader::new(&key);
            reader.u32()?;
            let start = reader.i64()?;
            reader.finish()?;
            let GapRow { end, cause } = super::super::deserialize(&value)?;
            if range.overlaps(start, end) {
                gaps.push(DaiHostGap { start, end, cause });
            }
        }
        Ok(gaps)
    }

    // ---- Retention and deletion ----

    /// Deletes the observations received more than 7 days before `now`, in
    /// any state unless they are the end of a logon that still waits, the sets of
    /// held snapshot parts that can no longer be completed, the addresses without a
    /// site recorded more than 24 hours before it, the addresses counted per range
    /// more than 14 days before its date, and the gaps that ended and the domains
    /// last stated before their customer's history period.
    pub(super) fn apply_host_retention(&self, now: i64, starts: &HistoryStarts) -> Result<()> {
        let oldest = now.saturating_sub(OBSERVATION_AGE);
        self.delete_host_observations(&[], |row| {
            row.received_at < oldest && !row.is_waiting_at(now)
        })?;
        self.expire_host_snapshots(now)?;
        self.expire_unknown_site_addresses(now)?;
        self.expire_host_ranges(now)?;
        self.expire_domains(starts)?;
        self.delete_expired(&self.host_gaps, starts, |value| {
            Ok(super::super::deserialize::<GapRow>(value)?.end)
        })
    }

    /// Deletes the customer's rows of the host evidence tables, its domains, its
    /// recorded addresses without a site and the addresses counted per range.
    ///
    /// The customer's settings and sites are gone by now, so nothing stores
    /// another observation, status, gap, snapshot, domain or such address of it.
    pub(super) fn delete_customer_host_rows(&self, customer: u32) -> Result<()> {
        let prefix = customer_key(customer);
        self.delete_host_observations(&prefix, |_| true)?;
        self.delete_prefix(&self.unknown_site_addresses, &prefix)?;
        self.delete_prefix(&self.host_ranges, &prefix)?;
        self.delete_prefix(&self.host_status, &prefix)?;
        self.delete_prefix(&self.host_gaps, &prefix)?;
        self.delete_prefix(&self.domains, &prefix)?;
        self.delete_customer_host_state(customer)
    }

    /// Deletes every observation whose key starts with `prefix` and whose row
    /// `selected` selects, in transactions of at most
    /// [`ROWS_PER_TRANSACTION`] rows.
    ///
    /// It holds the keys of one transaction at a time, not of all of them.
    /// Each observation is looked up again in the transaction that deletes
    /// it, in any state, so one that changed its state since the scan read it
    /// is deleted as well.
    fn delete_host_observations(
        &self,
        prefix: &[u8],
        selected: impl Fn(&ObservationRow) -> bool,
    ) -> Result<()> {
        let opts = if prefix.is_empty() {
            ReadOptions::default()
        } else {
            within(prefix)
        };
        let delete = |ids: &[ObservationId]| {
            self.write(|txn| {
                for id in ids {
                    if let Some((state, row)) = self.host_observation_in(txn, id)?
                        && selected(&row)
                    {
                        Self::delete_row(txn, &self.host_observations, &id.key(state))?;
                    }
                }
                Ok(())
            })
        };
        let mut ids = Vec::new();
        let scan = self
            .db
            .iterator_cf_opt(self.host_observations.cf, opts, IteratorMode::Start);
        #[cfg(test)]
        run_host_scanned_hook(self.db);
        for entry in scan {
            let (key, value) = entry.context("cannot read DAI host observations")?;
            if selected(&super::super::deserialize(&value)?) {
                ids.push(ObservationId::decode(&key)?.0);
            }
            if ids.len() == ROWS_PER_TRANSACTION {
                delete(&ids)?;
                ids.clear();
            }
        }
        if ids.is_empty() {
            return Ok(());
        }
        delete(&ids)
    }
}

#[cfg(test)]
thread_local! {
    /// A hook the tests run once, in the thread that set it, in the next
    /// deletion of host observations in that thread, by retention or with
    /// their customer, once its scan has started.
    static HOST_SCANNED: std::cell::RefCell<Option<super::TestHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Sets the hook the next deletion of host observations in this thread runs
/// once its scan has started.
#[cfg(test)]
pub(super) fn set_host_scanned_hook(hook: super::TestHook) {
    HOST_SCANNED.with(|cell| *cell.borrow_mut() = Some(hook));
}

/// Runs, and clears, the host-scanned hook set in this thread, if any.
#[cfg(test)]
fn run_host_scanned_hook(db: &rocksdb::OptimisticTransactionDB) {
    if let Some(hook) = HOST_SCANNED.with(|cell| cell.borrow_mut().take()) {
        hook(db);
    }
}
