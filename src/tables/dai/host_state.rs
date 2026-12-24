//! Host state: the latest state of each table the endpoints report of
//! themselves, which the extractor sends as whole snapshots (O16).
//!
//! # Tables
//!
//! `dai host state` holds each table of (customer, endpoint, table) in two
//! rows ([`Section`]), whose keys hold the section right after the customer:
//!
//! - the *head*: everything but the rows of the table;
//! - the *rows*, in the order they were sent, those kept from earlier
//!   snapshots last.
//!
//! Both are written and deleted together. A confirmation and the count of the
//! endpoints read only heads, which are small, while the rows of one customer
//! can be millions.
//!
//! # Held parts
//!
//! A snapshot can come in parts. Until the last missing one arrives they are
//! held: `dai host snapshots` has one row per *set*, the parts of one
//! (customer, endpoint, table, `taken_at`), with the fields its parts share
//! and the numbers of those received, and `dai host snapshot parts` the rows
//! of each part. Every write of a part reads the row of its set for update, so
//! two parts of one snapshot arriving at once conflict. The row of a set names
//! all its parts, so they are read and deleted without a scan.
//!
//! # Row keys
//!
//! [`RowKey`] tells which stored rows a partial snapshot replaces. It is no
//! identity: rows of one snapshot with one key are all stored.
//!
//! # Confirmations
//!
//! A head also says since when its table was usable without a gap
//! ([`HeadRow::unbroken_since`]). It is decided as a confirmation is stored,
//! which replaces the time before it: afterwards nothing tells one that came in
//! time from one after a lapse. `self_report` goes by it.
//!
//! # Interfaces
//!
//! Storing or confirming an interface table also records the MACs in it (see
//! `host_mac`), unless the endpoint's key counted as duplicated at the time of
//! the table, and when the endpoint's first usable one, or the confirmation that
//! made it usable, was received. Both are needed by the processing of the
//! endpoints (see `endpoint_link`), which reads the interface and os tables
//! here.
//!
//! # Domain controllers
//!
//! Storing or confirming an os or group table of a domain controller also records
//! what they state of its domain (see `domain_controller`) and who is in its privileged
//! groups (see `privileged_member`).
//!
//! # Unregistered ranges
//!
//! Storing or confirming an interface table of a server, or an os table that makes
//! a server of its endpoint, also counts the addresses in the interface table that
//! are in no registered network (see `host_range`).
//!
//! Every write reads the customer's guard and settings for update, as the
//! other writes of host evidence do, so a settings save or a customer's
//! deletion racing it conflicts.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    net::IpAddr,
};

use anyhow::{Context, Result, anyhow, bail};
use review_protocol::types::{
    DaiHostConfirmation, DaiHostGroupRow, DaiHostHardwareRow, DaiHostInterfaceRow,
    DaiHostListeningPortRow, DaiHostOsRow, DaiHostRows, DaiHostSnapshot, DaiHostSoftwareRow,
    DaiHostTable, DaiHostTableId, DaiHostUserRow, DaiObservationKind,
};
use rocksdb::IteratorMode;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Dai, DaiRead, DaiSettings, KeyReader, KeyWriter, ROWS_PER_TRANSACTION, Txn, customer_key,
    endpoint::EndpointRow,
    host::{ENDPOINT_COUNT_AGE, within},
    host_mac::table_macs,
    host_range::HostTableRanges,
    observation::{MAX_STRING_LEN, check_part, part_key},
};

/// The number of rows a stored table holds at most.
pub(super) const MAX_ROWS: usize = 5_000;
/// The time after the arrival of its first part a set can still be completed:
/// 10 minutes.
pub(super) const HOLD_TIME: i64 = 10 * 60 * 1_000_000_000;
/// How much later than the stored time a confirmation must be to be written:
/// 1 hour.
pub(super) const CONFIRMATION_STEP: i64 = 60 * 60 * 1_000_000_000;

// ---- Public types ----

/// The result of storing one part of a snapshot of a host state table.
///
/// The caller answers the agent with the matching `DaiHostSnapshotAck`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DaiHostSnapshotOutcome {
    /// Other parts are missing: the part is held, and the stored table is
    /// unchanged.
    Staged,
    /// The snapshot is stored, by this part or already before it.
    Stored,
    /// The snapshot is not to be stored, and nothing was written.
    Refused,
}

/// A stored host state table: the last known state of one table of an
/// endpoint.
///
/// Times are in nanoseconds since the UNIX epoch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiHostState {
    /// When the endpoint took the stored snapshot.
    pub taken_at: i64,
    /// The latest time the endpoint is known to have had this content: that
    /// of the snapshot or of a later confirmation. A confirmation at most 1
    /// hour later than this is not recorded, so the content can have been
    /// confirmed up to 1 hour after it.
    pub confirmed_at: i64,
    /// The host name the snapshot gave.
    pub host_name: String,
    /// The endpoint's own text for the content of the table.
    pub content_hash: String,
    /// Whether rows or text may be missing. A table that is not partial is
    /// *complete*: what it does not hold is not on the host.
    pub partial: bool,
    /// The rows, whose variant names the table.
    pub rows: DaiHostRows,
}

// ---- Rows ----

/// The stored value of the head of a `dai host state` table.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct HeadRow {
    pub(super) taken_at: i64,
    pub(super) confirmed_at: i64,
    /// The earliest stored time of the table, its own or that of a
    /// confirmation, from which on it was usable without a gap up to
    /// `confirmed_at`: no two stored times that follow each other are more than
    /// 30 days apart, and the endpoint's key did not count as duplicated in
    /// between. While the key does, each confirmation begins anew.
    pub(super) unbroken_since: i64,
    pub(super) host_name: String,
    pub(super) content_hash: String,
    pub(super) partial: bool,
}

impl HeadRow {
    /// Confirms the table of `endpoint` at `time`, later than it was before.
    fn confirm(&mut self, endpoint: &EndpointRow, time: i64) {
        if !endpoint.is_usable(self.confirmed_at, time) {
            self.unbroken_since = time;
        }
        self.confirmed_at = time;
    }
}

/// The stored value of a `dai host snapshots` row: a set of held parts.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct HeldSet {
    host_name: String,
    content_hash: String,
    partial: bool,
    part_count: u32,
    /// The numbers of the parts held.
    received: BTreeSet<u32>,
    /// When the first part arrived.
    created: i64,
}

impl HeldSet {
    /// Returns a set without a part for the parts of `snapshot`, whose first
    /// one arrives at `now`.
    fn of(snapshot: &DaiHostSnapshot, now: i64) -> Self {
        Self {
            host_name: snapshot.host_name.clone(),
            content_hash: snapshot.content_hash.clone(),
            partial: snapshot.partial,
            part_count: snapshot.part_count,
            received: BTreeSet::new(),
            created: now,
        }
    }

    /// Returns whether the shared fields of `snapshot` are those of the set.
    fn agrees_with(&self, snapshot: &DaiHostSnapshot) -> bool {
        self.host_name == snapshot.host_name
            && self.content_hash == snapshot.content_hash
            && self.partial == snapshot.partial
            && self.part_count == snapshot.part_count
    }

    /// Returns whether no part arriving at `now` can complete the set.
    fn is_expired(&self, now: i64) -> bool {
        now.saturating_sub(self.created) > HOLD_TIME
    }
}

/// What the head of a stored table tells of it, for a reader that needs no
/// rows.
pub(super) struct TableHead {
    pub(super) table: DaiHostTable,
    pub(super) taken_at: i64,
    pub(super) confirmed_at: i64,
    pub(super) host_name: String,
    pub(super) partial: bool,
}

// ---- Keys ----

/// Every host state table.
const TABLES: [DaiHostTable; 7] = [
    DaiHostTable::Os,
    DaiHostTable::Hardware,
    DaiHostTable::Interface,
    DaiHostTable::ListeningPort,
    DaiHostTable::Software,
    DaiHostTable::User,
    DaiHostTable::Group,
];

/// Which of the two rows of a stored table a `dai host state` key is of.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Section {
    /// Everything but the rows of the table.
    Head,
    /// The rows of the table.
    Rows,
}

impl Section {
    /// Returns the byte a key holds for the section.
    fn number(self) -> u8 {
        match self {
            Self::Head => 0,
            Self::Rows => 1,
        }
    }
}

/// Returns the byte a key holds for the table.
fn table_number(table: DaiHostTable) -> u8 {
    match table {
        DaiHostTable::Os => 0,
        DaiHostTable::Hardware => 1,
        DaiHostTable::Interface => 2,
        DaiHostTable::ListeningPort => 3,
        DaiHostTable::Software => 4,
        DaiHostTable::User => 5,
        DaiHostTable::Group => 6,
    }
}

/// Returns the prefix of the keys of the customer's rows of `section`.
fn section_prefix(customer: u32, section: Section) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .byte(section.number())
        .finish()
}

/// Returns the key of a `dai host state` row.
fn state_key(customer: u32, section: Section, id: DaiHostTableId) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .byte(section.number())
        .uuid(id.endpoint)
        .byte(table_number(id.table))
        .finish()
}

/// Returns the endpoint of a `dai host state` key.
fn endpoint_of(key: &[u8]) -> Result<Uuid> {
    let mut reader = KeyReader::new(key);
    reader.u32()?;
    reader.byte()?;
    let endpoint = reader.uuid()?;
    reader.byte()?;
    reader.finish()?;
    Ok(endpoint)
}

/// Returns the key of the set of the parts of one snapshot; the key of each
/// part is the [`part_key`] of it.
fn set_key(customer: u32, id: DaiHostTableId, taken_at: i64) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .uuid(id.endpoint)
        .byte(table_number(id.table))
        .i64(taken_at)
        .finish()
}

// ---- The rows of a table ----

/// What a partial snapshot replaces a stored row by. An absent column equals
/// only an absent one.
#[derive(Debug, Eq, Hash, PartialEq)]
enum RowKey<'a> {
    /// The os and hardware tables describe the host in a single row.
    Single,
    Interface(&'a str, Option<IpAddr>),
    ListeningPort(&'a str, IpAddr, u16),
    Software(&'a str, Option<&'a str>),
    /// The SID of a user or group.
    Sid(&'a str),
    /// The number of a user or group without a SID.
    Id(u32),
    /// The name of a user or group with neither.
    Name(Option<&'a str>),
}

/// Returns the key of a user or group.
fn principal_key<'a>(sid: Option<&'a str>, id: Option<u32>, name: Option<&'a str>) -> RowKey<'a> {
    match (sid, id) {
        (Some(sid), _) => RowKey::Sid(sid),
        (None, Some(id)) => RowKey::Id(id),
        (None, None) => RowKey::Name(name),
    }
}

/// A row of a host state table.
trait StateRow {
    /// Returns the key of the row.
    fn key(&self) -> RowKey<'_>;

    /// Cuts each text of the row to the limit, and returns whether one was
    /// longer.
    fn cut(&mut self) -> bool;
}

/// Cuts `text` to at most [`MAX_STRING_LEN`] bytes at a character boundary,
/// and returns whether it was longer.
fn cut(text: &mut String) -> bool {
    let longer = text.len() > MAX_STRING_LEN;
    if longer {
        text.truncate(text.floor_char_boundary(MAX_STRING_LEN));
    }
    longer
}

/// Cuts each of `texts`, and returns whether one was longer than the limit.
fn cut_all<'a>(texts: impl IntoIterator<Item = &'a mut String>) -> bool {
    texts.into_iter().fold(false, |lost, text| cut(text) | lost)
}

impl StateRow for DaiHostOsRow {
    fn key(&self) -> RowKey<'_> {
        RowKey::Single
    }

    fn cut(&mut self) -> bool {
        // Every column is named, so that a new one cannot be missed.
        let Self {
            name,
            version,
            build,
            last_boot: _,
            kernel_release,
            edition,
            install_time: _,
            domain,
            domain_role,
        } = self;
        let texts = [
            name,
            version,
            build,
            kernel_release,
            edition,
            domain,
            domain_role,
        ];
        cut_all(texts.into_iter().flatten())
    }
}

impl StateRow for DaiHostHardwareRow {
    fn key(&self) -> RowKey<'_> {
        RowKey::Single
    }

    fn cut(&mut self) -> bool {
        let Self {
            vendor,
            model,
            r#virtual: _,
        } = self;
        cut_all([vendor, model].into_iter().flatten())
    }
}

impl StateRow for DaiHostInterfaceRow {
    fn key(&self) -> RowKey<'_> {
        RowKey::Interface(&self.name, self.address)
    }

    fn cut(&mut self) -> bool {
        let Self {
            name,
            r#type,
            mac: _,
            up: _,
            address: _,
            prefix_len: _,
            dhcp: _,
            default_route: _,
        } = self;
        cut_all([name].into_iter().chain(r#type))
    }
}

impl StateRow for DaiHostListeningPortRow {
    fn key(&self) -> RowKey<'_> {
        RowKey::ListeningPort(&self.protocol, self.address, self.port)
    }

    fn cut(&mut self) -> bool {
        let Self {
            protocol,
            address: _,
            port: _,
            process_name,
        } = self;
        cut_all([protocol].into_iter().chain(process_name))
    }
}

impl StateRow for DaiHostSoftwareRow {
    fn key(&self) -> RowKey<'_> {
        RowKey::Software(&self.name, self.publisher.as_deref())
    }

    fn cut(&mut self) -> bool {
        let Self {
            name,
            version,
            publisher,
        } = self;
        cut_all([name].into_iter().chain(version).chain(publisher))
    }
}

impl StateRow for DaiHostUserRow {
    fn key(&self) -> RowKey<'_> {
        principal_key(self.sid.as_deref(), self.uid, Some(&self.name))
    }

    fn cut(&mut self) -> bool {
        let Self {
            name,
            sid,
            uid: _,
            enabled: _,
            privileged: _,
        } = self;
        cut_all([name].into_iter().chain(sid))
    }
}

impl StateRow for DaiHostGroupRow {
    fn key(&self) -> RowKey<'_> {
        principal_key(self.sid.as_deref(), self.gid, self.name.as_deref())
    }

    fn cut(&mut self) -> bool {
        let Self {
            name,
            sid,
            gid: _,
            privileged: _,
            members,
            member_names,
        } = self;
        let member_names = member_names
            .iter_mut()
            .flatten()
            .flat_map(|member| [&mut member.sid, &mut member.name]);
        cut_all(
            name.iter_mut()
                .chain(sid)
                .chain(members.iter_mut().flatten())
                .chain(member_names),
        )
    }
}

/// Evaluates `$body` with `$list` bound to the list of rows `$rows` holds,
/// whichever table it is of.
macro_rules! with_rows {
    ($rows:expr, $list:ident => $body:expr) => {
        match $rows {
            DaiHostRows::Os($list) => $body,
            DaiHostRows::Hardware($list) => $body,
            DaiHostRows::Interface($list) => $body,
            DaiHostRows::ListeningPort($list) => $body,
            DaiHostRows::Software($list) => $body,
            DaiHostRows::User($list) => $body,
            DaiHostRows::Group($list) => $body,
        }
    };
}

/// Evaluates `$body` with `$a` and `$b` bound to the lists of rows `$left` and
/// `$right` hold, or returns an error if they are not of one table.
macro_rules! with_rows_of_both {
    ($left:expr, $right:expr, ($a:ident, $b:ident) => $body:expr) => {
        match ($left, $right) {
            (DaiHostRows::Os($a), DaiHostRows::Os($b)) => $body,
            (DaiHostRows::Hardware($a), DaiHostRows::Hardware($b)) => $body,
            (DaiHostRows::Interface($a), DaiHostRows::Interface($b)) => $body,
            (DaiHostRows::ListeningPort($a), DaiHostRows::ListeningPort($b)) => $body,
            (DaiHostRows::Software($a), DaiHostRows::Software($b)) => $body,
            (DaiHostRows::User($a), DaiHostRows::User($b)) => $body,
            (DaiHostRows::Group($a), DaiHostRows::Group($b)) => $body,
            _ => bail!("the rows are of two different host state tables"),
        }
    };
}

/// Cuts each text of `rows` to the limit, and returns whether one was longer.
fn cut_texts(rows: &mut DaiHostRows) -> bool {
    fn cut_rows(rows: &mut [impl StateRow]) -> bool {
        rows.iter_mut().fold(false, |lost, row| row.cut() | lost)
    }
    with_rows!(rows, list => cut_rows(list))
}

/// Drops the rows beyond [`MAX_ROWS`], and returns whether there were any.
fn drop_excess(rows: &mut DaiHostRows) -> bool {
    with_rows!(rows, list => {
        let excess = list.len() > MAX_ROWS;
        list.truncate(MAX_ROWS);
        excess
    })
}

/// Appends `more`, rows of the same table, to `rows`.
fn append(rows: &mut DaiHostRows, more: DaiHostRows) -> Result<()> {
    with_rows_of_both!(rows, more, (list, more) => list.extend(more));
    Ok(())
}

/// Drops the rows of `stored` whose key a row of `new`, rows of the same
/// table, has.
fn drop_replaced(stored: &mut DaiHostRows, new: &DaiHostRows) -> Result<()> {
    fn drop_rows<R: StateRow>(stored: &mut Vec<R>, new: &[R]) {
        let keys: HashSet<RowKey<'_>> = new.iter().map(StateRow::key).collect();
        stored.retain(|row| !keys.contains(&row.key()));
    }
    with_rows_of_both!(stored, new, (stored, new) => drop_rows(stored, new));
    Ok(())
}

// ---- Storing and reading ----

/// Why a snapshot is refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Refusal {
    Disabled,
    Endpoint,
    Older,
}

impl Refusal {
    /// Returns the refusal as a log line states it.
    fn reason(self) -> &'static str {
        match self {
            Self::Disabled => "device identification or the kind is off for the customer",
            Self::Endpoint => "the endpoint is unknown or belongs to another customer",
            Self::Older => "a later snapshot of the table is stored",
        }
    }
}

/// What an attempt to store a part of a snapshot did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Attempt {
    /// The part is held.
    Staged,
    /// The snapshot was stored before.
    Repeated,
    /// The part was the last missing one, and the table is replaced.
    Replaced {
        /// Whether rows or text were lost to the limits.
        lossy: bool,
    },
    /// Nothing is stored.
    Refused(Refusal),
}

/// Returns whether host state tables are collected with `settings`.
pub(super) fn collects_host_state(settings: &DaiSettings) -> bool {
    settings.device_account_identification
        && settings.is_kind_enabled(DaiObservationKind::HostState)
}

/// Returns whether `table` is one of the two that tell of a domain controller and
/// its domain.
fn is_of_domain(table: DaiHostTable) -> bool {
    matches!(table, DaiHostTable::Os | DaiHostTable::Group)
}

impl Dai<'_> {
    /// Stores one part of a snapshot of a host state table received at `now`,
    /// as
    /// [`Store::store_dai_host_snapshot`](crate::Store::store_dai_host_snapshot)
    /// describes.
    pub(crate) fn store_host_snapshot(
        &self,
        snapshot: &DaiHostSnapshot,
        now: i64,
    ) -> Result<DaiHostSnapshotOutcome> {
        check_part(snapshot.part, snapshot.part_count)?;
        let attempt = self.write_if(|txn| {
            let attempt = self.store_snapshot_attempt(txn, snapshot, now)?;
            let written = matches!(attempt, Attempt::Staged | Attempt::Replaced { .. });
            #[cfg(test)]
            if written {
                super::run_before_commit_hook(self.db);
            }
            Ok((attempt, written))
        })?;

        let (customer, endpoint) = (snapshot.customer_id, snapshot.endpoint);
        let table = snapshot.rows.table();
        Ok(match attempt {
            Attempt::Staged => DaiHostSnapshotOutcome::Staged,
            Attempt::Repeated => DaiHostSnapshotOutcome::Stored,
            Attempt::Replaced { lossy } => {
                if lossy {
                    tracing::warn!(
                        "rows or text of a DAI host state table are left out for its limits: \
                         customer {customer}, endpoint {endpoint}, table {table:?}"
                    );
                }
                DaiHostSnapshotOutcome::Stored
            }
            Attempt::Refused(refusal) => {
                tracing::warn!(
                    "refusing a DAI host state snapshot of customer {customer}, endpoint \
                     {endpoint}, table {table:?}: {}",
                    refusal.reason()
                );
                DaiHostSnapshotOutcome::Refused
            }
        })
    }

    /// Holds the part `snapshot` within `txn` or, if it is the last missing
    /// one, replaces the table.
    fn store_snapshot_attempt(
        &self,
        txn: &Txn<'_>,
        snapshot: &DaiHostSnapshot,
        now: i64,
    ) -> Result<Attempt> {
        let customer = snapshot.customer_id;
        let id = DaiHostTableId {
            endpoint: snapshot.endpoint,
            table: snapshot.rows.table(),
        };
        let settings = self.host_settings(txn, customer)?;
        if !collects_host_state(&settings) {
            return Ok(Attempt::Refused(Refusal::Disabled));
        }
        if !self.is_endpoint_of(txn, customer, id.endpoint)? {
            return Ok(Attempt::Refused(Refusal::Endpoint));
        }
        let stored: Option<HeadRow> = Self::get_row(
            txn,
            &self.host_state,
            &state_key(customer, Section::Head, id),
        )?;
        if let Some(stored) = &stored {
            if snapshot.taken_at < stored.taken_at {
                return Ok(Attempt::Refused(Refusal::Older));
            }
            if snapshot.taken_at == stored.taken_at && snapshot.content_hash == stored.content_hash
            {
                return Ok(Attempt::Repeated);
            }
        }

        let key = set_key(customer, id, snapshot.taken_at);
        let mut held: Option<HeldSet> = Self::get_row(txn, &self.host_snapshots, &key)?;
        if let Some(set) = held.take_if(|set| set.is_expired(now) || !set.agrees_with(snapshot)) {
            self.delete_held_set(txn, &key, &set)?;
        }
        let mut received = held
            .as_ref()
            .map_or_else(BTreeSet::new, |set| set.received.clone());
        received.insert(snapshot.part);
        // Every number is below the part count, so as many are all of them.
        if received.len() < usize::try_from(snapshot.part_count)? {
            Self::put_row(
                txn,
                &self.host_snapshot_parts,
                &part_key(&key, snapshot.part),
                &snapshot.rows,
            )?;
            let set = HeldSet {
                received,
                ..held.unwrap_or_else(|| HeldSet::of(snapshot, now))
            };
            Self::put_row(txn, &self.host_snapshots, &key, &set)?;
            return Ok(Attempt::Staged);
        }

        let rows = self.joined_rows(txn, &key, &received, snapshot)?;
        if let Some(set) = &held {
            self.delete_held_set(txn, &key, set)?;
        }
        let mut ranges = HostTableRanges::new(self, txn, customer, now)?;
        let was_server = ranges.before(id)?;
        let lossy = self.replace_table(txn, id, stored.as_ref(), snapshot, rows, now)?;
        ranges.after(id, was_server)?;
        ranges.finish()?;
        if is_of_domain(id.table) {
            let endpoints = BTreeSet::from([id.endpoint]);
            self.follow_dc_tables(txn, customer, &endpoints, &settings, now)?;
        }
        Ok(Attempt::Replaced { lossy })
    }

    /// Returns the rows of the parts `received` of the set stored under `key`,
    /// in the order of their numbers, with those of `last` for its own part.
    fn joined_rows(
        &self,
        txn: &Txn<'_>,
        key: &[u8],
        received: &BTreeSet<u32>,
        last: &DaiHostSnapshot,
    ) -> Result<DaiHostRows> {
        let mut joined: Option<DaiHostRows> = None;
        for &part in received {
            let rows = if part == last.part {
                last.rows.clone()
            } else {
                Self::get_row(txn, &self.host_snapshot_parts, &part_key(key, part))?
                    .with_context(|| format!("held part {part} of a host snapshot is missing"))?
            };
            match &mut joined {
                Some(joined) => append(joined, rows)?,
                None => joined = Some(rows),
            }
        }
        joined.context("a host snapshot has no part")
    }

    /// Replaces, within `txn` at `now`, the table `id` whose stored head is
    /// `head` by the snapshot whose shared fields `snapshot` has and whose rows
    /// are `rows`, and returns whether rows or text were lost to the limits.
    fn replace_table(
        &self,
        txn: &Txn<'_>,
        id: DaiHostTableId,
        head: Option<&HeadRow>,
        snapshot: &DaiHostSnapshot,
        mut rows: DaiHostRows,
        now: i64,
    ) -> Result<bool> {
        let customer = snapshot.customer_id;
        let rows_key = state_key(customer, Section::Rows, id);
        // The stored rows are cut already, so keys are compared as stored.
        let mut lossy = cut_texts(&mut rows);
        if snapshot.partial && head.is_some() {
            let mut kept: DaiHostRows = Self::get_row(txn, &self.host_state, &rows_key)?
                .context("a host state table has no rows entry")?;
            drop_replaced(&mut kept, &rows)?;
            // Last, so that they are the first beyond the limit.
            append(&mut rows, kept)?;
        }
        lossy |= drop_excess(&mut rows);
        let mut host_name = snapshot.host_name.clone();
        lossy |= cut(&mut host_name);

        let confirmed_at = match head {
            Some(head) if head.content_hash == snapshot.content_hash => {
                head.confirmed_at.max(snapshot.taken_at)
            }
            _ => snapshot.taken_at,
        };
        let head = HeadRow {
            taken_at: snapshot.taken_at,
            confirmed_at,
            // Its time taken or its content tells it from the table before.
            unbroken_since: confirmed_at,
            host_name,
            content_hash: snapshot.content_hash.clone(),
            partial: snapshot.partial || lossy,
        };
        Self::put_row(
            txn,
            &self.host_state,
            &state_key(customer, Section::Head, id),
            &head,
        )?;
        Self::put_row(txn, &self.host_state, &rows_key, &rows)?;
        self.take_interfaces(txn, customer, id.endpoint, &rows, confirmed_at, now)?;
        Ok(lossy)
    }

    /// Records within `txn` the MACs of `rows`, if they are an interface table
    /// of `endpoint` confirmed at `confirmed_at`, and, if it is the first usable
    /// one, `received`, when it or its confirmation was received.
    ///
    /// Nothing is recorded of a table from before the end of the time the
    /// endpoint's key counted as duplicated: it may be of another machine.
    fn take_interfaces(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
        rows: &DaiHostRows,
        confirmed_at: i64,
        received: i64,
    ) -> Result<()> {
        let DaiHostRows::Interface(rows) = rows else {
            return Ok(());
        };
        let row = self.endpoint_in(txn, customer, endpoint)?;
        if !row.is_table_its_own(confirmed_at) {
            return Ok(());
        }
        self.record_host_macs(txn, customer, endpoint, &table_macs(rows), confirmed_at)?;
        if row.is_usable(confirmed_at, received) {
            self.receive_interfaces(txn, customer, endpoint, received)?;
        }
        Ok(())
    }

    /// Returns the head of the table `id` of the customer, read for update
    /// within `txn`, or `None` if none was received.
    pub(super) fn host_table_head_in(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        id: DaiHostTableId,
    ) -> Result<Option<HeadRow>> {
        Self::get_row(
            txn,
            &self.host_state,
            &state_key(customer, Section::Head, id),
        )
    }

    /// Returns the head of the table `id` of the customer as `reader` sees it,
    /// not read for update, or `None` if none was received.
    pub(super) fn host_table_head_seen_by(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        id: DaiHostTableId,
    ) -> Result<Option<HeadRow>> {
        Self::value_in(
            reader,
            &self.host_state,
            &state_key(customer, Section::Head, id),
        )
    }

    /// Returns whether an interface table of the customer's `endpoint` was ever
    /// received.
    pub(super) fn has_interface_table(
        &self,
        reader: &impl DaiRead,
        customer: u32,
        endpoint: Uuid,
    ) -> Result<bool> {
        let id = DaiHostTableId {
            endpoint,
            table: DaiHostTable::Interface,
        };
        Ok(reader
            .value(&self.host_state, &state_key(customer, Section::Head, id))
            .context("cannot read DAI host state")?
            .is_some())
    }

    /// Deletes, within `txn`, the set `set` stored under `key` and its parts.
    fn delete_held_set(&self, txn: &Txn<'_>, key: &[u8], set: &HeldSet) -> Result<()> {
        for &part in &set.received {
            Self::delete_row(txn, &self.host_snapshot_parts, &part_key(key, part))?;
        }
        Self::delete_row(txn, &self.host_snapshots, key)
    }

    /// Compares the snapshots `confirmation`, received at `now`, lists with the
    /// stored tables, and returns those to be sent in full, as
    /// [`Store::confirm_dai_host_snapshots`](crate::Store::confirm_dai_host_snapshots)
    /// describes.
    pub(crate) fn confirm_host_snapshots(
        &self,
        confirmation: &DaiHostConfirmation,
        now: i64,
    ) -> Result<Vec<DaiHostTableId>> {
        let customer = confirmation.customer_id;
        self.write_if(|txn| {
            let mut need_full = Vec::new();
            let settings = self.host_settings(txn, customer)?;
            if !collects_host_state(&settings) {
                return Ok((need_full, false));
            }
            let mut own_endpoints: HashMap<Uuid, bool> = HashMap::new();
            let mut listed: HashSet<DaiHostTableId> = HashSet::new();
            let mut ranges = HostTableRanges::new(self, txn, customer, now)?;
            // The endpoints with a confirmed table that tells of a domain.
            let mut of_domain = BTreeSet::new();
            let mut written = false;
            for digest in &confirmation.snapshots {
                let id = DaiHostTableId {
                    endpoint: digest.endpoint,
                    table: digest.table,
                };
                let own = if let Some(own) = own_endpoints.get(&id.endpoint) {
                    *own
                } else {
                    let own = self.is_endpoint_of(txn, customer, id.endpoint)?;
                    own_endpoints.insert(id.endpoint, own);
                    own
                };
                if !own {
                    continue;
                }
                let key = state_key(customer, Section::Head, id);
                match Self::get_row::<HeadRow>(txn, &self.host_state, &key)? {
                    Some(head) if digest.taken_at < head.taken_at => {}
                    Some(mut head) if digest.content_hash == head.content_hash => {
                        if digest.taken_at.saturating_sub(head.confirmed_at) > CONFIRMATION_STEP {
                            // Not read for update: a key found duplicated
                            // meanwhile counts as such until after `now`, so
                            // the next confirmation finds the gap.
                            let endpoint = self
                                .endpoint_seen_by(txn, customer, id.endpoint)?
                                .unwrap_or_default();
                            let was_server = ranges.before(id)?;
                            head.confirm(&endpoint, digest.taken_at);
                            Self::put_row(txn, &self.host_state, &key, &head)?;
                            ranges.after(id, was_server)?;
                            if id.table == DaiHostTable::Interface {
                                let rows = self.host_table_rows(txn, customer, id)?;
                                self.take_interfaces(
                                    txn,
                                    customer,
                                    id.endpoint,
                                    &rows,
                                    head.confirmed_at,
                                    now,
                                )?;
                            }
                            if is_of_domain(id.table) {
                                of_domain.insert(id.endpoint);
                            }
                            written = true;
                        }
                    }
                    Some(_) | None => {
                        if listed.insert(id) {
                            need_full.push(id);
                        }
                    }
                }
            }
            ranges.finish()?;
            self.follow_dc_tables(txn, customer, &of_domain, &settings, now)?;
            #[cfg(test)]
            if written {
                super::run_before_commit_hook(self.db);
            }
            Ok((need_full, written))
        })
    }

    /// Returns the stored table `table` of the customer's `endpoint`, or
    /// `None` if none was received.
    pub(crate) fn host_state(
        &self,
        customer: u32,
        endpoint: Uuid,
        table: DaiHostTable,
    ) -> Result<Option<DaiHostState>> {
        let id = DaiHostTableId { endpoint, table };
        let snapshot = self.db.snapshot();
        let Some(head) = self.host_table_head_seen_by(&snapshot, customer, id)? else {
            return Ok(None);
        };
        let rows = self.host_table_rows(&snapshot, customer, id)?;
        Ok(Some(DaiHostState {
            taken_at: head.taken_at,
            confirmed_at: head.confirmed_at,
            host_name: head.host_name,
            content_hash: head.content_hash,
            partial: head.partial,
            rows,
        }))
    }

    /// Returns the heads of the stored tables of the customer's `endpoint` as
    /// `reader` sees them.
    pub(super) fn host_table_heads(
        &self,
        reader: &impl DaiRead,
        customer: u32,
        endpoint: Uuid,
    ) -> Result<Vec<TableHead>> {
        let mut heads = Vec::new();
        for table in TABLES {
            let key = state_key(customer, Section::Head, DaiHostTableId { endpoint, table });
            if let Some(head) = Self::value_in::<HeadRow>(reader, &self.host_state, &key)? {
                heads.push(TableHead {
                    table,
                    taken_at: head.taken_at,
                    confirmed_at: head.confirmed_at,
                    host_name: head.host_name,
                    partial: head.partial,
                });
            }
        }
        Ok(heads)
    }

    /// Returns the rows of the table `id`, whose head `reader` sees, as
    /// `reader` sees them.
    pub(super) fn host_table_rows(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        id: DaiHostTableId,
    ) -> Result<DaiHostRows> {
        let key = state_key(customer, Section::Rows, id);
        Self::value_in(reader, &self.host_state, &key)?.ok_or_else(|| {
            anyhow!(
                "table {:?} of endpoint {} of customer {customer} has no rows entry",
                id.table,
                id.endpoint
            )
        })
    }

    /// Returns the last boot the os table of `endpoint`, whose head `reader` sees,
    /// gives, or `None` if it gives none.
    pub(super) fn host_last_boot(
        &self,
        reader: &impl DaiRead,
        customer: u32,
        endpoint: Uuid,
    ) -> Result<Option<i64>> {
        let id = DaiHostTableId {
            endpoint,
            table: DaiHostTable::Os,
        };
        Ok(match self.host_table_rows(reader, customer, id)? {
            DaiHostRows::Os(rows) => rows.first().and_then(|row| row.last_boot),
            _ => None,
        })
    }

    /// Returns the number of the customer's endpoints with a table confirmed
    /// in the 24 hours before `now` or later. It reads the heads only.
    pub(super) fn count_host_state_endpoints(
        &self,
        reader: &impl DaiRead,
        customer: u32,
        now: i64,
    ) -> Result<usize> {
        let oldest = now.saturating_sub(ENDPOINT_COUNT_AGE);
        let prefix = section_prefix(customer, Section::Head);
        let mut endpoints = 0;
        // The heads of an endpoint follow each other.
        let mut last = None;
        for entry in reader.iter_rows(&self.host_state, within(&prefix), IteratorMode::Start) {
            let (key, value) = entry.context("cannot read DAI host state")?;
            let endpoint = endpoint_of(&key)?;
            if last == Some(endpoint) {
                continue;
            }
            let head: HeadRow = super::super::deserialize(&value)?;
            if head.confirmed_at >= oldest {
                endpoints += 1;
                last = Some(endpoint);
            }
        }
        Ok(endpoints)
    }

    // ---- Retention and deletion ----

    /// Deletes the sets of held parts that no part arriving at `now` can
    /// complete.
    pub(super) fn expire_host_snapshots(&self, now: i64) -> Result<()> {
        let rows = self.scan_rows(&self.host_snapshots, &[], |_, value| {
            Ok(super::super::deserialize::<HeldSet>(value)?.is_expired(now))
        })?;
        for chunk in rows.chunks(ROWS_PER_TRANSACTION) {
            self.write(|txn| {
                for (key, _) in chunk {
                    // A new set may have taken the place of the one scanned.
                    if let Some(set) = Self::get_row::<HeldSet>(txn, &self.host_snapshots, key)?
                        && set.is_expired(now)
                    {
                        self.delete_held_set(txn, key, &set)?;
                    }
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Deletes the customer's tables and held parts.
    ///
    /// The customer's settings are gone by now, so nothing stores another.
    pub(super) fn delete_customer_host_state(&self, customer: u32) -> Result<()> {
        let prefix = customer_key(customer);
        self.delete_prefix(&self.host_snapshots, &prefix)?;
        self.delete_prefix(&self.host_snapshot_parts, &prefix)?;
        self.delete_prefix(&self.host_state, &prefix)
    }
}
