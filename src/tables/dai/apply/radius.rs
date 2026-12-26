//! Session pairing and the common first-application/replay RADIUS rules.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use anyhow::Result;
use review_protocol::types::{DaiAcctStatus, DaiObservationBody, DaiObservationKind};
use uuid::Uuid;

use super::{Addresses, Bindings, Claim, DeviceEdits, Env, Pending};
use crate::tables::dai::{
    Dai, KeyWriter,
    account::body_canonical_name,
    change_feed::FeedChange,
    device::{BindingRow, EvidenceRow, Identifier, OrderKey, address_key, evidence_key},
    kind_number,
    mac_choice::MacChoice,
    observed::mac_text,
    radius::{
        RADIUS_TRANSITIONS, RadiusAccountRow, RadiusRecord, RadiusSession, device_account_key,
        is_vpn, session_prefix,
    },
};

fn normalized(text: &str) -> String {
    text.trim()
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | '.'))
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn mac_shaped(text: &str) -> bool {
    let text = text.trim();
    if text.len() == 12 {
        return text.bytes().all(|c| c.is_ascii_hexdigit());
    }
    for separator in [':', '-', '.'] {
        let groups: Vec<_> = text.split(separator).collect();
        if ((groups.len() == 6 && groups.iter().all(|g| g.len() == 2))
            || (groups.len() == 3 && groups.iter().all(|g| g.len() == 4)))
            && groups
                .iter()
                .all(|g| g.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            return true;
        }
    }
    false
}

fn fields(record: &RadiusRecord) -> (Option<[u8; 6]>, Option<IpAddr>, Option<Uuid>) {
    match &record.evidence.body {
        DaiObservationBody::RadiusSession {
            calling_mac,
            framed_ip,
            ..
        } => (*calling_mac, *framed_ip, record.account),
        _ => (None, None, record.account),
    }
}

/// Returns the MAC of the device that the O27 `body` is evidence of, or `None` if
/// it is of a VPN.
fn device_mac(body: &DaiObservationBody) -> Option<String> {
    match body {
        DaiObservationBody::RadiusSession { calling_mac, .. } if !is_vpn(body) => {
            calling_mac.map(mac_text)
        }
        _ => None,
    }
}

fn status(record: &RadiusRecord) -> DaiAcctStatus {
    match &record.evidence.body {
        DaiObservationBody::RadiusSession { status, .. } => *status,
        _ => unreachable!("session rows contain only RADIUS records"),
    }
}

fn order(record: &RadiusRecord) -> OrderKey {
    record.evidence.order(&record.hash)
}

#[derive(Clone)]
pub(super) struct ReplayRecord {
    session: Vec<u8>,
    record: RadiusRecord,
    /// The result the record goes by, its own or that of another one.
    choice: Option<MacChoice>,
    start: i64,
    previous: Option<i64>,
    capped: bool,
    stop_only: bool,
}

/// Retained generations selected for a replay, indexed by their full session key.
type Sessions = BTreeMap<Vec<u8>, RadiusSession>;

/// Per-address binding and account-binding keys.
type AddressProducts = (Vec<Vec<u8>>, Vec<Vec<u8>>);

#[derive(Default)]
pub(super) struct RadiusReplay {
    sessions: Sessions,
    records: BTreeMap<OrderKey, ReplayRecord>,
    held: BTreeMap<Vec<u8>, (i64, Option<Uuid>)>,
    accounts: BTreeMap<i64, RadiusAccountRow>,
    active: BTreeMap<Vec<u8>, i64>,
    binding_starts: Vec<(Vec<u8>, i64)>,
}

impl Env<'_> {
    fn radius_account(&self, body: &DaiObservationBody) -> Result<Option<Uuid>> {
        let DaiObservationBody::RadiusSession {
            user,
            calling_station_id,
            server_ip,
            time,
            ..
        } = body
        else {
            return Ok(None);
        };
        if mac_shaped(user) || normalized(user) == normalized(calling_station_id) {
            return Ok(None);
        }
        let Some(name) = body_canonical_name(body) else {
            return Ok(None);
        };
        let name = self.mapped_name(name)?;
        if let Some(account) = self
            .dai
            .account_named(self.txn, self.customer, &name.name)?
        {
            self.dai
                .widen_account(self.txn, self.customer, account, &name.form, *time, *time)?;
            return Ok(Some(account));
        }
        if !self.take_creation(*server_ip)? {
            return Ok(None);
        }
        self.dai
            .create_account(self.txn, self.customer, &name, *time, *time)
            .map(Some)
    }

    /// Applies an O27 at `site`, and returns the change its account's first
    /// use of its device is, if it is one.
    #[allow(clippy::too_many_lines)] // Pair, repartition and replay one accounting record atomically.
    pub(super) fn apply_radius(
        &self,
        addresses: &mut Addresses,
        edits: &mut DeviceEdits,
        site: &str,
        pending: &Pending<'_>,
    ) -> Result<Option<FeedChange>> {
        let body = &pending.row.body;
        let DaiObservationBody::RadiusSession {
            time,
            nas_ip,
            nas_id,
            session_id,
            calling_mac,
            framed_ip,
            ..
        } = body
        else {
            return Ok(None);
        };
        let Some(prefix) = session_prefix(self.customer, site, body) else {
            return Ok(None);
        };
        // Reading generation zero for update serializes changes to this session's partition.
        let lock = KeyWriter::default()
            .u32(self.customer)
            .str(site)
            .ip(*nas_ip)
            .str(nas_id)
            .str(session_id)
            .i64(0)
            .finish();
        let _ = Dai::get_row::<RadiusSession>(self.txn, &self.dai.radius_sessions, &lock)?;
        let mut peers = BTreeSet::new();
        let mut records = Vec::new();
        let mut ips = BTreeSet::new();
        for (key, value) in Dai::scan(&self.dai.radius_sessions, self.txn, &prefix)? {
            let session: RadiusSession = crate::tables::deserialize(&value)?;
            // References, rather than the reusable generation key alone,
            // distinguish this generation's products from archived intervals.
            for product in &session.account_bindings {
                if let Some(row) =
                    Dai::get_row::<RadiusAccountRow>(self.txn, &self.dai.account_bindings, product)?
                    && row.session == key.as_ref()
                {
                    Dai::delete_row(self.txn, &self.dai.account_bindings, product)?;
                }
            }
            for product in &session.device_accounts {
                if let Some(row) =
                    Dai::get_row::<RadiusAccountRow>(self.txn, &self.dai.device_accounts, product)?
                    && row.session.starts_with(&prefix)
                {
                    Dai::delete_row(self.txn, &self.dai.device_accounts, product)?;
                }
            }
            peers.extend(session.device_peers);
            ips.extend(session.ips);
            records.extend(session.records);
            records.extend(session.closing);
            Dai::delete_row(self.txn, &self.dai.radius_sessions, &key)?;
        }
        // The account of a record not applied before.
        let mut applied_account = None;
        if let Some(record) = records
            .iter_mut()
            .find(|r| r.is_of(pending.hash, pending.slot_start))
        {
            for ip in &ips {
                let key = evidence_key(
                    self.customer,
                    site,
                    *ip,
                    record.last_seen,
                    DaiObservationKind::RadiusSession,
                    &record.hash,
                );
                Dai::delete_row(self.txn, &self.dai.evidence, &key)?;
            }
            record.evidence.first_seen = record.evidence.first_seen.min(pending.row.first_seen);
            record.last_seen = record.last_seen.max(pending.row.last_seen);
        } else {
            let account = self.radius_account(body)?;
            applied_account = account;
            records.push(RadiusRecord {
                evidence: EvidenceRow {
                    slot_start: pending.slot_start,
                    sensor: pending.sensor.to_owned(),
                    body: body.clone(),
                    first_seen: pending.row.first_seen,
                    verified: false,
                    logon: None,
                    arp: None,
                    exclusion_end: None,
                    choice: self.choose(body, pending.row.first_seen)?,
                    duid_endpoint: None,
                    reply: None,
                },
                hash: *pending.hash,
                last_seen: pending.row.last_seen,
                account,
            });
        }
        // The identifier steps, which concern the holder of the MAC. The device each
        // record is of is touched where the products are derived below.
        if !is_vpn(body)
            && framed_ip.is_some()
            && let Some(mac) = calling_mac
        {
            let text = mac_text(*mac);
            if mac[0] & 2 == 0 {
                self.ack_identifier(edits, &text, *time)?;
            } else if self.mac_owner(&text, *time)?.is_some() {
                let id = Identifier::mac(&text);
                if let Some(mut row) = self.dai.identifier_in(self.txn, self.customer, &id)? {
                    row.last_confirmed = row.last_confirmed.max(*time);
                    self.dai
                        .put_identifier(self.txn, self.customer, &id, &row)?;
                }
            }
        }
        records.sort_unstable_by_key(order);
        let mut generations: Vec<RadiusSession> = Vec::new();
        let mut transitions = 0;
        for record in records {
            let new = generations.last().is_none_or(|g| {
                g.capped
                    || (g.records.iter().any(|r| status(r) == DaiAcctStatus::Stop)
                        && status(&record) == DaiAcctStatus::Start)
            });
            if new {
                transitions = 0;
                generations.push(RadiusSession {
                    records: Vec::new(),
                    closing: None,
                    latest: order(&record).time,
                    capped: false,
                    ips: Vec::new(),
                    bindings: Vec::new(),
                    account_bindings: Vec::new(),
                    device_accounts: Vec::new(),
                    device_peers: Vec::new(),
                });
            }
            let generation = generations
                .last_mut()
                .expect("a generation was inserted above");
            if generation
                .records
                .last()
                .is_some_and(|r| fields(r) != fields(&record))
            {
                transitions += 1;
            }
            generation.capped = transitions > RADIUS_TRANSITIONS;
            generation.latest = order(&record).time;
            if let Some(ip) = fields(&record).1
                && !generation.ips.contains(&ip)
            {
                generation.ips.push(ip);
            }
            if generation.capped {
                generation.closing = Some(record);
            } else {
                generation.records.push(record);
            }
        }
        let mut sessions = BTreeSet::new();
        for (generation, row) in generations.iter().enumerate() {
            let key = KeyWriter::default()
                .u32(self.customer)
                .str(site)
                .ip(*nas_ip)
                .str(nas_id)
                .str(session_id)
                .i64(i64::try_from(generation)?)
                .finish();
            for record in row.all_records() {
                if let Some(account) = record.account {
                    // Retained decisions can outlive their accounts. Preserve the
                    // decision without resurrecting the expired account.
                    self.dai
                        .touch_existing_account(self.txn, self.customer, account)?;
                }
            }
            Dai::put_row(self.txn, &self.dai.radius_sessions, &key, row)?;
            sessions.insert(key);
            ips.extend(row.ips.iter().copied());
            // Every record is indexed at every address of its generation, including IP-less ends.
            for ip in &row.ips {
                let address = self.address(addresses, site, *ip)?;
                for record in row.all_records() {
                    let key = evidence_key(
                        self.customer,
                        site,
                        *ip,
                        record.last_seen,
                        DaiObservationKind::RadiusSession,
                        &record.hash,
                    );
                    Dai::put_row(self.txn, &self.dai.evidence, &key, &record.evidence)?;
                    self.confirm_reports(address, site, *ip, &record.evidence, record.last_seen)?;
                    address.lock.raise(order(record));
                    address.wrote(&record.evidence);
                }
            }
        }
        for ip in ips {
            let address = self.address(addresses, site, ip)?;
            self.recompute_address(address, site, ip, i64::MIN, None)?;
        }
        sessions.extend(peers);
        self.derive_radius_devices(edits, &sessions)?;
        match applied_account {
            Some(account) => {
                let choice = generations
                    .iter()
                    .find_map(|row| row.choice_of(pending.hash, pending.slot_start));
                self.radius_first_use(body, choice, account, *time)
            }
            None => Ok(None),
        }
    }

    /// Records that `account` used the device of the O27 `body`, which goes by
    /// `choice`, at its time `time`, if one of the account's sessions on the
    /// device, as derived by now, starts at, continues through or ends at it.
    ///
    /// The application of the record calls this once, after everything it
    /// derives again: a replay, which may give this and other records a
    /// device or take it from them, records nothing.
    fn radius_first_use(
        &self,
        body: &DaiObservationBody,
        choice: Option<MacChoice>,
        account: Uuid,
        time: i64,
    ) -> Result<Option<FeedChange>> {
        let mac = device_mac(body);
        let Some(claim) = self.radius_claim(choice, mac.as_deref(), time)? else {
            return Ok(None);
        };
        let device = claim.device;
        if !self
            .dai
            .has_device_account_at(self.txn, self.customer, (device, account), time)?
        {
            return Ok(None);
        }
        self.account_use(account, device, (time, time), time)
    }

    /// Returns whom an O27 at `time` with the MAC `mac` that goes by `choice` binds
    /// its address to, or `None` without a MAC or a device.
    fn radius_claim<'m>(
        &self,
        choice: Option<MacChoice>,
        mac: Option<&'m str>,
        time: i64,
    ) -> Result<Option<Claim<'m>>> {
        match mac {
            Some(mac) => self.claim(choice, mac, time),
            None => Ok(None),
        }
    }

    fn radius_records(&self, sessions: &Sessions) -> Vec<ReplayRecord> {
        let mut result = Vec::new();
        for (key, row) in sessions {
            let Some(first) = row.records.first() else {
                continue;
            };
            let mut start = order(first).time;
            let stop_only = row.all_records().all(|r| status(r) == DaiAcctStatus::Stop);
            let mut previous = None;
            let mut previous_account = first.account;
            for (i, (record, choice)) in row.all_records().zip(row.choices()).enumerate() {
                let time = order(record).time;
                if previous
                    .is_some_and(|last: i64| last.saturating_add(self.inactivity(None)) < time)
                    || previous_account != record.account
                {
                    start = time;
                }
                result.push(ReplayRecord {
                    session: key.clone(),
                    record: record.clone(),
                    choice,
                    start,
                    previous,
                    capped: row.capped && i == row.records.len(),
                    stop_only,
                });
                previous = Some(order(record).time);
                previous_account = record.account;
            }
        }
        result
    }

    /// Returns stored intervals whose session state has expired; replay treats
    /// these as opaque intervals rather than reconstructing the deleted session.
    pub(super) fn archived_radius_bindings(
        &self,
        bindings: &Bindings,
        site: &str,
        ip: IpAddr,
        replay: &RadiusReplay,
    ) -> BTreeMap<i64, BindingRow> {
        let mut retained = BTreeSet::new();
        for row in replay.sessions.values() {
            for record in row.all_records() {
                if fields(record).1 == Some(ip) {
                    retained.insert(crate::tables::dai::device::binding_key(
                        self.customer,
                        site,
                        ip,
                        order(record).time,
                    ));
                }
            }
            retained.extend(row.bindings.iter().cloned());
        }
        bindings
            .0
            .iter()
            .filter(|(start, row)| {
                row.evidence_kind == kind_number(DaiObservationKind::RadiusSession)
                    && !retained.contains(&crate::tables::dai::device::binding_key(
                        self.customer,
                        site,
                        ip,
                        **start,
                    ))
            })
            .map(|(start, row)| (*start, row.clone()))
            .collect()
    }

    pub(super) fn radius_replay(
        &self,
        site: &str,
        ip: IpAddr,
        events: &mut Vec<(OrderKey, i64, EvidenceRow)>,
    ) -> Result<RadiusReplay> {
        // Evidence already indexes every session at each address it has bound.
        // Load only those partitions, including their IP-less closing records.
        let mut prefixes = BTreeSet::new();
        for (_, _, evidence) in events.iter() {
            if let DaiObservationBody::RadiusSession {
                nas_ip,
                nas_id,
                session_id,
                ..
            } = &evidence.body
            {
                prefixes.insert(
                    KeyWriter::default()
                        .u32(self.customer)
                        .str(site)
                        .ip(*nas_ip)
                        .str(nas_id)
                        .str(session_id)
                        .finish(),
                );
            }
        }
        let mut sessions = Sessions::new();
        for (_, value) in Dai::scan(
            &self.dai.account_bindings,
            self.txn,
            &address_key(self.customer, site, ip),
        )? {
            let product: RadiusAccountRow = crate::tables::deserialize(&value)?;
            if let Some(row) = Dai::get_row::<RadiusSession>(
                self.txn,
                &self.dai.radius_sessions,
                &product.session,
            )? {
                sessions.insert(product.session, row);
            }
        }
        for prefix in prefixes {
            for (key, value) in Dai::scan(&self.dai.radius_sessions, self.txn, &prefix)? {
                let row: RadiusSession = crate::tables::deserialize(&value)?;
                if row.ips.contains(&ip) {
                    sessions.insert(key.to_vec(), row);
                }
            }
        }
        let mut indexed: BTreeSet<_> = events.iter().map(|(order, _, _)| *order).collect();
        for session in sessions.values() {
            for record in session.all_records() {
                let order = order(record);
                if indexed.insert(order) {
                    events.push((order, record.last_seen, record.evidence.clone()));
                }
            }
        }
        Ok(RadiusReplay {
            records: self
                .radius_records(&sessions)
                .into_iter()
                .map(|r| (order(&r.record), r))
                .collect(),
            sessions,
            ..RadiusReplay::default()
        })
    }

    pub(super) fn derive_replayed_radius_devices(
        &self,
        edits: &mut DeviceEdits,
        replay: &RadiusReplay,
    ) -> Result<()> {
        self.derive_radius_devices(edits, &replay.sessions.keys().cloned().collect())
    }

    fn radius_row(
        &self,
        replay: &ReplayRecord,
        claim: Option<Claim<'_>>,
    ) -> Option<RadiusAccountRow> {
        let DaiObservationBody::RadiusSession {
            calling_mac,
            nas_id,
            nas_port,
            nas_port_id,
            time,
            ..
        } = &replay.record.evidence.body
        else {
            return None;
        };
        Some(RadiusAccountRow {
            end: None,
            account: replay.record.account?,
            end_estimated: false,
            session: replay.session.clone(),
            last: *time,
            inactivity: self.inactivity(None),
            device: claim.map(|claim| claim.device),
            mac: calling_mac.map(mac_text),
            endpoint: claim.and_then(|claim| claim.endpoint),
            nas_id: nas_id.clone(),
            nas_port: *nas_port,
            nas_port_id: nas_port_id.clone(),
        })
    }

    /// Replays an O27 on this address, the evidence row `evidence` with the order
    /// key `order`, with device ownership evaluated now at record time, and returns
    /// its device.
    #[allow(clippy::too_many_lines)] // Each independent product follows the same ordered record.
    pub(super) fn replay_radius(
        &self,
        state: &mut RadiusReplay,
        bindings: &mut Bindings,
        ip: IpAddr,
        (order, evidence): (OrderKey, &EvidenceRow),
    ) -> Result<Option<Uuid>> {
        let mac = device_mac(&evidence.body);
        let Some(replay) = state.records.get(&order).cloned() else {
            // Its session has expired.
            let claim = self.radius_claim(evidence.choice, mac.as_deref(), order.time)?;
            return Ok(claim.map(|claim| claim.device));
        };
        let (_, framed_ip, account) = fields(&replay.record);
        let claim = self.radius_claim(replay.choice, mac.as_deref(), order.time)?;
        let device = claim.map(|claim| claim.device);
        let closing = status(&replay.record) == DaiAcctStatus::Stop
            || replay.capped
            || replay.stop_only
            || framed_ip != Some(ip);
        let gap = replay
            .previous
            .is_some_and(|last| last.saturating_add(self.inactivity(None)) < order.time);
        if let Some((start, held_device)) = state.held.get(&replay.session).copied() {
            let same = bindings.get(start).is_some_and(|r| {
                r.evidence_kind == kind_number(DaiObservationKind::RadiusSession)
                    && Some(r.device) == held_device
                    // A declaration's observed close must survive later
                    // session records, including Stop and inactivity caps.
                    && r.end.is_none_or(|end| r.end_estimated || order.time < end)
            });
            if !same {
                state.held.remove(&replay.session);
            }
            if same
                && (closing
                    || gap
                    || bindings
                        .get(start)
                        .is_some_and(|r| !claim.is_some_and(|claim| claim.matches(r))))
            {
                if gap {
                    bindings.close_estimated(
                        start,
                        replay
                            .previous
                            .expect("gap requires previous time")
                            .saturating_add(self.inactivity(None)),
                    );
                } else if replay.capped {
                    bindings.close_estimated(start, order.time);
                } else {
                    let end = bindings
                        .get(start)
                        .map_or(order.time, |row| row.effective_end().min(order.time));
                    if end < order.time {
                        bindings.close_estimated(start, end);
                    } else {
                        bindings.close(start, end);
                    }
                }
                state.held.remove(&replay.session);
            }
        }
        if let Some(start) = state.active.get(&replay.session).copied() {
            let row = state
                .accounts
                .get_mut(&start)
                .expect("active account rows are present");
            if closing || gap || Some(row.account) != account || order.time > row.effective_end() {
                row.end = Some(if gap {
                    row.effective_end().min(order.time)
                } else {
                    order.time.min(row.effective_end())
                });
                row.end_estimated = gap || replay.capped || row.end != Some(order.time);
                state.active.remove(&replay.session);
            } else {
                row.last = order.time;
                row.device = device;
            }
        }
        if closing {
            return Ok(device);
        }
        if let Some(claim) = claim.filter(|_| !bindings.suppressed(order.time)) {
            let current = bindings.open_at(order.time);
            let strong_same = current.and_then(|s| bindings.get(s)).is_some_and(|r| {
                r.device == claim.device
                    && [
                        DaiObservationKind::DhcpLease,
                        DaiObservationKind::Dhcpv6Lease,
                    ]
                    .into_iter()
                    .any(|k| r.evidence_kind == kind_number(k))
            });
            if !strong_same {
                // A confirmation exactly at the inactivity boundary is continuous.
                // `open_at` uses half-open intervals, so also check this session's
                // held row before deciding that a fresh interval is needed.
                let own = state
                    .held
                    .get(&replay.session)
                    .and_then(|(start, held_device)| {
                        bindings.get(*start).and_then(|row| {
                            (Some(row.device) == *held_device
                                && claim.matches(row)
                                && row.evidence_kind
                                    == kind_number(DaiObservationKind::RadiusSession)
                                && row.end.is_none_or(|end| {
                                    order.time < end
                                        && bindings.1.iter().any(|(start, _)| *start == end)
                                })
                                && order.time <= row.effective_end())
                            .then_some(*start)
                        })
                    });
                if let Some(start) = own {
                    bindings.extend(start, order.time);
                } else {
                    if let Some(start) = current {
                        bindings.close(start, order.time);
                        state.held.retain(|_, (held_start, _)| *held_start != start);
                    }
                    // A replaced address/start row belongs only to its new session.
                    state.held.retain(|_, (start, _)| *start != order.time);
                    state
                        .binding_starts
                        .push((replay.session.clone(), order.time));
                    bindings.0.insert(
                        order.time,
                        claim.binding(
                            DaiObservationKind::RadiusSession,
                            order.time,
                            self.inactivity(None),
                        ),
                    );
                    state
                        .held
                        .insert(replay.session.clone(), (order.time, device));
                }
            }
        }
        bindings.enforce_shared();
        if !state.active.contains_key(&replay.session)
            && let Some(row) = self.radius_row(&replay, claim)
        {
            // The address/start key can hold only one session. Detach the
            // overwritten owner so its later records cannot mutate the winner.
            if let Some(old) = state.accounts.insert(order.time, row) {
                state.active.remove(&old.session);
            }
            state.active.insert(replay.session, order.time);
        }
        Ok(device)
    }

    /// Closes an account interval when another device's binding displaced it.
    pub(super) fn radius_displaced(state: &mut RadiusReplay, bindings: &Bindings, time: i64) {
        let open = bindings.open_at(time);
        state.held.retain(|_, (start, device)| {
            open == Some(*start)
                && bindings.get(*start).is_some_and(|row| {
                    row.evidence_kind == kind_number(DaiObservationKind::RadiusSession)
                        && Some(row.device) == *device
                })
        });
        let device = bindings
            .open_at(time)
            .and_then(|s| bindings.get(s))
            .map(|r| r.device);
        state.active.retain(|_, start| {
            let row = state
                .accounts
                .get_mut(start)
                .expect("active account row exists");
            if row.device.is_some() && device.is_some() && row.device != device {
                row.end = Some(time.min(row.effective_end()));
                row.end_estimated = row.end != Some(time);
                false
            } else {
                true
            }
        });
    }

    pub(super) fn finish_radius_replay(
        &self,
        state: RadiusReplay,
        bindings: &Bindings,
        site: &str,
        ip: IpAddr,
    ) -> Result<()> {
        let prefix = address_key(self.customer, site, ip);
        for (key, value) in Dai::scan(&self.dai.account_bindings, self.txn, &prefix)? {
            let row: RadiusAccountRow = crate::tables::deserialize(&value)?;
            if Dai::get_row::<RadiusSession>(self.txn, &self.dai.radius_sessions, &row.session)?
                .is_some_and(|session| {
                    session
                        .account_bindings
                        .iter()
                        .any(|k| k.as_slice() == key.as_ref())
                })
            {
                Dai::delete_row(self.txn, &self.dai.account_bindings, &key)?;
            }
        }
        let mut references: BTreeMap<Vec<u8>, AddressProducts> = BTreeMap::new();
        for (session, start) in state.binding_starts {
            if bindings.get(start).is_some_and(|row| {
                row.evidence_kind == kind_number(DaiObservationKind::RadiusSession)
            }) {
                references.entry(session).or_default().0.push(
                    crate::tables::dai::device::binding_key(self.customer, site, ip, start),
                );
            }
        }
        for (start, row) in state.accounts {
            if row.end.is_some_and(|end| end <= start)
                || row.effective_end() < self.settings.history_start(self.now)
            {
                continue;
            }
            let key = KeyWriter::default()
                .u32(self.customer)
                .str(site)
                .ip(ip)
                .i64(start)
                .finish();
            if !self
                .dai
                .touch_existing_account(self.txn, self.customer, row.account)?
            {
                continue;
            }
            Dai::put_row(self.txn, &self.dai.account_bindings, &key, &row)?;
            references
                .entry(row.session.clone())
                .or_default()
                .1
                .push(key);
        }
        for key in state.sessions.keys() {
            let Some(mut row) =
                Dai::get_row::<RadiusSession>(self.txn, &self.dai.radius_sessions, key)?
            else {
                continue;
            };
            row.bindings.retain(|key| !key.starts_with(&prefix));
            row.account_bindings.retain(|key| !key.starts_with(&prefix));
            if let Some((bindings, accounts)) = references.remove(key.as_slice()) {
                row.bindings.extend(bindings);
                row.account_bindings.extend(accounts);
            }
            Dai::put_row(self.txn, &self.dai.radius_sessions, key, &row)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)] // Rebuild intervals and their session references in one transaction.
    pub(super) fn derive_radius_devices(
        &self,
        edits: &mut DeviceEdits,
        keys: &BTreeSet<Vec<u8>>,
    ) -> Result<()> {
        // Only rows of retained generations are replaced; deleted sessions never reappear.
        let mut sessions = Sessions::new();
        let mut pending = keys.clone();
        while let Some(key) = pending.pop_first() {
            if sessions.contains_key(&key) {
                continue;
            }
            if let Some(row) =
                Dai::get_row::<RadiusSession>(self.txn, &self.dai.radius_sessions, &key)?
            {
                pending.extend(row.device_peers.iter().cloned());
                sessions.insert(key, row);
            }
        }
        for session in sessions.values() {
            for key in &session.device_accounts {
                if let Some(row) =
                    Dai::get_row::<RadiusAccountRow>(self.txn, &self.dai.device_accounts, key)?
                    && sessions.contains_key(&row.session)
                {
                    Dai::delete_row(self.txn, &self.dai.device_accounts, key)?;
                }
            }
        }
        let records = self.radius_records(&sessions);
        let mut active: BTreeMap<Vec<u8>, (i64, RadiusAccountRow)> = BTreeMap::new();
        let mut completed = Vec::new();
        // Discovery can backdate only the first product, never reuse a closed interval's key.
        let mut produced = BTreeSet::new();
        let mut stopped = BTreeSet::new();
        for replay in records {
            let time = order(&replay.record).time;
            let account = replay.record.account;
            let mac = device_mac(&replay.record.evidence.body);
            let claim = self.radius_claim(replay.choice, mac.as_deref(), time)?;
            let device = claim.map(|claim| claim.device);
            if let Some(device) = device {
                self.touch(edits, device, time, time)?;
            }
            // IP-less records cannot reopen a generation after its explicit Stop.
            if fields(&replay.record).1.is_none()
                && stopped.contains(&replay.session)
                && !active.contains_key(&replay.session)
            {
                continue;
            }
            if status(&replay.record) == DaiAcctStatus::Stop {
                stopped.insert(replay.session.clone());
            }
            let closes =
                replay.capped || status(&replay.record) == DaiAcctStatus::Stop || replay.stop_only;
            let mut interval_start = time;
            if let Some((start, mut row)) = active.remove(&replay.session) {
                if row.device == device
                    && Some(row.account) == account
                    && !closes
                    && time <= row.effective_end()
                {
                    row.last = time;
                    active.insert(replay.session.clone(), (start, row));
                    continue;
                }
                let end = row.effective_end().min(time);
                row.end = Some(end);
                row.end_estimated = end < time || replay.capped;
                completed.push((start, row));
            } else if fields(&replay.record).1.is_none() && !produced.contains(&replay.session) {
                interval_start = replay.start;
                if !replay.stop_only
                    && !replay.capped
                    && closes
                    && claim.is_some()
                    && let Some(mut row) = self.radius_row(&replay, claim)
                {
                    row.end = Some(time);
                    produced.insert(replay.session.clone());
                    completed.push((interval_start, row));
                }
            }
            if !closes
                && claim.is_some()
                && let Some(row) = self.radius_row(&replay, claim)
            {
                produced.insert(replay.session.clone());
                active.insert(replay.session.clone(), (interval_start, row));
            }
        }
        completed.extend(active.into_values());
        let mut references: BTreeMap<Vec<u8>, Vec<Vec<u8>>> = BTreeMap::new();
        for (start, row) in completed {
            if row.end.is_some_and(|end| end <= start)
                || row.effective_end() < self.settings.history_start(self.now)
            {
                continue;
            }
            let device = row.device.expect("device account rows name a device");
            let key = device_account_key(self.customer, device, start, row.account);
            if !self
                .dai
                .touch_existing_account(self.txn, self.customer, row.account)?
            {
                continue;
            }
            self.dai
                .put_radius_account(self.txn, &self.dai.device_accounts, &key, &row)?;
            references.entry(row.session.clone()).or_default().push(key);
        }
        for key in sessions.keys() {
            let Some(mut row) =
                Dai::get_row::<RadiusSession>(self.txn, &self.dai.radius_sessions, key)?
            else {
                continue;
            };
            row.device_accounts = references.remove(key.as_slice()).unwrap_or_default();
            Dai::put_row(self.txn, &self.dai.radius_sessions, key, &row)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::mac_shaped;

    #[test]
    fn mab_accepts_hex_octets_and_double_octets_with_each_separator() {
        for text in [
            "001122aAbBcC",
            "00:11:22:aa:bb:cc",
            "00-11-22-aa-bb-cc",
            "00.11.22.aa.bb.cc",
            "0011.22aa.bbcc",
            "0011:22aa:bbcc",
            "0011-22aa-bbcc",
            " 0011.22AA.BBCC ",
        ] {
            assert!(mac_shaped(text), "{text}");
        }
        for text in [
            "alice",
            "00:11:22:aa:bb",
            "001122aabbzz",
            "00:1122:aa:bb:cc",
        ] {
            assert!(!mac_shaped(text), "{text}");
        }
    }
}
