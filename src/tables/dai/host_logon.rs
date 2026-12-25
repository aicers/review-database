//! What the logons in applied host observations do beyond naming an account: the
//! sessions they start and end, the logon counts and the first use of a device.
//! What the records of domain controllers do is in `ticket`. The addresses both name
//! also count as evidence of unregistered ranges, whatever else becomes of the
//! observation; see `host_range`.
//!
//! The rules are those
//! [`Store::apply_dai_host_observations`](crate::Store::apply_dai_host_observations)
//! describes. The accounts are found by `host_account`, and when a session ends
//! is decided by `logon_session`, for each endpoint once, after all observations
//! of the application.
//!
//! # Concurrency
//!
//! For each endpoint, its row in `dai endpoints`, its identifier and the head of
//! its os table are read for update, and only then the snapshot is taken that what
//! is stored of an endpoint is read from. So an application racing the storage of
//! an os table, a denial that the endpoint is a domain controller, a processing of
//! it that changes its device or its sessions, or another application of its
//! observations conflicts with it, unless it saw what that wrote. The bindings that
//! give the remote subjects are read within the transaction, since a ticket applied
//! before can have changed them.
//!
//! No error message or log line here holds an account name, a host name or a
//! remote IP.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::IpAddr,
};

use anyhow::{Context, Result};
use review_protocol::types::{
    DaiHostLogonPhase, DaiHostLogonWay, DaiHostObservationBody, DaiHostOsFamily, DaiHostTable,
    DaiHostTableId, DaiObservationKind,
};
use uuid::Uuid;

mod taken_back;
mod ticket;

use taken_back::TakenBack;

use super::{
    Dai, Txn,
    account::{LogonKey, LogonOutcome, LogonProtocol},
    account_change::{AccountEdits, ChangeOrigin},
    address_site::{AddressSite, AddressSource, SiteRules},
    binding::Bindings,
    change_feed::is_learning,
    cursor::date_of,
    device::{Identifier, device_key},
    domain_controller::DomainTable,
    host::{ObservationId, ObservationRow},
    host_account::HostAccounts,
    host_range::{HostRangeEvidence, HostRanges, logon_address},
    logon_session::{EndpointSessions, Recount, SessionRow, session_record},
    observation::DaiCounterKind,
    resolve::site_ip_subject,
};

/// Returns the key of the logon row that counts the session `row`, by the start in
/// its key, `start`, or `None` if it was left out for want of a device.
fn session_logon_key(row: &SessionRow, start: i64) -> Result<Option<LogonKey>> {
    let protocol = LogonProtocol::of_host(row.system, row.way);
    let (Some(device), Some(protocol)) = (row.counted_on, protocol) else {
        return Ok(None);
    };
    Ok(Some(LogonKey {
        account: row.account,
        date: date_of(start)?,
        source: row.remote_subject.clone().unwrap_or_default(),
        target: format!("dev:{device}"),
        protocol: protocol.number(),
    }))
}

/// Logons over the network or uses of `sudo` to be counted.
struct Counted {
    protocol: LogonProtocol,
    /// The remote subject; empty without a remote IP.
    source: String,
    logons: u64,
    first: i64,
    last: i64,
}

/// One application of a customer's host observations to accounts, sessions and
/// counts, with what it has read for that.
pub(super) struct HostLogons<'a> {
    dai: &'a Dai<'a>,
    txn: &'a Txn<'a>,
    customer: u32,
    now: i64,
    accounts: HostAccounts<'a>,
    /// The current device of each endpoint, if it has one.
    devices: HashMap<Uuid, Option<Uuid>>,
    /// The times of the starts and ends of sessions of each endpoint.
    times: HashMap<Uuid, Vec<i64>>,
    sessions: BTreeMap<Uuid, EndpointSessions<'a>>,
    site_rules: Option<SiteRules>,
    ranges: HostRanges<'a>,
    taken_back: TakenBack,
    /// When the latest record of the domain controller log of each endpoint was last
    /// seen, and whether any was used unchecked.
    dc_logs: BTreeMap<Uuid, (i64, bool)>,
    /// The SID of the domain that the usable group table of each domain controller
    /// looked up gives, if it has one.
    dc_domains: HashMap<Uuid, Option<String>>,
    /// The fresh group tables of the domain controllers, once they were needed: finding
    /// them reads all endpoints.
    dc_tables: Option<Vec<DomainTable>>,
    /// The changes of the privilege of accounts.
    edits: AccountEdits,
}

impl<'a> HostLogons<'a> {
    /// Reads within `txn` what applying `observations` at `now` needs first.
    ///
    /// Returns `None` if the customer has no settings, as [`HostAccounts::new`]
    /// does.
    pub(super) fn new(
        dai: &'a Dai<'a>,
        txn: &'a Txn<'a>,
        customer: u32,
        observations: &[(ObservationId, ObservationRow)],
        now: i64,
    ) -> Result<Option<Self>> {
        let mut endpoints = BTreeSet::new();
        let mut times: HashMap<Uuid, Vec<i64>> = HashMap::new();
        for (id, row) in observations {
            endpoints.insert(id.endpoint);
            let record = session_record(&row.body, DaiHostLogonPhase::Start)
                .or_else(|| session_record(&row.body, DaiHostLogonPhase::End));
            if let Some((_, time)) = record {
                times.entry(id.endpoint).or_default().push(time);
            }
        }
        // All of these before the snapshot of the accounts.
        let mut held = HashMap::new();
        for &endpoint in &endpoints {
            dai.endpoint_in(txn, customer, endpoint)?;
            let table = DaiHostTable::Os;
            dai.host_table_head_in(txn, customer, DaiHostTableId { endpoint, table })?;
            let row = dai.identifier_in(txn, customer, &Identifier::endpoint(endpoint))?;
            held.insert(endpoint, row.and_then(|row| row.device));
        }
        let Some(accounts) = HostAccounts::new(dai, txn, customer, now)? else {
            return Ok(None);
        };
        let mut devices = HashMap::with_capacity(held.len());
        for (endpoint, device) in held {
            let device = match device {
                // A deletion of the customer in progress deletes the devices
                // first.
                Some(device) if accounts.exists(&dai.devices, &device_key(customer, device))? => {
                    Some(device)
                }
                _ => None,
            };
            devices.insert(endpoint, device);
        }
        Ok(Some(Self {
            dai,
            txn,
            customer,
            now,
            accounts,
            devices,
            times,
            sessions: BTreeMap::new(),
            site_rules: None,
            ranges: HostRanges::new(dai, txn, customer, now)?,
            taken_back: TakenBack::default(),
            dc_logs: BTreeMap::new(),
            dc_domains: HashMap::new(),
            dc_tables: None,
            edits: AccountEdits::new(customer, now, ChangeOrigin::Observation),
        }))
    }

    /// Applies the observation `id`, stored as `row`, and returns whether that is
    /// done. If not, it is the end of a session, whose state
    /// [`finish`](Self::finish) decides, or a record of a domain controller log that
    /// waits now.
    pub(super) fn apply(&mut self, id: &ObservationId, row: &ObservationRow) -> Result<bool> {
        let endpoint = id.endpoint;
        if id.kind == DaiObservationKind::DcLog {
            return self.apply_dc_record(id, row);
        }
        if let Some(ip) = logon_address(&row.body) {
            self.count_address(endpoint, HostRangeEvidence::Logon, ip, row)?;
        }
        let account = self.accounts.apply(endpoint, row)?;
        if let Some(record) = session_record(&row.body, DaiHostLogonPhase::End) {
            self.sessions(endpoint)?
                .add_end(id.clone(), row.clone(), record);
            return Ok(false);
        }
        match &row.body {
            DaiHostObservationBody::Logon {
                os: DaiHostOsFamily::Windows,
                way: DaiHostLogonWay::Network,
                remote_ip,
                ..
            } => {
                if let Some(account) = account {
                    let (first, last) = (row.first_seen, row.last_seen);
                    let source = self.remote_subject(endpoint, *remote_ip, first, last)?;
                    let counted = Counted {
                        protocol: LogonProtocol::WindowsNetwork,
                        source: source.unwrap_or_default(),
                        logons: u64::from(row.count),
                        first,
                        last,
                    };
                    self.count(endpoint, account, counted)?;
                }
            }
            DaiHostObservationBody::Logon { .. } => {
                if let Some(account) = account {
                    self.start_session(endpoint, &row.body, account)?;
                }
            }
            DaiHostObservationBody::Sudo {
                account: reported, ..
            } => {
                let account = self.accounts.find_linux(endpoint, reported)?;
                if let Some(account) = account
                    && self
                        .dai
                        .touch_existing_account(self.txn, self.customer, account)?
                {
                    let counted = Counted {
                        protocol: LogonProtocol::Sudo,
                        source: String::new(),
                        logons: u64::from(row.count),
                        first: row.first_seen,
                        last: row.last_seen,
                    };
                    self.count(endpoint, account, counted)?;
                }
            }
            // Applied above.
            DaiHostObservationBody::DcKerberos { .. }
            | DaiHostObservationBody::DcGroupMember { .. } => {}
        }
        Ok(true)
    }

    /// Decides the ends of the sessions of every endpoint with a start or an end
    /// among the observations, and writes them with the states of the `end`s. Then
    /// it settles what sessions did that are none any longer.
    pub(super) fn finish(self) -> Result<()> {
        self.ranges.finish()?;
        for (endpoint, sessions) in self.sessions {
            sessions.finish()?;
            self.dai.touch_endpoint(self.txn, self.customer, endpoint)?;
        }
        for (endpoint, (seen, unchecked)) in self.dc_logs {
            self.dai
                .see_dc_log(self.txn, self.customer, endpoint, seen, unchecked)?;
        }
        self.edits.finish(self.dai, self.txn)?;
        let settings = self.accounts.settings();
        self.taken_back
            .settle(self.dai, self.txn, self.customer, settings, self.now)
    }

    /// Returns the sessions of `endpoint`, read the first time.
    fn sessions(&mut self, endpoint: Uuid) -> Result<&mut EndpointSessions<'a>> {
        if !self.sessions.contains_key(&endpoint) {
            let read = EndpointSessions::around(
                self.dai,
                self.txn,
                (self.customer, endpoint),
                self.times.remove(&endpoint).unwrap_or_default(),
                self.accounts.last_boot(endpoint)?,
                self.now,
            )?;
            self.sessions.insert(endpoint, read);
        }
        self.sessions
            .get_mut(&endpoint)
            .context("the sessions of an endpoint were not read")
    }

    /// Takes the start of a session that `body` tells, of `account` on `endpoint`,
    /// unless it is none or is stored already: makes the session and counts it, or
    /// has the start join the session of the same logon.
    fn start_session(
        &mut self,
        endpoint: Uuid,
        body: &DaiHostObservationBody,
        account: Uuid,
    ) -> Result<()> {
        let DaiHostObservationBody::Logon {
            os,
            way,
            linked_session,
            remote_ip,
            ..
        } = body
        else {
            return Ok(());
        };
        let Some((number, start)) = session_record(body, DaiHostLogonPhase::Start) else {
            return Ok(());
        };
        if LogonProtocol::of_host(*os, *way).is_none()
            || self.sessions(endpoint)?.has_start(number, start)
        {
            return Ok(());
        }
        let row = SessionRow {
            account,
            system: *os,
            way: *way,
            number,
            linked: *linked_session,
            second: None,
            remote_ip: *remote_ip,
            remote_subject: self.remote_subject(endpoint, *remote_ip, start, start)?,
            counted_on: self.device(endpoint),
            end: None,
        };
        let recount = self.sessions(endpoint)?.add_start(start, row)?;
        self.recount(&recount)
    }

    /// Counts the sessions that `recount` adds and records the use of the device
    /// they are counted on, and takes back those it removes. What else those did is
    /// settled by [`finish`](Self::finish), when the sessions that are left are
    /// written.
    ///
    /// A start that arrives late can change which starts are one logon, and so
    /// which are counted. There are never fewer sessions after it. Those left out
    /// for want of a device are counted per date of application and not by start, so
    /// only as many are added there as there are more.
    fn recount(&mut self, recount: &Recount) -> Result<()> {
        let (dai, txn, customer) = (self.dai, self.txn, self.customer);
        for (start, row) in &recount.removed {
            if let Some(key) = session_logon_key(row, *start)? {
                dai.touch_existing_account(txn, customer, row.account)?;
                dai.take_back_logon(txn, customer, &key)?;
                if let Some(device) = row.counted_on {
                    self.taken_back.add(key, device, *start);
                }
            }
        }
        let mut left_out: u64 = 0;
        for (start, row) in &recount.added {
            // Written by now, as for any count.
            dai.touch_existing_account(txn, customer, row.account)?;
            match session_logon_key(row, *start)? {
                Some(key) => {
                    let one = Some((LogonOutcome::Success, 1));
                    dai.put_logon(txn, customer, &key, one, *start, *start)?;
                }
                None => left_out += 1,
            }
            // The device can have been merged since, if the session takes the place
            // of another.
            if let Some(counted_on) = row.counted_on
                && !dai.is_local_account(txn, customer, row.account)?
                && let Some(device) = dai.resolve_device(txn, customer, counted_on)?
            {
                self.use_device(row.account, device, *start)?;
            }
        }
        for (_, row) in &recount.removed {
            if row.counted_on.is_none() {
                left_out = left_out.saturating_sub(1);
            }
        }
        if left_out == 0 {
            return Ok(());
        }
        let kind = DaiCounterKind::LogonsWithoutDevice;
        dai.add_counter(txn, customer, kind, self.now, left_out)
    }

    fn device(&self, endpoint: Uuid) -> Option<Uuid> {
        self.devices.get(&endpoint).copied().flatten()
    }

    /// Counts the logons `counted` of `account` to `endpoint` on the UTC date of
    /// the first: on its device, or, if it has none, among those left out.
    ///
    /// The row of the account is written by now, so that its expiry or a merge
    /// of it conflicts.
    fn count(&self, endpoint: Uuid, account: Uuid, counted: Counted) -> Result<()> {
        if counted.logons == 0 {
            return Ok(());
        }
        let Some(device) = self.device(endpoint) else {
            return self.dai.add_counter(
                self.txn,
                self.customer,
                DaiCounterKind::LogonsWithoutDevice,
                self.now,
                counted.logons,
            );
        };
        let key = LogonKey {
            account,
            date: date_of(counted.first)?,
            source: counted.source,
            target: format!("dev:{device}"),
            protocol: counted.protocol.number(),
        };
        self.dai.put_logon(
            self.txn,
            self.customer,
            &key,
            Some((LogonOutcome::Success, counted.logons)),
            counted.first,
            counted.last,
        )
    }

    /// Records that `account` used `device` at `time`, with the change that is if
    /// it had not before, unless the customer or the account is in its learning
    /// period then.
    fn use_device(&self, account: Uuid, device: Uuid, time: i64) -> Result<()> {
        let (dai, txn, customer) = (self.dai, self.txn, self.customer);
        let change =
            dai.use_account_device(txn, customer, (account, device), (time, time), time)?;
        if is_learning(self.accounts.settings(), time) {
            return Ok(());
        }
        dai.append_changes(txn, customer, self.now, time, change.into_iter().collect())
    }

    /// Returns the subject of `ip`, which `endpoint` names as the source of a
    /// logon seen from `first` to `last`, or `None` without an address: the
    /// device of the binding that covers the logon at the site of the address,
    /// else the IP subject id there, which carries the site only while device
    /// identification is on. An address whose site is unknown is recorded.
    fn remote_subject(
        &mut self,
        endpoint: Uuid,
        ip: Option<IpAddr>,
        first: i64,
        last: i64,
    ) -> Result<Option<String>> {
        let Some(ip) = ip else {
            return Ok(None);
        };
        let Some(site) = self.record_site(endpoint, ip)? else {
            return Ok(Some(format!("ip:{ip}")));
        };
        let bindings = self
            .dai
            .address_bindings(self.txn, self.customer, &site, ip)?;
        let bindings = Bindings(bindings.into_iter().collect(), Vec::new());
        let device = bindings
            .covering(first, last)
            .and_then(|start| bindings.get(start))
            .map(|binding| binding.device);
        Ok(Some(self.subject(device, &site, ip)))
    }

    /// Counts `ip`, which the observation `row` of `endpoint` names as `evidence`, if
    /// it is evidence of an unregistered range.
    fn count_address(
        &mut self,
        endpoint: Uuid,
        evidence: HostRangeEvidence,
        ip: IpAddr,
        row: &ObservationRow,
    ) -> Result<()> {
        let rules = self
            .dai
            .site_rules_once(self.txn, self.customer, &mut self.site_rules)?;
        self.ranges
            .count_observed(rules, endpoint, evidence, ip, row)
    }

    /// Returns the site of `ip`, which a record of `endpoint` names, or `None` if it
    /// is not internal or its site is unknown, which is recorded.
    fn record_site(&mut self, endpoint: Uuid, ip: IpAddr) -> Result<Option<String>> {
        let (dai, txn, customer) = (self.dai, self.txn, self.customer);
        let rules = dai.site_rules_once(txn, customer, &mut self.site_rules)?;
        match rules.record_site(endpoint, ip) {
            AddressSite::Site(site) => Ok(Some(site)),
            AddressSite::Unknown => {
                let source = AddressSource::ServerRecord;
                dai.record_unknown_site(txn, rules, source, ip, self.now)?;
                Ok(None)
            }
            AddressSite::NotInternal => Ok(None),
        }
    }

    /// Returns the subject of `ip`, an internal address at `site` that `device` was
    /// bound at, if any was.
    fn subject(&self, device: Option<Uuid>, site: &str, ip: IpAddr) -> String {
        if let Some(device) = device {
            return format!("dev:{device}");
        }
        let is_multi_site = self
            .site_rules
            .as_ref()
            .is_some_and(SiteRules::is_multi_site);
        let scoped = is_multi_site && self.accounts.settings().device_account_identification;
        site_ip_subject(scoped, site, ip)
    }
}
