//! The accounts of device identification (DAI): their canonical names, the
//! rows of the account tables, and the reads and writes that slot
//! application, the operator operations, retention and a customer's deletion
//! make of them.
//!
//! Five column families hold them:
//!
//! - `dai accounts`: each account, keyed by (customer, account id);
//! - `dai account names`: the account of each canonical name, keyed by
//!   (customer, canonical name);
//! - `dai account bare names`: the non-machine accounts whose name part is a
//!   NAME, keyed by (customer, NAME);
//! - `dai account evidence`: the authenticated logons of non-machine
//!   accounts at each address, keyed by (customer, site, IP, time, account
//!   id);
//! - `dai logons`: the logon counts of each account, keyed by (customer,
//!   account id, date, source subject, target subject, protocol).
//!
//! Every key starts with the customer id, so a prefix read by customer id
//! returns exactly that customer's rows; a `dai logons` key then holds the
//! account id, so a read by (customer, account id) returns exactly that
//! account's logons.
//!
//! An account row is written whenever a logon or an account evidence row of
//! it is added, or an evidence row naming one of its logon rows is written
//! again, so retention deleting the account, or a `NetBIOS` realm mapping
//! merging it, conflicts with that write. The `NetBIOS` realm table, the
//! renaming and merging of accounts it causes and the account aliases a
//! merge leaves are in `netbios`; the devices each account used are in
//! `account_device`.

use std::{
    collections::{BTreeSet, HashSet},
    net::IpAddr,
};

use anyhow::Result;
use review_protocol::types::{DaiAccountSource, DaiObservationBody};
use rocksdb::IteratorMode;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Dai, DaiRead, KeyReader, KeyWriter, ROWS_PER_TRANSACTION, Txn,
    cursor::{DAY, date_of},
    customer_key,
    device::{Identifier, IdentifierKind, new_device_id},
    observation::{DaiCounterKind, server_counter_key},
};
use crate::Map;

/// The number of accounts one responding server may create per UTC day.
pub(super) const ACCOUNT_CAP: u64 = 200;
/// The time after a customer's first enable time during which no account
/// cap applies: 7 days, in nanoseconds.
pub(super) const ACCOUNT_CAP_GRACE: i64 = 7 * DAY;
/// The number of distinct forms an account keeps.
pub(super) const MAX_FORMS: usize = 16;
/// The age after which a logon (by date), an account evidence row (by time)
/// and an account no row refers to (by last seen) are deleted: 180 days.
const ACCOUNT_DAYS: i32 = 180;
/// The prefix of a RADIUS user name naming a host, compared ignoring ASCII
/// case.
const HOST_PREFIX: &str = "host/";

// ---- Canonical names ----

/// Where an account text comes from, which decides its canonical name when
/// the text names no domain or realm itself.
#[derive(Clone, Copy, Debug)]
pub(super) enum TextSource<'a> {
    /// The `cname` of an O4, with its realm.
    Kerberos { realm: &'a str },
    /// The `user` of an O5, with its domain.
    Ntlm { domain: &'a str },
    /// The `account` of an O6.
    AccountString,
    /// The user name of an O27.
    Radius,
}

/// A canonical account name: `NAME@REALM`, `DOMAIN\NAME` or `NAME`, with
/// only ASCII letters uppercased.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct CanonicalName {
    /// The canonical name.
    pub(super) name: String,
    /// Its name part, NAME.
    pub(super) bare: String,
    /// Whether it is of the form `NAME@REALM`.
    pub(super) realm_form: bool,
    /// The text as received, trimmed: a form of the account. The source's
    /// own domain or realm, which rule 6 applies to the canonical name, is
    /// not added to it.
    pub(super) form: String,
}

impl CanonicalName {
    /// Returns whether it names a machine account: its name part ends in
    /// `$`.
    pub(super) fn is_machine(&self) -> bool {
        self.bare.ends_with('$')
    }

    /// Returns whether it is a bare `NAME`.
    pub(super) fn is_bare(&self) -> bool {
        self.name == self.bare
    }

    /// Returns whether observation-derived linking applies: a machine
    /// account of the form `NAME$@REALM`.
    pub(super) fn is_linkable(&self) -> bool {
        self.realm_form && self.is_machine()
    }

    /// Returns the DOMAIN and the NAME, each trimmed, of a `DOMAIN\NAME`.
    pub(super) fn domain_parts(&self) -> Option<(String, String)> {
        if self.realm_form || self.is_bare() {
            return None;
        }
        let (domain, _) = self.name.split_once('\\')?;
        Some((domain.trim().to_string(), self.bare.trim().to_string()))
    }

    /// Returns the REALM and the NAME, each trimmed, of a `NAME@REALM`.
    pub(super) fn realm_parts(&self) -> Option<(String, String)> {
        if !self.realm_form {
            return None;
        }
        let (_, realm) = self.name.rsplit_once('@')?;
        Some((realm.trim().to_string(), self.bare.trim().to_string()))
    }

    /// Returns the name `NAME@realm` of the same name part and form, for a
    /// `DOMAIN\NAME` whose DOMAIN an operator mapped to `realm`.
    pub(super) fn in_realm(self, realm: &str) -> Self {
        Self {
            name: format!("{}@{realm}", self.bare),
            realm_form: true,
            ..self
        }
    }

    fn bare(name: &str, form: &str) -> Option<Self> {
        if name.is_empty() {
            return None;
        }
        let name = name.to_ascii_uppercase();
        Some(Self {
            bare: name.clone(),
            name,
            realm_form: false,
            form: form.to_string(),
        })
    }

    fn with_realm(name: &str, realm: &str, form: &str) -> Option<Self> {
        if name.is_empty() {
            return None;
        }
        if realm.is_empty() {
            return Self::bare(name, form);
        }
        let bare = name.to_ascii_uppercase();
        Some(Self {
            name: format!("{bare}@{}", realm.to_ascii_uppercase()),
            bare,
            realm_form: true,
            form: form.to_string(),
        })
    }

    fn with_domain(domain: &str, name: &str, form: &str) -> Option<Self> {
        if name.is_empty() {
            return None;
        }
        if domain.is_empty() {
            return Self::bare(name, form);
        }
        let bare = name.to_ascii_uppercase();
        Some(Self {
            name: format!("{}\\{bare}", domain.to_ascii_uppercase()),
            bare,
            realm_form: false,
            form: form.to_string(),
        })
    }
}

/// Returns the canonical name of the account text `text` of `source`, or
/// `None` if it has none.
///
/// The text is trimmed, and the rules apply in this order:
///
/// 1. empty, or an empty NAME after splitting: no canonical name;
/// 2. containing `=` (an LDAP DN): the whole text is `NAME`;
/// 3. a RADIUS user name `host/<host>` (prefix ignoring case):
///    `<FIRST LABEL>$@<REST>`, REST the text after the first dot, or
///    `<HOST>$` with no dot;
/// 4. containing `\`: the part before the first `\` is DOMAIN, giving
///    `DOMAIN\NAME`, or `NAME` if DOMAIN is empty;
/// 5. containing `@`: the part after the last `@` is REALM, giving
///    `NAME@REALM`, or `NAME` if REALM is empty;
/// 6. otherwise the source's own domain: `NAME@realm` for O4, `domain\NAME`
///    for O5 (each `NAME` if empty), `NAME` for O6 and O27.
pub(super) fn canonical_name(text: &str, source: TextSource<'_>) -> Option<CanonicalName> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    if text.contains('=') {
        return CanonicalName::bare(text, text);
    }
    if matches!(source, TextSource::Radius)
        && let Some(host) = text
            .get(..HOST_PREFIX.len())
            .filter(|prefix| prefix.eq_ignore_ascii_case(HOST_PREFIX))
            .and_then(|_| text.get(HOST_PREFIX.len()..))
    {
        let (first, rest) = host.split_once('.').unwrap_or((host, ""));
        if first.is_empty() {
            return None;
        }
        return CanonicalName::with_realm(&format!("{first}$"), rest, text);
    }
    if let Some((domain, name)) = text.split_once('\\') {
        return CanonicalName::with_domain(domain, name, text);
    }
    if let Some((name, realm)) = text.rsplit_once('@') {
        return CanonicalName::with_realm(name, realm, text);
    }
    match source {
        TextSource::Kerberos { realm } => CanonicalName::with_realm(text, realm, text),
        TextSource::Ntlm { domain } => CanonicalName::with_domain(domain, text, text),
        TextSource::AccountString | TextSource::Radius => CanonicalName::bare(text, text),
    }
}

/// Returns the canonical name of the account `body` names, if it is an O4
/// (its `cname` components joined with `/`), an O5 (its `user`), an O6 (its
/// `account`) or an O27 (its `user`) with one.
///
/// This is the name without any operator mapping, which `NetBIOS` learning
/// reads; slot application maps a `DOMAIN\NAME` of a mapped DOMAIN to the
/// realm form as its last step before finding or creating the account.
pub(super) fn body_canonical_name(body: &DaiObservationBody) -> Option<CanonicalName> {
    match body {
        DaiObservationBody::Kerberos { realm, cname, .. } => {
            canonical_name(&cname.join("/"), TextSource::Kerberos { realm })
        }
        DaiObservationBody::Ntlm { user, domain, .. } => {
            canonical_name(user, TextSource::Ntlm { domain })
        }
        DaiObservationBody::AccountString { account, .. } => {
            canonical_name(account, TextSource::AccountString)
        }
        DaiObservationBody::RadiusSession { user, .. } => canonical_name(user, TextSource::Radius),
        _ => None,
    }
}

// ---- Rows ----

/// The kind of an account.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) enum AccountKind {
    /// A user account.
    User,
    /// An operator-classified service account.
    Service,
    /// A machine account: its name part ends in `$`.
    Machine,
}

/// What decided the kind of an account.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) enum KindSource {
    /// The account's name: a trailing `$` makes it a machine account.
    Name,
    /// An operator selected the kind.
    Operator,
}

/// A `dai accounts` row.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct AccountRow {
    /// The canonical name.
    pub(super) name: String,
    /// The name part of the canonical name, NAME.
    pub(super) name_part: String,
    /// Whether the canonical name is of the form `NAME@REALM`.
    pub(super) realm_form: bool,
    /// The distinct texts the account was seen as, the first
    /// [`MAX_FORMS`].
    pub(super) forms: Vec<String>,
    pub(super) kind: AccountKind,
    pub(super) kind_source: KindSource,
    pub(super) privileged: bool,
    /// The device holding a machine account identifier equal to the
    /// canonical name.
    pub(super) machine_device: Option<Uuid>,
    pub(super) first_seen: i64,
    pub(super) last_seen: i64,
    pub(super) revision: u64,
}

impl AccountRow {
    /// Adds `form` if it is new and there is room, and widens the first and
    /// last seen times by `[first, last]`.
    fn widen(&mut self, form: &str, first: i64, last: i64) {
        if self.forms.len() < MAX_FORMS && !self.forms.iter().any(|held| held == form) {
            self.forms.push(form.to_string());
        }
        self.first_seen = self.first_seen.min(first);
        self.last_seen = self.last_seen.max(last);
    }
}

/// The protocol of a logon, with the byte its keys hold.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LogonProtocol {
    Kerberos,
    Ntlm,
    Rdp,
    Ldap,
    Http,
    Ftp,
}

impl LogonProtocol {
    /// Returns the byte the keys hold for the protocol.
    pub(super) fn number(self) -> u8 {
        match self {
            Self::Kerberos => 0,
            Self::Ntlm => 1,
            Self::Rdp => 2,
            Self::Ldap => 3,
            Self::Http => 4,
            Self::Ftp => 5,
        }
    }

    /// Returns the protocol of an O6 of `source`.
    pub(super) fn of(source: DaiAccountSource) -> Self {
        match source {
            DaiAccountSource::Rdp => Self::Rdp,
            DaiAccountSource::Ldap => Self::Ldap,
            DaiAccountSource::Http => Self::Http,
            DaiAccountSource::Ftp => Self::Ftp,
        }
    }
}

/// The outcome of a logon.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LogonOutcome {
    Success,
    Failure,
    Unknown,
}

/// A `dai logons` row: the outcome counts and the first and last seen times
/// of the observations counted.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct LogonRow {
    pub(super) success: u64,
    pub(super) failure: u64,
    pub(super) unknown: u64,
    pub(super) first_seen: i64,
    pub(super) last_seen: i64,
}

/// The evidence source of a `dai account evidence` row, its value.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) enum AccountEvidenceSource {
    Kerberos,
    Ntlm,
}

/// The components of a `dai logons` key after the customer id.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct LogonKey {
    pub(super) account: Uuid,
    /// The UTC date of the observation's first seen time.
    pub(super) date: i32,
    pub(super) source: String,
    pub(super) target: String,
    pub(super) protocol: u8,
}

// ---- Keys ----

pub(super) fn account_key(customer: u32, account: Uuid) -> Vec<u8> {
    KeyWriter::default().u32(customer).uuid(account).finish()
}

pub(super) fn decode_account_key(key: &[u8]) -> Result<(u32, Uuid)> {
    let mut reader = KeyReader::new(key);
    let customer = reader.u32()?;
    let account = reader.uuid()?;
    reader.finish()?;
    Ok((customer, account))
}

/// Returns the key of a `dai account names` or `dai account bare names`
/// row.
pub(super) fn name_key(customer: u32, name: &str) -> Vec<u8> {
    KeyWriter::default().u32(customer).str(name).finish()
}

pub(super) fn account_evidence_key(
    customer: u32,
    site: &str,
    ip: IpAddr,
    time: i64,
    account: Uuid,
) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .str(site)
        .ip(ip)
        .i64(time)
        .uuid(account)
        .finish()
}

/// Decodes the key of a `dai account evidence` row into its customer, site,
/// IP, time and account.
pub(super) fn decode_account_evidence_key(key: &[u8]) -> Result<(u32, String, IpAddr, i64, Uuid)> {
    let mut reader = KeyReader::new(key);
    let customer = reader.u32()?;
    let site = reader.str()?;
    let ip = reader.ip()?;
    let time = reader.i64()?;
    let account = reader.uuid()?;
    reader.finish()?;
    Ok((customer, site, ip, time, account))
}

pub(super) fn logon_key(customer: u32, key: &LogonKey) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .uuid(key.account)
        .date(key.date)
        .str(&key.source)
        .str(&key.target)
        .byte(key.protocol)
        .finish()
}

pub(super) fn decode_logon_key(key: &[u8]) -> Result<(u32, LogonKey)> {
    let mut reader = KeyReader::new(key);
    let customer = reader.u32()?;
    let account = reader.uuid()?;
    let date = reader.date()?;
    let source = reader.str()?;
    let target = reader.str()?;
    let protocol = reader.byte()?;
    reader.finish()?;
    Ok((
        customer,
        LogonKey {
            account,
            date,
            source,
            target,
            protocol,
        },
    ))
}

impl Dai<'_> {
    // ---- Reads and writes of slot application ----

    /// Returns the id of the account whose canonical name is `name`, read
    /// for update within `txn`.
    pub(super) fn account_named(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        name: &str,
    ) -> Result<Option<Uuid>> {
        Self::get_row(txn, &self.account_names, &name_key(customer, name))
    }

    /// Returns the ids of the non-machine accounts whose name part is
    /// `bare`, read for update within `txn`.
    pub(super) fn accounts_with_bare_name(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        bare: &str,
    ) -> Result<Vec<Uuid>> {
        Ok(
            Self::get_row(txn, &self.account_bare_names, &name_key(customer, bare))?
                .unwrap_or_default(),
        )
    }

    /// Creates, within `txn`, an account of the canonical name `canonical`
    /// seen from `first` to `last`, with its name index entries, and returns
    /// its id. The caller has found no account of the name.
    pub(super) fn create_account(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        canonical: &CanonicalName,
        first: i64,
        last: i64,
    ) -> Result<Uuid> {
        let account = loop {
            let account = new_device_id();
            if Self::get_row::<AccountRow>(txn, &self.accounts, &account_key(customer, account))?
                .is_none()
            {
                break account;
            }
        };
        let machine = canonical.is_machine();
        let machine_device = if canonical.is_linkable() {
            self.machine_account_holder(txn, customer, &canonical.name)?
        } else {
            None
        };
        let row = AccountRow {
            name: canonical.name.clone(),
            name_part: canonical.bare.clone(),
            realm_form: canonical.realm_form,
            forms: vec![canonical.form.clone()],
            kind: if machine {
                AccountKind::Machine
            } else {
                AccountKind::User
            },
            kind_source: KindSource::Name,
            privileged: false,
            machine_device,
            first_seen: first,
            last_seen: last,
            revision: 0,
        };
        Self::put_row(txn, &self.accounts, &account_key(customer, account), &row)?;
        Self::put_row(
            txn,
            &self.account_names,
            &name_key(customer, &canonical.name),
            &account,
        )?;
        if !machine {
            let key = name_key(customer, &canonical.bare);
            let mut ids: Vec<Uuid> =
                Self::get_row(txn, &self.account_bare_names, &key)?.unwrap_or_default();
            ids.push(account);
            Self::put_row(txn, &self.account_bare_names, &key, &ids)?;
        }
        Ok(account)
    }

    /// Adds the form `form` to the account `account` and widens its first
    /// and last seen times by `[first, last]`, within `txn`. The row is
    /// written even when unchanged, so retention deleting the account
    /// conflicts with the logon the caller adds.
    pub(super) fn widen_account(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        account: Uuid,
        form: &str,
        first: i64,
        last: i64,
    ) -> Result<()> {
        let key = account_key(customer, account);
        let Some(mut row) = Self::get_row::<AccountRow>(txn, &self.accounts, &key)? else {
            anyhow::bail!("a DAI account name index entry of customer {customer} has no account");
        };
        row.widen(form, first, last);
        Self::put_row(txn, &self.accounts, &key, &row)
    }

    /// Writes the account row, failing if the referenced account is absent.
    pub(super) fn touch_account(&self, txn: &Txn<'_>, customer: u32, account: Uuid) -> Result<()> {
        anyhow::ensure!(
            self.touch_existing_account(txn, customer, account)?,
            "a DAI account reference of customer {customer} has no account"
        );
        Ok(())
    }

    /// Writes an existing account row to conflict with retention and merges.
    /// Returns false when retention has already removed the account.
    pub(super) fn touch_existing_account(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        account: Uuid,
    ) -> Result<bool> {
        let key = account_key(customer, account);
        let Some(row) = Self::get_row::<AccountRow>(txn, &self.accounts, &key)? else {
            return Ok(false);
        };
        Self::put_row(txn, &self.accounts, &key, &row)?;
        Ok(true)
    }

    /// Adds, within `txn`, one logon of `outcome` seen from `first` to
    /// `last` to the logon row of `key`, creating it if need be; with no
    /// outcome, only widens the times of the row if there is one.
    pub(super) fn put_logon(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        key: &LogonKey,
        outcome: Option<LogonOutcome>,
        first: i64,
        last: i64,
    ) -> Result<()> {
        let key = logon_key(customer, key);
        let stored: Option<LogonRow> = Self::get_row(txn, &self.logons, &key)?;
        let mut row = match (stored, outcome) {
            (Some(stored), _) => LogonRow {
                first_seen: stored.first_seen.min(first),
                last_seen: stored.last_seen.max(last),
                ..stored
            },
            (None, Some(_)) => LogonRow {
                first_seen: first,
                last_seen: last,
                ..LogonRow::default()
            },
            (None, None) => return Ok(()),
        };
        match outcome {
            Some(LogonOutcome::Success) => row.success = row.success.saturating_add(1),
            Some(LogonOutcome::Failure) => row.failure = row.failure.saturating_add(1),
            Some(LogonOutcome::Unknown) => row.unknown = row.unknown.saturating_add(1),
            None => {}
        }
        Self::put_row(txn, &self.logons, &key, &row)
    }

    /// Writes, within `txn`, the account evidence row of `account` at
    /// (`site`, `ip`) and `time`.
    pub(super) fn put_account_evidence(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        address: (&str, IpAddr),
        time: i64,
        account: Uuid,
        source: AccountEvidenceSource,
    ) -> Result<()> {
        let (site, ip) = address;
        Self::put_row(
            txn,
            &self.account_evidence,
            &account_evidence_key(customer, site, ip, time, account),
            &source,
        )
    }

    /// Takes, within `txn`, one account creation of the responding server
    /// `server` on `date` under the per-server daily cap, and returns
    /// whether the creation may happen; a refused one adds 1 to the
    /// server's refused-creation count of the date.
    pub(super) fn take_account_creation(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        server: IpAddr,
        date: i32,
    ) -> Result<bool> {
        let key = server_counter_key(customer, DaiCounterKind::AccountsCreated, date, server);
        let created: u64 = Self::get_row(txn, &self.counters, &key)?.unwrap_or_default();
        if created >= ACCOUNT_CAP {
            let refused =
                server_counter_key(customer, DaiCounterKind::AccountCapExceeded, date, server);
            let count: u64 = Self::get_row(txn, &self.counters, &refused)?.unwrap_or_default();
            Self::put_row(txn, &self.counters, &refused, &count.saturating_add(1))?;
            return Ok(false);
        }
        Self::put_row(txn, &self.counters, &key, &created.saturating_add(1))?;
        Ok(true)
    }

    // ---- Machine account devices ----

    /// Returns the device holding the machine account identifier `value`,
    /// as `txn` sees it.
    pub(super) fn machine_account_holder(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        value: &str,
    ) -> Result<Option<Uuid>> {
        let id = Identifier {
            kind: IdentifierKind::MachineAccount,
            value: value.to_string(),
        };
        Ok(self
            .identifier_in(txn, customer, &id)?
            .and_then(|row| row.device))
    }

    /// Sets, within `txn`, the machine account device of the account whose
    /// canonical name is the machine account identifier `value` to `device`,
    /// if there is such an account, regardless of its kind or name form.
    pub(super) fn set_machine_account_device(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        value: &str,
        device: Uuid,
    ) -> Result<()> {
        let Some(account) = self.account_named(txn, customer, value)? else {
            return Ok(());
        };
        let key = account_key(customer, account);
        let Some(mut row) = Self::get_row::<AccountRow>(txn, &self.accounts, &key)? else {
            return Ok(());
        };
        if row.machine_device != Some(device) {
            row.machine_device = Some(device);
            Self::put_row(txn, &self.accounts, &key, &row)?;
        }
        Ok(())
    }

    // ---- Retention ----

    /// Applies the retention rules of the account tables at the time `now`:
    /// deletes the logons whose date is more than 180 days before the date
    /// of `now`, the account evidence whose time is more than 180 days
    /// before `now`, each alias changed more than 180 days before `now`
    /// whose account was last seen more than 180 days before `now`, each
    /// device an account last used more than 180 days before `now`, and then
    /// each account last seen more than 180 days before `now` that no
    /// logon, account evidence row, alias or used device refers to, with its
    /// name index entries. The per-day creation tallies go with the counters.
    pub(super) fn apply_account_retention(&self, now: i64) -> Result<()> {
        let oldest_date = i64::from(date_of(now)?) - i64::from(ACCOUNT_DAYS);
        let long_ago = now.saturating_sub(i64::from(ACCOUNT_DAYS) * DAY);
        self.delete_where(&self.logons, |key, _| {
            Ok(i64::from(decode_logon_key(key)?.1.date) < oldest_date)
        })?;
        self.delete_where(&self.account_evidence, |key, _| {
            Ok(decode_account_evidence_key(key)?.3 < long_ago)
        })?;
        self.expire_account_aliases(long_ago)?;
        self.expire_account_devices(now)?;
        self.expire_accounts(long_ago)
    }

    /// Deletes each account last seen before `long_ago` that no logon,
    /// account evidence row, alias or used device refers to, with its name
    /// index entries.
    ///
    /// An account evidence row is written with the account, which is last
    /// seen no earlier than the row's time, and a merge moving one to its
    /// survivor widens the survivor to that time, so one written after the
    /// scan below refers to an account this keeps or is itself expired. A
    /// logon may be of a date later than its account's last seen time, and
    /// a merge writes an alias to a survivor it may leave last seen before
    /// `long_ago`, so in the transaction that deletes them the accounts of a
    /// chunk are read for update first, and every logon or used device added
    /// and every merge into one of them rewrites its row; their logons, their
    /// used devices and the aliases of their customers are read after that,
    /// so a write committed before those reads is seen by them and one
    /// committed after conflicts.
    fn expire_accounts(&self, long_ago: i64) -> Result<()> {
        let old = |value: &[u8]| -> Result<bool> {
            Ok(super::super::deserialize::<AccountRow>(value)?.last_seen < long_ago)
        };
        let rows = self.scan_rows(&self.accounts, &[], |_, value| old(value))?;
        if rows.is_empty() {
            return Ok(());
        }
        let mut referenced: HashSet<(u32, Uuid)> = HashSet::new();
        for key in self.scan_keys(&self.account_evidence, &[])? {
            let (customer, _, _, _, account) = decode_account_evidence_key(&key)?;
            referenced.insert((customer, account));
        }
        #[cfg(test)]
        run_accounts_scanned_hook(self.db);
        for chunk in rows.chunks(ROWS_PER_TRANSACTION) {
            self.write(|txn| {
                let mut expired = Vec::new();
                for (key, _) in chunk {
                    let (customer, account) = decode_account_key(key)?;
                    let Some(row) = Self::get_row::<AccountRow>(txn, &self.accounts, key)? else {
                        continue;
                    };
                    if row.last_seen >= long_ago || referenced.contains(&(customer, account)) {
                        continue;
                    }
                    expired.push((customer, account, row));
                }
                let mut aliased = HashSet::new();
                for customer in expired
                    .iter()
                    .map(|(customer, _, _)| *customer)
                    .collect::<BTreeSet<_>>()
                {
                    aliased.extend(
                        self.alias_targets_in(txn, customer)?
                            .into_iter()
                            .map(|account| (customer, account)),
                    );
                }
                for (customer, account, row) in expired {
                    if aliased.contains(&(customer, account))
                        || Self::has_rows_of(txn, &self.logons, customer, account)?
                        || Self::has_rows_of(txn, &self.account_devices, customer, account)?
                        || self.radius_account_referenced(txn, customer, account)?
                    {
                        continue;
                    }
                    self.delete_account(txn, customer, account, &row)?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Returns whether `account` has a row in `map`, a table keyed by
    /// (customer, account id, ...), as `txn` sees them.
    fn has_rows_of(txn: &Txn<'_>, map: &Map<'_>, customer: u32, account: Uuid) -> Result<bool> {
        let mut opts = rocksdb::ReadOptions::default();
        opts.set_iterate_range(rocksdb::PrefixRange(account_key(customer, account)));
        Ok(txn
            .iter_rows(map, opts, IteratorMode::Start)
            .next()
            .transpose()?
            .is_some())
    }

    /// Deletes, within `txn`, the account `account` of the row `row` with
    /// its name index entries.
    pub(super) fn delete_account(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        account: Uuid,
        row: &AccountRow,
    ) -> Result<()> {
        Self::delete_row(txn, &self.accounts, &account_key(customer, account))?;
        let names = name_key(customer, &row.name);
        if Self::get_row::<Uuid>(txn, &self.account_names, &names)? == Some(account) {
            Self::delete_row(txn, &self.account_names, &names)?;
        }
        if row.kind != AccountKind::Machine {
            let key = name_key(customer, &row.name_part);
            let mut ids: Vec<Uuid> =
                Self::get_row(txn, &self.account_bare_names, &key)?.unwrap_or_default();
            let before = ids.len();
            ids.retain(|id| *id != account);
            if ids.is_empty() {
                Self::delete_row(txn, &self.account_bare_names, &key)?;
            } else if ids.len() != before {
                Self::put_row(txn, &self.account_bare_names, &key, &ids)?;
            }
        }
        Ok(())
    }

    // ---- Customer deletion ----

    /// Deletes the customer's rows of every account table, the devices its
    /// accounts used, its pending `NetBIOS` logons, its `NetBIOS` realm table
    /// and learned realms, and its account aliases. Its per-server counts go
    /// with its counters.
    pub(super) fn delete_customer_account_rows(&self, customer_id: u32) -> Result<()> {
        let prefix = customer_key(customer_id);
        for map in [
            &self.radius_sessions,
            &self.account_bindings,
            &self.device_accounts,
            &self.netbios_pending,
            &self.netbios_realms,
            &self.account_aliases,
            &self.logons,
            &self.account_evidence,
            &self.account_devices,
            &self.account_bare_names,
            &self.account_names,
            &self.accounts,
        ] {
            self.delete_prefix(map, &prefix)?;
        }
        Ok(())
    }
}

#[cfg(test)]
thread_local! {
    /// A hook the tests run once, in the thread that set it, in the next
    /// account expiry in that thread, right after its scan of the accounts
    /// and their account evidence and before the transactions that delete
    /// accounts.
    static ACCOUNTS_SCANNED: std::cell::RefCell<Option<super::TestHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Sets the hook the next account expiry in this thread runs after its
/// scans.
#[cfg(test)]
pub(super) fn set_accounts_scanned_hook(hook: super::TestHook) {
    ACCOUNTS_SCANNED.with(|cell| *cell.borrow_mut() = Some(hook));
}

/// Runs, and clears, the accounts-scanned hook set in this thread, if any.
#[cfg(test)]
fn run_accounts_scanned_hook(db: &rocksdb::OptimisticTransactionDB) {
    if let Some(hook) = ACCOUNTS_SCANNED.with(|cell| cell.borrow_mut().take()) {
        hook(db);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str, source: TextSource<'_>) -> Option<(String, String, bool)> {
        canonical_name(text, source).map(|name| {
            let machine = name.is_machine();
            (name.name, name.form, machine)
        })
    }

    fn canonical(text: &str, source: TextSource<'_>) -> Option<String> {
        canonical_name(text, source).map(|name| name.name)
    }

    const KRB: TextSource<'static> = TextSource::Kerberos {
        realm: "corp.local",
    };
    const NTLM: TextSource<'static> = TextSource::Ntlm { domain: "corp" };
    const O6: TextSource<'static> = TextSource::AccountString;
    const RADIUS: TextSource<'static> = TextSource::Radius;

    #[test]
    fn empty_texts_and_empty_names_have_no_canonical_name() {
        for source in [KRB, NTLM, O6, RADIUS] {
            for text in ["", "   ", "corp\\", "\\", "@corp", "@", " \\ "] {
                assert_eq!(canonical(text, source), None, "{text:?} {source:?}");
            }
        }
        assert_eq!(canonical("host/", RADIUS), None);
        assert_eq!(canonical("host/.corp.local", RADIUS), None);
    }

    #[test]
    fn a_dn_is_one_unsplit_name() {
        for source in [KRB, NTLM, O6, RADIUS] {
            assert_eq!(
                canonical(" CN=Alice Smith,OU=Users,DC=corp\\x,DC=local ", source).as_deref(),
                Some("CN=ALICE SMITH,OU=USERS,DC=CORP\\X,DC=LOCAL"),
            );
        }
        let dn = canonical_name("cn=alice@x", O6).unwrap();
        assert!(dn.is_bare());
        assert_eq!(dn.bare, "CN=ALICE@X");
    }

    #[test]
    fn radius_host_names_become_machine_accounts() {
        assert_eq!(
            canonical("host/pc01.corp.local", RADIUS).as_deref(),
            Some("PC01$@CORP.LOCAL")
        );
        assert_eq!(
            canonical("HoSt/pc01.corp.local", RADIUS).as_deref(),
            Some("PC01$@CORP.LOCAL")
        );
        assert_eq!(canonical("host/pc01", RADIUS).as_deref(), Some("PC01$"));
        assert_eq!(canonical("host/pc01.", RADIUS).as_deref(), Some("PC01$"));
        let host = canonical_name("host/pc01.corp.local", RADIUS).unwrap();
        assert!(host.is_machine() && host.is_linkable());
        assert_eq!(host.form, "host/pc01.corp.local");
        // Only RADIUS reads `host/`.
        assert_eq!(
            canonical("host/pc01.corp.local", O6).as_deref(),
            Some("HOST/PC01.CORP.LOCAL")
        );
        assert_eq!(
            canonical("host/pc01.corp.local", KRB).as_deref(),
            Some("HOST/PC01.CORP.LOCAL@CORP.LOCAL")
        );
    }

    #[test]
    fn a_backslash_names_the_domain() {
        assert_eq!(
            name(" corp\\alice ", O6),
            Some(("CORP\\ALICE".to_string(), "corp\\alice".to_string(), false))
        );
        // The first backslash splits; the text wins over the source.
        assert_eq!(canonical("a\\b\\c", NTLM).as_deref(), Some("A\\B\\C"));
        assert_eq!(
            canonical("other\\alice", NTLM).as_deref(),
            Some("OTHER\\ALICE")
        );
        assert_eq!(
            canonical("other\\alice", KRB).as_deref(),
            Some("OTHER\\ALICE")
        );
        assert_eq!(canonical("\\alice", NTLM).as_deref(), Some("ALICE"));
        assert_eq!(
            canonical("corp\\alice@x", O6).as_deref(),
            Some("CORP\\ALICE@X")
        );
    }

    #[test]
    fn the_last_at_sign_names_the_realm() {
        assert_eq!(
            name("alice@corp.local", O6),
            Some((
                "ALICE@CORP.LOCAL".to_string(),
                "alice@corp.local".to_string(),
                false
            ))
        );
        // A UPN suffix is the realm, and the last `@` splits.
        assert_eq!(
            canonical("alice@example.com", NTLM).as_deref(),
            Some("ALICE@EXAMPLE.COM")
        );
        assert_eq!(canonical("a@b@corp", KRB).as_deref(), Some("A@B@CORP"));
        assert_eq!(canonical_name("a@b@corp", KRB).unwrap().bare, "A@B");
        assert_eq!(canonical("alice@", NTLM).as_deref(), Some("ALICE"));
    }

    #[test]
    fn the_source_domain_applies_last() {
        // The source's realm or domain names the account, and the form keeps
        // the text as received.
        assert_eq!(
            name(" alice ", KRB),
            Some(("ALICE@CORP.LOCAL".to_string(), "alice".to_string(), false))
        );
        assert_eq!(
            canonical("alice", TextSource::Kerberos { realm: "" }).as_deref(),
            Some("ALICE")
        );
        assert_eq!(
            name("Alice", NTLM),
            Some(("CORP\\ALICE".to_string(), "Alice".to_string(), false))
        );
        assert_eq!(
            canonical("alice", TextSource::Ntlm { domain: "" }).as_deref(),
            Some("ALICE")
        );
        assert_eq!(canonical("alice", O6).as_deref(), Some("ALICE"));
        assert_eq!(canonical("alice", RADIUS).as_deref(), Some("ALICE"));
    }

    #[test]
    fn only_ascii_letters_are_uppercased() {
        assert_eq!(
            canonical("élise.ß", TextSource::Ntlm { domain: "café" }).as_deref(),
            Some("CAFé\\éLISE.ß")
        );
        assert_eq!(canonical("ärger@ö.de", O6).as_deref(), Some("äRGER@ö.DE"));
    }

    #[test]
    fn the_kind_follows_the_name_part() {
        let ntlm = canonical_name("PC01$", NTLM).unwrap();
        assert_eq!(ntlm.name, "CORP\\PC01$");
        assert!(ntlm.is_machine());
        assert!(!ntlm.is_linkable());
        let bare = canonical_name("PC01$", TextSource::Ntlm { domain: "" }).unwrap();
        assert_eq!(bare.name, "PC01$");
        assert!(bare.is_machine());
        assert!(!bare.is_linkable());
        let krb = canonical_name("pc01$", KRB).unwrap();
        assert_eq!(krb.name, "PC01$@CORP.LOCAL");
        assert!(krb.is_linkable());
        assert!(!canonical_name("pc01$x", KRB).unwrap().is_machine());
    }

    #[test]
    fn bodies_join_kerberos_components() {
        let body = DaiObservationBody::Kerberos {
            client_ip: "10.0.0.1".parse().unwrap(),
            realm: "corp.local".to_string(),
            cname: vec!["host".to_string(), "pc01".to_string()],
            sname: Vec::new(),
            msg_type: 11,
            accepted: true,
            preauth: 2,
            error_code: None,
            server_ip: "10.0.0.250".parse().unwrap(),
        };
        assert_eq!(
            body_canonical_name(&body).map(|name| name.name).as_deref(),
            Some("HOST/PC01@CORP.LOCAL")
        );
    }

    #[test]
    fn keys_round_trip() {
        let account = Uuid::from_u128(7);
        let key = LogonKey {
            account,
            date: -3,
            source: "dev:x".to_string(),
            target: String::new(),
            protocol: LogonProtocol::Ldap.number(),
        };
        assert_eq!(decode_logon_key(&logon_key(4, &key)).unwrap(), (4, key));
        let ip: IpAddr = "fd00::1".parse().unwrap();
        assert_eq!(
            decode_account_evidence_key(&account_evidence_key(4, "s", ip, -5, account)).unwrap(),
            (4, "s".to_string(), ip, -5, account)
        );
        assert_eq!(
            decode_account_key(&account_key(4, account)).unwrap(),
            (4, account)
        );
    }
}
