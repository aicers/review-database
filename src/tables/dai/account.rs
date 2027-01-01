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
//! - `dai account bare names`: the non-machine domain accounts whose name part
//!   is a NAME, keyed by (customer, NAME);
//! - `dai account evidence`: the authenticated logons of non-machine
//!   accounts at each address, keyed by (customer, site, IP, time, account
//!   id, source), so that two sources of one account at one time are two rows;
//! - `dai logons`: the logon counts of each account, keyed by (customer,
//!   account id, date, source subject, target subject, protocol).
//!
//! An account is of a domain or local to one endpoint ([`AccountScope`]). A
//! local one is found by its endpoint and NAME only: its key in `dai account
//! names` is `\\<endpoint id>\<NAME>` ([`local_index_name`]), which no
//! canonical name of a domain account is ([`names_local_key`]), and it is in no
//! row of `dai account bare names`. Its row holds NAME as its name, so whatever
//! reads a name from the row never gives the endpoint id.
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
//! `account_device`, and the account of each SID is in `account_sid`. What makes an
//! account privileged, and the change history of the accounts, are in
//! `account_change`.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashSet},
    net::IpAddr,
};

use anyhow::{Context, Result};
use review_protocol::types::{
    DaiAccountSource, DaiHostLogonWay, DaiHostOsFamily, DaiObservationBody,
};
use rocksdb::IteratorMode;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Dai, DaiRead, DaiSettings, KeyReader, KeyWriter, ROWS_PER_TRANSACTION, Txn,
    account_change::{ChangeStamp, Membership},
    cursor::{DAY, date_of},
    customer_key,
    device::{Identifier, IdentifierKind, new_device_id},
    observation::{DaiCounterKind, endpoint_counter_key, server_counter_key},
    retention::HistoryStarts,
};
use crate::Map;

/// The number of accounts one responding server, or one endpoint, may create
/// per UTC day.
pub(super) const ACCOUNT_CAP: u64 = 200;
/// The number of accounts an endpoint may create per UTC day while it is a
/// confirmed domain controller, and so may a responding server that is one.
pub(super) const DC_ACCOUNT_CAP: u64 = 10_000;
/// The time after a customer's first enable time during which no account
/// cap applies: 7 days, in nanoseconds.
pub(super) const ACCOUNT_CAP_GRACE: i64 = 7 * DAY;
/// The number of distinct forms an account keeps.
pub(super) const MAX_FORMS: usize = 16;
/// The prefix of a RADIUS user name naming a host, compared ignoring ASCII
/// case.
const HOST_PREFIX: &str = "host/";
/// What the key of a local account in `dai account names` starts with, before
/// its endpoint id.
const LOCAL_KEY_START: &str = "\\\\";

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

    /// Returns the canonical name `DOMAIN\NAME` of `name`, taken whole whatever
    /// it holds, or `None` if it has none.
    pub(super) fn of_domain(domain: &str, name: &str) -> Option<Self> {
        let name = name.trim();
        Self::with_domain(domain, name, name).filter(Self::is_available)
    }

    /// Returns whether a domain account may have the name, whether or not its
    /// DOMAIN is mapped to a realm: neither form is the key of a local account.
    fn is_available(&self) -> bool {
        !names_local_key(&self.name) && !names_local_key(&self.bare)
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
///
/// A text whose name would spell out the key of a local account
/// ([`names_local_key`]) has none.
pub(super) fn canonical_name(text: &str, source: TextSource<'_>) -> Option<CanonicalName> {
    split_name(text, source).filter(CanonicalName::is_available)
}

/// Applies the rules of [`canonical_name`] to `text`.
fn split_name(text: &str, source: TextSource<'_>) -> Option<CanonicalName> {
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

// ---- Local accounts ----

/// Returns the name under which `dai account names` lists the local account
/// `name` of `endpoint`.
fn local_index_name(endpoint: Uuid, name: &str) -> String {
    format!("{LOCAL_KEY_START}{endpoint}\\{name}")
}

/// Returns whether `name` has the form of [`local_index_name`].
///
/// A canonical name has no lowercase ASCII letter, so it can have the form only
/// for an endpoint id without a letter; such a name is of no domain account, or
/// a text spelling out the key of a local account would find it.
fn names_local_key(name: &str) -> bool {
    name.strip_prefix(LOCAL_KEY_START)
        .and_then(|rest| rest.split_once('\\'))
        .is_some_and(|(id, _)| Uuid::parse_str(id).is_ok_and(|parsed| parsed.to_string() == id))
}

/// Returns the NAME of the local account a host reports as `name`: the whole of
/// it, trimmed and with ASCII letters uppercased, or `None` if that is empty.
pub(super) fn local_name(name: &str) -> Option<String> {
    let name = name.trim();
    (!name.is_empty()).then(|| name.to_ascii_uppercase())
}

/// Returns whether the daily caps on account creations apply at `now`: they do
/// not, and nothing is counted, from the customer's first enable time until
/// [`ACCOUNT_CAP_GRACE`] after it.
pub(super) fn caps_account_creation(settings: &DaiSettings, now: i64) -> bool {
    settings
        .first_enabled_time
        .is_none_or(|enabled| now < enabled || now >= enabled.saturating_add(ACCOUNT_CAP_GRACE))
}

// ---- Rows ----

/// Where an account is known.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) enum AccountScope {
    /// It is found by its canonical name; an account of a bare `NAME` is too.
    Domain,
    /// It exists on one endpoint only.
    Local {
        /// The endpoint, which keeps it whatever device it is on.
        endpoint: Uuid,
    },
}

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
    /// The canonical name; NAME for a local account.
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
    /// What an operator says of the privilege of the account; `None` if nothing.
    pub(super) operator_privilege: Option<bool>,
    /// The privileged groups that a SID of the account is a current member of.
    pub(super) memberships: BTreeSet<Membership>,
    /// The place of the last entry of the account in `dai account changes`.
    pub(super) last_change: Option<ChangeStamp>,
    /// The device holding a machine account identifier equal to the
    /// canonical name.
    pub(super) machine_device: Option<Uuid>,
    pub(super) first_seen: i64,
    pub(super) last_seen: i64,
    pub(super) revision: u64,
    pub(super) scope: AccountScope,
}

impl AccountRow {
    /// Returns the endpoint of a local account, or `None` for a domain one.
    pub(super) fn local_endpoint(&self) -> Option<Uuid> {
        match self.scope {
            AccountScope::Domain => None,
            AccountScope::Local { endpoint } => Some(endpoint),
        }
    }

    /// Returns the effective privilege: the operator value if set, else whether the
    /// account is in any privileged group.
    pub(super) fn is_privileged(&self) -> bool {
        self.operator_privilege
            .unwrap_or(!self.memberships.is_empty())
    }

    /// Returns the name under which `dai account names` lists the account.
    fn index_name(&self) -> Cow<'_, str> {
        match self.scope {
            AccountScope::Domain => Cow::Borrowed(&self.name),
            AccountScope::Local { endpoint } => Cow::Owned(local_index_name(endpoint, &self.name)),
        }
    }

    /// Returns whether `dai account bare names` lists the account.
    fn has_bare_name(&self) -> bool {
        self.scope == AccountScope::Domain && self.kind != AccountKind::Machine
    }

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
    WindowsConsole,
    WindowsRemote,
    WindowsNetwork,
    Ssh,
    LinuxConsole,
    Sudo,
    /// A ticket in the log of a domain controller. Sensors count the same
    /// authentication as [`Kerberos`](Self::Kerberos).
    KerberosDc,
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
            Self::WindowsConsole => 6,
            Self::WindowsRemote => 7,
            Self::WindowsNetwork => 8,
            Self::Ssh => 9,
            Self::LinuxConsole => 10,
            Self::Sudo => 11,
            Self::KerberosDc => 12,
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

    /// Returns the protocol of a logon an endpoint of the system `os` reports of
    /// the way `way`, or `None` for a combination that is not counted.
    pub(super) fn of_host(os: DaiHostOsFamily, way: DaiHostLogonWay) -> Option<Self> {
        match (os, way) {
            (DaiHostOsFamily::Windows, DaiHostLogonWay::Console) => Some(Self::WindowsConsole),
            (DaiHostOsFamily::Windows, DaiHostLogonWay::Remote) => Some(Self::WindowsRemote),
            (DaiHostOsFamily::Windows, DaiHostLogonWay::Network) => Some(Self::WindowsNetwork),
            (DaiHostOsFamily::Linux, DaiHostLogonWay::Ssh) => Some(Self::Ssh),
            (DaiHostOsFamily::Linux, DaiHostLogonWay::Console) => Some(Self::LinuxConsole),
            (DaiHostOsFamily::Windows, DaiHostLogonWay::Ssh)
            | (DaiHostOsFamily::Linux, DaiHostLogonWay::Remote | DaiHostLogonWay::Network) => None,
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

/// The evidence source of a `dai account evidence` row, the last part of its
/// key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AccountEvidenceSource {
    Kerberos,
    Ntlm,
    /// A ticket in the log of a domain controller.
    DcKerberos,
}

impl AccountEvidenceSource {
    /// Every source, in the order of their numbers.
    const ALL: [Self; 3] = [Self::Kerberos, Self::Ntlm, Self::DcKerberos];

    /// Returns the byte the keys hold for the source.
    fn number(self) -> u8 {
        match self {
            Self::Kerberos => 0,
            Self::Ntlm => 1,
            Self::DcKerberos => 2,
        }
    }

    fn from_number(number: u8) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|source| source.number() == number)
            .with_context(|| format!("no source of DAI account evidence has number {number}"))
    }
}

/// The components of a `dai account evidence` key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct AccountEvidenceKey {
    pub(super) customer: u32,
    pub(super) site: String,
    pub(super) ip: IpAddr,
    pub(super) time: i64,
    pub(super) account: Uuid,
    pub(super) source: AccountEvidenceSource,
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
    (site, ip): (&str, IpAddr),
    time: i64,
    account: Uuid,
    source: AccountEvidenceSource,
) -> Vec<u8> {
    account_evidence_key_start(customer, (site, ip), time)
        .uuid(account)
        .byte(source.number())
        .finish()
}

fn account_evidence_key_start(customer: u32, (site, ip): (&str, IpAddr), time: i64) -> KeyWriter {
    KeyWriter::default()
        .u32(customer)
        .str(site)
        .ip(ip)
        .i64(time)
}

/// Returns the half-open range of the keys of the account evidence at (`site`,
/// `ip`) from `from` to `to`, both included, of every account and source.
pub(super) fn account_evidence_range(
    customer: u32,
    address: (&str, IpAddr),
    (from, to): (i64, i64),
) -> (Vec<u8>, Vec<u8>) {
    let low = account_evidence_key_start(customer, address, from)
        .uuid(Uuid::nil())
        .byte(0)
        .finish();
    let mut high = account_evidence_key_start(customer, address, to)
        .uuid(Uuid::max())
        .byte(u8::MAX)
        .finish();
    // A byte beyond the largest account and source, so that the upper time is
    // included, also `i64::MAX`, without incrementing it.
    high.push(0);
    (low, high)
}

/// Decodes the key of a `dai account evidence` row.
pub(super) fn decode_account_evidence_key(key: &[u8]) -> Result<AccountEvidenceKey> {
    let mut reader = KeyReader::new(key);
    let decoded = AccountEvidenceKey {
        customer: reader.u32()?,
        site: reader.str()?,
        ip: reader.ip()?,
        time: reader.i64()?,
        account: reader.uuid()?,
        source: AccountEvidenceSource::from_number(reader.byte()?)?,
    };
    reader.finish()?;
    Ok(decoded)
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

    /// Returns the id of the domain account whose canonical name is `name`,
    /// read for update within `txn`.
    pub(super) fn account_named(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        name: &str,
    ) -> Result<Option<Uuid>> {
        if names_local_key(name) {
            return Ok(None);
        }
        Self::get_row(txn, &self.account_names, &name_key(customer, name))
    }

    /// Returns the id of the domain account whose canonical name is `name` as
    /// `reader` sees it, not read for update.
    pub(super) fn account_named_seen_by(
        &self,
        reader: &impl DaiRead,
        customer: u32,
        name: &str,
    ) -> Result<Option<Uuid>> {
        if names_local_key(name) {
            return Ok(None);
        }
        Self::value_in(reader, &self.account_names, &name_key(customer, name))
    }

    /// Returns the id of the local account `name`, a [`local_name`], of
    /// `endpoint`, read for update within `txn`.
    pub(super) fn local_account_named(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
        name: &str,
    ) -> Result<Option<Uuid>> {
        let key = name_key(customer, &local_index_name(endpoint, name));
        Self::get_row(txn, &self.account_names, &key)
    }

    /// Returns the account an O6 whose canonical name is `canonical` counts on
    /// when first applied, read for update within `txn`: the account of exactly
    /// that name, else, for a bare `NAME`, the one account the bare-name index
    /// lists for it if it lists exactly one.
    pub(super) fn account_of_string(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        canonical: &CanonicalName,
    ) -> Result<Option<Uuid>> {
        if let Some(account) = self.account_named(txn, customer, &canonical.name)? {
            return Ok(Some(account));
        }
        if !canonical.is_bare() {
            return Ok(None);
        }
        let ids = self.accounts_with_bare_name(txn, customer, &canonical.bare)?;
        Ok(match ids.as_slice() {
            [only] => Some(*only),
            _ => None,
        })
    }

    /// Returns `unmapped`, a canonical name computed without any operator
    /// mapping, as the accounts know it: `NAME@R` for a `DOMAIN\NAME` whose
    /// DOMAIN the customer's `NetBIOS` realm table maps to R, else as it is.
    ///
    /// It is not for the name of an O5, to which a mapping of the DOMAIN `.` does
    /// not apply.
    ///
    /// A caller that writes read the customer's guard for update first; see
    /// [`netbios_mapping`](Self::netbios_mapping).
    pub(super) fn mapped_name(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        unmapped: CanonicalName,
    ) -> Result<CanonicalName> {
        let Some((domain, _)) = unmapped.domain_parts() else {
            return Ok(unmapped);
        };
        Ok(match self.netbios_mapping(reader, customer, &domain)? {
            Some(realm) => unmapped.in_realm(&realm),
            None => unmapped,
        })
    }

    /// Returns the account that [`account_of_string`](Self::account_of_string) does as
    /// `reader` sees it, not read for update.
    pub(super) fn account_of_string_seen_by(
        &self,
        reader: &impl DaiRead,
        customer: u32,
        canonical: &CanonicalName,
    ) -> Result<Option<Uuid>> {
        if let Some(account) = self.account_named_seen_by(reader, customer, &canonical.name)? {
            return Ok(Some(account));
        }
        if !canonical.is_bare() {
            return Ok(None);
        }
        let key = name_key(customer, &canonical.bare);
        let ids: Option<Vec<Uuid>> = Self::value_in(reader, &self.account_bare_names, &key)?;
        Ok(match ids.as_deref() {
            Some([only]) => Some(*only),
            _ => None,
        })
    }

    /// Returns the id of the local account `name`, a [`local_name`], of `endpoint` as
    /// `reader` sees it, not read for update.
    pub(super) fn local_account_seen_by(
        &self,
        reader: &impl DaiRead,
        customer: u32,
        endpoint: Uuid,
        name: &str,
    ) -> Result<Option<Uuid>> {
        let key = name_key(customer, &local_index_name(endpoint, name));
        Self::value_in(reader, &self.account_names, &key)
    }

    /// Returns the ids of the non-machine domain accounts whose name part is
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

    /// Creates, within `txn`, a domain account of the canonical name
    /// `canonical` seen from `first` to `last`, with its name index entries, and
    /// returns its id. The caller has found no account of the name.
    ///
    /// A `DOMAIN\NAME` also writes the `NetBIOS` realms row of its DOMAIN, which
    /// a replacement mapping the domain read.
    pub(super) fn create_account(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        canonical: &CanonicalName,
        first: i64,
        last: i64,
    ) -> Result<Uuid> {
        if let Some((domain, _)) = canonical.domain_parts() {
            self.touch_netbios_domain(txn, customer, &domain)?;
        }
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
            operator_privilege: None,
            memberships: BTreeSet::new(),
            last_change: None,
            machine_device,
            first_seen: first,
            last_seen: last,
            revision: 0,
            scope: AccountScope::Domain,
        };
        self.insert_account(txn, customer, &row)
    }

    /// Creates, within `txn`, the local account `name`, a [`local_name`], of
    /// `endpoint`, reported as `form` and seen from `first` to `last`. It is a
    /// user account whatever its name ends in, and no device's machine account.
    /// The caller has found no such account.
    pub(super) fn create_local_account(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
        (name, form): (String, &str),
        (first, last): (i64, i64),
    ) -> Result<Uuid> {
        let row = AccountRow {
            name_part: name.clone(),
            name,
            realm_form: false,
            forms: vec![form.to_string()],
            kind: AccountKind::User,
            kind_source: KindSource::Name,
            operator_privilege: None,
            memberships: BTreeSet::new(),
            last_change: None,
            machine_device: None,
            first_seen: first,
            last_seen: last,
            revision: 0,
            scope: AccountScope::Local { endpoint },
        };
        self.insert_account(txn, customer, &row)
    }

    /// Stores, within `txn`, `row` as a new account with its name index
    /// entries, and returns its id.
    fn insert_account(&self, txn: &Txn<'_>, customer: u32, row: &AccountRow) -> Result<Uuid> {
        let account = loop {
            let account = new_device_id();
            if Self::get_row::<AccountRow>(txn, &self.accounts, &account_key(customer, account))?
                .is_none()
            {
                break account;
            }
        };
        Self::put_row(txn, &self.accounts, &account_key(customer, account), row)?;
        Self::put_row(
            txn,
            &self.account_names,
            &name_key(customer, &row.index_name()),
            &account,
        )?;
        if row.has_bare_name() {
            let key = name_key(customer, &row.name_part);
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

    /// Returns, as `txn` sees it, whether `account` is local to an endpoint.
    pub(super) fn is_local_account(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        account: Uuid,
    ) -> Result<bool> {
        let key = account_key(customer, account);
        let row = Self::get_row::<AccountRow>(txn, &self.accounts, &key)?;
        Ok(row.is_some_and(|row| row.local_endpoint().is_some()))
    }

    /// Adds, within `txn`, the logons `counted`, an outcome with the number of
    /// logons that had it, seen from `first` to `last` to the logon row of `key`,
    /// creating it if need be; with none, only widens the times of the row if
    /// there is one.
    pub(super) fn put_logon(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        key: &LogonKey,
        counted: Option<(LogonOutcome, u64)>,
        first: i64,
        last: i64,
    ) -> Result<()> {
        let key = logon_key(customer, key);
        let stored: Option<LogonRow> = Self::get_row(txn, &self.logons, &key)?;
        let mut row = match (stored, counted) {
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
        if let Some((outcome, logons)) = counted {
            let count = match outcome {
                LogonOutcome::Success => &mut row.success,
                LogonOutcome::Failure => &mut row.failure,
                LogonOutcome::Unknown => &mut row.unknown,
            };
            *count = count.saturating_add(logons);
        }
        Self::put_row(txn, &self.logons, &key, &row)
    }

    /// Takes, within `txn`, one successful logon back from the logon row of `key`,
    /// which it deletes if it counts none then. The times of a row that is left
    /// stay as they are; the caller sets them once it knows those of the logons
    /// still counted.
    pub(super) fn take_back_logon(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        key: &LogonKey,
    ) -> Result<()> {
        let key = logon_key(customer, key);
        let Some(mut row) = Self::get_row::<LogonRow>(txn, &self.logons, &key)? else {
            return Ok(());
        };
        row.success = row.success.saturating_sub(1);
        if (row.success, row.failure, row.unknown) == (0, 0, 0) {
            return Self::delete_row(txn, &self.logons, &key);
        }
        Self::put_row(txn, &self.logons, &key, &row)
    }

    /// Returns the logon row of `key`, read for update within `txn`.
    pub(super) fn logon_row_in(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        key: &LogonKey,
    ) -> Result<Option<LogonRow>> {
        Self::get_row(txn, &self.logons, &logon_key(customer, key))
    }

    /// Stores, within `txn`, `row` as the logon row of `key`.
    pub(super) fn replace_logon_row(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        key: &LogonKey,
        row: &LogonRow,
    ) -> Result<()> {
        Self::put_row(txn, &self.logons, &logon_key(customer, key), row)
    }

    /// Writes, within `txn`, the account evidence row of `account` from `source` at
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
        let key = account_evidence_key(customer, address, time, account, source);
        Self::put_row(txn, &self.account_evidence, &key, &())
    }

    /// Takes, within `txn`, one account creation of the responding server
    /// `server` on `date` under the per-server daily cap, and returns
    /// whether the creation may happen; a refused one adds 1 to the
    /// server's refused-creation count of the date. `cap` gives the cap, and is
    /// asked only once [`ACCOUNT_CAP`] is reached.
    pub(super) fn take_account_creation(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        server: IpAddr,
        date: i32,
        cap: impl FnOnce() -> Result<u64>,
    ) -> Result<bool> {
        self.take_capped_creation(
            txn,
            &server_counter_key(customer, DaiCounterKind::AccountsCreated, date, server),
            &server_counter_key(customer, DaiCounterKind::AccountCapExceeded, date, server),
            cap,
        )
    }

    /// Takes, within `txn`, one account creation of the observations of
    /// `endpoint` on `date`, of which `cap` may happen, as
    /// [`take_account_creation`](Self::take_account_creation) does of a
    /// responding server, under a count of its own.
    pub(super) fn take_endpoint_account_creation(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
        date: i32,
        cap: u64,
    ) -> Result<bool> {
        let key = |kind| endpoint_counter_key(customer, kind, date, endpoint);
        self.take_capped_creation(
            txn,
            &key(DaiCounterKind::HostAccountsCreated),
            &key(DaiCounterKind::HostAccountCapExceeded),
            || Ok(cap),
        )
    }

    /// Adds 1, within `txn`, to the tally of created accounts under `created`
    /// and returns `true`, or, if it has reached `cap`, which is at least
    /// [`ACCOUNT_CAP`], to the refused count under `refused` and returns `false`.
    fn take_capped_creation(
        &self,
        txn: &Txn<'_>,
        created: &[u8],
        refused: &[u8],
        cap: impl FnOnce() -> Result<u64>,
    ) -> Result<bool> {
        let tally: u64 = Self::get_row(txn, &self.counters, created)?.unwrap_or_default();
        if tally >= ACCOUNT_CAP && tally >= cap()? {
            let count: u64 = Self::get_row(txn, &self.counters, refused)?.unwrap_or_default();
            Self::put_row(txn, &self.counters, refused, &count.saturating_add(1))?;
            return Ok(false);
        }
        Self::put_row(txn, &self.counters, created, &tally.saturating_add(1))?;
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

    /// Applies the retention rules of the account tables, each customer's
    /// history from its start in `starts` on being kept: deletes the logons
    /// dated before the date of the start, the account evidence whose time is
    /// before the start, each logon session that started before it, each alias
    /// changed before it whose account was last seen before it, each device an
    /// account last used before it, and then each account last seen before it
    /// that no logon, logon session, account evidence row, alias, used device or
    /// RADIUS account product refers to and that is in no privileged group, with its
    /// name index entries, its SIDs and its changes.
    /// Before that it deletes the members of privileged groups that were removed long
    /// enough before `now`, the changes of accounts from before the start, and the SIDs
    /// last seen before it. The per-day creation tallies go with the counters.
    pub(super) fn apply_account_retention(&self, now: i64, starts: &HistoryStarts) -> Result<()> {
        self.expire_privileged_members(now)?;
        self.expire_account_changes(starts)?;
        self.delete_where(&self.logons, |key, _| {
            let (customer, logon) = decode_logon_key(key)?;
            Ok(logon.date < date_of(starts.of(customer))?)
        })?;
        self.delete_where(&self.account_evidence, |key, _| {
            let AccountEvidenceKey { customer, time, .. } = decode_account_evidence_key(key)?;
            Ok(time < starts.of(customer))
        })?;
        self.expire_logon_sessions(starts)?;
        self.expire_account_aliases(starts)?;
        self.expire_account_devices(starts)?;
        self.expire_account_sids(starts)?;
        self.expire_accounts(starts)
    }

    /// Deletes each account last seen before its customer's history in
    /// `starts` that no logon, logon session, account evidence row, alias, used
    /// device, RADIUS account product or match of `privileged_group_added` refers to and
    /// that is in no privileged group, with its name index entries, its SIDs and its changes.
    ///
    /// An account evidence row is written with the account, which is last
    /// seen no earlier than the row's time, and a merge moving one to its
    /// survivor widens the survivor to that time, so one written after the
    /// scan below refers to an account this keeps or is itself expired. A
    /// logon may be of a date later than its account's last seen time, and
    /// a merge writes an alias to a survivor it may leave last seen before
    /// that history, so in the transaction that deletes them the accounts of a
    /// chunk are read for update first, and every logon, session or used device
    /// added, every match that names one and every merge into one of them rewrites its
    /// row; their logons, sessions and used devices and the aliases and matches of their
    /// customers are read after that,
    /// so a write committed before those reads is seen by them and one
    /// committed after conflicts.
    fn expire_accounts(&self, starts: &HistoryStarts) -> Result<()> {
        let rows = self.scan_rows(&self.accounts, &[], |key, value| {
            let row: AccountRow = super::super::deserialize(value)?;
            Ok(row.last_seen < starts.of_key(key)? && row.memberships.is_empty())
        })?;
        if rows.is_empty() {
            return Ok(());
        }
        let mut referenced: HashSet<(u32, Uuid)> = HashSet::new();
        for key in self.scan_keys(&self.account_evidence, &[])? {
            let key = decode_account_evidence_key(&key)?;
            referenced.insert((key.customer, key.account));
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
                    if row.last_seen >= starts.of(customer)
                        || !row.memberships.is_empty()
                        || referenced.contains(&(customer, account))
                    {
                        continue;
                    }
                    expired.push((customer, account, row));
                }
                // By an alias or a match.
                let mut named = HashSet::new();
                for customer in expired
                    .iter()
                    .map(|(customer, _, _)| *customer)
                    .collect::<BTreeSet<_>>()
                {
                    named.extend(
                        self.alias_targets_in(txn, customer)?
                            .into_iter()
                            .chain(self.matching_accounts_in(txn, customer)?)
                            .map(|account| (customer, account)),
                    );
                }
                let mut deleted: BTreeMap<u32, BTreeSet<Uuid>> = BTreeMap::new();
                for (customer, account, row) in expired {
                    if named.contains(&(customer, account))
                        || Self::has_rows_of(txn, &self.logons, customer, account)?
                        || Self::has_rows_of(txn, &self.account_sessions, customer, account)?
                        || Self::has_rows_of(txn, &self.account_devices, customer, account)?
                        || self.radius_account_referenced(txn, customer, account)?
                    {
                        continue;
                    }
                    self.delete_account(txn, customer, account, &row)?;
                    self.delete_account_changes(txn, customer, account)?;
                    deleted.entry(customer).or_default().insert(account);
                }
                for (customer, accounts) in deleted {
                    self.delete_sids_of(txn, customer, &accounts)?;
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
    /// its name index entries. The caller deletes or moves its SIDs, and deletes its
    /// changes unless they stay with the account it is merged into.
    pub(super) fn delete_account(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        account: Uuid,
        row: &AccountRow,
    ) -> Result<()> {
        Self::delete_row(txn, &self.accounts, &account_key(customer, account))?;
        let names = name_key(customer, &row.index_name());
        if Self::get_row::<Uuid>(txn, &self.account_names, &names)? == Some(account) {
            Self::delete_row(txn, &self.account_names, &names)?;
        }
        if row.has_bare_name() {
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

    /// Deletes the customer's rows of every account table, its SIDs, the members and
    /// baselines of its privileged groups, its logon sessions, the devices its accounts
    /// used, its pending `NetBIOS` logons, its `NetBIOS` realm table and learned realms,
    /// its account aliases, and its counters, which hold the per-server and per-endpoint
    /// counts of account creations.
    ///
    /// The customer's settings are gone by now. An application of host
    /// observations reads them, and the guard deleted with them, for update, so
    /// one that created an account or a session committed before that, and none
    /// creates one after it. Nor does anything add a member or a baseline then. An
    /// operator can still edit an account that is left, which writes a change, so the
    /// changes go after the accounts.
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
            // The index first: a read of an account's sessions meanwhile fails on
            // an index row without its session.
            &self.account_sessions,
            &self.logon_sessions,
            &self.account_evidence,
            &self.account_devices,
            &self.privileged_members,
            &self.privileged_baselines,
            &self.account_sids,
            &self.account_bare_names,
            &self.account_names,
            &self.accounts,
            &self.account_changes,
            &self.counters,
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
    fn a_text_spelling_out_a_local_key_has_no_canonical_name() {
        // The ids without a letter are the ones uppercasing does not change.
        let id = Uuid::from_u128(1);
        let key = local_index_name(id, "ROOT");
        assert_eq!(key, "\\\\00000000-0000-0000-0000-000000000001\\ROOT");
        assert!(names_local_key(&key));
        let domain = format!("\\\\{id}");
        let deeper = format!("{domain}\\a");
        let realm = format!("{key}@corp");
        let dn = format!("{key}=x");
        let below = format!("corp\\{key}");
        let host = format!("host/{key}");
        for (text, source) in [
            ("root", TextSource::Ntlm { domain: &domain }),
            ("root", TextSource::Ntlm { domain: &deeper }),
            (&dn, O6),
            (&dn, KRB),
            (&dn, RADIUS),
            (&host, RADIUS),
            // Once CORP is mapped to a realm, the name would start with NAME.
            (&below, NTLM),
        ] {
            assert_eq!(canonical(text, source), None, "{text:?} {source:?}");
        }
        assert_eq!(CanonicalName::of_domain("azuread", &key), None);
        // The split leaves the one backslash that makes these no key.
        for text in [&key, &realm] {
            for source in [KRB, NTLM, O6, RADIUS] {
                let name = canonical(text, source).unwrap();
                assert!(!names_local_key(&name), "{text:?} {source:?}");
            }
        }
        // Not quite the form, so named as ever.
        for domain in [
            "\\\\server",
            "\\\\1",
            "\\00000000-0000-0000-0000-000000000001",
        ] {
            assert!(canonical("a", TextSource::Ntlm { domain }).is_some());
        }
        let lettered = local_index_name(Uuid::from_u128(0xa), "A");
        assert!(names_local_key(&lettered));
        assert!(!names_local_key(&lettered.to_ascii_uppercase()));
    }

    #[test]
    fn a_domain_name_is_not_split_again() {
        let name = CanonicalName::of_domain("AzureAD", " alice@corp.example ").unwrap();
        assert_eq!(name.name, "AZUREAD\\ALICE@CORP.EXAMPLE");
        assert_eq!(name.bare, "ALICE@CORP.EXAMPLE");
        assert_eq!(name.form, "alice@corp.example");
        assert!(!name.realm_form);
        assert_eq!(CanonicalName::of_domain("AzureAD", " "), None);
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
        for source in AccountEvidenceSource::ALL {
            let key = account_evidence_key(4, ("s", ip), -5, account, source);
            assert_eq!(
                decode_account_evidence_key(&key).unwrap(),
                AccountEvidenceKey {
                    customer: 4,
                    site: "s".to_string(),
                    ip,
                    time: -5,
                    account,
                    source,
                }
            );
        }
        assert_eq!(
            AccountEvidenceSource::ALL.map(AccountEvidenceSource::number),
            [0, 1, 2]
        );
        assert_eq!(
            decode_account_key(&account_key(4, account)).unwrap(),
            (4, account)
        );
    }
}
