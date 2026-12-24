//! The accounts that the logons and tickets of applied host observations name:
//! which account it is, local to the endpoint or of a domain, and its creation.
//!
//! The rules are those
//! [`Store::apply_dai_host_observations`](crate::Store::apply_dai_host_observations)
//! describes. They are decided once, when an observation is applied, from what
//! is stored of its endpoint then. That is read once per endpoint and
//! application, not per observation, from one snapshot, so that the head and
//! the rows of a table replaced meanwhile are of one state.
//!
//! An account with a SID of a domain in `dai domains` (see `domain_controller`) is
//! a domain account by its DNS name, whatever else a record says of its domain.
//! These rows are read for update.
//!
//! The rules themselves ([`by_windows`], [`by_linux`]) only decide from what they are
//! given, since a read of the administrators of a host goes by them too (see
//! `administrator`).
//!
//! No error message or log line here holds an account name, a host name, a domain
//! name or a SID.

use std::collections::{BTreeSet, HashMap, HashSet};

use anyhow::{Context, Result};
use review_protocol::types::{
    DaiHostLogonPhase, DaiHostLogonWay, DaiHostObservationBody, DaiHostOsFamily, DaiHostRows,
    DaiHostTable, DaiHostTableId, DaiHostTicket, DaiHostUserRow, HostAccountName,
};
use uuid::Uuid;

use super::{
    Dai, DaiRead, DaiSettings, Snapshot, Txn,
    account::{
        ACCOUNT_CAP, CanonicalName, DC_ACCOUNT_CAP, TextSource, canonical_name,
        caps_account_creation, local_name,
    },
    cursor::{DAY, date_of},
    domain_controller::{DOMAIN_CONTROLLER, DcBelief, domain_of_sid},
    host::ObservationRow,
    host_state::TableHead,
};
use crate::Map;

/// The time after its last confirmation a host state table is usable: 30 days.
const TABLE_AGE: i64 = 30 * DAY;
/// The domains, in uppercase, of the accounts of a Microsoft service.
const SERVICE_DOMAINS: [&str; 2] = ["AZUREAD", "MICROSOFTACCOUNT"];
/// What a Windows record holds in place of a domain it lacks.
const NO_DOMAIN: &str = "-";
/// The most characters of a host name that count, those of a `NetBIOS` name.
const HOST_NAME_CHARS: usize = 15;
/// The characters that separate a name from its domain or realm.
const SEPARATORS: [char; 2] = ['\\', '@'];

/// The account an observation names.
#[derive(Debug, Eq, PartialEq)]
enum Named {
    /// This one, which exists.
    Existing(Uuid),
    /// The domain account of the canonical name, mapped to its realm.
    Domain(CanonicalName),
    /// The local account of the endpoint with this NAME.
    Local(String),
}

/// What the rules make of a reported name, before it is looked up.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Reported {
    /// The domain account of the canonical name.
    Known(CanonicalName),
    /// The domain account of the canonical name before any `NetBIOS` mapping.
    Domain(CanonicalName),
    /// The local account of the endpoint with this NAME.
    Local(String),
    /// The existing account that an O6 with this canonical name counts on, else the
    /// local account with this NAME.
    StringElseLocal(CanonicalName, String),
}

/// What decides whether an account a Windows endpoint reports is local.
#[derive(Default)]
pub(super) struct WindowsHost {
    is_domain_controller: bool,
    /// The host names of the endpoint as they are compared.
    names: BTreeSet<String>,
}

/// The names, in uppercase, of the users of a Linux endpoint; `None` without a
/// usable, complete user table.
pub(super) type LinuxUsers = Option<HashSet<String>>;

/// The accounts one application of a customer's host observations finds and
/// creates, with what it has read for that.
pub(super) struct HostAccounts<'a> {
    dai: &'a Dai<'a>,
    txn: &'a Txn<'a>,
    snapshot: Snapshot<'a>,
    customer: u32,
    settings: DaiSettings,
    now: i64,
    windows: HashMap<Uuid, WindowsHost>,
    linux: HashMap<Uuid, LinuxUsers>,
    /// What the records of the domain controller log of each endpoint are worth.
    beliefs: HashMap<Uuid, DcBelief>,
    /// The DNS name of the domain of each domain SID looked up, if it is known.
    domains: HashMap<String, Option<String>>,
}

impl<'a> HostAccounts<'a> {
    /// Reads the customer's guard and settings for update within `txn`, for an
    /// application at `now`.
    ///
    /// Returns `None` if the customer has no settings. It has observations only
    /// while its deletion, which deletes the settings first, is unfinished, and
    /// an account created then would be left.
    pub(super) fn new(
        dai: &'a Dai<'a>,
        txn: &'a Txn<'a>,
        customer: u32,
        now: i64,
    ) -> Result<Option<Self>> {
        let Some(settings) = dai.stored_host_settings(txn, customer)? else {
            return Ok(None);
        };
        Ok(Some(Self {
            dai,
            txn,
            snapshot: dai.db.snapshot(),
            customer,
            settings,
            now,
            windows: HashMap::new(),
            linux: HashMap::new(),
            beliefs: HashMap::new(),
            domains: HashMap::new(),
        }))
    }

    /// Applies the observation `row` of `endpoint`: a logon that started, or one
    /// over the network, finds the account it names, or creates it unless the
    /// daily cap of the endpoint refuses that. Any other changes nothing. Returns
    /// the account, whose row is written.
    pub(super) fn apply(&mut self, endpoint: Uuid, row: &ObservationRow) -> Result<Option<Uuid>> {
        let DaiHostObservationBody::Logon {
            os,
            way,
            phase,
            account: reported,
            ..
        } = &row.body
        else {
            return Ok(None);
        };
        if *phase != DaiHostLogonPhase::Start && *way != DaiHostLogonWay::Network {
            return Ok(None);
        }
        let named = match os {
            DaiHostOsFamily::Windows => self.named_by_windows(endpoint, reported)?,
            DaiHostOsFamily::Linux => self.named_by_linux(endpoint, reported)?,
        };
        match named {
            Some(named) => self.take(endpoint, named, reported, row),
            None => Ok(None),
        }
    }

    /// Finds the domain account `canonical`, which a ticket in the domain controller
    /// log of `endpoint`, stored as `row`, names as `reported`, or creates it, as
    /// [`apply`](Self::apply) does.
    pub(super) fn apply_ticket(
        &mut self,
        endpoint: Uuid,
        canonical: CanonicalName,
        reported: &HostAccountName,
        row: &ObservationRow,
    ) -> Result<Option<Uuid>> {
        self.take(endpoint, Named::Domain(canonical), reported, row)
    }

    /// Returns the account `named`, which the observation `row` of `endpoint`
    /// reports as `reported`, with that as a form and its times widened, creating
    /// it if there is none and the daily cap of the endpoint allows it.
    fn take(
        &mut self,
        endpoint: Uuid,
        named: Named,
        reported: &HostAccountName,
        row: &ObservationRow,
    ) -> Result<Option<Uuid>> {
        let (dai, txn, customer) = (self.dai, self.txn, self.customer);
        let form = reported.name.trim();
        let (first, last) = (row.first_seen, row.last_seen);
        if let Some(account) = self.existing(endpoint, &named)? {
            dai.widen_account(txn, customer, account, form, first, last)?;
            return Ok(Some(account));
        }
        if caps_account_creation(&self.settings, self.now) {
            let cap = match self.belief(endpoint)? {
                DcBelief::Confirmed => DC_ACCOUNT_CAP,
                DcBelief::Ignored | DcBelief::Unchecked | DcBelief::Undecided => ACCOUNT_CAP,
            };
            let date = date_of(self.now)?;
            if !dai.take_endpoint_account_creation(txn, customer, endpoint, date, cap)? {
                return Ok(None);
            }
        }
        let account = match named {
            Named::Existing(account) => account,
            Named::Domain(canonical) => {
                dai.create_account(txn, customer, &canonical, first, last)?
            }
            Named::Local(name) => {
                dai.create_local_account(txn, customer, endpoint, (name, form), (first, last))?
            }
        };
        Ok(Some(account))
    }

    /// Returns the account the Linux `endpoint` reports as `reported`, if it
    /// exists, changing nothing.
    pub(super) fn find_linux(
        &mut self,
        endpoint: Uuid,
        reported: &HostAccountName,
    ) -> Result<Option<Uuid>> {
        match self.named_by_linux(endpoint, reported)? {
            Some(named) => self.existing(endpoint, &named),
            None => Ok(None),
        }
    }

    /// Returns the account `named`, which an observation of `endpoint` names, if
    /// it exists.
    fn existing(&self, endpoint: Uuid, named: &Named) -> Result<Option<Uuid>> {
        let (dai, txn, customer) = (self.dai, self.txn, self.customer);
        match named {
            Named::Existing(account) => Ok(Some(*account)),
            Named::Domain(canonical) => dai.account_named(txn, customer, &canonical.name),
            Named::Local(name) => dai.local_account_named(txn, customer, endpoint, name),
        }
    }

    /// Returns what the records of the domain controller log of `endpoint` are
    /// worth, decided the first time.
    ///
    /// The caller has read the row of the endpoint and the head of its os table for
    /// update before [`new`](Self::new).
    pub(super) fn belief(&mut self, endpoint: Uuid) -> Result<DcBelief> {
        if let Some(belief) = self.beliefs.get(&endpoint) {
            return Ok(*belief);
        }
        let (dai, settings) = (self.dai, &self.settings);
        let belief = dai.dc_belief(&self.snapshot, self.customer, endpoint, settings, self.now)?;
        self.beliefs.insert(endpoint, belief);
        Ok(belief)
    }

    /// Returns the customer's settings.
    pub(super) fn settings(&self) -> &DaiSettings {
        &self.settings
    }

    /// Returns whether `map` has a row under `key`.
    pub(super) fn exists(&self, map: &Map<'_>, key: &[u8]) -> Result<bool> {
        Ok(self
            .snapshot
            .value(map, key)
            .context("cannot read DAI tables")?
            .is_some())
    }

    /// Returns the last boot of `endpoint` by its os table, or `None` if it has
    /// no usable one.
    pub(super) fn last_boot(&self, endpoint: Uuid) -> Result<Option<i64>> {
        let is_usable = self
            .usable_tables(endpoint)?
            .iter()
            .any(|head| head.table == DaiHostTable::Os);
        if !is_usable {
            return Ok(None);
        }
        self.dai
            .host_last_boot(&self.snapshot, self.customer, endpoint)
    }

    /// Returns the account a Windows endpoint reports as `reported`, by the
    /// first rule that applies, or `None` if the name names none.
    fn named_by_windows(
        &mut self,
        endpoint: Uuid,
        reported: &HostAccountName,
    ) -> Result<Option<Named>> {
        let realm = self.known_domain(reported)?;
        // Most accounts need nothing of the host.
        let host = match realm {
            None if !is_of_service(reported) => Some(self.windows_host(endpoint)?),
            _ => None,
        };
        let named = by_windows(reported, realm.as_deref(), host);
        named.map(|named| self.mapped(named)).transpose()
    }

    /// Returns the account a Linux endpoint reports as `reported`, by the first
    /// rule that applies, or `None` if the name names none.
    fn named_by_linux(
        &mut self,
        endpoint: Uuid,
        reported: &HostAccountName,
    ) -> Result<Option<Named>> {
        let realm = self.known_domain(reported)?;
        let users = match realm {
            None if !has_domain(reported) => self.linux_users(endpoint)?,
            _ => &None,
        };
        let named = by_linux(reported, realm.as_deref(), users);
        named.map(|named| self.mapped(named)).transpose()
    }

    /// Returns the account `reported` stands for, with the `NetBIOS` mapping of its
    /// domain, which is applied last.
    fn mapped(&self, reported: Reported) -> Result<Named> {
        let (dai, txn, customer) = (self.dai, self.txn, self.customer);
        Ok(match reported {
            Reported::Known(canonical) => Named::Domain(canonical),
            Reported::Domain(unmapped) => Named::Domain(dai.mapped_name(txn, customer, unmapped)?),
            Reported::Local(name) => Named::Local(name),
            Reported::StringElseLocal(canonical, name) => dai
                .account_of_string(txn, customer, &canonical)?
                .map_or(Named::Local(name), Named::Existing),
        })
    }

    /// Returns the canonical name of the domain account that a ticket of the kind
    /// `ticket` in the log of a domain controller reports as `reported`, or `None`
    /// if the name names none.
    ///
    /// The domain of a service ticket, and any with a dot, is a realm, and the name
    /// is that of an O4. Otherwise it is that of an O5. It is never local: a domain
    /// controller has no local accounts, whatever its host name is.
    pub(super) fn named_by_ticket(
        &mut self,
        reported: &HostAccountName,
        ticket: DaiHostTicket,
    ) -> Result<Option<CanonicalName>> {
        if let Some(realm) = self.known_domain(reported)? {
            return Ok(in_known_domain(reported, &realm));
        }
        let domain = windows_domain(reported);
        let source = if ticket == DaiHostTicket::Service || domain.contains('.') {
            TextSource::Kerberos { realm: domain }
        } else {
            TextSource::Ntlm { domain }
        };
        canonical_name(&reported.name, source)
            .map(|unmapped| self.dai.mapped_name(self.txn, self.customer, unmapped))
            .transpose()
    }

    /// Returns the DNS name of the domain the SID of `reported` is of, or `None`
    /// without a SID or if the domain is not known.
    fn known_domain(&mut self, reported: &HostAccountName) -> Result<Option<String>> {
        let Some(sid) = reported.sid.as_deref().and_then(domain_of_sid) else {
            return Ok(None);
        };
        if let Some(name) = self.domains.get(sid) {
            return Ok(name.clone());
        }
        let stored = self.dai.domain_in(self.txn, self.customer, sid)?;
        let name = stored.map(|stored| stored.name);
        self.domains.insert(sid.to_string(), name.clone());
        Ok(name)
    }

    // ---- What is stored of an endpoint ----

    /// Returns what decides about the accounts of the Windows `endpoint`, read
    /// the first time.
    fn windows_host(&mut self, endpoint: Uuid) -> Result<&WindowsHost> {
        if !self.windows.contains_key(&endpoint) {
            let host = self.read_windows_host(endpoint)?;
            self.windows.insert(endpoint, host);
        }
        Ok(self
            .windows
            .get(&endpoint)
            .expect("the endpoint was inserted above"))
    }

    fn read_windows_host(&self, endpoint: Uuid) -> Result<WindowsHost> {
        let heads = self.usable_tables(endpoint)?;
        self.dai
            .windows_host_seen_by(&self.snapshot, (self.customer, endpoint), &heads)
    }

    /// Returns the users of the Linux `endpoint`, read the first time.
    fn linux_users(&mut self, endpoint: Uuid) -> Result<&LinuxUsers> {
        if !self.linux.contains_key(&endpoint) {
            let users = self.read_linux_users(endpoint)?;
            self.linux.insert(endpoint, users);
        }
        Ok(self
            .linux
            .get(&endpoint)
            .expect("the endpoint was inserted above"))
    }

    fn read_linux_users(&self, endpoint: Uuid) -> Result<LinuxUsers> {
        let is_complete = self
            .usable_tables(endpoint)?
            .iter()
            .any(|head| head.table == DaiHostTable::User && !head.partial);
        if !is_complete {
            return Ok(None);
        }
        let table = DaiHostTable::User;
        let id = DaiHostTableId { endpoint, table };
        Ok(
            match self
                .dai
                .host_table_rows(&self.snapshot, self.customer, id)?
            {
                DaiHostRows::User(rows) => Some(names_of_users(&rows)),
                _ => None,
            },
        )
    }

    fn usable_tables(&self, endpoint: Uuid) -> Result<Vec<TableHead>> {
        self.dai
            .usable_host_tables(&self.snapshot, (self.customer, endpoint), self.now)
    }
}

impl Dai<'_> {
    /// Returns the heads of the tables of `endpoint` that are usable at `now`: confirmed
    /// within the last [`TABLE_AGE`], and later than the time until which the
    /// endpoint's key last counted as duplicated.
    pub(super) fn usable_host_tables(
        &self,
        reader: &impl DaiRead,
        (customer, endpoint): (u32, Uuid),
        now: i64,
    ) -> Result<Vec<TableHead>> {
        let oldest = now.saturating_sub(TABLE_AGE);
        let duplicated_until = self.key_duplicated_until(reader, customer, endpoint)?;
        let mut heads = self.host_table_heads(reader, customer, endpoint)?;
        heads.retain(|head| {
            head.confirmed_at >= oldest
                && duplicated_until.is_none_or(|until| head.confirmed_at > until)
        });
        Ok(heads)
    }

    /// Returns what decides about the accounts of the Windows `endpoint`, whose usable
    /// tables have the heads `heads`. Of the tables it reads the rows of the os one.
    pub(super) fn windows_host_seen_by(
        &self,
        reader: &impl DaiRead,
        (customer, endpoint): (u32, Uuid),
        heads: &[TableHead],
    ) -> Result<WindowsHost> {
        let table = DaiHostTable::Os;
        let id = DaiHostTableId { endpoint, table };
        let is_domain_controller = heads.iter().any(|head| head.table == table)
            && match self.host_table_rows(reader, customer, id)? {
                DaiHostRows::Os(rows) => rows
                    .iter()
                    .any(|row| row.domain_role.as_deref() == Some(DOMAIN_CONTROLLER)),
                _ => false,
            };
        let enrolled = self
            .senta_endpoint_in(reader, endpoint)?
            .filter(|row| row.customer_id == customer)
            .map(|row| row.host_name);
        let sent = heads
            .iter()
            .max_by_key(|head| head.taken_at)
            .map(|head| head.host_name.clone());
        Ok(WindowsHost {
            is_domain_controller,
            names: [enrolled, sent]
                .into_iter()
                .flatten()
                .map(|name| compared_host_name(&name))
                .filter(|name| !name.is_empty())
                .collect(),
        })
    }
}

// ---- The rules ----

/// Returns the names of the rows of a user table of a Linux endpoint, as
/// [`LinuxUsers`] holds them.
pub(super) fn names_of_users(rows: &[DaiHostUserRow]) -> HashSet<String> {
    rows.iter()
        .filter_map(|row| local_name(&row.name))
        .collect()
}

/// Returns whether a Windows endpoint reports `reported` as an account of a Microsoft
/// service.
fn is_of_service(reported: &HostAccountName) -> bool {
    let domain = windows_domain(reported).to_ascii_uppercase();
    SERVICE_DOMAINS.contains(&domain.as_str())
}

/// Returns whether `reported` tells the domain of the account, beside its name or in it.
fn has_domain(reported: &HostAccountName) -> bool {
    let domain = reported.domain.as_deref().map_or("", str::trim);
    !domain.is_empty() || reported.name.contains(SEPARATORS)
}

/// Returns which account a Windows endpoint reports as `reported`, by the first rule
/// that applies, or `None` if the name names none. `realm` is the DNS name of the known
/// domain its SID is of, and `host` what is known of the endpoint, which is not needed
/// with a `realm` or for an account of a service.
pub(super) fn by_windows(
    reported: &HostAccountName,
    realm: Option<&str>,
    host: Option<&WindowsHost>,
) -> Option<Reported> {
    if let Some(realm) = realm {
        return in_known_domain(reported, realm).map(Reported::Known);
    }
    let name = reported.name.as_str();
    let domain = windows_domain(reported);
    if is_of_service(reported) {
        return CanonicalName::of_domain(domain, name).map(Reported::Domain);
    }
    let is_local = host.is_some_and(|host| {
        !host.is_domain_controller
            && if domain.is_empty() {
                !name.contains(SEPARATORS)
            } else {
                host.names.contains(&domain.to_ascii_uppercase())
            }
    });
    if is_local {
        return local_name(name).map(Reported::Local);
    }
    canonical_name(name, TextSource::Ntlm { domain }).map(Reported::Domain)
}

/// Returns which account a Linux endpoint with the users `users` reports as
/// `reported`, by the first rule that applies, or `None` if the name names none.
/// `realm` is as for [`by_windows`].
pub(super) fn by_linux(
    reported: &HostAccountName,
    realm: Option<&str>,
    users: &LinuxUsers,
) -> Option<Reported> {
    if let Some(realm) = realm {
        return in_known_domain(reported, realm).map(Reported::Known);
    }
    let name = reported.name.as_str();
    if has_domain(reported) {
        let domain = reported.domain.as_deref().map_or("", str::trim);
        return canonical_name(name, TextSource::Ntlm { domain }).map(Reported::Domain);
    }
    let local = local_name(name)?;
    let is_no_user = users.as_ref().is_some_and(|users| !users.contains(&local));
    Some(
        match canonical_name(name, TextSource::AccountString).filter(|_| is_no_user) {
            Some(canonical) => Reported::StringElseLocal(canonical, local),
            None => Reported::Local(local),
        },
    )
}

/// Returns the domain a Windows endpoint reports for `reported`, or an empty text
/// without one.
fn windows_domain(reported: &HostAccountName) -> &str {
    reported
        .domain
        .as_deref()
        .map(str::trim)
        .filter(|domain| *domain != NO_DOMAIN)
        .unwrap_or_default()
}

/// Returns the canonical name of `reported` in the domain with the DNS name
/// `realm`, which its SID tells: whatever domain the name itself holds is left
/// out.
fn in_known_domain(reported: &HostAccountName, realm: &str) -> Option<CanonicalName> {
    canonical_name(&reported.name, TextSource::AccountString).map(|name| name.in_realm(realm))
}

/// Returns what of a host name counts: at most [`HOST_NAME_CHARS`] characters
/// before the first dot, in uppercase.
fn compared_host_name(name: &str) -> String {
    name.trim()
        .chars()
        .take_while(|c| *c != '.')
        .take(HOST_NAME_CHARS)
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_name_counts_up_to_its_first_dot_and_15_characters() {
        for (name, compared) in [
            ("pc01", "PC01"),
            (" Pc01.corp.example ", "PC01"),
            ("abcdefghijklmno", "ABCDEFGHIJKLMNO"),
            ("abcdefghijklmnop", "ABCDEFGHIJKLMNO"),
            ("abcdefghijklmnop.corp", "ABCDEFGHIJKLMNO"),
            ("é1", "é1"),
            (".corp", ""),
            ("", ""),
        ] {
            assert_eq!(compared_host_name(name), compared, "{name:?}");
        }
    }
}
