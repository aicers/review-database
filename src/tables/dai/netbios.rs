//! Learning which `NetBIOS` domain names which Kerberos realm, the operator's
//! `NetBIOS` realm table, and what a confirmed mapping does to the accounts.
//!
//! Three column families hold them:
//!
//! - `dai netbios pending`: the authenticated NTLM and Kerberos logons of
//!   each address awaiting a partner, keyed by (customer, site, IP, slot
//!   start, kind);
//! - `dai netbios realms`: the operator's realm of each `NetBIOS` domain, if
//!   any, and the realms learned for it with the hashes of their distinct
//!   users, keyed by (customer, domain);
//! - `dai account aliases`: the current account of each account id merged
//!   away, keyed by (customer, old account id).
//!
//! Every key starts with the customer id, so a prefix read by customer id
//! returns exactly that customer's rows.
//!
//! A *learning* is decided from an O5 or O4 as it is applied, never by a
//! recomputation of bindings, and only proposes: an account changes only
//! when [`Dai::replace_netbios_realms`] stores an operator mapping, which
//! renames or merges the accounts of the domain in the same transaction. A
//! domain with a mapping or a proposed realm is *known*, and only a successful
//! O5 of a known domain creates an account.
//!
//! # Concurrency
//!
//! A replacement increments the customer's site policy guard and writes its
//! settings, which every slot application reads for update first, so an
//! application that read them before the replacement committed conflicts
//! with it and, retried, names its accounts by the new mappings. An
//! application that commits first is seen by the replacement because each
//! of its writes that the replacement acts on also writes a row the
//! replacement reads for update before its scans: creating a `DOMAIN\NAME`
//! account writes the realms row of DOMAIN, and every logon, account
//! evidence, used device or evidence row naming an account writes that
//! account's row.
//!
//! An application of host observations does the same: it reads the guard for
//! update first, maps the domain accounts it names, and creates them as above.
//! It teaches no mapping. A session or a SID it adds writes the row of its account,
//! like a logon. The local accounts of endpoints have no domain, so no
//! mapping changes one, also one of a domain equal to an endpoint's host name.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::IpAddr,
};

use anyhow::{Context, Result, bail};
use aws_lc_rs::digest;
use review_protocol::types::DaiObservationKind;
use rocksdb::IteratorMode;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Dai, DaiConfigError, DaiRead, KeyReader, KeyWriter, ROWS_PER_TRANSACTION, Txn,
    account::{
        AccountKind, AccountRow, LogonRow, MAX_FORMS, account_evidence_key, account_key,
        decode_account_evidence_key, decode_account_key, decode_logon_key, logon_key, name_key,
    },
    account_change::{AccountChange, AccountEdits, ChangeOrigin},
    customer_key,
    device::{EvidenceRow, decode_evidence_key},
    retention::HistoryStarts,
};

/// One minute, in nanoseconds.
const MINUTE: i64 = 60 * 1_000_000_000;
/// The largest distance between the slot starts of an NTLM logon and a
/// Kerberos logon that pair: 10 minutes.
const PAIR_WINDOW: i64 = 10 * MINUTE;
/// The longest time from a slot start to the application of an observation
/// of the slot that still learns: 1 hour.
pub(super) const LATE_LIMIT: i64 = 60 * MINUTE;
/// The time after its slot start at which a pending logon is deleted: 1
/// hour 10 minutes, the late limit and the pairing window, so a logon
/// applied at the late limit still finds every logon it may pair with.
const PENDING_AGE: i64 = LATE_LIMIT + PAIR_WINDOW;
/// The fewest distinct users a learned realm needs to be proposed.
const PROPOSAL_MIN_USERS: usize = 2;
/// The most distinct users a learned (domain, realm) counts.
const MAX_REALM_USERS: usize = 64;
/// The most logons a pending row holds: the users of one kind one address
/// logged on with in one slot, each with its binding.
const MAX_PENDING_LOGONS: usize = 64;
/// The number of bytes of a stored user-name hash.
const USER_HASH_LEN: usize = 16;
/// The `NetBIOS` domain that means "this computer". An O5 of it teaches nothing
/// and creates no account, and no operator mapping of it applies to an O5.
pub(super) const THIS_COMPUTER: &str = ".";
/// The characters a domain or realm of the `NetBIOS` realm table may not hold.
const FORBIDDEN_REALM_CHARS: [char; 3] = ['\\', '@', '='];

/// An entry of a customer's `NetBIOS` realm table: the operator's confirmation
/// that the `NetBIOS` domain `domain` is the Kerberos realm `realm`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiNetbiosRealm {
    /// The `NetBIOS` domain, trimmed and ASCII-uppercased when stored. A
    /// mapping of `.`, which means "this computer", is not applied to an O5.
    pub domain: String,
    /// The Kerberos realm, trimmed and ASCII-uppercased when stored.
    pub realm: String,
}

/// A customer's `NetBIOS` realm table, what was learned for it, and its
/// revision.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DaiNetbiosRealms {
    /// The operator mappings, ordered by domain.
    pub entries: Vec<DaiNetbiosRealm>,
    /// Every learned (domain, realm), ordered by domain and then realm.
    pub learned: Vec<DaiNetbiosLearned>,
    /// The `NetBIOS` realm table revision of the customer's settings,
    /// [`DaiSettings::netbios_revision`](crate::DaiSettings::netbios_revision).
    pub revision: u64,
}

/// A (`NetBIOS` domain, Kerberos realm) learned from logons pairing them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiNetbiosLearned {
    /// The `NetBIOS` domain.
    pub domain: String,
    /// The Kerberos realm.
    pub realm: String,
    /// The number of distinct users whose logons paired the two, at most 64.
    pub users: u32,
    /// Whether the realm is proposed for the domain: it has at least 2
    /// users and more than every other realm learned for the domain. While one
    /// is, a successful NTLM logon of the domain creates its account.
    pub proposed: bool,
    /// The earliest slot start of a pair, in nanoseconds since the UNIX
    /// epoch.
    pub first_seen: i64,
    /// The latest slot start of a pair, in nanoseconds since the UNIX epoch.
    pub last_seen: i64,
}

/// The kind of a pending logon, the byte its key holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PendingKind {
    /// A successful O5, of a `DOMAIN\NAME`.
    Ntlm,
    /// An accepted O4, of a `NAME@REALM`.
    Kerberos,
}

impl PendingKind {
    fn number(self) -> u8 {
        match self {
            Self::Ntlm => 0,
            Self::Kerberos => 1,
        }
    }

    fn from_number(number: u8) -> Result<Self> {
        match number {
            0 => Ok(Self::Ntlm),
            1 => Ok(Self::Kerberos),
            _ => bail!("unknown DAI NetBIOS pending kind {number}"),
        }
    }

    fn other(self) -> Self {
        match self {
            Self::Ntlm => Self::Kerberos,
            Self::Kerberos => Self::Ntlm,
        }
    }
}

/// A logon of a `dai netbios pending` row.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct PendingLogon {
    /// The domain of an NTLM logon, or the realm of a Kerberos one.
    pub(super) name: String,
    /// The user, the name part.
    pub(super) user: String,
    /// The device of the binding covering the logon.
    pub(super) device: Uuid,
    /// The start of that binding.
    pub(super) binding_start: i64,
}

/// A `dai netbios realms` row.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct RealmsRow {
    /// The operator's realm of the domain, if any.
    pub(super) mapping: Option<String>,
    /// The realms learned for the domain.
    pub(super) learned: BTreeMap<String, LearnedRealm>,
}

impl RealmsRow {
    fn is_empty(&self) -> bool {
        self.mapping.is_none() && self.learned.is_empty()
    }

    /// Returns whether the domain is known: it has an operator mapping, or a
    /// realm is proposed for it now.
    pub(super) fn is_known(&self) -> bool {
        self.mapping.is_some() || self.learned.keys().any(|realm| self.proposes(realm))
    }

    /// Returns whether `realm` is proposed for the domain: it has at least
    /// [`PROPOSAL_MIN_USERS`] users and more than every other learned realm.
    fn proposes(&self, realm: &str) -> bool {
        let Some(users) = self.learned.get(realm).map(|learned| learned.users.len()) else {
            return false;
        };
        users >= PROPOSAL_MIN_USERS
            && self
                .learned
                .iter()
                .all(|(other, learned)| other == realm || learned.users.len() < users)
    }
}

/// A realm learned for a domain.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct LearnedRealm {
    /// The hashes of the distinct users that paired, at most
    /// [`MAX_REALM_USERS`].
    pub(super) users: BTreeSet<[u8; USER_HASH_LEN]>,
    pub(super) first_seen: i64,
    pub(super) last_seen: i64,
}

/// A `dai account aliases` row: the account an id merged away now is.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct AccountAliasRow {
    /// The current account.
    pub(super) current: Uuid,
    /// When the alias was written, by the merge that made it.
    pub(super) changed: i64,
}

// ---- Keys ----

fn pending_key(customer: u32, site: &str, ip: IpAddr, slot: i64, kind: PendingKind) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .str(site)
        .ip(ip)
        .i64(slot)
        .byte(kind.number())
        .finish()
}

/// Decodes the key of a `dai netbios pending` row into its slot start and
/// kind.
pub(super) fn decode_pending_key(key: &[u8]) -> Result<(i64, PendingKind)> {
    let mut reader = KeyReader::new(key);
    reader.u32()?;
    reader.str()?;
    reader.ip()?;
    let slot = reader.i64()?;
    let kind = PendingKind::from_number(reader.byte()?)?;
    reader.finish()?;
    Ok((slot, kind))
}

fn realms_key(customer: u32, domain: &str) -> Vec<u8> {
    name_key(customer, domain)
}

/// Decodes a (customer, name) key: one of `dai netbios realms`, whose name is
/// a domain, or of `dai account names`.
fn decode_name_key(key: &[u8]) -> Result<(u32, String)> {
    let mut reader = KeyReader::new(key);
    let customer = reader.u32()?;
    let domain = reader.str()?;
    reader.finish()?;
    Ok((customer, domain))
}

/// Returns the key of the `dai account aliases` row of the old id `account`.
pub(super) fn account_alias_key(customer: u32, account: Uuid) -> Vec<u8> {
    account_key(customer, account)
}

/// Returns the stored hash of the user name `user`: the first
/// [`USER_HASH_LEN`] bytes of its SHA-256.
fn user_hash(user: &str) -> [u8; USER_HASH_LEN] {
    *digest::digest(&digest::SHA256, user.as_bytes())
        .as_ref()
        .first_chunk::<USER_HASH_LEN>()
        .expect("a SHA-256 digest is 32 bytes long")
}

/// Checks the entries of a `NetBIOS` realm table and returns their mappings,
/// trimmed and ASCII-uppercased, by domain.
fn normalize_entries(
    entries: &[DaiNetbiosRealm],
) -> Result<BTreeMap<String, String>, DaiConfigError> {
    let mut mappings = BTreeMap::new();
    for entry in entries {
        let domain = entry.domain.trim();
        let realm = entry.realm.trim();
        if domain.is_empty()
            || realm.is_empty()
            || domain.contains(FORBIDDEN_REALM_CHARS)
            || realm.contains(FORBIDDEN_REALM_CHARS)
        {
            return Err(DaiConfigError::InvalidNetbiosRealm {
                domain: entry.domain.clone(),
                realm: entry.realm.clone(),
            });
        }
        let domain = domain.to_ascii_uppercase();
        if mappings.contains_key(&domain) {
            return Err(DaiConfigError::DuplicateNetbiosDomain { domain });
        }
        mappings.insert(domain, realm.to_ascii_uppercase());
    }
    Ok(mappings)
}

impl Dai<'_> {
    // ---- Learning, within slot application ----

    /// Returns the operator's realm of the `NetBIOS` domain `domain` as `reader`
    /// sees it.
    ///
    /// The read is not tracked: a caller that writes read the customer's site policy
    /// guard for update first, which a replacement of the table increments,
    /// so a replacement committing after that read conflicts with the
    /// caller anyway. Tracking the row would also make every application
    /// naming an account of the domain conflict with every concurrent one
    /// that learns a pair for it, which writes the same row.
    pub(super) fn netbios_mapping(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        domain: &str,
    ) -> Result<Option<String>> {
        Ok(self.netbios_realms_row(reader, customer, domain)?.mapping)
    }

    /// Returns the realms row of the `NetBIOS` domain `domain` as `reader` sees
    /// it, an empty one if there is none. The read is not tracked, as that of
    /// [`netbios_mapping`](Self::netbios_mapping).
    pub(super) fn netbios_realms_row(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        domain: &str,
    ) -> Result<RealmsRow> {
        let key = realms_key(customer, domain);
        Ok(Self::value_in(reader, &self.netbios_realms, &key)?.unwrap_or_default())
    }

    /// Writes, within `txn`, the realms row of `domain` as it is, so a
    /// replacement of the `NetBIOS` realm table that read it conflicts with
    /// this transaction: deleting it again where there is none, since a
    /// delete is a write too and leaves no empty row behind.
    pub(super) fn touch_netbios_domain(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        domain: &str,
    ) -> Result<()> {
        let key = realms_key(customer, domain);
        match Self::get_row::<RealmsRow>(txn, &self.netbios_realms, &key)? {
            Some(row) => Self::put_row(txn, &self.netbios_realms, &key, &row),
            None => Self::delete_row(txn, &self.netbios_realms, &key),
        }
    }

    /// Records, within `txn`, the logon `logon` of `kind` at (`site`, `ip`)
    /// in the slot starting at `slot`, and pairs it with every pending logon
    /// of the other kind at the address whose slot start is at most
    /// [`PAIR_WINDOW`] away, of the same user, device and binding start.
    ///
    /// The caller has read the address's IP state for update and writes it,
    /// as does every application recording a logon at the address, so the
    /// untracked scan of the address's pending logons conflicts with such a
    /// write.
    pub(super) fn learn_netbios_logon(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        (site, ip): (&str, IpAddr),
        slot: i64,
        kind: PendingKind,
        logon: &PendingLogon,
    ) -> Result<()> {
        let key = pending_key(customer, site, ip, slot, kind);
        let mut row: Vec<PendingLogon> =
            Self::get_row(txn, &self.netbios_pending, &key)?.unwrap_or_default();
        if !row.contains(logon) && row.len() < MAX_PENDING_LOGONS {
            row.push(logon.clone());
            Self::put_row(txn, &self.netbios_pending, &key, &row)?;
        }
        let prefix = || KeyWriter::default().u32(customer).str(site).ip(ip);
        let from = prefix().i64(slot.saturating_sub(PAIR_WINDOW)).finish();
        let to = prefix()
            .i64(slot.saturating_add(PAIR_WINDOW).saturating_add(1))
            .finish();
        let other = kind.other();
        for (key, value) in Self::scan_range(&self.netbios_pending, txn, &from, &to)? {
            let (other_slot, other_kind) = decode_pending_key(&key)?;
            if other_kind != other {
                continue;
            }
            let logons: Vec<PendingLogon> = super::super::deserialize(&value)?;
            for partner in logons.iter().filter(|partner| {
                partner.user == logon.user
                    && partner.device == logon.device
                    && partner.binding_start == logon.binding_start
            }) {
                let (domain, realm) = match kind {
                    PendingKind::Ntlm => (&logon.name, &partner.name),
                    PendingKind::Kerberos => (&partner.name, &logon.name),
                };
                self.add_netbios_pair(
                    txn,
                    customer,
                    (domain, realm),
                    &logon.user,
                    (slot.min(other_slot), slot.max(other_slot)),
                )?;
            }
        }
        Ok(())
    }

    /// Adds, within `txn`, the user `user` to the learned (`domain`,
    /// `realm`) unless it already counts [`MAX_REALM_USERS`] others, and
    /// widens its first and last seen times by `[first, last]`.
    fn add_netbios_pair(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        (domain, realm): (&str, &str),
        user: &str,
        (first, last): (i64, i64),
    ) -> Result<()> {
        let key = realms_key(customer, domain);
        let mut row: RealmsRow =
            Self::get_row(txn, &self.netbios_realms, &key)?.unwrap_or_default();
        let learned = row
            .learned
            .entry(realm.to_string())
            .or_insert_with(|| LearnedRealm {
                users: BTreeSet::new(),
                first_seen: first,
                last_seen: last,
            });
        if learned.users.len() < MAX_REALM_USERS {
            learned.users.insert(user_hash(user));
        }
        learned.first_seen = learned.first_seen.min(first);
        learned.last_seen = learned.last_seen.max(last);
        Self::put_row(txn, &self.netbios_realms, &key, &row)
    }

    // ---- The operator's table ----

    /// Returns the customer's `NetBIOS` realm table, what was learned and the
    /// revision, as
    /// [`Store::dai_netbios_realms`](crate::Store::dai_netbios_realms)
    /// describes, from one snapshot.
    pub(crate) fn netbios_realms(&self, customer_id: u32) -> Result<DaiNetbiosRealms> {
        let snapshot = self.db.snapshot();
        let prefix = customer_key(customer_id);
        let mut opts = rocksdb::ReadOptions::default();
        opts.set_iterate_range(rocksdb::PrefixRange(prefix.as_slice()));
        let mut realms = DaiNetbiosRealms::default();
        for entry in snapshot.iterator_cf_opt(self.netbios_realms.cf, opts, IteratorMode::Start) {
            let (key, value) = entry.context("cannot read DAI NetBIOS realms")?;
            let (_, domain) = decode_name_key(&key)?;
            let row: RealmsRow = super::super::deserialize(&value)?;
            for (realm, learned) in &row.learned {
                realms.learned.push(DaiNetbiosLearned {
                    domain: domain.clone(),
                    realm: realm.clone(),
                    users: u32::try_from(learned.users.len())
                        .context("a learned NetBIOS realm counts too many users")?,
                    proposed: row.proposes(realm),
                    first_seen: learned.first_seen,
                    last_seen: learned.last_seen,
                });
            }
            if let Some(realm) = row.mapping {
                realms.entries.push(DaiNetbiosRealm { domain, realm });
            }
        }
        realms.revision = snapshot
            .get_cf(self.settings.cf, &prefix)
            .context("cannot read DAI customer settings")?
            .map(|value| super::super::deserialize::<super::DaiSettings>(&value))
            .transpose()?
            .unwrap_or_default()
            .netbios_revision;
        Ok(realms)
    }

    /// Replaces the customer's `NetBIOS` realm table with `entries`, given the
    /// expected `NetBIOS` realm table revision, and applies the mappings to
    /// the customer's accounts at the time `now`, in one transaction, as
    /// [`Store::replace_dai_netbios_realms`](crate::Store::replace_dai_netbios_realms)
    /// describes. Returns the new revision.
    pub(crate) fn replace_netbios_realms(
        &self,
        customer_id: u32,
        expected_revision: u64,
        entries: &[DaiNetbiosRealm],
        now: i64,
    ) -> Result<u64> {
        self.write(|txn| {
            self.lock_customer(txn, customer_id)?;
            let mut settings = self.stored_settings(txn, customer_id)?.unwrap_or_default();
            if settings.netbios_revision != expected_revision {
                return Err(DaiConfigError::StaleRevision {
                    stored: settings.netbios_revision,
                }
                .into());
            }
            let mappings = normalize_entries(entries)?;
            let mut domains: BTreeSet<String> = mappings.keys().cloned().collect();
            for (key, _) in Self::scan(&self.netbios_realms, txn, &customer_key(customer_id))? {
                domains.insert(decode_name_key(&key)?.1);
            }
            // Each row is read for update before the accounts are scanned: an
            // application creating an account of the domain writes it.
            for domain in &domains {
                let key = realms_key(customer_id, domain);
                let mut row: RealmsRow =
                    Self::get_row(txn, &self.netbios_realms, &key)?.unwrap_or_default();
                row.mapping = mappings.get(domain).cloned();
                if row.is_empty() {
                    Self::delete_row(txn, &self.netbios_realms, &key)?;
                } else {
                    Self::put_row(txn, &self.netbios_realms, &key, &row)?;
                }
            }
            settings.netbios_revision = settings.netbios_revision.wrapping_add(1);
            self.put_settings(txn, customer_id, &settings)?;
            self.apply_netbios_mappings(txn, customer_id, &mappings, now)?;
            #[cfg(test)]
            run_netbios_replaced_hook(self.db);
            Ok(settings.netbios_revision)
        })
    }

    /// Renames, within `txn`, each `DOMAIN\NAME` account of a domain
    /// `mappings` maps to a realm R to `NAME@R`, or merges it into the
    /// `NAME@R` account if there is one, at the time `now`.
    fn apply_netbios_mappings(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        mappings: &BTreeMap<String, String>,
        now: i64,
    ) -> Result<()> {
        if mappings.is_empty() {
            return Ok(());
        }
        let mut edits = AccountEdits::new(customer, now, ChangeOrigin::Mapping);
        let mut merged = HashMap::new();
        for (key, value) in Self::scan(&self.account_names, txn, &customer_key(customer))? {
            let (_, name) = decode_name_key(&key)?;
            let Some(realm) = name
                .split_once('\\')
                .and_then(|(domain, _)| mappings.get(domain.trim()))
            else {
                continue;
            };
            let account: Uuid = super::super::deserialize(&value)?;
            let Some(row) =
                Self::get_row::<AccountRow>(txn, &self.accounts, &account_key(customer, account))?
            else {
                continue;
            };
            // Only a `DOMAIN\NAME`: an LDAP DN holding `\` is a bare NAME, and
            // the account of an endpoint has no domain.
            if row.local_endpoint().is_some()
                || row.name != name
                || row.realm_form
                || row.name == row.name_part
            {
                continue;
            }
            let renamed = format!("{}@{realm}", row.name_part);
            match self.account_named(txn, customer, &renamed)? {
                None => self.rename_account(txn, customer, (account, row), renamed, &edits)?,
                Some(survivor) => {
                    let merging = (account, &row);
                    self.merge_account(txn, customer, merging, survivor, now, &mut edits)?;
                    merged.insert(account, survivor);
                }
            }
        }
        edits.finish(self, txn)?;
        if merged.is_empty() {
            return Ok(());
        }
        self.repoint_account_references(txn, customer, &merged)
    }

    /// Renames, within `txn`, the account `account` of the row `row` to
    /// `name`, a `NAME@REALM` no account has, keeping its id and its
    /// bare-name index entry.
    fn rename_account(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        (account, mut row): (Uuid, AccountRow),
        name: String,
        edits: &AccountEdits,
    ) -> Result<()> {
        Self::delete_row(txn, &self.account_names, &name_key(customer, &row.name))?;
        Self::put_row(
            txn,
            &self.account_names,
            &name_key(customer, &name),
            &account,
        )?;
        let change = AccountChange::RenamedByMapping {
            before: std::mem::replace(&mut row.name, name.clone()),
            after: name,
        };
        edits.append(self, txn, (account, &mut row), change, None)?;
        row.realm_form = true;
        row.revision = row.revision.wrapping_add(1);
        row.machine_device = self.linked_device(txn, customer, &row)?;
        Self::put_row(txn, &self.accounts, &account_key(customer, account), &row)
    }

    /// Merges, within `txn`, the account `account` of the row `row` into the
    /// account `survivor` at the time `now`: moves its logons, its sessions, its
    /// privileged groups and the devices it used, widens and writes the survivor,
    /// deletes the account with its name index entries and writes its alias. Its
    /// changes stay under its own id. The survivor keeps its operator value, or takes
    /// that of the account if it has none. Its account evidence, its
    /// SIDs, the check matches and the evidence rows naming it and the aliases pointing
    /// at it are moved by
    /// [`repoint_account_references`](Self::repoint_account_references).
    fn merge_account(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        (account, row): (Uuid, &AccountRow),
        survivor: Uuid,
        now: i64,
        edits: &mut AccountEdits,
    ) -> Result<()> {
        let survivor_key = account_key(customer, survivor);
        let Some(mut kept) = Self::get_row::<AccountRow>(txn, &self.accounts, &survivor_key)?
        else {
            bail!("a DAI account name index entry of customer {customer} has no account");
        };
        for form in &row.forms {
            if kept.forms.len() >= MAX_FORMS {
                break;
            }
            if !kept.forms.contains(form) {
                kept.forms.push(form.clone());
            }
        }
        kept.first_seen = kept.first_seen.min(row.first_seen);
        kept.last_seen = kept.last_seen.max(row.last_seen);
        edits.note(survivor, &kept, None);
        let discarded = if kept.operator_privilege.is_some() {
            row.operator_privilege
        } else {
            kept.operator_privilege = row.operator_privilege;
            None
        };
        kept.memberships.extend(row.memberships.iter().cloned());
        let change = AccountChange::Merged {
            account,
            name: row.name.clone(),
            discarded,
        };
        edits.append(self, txn, (survivor, &mut kept), change, None)?;
        kept.revision = kept.revision.wrapping_add(1);
        kept.machine_device = self.linked_device(txn, customer, &kept)?;
        Self::put_row(txn, &self.accounts, &survivor_key, &kept)?;

        for (key, _) in Self::scan(&self.logons, txn, &account_key(customer, account))? {
            let Some(moved) = Self::get_row::<LogonRow>(txn, &self.logons, &key)? else {
                continue;
            };
            let (_, mut target) = decode_logon_key(&key)?;
            target.account = survivor;
            let target = logon_key(customer, &target);
            let combined = match Self::get_row::<LogonRow>(txn, &self.logons, &target)? {
                Some(stored) => LogonRow {
                    success: stored.success.saturating_add(moved.success),
                    failure: stored.failure.saturating_add(moved.failure),
                    unknown: stored.unknown.saturating_add(moved.unknown),
                    first_seen: stored.first_seen.min(moved.first_seen),
                    last_seen: stored.last_seen.max(moved.last_seen),
                },
                None => moved,
            };
            Self::put_row(txn, &self.logons, &target, &combined)?;
            Self::delete_row(txn, &self.logons, &key)?;
        }

        self.repoint_account_devices(txn, customer, account, survivor)?;
        self.repoint_account_sessions(txn, customer, account, survivor)?;

        self.delete_account(txn, customer, account, row)?;
        Self::put_row(
            txn,
            &self.account_aliases,
            &account_alias_key(customer, account),
            &AccountAliasRow {
                current: survivor,
                changed: now,
            },
        )
    }

    /// Moves, within `txn`, every account evidence row, SID, check match, evidence row
    /// logon key and alias of the customer naming an account `merged` maps to the
    /// account it was merged into.
    ///
    /// Each row is read for update again before it is changed; one written
    /// after the scan also wrote the account it names, which the merge read
    /// for update before.
    fn repoint_account_references(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        merged: &HashMap<Uuid, Uuid>,
    ) -> Result<()> {
        self.repoint_radius_accounts(txn, customer, merged)?;
        let prefix = customer_key(customer);
        for (key, _) in Self::scan(&self.account_evidence, txn, &prefix)? {
            let row = decode_account_evidence_key(&key)?;
            let Some(survivor) = merged.get(&row.account) else {
                continue;
            };
            if Self::get_row::<()>(txn, &self.account_evidence, &key)?.is_none() {
                continue;
            }
            let address = (row.site.as_str(), row.ip);
            let target = account_evidence_key(customer, address, row.time, *survivor, row.source);
            Self::put_row(txn, &self.account_evidence, &target, &())?;
            Self::delete_row(txn, &self.account_evidence, &key)?;
        }
        self.repoint_account_sids(txn, customer, merged)?;
        self.repoint_account_matches(txn, customer, merged)?;

        let names_account = |row: &EvidenceRow| {
            row.logon
                .as_ref()
                .and_then(|logon| merged.get(&logon.account))
                .copied()
        };
        // The customer's evidence of every kind is iterated, keeping only the
        // keys of the rows to change rather than every row.
        let mut opts = rocksdb::ReadOptions::default();
        opts.set_iterate_range(rocksdb::PrefixRange(prefix.as_slice()));
        let mut naming = Vec::new();
        for entry in txn.iterator_cf_opt(self.evidence.cf, opts, IteratorMode::Start) {
            let (key, value) = entry.context("cannot read DAI evidence")?;
            if matches!(
                decode_evidence_key(&key)?.kind,
                DaiObservationKind::Kerberos
                    | DaiObservationKind::Ntlm
                    | DaiObservationKind::AccountString
            ) && names_account(&super::super::deserialize(&value)?).is_some()
            {
                naming.push(key);
            }
        }
        for key in naming {
            let Some(mut row) = Self::get_row::<EvidenceRow>(txn, &self.evidence, &key)? else {
                continue;
            };
            if let (Some(survivor), Some(logon)) = (names_account(&row), row.logon.as_mut()) {
                logon.account = survivor;
                Self::put_row(txn, &self.evidence, &key, &row)?;
            }
        }

        for (key, value) in Self::scan(&self.account_aliases, txn, &prefix)? {
            let alias: AccountAliasRow = super::super::deserialize(&value)?;
            if !merged.contains_key(&alias.current) {
                continue;
            }
            let Some(mut alias) =
                Self::get_row::<AccountAliasRow>(txn, &self.account_aliases, &key)?
            else {
                continue;
            };
            if let Some(survivor) = merged.get(&alias.current) {
                alias.current = *survivor;
                Self::put_row(txn, &self.account_aliases, &key, &alias)?;
            }
        }
        Ok(())
    }

    /// Returns the machine account device of the account of the row `row`:
    /// the device holding a machine account identifier equal to its
    /// canonical name, for a machine account of the form `NAME$@REALM`, as
    /// `txn` sees it.
    fn linked_device(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        row: &AccountRow,
    ) -> Result<Option<Uuid>> {
        if row.realm_form && row.kind == AccountKind::Machine {
            self.machine_account_holder(txn, customer, &row.name)
        } else {
            Ok(None)
        }
    }

    // ---- Retention ----

    /// Deletes the pending logons whose slot started more than 1 hour 10
    /// minutes before `now`, and the learned realms last seen before their
    /// customer's history in `starts`, with each realms row left with no
    /// operator mapping and no learned realm.
    pub(super) fn apply_netbios_retention(&self, now: i64, starts: &HistoryStarts) -> Result<()> {
        let oldest = now.saturating_sub(PENDING_AGE);
        self.delete_where(&self.netbios_pending, |key, _| {
            Ok(decode_pending_key(key)?.0 < oldest)
        })?;
        let stale = |row: &RealmsRow, long_ago: i64| {
            row.is_empty()
                || row
                    .learned
                    .values()
                    .any(|learned| learned.last_seen < long_ago)
        };
        let rows = self.scan_rows(&self.netbios_realms, &[], |key, value| {
            Ok(stale(
                &super::super::deserialize(value)?,
                starts.of_key(key)?,
            ))
        })?;
        for chunk in rows.chunks(ROWS_PER_TRANSACTION) {
            self.write(|txn| {
                for (key, _) in chunk {
                    let Some(mut row) = Self::get_row::<RealmsRow>(txn, &self.netbios_realms, key)?
                    else {
                        continue;
                    };
                    let long_ago = starts.of_key(key)?;
                    if !stale(&row, long_ago) {
                        continue;
                    }
                    row.learned
                        .retain(|_, learned| learned.last_seen >= long_ago);
                    if row.is_empty() {
                        Self::delete_row(txn, &self.netbios_realms, key)?;
                    } else {
                        Self::put_row(txn, &self.netbios_realms, key, &row)?;
                    }
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Deletes each alias changed before its customer's history in `starts`
    /// whose account was last seen before it too or no longer exists.
    ///
    /// The account is read for update, so evidence widening it after the
    /// read conflicts with the deletion.
    pub(super) fn expire_account_aliases(&self, starts: &HistoryStarts) -> Result<()> {
        let rows = self.scan_rows(&self.account_aliases, &[], |key, value| {
            let alias: AccountAliasRow = super::super::deserialize(value)?;
            Ok(alias.changed < starts.of_key(key)?)
        })?;
        for chunk in rows.chunks(ROWS_PER_TRANSACTION) {
            self.write(|txn| {
                for (key, _) in chunk {
                    let Some(alias) =
                        Self::get_row::<AccountAliasRow>(txn, &self.account_aliases, key)?
                    else {
                        continue;
                    };
                    let (customer, _) = decode_account_key(key)?;
                    let long_ago = starts.of(customer);
                    if alias.changed >= long_ago {
                        continue;
                    }
                    let current = Self::get_row::<AccountRow>(
                        txn,
                        &self.accounts,
                        &account_key(customer, alias.current),
                    )?;
                    if current.is_some_and(|row| row.last_seen >= long_ago) {
                        continue;
                    }
                    Self::delete_row(txn, &self.account_aliases, key)?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Returns the account every alias of `customer` points at, as `txn`
    /// sees them.
    pub(super) fn alias_targets_in(&self, txn: &Txn<'_>, customer: u32) -> Result<BTreeSet<Uuid>> {
        let mut targets = BTreeSet::new();
        for (_, value) in Self::scan(&self.account_aliases, txn, &customer_key(customer))? {
            let alias: AccountAliasRow = super::super::deserialize(&value)?;
            targets.insert(alias.current);
        }
        Ok(targets)
    }
}

#[cfg(test)]
thread_local! {
    /// A hook the tests run once, in the thread that set it, right before
    /// the next replacement of a `NetBIOS` realm table in that thread commits.
    static NETBIOS_REPLACED: std::cell::RefCell<Option<super::TestHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Sets the hook the next replacement of a `NetBIOS` realm table in this
/// thread runs before it commits.
#[cfg(test)]
pub(super) fn set_netbios_replaced_hook(hook: super::TestHook) {
    NETBIOS_REPLACED.with(|cell| *cell.borrow_mut() = Some(hook));
}

#[cfg(test)]
fn run_netbios_replaced_hook(db: &rocksdb::OptimisticTransactionDB) {
    if let Some(hook) = NETBIOS_REPLACED.with(|cell| cell.borrow_mut().take()) {
        hook(db);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(domain: &str, realm: &str) -> DaiNetbiosRealm {
        DaiNetbiosRealm {
            domain: domain.to_string(),
            realm: realm.to_string(),
        }
    }

    #[test]
    fn entries_are_trimmed_uppercased_and_checked() {
        assert_eq!(
            normalize_entries(&[entry(" corp ", " corp.local"), entry("Lab", "LAB.LOCAL")]),
            Ok(BTreeMap::from([
                ("CORP".to_string(), "CORP.LOCAL".to_string()),
                ("LAB".to_string(), "LAB.LOCAL".to_string()),
            ]))
        );
        for (domain, realm) in [
            ("", "R"),
            ("  ", "R"),
            ("D", " "),
            ("D\\X", "R"),
            ("D@X", "R"),
            ("D=X", "R"),
            ("D", "R\\X"),
            ("D", "R@X"),
            ("D", "R=X"),
        ] {
            assert_eq!(
                normalize_entries(&[entry(domain, realm)]),
                Err(DaiConfigError::InvalidNetbiosRealm {
                    domain: domain.to_string(),
                    realm: realm.to_string()
                }),
                "{domain:?} {realm:?}"
            );
        }
        assert_eq!(
            normalize_entries(&[entry("corp", "A"), entry(" CORP", "B")]),
            Err(DaiConfigError::DuplicateNetbiosDomain {
                domain: "CORP".to_string()
            })
        );
    }

    #[test]
    fn a_realm_is_proposed_with_two_users_and_no_equal_rival() {
        let learned = |users: u8| LearnedRealm {
            users: (0..users).map(|n| user_hash(&n.to_string())).collect(),
            first_seen: 0,
            last_seen: 0,
        };
        let row = |realms: &[(&str, u8)]| RealmsRow {
            mapping: None,
            learned: realms
                .iter()
                .map(|(realm, users)| ((*realm).to_string(), learned(*users)))
                .collect(),
        };
        assert!(row(&[("R", 2)]).proposes("R"));
        assert!(!row(&[("R", 1)]).proposes("R"));
        assert!(!row(&[("R", 2), ("S", 2)]).proposes("R"));
        assert!(!row(&[("R", 2), ("S", 3)]).proposes("R"));
        assert!(row(&[("R", 3), ("S", 2)]).proposes("R"));
        assert!(!row(&[("R", 3), ("S", 2)]).proposes("S"));
        assert!(!row(&[]).proposes("R"));
    }

    #[test]
    fn user_hashes_are_distinct_per_user() {
        assert_eq!(user_hash("ALICE"), user_hash("ALICE"));
        assert_ne!(user_hash("ALICE"), user_hash("BOB"));
    }

    #[test]
    fn pending_keys_round_trip_and_order_by_slot() {
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let key = pending_key(1, "s", ip, -5, PendingKind::Kerberos);
        assert_eq!(
            decode_pending_key(&key).unwrap(),
            (-5, PendingKind::Kerberos)
        );
        assert!(
            pending_key(1, "s", ip, -5, PendingKind::Kerberos)
                < pending_key(1, "s", ip, 3, PendingKind::Ntlm)
        );
    }
}
