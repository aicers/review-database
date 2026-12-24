//! Snapshot account reads and revision-checked operator edits.
use std::{cmp::Reverse, collections::BTreeSet, net::IpAddr};

use anyhow::{Context, Result};
use thiserror::Error;
use uuid::Uuid;

use super::{
    Clock, Dai, DaiRead, KeyReader, Snapshot, Txn,
    account::{
        AccountKind, AccountRow, KindSource, LogonRow, account_key, decode_account_key,
        decode_logon_key,
    },
    account_change::{AccountChange, AccountEdits, ChangeOrigin, DaiOperatorPrivilege},
    cursor::date_of,
    customer_key,
    device_read::{DaiPage, DaiPageRequest, page},
    netbios::AccountAliasRow,
    privileged_read::{DaiAccountGroup, GroupReads},
    radius::RadiusAccountRow,
};

/// The maximum number of requested account ids.
pub const DAI_ACCOUNTS_BY_ID_MAX_IDS: usize = 1_000;
/// The maximum bindings or device sessions in an account detail.
pub const DAI_ACCOUNT_HISTORY_MAX_ROWS: usize = 50;
/// The number of UTC dates included in account logon reads, including today.
pub const DAI_ACCOUNT_LOGON_DAYS: i32 = 30;
/// The maximum number of logons per page.
pub const DAI_ACCOUNT_LOGON_MAX_ROWS: usize = 100;
/// The maximum number of account search matches.
pub const DAI_SEARCH_MAX_ACCOUNTS: usize = 20;
/// The minimum trimmed search length for accounts, in characters.
pub const DAI_ACCOUNT_SEARCH_MIN_CHARS: usize = 2;

/// The kind of an account; machine kinds are fixed by the name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DaiAccountKind {
    /// A user account.
    User,
    /// A service account, selected only by an operator.
    Service,
    /// An account whose name part ends in `$`; its kind cannot be edited.
    Machine,
}
/// The source of an account kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DaiAccountKindSource {
    /// Inferred from the account name.
    Name,
    /// Explicitly selected by an operator.
    Operator,
}
impl From<AccountKind> for DaiAccountKind {
    fn from(value: AccountKind) -> Self {
        match value {
            AccountKind::User => Self::User,
            AccountKind::Service => Self::Service,
            AccountKind::Machine => Self::Machine,
        }
    }
}
impl From<KindSource> for DaiAccountKindSource {
    fn from(value: KindSource) -> Self {
        match value {
            KindSource::Name => Self::Name,
            KindSource::Operator => Self::Operator,
        }
    }
}
/// Account filters, combined with AND; an empty trimmed name matches all.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DaiAccountFilter {
    pub kinds: Option<Vec<DaiAccountKind>>,
    /// The effective privilege, as [`DaiAccountListRow::privileged`].
    pub privileged: Option<bool>,
    /// A case-insensitive substring of NAME only, excluding domain and realm.
    pub name_part: Option<String>,
}
/// The endpoint a local account exists on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaiLocalAccount {
    /// The endpoint, which never changes.
    pub endpoint: Uuid,
    /// The current device of the endpoint, or `None` if it has none.
    pub device: Option<Uuid>,
}
/// An account list row from one snapshot, with times in nanoseconds since the UNIX epoch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiAccountListRow {
    pub account: Uuid,
    /// All old ids leading here, ordered by change time then id.
    pub alias_ids: Vec<Uuid>,
    /// The canonical name; of a local account only NAME, without its endpoint.
    pub name: String,
    /// The endpoint and its device, if the account is local to one; `None` for
    /// a domain account.
    pub local: Option<DaiLocalAccount>,
    pub kind: DaiAccountKind,
    pub kind_source: DaiAccountKindSource,
    /// The effective privilege: `operator_privilege` if set, else whether there are any
    /// `groups`.
    pub privileged: bool,
    /// What an operator says of the privilege.
    pub operator_privilege: DaiOperatorPrivilege,
    /// The privileged groups that a SID of the account is a current member of, ordered by
    /// domain and group.
    pub groups: Vec<DaiAccountGroup>,
    pub machine_device: Option<Uuid>,
    pub first_seen: i64,
    pub last_seen: i64,
    pub revision: u64,
}
/// An account binding; an inactivity end at or before now is estimated.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiAccountBinding {
    pub site: String,
    pub ip: IpAddr,
    pub start: i64,
    pub end: Option<i64>,
    pub end_estimated: bool,
}
/// A device account session with the RADIUS NAS attributes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiAccountDeviceSession {
    pub device: Uuid,
    pub start: i64,
    pub end: Option<i64>,
    pub end_estimated: bool,
    pub nas_id: String,
    pub nas_port: u32,
    pub nas_port_id: String,
}
/// Account detail, retaining forms in stored order and the latest 50 bindings and sessions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiAccountDetail {
    pub requested: Uuid,
    pub account: Uuid,
    pub alias_followed: bool,
    /// Every account list field.
    pub row: DaiAccountListRow,
    pub forms: Vec<String>,
    pub bindings: Vec<DaiAccountBinding>,
    pub device_sessions: Vec<DaiAccountDeviceSession>,
}
/// A logon cursor, ordered by date descending then source, target and protocol ascending.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiLogonKey {
    /// The UTC date, in days since the UNIX epoch.
    pub date: i32,
    pub source: String,
    pub target: String,
    /// Protocol number. Seen by sensors: Kerberos 0, NTLM 1, RDP 2, LDAP 3, HTTP 4, FTP 5.
    /// Reported by endpoints: `WindowsConsole` 6, `WindowsRemote` 7, `WindowsNetwork` 8, `Ssh` 9,
    /// `LinuxConsole` 10, `Sudo` 11, and `KerberosDc` 12, a ticket in the log of a domain
    /// controller. Sensors count the same authentication under 0, so the two are not to be
    /// added up.
    pub protocol: u8,
}
impl Ord for DaiLogonKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (
            Reverse(self.date),
            &self.source,
            &self.target,
            self.protocol,
        )
            .cmp(&(
                Reverse(other.date),
                &other.source,
                &other.target,
                other.protocol,
            ))
    }
}
impl PartialOrd for DaiLogonKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
/// Daily logon counts and observation times.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiLogon {
    pub key: DaiLogonKey,
    pub success: u64,
    pub failure: u64,
    pub unknown: u64,
    pub first_seen: i64,
    pub last_seen: i64,
}
/// A refusal of an account edit, returned inside `anyhow::Error`.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum DaiAccountError {
    /// The id names no account of the customer, including through aliases.
    #[error("no account has id {account}")]
    UnknownAccount { account: Uuid },
    /// The expected revision differs from the stored revision.
    #[error("account revision is stale; stored revision is {stored}")]
    StaleRevision { stored: u64 },
    /// A Machine kind was supplied, or any kind was supplied for a machine account.
    #[error("a machine account kind cannot be edited or assigned")]
    MachineKind,
}
/// A refusal of a by-id account read, returned inside `anyhow::Error`.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum DaiAccountsByIdError {
    /// The request exceeds `DAI_ACCOUNTS_BY_ID_MAX_IDS`.
    #[error("a by-id account read takes at most {DAI_ACCOUNTS_BY_ID_MAX_IDS} ids, not {count}")]
    TooManyIds { count: usize },
}
#[cfg(test)]
thread_local! {
    static UPDATE_ALIAS_READ: std::cell::RefCell<Option<super::TestHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Sets a one-shot hook after an edit reads a missing alias, before it reads
/// the account row.
#[cfg(test)]
pub(super) fn set_update_alias_read_hook(hook: super::TestHook) {
    UPDATE_ALIAS_READ.with(|cell| *cell.borrow_mut() = Some(hook));
}

impl Dai<'_> {
    /// Returns the account `id` names as `read` sees it, following its
    /// aliases, or `None` if that account has no row.
    pub(super) fn current_account_in(
        &self,
        read: &impl DaiRead,
        customer: u32,
        id: Uuid,
    ) -> Result<Option<Uuid>> {
        let id = self.follow_account_aliases(read, customer, id)?;
        Ok(read
            .value(&self.accounts, &account_key(customer, id))
            .context("cannot read DAI accounts")?
            .map(|_| id))
    }

    /// Returns the id the aliases of `id` lead to as `read` sees them, `id`
    /// itself if it has none, whether or not an account row is left of it.
    pub(super) fn follow_account_aliases(
        &self,
        read: &impl DaiRead,
        customer: u32,
        mut id: Uuid,
    ) -> Result<Uuid> {
        let mut visited = BTreeSet::new();
        while visited.insert(id) {
            if let Some(alias) = read
                .value(&self.account_aliases, &account_key(customer, id))
                .context("cannot read DAI account aliases")?
            {
                id = super::super::deserialize::<AccountAliasRow>(&alias)?.current;
            } else {
                return Ok(id);
            }
        }
        anyhow::bail!("cycle in DAI account aliases")
    }
    pub(super) fn accounts_in(
        &self,
        read: &impl DaiRead,
        customer: u32,
    ) -> Result<Vec<(Uuid, AccountRow)>> {
        Self::scan(&self.accounts, read, &customer_key(customer))?
            .into_iter()
            .map(|(key, value)| {
                Ok((
                    decode_account_key(&key)?.1,
                    super::super::deserialize(&value)?,
                ))
            })
            .collect()
    }
    /// Returns every old id that leads to `account`, ordered by change time then id.
    pub(super) fn aliases_of(
        &self,
        read: &impl DaiRead,
        customer: u32,
        account: Uuid,
    ) -> Result<Vec<Uuid>> {
        let mut aliases = Vec::new();
        for (key, value) in Self::scan(&self.account_aliases, read, &customer_key(customer))? {
            let alias: AccountAliasRow = super::super::deserialize(&value)?;
            let id = decode_account_key(&key)?.1;
            if self.current_account_in(read, customer, id)? == Some(account) {
                aliases.push((alias.changed, id));
            }
        }
        aliases.sort_unstable();
        Ok(aliases.into_iter().map(|(_, id)| id).collect())
    }

    /// Returns the endpoint of the account of `row` with its current device, or
    /// `None` for a domain account.
    pub(super) fn local_account_in(
        &self,
        read: &impl DaiRead,
        customer: u32,
        row: &AccountRow,
    ) -> Result<Option<DaiLocalAccount>> {
        row.local_endpoint()
            .map(|endpoint| {
                Ok(DaiLocalAccount {
                    endpoint,
                    device: self.endpoint_device_in(read, customer, endpoint)?,
                })
            })
            .transpose()
    }

    fn account_list_row<R: DaiRead>(
        &self,
        read: &R,
        customer: u32,
        account: Uuid,
        row: AccountRow,
        groups: &GroupReads<'_, R>,
    ) -> Result<DaiAccountListRow> {
        Ok(DaiAccountListRow {
            account,
            local: self.local_account_in(read, customer, &row)?,
            alias_ids: self.aliases_of(read, customer, account)?,
            privileged: row.is_privileged(),
            operator_privilege: row.operator_privilege.into(),
            groups: groups.of(&row)?,
            name: row.name,
            kind: row.kind.into(),
            kind_source: row.kind_source.into(),
            machine_device: row.machine_device,
            first_seen: row.first_seen,
            last_seen: row.last_seen,
            revision: row.revision,
        })
    }
    pub(crate) fn account_list(
        &self,
        customer: u32,
        filter: &DaiAccountFilter,
        request: &DaiPageRequest<Uuid>,
        _now: i64,
    ) -> Result<DaiPage<DaiAccountListRow>> {
        let snapshot = self.db.snapshot();
        let needle = filter
            .name_part
            .as_deref()
            .unwrap_or_default()
            .trim()
            .to_lowercase();
        let mut rows = Vec::new();
        for (id, row) in self.accounts_in(&snapshot, customer)? {
            if filter
                .kinds
                .as_ref()
                .is_some_and(|k| !k.contains(&row.kind.into()))
                || filter.privileged.is_some_and(|p| p != row.is_privileged())
                || !row.name_part.to_lowercase().contains(&needle)
            {
                continue;
            }
            rows.push((id, (id, row)));
        }
        rows.sort_unstable_by_key(|(id, _)| *id);
        let mut request = request.clone();
        if let Some(id) = request.from {
            request.from = Some(
                self.current_account_in(&snapshot, customer, id)?
                    .unwrap_or(id),
            );
        }
        let selected = page(rows, &request);
        let groups = GroupReads::new(self, &snapshot, customer);
        Ok(DaiPage {
            rows: selected
                .rows
                .into_iter()
                .map(|(id, row)| self.account_list_row(&snapshot, customer, id, row, &groups))
                .collect::<Result<_>>()?,
            has_more: selected.has_more,
            total: selected.total,
        })
    }
    pub(crate) fn accounts_by_id(
        &self,
        customer: u32,
        ids: &[Uuid],
        _now: i64,
    ) -> Result<Vec<(Uuid, Option<DaiAccountListRow>)>> {
        if ids.len() > DAI_ACCOUNTS_BY_ID_MAX_IDS {
            return Err(DaiAccountsByIdError::TooManyIds { count: ids.len() }.into());
        }
        let snapshot = self.db.snapshot();
        let groups = GroupReads::new(self, &snapshot, customer);
        ids.iter()
            .map(|&id| {
                let row = match self.current_account_in(&snapshot, customer, id)? {
                    None => None,
                    Some(current) => {
                        Self::value_in(&snapshot, &self.accounts, &account_key(customer, current))?
                            .map(|row| {
                                self.account_list_row(&snapshot, customer, current, row, &groups)
                            })
                            .transpose()?
                    }
                };
                Ok((id, row))
            })
            .collect()
    }
    pub(crate) fn account_detail(
        &self,
        customer: u32,
        requested: Uuid,
        now: i64,
    ) -> Result<Option<DaiAccountDetail>> {
        let snapshot = self.db.snapshot();
        let Some(account) = self.current_account_in(&snapshot, customer, requested)? else {
            return Ok(None);
        };
        let Some(mut row) = Self::value_in::<AccountRow>(
            &snapshot,
            &self.accounts,
            &account_key(customer, account),
        )?
        else {
            return Ok(None);
        };
        let mut bindings = Vec::new();
        let mut device_sessions = Vec::new();
        for (map, device_rows) in [
            (&self.account_bindings, false),
            (&self.device_accounts, true),
        ] {
            for (key, value) in Self::scan(map, &snapshot, &customer_key(customer))? {
                let row: RadiusAccountRow = super::super::deserialize(&value)?;
                if row.account != account {
                    continue;
                }
                let end = row
                    .end
                    .or_else(|| (row.effective_end() <= now).then(|| row.effective_end()));
                let end_estimated = if row.end.is_some() {
                    row.end_estimated
                } else {
                    end.is_some()
                };
                let mut reader = KeyReader::new(&key);
                reader.u32()?;
                if device_rows {
                    let device = reader.uuid()?;
                    let start = reader.i64()?;
                    reader.uuid()?;
                    reader.finish()?;
                    device_sessions.push(DaiAccountDeviceSession {
                        device,
                        start,
                        end,
                        end_estimated,
                        nas_id: row.nas_id,
                        nas_port: row.nas_port,
                        nas_port_id: row.nas_port_id,
                    });
                } else {
                    let site = reader.str()?;
                    let ip = reader.ip()?;
                    let start = reader.i64()?;
                    reader.finish()?;
                    bindings.push(DaiAccountBinding {
                        site,
                        ip,
                        start,
                        end,
                        end_estimated,
                    });
                }
            }
        }
        bindings.sort_unstable_by(|a, b| {
            (Reverse(a.start), &a.site, a.ip).cmp(&(Reverse(b.start), &b.site, b.ip))
        });
        device_sessions.sort_unstable_by_key(|r| (Reverse(r.start), r.device));
        bindings.truncate(DAI_ACCOUNT_HISTORY_MAX_ROWS);
        device_sessions.truncate(DAI_ACCOUNT_HISTORY_MAX_ROWS);
        let forms = std::mem::take(&mut row.forms);
        let groups = GroupReads::new(self, &snapshot, customer);
        Ok(Some(DaiAccountDetail {
            requested,
            account,
            alias_followed: requested != account,
            row: self.account_list_row(&snapshot, customer, account, row, &groups)?,
            forms,
            bindings,
            device_sessions,
        }))
    }
    pub(crate) fn account_logons(
        &self,
        customer: u32,
        id: Uuid,
        request: &DaiPageRequest<DaiLogonKey>,
        now: i64,
    ) -> Result<Option<DaiPage<DaiLogon>>> {
        let snapshot: Snapshot<'_> = self.db.snapshot();
        let Some(account) = self.current_account_in(&snapshot, customer, id)? else {
            return Ok(None);
        };
        let today = date_of(now)?;
        let oldest = today.saturating_sub(DAI_ACCOUNT_LOGON_DAYS - 1);
        let mut rows = Vec::new();
        for (key, value) in Self::scan(&self.logons, &snapshot, &account_key(customer, account))? {
            let (_, key) = decode_logon_key(&key)?;
            if !(oldest..=today).contains(&key.date) {
                continue;
            }
            let key = DaiLogonKey {
                date: key.date,
                source: key.source,
                target: key.target,
                protocol: key.protocol,
            };
            let row: LogonRow = super::super::deserialize(&value)?;
            rows.push((
                key.clone(),
                DaiLogon {
                    key,
                    success: row.success,
                    failure: row.failure,
                    unknown: row.unknown,
                    first_seen: row.first_seen,
                    last_seen: row.last_seen,
                },
            ));
        }
        rows.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        let mut request = request.clone();
        request.limit = request.limit.min(DAI_ACCOUNT_LOGON_MAX_ROWS);
        Ok(Some(page(rows, &request)))
    }
    /// Tracks every alias hop and the terminal account, including missing rows,
    /// so `write_operation` validates refusals as well as successful edits.
    fn account_for_update(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        mut id: Uuid,
    ) -> Result<Option<(Uuid, AccountRow)>> {
        let mut visited = BTreeSet::new();
        while visited.insert(id) {
            let key = account_key(customer, id);
            if let Some(alias) = Self::get_row::<AccountAliasRow>(txn, &self.account_aliases, &key)?
            {
                id = alias.current;
            } else {
                #[cfg(test)]
                if let Some(hook) = UPDATE_ALIAS_READ.with(|cell| cell.borrow_mut().take()) {
                    hook(self.db);
                }
                return Ok(Self::get_row(txn, &self.accounts, &key)?.map(|row| (id, row)));
            }
        }
        anyhow::bail!("cycle in DAI account aliases")
    }

    pub(crate) fn update_account(
        &self,
        customer: u32,
        id: Uuid,
        expected: u64,
        kind: Option<DaiAccountKind>,
        privilege: Option<DaiOperatorPrivilege>,
        clock: &dyn Clock,
    ) -> Result<DaiAccountListRow> {
        self.write_operation(|txn| {
            let (account, mut row) = self
                .account_for_update(txn, customer, id)?
                .ok_or(DaiAccountError::UnknownAccount { account: id })?;
            let key = account_key(customer, account);
            if row.revision != expected {
                return Err(DaiAccountError::StaleRevision {
                    stored: row.revision,
                }
                .into());
            }
            if kind == Some(DaiAccountKind::Machine)
                || (kind.is_some() && row.kind == AccountKind::Machine)
            {
                return Err(DaiAccountError::MachineKind.into());
            }
            let mut edits = AccountEdits::new(customer, clock.now()?, ChangeOrigin::Operator);
            edits.note(account, &row, None);
            let before = (row.kind, row.kind_source, row.operator_privilege);
            if let Some(kind) = kind {
                row.kind = match kind {
                    DaiAccountKind::User => AccountKind::User,
                    DaiAccountKind::Service => AccountKind::Service,
                    DaiAccountKind::Machine => return Err(DaiAccountError::MachineKind.into()),
                };
                row.kind_source = KindSource::Operator;
            }
            if let Some(privilege) = privilege {
                row.operator_privilege = privilege.stored();
            }
            if before != (row.kind, row.kind_source, row.operator_privilege) {
                row.revision = row.revision.wrapping_add(1);
                if before.0 != row.kind {
                    let change = AccountChange::Kind {
                        before: before.0,
                        after: row.kind,
                    };
                    edits.append(self, txn, (account, &mut row), change, None)?;
                }
                Self::put_row(txn, &self.accounts, &key, &row)?;
                edits.finish(self, txn)?;
            }
            let groups = GroupReads::new(self, txn, customer);
            self.account_list_row(txn, customer, account, row, &groups)
        })
    }
}
