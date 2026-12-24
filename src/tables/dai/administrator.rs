//! The administrators of single hosts, read from the user and group tables of their
//! endpoints as they are now.
//!
//! Nothing is stored of them, and they are not privileged accounts: an administrator of
//! one host says nothing about a domain. The accounts are found by the rules for those
//! that the endpoint names in its logons (see `host_account`).
//!
//! No error message here holds an account name, a host name or a SID.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, hash_map::Entry};

use anyhow::{Result, bail};
use review_protocol::types::{
    DaiHostGroupRow, DaiHostOsFamily, DaiHostRows, DaiHostTable, DaiHostTableId, DaiHostUserRow,
    HostAccountName,
};
use uuid::Uuid;

use super::{
    Dai, DaiHostTableSource, Snapshot,
    account::{AccountRow, account_key, name_key},
    account_change::Membership,
    account_sid::AccountSid,
    domain_controller::{DomainRow, domain_of_sid},
    host_account::{LinuxUsers, Reported, WindowsHost, by_linux, by_windows, names_of_users},
    host_state::TableHead,
    privileged_member::domain_of_privileged_group,
};

// ---- Public types ----

/// An administrator of a host.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiHostAdministrator {
    /// The name the tables of the host give it, or for one that is an administrator
    /// through a group of its domain the canonical name of the account; `None` if the
    /// tables give only a SID.
    pub name: Option<String>,
    /// Its SID, on Windows; for one that is an administrator through a group of its
    /// domain the SID by which the account is a member of that group. `None` if the
    /// tables give only a name, as on Linux.
    pub sid: Option<String>,
    /// Its user ID, on Linux; `None` if the user table does not give it.
    pub uid: Option<u32>,
    /// The account; `None` if none is known, as for a group.
    pub account: Option<Uuid>,
    /// The SID of the group of a domain, such as Domain Admins, that the account is in
    /// and that is an administrator of the host; `None` for one the tables list
    /// themselves.
    pub through: Option<String>,
}

/// The administrators of the host of an endpoint, with the tables they are read from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiHostAdministrators {
    /// The endpoint.
    pub endpoint: Uuid,
    /// The user table; `None` if there is no usable one.
    pub users: Option<DaiHostTableSource>,
    /// The group table; `None` if there is no usable one. Whoever is not among the
    /// administrators may still be one if there is none or it is partial.
    pub groups: Option<DaiHostTableSource>,
    /// Those the tables list, by SID and name, and then the accounts that are
    /// administrators through a group of their domain, by group and id.
    pub administrators: Vec<DaiHostAdministrator>,
}

// ---- Reading ----

/// The administrators that the usable tables of a host list.
struct Listed {
    users: Option<DaiHostTableSource>,
    groups: Option<DaiHostTableSource>,
    administrators: Vec<DaiHostAdministrator>,
    /// The SIDs of the privileged groups of domains among them.
    domain_groups: BTreeSet<String>,
    /// Whether whoever is not found is none: the group table is complete and tells the
    /// members of every group that makes an administrator.
    is_conclusive: bool,
}

impl Listed {
    /// Returns the membership in a group of a domain that makes the account of the row
    /// `row` an administrator, if there is one.
    fn membership_of<'r>(&self, row: &'r AccountRow) -> Option<&'r Membership> {
        row.memberships
            .iter()
            .find(|of| self.domain_groups.contains(&of.group))
    }

    /// Returns whether `account`, whose row is `row`, is an administrator, or `None` if
    /// the tables do not tell.
    fn has(&self, account: Uuid, row: Option<&AccountRow>) -> Option<bool> {
        let is_found = self
            .administrators
            .iter()
            .any(|administrator| administrator.account == Some(account))
            || row.is_some_and(|row| self.membership_of(row).is_some());
        (is_found || self.is_conclusive).then_some(is_found)
    }
}

/// What tells one administrator that the tables list from another.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Principal {
    Sid(String),
    Name(String),
}

/// The administrators of the hosts whose sessions one read returns, each host and
/// account read once.
pub(super) struct AdministratorReads<'r> {
    dai: &'r Dai<'r>,
    snapshot: &'r Snapshot<'r>,
    customer: u32,
    now: i64,
    hosts: HashMap<Uuid, Listed>,
    accounts: HashMap<Uuid, Option<AccountRow>>,
}

impl<'r> AdministratorReads<'r> {
    pub(super) fn new(
        dai: &'r Dai<'r>,
        snapshot: &'r Snapshot<'r>,
        customer: u32,
        now: i64,
    ) -> Self {
        Self {
            dai,
            snapshot,
            customer,
            now,
            hosts: HashMap::new(),
            accounts: HashMap::new(),
        }
    }

    /// Returns whether `account` is an administrator of the host of `endpoint`, or
    /// `None` if its tables do not tell.
    pub(super) fn is_administrator(
        &mut self,
        endpoint: Uuid,
        account: Uuid,
    ) -> Result<Option<bool>> {
        let (dai, snapshot, customer) = (self.dai, self.snapshot, self.customer);
        let host = match self.hosts.entry(endpoint) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                entry.insert(dai.listed_administrators(snapshot, (customer, endpoint), self.now)?)
            }
        };
        let row = match self.accounts.entry(account) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(Dai::value_in(
                snapshot,
                &dai.accounts,
                &account_key(customer, account),
            )?),
        };
        Ok(host.has(account, row.as_ref()))
    }
}

/// Returns whether a user or group is of a Windows host: it has a SID, or neither that
/// nor a number, on an endpoint that is not known to run Linux.
fn is_of_windows(sid: Option<&str>, id: Option<u32>, system: Option<DaiHostOsFamily>) -> bool {
    sid.is_some() || (id.is_none() && system != Some(DaiHostOsFamily::Linux))
}

impl Dai<'_> {
    /// Returns the administrators of the hosts of the device `device` names, as
    /// [`Store::dai_device_administrators`](crate::Store::dai_device_administrators)
    /// describes.
    pub(crate) fn device_administrators(
        &self,
        customer: u32,
        device: Uuid,
        now: i64,
    ) -> Result<Option<Vec<DaiHostAdministrators>>> {
        let snapshot = self.db.snapshot();
        let Some((_, endpoints)) = self.endpoints_of_device(&snapshot, customer, device)? else {
            return Ok(None);
        };
        let mut hosts = Vec::with_capacity(endpoints.len());
        for endpoint in endpoints {
            let listed = self.listed_administrators(&snapshot, (customer, endpoint), now)?;
            hosts.push((endpoint, listed));
        }
        // Reading them all is worth it only for a group of a domain.
        let accounts = if hosts.iter().any(|(_, host)| !host.domain_groups.is_empty()) {
            self.accounts_in(&snapshot, customer)?
        } else {
            Vec::new()
        };
        let hosts = hosts.into_iter().map(|(endpoint, mut host)| {
            let found: HashSet<Uuid> = host
                .administrators
                .iter()
                .filter_map(|administrator| administrator.account)
                .collect();
            let mut through: Vec<_> = accounts
                .iter()
                .filter(|(account, _)| !found.contains(account))
                .filter_map(|(account, row)| {
                    let of = host.membership_of(row)?;
                    Some((&of.group, *account, &of.member, &row.name))
                })
                .collect();
            through.sort_unstable();
            let through = through
                .into_iter()
                .map(|(group, account, member, name)| DaiHostAdministrator {
                    name: Some(name.clone()),
                    sid: Some(member.clone()),
                    uid: None,
                    account: Some(account),
                    through: Some(group.clone()),
                })
                .collect::<Vec<_>>();
            host.administrators.extend(through);
            DaiHostAdministrators {
                endpoint,
                users: host.users,
                groups: host.groups,
                administrators: host.administrators,
            }
        });
        Ok(Some(hosts.collect()))
    }

    /// Returns the administrators that the tables of `endpoint` that are usable at `now`
    /// list, as `snapshot` holds them. It reads the rows of each table once.
    fn listed_administrators(
        &self,
        snapshot: &Snapshot<'_>,
        (customer, endpoint): (u32, Uuid),
        now: i64,
    ) -> Result<Listed> {
        let heads = self.usable_host_tables(snapshot, (customer, endpoint), now)?;
        let source = |table| {
            heads
                .iter()
                .find(|head| head.table == table)
                .map(|head| DaiHostTableSource {
                    endpoint,
                    confirmed_at: head.confirmed_at,
                    partial: head.partial,
                })
        };
        let rows =
            |table| self.host_table_rows(snapshot, customer, DaiHostTableId { endpoint, table });
        let users = source(DaiHostTable::User);
        let user_rows = match users {
            None => Vec::new(),
            Some(_) => match rows(DaiHostTable::User)? {
                DaiHostRows::User(rows) => rows,
                _ => bail!("the user table of an endpoint has rows of another one"),
            },
        };
        let groups = source(DaiHostTable::Group);
        let mut group_rows = match groups {
            None => Vec::new(),
            Some(_) => match rows(DaiHostTable::Group)? {
                DaiHostRows::Group(rows) => rows,
                _ => bail!("the group table of an endpoint has rows of another one"),
            },
        };
        group_rows.retain(|row| row.privileged == Some(true));
        let is_told = group_rows.iter().all(|row| row.members.is_some());

        let system = self
            .endpoint_seen_by(snapshot, customer, endpoint)?
            .and_then(|row| row.os_family);
        let mut names = HostNames {
            dai: self,
            snapshot,
            customer,
            endpoint,
            heads: &heads,
            windows: None,
            linux: users
                .filter(|source| !source.partial)
                .map(|_| names_of_users(&user_rows)),
            domains: user_rows
                .iter()
                .filter_map(|row| domain_of_sid(row.sid.as_deref()?).map(str::to_string))
                .collect(),
        };
        let mut found: BTreeMap<Principal, DaiHostAdministrator> = BTreeMap::new();
        for principal in principals(&user_rows, &group_rows, system) {
            let account = names.account_of(&principal)?;
            let key = match &principal.sid {
                Some(sid) => Principal::Sid(sid.clone()),
                None => Principal::Name(principal.name.clone().unwrap_or_default()),
            };
            found.entry(key).or_insert(DaiHostAdministrator {
                name: principal.name,
                sid: principal.sid,
                uid: principal.uid,
                account,
                through: None,
            });
        }
        let domain_groups = found
            .values()
            .filter_map(|administrator| administrator.sid.as_deref())
            .filter(|sid| domain_of_privileged_group(sid).is_some())
            .map(str::to_string)
            .collect();
        Ok(Listed {
            users,
            groups,
            administrators: found.into_values().collect(),
            domain_groups,
            is_conclusive: is_told && groups.is_some_and(|source| !source.partial),
        })
    }
}

/// A user or a member of a group as the tables of a host list it.
struct Listing {
    name: Option<String>,
    sid: Option<String>,
    uid: Option<u32>,
    is_of_windows: bool,
}

/// Returns the privileged ones of `users` and the members of `groups`, which are
/// privileged, on an endpoint of the system `system`, the users first.
fn principals(
    users: &[DaiHostUserRow],
    groups: &[DaiHostGroupRow],
    system: Option<DaiHostOsFamily>,
) -> Vec<Listing> {
    let mut listings: Vec<Listing> = users
        .iter()
        .filter(|row| row.privileged == Some(true))
        .map(|row| Listing {
            name: Some(row.name.clone()),
            sid: row.sid.clone(),
            uid: row.uid,
            is_of_windows: is_of_windows(row.sid.as_deref(), row.uid, system),
        })
        .collect();
    for group in groups {
        let is_of_windows = is_of_windows(group.sid.as_deref(), group.gid, system);
        let members = group.members.iter().flatten();
        for member in members.filter(|member| !member.is_empty()) {
            listings.push(if is_of_windows {
                let given = group
                    .member_names
                    .iter()
                    .flatten()
                    .find(|named| named.sid == *member && !named.name.is_empty())
                    .map(|named| named.name.clone());
                let of_user = || {
                    users
                        .iter()
                        .find(|row| row.sid.as_ref() == Some(member))
                        .map(|row| row.name.clone())
                };
                Listing {
                    name: given.or_else(of_user),
                    sid: Some(member.clone()),
                    uid: None,
                    is_of_windows,
                }
            } else {
                Listing {
                    name: Some(member.clone()),
                    sid: None,
                    uid: users
                        .iter()
                        .find(|row| row.name == *member)
                        .and_then(|row| row.uid),
                    is_of_windows,
                }
            });
        }
    }
    listings
}

/// Finds the accounts of the names a host gives, with what is known of the host for
/// that.
struct HostNames<'r> {
    dai: &'r Dai<'r>,
    snapshot: &'r Snapshot<'r>,
    customer: u32,
    endpoint: Uuid,
    heads: &'r [TableHead],
    /// What tells the local accounts of a Windows host, once it was needed.
    windows: Option<WindowsHost>,
    linux: LinuxUsers,
    /// What the SIDs of the users of the host start with.
    domains: BTreeSet<String>,
}

impl HostNames<'_> {
    /// Returns the account of `listing`, if it is known: that of its SID, else that of
    /// its name.
    fn account_of(&mut self, listing: &Listing) -> Result<Option<Uuid>> {
        let (dai, snapshot, customer) = (self.dai, self.snapshot, self.customer);
        if let Some(sid) = &listing.sid {
            let key = name_key(customer, sid);
            if let Some(row) = Dai::value_in::<AccountSid>(snapshot, &dai.account_sids, &key)? {
                return Ok(Some(row.account));
            }
        }
        let Some(name) = &listing.name else {
            return Ok(None);
        };
        let domain_sid = listing.sid.as_deref().and_then(domain_of_sid);
        let realm = match domain_sid {
            Some(sid) => {
                let key = name_key(customer, sid);
                Dai::value_in::<DomainRow>(snapshot, &dai.domains, &key)?.map(|row| row.name)
            }
            None => None,
        };
        let reported = if listing.is_of_windows {
            // A record has the domain apart from the name.
            let (domain, name) = match name.split_once('\\') {
                Some((domain, name)) => (Some(domain.to_string()), name),
                None => (None, name.as_str()),
            };
            let is_foreign = !self.domains.is_empty()
                && domain_sid.is_some_and(|sid| !self.domains.contains(sid));
            if domain.is_none() && realm.is_none() && is_foreign {
                // It is of a domain that is not known, and no user of the host, one of
                // whom may have the same name.
                return Ok(None);
            }
            let reported = HostAccountName {
                name: name.to_string(),
                domain,
                sid: listing.sid.clone(),
            };
            let host = match &mut self.windows {
                Some(host) => host,
                none => none.insert(dai.windows_host_seen_by(
                    snapshot,
                    (customer, self.endpoint),
                    self.heads,
                )?),
            };
            by_windows(&reported, realm.as_deref(), Some(host))
        } else {
            let reported = HostAccountName {
                name: name.clone(),
                domain: None,
                sid: None,
            };
            by_linux(&reported, realm.as_deref(), &self.linux)
        };
        let local = |name: &str| dai.local_account_seen_by(snapshot, customer, self.endpoint, name);
        match reported {
            None => Ok(None),
            Some(Reported::Known(canonical)) => {
                dai.account_named_seen_by(snapshot, customer, &canonical.name)
            }
            Some(Reported::Domain(unmapped)) => {
                let mapped = dai.mapped_name(snapshot, customer, unmapped)?;
                dai.account_named_seen_by(snapshot, customer, &mapped.name)
            }
            Some(Reported::Local(name)) => local(&name),
            Some(Reported::StringElseLocal(canonical, name)) => {
                match dai.account_of_string_seen_by(snapshot, customer, &canonical)? {
                    Some(account) => Ok(Some(account)),
                    None => local(&name),
                }
            }
        }
    }
}
