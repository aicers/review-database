//! Domain controllers: which endpoints are believed to be one, and the domains
//! they state.
//!
//! What a domain controller (DC) says about names and SIDs concerns every account
//! of the customer, so the records of its log (O13) count only by what is known
//! of the endpoint when they are applied ([`DcBelief`]). An endpoint is a
//! *confirmed DC* if its own usable os table says so, `HostState` is on, and no
//! operator denied it ([`Dai::set_dc_denied`]). As long as nothing tells, a record
//! waits (see `host`), and [`Dai::release_dc_log`], part of the processing of the
//! endpoints, makes it unapplied again once something does. It decides from what
//! is stored then, not from what changed, so it goes on after an interruption.
//!
//! A group table is *usable* like an os table, and *recent* if it is also
//! complete and was confirmed at most [`RECENT_AGE`] ago.
//!
//! # Domains
//!
//! `dai domains` holds, by (customer, domain SID), the DNS name of each domain and
//! when a confirmed DC last stated it ([`DomainRow`]). A confirmed DC *states* a
//! domain by its two tables ([`stated_domain`]): the SID is that of its group
//! Domain Admins without the last part, and the name the domain of its os table.
//! Storing or confirming one of the two updates the row
//! ([`Dai::follow_dc_tables`]). A name is not replaced while another confirmed DC
//! with a recent group table states it, so that one endpoint that poses as a DC
//! does not rename all accounts of a company.
//!
//! # The domains of an endpoint
//!
//! The members of the privileged groups go by the group table alone
//! ([`Dai::fresh_dc_tables`], [`DomainTable`]): there the os table does not have to name
//! the domain. The row of an endpoint keeps the SID of each domain for which a table or
//! a record of it was used that way ([`EndpointRow::dc_domains`]), so that a denial finds
//! them whatever its table is by then. See `privileged_member`.
//!
//! # The first confirmation
//!
//! The row of an endpoint that is or ever was a confirmed DC says since when
//! ([`EndpointRow::dc_first_confirmed`]). Whatever can make it one records that in
//! the same transaction: the storage or a confirmation of its os table, a denial
//! taken back, and a settings save that turns `HostState` on. So an endpoint
//! without that mark is no confirmed DC, and a scan for them goes by it.
//!
//! # Concurrency
//!
//! Whoever decides from an endpoint reads its row in `dai endpoints` and the head
//! of its os table for update, and the settings with the customer's guard, so a
//! denial, a new table and a settings save conflict with it. A statement also reads
//! the row of its domain for update, and those it compares itself with, so of two
//! at the same time the later sees the earlier.
//!
//! No error message or log line here holds a domain name or a SID.

use std::collections::{BTreeSet, HashMap};

use anyhow::{Result, bail};
use review_protocol::types::{
    DaiHostGroupRow, DaiHostOsRow, DaiHostRows, DaiHostTable, DaiHostTableId, DaiObservationKind,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Dai, DaiConfigError, DaiRead, DaiSettings, ROWS_PER_TRANSACTION, Snapshot, Txn,
    account::name_key,
    cursor::DAY,
    customer_key,
    endpoint::{DaiAuditPolicyState, EndpointRow, ReportRow, decode_endpoint_key, endpoint_key},
    retention::HistoryStarts,
};

/// The role a domain controller gives as its `domain_role`.
pub(super) const DOMAIN_CONTROLLER: &str = "domain_controller";
/// How long after it was last confirmed a group table is recent: 3 hours.
pub(super) const RECENT_AGE: i64 = 3 * HOUR;
/// One hour, in nanoseconds.
const HOUR: i64 = DAY / 24;
/// How long after it was last seen a record of the log of a DC shows that the log is
/// read: 30 days.
const SOURCE_AGE: i64 = 30 * DAY;
/// The least time by which the seen time of the latest record of the log of an
/// endpoint moves: 1 hour.
const RECORD_STEP: i64 = HOUR;
/// The least time by which a statement moves the time of a domain: one day.
const STATED_STEP: i64 = DAY;
/// What the SID of a group of a directory domain starts with.
pub(super) const DOMAIN_SID_START: &str = "S-1-5-21-";
/// What the SID of the group Domain Admins ends in.
const DOMAIN_ADMINS_END: &str = "-512";
/// The characters that no DNS name of a domain holds and that would make an
/// account name read as another one.
const FORBIDDEN_NAME_CHARS: [char; 3] = ['\\', '@', '='];

// ---- Public types ----

/// An endpoint that is or once was a confirmed domain controller, that an operator
/// denied to be one, or whose ticket records were used while `HostState` was off.
///
/// Times are in nanoseconds since the UNIX epoch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiDomainController {
    /// The endpoint.
    pub endpoint: Uuid,
    /// Whether it is a confirmed domain controller now.
    pub confirmed: bool,
    /// Whether an operator denied that it is a domain controller.
    pub denied: bool,
    /// When it was first a confirmed domain controller, which never changes
    /// afterwards; `None` if it never was.
    pub first_confirmed: Option<i64>,
    /// The last seen time of its latest `DcLog` observation, which may lag by up
    /// to 1 hour; `None` without one.
    pub last_seen: Option<i64>,
    /// The state of the audit policy in its latest status report; `None` without
    /// one. A domain controller whose audit policy is off may write no ticket
    /// records.
    pub audit_policy: Option<DaiAuditPolicyState>,
    /// The domain it states; `None` if it is no confirmed domain controller now or
    /// its tables name none.
    pub domain: Option<DaiStatedDomain>,
}

/// The domain a confirmed domain controller states.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiStatedDomain {
    /// The SID of the domain.
    pub sid: String,
    /// The DNS name, in upper case.
    pub name: String,
    /// Whether another name is stored for the SID, the one accounts get.
    pub differs: bool,
}

// ---- Belief ----

/// What the records of the log of an endpoint as a domain controller are worth
/// when they are applied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DcBelief {
    /// Nothing: an operator denied the endpoint, or its os table gives it another
    /// role or none.
    Ignored,
    /// They are believed: the endpoint is a confirmed DC.
    Confirmed,
    /// They are believed, except about SIDs: `HostState` is off, and no usable os
    /// table gives the endpoint another role.
    Unchecked,
    /// It is not known yet: they wait.
    Undecided,
}

/// Which of the waiting records of the log of an endpoint are to be applied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Released {
    /// None: it is not known yet what they are worth.
    None,
    /// All but the changes of groups that every domain has, which wait for the group
    /// table that tells the domain of the endpoint.
    NeedingNoGroupTable,
    All,
}

/// What decides whether an endpoint is a domain controller.
struct Controller {
    row: EndpointRow,
    /// The usable os table, if there is one.
    os: Option<UsableOs>,
}

/// A usable os table, which describes the host in a single row.
struct UsableOs(Option<DaiHostOsRow>);

impl UsableOs {
    fn is_controller(&self) -> bool {
        let role = self.0.as_ref().and_then(|row| row.domain_role.as_deref());
        role == Some(DOMAIN_CONTROLLER)
    }

    fn domain(&self) -> Option<&str> {
        self.0.as_ref()?.domain.as_deref()
    }
}

impl Controller {
    fn belief(&self, settings: &DaiSettings) -> DcBelief {
        if self.row.dc_denied || self.os.as_ref().is_some_and(|os| !os.is_controller()) {
            DcBelief::Ignored
        } else if !settings.is_kind_enabled(DaiObservationKind::HostState) {
            DcBelief::Unchecked
        } else if self.os.is_some() {
            DcBelief::Confirmed
        } else {
            DcBelief::Undecided
        }
    }

    /// Returns whether records that wait are to be applied: an os table or the
    /// settings decide what they are worth. A denial alone releases none.
    fn is_decided(&self, settings: &DaiSettings) -> bool {
        self.os.is_some() || !settings.is_kind_enabled(DaiObservationKind::HostState)
    }

    fn is_confirmed(&self, settings: &DaiSettings) -> bool {
        self.belief(settings) == DcBelief::Confirmed
    }
}

// ---- Domains ----

/// The stored value of a `dai domains` row.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct DomainRow {
    /// The DNS name, in upper case.
    pub(super) name: String,
    /// When a confirmed DC last stated it, up to a day earlier than it did.
    pub(super) stated: i64,
}

/// A domain as a DC states it.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Domain {
    sid: String,
    name: String,
}

/// The statement of a confirmed DC, with the group table it is from.
struct Statement {
    domain: Domain,
    groups: Vec<DaiHostGroupRow>,
    /// Whether the group table is recent.
    is_recent: bool,
}

/// The recent group table of a confirmed DC: its endpoint, the name it states for
/// its domain, and the groups.
pub(super) type RecentGroups = (Uuid, String, Vec<DaiHostGroupRow>);

/// The group table of an endpoint, if it gives a domain.
pub(super) struct DomainTable {
    pub(super) endpoint: Uuid,
    /// The SID of the domain.
    pub(super) domain: String,
    pub(super) confirmed_at: i64,
    pub(super) partial: bool,
    pub(super) groups: Vec<DaiHostGroupRow>,
}

/// Returns the SID of the domain that a group table with `groups` gives: that of its
/// group Domain Admins without the last part, or `None` if it has no such group or
/// those of two domains.
fn domain_sid(groups: &[DaiHostGroupRow]) -> Option<&str> {
    let mut sids = groups.iter().filter_map(|group| {
        let domain = group.sid.as_deref()?.strip_suffix(DOMAIN_ADMINS_END)?;
        domain.starts_with(DOMAIN_SID_START).then_some(domain)
    });
    let sid = sids.next()?;
    sids.all(|other| other == sid).then_some(sid)
}

/// Returns the domain that an os table with the domain `name` and a group table
/// with `groups` state, or `None` if they state none: the group table has no group
/// Domain Admins, or those of two domains, or the name is a `NetBIOS` one, without
/// a dot, or none.
fn stated_domain(name: Option<&str>, groups: &[DaiHostGroupRow]) -> Option<Domain> {
    let name = name?.trim();
    if !name.contains('.') || name.contains(FORBIDDEN_NAME_CHARS) {
        return None;
    }
    Some(Domain {
        sid: domain_sid(groups)?.to_string(),
        name: name.to_ascii_uppercase(),
    })
}

/// Returns the SID of the domain or the machine that `sid`, the SID of an account,
/// is of: all but its last part.
pub(super) fn domain_of_sid(sid: &str) -> Option<&str> {
    sid.rsplit_once('-').map(|(domain, _)| domain)
}

impl Dai<'_> {
    // ---- What is stored of an endpoint ----

    /// Returns what decides whether `endpoint` is a domain controller at `now` as
    /// `reader` sees it, not read for update.
    fn controller_seen_by(
        &self,
        reader: &(impl DaiRead + ?Sized),
        (customer, endpoint): (u32, Uuid),
        now: i64,
    ) -> Result<Controller> {
        let row = self
            .endpoint_seen_by(reader, customer, endpoint)?
            .unwrap_or_default();
        let os = self.usable_os(reader, (customer, endpoint), &row, now)?;
        Ok(Controller { row, os })
    }

    /// Returns what decides whether `endpoint` is a domain controller at `now`,
    /// its row and the head of its os table read for update within `txn`.
    fn controller_in(
        &self,
        txn: &Txn<'_>,
        (customer, endpoint): (u32, Uuid),
        now: i64,
    ) -> Result<Controller> {
        self.host_table_head_in(txn, customer, os_of(endpoint))?;
        let row = self.endpoint_in(txn, customer, endpoint)?;
        let os = self.usable_os(txn, (customer, endpoint), &row, now)?;
        Ok(Controller { row, os })
    }

    /// Returns the `domain_role` that the os table of `endpoint` gives, if it gives
    /// one and is usable at `now`, reading the endpoint's row and the head of the
    /// table for update within `txn`.
    pub(super) fn usable_domain_role(
        &self,
        txn: &Txn<'_>,
        id: (u32, Uuid),
        now: i64,
    ) -> Result<Option<String>> {
        let os = self.controller_in(txn, id, now)?.os;
        Ok(os.and_then(|os| os.0).and_then(|row| row.domain_role))
    }

    /// Returns the os table of `endpoint`, whose row is `row`, if it is usable at
    /// `now`.
    fn usable_os(
        &self,
        reader: &(impl DaiRead + ?Sized),
        (customer, endpoint): (u32, Uuid),
        row: &EndpointRow,
        now: i64,
    ) -> Result<Option<UsableOs>> {
        let id = os_of(endpoint);
        let is_usable = self
            .host_table_head_seen_by(reader, customer, id)?
            .is_some_and(|head| row.is_usable(head.confirmed_at, now));
        if !is_usable {
            return Ok(None);
        }
        match self.host_table_rows(reader, customer, id)? {
            DaiHostRows::Os(rows) => Ok(Some(UsableOs(rows.into_iter().next()))),
            _ => bail!("the os table of an endpoint has rows of another one"),
        }
    }

    /// Returns what the records of the log of `endpoint` are worth at `now` under
    /// `settings`, as `snapshot` holds it.
    ///
    /// The caller has read the endpoint's row and the head of its os table for
    /// update before it took the snapshot.
    pub(super) fn dc_belief(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        endpoint: Uuid,
        settings: &DaiSettings,
        now: i64,
    ) -> Result<DcBelief> {
        let controller = self.controller_seen_by(snapshot, (customer, endpoint), now)?;
        Ok(controller.belief(settings))
    }

    /// Returns whether `device` has an endpoint that is a confirmed DC at `now`
    /// under `settings`, reading the device and its endpoints for update within
    /// `txn`.
    pub(super) fn is_controller_device(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        device: Uuid,
        settings: &DaiSettings,
        now: i64,
    ) -> Result<bool> {
        let Some(row) = self.device_in(txn, customer, device)? else {
            return Ok(false);
        };
        for endpoint in row.endpoints()? {
            let controller = self.controller_in(txn, (customer, endpoint), now)?;
            if controller.is_confirmed(settings) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    // ---- Marks ----

    /// Marks the customer's `endpoint` as no domain controller at `now`, or, if not
    /// `denied`, takes the mark back, as
    /// [`Store::set_dai_domain_controller_denied`](crate::Store::set_dai_domain_controller_denied)
    /// describes.
    pub(crate) fn set_dc_denied(
        &self,
        customer: u32,
        endpoint: Uuid,
        denied: bool,
        now: i64,
    ) -> Result<()> {
        self.write_if(|txn| {
            let settings = self.host_settings(txn, customer)?;
            if !self.is_endpoint_of(txn, customer, endpoint)? {
                return Err(DaiConfigError::UnknownEndpoint { endpoint }.into());
            }
            let mut controller = self.controller_in(txn, (customer, endpoint), now)?;
            controller.row.dc_denied = denied;
            let is_confirmed = controller.is_confirmed(&settings);
            let mut changed = self.change_endpoint(txn, customer, endpoint, |row| {
                row.dc_denied = denied;
                if is_confirmed {
                    row.dc_first_confirmed.get_or_insert(now);
                }
            })?;
            if denied {
                let domains = &controller.row.dc_domains;
                changed |= self.forget_denied_domains(txn, customer, domains, now)?;
            } else if changed && is_confirmed {
                self.evaluate_domain_of(txn, (customer, endpoint), &settings, now)?;
            }
            #[cfg(test)]
            super::run_before_commit_hook(self.db);
            Ok(((), changed))
        })
    }

    /// Evaluates, within `txn` at `now`, the members of the privileged groups of the
    /// domain that the group table of `endpoint`, a confirmed DC, gives, if any.
    fn evaluate_domain_of(
        &self,
        txn: &Txn<'_>,
        (customer, endpoint): (u32, Uuid),
        settings: &DaiSettings,
        now: i64,
    ) -> Result<()> {
        match self.domain_table_in(txn, (customer, endpoint), now)? {
            Some(table) => {
                let domains = BTreeSet::from([table.domain]);
                self.evaluate_domains(txn, customer, &domains, settings, now)
            }
            None => Ok(()),
        }
    }

    /// Records within `txn` that `endpoint` is a confirmed DC at `now` under
    /// `settings`, if it is one and never was before, and returns whether it is.
    fn confirm_controller(
        &self,
        txn: &Txn<'_>,
        (customer, endpoint): (u32, Uuid),
        settings: &DaiSettings,
        now: i64,
    ) -> Result<bool> {
        let controller = self.controller_in(txn, (customer, endpoint), now)?;
        let is_confirmed = controller.is_confirmed(settings);
        if is_confirmed {
            self.change_endpoint(txn, customer, endpoint, |row| {
                row.dc_first_confirmed.get_or_insert(now);
            })?;
        }
        Ok(is_confirmed)
    }

    /// Records within `txn`, for each of the customer's endpoints that `settings`,
    /// which turn `HostState` on at `now`, make a confirmed DC for the first time,
    /// that it is one.
    ///
    /// These are the endpoints whose os table was stored while they were denied, and
    /// whose denial was taken back while `HostState` was off. The scan is not
    /// tracked, but no os table is stored while `HostState` is off, and every
    /// endpoint whose table makes it a DC is read for update, denied or not, so a
    /// denial taken back meanwhile conflicts.
    pub(super) fn confirm_controllers(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        settings: &DaiSettings,
        now: i64,
    ) -> Result<()> {
        for (key, value) in Self::scan(&self.endpoints, txn, &customer_key(customer))? {
            let row: EndpointRow = super::super::deserialize(&value)?;
            if row.dc_first_confirmed.is_some() {
                continue;
            }
            let (_, endpoint) = decode_endpoint_key(&key)?;
            let id = (customer, endpoint);
            if self
                .usable_os(txn, id, &row, now)?
                .is_some_and(|os| os.is_controller())
            {
                self.confirm_controller(txn, id, settings, now)?;
            }
        }
        #[cfg(test)]
        super::run_before_commit_hook(self.db);
        Ok(())
    }

    /// Records within `txn` that the latest of the records of the log of `endpoint`
    /// being applied was last seen at `seen`, and, if `unchecked`, that some were
    /// used while `HostState` was off.
    pub(super) fn see_dc_log(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoint: Uuid,
        seen: i64,
        unchecked: bool,
    ) -> Result<()> {
        self.change_endpoint(txn, customer, endpoint, |row| {
            if row
                .dc_last_seen
                .is_none_or(|stored| seen > stored.saturating_add(RECORD_STEP))
            {
                row.dc_last_seen = Some(seen);
            }
            row.dc_used_unchecked |= unchecked;
        })
        .map(|_| ())
    }

    // ---- Waiting records ----

    /// Makes unapplied again, at `now`, the records of the log of each of
    /// `endpoints` that wait, if it is no longer undecided what they are worth, in
    /// transactions of at most [`ROWS_PER_TRANSACTION`] records, until all were looked
    /// at once.
    ///
    /// A denial releases none: it counts when a record is applied. Nor does it matter
    /// whether device identification is on.
    pub(super) fn release_dc_log(&self, customer: u32, endpoints: &[Uuid], now: i64) -> Result<()> {
        for &endpoint in endpoints {
            let mut last: Option<Box<[u8]>> = None;
            loop {
                let next = self.write_if(|txn| {
                    let (count, next) = self.release_dc_records(
                        txn,
                        (customer, endpoint),
                        last.as_deref(),
                        ROWS_PER_TRANSACTION,
                        || self.released_in(txn, (customer, endpoint), now),
                    )?;
                    #[cfg(test)]
                    if count > 0 {
                        super::run_before_commit_hook(self.db);
                    }
                    Ok((next, count > 0))
                })?;
                if next.is_none() {
                    break;
                }
                last = next;
            }
        }
        Ok(())
    }

    /// Returns which of the records of the log of `endpoint` that wait are to be applied
    /// at `now`, with what decides that read for update within `txn`.
    fn released_in(
        &self,
        txn: &Txn<'_>,
        (customer, endpoint): (u32, Uuid),
        now: i64,
    ) -> Result<Released> {
        let Some(settings) = self.stored_host_settings(txn, customer)? else {
            return Ok(Released::None);
        };
        let controller = self.controller_in(txn, (customer, endpoint), now)?;
        if !controller.is_decided(&settings) {
            return Ok(Released::None);
        }
        // Applied before the group table is there, the others would only wait again.
        let is_controller = settings.is_kind_enabled(DaiObservationKind::HostState)
            && controller.os.as_ref().is_some_and(UsableOs::is_controller);
        if is_controller
            && self
                .domain_table_in(txn, (customer, endpoint), now)?
                .is_none()
        {
            return Ok(Released::NeedingNoGroupTable);
        }
        Ok(Released::All)
    }

    // ---- Domains ----

    /// Goes, within `txn` at `now`, by the os and group tables of each of `endpoints`
    /// after one of them was stored or confirmed: records that it is a confirmed DC, if
    /// it is one for the first time, and the domain it states, and then evaluates the
    /// members of the privileged groups of the domains.
    ///
    /// It is called once in a transaction, after all tables are written: a domain
    /// decided with only some of the tables confirmed together could lose a member that
    /// another one has.
    ///
    /// Tables are stored only while `HostState` is on, under `settings`.
    pub(super) fn follow_dc_tables(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoints: &BTreeSet<Uuid>,
        settings: &DaiSettings,
        now: i64,
    ) -> Result<()> {
        let mut domains = BTreeSet::new();
        for &endpoint in endpoints {
            if !self.follow_controller(txn, (customer, endpoint), settings, now)? {
                continue;
            }
            if let Some(table) = self.domain_table_in(txn, (customer, endpoint), now)? {
                domains.insert(table.domain);
            }
        }
        self.evaluate_domains(txn, customer, &domains, settings, now)
    }

    /// Records, within `txn` at `now`, that `endpoint` is a confirmed DC, if it is one for
    /// the first time, and the domain it states, and returns whether it is one.
    fn follow_controller(
        &self,
        txn: &Txn<'_>,
        (customer, endpoint): (u32, Uuid),
        settings: &DaiSettings,
        now: i64,
    ) -> Result<bool> {
        let id = os_of(endpoint);
        if self.host_table_head_in(txn, customer, id)?.is_none() {
            return Ok(false);
        }
        // Most endpoints are no domain controller, and their rows are not read.
        let DaiHostRows::Os(rows) = self.host_table_rows(txn, customer, id)? else {
            bail!("the os table of an endpoint has rows of another one");
        };
        if !UsableOs(rows.into_iter().next()).is_controller()
            || !self.confirm_controller(txn, (customer, endpoint), settings, now)?
        {
            return Ok(false);
        }
        if let Some(statement) = self.statement_in(txn, (customer, endpoint), settings, now)? {
            self.state_domain(txn, (customer, endpoint), &statement.domain, settings, now)?;
        }
        Ok(true)
    }

    /// Returns the group table of `endpoint` if it gives a domain, usable or not, as
    /// `reader` sees it.
    pub(super) fn domain_table(
        &self,
        reader: &(impl DaiRead + ?Sized),
        (customer, endpoint): (u32, Uuid),
    ) -> Result<Option<DomainTable>> {
        let id = groups_of(endpoint);
        let Some(head) = self.host_table_head_seen_by(reader, customer, id)? else {
            return Ok(None);
        };
        let DaiHostRows::Group(groups) = self.host_table_rows(reader, customer, id)? else {
            bail!("the group table of an endpoint has rows of another one");
        };
        Ok(domain_sid(&groups)
            .map(str::to_string)
            .map(|domain| DomainTable {
                endpoint,
                domain,
                confirmed_at: head.confirmed_at,
                partial: head.partial,
                groups,
            }))
    }

    /// Returns the group table of `endpoint` if it is usable at `now` and gives a
    /// domain, whatever its os table says, reading its row and the head of the table for
    /// update within `txn`.
    pub(super) fn domain_table_in(
        &self,
        txn: &Txn<'_>,
        (customer, endpoint): (u32, Uuid),
        now: i64,
    ) -> Result<Option<DomainTable>> {
        let row = self.endpoint_in(txn, customer, endpoint)?;
        let is_usable = self
            .host_table_head_in(txn, customer, groups_of(endpoint))?
            .is_some_and(|head| row.is_usable(head.confirmed_at, now));
        if !is_usable {
            return Ok(None);
        }
        self.domain_table(txn, (customer, endpoint))
    }

    /// Returns the *fresh* group tables of the confirmed DCs under `settings`, in the
    /// order of their endpoints, with what they are decided from read for update within
    /// `txn`: those that are usable, give a domain, were confirmed at most
    /// [`RECENT_AGE`] before `now`, and not before `HostState` and device identification
    /// were last turned on. The complete ones are the recent ones for the members of
    /// groups, for which the os table does not have to name a domain.
    ///
    /// The scan of the endpoints is not tracked, but whoever has one become a DC of a
    /// domain meanwhile conflicts (see `privileged_member`).
    pub(super) fn fresh_dc_tables(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        settings: &DaiSettings,
        now: i64,
    ) -> Result<Vec<DomainTable>> {
        let enabled = settings.effective_enable_time(DaiObservationKind::HostState);
        let oldest = now
            .saturating_sub(RECENT_AGE)
            .max(enabled.unwrap_or(i64::MIN));
        self.lock_dc_domains(txn, customer)?;
        let mut tables = Vec::new();
        for (key, value) in Self::scan(&self.endpoints, txn, &customer_key(customer))? {
            let row: EndpointRow = super::super::deserialize(&value)?;
            // Most endpoints are no domain controller, and are not read for update.
            if row.dc_first_confirmed.is_none() {
                continue;
            }
            let (_, endpoint) = decode_endpoint_key(&key)?;
            let id = (customer, endpoint);
            if self.controller_in(txn, id, now)?.is_confirmed(settings)
                && let Some(table) = self.domain_table_in(txn, id, now)?
                && table.confirmed_at >= oldest
            {
                tables.push(table);
            }
        }
        #[cfg(test)]
        DC_TABLE_SCANS.with(|count| count.set(count.get() + 1));
        Ok(tables)
    }

    /// Returns the statement of `endpoint` at `now`, with what it is decided from
    /// read for update within `txn`, or `None` if it is no confirmed DC under
    /// `settings` or states nothing.
    fn statement_in(
        &self,
        txn: &Txn<'_>,
        (customer, endpoint): (u32, Uuid),
        settings: &DaiSettings,
        now: i64,
    ) -> Result<Option<Statement>> {
        let controller = self.controller_in(txn, (customer, endpoint), now)?;
        self.host_table_head_in(txn, customer, groups_of(endpoint))?;
        self.statement_of(txn, (customer, endpoint), &controller, settings, now)
    }

    /// Returns the statement of `endpoint`, of which `controller` was read, as
    /// `reader` sees its group table.
    fn statement_of(
        &self,
        reader: &(impl DaiRead + ?Sized),
        (customer, endpoint): (u32, Uuid),
        controller: &Controller,
        settings: &DaiSettings,
        now: i64,
    ) -> Result<Option<Statement>> {
        let Some(os) = controller
            .os
            .as_ref()
            .filter(|_| controller.is_confirmed(settings))
        else {
            return Ok(None);
        };
        let id = groups_of(endpoint);
        let Some(head) = self
            .host_table_head_seen_by(reader, customer, id)?
            .filter(|head| controller.row.is_usable(head.confirmed_at, now))
        else {
            return Ok(None);
        };
        let DaiHostRows::Group(groups) = self.host_table_rows(reader, customer, id)? else {
            bail!("the group table of an endpoint has rows of another one");
        };
        Ok(stated_domain(os.domain(), &groups).map(|domain| Statement {
            domain,
            groups,
            is_recent: !head.partial && head.confirmed_at >= now.saturating_sub(RECENT_AGE),
        }))
    }

    /// Stores within `txn` that `endpoint` stated `domain` at `now`, unless another
    /// confirmed DC with a recent group table states the name stored.
    fn state_domain(
        &self,
        txn: &Txn<'_>,
        (customer, endpoint): (u32, Uuid),
        domain: &Domain,
        settings: &DaiSettings,
        now: i64,
    ) -> Result<()> {
        let stored = self.domain_in(txn, customer, &domain.sid)?;
        let stays = match &stored {
            Some(stored) if stored.name == domain.name => {
                now < stored.stated.saturating_add(STATED_STEP)
            }
            Some(stored) => self
                .recent_dc_groups(txn, customer, &domain.sid, settings, now)?
                .iter()
                .any(|(other, name, _)| *other != endpoint && *name == stored.name),
            None => false,
        };
        if stays {
            return Ok(());
        }
        let row = DomainRow {
            name: domain.name.clone(),
            stated: now,
        };
        Self::put_row(txn, &self.domains, &name_key(customer, &domain.sid), &row)
    }

    /// Returns the domain of `sid`, a domain SID, read for update within `txn`, or
    /// `None` if it is not known.
    pub(super) fn domain_in(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        sid: &str,
    ) -> Result<Option<DomainRow>> {
        Self::get_row(txn, &self.domains, &name_key(customer, sid))
    }

    /// Returns the recent group tables of the confirmed DCs, under `settings` at
    /// `now`, that state the domain SID `sid`, in the order of their endpoints, with
    /// what they are decided from read for update within `txn`.
    ///
    /// The endpoints are found by a scan, which is not tracked. One that becomes a
    /// DC meanwhile states its domain after this.
    pub(super) fn recent_dc_groups(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        sid: &str,
        settings: &DaiSettings,
        now: i64,
    ) -> Result<Vec<RecentGroups>> {
        let mut tables = Vec::new();
        for (key, value) in Self::scan(&self.endpoints, txn, &customer_key(customer))? {
            let row: EndpointRow = super::super::deserialize(&value)?;
            let (_, endpoint) = decode_endpoint_key(&key)?;
            // Most endpoints are no domain controller, and are not read for update.
            if row.dc_first_confirmed.is_none() {
                continue;
            }
            if let Some(statement) = self.statement_in(txn, (customer, endpoint), settings, now)?
                && statement.is_recent
                && statement.domain.sid == sid
            {
                tables.push((endpoint, statement.domain.name, statement.groups));
            }
        }
        Ok(tables)
    }

    /// Returns whether a confirmed DC can tell at `now` who is added to a privileged
    /// group, as `reader` sees it: it has a usable group table, or a record of its log
    /// was last seen within [`SOURCE_AGE`].
    pub(super) fn has_member_source(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        now: i64,
    ) -> Result<bool> {
        let settings: DaiSettings =
            Self::value_in(reader, &self.settings, &customer_key(customer))?.unwrap_or_default();
        let oldest = now.saturating_sub(SOURCE_AGE);
        for (key, value) in Self::scan(&self.endpoints, reader, &customer_key(customer))? {
            let row: EndpointRow = super::super::deserialize(&value)?;
            // One without the first mark is no confirmed DC now either.
            if row.dc_first_confirmed.is_none() {
                continue;
            }
            let (_, endpoint) = decode_endpoint_key(&key)?;
            let has_record = row.dc_last_seen.is_some_and(|seen| seen >= oldest);
            let tells = has_record
                || self
                    .host_table_head_seen_by(reader, customer, groups_of(endpoint))?
                    .is_some_and(|head| row.is_usable(head.confirmed_at, now));
            if tells
                && self
                    .controller_seen_by(reader, (customer, endpoint), now)?
                    .is_confirmed(&settings)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    // ---- Reading ----

    /// Returns the customer's endpoints that are to be shown as domain controllers
    /// at `now` as `snapshot` holds them, in id order. `left` has, for each
    /// endpoint, when the latest record of its log that is not applied yet was last
    /// seen.
    pub(super) fn domain_controllers(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        left: &HashMap<Uuid, i64>,
        now: i64,
    ) -> Result<Vec<DaiDomainController>> {
        let settings: DaiSettings =
            Self::value_in(snapshot, &self.settings, &customer_key(customer))?.unwrap_or_default();
        let mut shown = Vec::new();
        for (key, value) in Self::scan(&self.endpoints, snapshot, &customer_key(customer))? {
            let row: EndpointRow = super::super::deserialize(&value)?;
            // One without the first mark is no confirmed DC now either.
            if row.dc_first_confirmed.is_none() && !row.dc_denied && !row.dc_used_unchecked {
                continue;
            }
            let (_, endpoint) = decode_endpoint_key(&key)?;
            let id = (customer, endpoint);
            let controller = self.controller_seen_by(snapshot, id, now)?;
            let statement = self.statement_of(snapshot, id, &controller, &settings, now)?;
            let domain = statement
                .map(|statement| -> Result<DaiStatedDomain> {
                    let Domain { sid, name } = statement.domain;
                    let stored: Option<DomainRow> =
                        Self::value_in(snapshot, &self.domains, &name_key(customer, &sid))?;
                    Ok(DaiStatedDomain {
                        differs: stored.is_some_and(|stored| stored.name != name),
                        sid,
                        name,
                    })
                })
                .transpose()?;
            let report: Option<ReportRow> = Self::value_in(
                snapshot,
                &self.endpoint_reports,
                &endpoint_key(customer, endpoint),
            )?;
            shown.push(DaiDomainController {
                endpoint,
                confirmed: controller.is_confirmed(&settings),
                denied: row.dc_denied,
                first_confirmed: row.dc_first_confirmed,
                last_seen: row.dc_last_seen.max(left.get(&endpoint).copied()),
                audit_policy: report.map(|report| report.audit_policy),
                domain,
            });
        }
        Ok(shown)
    }

    // ---- Retention ----

    /// Deletes the domains last stated before their customer's history in `starts`.
    pub(super) fn expire_domains(&self, starts: &HistoryStarts) -> Result<()> {
        self.delete_expired(&self.domains, starts, |value| {
            Ok(super::super::deserialize::<DomainRow>(value)?.stated)
        })
    }
}

#[cfg(test)]
thread_local! {
    /// How often the fresh tables of a customer were looked for in this thread.
    pub(super) static DC_TABLE_SCANS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

fn os_of(endpoint: Uuid) -> DaiHostTableId {
    DaiHostTableId {
        endpoint,
        table: DaiHostTable::Os,
    }
}

fn groups_of(endpoint: Uuid) -> DaiHostTableId {
    DaiHostTableId {
        endpoint,
        table: DaiHostTable::Group,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(sid: Option<&str>) -> DaiHostGroupRow {
        DaiHostGroupRow {
            name: None,
            sid: sid.map(str::to_string),
            gid: None,
            privileged: None,
            members: None,
            member_names: None,
        }
    }

    fn stated(name: Option<&str>, sids: &[&str]) -> Option<(String, String)> {
        let groups: Vec<_> = sids.iter().map(|sid| group(Some(sid))).collect();
        stated_domain(name, &groups).map(|domain| (domain.sid, domain.name))
    }

    #[test]
    fn a_domain_is_stated_by_its_admins_group_and_its_dns_name() {
        const SID: &str = "S-1-5-21-1-2-3";
        const ADMINS: &str = "S-1-5-21-1-2-3-512";
        let corp = Some((SID.to_string(), "CORP.EXAMPLE".to_string()));
        let name = Some(" corp.Example");
        assert_eq!(stated(name, &[ADMINS]), corp);
        let others = ["S-1-5-32-544", "S-1-5-21-1-2-3-513", ADMINS, ADMINS];
        assert_eq!(stated(name, &others), corp);
        // No such group, one of no domain, and those of two domains.
        for sids in [
            &[][..],
            &["S-1-5-21-1-2-3-513"],
            &["S-1-5-32-512"],
            &["S-1-5-21-512"],
            &["s-1-5-21-1-2-3-512"],
            &[ADMINS, "S-1-5-21-9-9-9-512"],
        ] {
            assert_eq!(stated(name, sids), None, "{sids:?}");
        }
        // No DNS name.
        for name in [
            None,
            Some(""),
            Some("CORP"),
            Some("a@corp.example"),
            Some("x\\corp.example"),
            Some("dc=corp.example"),
        ] {
            assert_eq!(stated(name, &[ADMINS]), None, "{name:?}");
        }
        assert_eq!(stated_domain(name, &[group(None)]), None);
    }

    #[test]
    fn the_domain_of_a_sid_is_all_but_its_last_part() {
        assert_eq!(domain_of_sid("S-1-5-21-1-2-3-1104"), Some("S-1-5-21-1-2-3"));
        assert_eq!(domain_of_sid("S"), None);
        assert_eq!(domain_of_sid(""), None);
    }
}
