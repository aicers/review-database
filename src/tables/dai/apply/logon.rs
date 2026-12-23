//! Accounts and logons of applied O4, O5 and O6, and the `NetBIOS` domain
//! and realm pairs applied O4 and O5 teach.

use std::net::IpAddr;

use anyhow::Result;
use review_protocol::types::{DaiAccountSource, DaiObservationBody};
use uuid::Uuid;

use super::{
    super::{
        Dai,
        account::{
            ACCOUNT_CAP_GRACE, AccountEvidenceSource, CanonicalName, LogonKey, LogonOutcome,
            LogonProtocol, body_canonical_name,
        },
        change_feed::FeedChange,
        cursor::date_of,
        netbios::{LATE_LIMIT, PendingKind, PendingLogon},
        resolve::site_ip_subject,
    },
    Addresses, Env, Indexed, Pending, covering_device,
};

/// What an applied O4, O5 or O6 says of an account.
struct AccountObservation {
    canonical: CanonicalName,
    /// The client's address.
    client: IpAddr,
    /// The server whose subject is the logon's target: none for O4.
    target: Option<IpAddr>,
    /// The responding server, whose daily cap a creation counts against.
    server: IpAddr,
    protocol: LogonProtocol,
    outcome: LogonOutcome,
    /// For an accepted O4 or a successful O5: it creates the account when
    /// none has its canonical name, and writes account evidence of this
    /// source for a non-machine account.
    authenticated: Option<AccountEvidenceSource>,
    /// Whether it is an O6, which also matches through the bare-name index.
    by_bare_name: bool,
}

impl AccountObservation {
    /// Returns what `body`, whose canonical name is `canonical`, says of an
    /// account, if it is an O4, O5 or O6.
    fn of(body: &DaiObservationBody, canonical: CanonicalName) -> Option<Self> {
        let observation = match body {
            DaiObservationBody::Kerberos {
                client_ip,
                accepted,
                error_code,
                server_ip,
                ..
            } => Self {
                canonical,
                client: *client_ip,
                target: None,
                server: *server_ip,
                protocol: LogonProtocol::Kerberos,
                outcome: if *accepted {
                    LogonOutcome::Success
                } else if error_code.is_some() {
                    LogonOutcome::Failure
                } else {
                    LogonOutcome::Unknown
                },
                authenticated: accepted.then_some(AccountEvidenceSource::Kerberos),
                by_bare_name: false,
            },
            DaiObservationBody::Ntlm {
                ip,
                success,
                server_ip,
                ..
            } => Self {
                canonical,
                client: *ip,
                target: Some(*server_ip),
                server: *server_ip,
                protocol: LogonProtocol::Ntlm,
                outcome: if *success {
                    LogonOutcome::Success
                } else {
                    LogonOutcome::Failure
                },
                authenticated: success.then_some(AccountEvidenceSource::Ntlm),
                by_bare_name: false,
            },
            DaiObservationBody::AccountString {
                client_ip,
                server_ip,
                source,
                success,
                ..
            } => Self {
                canonical,
                client: *client_ip,
                target: Some(*server_ip),
                server: *server_ip,
                protocol: LogonProtocol::of(*source),
                outcome: match (source, success) {
                    (DaiAccountSource::Ldap, Some(true)) => LogonOutcome::Success,
                    (DaiAccountSource::Ldap, Some(false)) => LogonOutcome::Failure,
                    _ => LogonOutcome::Unknown,
                },
                authenticated: None,
                by_bare_name: true,
            },
            _ => return None,
        };
        Some(observation)
    }
}

impl Env<'_> {
    /// Applies the account effects of an O4, O5 or O6 at `site`.
    ///
    /// `indexed` is, for an O4 or O5, its evidence row as indexed by this
    /// application; `None` for an O6, whose evidence row this indexes only
    /// when it repeats an observation already indexed or matches an
    /// account.
    ///
    /// An observation whose evidence row was there only widens the times of
    /// the logon row that row records it counted on, if any: what the
    /// account, the subjects or the bare-name match would be now does not
    /// move it to another row. Otherwise it counts one logon on the account
    /// of its canonical name, which an accepted O4 or a successful O5
    /// creates first, under the per-server daily cap, if there is none, and
    /// records that logon row in its evidence row.
    ///
    /// Returns the change it is that the account an accepted O4 or a
    /// successful O5 counted on had not used the client's device before, if
    /// it had not.
    pub(super) fn apply_account(
        &self,
        addresses: &mut Addresses,
        site: &str,
        pending: &Pending<'_>,
        indexed: Option<Indexed>,
    ) -> Result<Option<FeedChange>> {
        let row = pending.row;
        let Some(unmapped) = body_canonical_name(&row.body) else {
            return Ok(None);
        };
        self.learn_netbios(addresses, site, pending, &unmapped)?;
        let canonical = self.mapped_name(unmapped)?;
        let Some(observation) = AccountObservation::of(&row.body, canonical) else {
            return Ok(None);
        };
        let (first, last) = (row.first_seen, row.last_seen);
        let (mut indexed, account) = match indexed {
            Some(indexed) if indexed.stored.is_some() => (indexed, None),
            Some(indexed) => (indexed, self.matching_account(&observation)?),
            None => {
                let ip = observation.client;
                let existing = self.find_evidence(site, ip, pending)?;
                let account = if existing.is_some() {
                    None
                } else {
                    let Some(account) = self.matching_account(&observation)? else {
                        return Ok(None);
                    };
                    Some(account)
                };
                let address = self.address(addresses, site, ip)?;
                let indexed = self.store_evidence(address, site, ip, pending, false, existing)?;
                (indexed, account)
            }
        };
        if indexed.stored.is_some() {
            if let Some(key) = &indexed.row.logon {
                self.dai
                    .put_logon(self.txn, self.customer, key, None, first, last)?;
                // The evidence row naming the account was written again.
                self.dai
                    .touch_account(self.txn, self.customer, key.account)?;
            }
            return Ok(None);
        }
        let canonical = &observation.canonical;
        let account = if let Some(account) = account {
            self.dai.widen_account(
                self.txn,
                self.customer,
                account,
                &canonical.form,
                first,
                last,
            )?;
            account
        } else {
            if observation.authenticated.is_none() || !self.take_creation(observation.server)? {
                return Ok(None);
            }
            if let Some((domain, _)) = canonical.domain_parts() {
                // A replacement mapping the domain read its realms row.
                self.dai
                    .touch_netbios_domain(self.txn, self.customer, &domain)?;
            }
            self.dai
                .create_account(self.txn, self.customer, canonical, first, last)?
        };
        let key = self.logon_key(addresses, site, &observation, account, (first, last))?;
        self.dai.put_logon(
            self.txn,
            self.customer,
            &key,
            Some(observation.outcome),
            first,
            last,
        )?;
        indexed.row.logon = Some(key);
        Dai::put_row(self.txn, &self.dai.evidence, &indexed.key, &indexed.row)?;
        let Some(source) = observation.authenticated else {
            return Ok(None);
        };
        if canonical.is_machine() {
            return Ok(None);
        }
        self.dai.put_account_evidence(
            self.txn,
            self.customer,
            (site, observation.client),
            last,
            account,
            source,
        )?;
        // The device the logon's source subject names, if it names one.
        let address = self.address(addresses, site, observation.client)?;
        match covering_device(address, first, last) {
            Some(device) => self.account_use(account, device, (first, last), pending.order.time),
            None => Ok(None),
        }
    }

    /// Returns `unmapped`, a canonical name computed without any operator
    /// mapping, as the accounts know it: `NAME@R` for a `DOMAIN\NAME` whose
    /// DOMAIN the customer's `NetBIOS` realm table maps to R, else as it is.
    pub(super) fn mapped_name(&self, unmapped: CanonicalName) -> Result<CanonicalName> {
        let Some((domain, _)) = unmapped.domain_parts() else {
            return Ok(unmapped);
        };
        Ok(
            match self.dai.netbios_mapping(self.txn, self.customer, &domain)? {
                Some(realm) => unmapped.in_realm(&realm),
                None => unmapped,
            },
        )
    }

    /// Records the logon of a successful O5 whose canonical name `unmapped`,
    /// computed without any mapping, is a `DOMAIN\NAME`, or of an accepted
    /// O4 whose canonical name is a `NAME@REALM`, at (`site`, client IP) in
    /// its slot, and pairs it with the logons of the other kind there, as
    /// [`Dai::learn_netbios_logon`] describes. Nothing is recorded for an
    /// observation applied more than [`LATE_LIMIT`] after its slot start,
    /// nor for one no binding covers.
    fn learn_netbios(
        &self,
        addresses: &mut Addresses,
        site: &str,
        pending: &Pending<'_>,
        unmapped: &CanonicalName,
    ) -> Result<()> {
        if self.now.saturating_sub(pending.slot_start) > LATE_LIMIT {
            return Ok(());
        }
        let row = pending.row;
        let (kind, client, parts) = match &row.body {
            DaiObservationBody::Ntlm {
                ip, success: true, ..
            } => (PendingKind::Ntlm, *ip, unmapped.domain_parts()),
            DaiObservationBody::Kerberos {
                client_ip,
                accepted: true,
                ..
            } => (PendingKind::Kerberos, *client_ip, unmapped.realm_parts()),
            _ => return Ok(()),
        };
        let Some((name, user)) = parts else {
            return Ok(());
        };
        let address = self.address(addresses, site, client)?;
        let Some((binding_start, binding)) = address
            .bindings
            .covering(row.first_seen, row.last_seen)
            .and_then(|start| address.bindings.get(start).map(|binding| (start, binding)))
        else {
            return Ok(());
        };
        let logon = PendingLogon {
            name,
            user,
            device: binding.device,
            binding_start,
        };
        self.dai.learn_netbios_logon(
            self.txn,
            self.customer,
            (site, client),
            pending.slot_start,
            kind,
            &logon,
        )
    }

    /// Returns the account `observation` counts on when first applied: the
    /// account of exactly its canonical name, else, for an O6 whose
    /// canonical name is a bare `NAME`, the one account the bare-name index
    /// lists for that NAME if it lists exactly one.
    fn matching_account(&self, observation: &AccountObservation) -> Result<Option<Uuid>> {
        let canonical = &observation.canonical;
        if let Some(account) = self
            .dai
            .account_named(self.txn, self.customer, &canonical.name)?
        {
            return Ok(Some(account));
        }
        if observation.by_bare_name && canonical.is_bare() {
            let ids = self
                .dai
                .accounts_with_bare_name(self.txn, self.customer, &canonical.bare)?;
            if let [only] = ids.as_slice() {
                return Ok(Some(*only));
            }
        }
        Ok(None)
    }

    /// Takes one account creation of the responding server `server` under
    /// the per-server daily cap, which does not apply, and counts nothing,
    /// from the customer's first enable time until 7 days after it.
    pub(super) fn take_creation(&self, server: IpAddr) -> Result<bool> {
        if let Some(enabled) = self.settings.first_enabled_time
            && self.now >= enabled
            && self.now < enabled.saturating_add(ACCOUNT_CAP_GRACE)
        {
            return Ok(true);
        }
        self.dai
            .take_account_creation(self.txn, self.customer, server, date_of(self.now)?)
    }

    /// Returns the key of the logon row of `account` that `observation`,
    /// seen from `first` to `last`, counts on: the date of `first`, the
    /// subjects of its client and target addresses at `site`, and its
    /// protocol.
    fn logon_key(
        &self,
        addresses: &mut Addresses,
        site: &str,
        observation: &AccountObservation,
        account: Uuid,
        (first, last): (i64, i64),
    ) -> Result<LogonKey> {
        let source = self.subject(addresses, site, observation.client, first, last)?;
        let target = match observation.target {
            Some(ip) => self.subject(addresses, site, ip, first, last)?,
            None => String::new(),
        };
        Ok(LogonKey {
            account,
            date: date_of(first)?,
            source,
            target,
            protocol: observation.protocol.number(),
        })
    }

    /// Returns the subject id of (`site`, `ip`) for an observation seen from
    /// `first` to `last`: `dev:<device id>` of the device of the binding
    /// covering it, else the IP subject id resolve gives.
    fn subject(
        &self,
        addresses: &mut Addresses,
        site: &str,
        ip: IpAddr,
        first: i64,
        last: i64,
    ) -> Result<String> {
        let address = self.address(addresses, site, ip)?;
        if let Some(device) = covering_device(address, first, last) {
            return Ok(format!("dev:{device}"));
        }
        let scoped = self.multi_site
            && self.settings.device_account_identification
            && self.internal.iter().any(|group| group.contains(ip));
        Ok(site_ip_subject(scoped, site, ip))
    }
}
