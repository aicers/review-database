//! What the records of the log of a domain controller do once they are applied.
//!
//! A ticket is a successful authentication of an account at the address of the
//! client. What it is worth, or whether it waits, is decided by `domain_controller`
//! from what is known of the endpoint then, and never again. A change of the members of
//! a privileged group goes by the same decision; what it does is in
//! `privileged_member`. One of any other group does nothing.
//!
//! No error message or log line here holds an account name, a SID or the address
//! of a client.

use std::net::IpAddr;

use anyhow::Result;
use review_protocol::types::{DaiHostObservationBody, DaiHostTicket, HostAccountName};
use uuid::Uuid;

use super::{Counted, HostLogons};
use crate::tables::dai::{
    account::{AccountEvidenceSource, CanonicalName, LogonProtocol},
    apply::TicketApplied,
    domain_controller::DcBelief,
    host::{ObservationId, ObservationRow},
    host_evidence::DcMachine,
    host_range::HostRangeEvidence,
    privileged_member::{MemberEvent, is_told_by_recent},
};

/// A ticket of a domain controller log.
struct Ticket<'t> {
    account: &'t HostAccountName,
    client: IpAddr,
    kind: DaiHostTicket,
}

impl Ticket<'_> {
    /// Returns whether the client proved who it is to get the ticket: it is a
    /// ticket-granting one with pre-authentication.
    fn is_preauthenticated(&self) -> bool {
        matches!(
            self.kind,
            DaiHostTicket::Tgt {
                preauth_type: Some(kind)
            } if kind != 0
        )
    }

    /// Returns the SID that a ticket of a confirmed domain controller proves to be
    /// that of the account: only a ticket-granting one does.
    fn proven_sid(&self) -> Option<&str> {
        match self.kind {
            DaiHostTicket::Tgt { .. } => self.account.sid.as_deref().filter(|sid| !sid.is_empty()),
            DaiHostTicket::Service => None,
        }
    }
}

/// Returns whether `name` is `NAME$@REALM`, the value of the identifier of a
/// machine account, with a NAME.
fn is_machine_identifier(name: &CanonicalName) -> bool {
    name.is_linkable() && name.bare.chars().count() > 1
}

impl HostLogons<'_> {
    /// Applies the record `id` of a domain controller log, stored as `row`, or has
    /// it wait if nothing tells yet whether the endpoint is a domain controller, or
    /// which domain it is of if the record needs that. Returns whether it was applied.
    pub(super) fn apply_dc_record(
        &mut self,
        id: &ObservationId,
        row: &ObservationRow,
    ) -> Result<bool> {
        let belief = self.accounts.belief(id.endpoint)?;
        let ticket = match &row.body {
            DaiHostObservationBody::DcKerberos {
                account,
                client_ip,
                ticket,
            } => Some(Ticket {
                account,
                client: *client_ip,
                kind: *ticket,
            }),
            _ => None,
        };
        let is_unchecked = belief == DcBelief::Unchecked && ticket.is_some();
        let (seen, unchecked) = self
            .dc_logs
            .entry(id.endpoint)
            .or_insert((row.last_seen, false));
        *seen = row.last_seen.max(*seen);
        *unchecked |= is_unchecked;
        let event = MemberEvent::of(row);
        if ticket.is_none() && event.is_none() {
            // Whatever the endpoint is, a change of any other group does nothing.
            return Ok(true);
        }
        let is_applied = match belief {
            DcBelief::Undecided => false,
            DcBelief::Ignored => true,
            DcBelief::Confirmed | DcBelief::Unchecked => {
                if let Some(ticket) = ticket {
                    let evidence = HostRangeEvidence::DcLog;
                    self.count_address(id.endpoint, evidence, ticket.client, row)?;
                    self.apply_ticket(id.endpoint, &ticket, row, belief)?;
                }
                match event {
                    Some(event) if belief == DcBelief::Confirmed => {
                        self.apply_event(id.endpoint, &event)?
                    }
                    _ => true,
                }
            }
        };
        if !is_applied {
            self.dai.wait_host_observation(self.txn, id, self.now)?;
        }
        Ok(is_applied)
    }

    /// Applies `event` of the log of `endpoint`, a confirmed domain controller, to its
    /// domain. Returns `false`, having done nothing, if the event names no domain and no
    /// usable group table of the endpoint gives one.
    ///
    /// Without such a table the endpoint is a domain controller of the domain it was
    /// used for last, or, if there is none, of the one the event names. An event of a
    /// group of another domain does nothing.
    fn apply_event(&mut self, endpoint: Uuid, event: &MemberEvent<'_>) -> Result<bool> {
        let (dai, txn, customer) = (self.dai, self.txn, self.customer);
        let of_table = self.domain_of_table(endpoint)?;
        let domain = if let Some(named) = event.domain() {
            let own = match of_table {
                Some(domain) => Some(domain),
                None => dai
                    .endpoint_in(txn, customer, endpoint)?
                    .dc_domains
                    .into_iter()
                    .next_back(),
            };
            if own.is_some_and(|own| own != named) {
                return Ok(true);
            }
            named.to_string()
        } else {
            let Some(domain) = of_table else {
                return Ok(false);
            };
            domain
        };
        let settings = self.accounts.settings();
        let (tables, now) = (&mut self.dc_tables, self.now);
        let is_told = || {
            let tables = match tables {
                Some(tables) => tables,
                none => none.insert(dai.fresh_dc_tables(txn, customer, settings, now)?),
            };
            Ok(is_told_by_recent(tables, &domain, event.group()))
        };
        let source = (customer, endpoint);
        dai.apply_member_event(txn, source, &domain, event, is_told, &mut self.edits)?;
        Ok(true)
    }

    /// Returns the SID of the domain that the usable group table of `endpoint` gives, or
    /// `None` without one, read the first time.
    fn domain_of_table(&mut self, endpoint: Uuid) -> Result<Option<String>> {
        if let Some(domain) = self.dc_domains.get(&endpoint) {
            return Ok(domain.clone());
        }
        let source = (self.customer, endpoint);
        let table = self.dai.domain_table_in(self.txn, source, self.now)?;
        let domain = table.map(|table| table.domain);
        self.dc_domains.insert(endpoint, domain.clone());
        Ok(domain)
    }

    /// Applies `ticket` of the log of `endpoint`, stored as `row`: to the device and
    /// the bindings of the client's address, then to its account, whose creation the
    /// daily cap of the endpoint can refuse.
    fn apply_ticket(
        &mut self,
        endpoint: Uuid,
        ticket: &Ticket<'_>,
        row: &ObservationRow,
        belief: DcBelief,
    ) -> Result<()> {
        let (dai, txn, customer) = (self.dai, self.txn, self.customer);
        let (first, last) = (row.first_seen, row.last_seen);
        let named = self.accounts.named_by_ticket(ticket.account, ticket.kind)?;
        let site = self.record_site(endpoint, ticket.client)?;
        let source = if let Some(site) = &site {
            let machine = named
                .as_ref()
                .filter(|name| ticket.is_preauthenticated() && is_machine_identifier(name))
                .map(|name| DcMachine {
                    dc: endpoint,
                    account: name.name.clone(),
                    first,
                    last,
                });
            let applied = machine
                .as_ref()
                .map_or(TicketApplied::Other(first, last), TicketApplied::Machine);
            let address = (customer, site.as_str(), ticket.client);
            let device = dai.apply_ticket(txn, address, applied, self.now)?;
            self.subject(device, site, ticket.client)
        } else {
            format!("ip:{}", ticket.client)
        };

        let Some(canonical) = named else {
            return Ok(());
        };
        let is_machine = canonical.is_machine();
        let account = self
            .accounts
            .apply_ticket(endpoint, canonical, ticket.account, row)?;
        let Some(account) = account else {
            return Ok(());
        };
        let counted = Counted {
            protocol: LogonProtocol::KerberosDc,
            source,
            logons: u64::from(row.count),
            first,
            last,
        };
        self.count(endpoint, account, counted)?;
        if let Some(site) = &site
            && !is_machine
        {
            let address = (site.as_str(), ticket.client);
            let source = AccountEvidenceSource::DcKerberos;
            dai.put_account_evidence(txn, customer, address, last, account, source)?;
        }
        if belief == DcBelief::Confirmed
            && let Some(sid) = ticket.proven_sid()
        {
            dai.see_account_sid(txn, customer, sid, account, last, &mut self.edits)?;
        }
        Ok(())
    }
}
