//! What the records of the log of a domain controller do once they are applied.
//!
//! A ticket is a successful authentication of an account at the address of the
//! client. What it is worth, or whether it waits, is decided by `domain_controller`
//! from what is known of the endpoint then, and never again. A change of a group's
//! members goes by the same decision and does nothing yet.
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
    /// it wait if nothing tells yet whether the endpoint is a domain controller.
    /// Returns whether it was applied.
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
        match belief {
            DcBelief::Undecided => {
                self.dai.wait_host_observation(self.txn, id, self.now)?;
                return Ok(false);
            }
            DcBelief::Ignored => {}
            DcBelief::Confirmed | DcBelief::Unchecked => {
                if let Some(ticket) = ticket {
                    let evidence = HostRangeEvidence::DcLog;
                    self.count_address(id.endpoint, evidence, ticket.client, row)?;
                    self.apply_ticket(id.endpoint, &ticket, row, belief)?;
                }
            }
        }
        Ok(true)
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
            dai.see_account_sid(txn, customer, sid, account, last)?;
        }
        Ok(())
    }
}
