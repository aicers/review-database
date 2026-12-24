//! What a ticket in the log of a domain controller does to the bindings and the
//! device of the client's address: a machine account is to them what a verified
//! O4 is, any other ticket what an O4 that is not verified is.
//!
//! `host_logon` decides which tickets count, their account and the site of the
//! address; `host_evidence` has the rows of the machine accounts.

use std::net::IpAddr;

use anyhow::Result;
use review_protocol::types::DaiObservationKind;
use uuid::Uuid;

use super::{Addresses, Env, O4Mode, covering_device};
use crate::tables::dai::{
    Dai, Txn,
    change_feed::is_learning,
    device::{ChangeSource, DeviceEdits},
    host_evidence::DcMachine,
    kind_number,
};

/// What of a ticket concerns the client's address. Both have the times the ticket
/// was seen first and last.
#[derive(Clone, Copy, Debug)]
pub(in crate::tables::dai) enum TicketApplied<'t> {
    /// A machine account authenticated itself there.
    Machine(&'t DcMachine),
    /// Any other ticket.
    Other(i64, i64),
}

impl Env<'_> {
    /// Applies `ticket` at (`site`, `ip`), and returns the device of the binding
    /// that covers it then.
    ///
    /// The row of a machine account is stored whether or not a binding covers it.
    /// If later evidence was applied at the address already, the bindings are
    /// recomputed with it, and its remaining effects apply against the result, as
    /// those of a late O4.
    fn apply_ticket(
        &self,
        (site, ip): (&str, IpAddr),
        ticket: TicketApplied<'_>,
    ) -> Result<Option<Uuid>> {
        let mut addresses = Addresses::default();
        let mut edits = DeviceEdits::default();
        let address = self.address(&mut addresses, site, ip)?;
        let (first, last) = match ticket {
            TicketApplied::Machine(machine) => {
                let DcMachine { first, last, .. } = *machine;
                let order = machine.order()?;
                let is_news =
                    self.dai
                        .put_dc_machine(self.txn, (self.customer, site, ip), machine)?;
                address.written = true;
                let late = address.lock.current.is_some_and(|latest| order < latest);
                if late && is_news {
                    self.recompute_address(address, site, ip, first, None)?;
                }
                self.verified_o4(
                    &mut address.bindings,
                    &mut edits,
                    &machine.account,
                    first,
                    last,
                    O4Mode::Live { extend: !late },
                )?;
                address.lock.raise(order);
                (first, last)
            }
            TicketApplied::Other(first, last) => {
                if let Some(device) = covering_device(address, first, last) {
                    self.touch(&mut edits, device, first, last)?;
                }
                (first, last)
            }
        };
        let device = covering_device(address, first, last);
        // Before the bindings: writing those can write the rows of devices too.
        let changes = edits.flush_collecting(
            self.dai,
            self.txn,
            self.customer,
            ChangeSource::Observation(kind_number(DaiObservationKind::DcLog)),
            first,
            &self.classifier,
        )?;
        if !is_learning(&self.settings, first) {
            self.dai
                .append_changes(self.txn, self.customer, self.now, first, changes)?;
        }
        // A ticket that is no machine account's changes no binding.
        if matches!(ticket, TicketApplied::Machine(_)) {
            self.flush(addresses)?;
        }
        Ok(device)
    }
}

impl Dai<'_> {
    /// Applies `ticket`, which a domain controller logged, within `txn` at the
    /// (customer, site, IP) `address` at `now`, writes the device, the bindings and
    /// the IP state it changes, and returns the device of the binding that covers
    /// it then.
    pub(in crate::tables::dai) fn apply_ticket(
        &self,
        txn: &Txn<'_>,
        (customer, site, ip): (u32, &str, IpAddr),
        ticket: TicketApplied<'_>,
        now: i64,
    ) -> Result<Option<Uuid>> {
        Env::for_replay(self, txn, customer, now)?.apply_ticket((site, ip), ticket)
    }
}
