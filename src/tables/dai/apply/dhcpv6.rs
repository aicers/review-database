//! O31 (`DHCPv6`) address and prefix records: what each does to the bindings.
//!
//! A DUID is no identifier of a device. Whose a Reply for an address is `apply::lease`
//! decides when it is first applied, which stores that with the evidence. Everything
//! that asks whose the lease is goes by it: the bindings here, a recomputation, and the
//! certainty by confirmed reports. Not every use of a Reply asks that; see the `lease`
//! module. An O31 that ends a lease late has some of its Replies decided anew. A Reply
//! without a device binds nothing, but one of another client still ends what the lease
//! before had. Prefixes are stored nowhere, and go by the MAC in the DUID only.

use anyhow::Result;
use review_protocol::types::DaiDhcpv6Msg;

use super::{
    Addresses, Bindings, DaiObservationBody, DeviceEdits, Env, NewBinding, Pending,
    lease::decision_mac,
};
use crate::tables::dai::{
    binding::Claim,
    device::EvidenceRow,
    lease::{Decision, LeaseRecord},
    observed::{AttributeRow, ObservedRow, mac_text},
};

impl Env<'_> {
    /// Returns whom the Reply `row` at `site` binds its address to, and when an
    /// exclusion ends that, if one does; `None` if it binds nothing. `mac` is what
    /// [`decision_mac`] returns for its decision.
    fn reply_claim<'m>(
        &self,
        site: &str,
        row: &EvidenceRow,
        mac: Option<&'m str>,
    ) -> Result<Option<(Claim<'m>, Option<i64>)>> {
        let Some(decision) = row.decision() else {
            return Ok(None);
        };
        let time = row.time();
        let until = match &decision {
            Decision::Ndp(step) => self.holds_until(site, step)?,
            _ => None,
        };
        if until.is_some_and(|until| until <= time) {
            return Ok(None);
        }
        let claim = self.claim_by(decision, mac, time)?;
        Ok(claim.map(|claim| (claim, until)))
    }

    /// Applies `row`, the evidence row of an O31 at `site`, to `bindings`. A binding it
    /// starts has the inactivity time stored with it. A Reply binds nothing, as an empty
    /// one, if `is_forgotten`: whether its decision still held can no longer be told.
    pub(super) fn bind_dhcpv6(
        &self,
        bindings: &mut Bindings,
        site: &str,
        row: &EvidenceRow,
        is_forgotten: bool,
    ) -> Result<()> {
        let DaiObservationBody::Dhcpv6Lease {
            time,
            valid_lifetime,
            ..
        } = &row.body
        else {
            return Ok(());
        };
        match LeaseRecord::of(&row.body) {
            None => {}
            Some((LeaseRecord::Ended, (duid, iaid))) => bindings.release_v6(*time, duid, iaid),
            Some((LeaseRecord::Given, client)) => {
                let mac = row
                    .decision()
                    .and_then(|decision| decision_mac(decision, row));
                let claim = self.reply_claim(site, row, mac.as_deref())?;
                match claim.zip(row.reply).filter(|_| !is_forgotten) {
                    Some(((claim, until), reply)) => bindings.reply_v6(
                        *time,
                        &NewBinding {
                            claim,
                            server_id: None,
                            lease_end: Some(time.saturating_add(
                                i64::from(*valid_lifetime).saturating_mul(1_000_000_000),
                            )),
                        },
                        client,
                        until,
                        reply.inactivity,
                    ),
                    None => bindings.empty_reply_v6(*time, client),
                }
            }
        }
        Ok(())
    }

    pub(super) fn apply_dhcpv6(
        &self,
        addresses: &mut Addresses,
        edits: &mut DeviceEdits,
        site: &str,
        pending: &Pending<'_>,
    ) -> Result<()> {
        let body = &pending.row.body;
        let DaiObservationBody::Dhcpv6Lease {
            time,
            msg,
            ip,
            prefix_len,
            duid_mac,
            ..
        } = body
        else {
            return Ok(());
        };
        let device = if prefix_len.is_none() {
            let address = self.address(addresses, site, *ip)?;
            let mut indexed = self.index_evidence(address, site, *ip, pending, false)?;
            // One applied again keeps its decision, and the bindings reflect it.
            if indexed.stored.is_none() {
                if indexed.row.reply.is_some() {
                    let at = (site, *ip);
                    self.decide_reply(address, edits, at, pending, &mut indexed)?;
                } else if address
                    .lock
                    .current
                    .is_some_and(|latest| pending.order < latest)
                {
                    self.recompute_address(address, site, *ip, *time, None)?;
                    self.revise(address, edits, (site, *ip), pending.order)?;
                } else {
                    self.bind_dhcpv6(&mut address.bindings, site, &indexed.row, false)?;
                    address.lock.raise(pending.order);
                }
            }
            let row = &indexed.row;
            let mac = row
                .decision()
                .and_then(|decision| decision_mac(decision, row));
            let claim = self.reply_claim(site, row, mac.as_deref())?;
            claim.map(|(claim, _)| claim.device)
        } else if *msg == DaiDhcpv6Msg::Reply {
            // A prefix is stored nowhere, and has no result.
            let mac = duid_mac.map(mac_text);
            let device = mac.map_or(Ok(None), |mac| self.mac_owner(&mac, *time))?;
            if let Some(device) = device {
                self.dai.write_attribute(
                    self.txn,
                    self.customer,
                    device,
                    &AttributeRow {
                        observed: ObservedRow {
                            body: body.clone(),
                            first_seen: *time,
                            last_seen: *time,
                        },
                        site: site.to_owned(),
                        ip: *ip,
                    },
                )?;
            }
            device
        } else {
            None
        };
        if let Some(device) = device {
            self.touch(edits, device, *time, *time)?;
        }
        Ok(())
    }
}
