//! `DHCPv6` links to existing MAC owners, or to the endpoint using a shared MAC.
//!
//! A DUID is no identifier of a device. Where its MAC gives a Reply for an address
//! no device, the Reply goes to the device of the endpoint the DUID was linked to,
//! if there is one (see `duid_link`). The endpoint is stored with the evidence when
//! it is first applied ([`Env::linked_endpoint`]), and goes before the MAC and its
//! result in everything that uses the evidence. A Reply stored without one keeps
//! following its MAC. Prefixes go by the MAC only.

use anyhow::Result;
use review_protocol::types::DaiDhcpv6Msg;
use uuid::Uuid;

use super::{Addresses, Bindings, DaiObservationBody, DeviceEdits, Env, NewBinding, Pending};
use crate::tables::dai::{
    binding::{Claim, ClaimId},
    device::{EvidenceRow, Identifier},
    duid_link::Reply,
    mac_choice::MacChoice,
    observed::{AttributeRow, ObservedRow, mac_text},
};

impl Env<'_> {
    /// Returns the endpoint to store with an observation of `body`, applied for the
    /// first time, whose result is `choice`: that its DUID is linked to, if it is a
    /// Reply without a device by its MAC and the endpoint was on a device at its
    /// time.
    ///
    /// It moves the time of last use of the link, and signs a late Reply without a
    /// device by its MAC for the processing of endpoints. The caller has read the IP
    /// state of the address for update and writes it.
    pub(super) fn linked_endpoint(
        &self,
        body: &DaiObservationBody,
        choice: Option<MacChoice>,
    ) -> Result<Option<Uuid>> {
        let Some(reply) = Reply::of(body) else {
            return Ok(None);
        };
        let (dai, txn, customer) = (self.dai, self.txn, self.customer);
        if dai.has_device_by_mac(txn, customer, &reply, choice)? {
            return Ok(None);
        }
        dai.sign_late_reply(txn, customer, &reply, self.now)?;
        let Some(endpoint) = dai.linked_endpoint_in(txn, customer, reply.duid)? else {
            return Ok(None);
        };
        if self
            .owner_of(&Identifier::endpoint(endpoint), reply.time)?
            .is_none()
        {
            return Ok(None);
        }
        dai.use_link(txn, customer, &reply)?;
        Ok(Some(endpoint))
    }

    /// Returns whom an O31 at `time` whose DUID holds `mac` binds its address to, or
    /// attaches its prefix to: the device of `linked`, the endpoint stored with it,
    /// if there is one, else that of the MAC by the result `choice`. A prefix has
    /// neither.
    fn dhcpv6_claim<'m>(
        &self,
        linked: Option<Uuid>,
        choice: Option<MacChoice>,
        mac: Option<&'m str>,
        time: i64,
    ) -> Result<Option<Claim<'m>>> {
        if let Some(endpoint) = linked {
            let device = self.owner_of(&Identifier::endpoint(endpoint), time)?;
            return Ok(device.map(|device| Claim {
                device,
                id: ClaimId::Endpoint(endpoint),
                endpoint: None,
                shared_mac: false,
            }));
        }
        mac.map_or(Ok(None), |mac| self.claim(choice, mac, time))
    }

    /// Applies `row`, the evidence row of an O31, to `bindings`; `kept` gives the
    /// inactivity time of the binding of a device it had started before, if any.
    pub(super) fn bind_dhcpv6(
        &self,
        bindings: &mut Bindings,
        row: &EvidenceRow,
        kept: impl FnOnce(Uuid) -> Option<i64>,
    ) -> Result<()> {
        let DaiObservationBody::Dhcpv6Lease {
            time,
            msg,
            duid,
            iaid,
            duid_mac,
            valid_lifetime,
            prefix_len: None,
            ..
        } = &row.body
        else {
            return Ok(());
        };
        if *msg == DaiDhcpv6Msg::Reply && *valid_lifetime > 0 {
            let mac = duid_mac.map(mac_text);
            if let Some(claim) =
                self.dhcpv6_claim(row.duid_endpoint, row.choice, mac.as_deref(), *time)?
            {
                bindings.reply_v6(
                    *time,
                    &NewBinding {
                        claim,
                        server_id: None,
                        lease_end: Some(time.saturating_add(
                            i64::from(*valid_lifetime).saturating_mul(1_000_000_000),
                        )),
                    },
                    (duid, *iaid),
                    || kept(claim.device).unwrap_or_else(|| self.inactivity(Some(*valid_lifetime))),
                );
            }
        } else {
            bindings.release_v6(*time, duid, *iaid);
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
            valid_lifetime,
            ..
        } = body
        else {
            return Ok(());
        };
        // Whose it is by what is stored with it. A prefix is stored nowhere.
        let (mut linked, mut choice) = (None, None);
        if prefix_len.is_none() {
            let address = self.address(addresses, site, *ip)?;
            let indexed = self.index_evidence(address, site, *ip, pending, false)?;
            let existed = indexed.stored.is_some();
            (linked, choice) = (indexed.row.duid_endpoint, indexed.row.choice);
            if address
                .lock
                .current
                .is_some_and(|latest| pending.order < latest)
            {
                if !existed {
                    self.recompute_address(address, site, *ip, *time, None)?;
                }
            } else {
                self.bind_dhcpv6(&mut address.bindings, &indexed.row, |_| None)?;
                address.lock.raise(pending.order);
            }
        }
        let mac = duid_mac.map(mac_text);
        if *msg == DaiDhcpv6Msg::Reply
            && (prefix_len.is_some() || *valid_lifetime > 0)
            && let Some(claim) = self.dhcpv6_claim(linked, choice, mac.as_deref(), *time)?
        {
            let device = claim.device;
            if prefix_len.is_some() {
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
            self.touch(edits, device, *time, *time)?;
        }
        Ok(())
    }
}
