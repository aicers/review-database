//! `DHCPv6` links to existing MAC owners, or to the endpoint using a shared MAC;
//! DUIDs never identify devices.

use anyhow::Result;
use review_protocol::types::DaiDhcpv6Msg;
use uuid::Uuid;

use super::{Addresses, Bindings, DaiObservationBody, DeviceEdits, Env, NewBinding, Pending};
use crate::tables::dai::{
    mac_choice::MacChoice,
    observed::{AttributeRow, ObservedRow, mac_text},
};

impl Env<'_> {
    /// Returns the device of an O31 at `time` whose DUID holds `mac` and whose
    /// result is `choice`, which that of a prefix has not.
    fn dhcpv6_device(
        &self,
        choice: Option<MacChoice>,
        mac: Option<[u8; 6]>,
        time: i64,
    ) -> Result<Option<Uuid>> {
        let Some(mac) = mac.map(mac_text) else {
            return Ok(None);
        };
        Ok(self.claim(choice, &mac, time)?.map(|claim| claim.device))
    }

    pub(super) fn bind_dhcpv6(
        &self,
        bindings: &mut Bindings,
        body: &DaiObservationBody,
        choice: Option<MacChoice>,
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
        } = body
        else {
            return Ok(());
        };
        if *msg == DaiDhcpv6Msg::Reply && *valid_lifetime > 0 {
            if let Some(mac) = duid_mac.map(mac_text)
                && let Some(claim) = self.claim(choice, &mac, *time)?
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
        let mut choice = None;
        if prefix_len.is_none() {
            let address = self.address(addresses, site, *ip)?;
            let indexed = self.index_evidence(address, site, *ip, pending, false)?;
            let existed = indexed.stored.is_some();
            choice = indexed.row.choice;
            if address
                .lock
                .current
                .is_some_and(|latest| pending.order < latest)
            {
                if !existed {
                    self.recompute_address(address, site, *ip, *time, None)?;
                }
            } else {
                self.bind_dhcpv6(&mut address.bindings, body, choice, |_| None)?;
                address.lock.raise(pending.order);
            }
        }
        if *msg == DaiDhcpv6Msg::Reply
            && (prefix_len.is_some() || *valid_lifetime > 0)
            && let Some(device) = self.dhcpv6_device(choice, *duid_mac, *time)?
        {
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
