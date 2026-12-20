//! `DHCPv6` links to existing MAC owners; DUIDs never identify devices.

use anyhow::Result;
use review_protocol::types::DaiDhcpv6Msg;
use uuid::Uuid;

use super::{Addresses, Bindings, DaiObservationBody, DeviceEdits, Env, NewBinding, Pending};
use crate::tables::dai::observed::{AttributeRow, ObservedRow, mac_text};

impl Env<'_> {
    fn dhcpv6_owner(&self, mac: Option<[u8; 6]>, time: i64) -> Result<Option<(Uuid, String)>> {
        let Some(mac) = mac.map(mac_text) else {
            return Ok(None);
        };
        Ok(self.mac_owner(&mac, time)?.map(|device| (device, mac)))
    }

    pub(super) fn bind_dhcpv6(
        &self,
        bindings: &mut Bindings,
        body: &DaiObservationBody,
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
            if let Some((device, mac)) = self.dhcpv6_owner(*duid_mac, *time)? {
                bindings.reply_v6(
                    *time,
                    &NewBinding {
                        device,
                        mac: &mac,
                        server_id: None,
                        lease_end: Some(time.saturating_add(
                            i64::from(*valid_lifetime).saturating_mul(1_000_000_000),
                        )),
                    },
                    (duid, *iaid),
                    || kept(device).unwrap_or_else(|| self.inactivity(Some(*valid_lifetime))),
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
        if prefix_len.is_none() {
            let address = self.address(addresses, site, *ip)?;
            let existed = self
                .index_evidence(address, site, *ip, pending, false)?
                .stored
                .is_some();
            if address
                .lock
                .current
                .is_some_and(|latest| pending.order < latest)
            {
                if !existed {
                    self.recompute(&mut address.bindings, site, *ip, *time, None)?;
                }
            } else {
                self.bind_dhcpv6(&mut address.bindings, body, |_| None)?;
                address.lock.raise(pending.order);
            }
        }
        if *msg == DaiDhcpv6Msg::Reply
            && (prefix_len.is_some() || *valid_lifetime > 0)
            && let Some((device, _)) = self.dhcpv6_owner(*duid_mac, *time)?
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
