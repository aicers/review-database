//! O20 (ARP) binding evidence: the exclusion of virtual MACs and of a MAC
//! seen with too many IP addresses, the device creation cap, the binding
//! rules and the switch rule, as an application decides them and as a
//! recomputation replays them; and the retention of the state they decide
//! from.
//!
//! O37 (neighbor discovery) is applied here too, since it goes by the same rules
//! but for what `ndp` has: a `Claimed` does what an O20 does, and `Confirmed` and
//! `Tentative` do less. What is said of an O20 below holds for an O37. An O37 can also
//! show the device of a `DHCPv6` lease and switch the binding it gets, for which it
//! never goes by the switch candidate ([`takes_lease`]); `lease` has those rules.
//!
//! An O20's time is its first seen time. The first application of an O20
//! records what it decided in its evidence row (`EvidenceRow::arp`); every
//! later application of the same row and every replay acts by that record
//! and reads none of the state below again.
//!
//! Where endpoints report the address, whether an O20 switches another device's
//! binding is not left to the order of arrival. If a report starts at or before
//! its time, the stored O20 rows decide it, at its first application and in every
//! replay ([`seen_twice`]), and the record follows. So they do if evidence at the
//! address with a MAC that was shared then (see `mac_choice`) is at or before it,
//! itself included: whose O20 it is then does not follow from its MAC. The record
//! counts again once retention has deleted the reports and that evidence.
//!
//! From the first `DHCPv6` Reply for the address on the stored rows decide it at the first
//! application too, as the switch candidate knows of no lease. A replay goes by the record
//! there, unless a Reply or the end of a lease came late (see `lease`).
//!
//! The state is three column families, every key starting with the
//! customer id:
//!
//! - `dai arp macs`, keyed by (customer, site, MAC, VLAN): each IP address
//!   an O20 of that MAC and VLAN gave, with its latest last seen time;
//! - `dai arp ips`, keyed by (customer, site, IP): the switch candidate of
//!   the address;
//! - `dai arp creations`, keyed by (customer, site, UTC hour): how many
//!   devices O20 and O37 created in the site in that hour of application time.
//!
//! O37 shares the last two, and counts its addresses in a family of its own.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use anyhow::{Context, Result};
use review_protocol::types::{DaiNeighborClaim, DaiObservationBody, DaiObservationKind};
use rocksdb::{Direction, IteratorMode};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Address, AddressEvidence, Addresses, Claim, Env, EvidenceFacts, Indexed, Pending,
    StoredEvidence,
    lease::{LeaseWindow, lease_spans},
    ndp,
};
use crate::Map;
use crate::tables::dai::{
    Dai, DaiRead, KeyReader, KeyWriter, ROWS_PER_TRANSACTION,
    binding::{ArpTarget, Bindings, ClaimId},
    cursor::DAY,
    device::{
        ArpDecision, ArpExclusionEnd, DeviceEdits, EvidenceRow, Identifier, IdentifierRow,
        OrderKey, address_key, decode_device_binding_key, decode_evidence_key, device_prefix,
        evidence_key, evidence_key_prefix, valid_mac,
    },
    hash::exclusion_end_hash,
    host::within,
    kind_number,
    observation::DaiCounterKind,
    observed::mac_text,
};

/// An O20 whose (site, MAC, VLAN) was seen with this many distinct IP
/// addresses within [`ARP_COUNT_WINDOW`] or more is excluded.
pub(in crate::tables::dai) const ARP_EXCLUSION_IPS: usize = 16;
/// The window, up to an O20's last seen time, in which the IP addresses of
/// its (site, MAC, VLAN) count: 24 hours.
pub(in crate::tables::dai) const ARP_COUNT_WINDOW: i64 = DAY;
/// The most devices O20 and O37 together create per (customer, site) and UTC
/// clock hour of application time.
pub(in crate::tables::dai) const ARP_DEVICE_CAP: u32 = 200;
/// One hour, in nanoseconds.
const HOUR: i64 = DAY / 24;
/// The age past which a switch candidate counts as absent: 1 hour. A switch
/// takes sightings of the new MAC in two different slots within it.
pub(in crate::tables::dai) const ARP_CANDIDATE_AGE: i64 = HOUR;

/// The step a recomputation runs in place of the replay of a late
/// observation: its order key and what applies it to the bindings, given how to
/// decide a switch if the evidence at the address decides it, and how to decide one
/// of a lease. It returns whether the observation switched a binding.
pub(super) type LiveStep<'s> = (
    OrderKey,
    &'s mut dyn FnMut(&mut Bindings, Option<ArpSwitch<'_>>, LeaseSwitch<'_>) -> Result<bool>,
);

/// What an O20 or O37 says of its MAC and IP address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Says {
    /// An O20: the host uses the address.
    Arp,
    /// A `Claimed` O37: the host uses the address.
    Claimed,
    /// A `Confirmed` O37: the host, or a device that answers for it, as mostly a
    /// router does, answers a peer that knows the address.
    Confirmed { router: bool },
    /// A `Tentative` O37: the host checks whether the address is free.
    Tentative,
}

impl Says {
    /// Returns whether it can replace another device's binding, and counts as one
    /// of the two sightings that takes.
    fn claims(self) -> bool {
        matches!(self, Self::Arp | Self::Claimed)
    }

    /// Returns the number of distinct IP addresses of its MAC from which on it is
    /// excluded.
    fn exclusion_ips(self) -> usize {
        match self {
            Self::Arp => ARP_EXCLUSION_IPS,
            Self::Claimed | Self::Confirmed { .. } | Self::Tentative => ndp::NDP_EXCLUSION_IPS,
        }
    }
}

/// What the body of an O20 or O37 holds.
#[derive(Clone, Copy, Debug)]
pub(super) struct Pair {
    mac: [u8; 6],
    ip: IpAddr,
    vlan: Option<u16>,
    pub(super) says: Says,
}

impl Pair {
    /// Returns that of `body`, or `None` if it is neither an O20 nor an O37.
    pub(super) fn of(body: &DaiObservationBody) -> Option<Self> {
        match *body {
            DaiObservationBody::ArpPair { mac, ip, vlan, .. } => Some(Self {
                mac,
                ip,
                vlan,
                says: Says::Arp,
            }),
            DaiObservationBody::NeighborDiscovery {
                mac,
                ip,
                vlan,
                claim,
                router,
            } => Some(Self {
                mac,
                ip,
                vlan,
                says: match claim {
                    DaiNeighborClaim::Claimed => Says::Claimed,
                    DaiNeighborClaim::Confirmed => Says::Confirmed { router },
                    DaiNeighborClaim::Tentative => Says::Tentative,
                },
            }),
            _ => None,
        }
    }

    /// Returns the MAC as an identifier has it.
    pub(super) fn mac(&self) -> String {
        mac_text(self.mac)
    }

    pub(super) fn mac_bytes(&self) -> [u8; 6] {
        self.mac
    }

    /// Returns whether it is an O37, and no O20.
    pub(super) fn is_o37(&self) -> bool {
        self.says != Says::Arp
    }
}

/// An O20 or O37 decided as evidence, as it counts for whether another one
/// switches a binding, or opens one.
pub(super) struct ArpSighting {
    pub(super) order: OrderKey,
    /// When it was last seen.
    pub(super) last: i64,
    pub(super) slot: i64,
    pub(super) mac: String,
    /// The device it is of.
    pub(super) device: Option<Uuid>,
    pub(super) says: Says,
}

/// Returns whether an O20, or `Claimed` O37, of `claim` with the order key `order`,
/// from the slot starting at `slot`, switches a binding of the device `bound`,
/// given `sightings`, the O20 and O37 rows of the address in order: whether another
/// one of the same MAC and device, from a different slot, was first seen within the
/// hour before it, and none of `bound`, an O37 of any claim included, between the
/// two.
pub(super) fn seen_twice(
    sightings: &[ArpSighting],
    (order, slot): (OrderKey, i64),
    claim: &Claim<'_>,
    bound: Option<Uuid>,
) -> bool {
    let since = order.time.saturating_sub(ARP_CANDIDATE_AGE);
    let before = sightings.partition_point(|seen| seen.order < order);
    sightings
        .iter()
        .take(before)
        .rev()
        .take_while(|seen| seen.order.time >= since)
        .find_map(|seen| {
            if seen.device == bound {
                Some(false)
            } else {
                (seen.says.claims()
                    && claim.id == ClaimId::Mac(&seen.mac)
                    && seen.device == Some(claim.device)
                    && seen.slot != slot)
                    .then_some(true)
            }
        })
        .unwrap_or_default()
}

/// Returns whether a `Claimed` O37 of `claim` with the order key `order`, from the slot
/// starting at `slot`, switches the binding of the device `bound` that a lease started
/// at `lease_start` has by neighbor discovery, given `sightings` as [`seen_twice`] has
/// them: whether another one of the same MAC and device, from a different slot, was
/// first seen within the hour before it and last seen during the lease, and no
/// `Claimed` or `Confirmed` of `bound` between the two.
pub(super) fn takes_lease(
    sightings: &[ArpSighting],
    lease_start: i64,
    (order, slot): (OrderKey, i64),
    claim: &Claim<'_>,
    bound: Uuid,
) -> bool {
    let since = order.time.saturating_sub(ARP_CANDIDATE_AGE);
    let before = sightings.partition_point(|seen| seen.order < order);
    sightings
        .iter()
        .take(before)
        .rev()
        .take_while(|seen| seen.order.time >= since)
        .filter(|seen| seen.last >= lease_start)
        .find_map(|seen| {
            if seen.device == Some(bound) {
                (seen.says != Says::Tentative).then_some(false)
            } else {
                (seen.says.claims()
                    && claim.id == ClaimId::Mac(&seen.mac)
                    && seen.device == Some(claim.device)
                    && seen.slot != slot)
                    .then_some(true)
            }
        })
        .unwrap_or_default()
}

/// How a `Claimed` O37 meeting another device's open O31 binding by neighbor discovery
/// decides whether it switches it. The switch candidate of the address, which knows of
/// no lease, never does.
#[derive(Clone, Copy, Default)]
pub(super) struct LeaseSwitch<'s> {
    /// Whether it did when it was applied before. A lease that was taken from a device
    /// never goes back to it because of what is found out later.
    pub(super) recorded: bool,
    /// The O20 and O37 rows of the address, the order key and slot of the O37 and the
    /// start of the lease it is in, if they decide whether it does now.
    pub(super) rows: Option<(&'s [ArpSighting], (OrderKey, i64), i64)>,
}

impl LeaseSwitch<'_> {
    fn decide(&self, claim: &Claim<'_>, bound: Option<Uuid>) -> bool {
        self.recorded
            || self
                .rows
                .zip(bound)
                .is_some_and(|((sightings, own, lease_start), bound)| {
                    takes_lease(sightings, lease_start, own, claim, bound)
                })
    }
}

/// The stored value of a `dai arp macs` or `dai ndp macs` row: each IP address with
/// the latest last seen time an O20, or an O37, gave it.
pub(in crate::tables::dai) type ArpMacRow = BTreeMap<IpAddr, i64>;

/// The stored value of a `dai arp ips` row: the switch candidate of an
/// address.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(in crate::tables::dai) struct ArpCandidate {
    /// The MAC seen at the address while another device's O20 or O37 binding was
    /// open there.
    pub(in crate::tables::dai) mac: String,
    /// The start of the slot it was first seen in.
    pub(in crate::tables::dai) slot_start: i64,
    /// When the candidate was written: the time of the O20 or O37 that wrote it.
    pub(in crate::tables::dai) written: i64,
}

/// How an O20 or `Claimed` O37 meeting another device's open O20, O37 or
/// self-report binding decides whether it switches it, and a `Confirmed` O37
/// meeting none whether an earlier one lets it open one.
#[derive(Clone, Copy)]
pub(super) enum ArpSwitch<'s> {
    /// Applied for the first time, from the slot starting at `slot`: by the
    /// switch candidate of (`site`, `ip`), which it updates. A `Confirmed` is
    /// never decided so.
    Decide {
        site: &'s str,
        ip: IpAddr,
        slot: i64,
    },
    /// Applied again or replayed: as its first application recorded.
    Recorded(bool),
    /// Applied or replayed where a report starts, or evidence with a shared MAC
    /// is, at or before it, or applied for the first time where a `DHCPv6` Reply is at
    /// or before it or, for a `Confirmed`, anywhere: by the O20 and O37 rows of the
    /// address, given its order key and slot.
    Sighted {
        sightings: &'s [ArpSighting],
        order: OrderKey,
        slot: i64,
    },
}

/// What an O20 or O37 did to the binding open at its time.
#[derive(Clone, Copy, Default)]
pub(super) struct ArpBound {
    /// Whether it bound the device or extended its binding, or met a binding of
    /// the device that it leaves as it is: the device is touched.
    pub(super) touch: bool,
    /// Whether it switched another device's O20, O37 or self-report binding
    /// because of an earlier sighting, or, a `Confirmed`, opened one because of one.
    pub(super) by_sighting: bool,
    /// Whether it shows the device a switch candidate would take the address from,
    /// which clears the candidate.
    pub(super) shows_holder: bool,
}

/// Returns whether `mac` is a virtual router MAC: VRRP
/// (`00:00:5e:00:01:xx`, `00:00:5e:00:02:xx`) or HSRP (`00:00:0c:07:ac:xx`,
/// `00:00:0c:9f:fx:xx`, and for `IPv6` `00:05:73:a0:0x:xx`).
pub(in crate::tables::dai) fn is_virtual_mac(mac: [u8; 6]) -> bool {
    matches!(
        mac,
        [0x00, 0x00, 0x5e, 0x00, 0x01 | 0x02, _] | [0x00, 0x00, 0x0c, 0x07, 0xac, _]
    ) || matches!(mac, [0x00, 0x00, 0x0c, 0x9f, byte, _] if byte & 0xf0 == 0xf0)
        || matches!(mac, [0x00, 0x05, 0x73, 0xa0, byte, _] if byte & 0xf0 == 0x00)
}

/// Returns the key of the `dai arp macs` or `dai ndp macs` row of (`customer`,
/// `site`, `mac`, `vlan`); a missing VLAN is a value of its own.
pub(in crate::tables::dai) fn arp_mac_key(
    customer: u32,
    site: &str,
    mac: &str,
    vlan: Option<u16>,
) -> Vec<u8> {
    let writer = KeyWriter::default().u32(customer).str(site).str(mac);
    match vlan {
        None => writer.byte(0),
        Some(vlan) => writer.byte(1).u16(vlan),
    }
    .finish()
}

/// Returns the key of the `dai arp creations` row of (`customer`, `site`)
/// for the UTC hour starting at `hour`.
fn creation_key(customer: u32, site: &str, hour: i64) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .str(site)
        .i64(hour)
        .finish()
}

/// Returns the start of the UTC hour of the key of a `dai arp creations`
/// row.
fn decode_creation_key(key: &[u8]) -> Result<i64> {
    let mut reader = KeyReader::new(key);
    reader.u32()?;
    reader.str()?;
    let hour = reader.i64()?;
    reader.finish()?;
    Ok(hour)
}

/// Closes, as an "ARP exclusion end" row of `kind`, O20 or O37, and `mac` at
/// `time` replays, the binding of that kind of `mac` open at `time`, with an
/// estimated end.
pub(super) fn replay_exclusion_end(
    bindings: &mut Bindings,
    kind: DaiObservationKind,
    mac: &str,
    time: i64,
) {
    if let Some(start) = open_binding_of(bindings, kind, mac, time) {
        bindings.close_estimated(start, time);
    }
}

/// Returns the start of the binding open at `time` if it is a binding of `kind`
/// whose evidence MAC is `mac`.
fn open_binding_of(
    bindings: &Bindings,
    kind: DaiObservationKind,
    mac: &str,
    time: i64,
) -> Option<i64> {
    let start = bindings.open_at(time)?;
    bindings
        .get(start)
        .filter(|row| {
            row.evidence_kind == kind_number(kind)
                && row.evidence_identifier == Identifier::mac(mac)
        })
        .map(|_| start)
}

impl Env<'_> {
    /// Applies an O20 or O37 at its site `site` and its `ip`.
    #[allow(clippy::too_many_lines)] // Deciding, binding and recording it are one step.
    pub(super) fn apply_pair(
        &self,
        addresses: &mut Addresses,
        edits: &mut DeviceEdits,
        site: &str,
        pending: &Pending<'_>,
    ) -> Result<()> {
        let Some(pair) = Pair::of(&pending.row.body) else {
            return Ok(());
        };
        let (ip, first, last) = (pair.ip, pending.row.first_seen, pending.row.last_seen);
        let address = self.address(addresses, site, ip)?;
        let indexed = self.index_evidence(address, site, ip, pending, false)?;
        if let Some(decision) = indexed.stored.as_ref().and_then(|(_, stored)| stored.arp) {
            return self.reapply_pair(addresses, edits, site, pending, &indexed, decision);
        }

        let mac = pair.mac();
        if self.excludes(addresses, site, pending, (&pair, &mac), &indexed)? {
            return Ok(());
        }

        // The holder of the MAC, and the device the evidence is of.
        let Some(holder) = self.arp_device(edits, site, &mac, first)? else {
            self.dai.add_counter(
                self.txn,
                self.customer,
                DaiCounterKind::ArpDeviceCapExceeded,
                self.now,
                1,
            )?;
            self.raise_order(addresses, site, ip, pending)?;
            return self.record_unbound(
                addresses,
                (site, ip),
                pending,
                &indexed,
                ArpDecision::Capped,
            );
        };

        let Some(claim) = self.claim_of(indexed.row.choice, &mac, first, || Ok(Some(holder)))?
        else {
            self.raise_order(addresses, site, ip, pending)?;
            let decision = ArpDecision::evidence(&pending.row.body, false);
            return self.record_arp(&indexed, decision);
        };

        // The binding. Where a report starts, or evidence with a shared MAC or a `DHCPv6`
        // Reply is, at or before it, the rows decide, and always for a `Confirmed`, which
        // no switch candidate tells of.
        let address = self.address(addresses, site, ip)?;
        let rows_decide = self.do_rows_decide(address, site, ip, first)?;
        // Of the leases there a binding by neighbor discovery is always switched by the
        // rows.
        let leased = pair.says != Says::Arp && self.has_replies(address, site, ip)?;
        let sightings = if rows_decide || leased || matches!(pair.says, Says::Confirmed { .. }) {
            self.recent_sightings(site, ip, first)?
        } else {
            Vec::new()
        };
        let own = (pending.order, pending.slot_start);
        let (lease_start, has_empty) = if leased {
            self.lease_at(address, (site, ip), first)?
        } else {
            (None, false)
        };
        let lease = LeaseSwitch {
            recorded: false,
            rows: lease_start.map(|start| (&sightings[..], own, start)),
        };
        let switch = if rows_decide || matches!(pair.says, Says::Confirmed { .. }) {
            ArpSwitch::Sighted {
                sightings: &sightings,
                order: pending.order,
                slot: pending.slot_start,
            }
        } else {
            ArpSwitch::Decide {
                site,
                ip,
                slot: pending.slot_start,
            }
        };
        let address = self.address(addresses, site, ip)?;
        let late = address
            .lock
            .current
            .is_some_and(|latest| pending.order < latest);
        let window = leased.then(|| LeaseWindow::after(pending.order, last));
        let mut switches = Vec::new();
        let bound = if late {
            let mut bound = ArpBound::default();
            let mut step = |bindings: &mut Bindings,
                            sighted: Option<ArpSwitch<'_>>,
                            lease: LeaseSwitch<'_>|
             -> Result<bool> {
                let switch = (sighted.unwrap_or(switch), lease);
                bound =
                    self.bind_pair(bindings, pair.says, &claim, (first, last), switch, || {
                        self.inactivity(None)
                    })?;
                Ok(bound.by_sighting)
            };
            let live = Some((pending.order, &mut step as _));
            switches = self.recompute_window(address, site, ip, first, window, live)?;
            bound
        } else {
            let bound = self.bind_pair(
                &mut address.bindings,
                pair.says,
                &claim,
                (first, last),
                (switch, lease),
                || self.inactivity(None),
            )?;
            address.lock.raise(pending.order);
            bound
        };
        if bound.shows_holder && !rows_decide {
            self.clear_candidate(site, ip, last)?;
        }
        if bound.touch {
            self.touch(edits, claim.device, first, last)?;
        }
        self.record_arp(
            &indexed,
            ArpDecision::evidence(&pending.row.body, bound.by_sighting),
        )?;
        if let Some(window) = window {
            let address = self.address(addresses, site, ip)?;
            self.follow_switches(address, edits, (site, ip), window, switches)?;
            if has_empty {
                self.fill_leases(address, edits, (site, ip), pending.order)?;
            }
        }
        Ok(())
    }

    /// Returns whether `pending`, an O20 or O37 that `pair` holds the content of and
    /// `mac` the MAC, applied for the first time at `site`, is excluded, and records it
    /// in the evidence row `indexed` wrote if so.
    ///
    /// An excluded one binds nothing. The one that brings its MAC to the threshold also
    /// closes the bindings of the MAC of its kind, after its decision is recorded, so
    /// that a recomputation of its own address replays it as excluded.
    fn excludes(
        &self,
        addresses: &mut Addresses,
        site: &str,
        pending: &Pending<'_>,
        (pair, mac): (&Pair, &str),
        indexed: &Indexed,
    ) -> Result<bool> {
        let (first, last) = (pending.row.first_seen, pending.row.last_seen);
        let mut crosses = false;
        let decision = if is_virtual_mac(pair.mac) || valid_mac(&pair.mac).is_none() {
            ArpDecision::VirtualMac
        } else {
            let (before, after) = self.count_ip(site, mac, pair, last)?;
            let limit = pair.says.exclusion_ips();
            if after < limit {
                return Ok(false);
            }
            crosses = before < limit;
            ArpDecision::Threshold
        };
        self.raise_order(addresses, site, pair.ip, pending)?;
        self.record_unbound(addresses, (site, pair.ip), pending, indexed, decision)?;
        if crosses {
            if pair.says != Says::Arp {
                let at = (self.customer, site, mac);
                self.dai
                    .record_ndp_exclusion(self.txn, at, pending.slot_start, first)?;
                let excluded = (site.to_owned(), pair.mac);
                self.excluded.borrow_mut().insert(excluded);
            }
            self.exclude(addresses, site, mac, pending, &indexed.key)?;
        }
        Ok(true)
    }

    /// Applies again an O20 or O37 whose evidence row recorded `decision`, the
    /// same one re-sent or from another sensor or channel of the site, merged into its
    /// row: it decides nothing again and creates no device.
    ///
    /// Every one whose MAC was not excluded as virtual or not unicast was
    /// counted at its first application, so if the merge widened the row's last
    /// seen time, that time goes to its `dai arp macs` or `dai ndp macs` row,
    /// which keeps the later of it and the time stored there for the IP
    /// address. The count this gives decides nothing again.
    ///
    /// Beyond that, an excluded or capped one does nothing, except that the
    /// switches after it are decided by the rows if it carries a shared MAC and the
    /// merge made its first seen time earlier. For one that is evidence, the
    /// bindings become those of replaying the merged row by its record:
    /// unchanged unless the merge widened the row's times; applied at once
    /// if only its last seen time widened and the row is still the latest
    /// binding evidence of the address; recomputed from the row's time
    /// otherwise. The device it is of is touched if it is bound at
    /// the address at this sighting's first seen time or binding is suppressed
    /// there by a shared-IP declaration, and, if its own O20 or O37
    /// binding is open then, the address's switch candidate is cleared when
    /// this sighting was last seen at or after the candidate was written,
    /// as any sighting of the bound MAC between two sightings of the
    /// candidate's MAC clears it. A sighting the candidate is newer than,
    /// such as an unchanged re-send of an earlier row, leaves it, and so does
    /// one no earlier than a report of the address or evidence there with a shared
    /// MAC, for which there is no candidate.
    fn reapply_pair(
        &self,
        addresses: &mut Addresses,
        edits: &mut DeviceEdits,
        site: &str,
        pending: &Pending<'_>,
        indexed: &Indexed,
        decision: ArpDecision,
    ) -> Result<()> {
        let (Some(pair), Some((stored_last, stored))) =
            (Pair::of(&pending.row.body), &indexed.stored)
        else {
            return Ok(());
        };
        let (ip, first, last) = (pair.ip, pending.row.first_seen, pending.row.last_seen);
        let mac = pair.mac();
        let merged_first = indexed.row.first_seen;
        let merged_last = (*stored_last).max(last);
        let earlier = merged_first < stored.first_seen;
        let later = merged_last > *stored_last;
        if later && decision != ArpDecision::VirtualMac {
            self.count_ip(site, &mac, &pair, merged_last)?;
        }
        let Some(by_sighting) = decision.by_sighting() else {
            if earlier {
                let address = self.address(addresses, site, ip)?;
                let order = OrderKey::of(&indexed.row.body, merged_first, pending.hash);
                self.decide_switches_after(address, site, ip, &indexed.row, order)?;
            }
            return Ok(());
        };
        let choice = indexed.row.choice;
        let address = self.address(addresses, site, ip)?;
        let stored_order = OrderKey::of(&stored.body, stored.first_seen, pending.hash);
        let leased = pair.says != Says::Arp && self.has_replies(address, site, ip)?;
        if (earlier || later) && leased {
            // With other times it can be during a lease it was not during before.
            let order = OrderKey::of(&indexed.row.body, merged_first, pending.hash);
            let window = LeaseWindow::after(order, merged_last);
            let switches =
                self.recompute_window(address, site, ip, merged_first, Some(window), None)?;
            self.follow_switches(address, edits, (site, ip), window, switches)?;
            self.fill_leases(address, edits, (site, ip), order)?;
        } else if !earlier && later && address.lock.current == Some(stored_order) {
            if let Some(claim) = self.claim(choice, &mac, merged_first)? {
                self.bind_pair(
                    &mut address.bindings,
                    pair.says,
                    &claim,
                    (merged_first, merged_last),
                    (ArpSwitch::Recorded(by_sighting), LeaseSwitch::default()),
                    || self.inactivity(None),
                )?;
            }
        } else if earlier || later {
            self.recompute_address(address, site, ip, merged_first, None)?;
        }
        if let Some(claim) = self.claim(choice, &mac, first)? {
            let target = address.bindings.arp_target(first, &claim);
            // An O37 may leave its device's own binding as it is.
            let holds = matches!(target, ArpTarget::Own(_))
                || pair.says != Says::Arp
                    && matches!(target, ArpTarget::OwnReplaced(_) | ArpTarget::OwnReport(_))
                || matches!(pair.says, Says::Claimed | Says::Confirmed { .. })
                    && matches!(target, ArpTarget::Lease { same: true, .. });
            if holds && !self.do_rows_decide(address, site, ip, merged_first)? {
                // A sighting of the bound MAC clears the switch candidate,
                // whether or not it merged into an earlier row: the
                // candidate is state for later decisions, not one of this
                // evidence's own. Only a sighting not older than the candidate
                // falls between the candidate's sightings.
                self.clear_candidate(site, ip, last)?;
            }
            if holds
                || matches!(
                    target,
                    ArpTarget::Strong { same: true } | ArpTarget::Lease { same: true, .. }
                )
                || address.bindings.suppressed(first)
            {
                self.touch(edits, claim.device, first, last)?;
            }
        }
        Ok(())
    }

    /// Raises the order key of (`site`, `ip`) to that of `pending` if that
    /// is later: an O20 or O37 that binds nothing is binding evidence too.
    fn raise_order(
        &self,
        addresses: &mut Addresses,
        site: &str,
        ip: IpAddr,
        pending: &Pending<'_>,
    ) -> Result<()> {
        self.address(addresses, site, ip)?.lock.raise(pending.order);
        Ok(())
    }

    /// Records `decision`, by which `pending`, at (`site`, `ip`), binds
    /// nothing, in the evidence row `indexed` wrote, and has the switches after
    /// it decided by that row if it is late.
    fn record_unbound(
        &self,
        addresses: &mut Addresses,
        (site, ip): (&str, IpAddr),
        pending: &Pending<'_>,
        indexed: &Indexed,
        decision: ArpDecision,
    ) -> Result<()> {
        self.record_arp(indexed, decision)?;
        let address = self.address(addresses, site, ip)?;
        self.decide_switches_after(address, site, ip, &indexed.row, pending.order)
    }

    /// Records `decision` in the evidence row `indexed` wrote.
    fn record_arp(&self, indexed: &Indexed, decision: ArpDecision) -> Result<()> {
        let mut row = indexed.row.clone();
        row.arp = Some(decision);
        Dai::put_row(self.txn, &self.dai.evidence, &indexed.key, &row)
    }

    /// Adds the IP address of `pair`, whose MAC is `mac`, last seen at `last`, to
    /// the `dai arp macs` row, or for an O37 the `dai ndp macs` row, of (`site`,
    /// `mac`, VLAN), and returns the number of its IP addresses last seen
    /// within [`ARP_COUNT_WINDOW`] up to `last` before and after, the latter
    /// counting the added one.
    ///
    /// Only a `dai ndp macs` row is limited: past
    /// [`NDP_MAC_IPS`](ndp::NDP_MAC_IPS) addresses it loses the oldest.
    fn count_ip(
        &self,
        site: &str,
        mac: &str,
        &Pair { ip, vlan, says, .. }: &Pair,
        last: i64,
    ) -> Result<(usize, usize)> {
        let (macs, most) = match says {
            Says::Arp => (&self.dai.arp_macs, usize::MAX),
            Says::Claimed | Says::Confirmed { .. } | Says::Tentative => {
                (&self.dai.ndp_macs, ndp::NDP_MAC_IPS)
            }
        };
        let key = arp_mac_key(self.customer, site, mac, vlan);
        let mut ips: ArpMacRow = Dai::get_row(self.txn, macs, &key)?.unwrap_or_default();
        let from = last.saturating_sub(ARP_COUNT_WINDOW);
        let within = |seen: i64| (from..=last).contains(&seen);
        let before = ips.values().filter(|seen| within(**seen)).count();
        let counted = ips.get(&ip).is_some_and(|seen| within(*seen));
        let after = if counted { before } else { before + 1 };
        let seen = ips.entry(ip).or_insert(last);
        *seen = (*seen).max(last);
        if ips.len() > most
            && let Some(oldest) = ips.iter().min_by_key(|(_, seen)| **seen).map(|(ip, _)| *ip)
        {
            ips.remove(&oldest);
        }
        Dai::put_row(self.txn, macs, &key, &ips)?;
        Ok((before, after))
    }

    /// Closes, at the time of `crossing`, the O20 or O37 that brought `mac` to the
    /// threshold at `site`, every binding of its kind of `mac` open then at any IP
    /// address of the site, with an estimated end, writing an "ARP exclusion
    /// end" row at each address where it closed one. `crossing_key` is the
    /// evidence key of `crossing` now, recorded in each row as a historical
    /// record that a later merge into `crossing`'s row may leave stale.
    ///
    /// The addresses are those of the bindings of every device that held
    /// `mac`, found through `dai device bindings`, those of the bindings `mac`
    /// started of the devices of the endpoints that reported it, which one may have
    /// while another device holds it, and those this application already touched.
    /// Each device's row is read for update
    /// first: a writer adding a binding of the device writes it, so it
    /// conflicts with this application. An address where the close is late
    /// is recomputed, replaying its new row.
    ///
    /// The exclusion of an O37 also ends the bindings of the leases whose device an
    /// O37 of `mac` showed before it. Those go by the exclusions stored for the site
    /// (see [`excluded_after`](Self::excluded_after)), so their addresses are only
    /// recomputed.
    fn exclude(
        &self,
        addresses: &mut Addresses,
        site: &str,
        mac: &str,
        crossing: &Pending<'_>,
        crossing_key: &[u8],
    ) -> Result<()> {
        let time = crossing.row.first_seen;
        let mut ips: BTreeSet<IpAddr> = addresses
            .0
            .keys()
            .filter(|(at, _)| at == site)
            .map(|(_, ip)| *ip)
            .collect();
        if let Some(row) = self
            .dai
            .identifier_in(self.txn, self.customer, &Identifier::mac(mac))?
        {
            let devices: BTreeSet<Uuid> = row
                .device
                .into_iter()
                .chain(row.earlier_owners.iter().map(|owner| owner.device))
                .collect();
            for device in devices {
                self.dai.device_in(self.txn, self.customer, device)?;
                for (key, _) in Dai::scan(
                    &self.dai.device_bindings,
                    self.txn,
                    &device_prefix(self.customer, device),
                )? {
                    let (_, _, at, ip, _) = decode_device_binding_key(&key)?;
                    if at == site {
                        ips.insert(ip);
                    }
                }
            }
        }
        ips.extend(self.bound_by_endpoints(site, mac)?);
        let hash = exclusion_end_hash(crossing.hash)?;
        for ip in ips {
            let address = self.address(addresses, site, ip)?;
            if crossing.kind == DaiObservationKind::NeighborDiscovery {
                // What they show can change although their evidence does not.
                self.note_leases(address, site, ip)?;
            }
            // The leases whose device an O37 of the MAC showed end their bindings by the
            // stored exclusion, also one that started only later.
            if crossing.kind == DaiObservationKind::NeighborDiscovery
                && address.bindings.0.values().any(|row| {
                    row.device_by_ndp
                        && row.evidence_identifier == Identifier::mac(mac)
                        && time < row.effective_end()
                })
            {
                self.recompute_address(address, site, ip, time, None)?;
            }
            let Some(start) = open_binding_of(&address.bindings, crossing.kind, mac, time) else {
                continue;
            };
            let row = EvidenceRow {
                slot_start: crossing.slot_start,
                sensor: crossing.sensor.to_string(),
                body: crossing.row.body.clone(),
                first_seen: time,
                verified: false,
                logon: None,
                arp: None,
                exclusion_end: Some(ArpExclusionEnd {
                    mac: mac.to_string(),
                    crossing: crossing_key.to_vec(),
                }),
                choice: None,
                duid_endpoint: None,
                reply: None,
            };
            let order = row.order(&hash);
            Dai::put_row(
                self.txn,
                &self.dai.evidence,
                &evidence_key(self.customer, site, ip, time, crossing.kind, &hash),
                &row,
            )?;
            address.written = true;
            if address.lock.current.is_some_and(|latest| order < latest) {
                self.recompute_address(address, site, ip, time, None)?;
            } else {
                address.bindings.close_estimated(start, time);
                address.lock.raise(order);
            }
        }
        Ok(())
    }

    /// Returns the IP addresses of the bindings at `site` that `mac` started of the
    /// devices the endpoints that reported it are or were on.
    fn bound_by_endpoints(&self, site: &str, mac: &str) -> Result<BTreeSet<IpAddr>> {
        let mut devices = BTreeSet::new();
        for endpoint in self
            .dai
            .mac_reporters(self.txn, self.customer, mac)?
            .into_keys()
        {
            let id = Identifier::endpoint(endpoint);
            if let Some(row) = self.dai.identifier_in(self.txn, self.customer, &id)? {
                devices.extend(row.device);
                devices.extend(row.earlier_owners.iter().map(|owner| owner.device));
            }
        }
        let started_by = Identifier::mac(mac);
        let mut ips = BTreeSet::new();
        for device in devices {
            self.dai.device_in(self.txn, self.customer, device)?;
            for (at, ip, _, binding) in
                self.dai
                    .device_bindings_in(self.txn, self.customer, device)?
            {
                if at == site && binding.evidence_identifier == started_by {
                    ips.insert(ip);
                }
            }
        }
        Ok(ips)
    }

    /// Returns the device holding `mac` at `time`, that of an O20 or O37
    /// applied for the first time at `site`, or else a new one holding it from
    /// `time` on, last confirmed then, unless the site's creation cap for the
    /// hour of application is reached, in which case `None`. It changes no last
    /// confirmed time of a held MAC and runs no evidence aging.
    fn arp_device(
        &self,
        edits: &mut DeviceEdits,
        site: &str,
        mac: &str,
        time: i64,
    ) -> Result<Option<Uuid>> {
        let id = Identifier::mac(mac);
        let stored = self.dai.identifier_in(self.txn, self.customer, &id)?;
        if let Some(row) = &stored
            && let Some(owner) = row.owner_at(time)
        {
            if Some(owner) != row.device {
                // As for an ACK: retention removing the earlier owner this
                // binds conflicts with the application.
                self.dai.put_identifier(self.txn, self.customer, &id, row)?;
            }
            return Ok(Some(owner));
        }
        if !self.take_arp_creation(site)? {
            return Ok(None);
        }
        let (device, _) = edits.create(&id, time);
        let row = match stored {
            // A MAC an import removed: the new device holds it from the
            // removal on, as for an ACK.
            Some(mut row) => {
                row.device = Some(device);
                row.last_confirmed = row.last_confirmed.max(time);
                row
            }
            None => IdentifierRow {
                device: Some(device),
                last_confirmed: time,
                earlier_owners: Vec::new(),
            },
        };
        self.dai
            .put_identifier(self.txn, self.customer, &id, &row)?;
        Ok(Some(device))
    }

    /// Counts one device creation from O20 or O37 at `site` in the UTC hour of the
    /// application time, and returns whether the cap left room for it.
    fn take_arp_creation(&self, site: &str) -> Result<bool> {
        let hour = self.now.div_euclid(HOUR).saturating_mul(HOUR);
        let key = creation_key(self.customer, site, hour);
        let created: u32 =
            Dai::get_row(self.txn, &self.dai.arp_creations, &key)?.unwrap_or_default();
        if created >= ARP_DEVICE_CAP {
            return Ok(false);
        }
        Dai::put_row(
            self.txn,
            &self.dai.arp_creations,
            &key,
            &created.saturating_add(1),
        )?;
        Ok(true)
    }

    /// Applies an O20 or O37 of `claim` that says `says`, seen from the first to the
    /// last time of `seen`, to `bindings` by the binding rules, deciding a switch, or
    /// for a `Confirmed` whether an earlier one lets it open a binding, as `switch`
    /// says, or `lease` for a binding of a lease; `inactivity` gives a new binding's
    /// inactivity time.
    pub(super) fn bind_pair(
        &self,
        bindings: &mut Bindings,
        says: Says,
        claim: &Claim<'_>,
        seen: (i64, i64),
        (switch, lease): (ArpSwitch<'_>, LeaseSwitch<'_>),
        inactivity: impl FnOnce() -> i64,
    ) -> Result<ArpBound> {
        match says {
            Says::Arp | Says::Claimed => {
                self.bind_claimed(bindings, says, claim, seen, (switch, lease), inactivity)
            }
            Says::Confirmed { router } => Ok(ndp::bind_confirmed(
                bindings, claim, router, seen, switch, inactivity,
            )),
            Says::Tentative => Ok(ndp::bind_tentative(bindings, claim, seen, inactivity)),
        }
    }

    /// Does as [`bind_pair`](Self::bind_pair) for an O20 or a `Claimed` O37.
    ///
    /// With no binding open at its time it opens a binding of its kind; it extends
    /// the device's own open O20 or O37 binding to its last seen time, and replaces
    /// its open self-report binding and an O20 or O37 one that is marked where it is
    /// not or the reverse; it leaves an open strong binding as it is; it replaces
    /// another device's tentative binding; and it switches another device's open
    /// O20, O37 or self-report binding only as `switch` decides. A `Claimed` O37 also
    /// switches an O31 one by neighbor discovery, as `lease` decides.
    fn bind_claimed(
        &self,
        bindings: &mut Bindings,
        says: Says,
        claim: &Claim<'_>,
        (first, last): (i64, i64),
        (switch, lease): (ArpSwitch<'_>, LeaseSwitch<'_>),
        inactivity: impl FnOnce() -> i64,
    ) -> Result<ArpBound> {
        let open = |bindings: &mut Bindings| {
            if says == Says::Arp {
                bindings.open_arp(first, last, claim, inactivity());
            } else {
                bindings.open_ndp(first, last, claim, inactivity(), false);
            }
        };
        let bound = ArpBound {
            touch: true,
            by_sighting: false,
            // An O20 that opens a binding leaves the switch candidate.
            shows_holder: says == Says::Claimed,
        };
        Ok(match bindings.arp_target(first, claim) {
            ArpTarget::None => {
                open(bindings);
                bound
            }
            ArpTarget::Own(start) => {
                bindings.extend_seen(start, first, last);
                bindings.settle(start);
                ArpBound {
                    shows_holder: true,
                    ..bound
                }
            }
            ArpTarget::OwnReport(start)
            | ArpTarget::OwnReplaced(start)
            | ArpTarget::Tentative(start) => {
                bindings.close(start, first);
                open(bindings);
                bound
            }
            ArpTarget::Lease { start, same: false } if says == Says::Claimed => {
                let switched = lease.decide(claim, bindings.get(start).map(|row| row.device));
                if switched {
                    bindings.close(start, first);
                    open(bindings);
                }
                ArpBound {
                    touch: switched,
                    by_sighting: switched,
                    shows_holder: false,
                }
            }
            ArpTarget::Lease { same, .. } => ArpBound {
                touch: same,
                by_sighting: false,
                shows_holder: same && says == Says::Claimed,
            },
            ArpTarget::Strong { same } => ArpBound {
                touch: same,
                ..ArpBound::default()
            },
            ArpTarget::Other(start) => {
                let switched = match switch {
                    ArpSwitch::Recorded(switched) => switched,
                    ArpSwitch::Decide { site, ip, slot } => match claim.id {
                        ClaimId::Mac(mac) => self.switch_candidate(site, ip, mac, slot, first)?,
                        // An O20 or O37 always binds by its MAC.
                        ClaimId::Endpoint(_) => false,
                    },
                    ArpSwitch::Sighted {
                        sightings,
                        order,
                        slot,
                    } => {
                        let bound = bindings.get(start).map(|row| row.device);
                        seen_twice(sightings, (order, slot), claim, bound)
                    }
                };
                if switched {
                    bindings.close(start, first);
                    open(bindings);
                }
                ArpBound {
                    touch: switched,
                    by_sighting: switched,
                    shows_holder: false,
                }
            }
        })
    }

    /// Returns those of `events`, evidence rows of one address, that are O20s or O37s
    /// decided as evidence and first seen at `since` or later, in order. The one
    /// with the order key `live`, which is being applied, counts among them.
    pub(super) fn arp_sightings(
        &self,
        events: &[StoredEvidence],
        since: i64,
        live: Option<OrderKey>,
    ) -> Result<Vec<ArpSighting>> {
        let mut sightings = Vec::new();
        for (order, last, row) in events {
            let Some(pair) = Pair::of(&row.body) else {
                continue;
            };
            let decided = row.arp.and_then(ArpDecision::by_sighting).is_some();
            if order.time < since
                || row.exclusion_end.is_some()
                || !(decided || live == Some(*order))
            {
                continue;
            }
            let mac = pair.mac();
            sightings.push(ArpSighting {
                order: *order,
                last: *last,
                slot: row.slot_start,
                device: self
                    .claim(row.choice, &mac, order.time)?
                    .map(|claim| claim.device),
                mac,
                says: pair.says,
            });
        }
        sightings.sort_unstable_by_key(|seen| seen.order);
        Ok(sightings)
    }

    /// Returns whether the stored O20 and O37 rows of `address`, that of
    /// (`site`, `ip`), and not its switch candidate, decide whether one first
    /// seen at `time` switches a binding: a report of the address starts, or
    /// evidence there with a MAC that was shared then, or a `DHCPv6` Reply, is at or before
    /// `time`.
    fn do_rows_decide(&self, address: &Address, site: &str, ip: IpAddr, time: i64) -> Result<bool> {
        let reported = self
            .dai
            .first_report(self.txn, (self.customer, site, ip))?
            .is_some_and(|report| report <= time);
        if reported {
            return Ok(true);
        }
        let facts = self.facts(address, site, ip)?;
        let from = [facts.shared_from, facts.replies_from];
        Ok(from.into_iter().flatten().any(|from| from <= time))
    }

    /// Returns whether a Reply for (`site`, `ip`), the address `address`, is stored.
    pub(super) fn has_replies(&self, address: &Address, site: &str, ip: IpAddr) -> Result<bool> {
        Ok(self.facts(address, site, ip)?.has_replies())
    }

    /// Returns what the evidence stored at `address`, that of (`site`, `ip`), has,
    /// reading it the first time.
    fn facts(&self, address: &Address, site: &str, ip: IpAddr) -> Result<EvidenceFacts> {
        if let Some(facts) = address.facts.get() {
            return Ok(*facts);
        }
        let AddressEvidence {
            mut replayed,
            facts,
        } = self.stored_evidence(site, ip)?;
        if facts.has_replies() {
            replayed.sort_unstable_by_key(|(order, ..)| *order);
            address.leases.get_or_init(|| lease_spans(&replayed));
        }
        Ok(*address.facts.get_or_init(|| facts))
    }

    /// Returns the O20 and O37 rows of (`site`, `ip`) that count for whether one
    /// first seen at `time` switches or opens a binding. The caller has read the IP
    /// state of the address for update.
    fn recent_sightings(&self, site: &str, ip: IpAddr, time: i64) -> Result<Vec<ArpSighting>> {
        let since = time.saturating_sub(ARP_CANDIDATE_AGE);
        let mut events = Vec::new();
        for entry in self.txn.iter_rows(
            &self.dai.evidence,
            within(&address_key(self.customer, site, ip)),
            IteratorMode::From(
                &evidence_key_prefix(self.customer, site, ip, since),
                Direction::Forward,
            ),
        ) {
            let (key, value) = entry.context("cannot read DAI evidence")?;
            let decoded = decode_evidence_key(&key)?;
            let row: EvidenceRow = crate::tables::deserialize(&value)?;
            events.push((row.order(&decoded.hash), decoded.last_seen, row));
        }
        self.arp_sightings(&events, since, None)
    }

    /// Decides, by the switch candidate of (`site`, `ip`), whether an O20 or
    /// `Claimed` O37 of `mac` at `time` from the slot starting at `slot`
    /// switches another device's binding there, and updates the candidate: a
    /// candidate of `mac` from another slot switches it and is cleared; any
    /// other is set to `mac` and `slot` unless it already holds `mac`. A
    /// candidate written more than [`ARP_CANDIDATE_AGE`] before `time` counts
    /// as absent.
    fn switch_candidate(
        &self,
        site: &str,
        ip: IpAddr,
        mac: &str,
        slot: i64,
        time: i64,
    ) -> Result<bool> {
        let key = address_key(self.customer, site, ip);
        let current = Dai::get_row::<ArpCandidate>(self.txn, &self.dai.arp_ips, &key)?
            .filter(|candidate| time.saturating_sub(candidate.written) <= ARP_CANDIDATE_AGE);
        match current {
            Some(candidate) if candidate.mac == mac => {
                if candidate.slot_start == slot {
                    return Ok(false);
                }
                Dai::delete_row(self.txn, &self.dai.arp_ips, &key)?;
                Ok(true)
            }
            _ => {
                let candidate = ArpCandidate {
                    mac: mac.to_string(),
                    slot_start: slot,
                    written: time,
                };
                Dai::put_row(self.txn, &self.dai.arp_ips, &key, &candidate)?;
                Ok(false)
            }
        }
    }

    /// Clears the switch candidate of (`site`, `ip`) for a sighting of the
    /// bound MAC last seen at `seen`, if it has one written at or before
    /// `seen`: only such a sighting falls between the candidate's first
    /// sighting and a later one of its MAC.
    fn clear_candidate(&self, site: &str, ip: IpAddr, seen: i64) -> Result<()> {
        let key = address_key(self.customer, site, ip);
        if Dai::get_row::<ArpCandidate>(self.txn, &self.dai.arp_ips, &key)?
            .is_some_and(|candidate| candidate.written <= seen)
        {
            Dai::delete_row(self.txn, &self.dai.arp_ips, &key)?;
        }
        Ok(())
    }
}

impl Dai<'_> {
    /// Applies the retention rules of the O20 and O37 state that no history
    /// period concerns at `now`: deletes the IP addresses of the `dai arp macs`
    /// and `dai ndp macs` rows last seen more than [`ARP_COUNT_WINDOW`] before,
    /// and a row with none left; the switch candidates written more than
    /// [`ARP_CANDIDATE_AGE`] before; and the creation counts of the UTC hours
    /// before the one of `now`.
    pub(in crate::tables::dai) fn apply_arp_retention(&self, now: i64) -> Result<()> {
        let oldest = now.saturating_sub(ARP_COUNT_WINDOW);
        self.forget_ips(&self.arp_macs, oldest)?;
        self.forget_ips(&self.ndp_macs, oldest)?;
        let oldest = now.saturating_sub(ARP_CANDIDATE_AGE);
        self.delete_where(&self.arp_ips, |_, value| {
            Ok(crate::tables::deserialize::<ArpCandidate>(value)?.written < oldest)
        })?;
        let hour = now.div_euclid(HOUR).saturating_mul(HOUR);
        self.delete_where(&self.arp_creations, |key, _| {
            Ok(decode_creation_key(key)? < hour)
        })
    }

    /// Deletes the IP addresses of the rows of `macs`, `dai arp macs` or `dai ndp
    /// macs`, last seen before `oldest`, and a row with none left.
    fn forget_ips(&self, macs: &Map<'_>, oldest: i64) -> Result<()> {
        let has_old = |row: &ArpMacRow| row.values().any(|seen| *seen < oldest);
        let rows = self.scan_rows(macs, &[], |_, value| {
            Ok(has_old(&crate::tables::deserialize(value)?))
        })?;
        for chunk in rows.chunks(ROWS_PER_TRANSACTION) {
            self.write(|txn| {
                for (key, _) in chunk {
                    let Some(mut ips) = Self::get_row::<ArpMacRow>(txn, macs, key)? else {
                        continue;
                    };
                    if !has_old(&ips) {
                        continue;
                    }
                    ips.retain(|_, seen| *seen >= oldest);
                    if ips.is_empty() {
                        Self::delete_row(txn, macs, key)?;
                    } else {
                        Self::put_row(txn, macs, key, &ips)?;
                    }
                }
                Ok(())
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_macs() {
        for mac in [
            [0x00, 0x00, 0x5e, 0x00, 0x01, 0x00],
            [0x00, 0x00, 0x5e, 0x00, 0x01, 0xff],
            [0x00, 0x00, 0x5e, 0x00, 0x02, 0x07],
            [0x00, 0x00, 0x0c, 0x07, 0xac, 0x01],
            [0x00, 0x00, 0x0c, 0x9f, 0xf0, 0x00],
            [0x00, 0x00, 0x0c, 0x9f, 0xff, 0xff],
            [0x00, 0x05, 0x73, 0xa0, 0x00, 0x00],
            [0x00, 0x05, 0x73, 0xa0, 0x0f, 0xff],
        ] {
            assert!(is_virtual_mac(mac), "{mac:02x?}");
        }
        for mac in [
            [0x00, 0x00, 0x5e, 0x00, 0x03, 0x00],
            [0x00, 0x00, 0x5e, 0x01, 0x01, 0x00],
            [0x00, 0x00, 0x0c, 0x07, 0xad, 0x01],
            [0x00, 0x00, 0x0c, 0x9f, 0xe0, 0x00],
            [0x00, 0x05, 0x73, 0xa0, 0x10, 0x00],
            [0x00, 0x05, 0x73, 0xa1, 0x00, 0x01],
            [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        ] {
            assert!(!is_virtual_mac(mac), "{mac:02x?}");
        }
    }

    #[test]
    fn vlans_are_apart_and_a_missing_one_is_its_own() {
        let mac = "02:00:00:00:00:01";
        let keys = [
            arp_mac_key(1, "s", mac, None),
            arp_mac_key(1, "s", mac, Some(0)),
            arp_mac_key(1, "s", mac, Some(1)),
        ];
        assert_ne!(keys[0], keys[1]);
        assert_ne!(keys[1], keys[2]);
        assert_ne!(keys[0], keys[2]);
        assert_eq!(decode_creation_key(&creation_key(1, "s", 7)).unwrap(), 7);
    }
}
