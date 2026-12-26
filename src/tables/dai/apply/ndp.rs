//! O37 (neighbor discovery) binding evidence, as far as it differs from O20: what a
//! `Confirmed` and a `Tentative` do to the bindings, and the exclusion of a MAC seen
//! with many `IPv6` addresses. `arp` has the rest, which the two share.
//!
//! A host makes its own `IPv6` addresses and changes temporary ones regularly, so
//! that one MAC with many of them is no router. The addresses are therefore counted
//! apart from those of O20, up to a higher limit, and an exclusion by one count does
//! not affect the other kind.
//!
//! How strongly an O37 ties its address to its MAC is its *claim*:
//!
//! - `Claimed`: the host uses the address. It does what an O20 does, and is the only
//!   one that replaces a self-report binding or can switch another device's.
//! - `Confirmed` ([`bind_confirmed`]): the host answers a peer that knows the address
//!   already. So can a device that answers for another host, mostly a router.
//! - `Tentative` ([`bind_tentative`]): the host checks whether the address is free,
//!   and may never get it. A binding only such O37s hold is marked
//!   [`tentative`](crate::tables::dai::device::BindingRow::tentative), and one
//!   `Claimed` of another device replaces it: a host that uses the address answers
//!   the check.
//!
//! The state is two column families, every key starting with the customer id:
//!
//! - `dai ndp macs`, keyed by (customer, site, MAC, VLAN): each `IPv6` address an O37
//!   of that MAC and VLAN gave, whatever its claim, with its latest last seen time;
//! - `dai ndp exclusions`, keyed by (customer, site, MAC, slot start): the first seen
//!   times of the O37s of the slot that reached the limit. An "ARP exclusion end" row
//!   tells of an exclusion only at an address where it closed an O37 binding. What an
//!   O37 showed of a `DHCPv6` lease (see `lease`) ends by these times instead, whether
//!   or not a binding was open then.

use anyhow::Result;
use serde::{Deserialize, Serialize};

use super::{
    Bindings, Claim,
    arp::{ARP_CANDIDATE_AGE, ArpBound, ArpSighting, ArpSwitch, Says},
};
use crate::tables::dai::{
    Dai, DaiRead, KeyWriter, Txn,
    binding::{ArpTarget, ClaimId},
    cursor::slot_floor,
    device::{BindingRow, OrderKey},
    retention::HistoryStarts,
};

/// An O37 whose (site, MAC, VLAN) was seen with this many distinct `IPv6`
/// addresses within 24 hours or more is excluded.
pub(in crate::tables::dai) const NDP_EXCLUSION_IPS: usize = 64;
/// The most `IPv6` addresses a `dai ndp macs` row holds; past them the one last seen
/// longest ago goes.
pub(in crate::tables::dai) const NDP_MAC_IPS: usize = 128;

/// The stored value of a `dai ndp exclusions` row: when O37s of its slot had the MAC
/// excluded, by their first seen times.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(in crate::tables::dai) struct NdpExclusion {
    pub(in crate::tables::dai) earliest: i64,
    pub(in crate::tables::dai) latest: i64,
}

/// Returns the key of the `dai ndp exclusions` row of `mac` at (`customer`, `site`)
/// for the slot starting at `slot_start`.
fn exclusion_key((customer, site, mac): (u32, &str, &str), slot_start: i64) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .str(site)
        .str(mac)
        .i64(slot_start)
        .finish()
}

/// Returns the key every `dai ndp exclusions` key of (customer, site, MAC) `at` starts
/// with, at which no row is ever stored. Reading it for update makes a transaction
/// conflict with one that excludes the MAC.
fn exclusions_guard((customer, site, mac): (u32, &str, &str)) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .str(site)
        .str(mac)
        .finish()
}

/// Returns whether a `Confirmed` O37 of `claim` with the order key `order`, from the
/// slot starting at `slot`, opens a binding where none is open, given `sightings`, the
/// O20 and O37 rows of the address in order: whether another `Confirmed` of the same
/// MAC and device that is not a router's, from a different slot, was first seen within
/// the hour before it.
pub(super) fn confirmed_twice(
    sightings: &[ArpSighting],
    (order, slot): (OrderKey, i64),
    claim: &Claim<'_>,
) -> bool {
    let since = order.time.saturating_sub(ARP_CANDIDATE_AGE);
    let before = sightings.partition_point(|seen| seen.order < order);
    sightings
        .iter()
        .take(before)
        .rev()
        .take_while(|seen| seen.order.time >= since)
        .any(|seen| {
            seen.says == Says::Confirmed { router: false }
                && claim.id == ClaimId::Mac(&seen.mac)
                && seen.device == Some(claim.device)
                && seen.slot != slot
        })
}

/// Applies a `Confirmed` O37 of `claim`, from a router if `router`, seen from the
/// first to the last time given, to `bindings`; `inactivity` gives a new binding's
/// inactivity time.
///
/// It extends the device's own open O37 binding and removes its tentative mark, or
/// replaces it if it is marked as resting on a shared MAC where the O37 is not or the
/// reverse. It leaves any other open binding as it is, but closes another device's
/// tentative one, as the address already has a user. If none is open then, it opens
/// one if the last one was the device's and ended by inactivity, or, unless `router`,
/// if `switch` says that an earlier `Confirmed` lets it.
pub(super) fn bind_confirmed(
    bindings: &mut Bindings,
    claim: &Claim<'_>,
    router: bool,
    (first, last): (i64, i64),
    switch: ArpSwitch<'_>,
    inactivity: impl FnOnce() -> i64,
) -> ArpBound {
    let bound = ArpBound {
        touch: true,
        by_sighting: false,
        shows_holder: true,
    };
    match bindings.arp_target(first, claim) {
        ArpTarget::Own(start) => {
            bindings.extend_seen(start, first, last);
            bindings.settle(start);
            return bound;
        }
        ArpTarget::OwnReplaced(start) => {
            bindings.close(start, first);
            bindings.open_ndp(first, last, claim, inactivity(), false);
            return bound;
        }
        ArpTarget::OwnReport(_)
        | ArpTarget::Strong { same: true }
        | ArpTarget::Lease { same: true, .. } => return bound,
        ArpTarget::Other(_)
        | ArpTarget::Strong { same: false }
        | ArpTarget::Lease { same: false, .. } => return ArpBound::default(),
        ArpTarget::Tentative(start) => bindings.close(start, first),
        ArpTarget::None => {}
    }
    let lapsed = bindings.has_lapsed_ndp(first, claim.device);
    let by_sighting = !lapsed
        && !router
        && match switch {
            ArpSwitch::Recorded(opened) => opened,
            ArpSwitch::Sighted {
                sightings,
                order,
                slot,
            } => confirmed_twice(sightings, (order, slot), claim),
            // The switch candidate tells of no `Confirmed`.
            ArpSwitch::Decide { .. } => false,
        };
    let opens = lapsed || by_sighting;
    if opens {
        bindings.open_ndp(first, last, claim, inactivity(), false);
    }
    ArpBound {
        // As for an O20, a declaration of the address as shared suppresses the
        // binding and not the device's sighting.
        touch: opens || bindings.suppressed(first),
        by_sighting,
        shows_holder: opens,
    }
}

/// Applies a `Tentative` O37 of `claim`, seen from the first to the last time given,
/// to `bindings`; `inactivity` gives a new binding's inactivity time.
///
/// With no binding open it opens a tentative one. It extends the device's own open O37
/// binding, or replaces it if it is marked as resting on a shared MAC where the O37 is
/// not or the reverse, and the binding stays tentative or not. It leaves any other
/// open binding as it is.
pub(super) fn bind_tentative(
    bindings: &mut Bindings,
    claim: &Claim<'_>,
    (first, last): (i64, i64),
    inactivity: impl FnOnce() -> i64,
) -> ArpBound {
    match bindings.arp_target(first, claim) {
        ArpTarget::None => bindings.open_ndp(first, last, claim, inactivity(), true),
        ArpTarget::Own(start) => bindings.extend_seen(start, first, last),
        ArpTarget::OwnReplaced(start) => {
            let tentative = bindings.get(start).is_some_and(|row| row.tentative);
            bindings.close(start, first);
            bindings.open_ndp(first, last, claim, inactivity(), tentative);
        }
        ArpTarget::OwnReport(_) | ArpTarget::Strong { same: true } => {}
        // It is not seen using the address, and does not keep another from taking it.
        ArpTarget::Lease { same: true, .. } => {
            return ArpBound {
                touch: true,
                ..ArpBound::default()
            };
        }
        ArpTarget::Other(_)
        | ArpTarget::Tentative(_)
        | ArpTarget::Strong { same: false }
        | ArpTarget::Lease { same: false, .. } => return ArpBound::default(),
    }
    ArpBound {
        touch: true,
        by_sighting: false,
        shows_holder: true,
    }
}

/// Has `bindings` hold `stored` again, the binding that a replayed O37 of `claim`
/// started before, if what that went by is gone because retention deleted it. The O37
/// says and recorded what the pair has, and was seen from the first to the last time
/// given; `history` is the start of the customer's history. No binding that is not
/// tentative was stored before that one, and no other O37 of the MAC at the same time
/// comes after this one: otherwise nothing it went by is gone, or that other one may be
/// what started the binding.
///
/// Neither a replay nor the evidence it replays changes what was before the binding, so
/// the O37 would start it all the same:
///
/// - a `Confirmed` that opened it because the binding before had ended by inactivity, or
///   that replaced that one, or, longer ago than the history, because of an earlier
///   `Confirmed` whose row is gone;
/// - a `Tentative` that replaced a binding that was not tentative, longer ago than the
///   history. It opens one again, but that is tentative.
pub(super) fn restore_forgotten(
    bindings: &mut Bindings,
    (says, by_sighting): (Says, bool),
    claim: &Claim<'_>,
    (first, last): (i64, i64),
    stored: &BindingRow,
    history: i64,
) {
    match says {
        Says::Confirmed { .. } => {
            // It never opens a tentative one.
            if !stored.tentative
                && (first < history || !by_sighting)
                && bindings.open_at(first).is_none()
                && bindings.last_not_tentative(first).is_none()
            {
                bindings.open_ndp(first, last, claim, stored.inactivity, false);
            }
        }
        Says::Tentative => {
            let is_first = bindings.0.range(..first).next().is_none();
            if first < history && is_first && !stored.tentative {
                bindings.settle(first);
            }
        }
        // It starts one wherever none is open.
        Says::Arp | Says::Claimed => {}
    }
}

impl Dai<'_> {
    /// Records within `txn` that an O37 first seen at `time`, from the slot starting at
    /// `slot_start`, had the MAC of (customer, site, MAC) `at` excluded, whether or not
    /// that closed a binding.
    pub(super) fn record_ndp_exclusion(
        &self,
        txn: &Txn<'_>,
        at: (u32, &str, &str),
        slot_start: i64,
        time: i64,
    ) -> Result<()> {
        // See `ndp_exclusion_after`.
        Self::delete_row(txn, &self.ndp_exclusions, &exclusions_guard(at))?;
        let key = exclusion_key(at, slot_start);
        let stored: Option<NdpExclusion> = Self::get_row(txn, &self.ndp_exclusions, &key)?;
        let row = stored.map_or(
            NdpExclusion {
                earliest: time,
                latest: time,
            },
            |stored| NdpExclusion {
                earliest: stored.earliest.min(time),
                latest: stored.latest.max(time),
            },
        );
        Self::put_row(txn, &self.ndp_exclusions, &key, &row)
    }

    /// Returns the first time at `from` or later at which the count of its `IPv6`
    /// addresses had the MAC of (customer, site, MAC) `at` excluded, on whatever VLAN,
    /// as `reader` sees it.
    ///
    /// It goes by the times at which the count reached the limit, not by whether the
    /// MAC was above it: one that stays there is not excluded anew. Of the times of one
    /// slot only the earliest and the latest are known, and every one between them
    /// counts.
    ///
    /// The scan is not tracked: a transaction that decides by the result asks
    /// [`ndp_exclusion_after`](Self::ndp_exclusion_after) instead.
    pub(in crate::tables::dai) fn ndp_exclusion_from(
        &self,
        reader: &(impl DaiRead + ?Sized),
        at: (u32, &str, &str),
        from: i64,
    ) -> Result<Option<i64>> {
        let low = exclusion_key(at, slot_floor(from)?);
        let high = exclusion_key(at, i64::MAX);
        let found = Self::range_where(
            reader,
            &self.ndp_exclusions,
            (&low, &high),
            false,
            1,
            |_, value| Ok(from <= crate::tables::deserialize::<NdpExclusion>(value)?.latest),
        )?;
        let Some((_, value)) = found.first() else {
            return Ok(None);
        };
        let row: NdpExclusion = crate::tables::deserialize(value)?;
        Ok(Some(row.earliest.max(from)))
    }

    /// Returns whether the MAC of (customer, site, MAC) `at` was excluded at a time from
    /// `from` to `to`, both included, by the times
    /// [`ndp_exclusion_from`](Self::ndp_exclusion_from) goes by, as `reader` sees them.
    pub(in crate::tables::dai) fn was_ndp_excluded(
        &self,
        reader: &(impl DaiRead + ?Sized),
        at: (u32, &str, &str),
        (from, to): (i64, i64),
    ) -> Result<bool> {
        let first = self.ndp_exclusion_from(reader, at, from)?;
        Ok(first.is_some_and(|first| first <= to))
    }

    /// Does as [`ndp_exclusion_from`](Self::ndp_exclusion_from) within `txn`, and has
    /// that conflict with every transaction that excludes the MAC meanwhile, whether
    /// or not that finds a binding to close.
    pub(in crate::tables::dai) fn ndp_exclusion_after(
        &self,
        txn: &Txn<'_>,
        at: (u32, &str, &str),
        from: i64,
    ) -> Result<Option<i64>> {
        // Never stored: whoever excludes the MAC deletes it, which conflicts.
        Self::get_row::<NdpExclusion>(txn, &self.ndp_exclusions, &exclusions_guard(at))?;
        self.ndp_exclusion_from(txn, at, from)
    }

    /// Returns the last time at which the MAC of (customer, site, MAC) `at` was excluded,
    /// by the times [`ndp_exclusion_from`](Self::ndp_exclusion_from) goes by, and has
    /// `txn` conflict as [`ndp_exclusion_after`](Self::ndp_exclusion_after) does.
    pub(in crate::tables::dai) fn last_ndp_exclusion(
        &self,
        txn: &Txn<'_>,
        at: (u32, &str, &str),
    ) -> Result<Option<i64>> {
        Self::get_row::<NdpExclusion>(txn, &self.ndp_exclusions, &exclusions_guard(at))?;
        let range = (&*exclusion_key(at, i64::MIN), &*exclusion_key(at, i64::MAX));
        let last = Self::range_where(txn, &self.ndp_exclusions, range, true, 1, |_, _| Ok(true))?;
        last.first()
            .map(|(_, value)| Ok(crate::tables::deserialize::<NdpExclusion>(value)?.latest))
            .transpose()
    }

    /// Deletes every `dai ndp exclusions` row whose latest time is before its
    /// customer's history.
    pub(in crate::tables::dai) fn expire_ndp_exclusions(
        &self,
        starts: &HistoryStarts,
    ) -> Result<()> {
        self.delete_expired(&self.ndp_exclusions, starts, |value| {
            Ok(crate::tables::deserialize::<NdpExclusion>(value)?.latest)
        })
    }
}
