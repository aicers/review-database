//! Whose a `DHCPv6` lease is: deciding its device, finding it through neighbor
//! discovery (O37), and taking the decision over from Reply to Reply.
//!
//! `tables::dai::lease` tells the leases of an address apart and has what each Reply
//! stores. The device is decided once per lease, by the first of these *steps* that
//! gives one:
//!
//! 1. the device that holds the MAC in the DUID, or that of the endpoint chosen for
//!    it;
//! 2. the device of the endpoint the DUID is linked to (see `duid_link`);
//! 3. the device neighbor discovery shows, by the first O37 seen during the lease, in
//!    the order in which evidence is applied, that is one of [`Shows`];
//! 4. none: the Reply is *empty* and binds nothing.
//!
//! # Taking over
//!
//! A new Reply takes over the step of the one before it, or of the one after it if it
//! is the first of its lease, with the device the lease was switched to since. If no
//! later Reply of the lease is decided, the steps decide anew where that no longer
//! holds: its MAC was excluded, its DUID overlaps or is linked to another endpoint, a
//! step before 3 gives a device now, or it gives none at the time of the Reply. If a
//! later one is decided the time has passed, and at most steps 1 and 2 decide
//! ([`Env::decide_reply`]).
//!
//! Of step 1 the latest Reply takes over the step only, and goes by the result for its
//! MAC at its own time, as all evidence with a MAC several devices share. A late one takes
//! over the result too, so that the device of a time that was decided stays.
//!
//! # Replies and O37s in any order
//!
//! [`Env::shown`] is the one function that reads which O37 decides, from the stored
//! rows. A Reply that the steps decide anew asks it, and each O37 that is applied asks
//! it for the empty Replies it can fill ([`Env::fill_leases`]). Once the device is
//! decided, an O37 changes it only by a switch, which the stored rows decide too
//! ([`takes_lease`]). So do they for the O37s stored after a Reply that is applied when
//! no later one is stored ([`Env::revise`]). The switch is recorded in the row of the O37
//! like that of an O37 binding, and the Replies after it are changed
//! ([`Env::follow_switches`]).
//!
//! A recomputation goes by what the rows record. What it decides anew, and in which
//! part of the evidence, its caller says by a [`LeaseWindow`].
//!
//! # An end that arrives late
//!
//! An O31 that ends a lease, or moves its end to an earlier time, can be applied after O37s
//! from after that end, which then decided Replies of the lease. [`Env::revise`] empties
//! those Replies and has step 3 decide them again. If it splits a lease, the part after it is
//! a lease with an end of its own: its Replies keep their decisions if that end is no earlier
//! than before, and are decided again by the same rule if it is.
//!
//! # Exclusions
//!
//! A decision by step 3 holds until the first exclusion of its MAC after the O37 that
//! made it, by the times stored in `dai ndp exclusions` for the site, on whatever VLAN
//! ([`Env::excluded_after`]). No row is changed then: the bindings end there whenever
//! they are derived.

use std::{collections::BTreeMap, net::IpAddr};

use anyhow::Result;
use review_protocol::types::DaiObservationKind;
use uuid::Uuid;

use super::{
    Address, Bindings, Claim, DeviceEdits, Env, Indexed, Pending, StoredEvidence,
    arp::{ARP_CANDIDATE_AGE, ArpSighting, Pair, Says, seen_twice, takes_lease},
    ndp::confirmed_twice,
};
use crate::tables::dai::{
    Dai,
    binding::{ArpTarget, ClaimId},
    device::{ArpDecision, EvidenceRow, Identifier, OrderKey, evidence_key},
    duid_link::Reply,
    kind_number,
    lease::{Decision, Lease, LeaseReply, LeaseStep, NdpStep, leases},
    mac_choice::MacChoice,
    observation::body_kind,
    observed::mac_text,
};

/// A `Claimed` O37 that switched a binding, by its order key, and the decision it is
/// for the lease it was seen in, if any.
pub(super) type NewSwitch = (OrderKey, NdpStep);

/// What a recomputation decides anew in a [`LeaseWindow`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Anew {
    /// Whether O37s switch the binding of a lease that they did not switch before.
    Added,
    /// The same, and whether they switch the O37 binding a switch opened, as what was
    /// open since that is another one now.
    Following,
    /// Both, whatever was recorded, and what O37s do to any other binding or with none
    /// open: the device of the lease was decided just now, or its end is another one.
    Afresh,
}

/// The part of the evidence of an address in which a recomputation decides by the
/// stored rows whether O37s switch bindings of leases.
#[derive(Clone, Copy, Debug)]
pub(super) struct LeaseWindow {
    from: OrderKey,
    /// The first time after it.
    until: i64,
    anew: Anew,
}

impl LeaseWindow {
    /// Returns whether the Replies after an O37 that switches a binding may not follow it
    /// yet, given whether it was recorded to switch one before. They followed a recorded
    /// one when it was found, so that it matters again only if what is before it changed.
    pub(super) fn is_to_follow(&self, recorded: bool) -> bool {
        !recorded || self.anew != Anew::Added
    }

    /// Returns that of an O37 with the order key `order` last seen at `last`, which is
    /// applied: it and those within the hour after it, which it can be the first
    /// sighting for.
    pub(super) fn after(order: OrderKey, last: i64) -> Self {
        Self {
            from: order,
            until: last.saturating_add(ARP_CANDIDATE_AGE).saturating_add(1),
            anew: Anew::Added,
        }
    }

    /// Returns that of evidence whose endpoints were chosen again from `time` on.
    pub(super) fn chosen_from(time: i64) -> Self {
        Self {
            from: OrderKey::first_of(time),
            until: i64::MAX,
            anew: Anew::Afresh,
        }
    }

    /// Returns whether the stored rows decide if the O37 with the order key `order` switches
    /// a binding that is not one of a lease, or opens one, whatever it recorded.
    pub(super) fn has_rows_decide(&self, order: OrderKey) -> bool {
        self.anew == Anew::Afresh && self.contains(order)
    }

    fn contains(&self, order: OrderKey) -> bool {
        self.from <= order && order.time < self.until
    }

    /// Returns whether the `Claimed` O37 with the order key and slot `own` of `claim`,
    /// which recorded whether it switched a binding, switches `target`, given the O20
    /// and O37 rows and the lease it was seen in; `None` if that is as recorded.
    pub(super) fn switches(
        &self,
        target: ArpTarget,
        bindings: &Bindings,
        (own, recorded): ((OrderKey, i64), bool),
        claim: &Claim<'_>,
        (sightings, lease_start): (&[ArpSighting], Option<i64>),
    ) -> Option<bool> {
        if !self.contains(own.0) {
            return None;
        }
        let device = |start| bindings.get(start).map(|row| row.device);
        let kept = recorded && self.anew != Anew::Afresh;
        match target {
            ArpTarget::Lease { start, same: false } => Some(
                kept || lease_start
                    .zip(device(start))
                    .is_some_and(|(since, bound)| takes_lease(sightings, since, own, claim, bound)),
            ),
            ArpTarget::Other(start) if self.anew != Anew::Added && lease_start.is_some() => {
                Some(kept || seen_twice(sightings, own, claim, device(start)))
            }
            _ => None,
        }
    }
}

/// Why an O37 seen during a lease decides its device.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Shows {
    /// It is `Claimed` or `Tentative`.
    ByItself,
    /// It is of the device whose O37 binding was open when the lease started, whatever
    /// its claim.
    Holder(Uuid),
    /// It is the second `Confirmed` of its MAC, from another slot than the first, and
    /// opens an O37 binding.
    Twice,
}

/// The O37 that decides the device of a lease.
struct Shown {
    order: OrderKey,
    step: NdpStep,
    why: Shows,
}

/// What a new Reply takes over from its lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Taken {
    /// It is whose this says; `None` leaves it empty.
    Decided(Option<Decision>),
    /// Nothing: the steps decide.
    Anew,
}

/// When a lease was, as applying an O37 needs it.
#[derive(Clone, Copy, Debug)]
pub(super) struct LeaseSpan {
    start: i64,
    end: i64,
    /// Whether it has an empty Reply.
    has_empty: bool,
}

/// A run of empty Replies of a lease that no decided one interrupts.
struct EmptyRun<'r, 'e> {
    replies: &'r [LeaseReply<'e>],
    /// The time of the decided Reply before it, if any.
    after: Option<i64>,
    /// The order key of the decided Reply after it, if any.
    before: Option<OrderKey>,
}

/// What an O37 gives a run of empty Replies.
struct Filling {
    /// The Replies it decides, at least one.
    replies: Vec<OrderKey>,
    shown: Shown,
    /// The first time after the lease or at the next decided Reply.
    until: i64,
}

/// A lease that ended or ends earlier than before because of an O31 that was applied.
struct Shortened {
    end: i64,
    /// Its Replies that an O37 first seen at the end or later decided.
    outlasted: Vec<OrderKey>,
}

/// Returns the runs of empty Replies of `lease`, in order.
fn empty_runs<'r, 'e>(lease: &'r Lease<'e>) -> Vec<EmptyRun<'r, 'e>> {
    let mut runs = Vec::new();
    let mut after = None;
    for run in lease
        .replies
        .chunk_by(|a, b| !a.is_decided() && !b.is_decided())
    {
        let (Some(first), Some(last)) = (run.first(), run.last()) else {
            continue;
        };
        if first.is_decided() {
            after = Some(first.order.time);
            continue;
        }
        let next = lease.replies.iter().find(|reply| last.order < reply.order);
        runs.push(EmptyRun {
            replies: run,
            after,
            before: next.map(|reply| reply.order),
        });
    }
    runs
}

/// Returns the leases among `evidence`, that of an address in order, that the O31 with
/// the order key `own` ended or whose end it moved to an earlier time.
fn shortened_by(evidence: &[StoredEvidence], own: OrderKey) -> Vec<Shortened> {
    let others = evidence.iter().filter(|(order, ..)| *order != own);
    let before: BTreeMap<OrderKey, i64> = leases(others.map(|(order, _, row)| (*order, row)))
        .iter()
        .flat_map(|lease| lease.replies.iter().map(|reply| (reply.order, lease.end)))
        .collect();
    leases_of(evidence)
        .iter()
        .filter(|lease| {
            let mut ends = lease.replies.iter().filter_map(|it| before.get(&it.order));
            ends.any(|end| lease.end < *end)
        })
        .map(|lease| Shortened {
            end: lease.end,
            outlasted: lease
                .replies
                .iter()
                .filter(|reply| {
                    let step = reply.row.ndp_step();
                    step.is_some_and(|step| lease.end <= step.seen)
                })
                .map(|reply| reply.order)
                .collect(),
        })
        .collect()
}

/// Returns the time of the last Reply among `evidence`, that of an address in order, but
/// the one with the order key `own`.
fn last_reply_but(evidence: &[StoredEvidence], own: OrderKey) -> Option<i64> {
    let mut others = evidence.iter().rev().filter(|(order, ..)| *order != own);
    others
        .find(|(.., row)| row.reply.is_some())
        .map(|(order, ..)| order.time)
}

/// Returns the leases of the address whose evidence in order is `evidence`.
pub(super) fn leases_of(evidence: &[StoredEvidence]) -> Vec<Lease<'_>> {
    leases(evidence.iter().map(|(order, _, row)| (*order, row)))
}

/// Returns when each lease of the address whose evidence in order is `evidence` was.
pub(super) fn lease_spans(evidence: &[StoredEvidence]) -> Vec<LeaseSpan> {
    leases_of(evidence)
        .iter()
        .map(|lease| LeaseSpan {
            start: lease.start,
            end: lease.end,
            has_empty: lease.replies.iter().any(|reply| !reply.is_decided()),
        })
        .collect()
}

/// Returns the decision that the O37 `row`, of `mac`, is.
pub(super) fn step_of(row: &EvidenceRow, mac: [u8; 6]) -> NdpStep {
    NdpStep {
        mac,
        choice: row.choice.unwrap_or(MacChoice::NotShared),
        slot_start: row.slot_start,
        seen: row.first_seen,
    }
}

/// Returns the content of `row` if it is an O37 that was decided as evidence.
pub(super) fn sighted(row: &EvidenceRow) -> Option<Pair> {
    let decided = row.arp.and_then(ArpDecision::by_sighting).is_some();
    Pair::of(&row.body).filter(|pair| decided && row.exclusion_end.is_none() && pair.is_o37())
}

/// Returns whether `row` is an O37 that switched a binding.
pub(super) fn has_switched(row: &EvidenceRow) -> bool {
    sighted(row).is_some_and(|pair| pair.says == Says::Claimed)
        && row.arp == Some(ArpDecision::Evidence { switched: true })
}

/// Returns the device whose O37 binding was open when a lease started at `start`,
/// which a Reply of that time can have closed.
fn holder_at(bindings: &Bindings, start: i64) -> Option<Uuid> {
    let (_, row) = bindings.0.range(..start).next_back()?;
    let was_open = start < row.effective_end() || row.end == Some(start) && !row.end_estimated;
    (row.evidence_kind == kind_number(DaiObservationKind::NeighborDiscovery) && was_open)
        .then_some(row.device)
}

impl Env<'_> {
    // ---- Reading ----

    /// Returns the evidence of (`site`, `ip`) a recomputation replays, in order. The
    /// caller has read the IP state of the address for update.
    pub(super) fn evidence_in_order(&self, site: &str, ip: IpAddr) -> Result<Vec<StoredEvidence>> {
        let mut evidence = self.stored_evidence(site, ip)?.replayed;
        evidence.sort_unstable_by_key(|(order, ..)| *order);
        Ok(evidence)
    }

    /// Returns the start of the lease of `address` that an O37 first seen at `time` is in,
    /// if any, and whether that or a later one has an empty Reply, which the O37 could
    /// fill. `address` is that of (`site`, `ip`), whose evidence is read the first time.
    pub(super) fn lease_at(
        &self,
        address: &Address,
        (site, ip): (&str, IpAddr),
        time: i64,
    ) -> Result<(Option<i64>, bool)> {
        let spans = if let Some(spans) = address.leases.get() {
            spans
        } else {
            let read = lease_spans(&self.evidence_in_order(site, ip)?);
            address.leases.get_or_init(|| read)
        };
        let start = spans
            .iter()
            .find(|lease| (lease.start..lease.end).contains(&time))
            .map(|lease| lease.start);
        let mut open = spans.iter().filter(|lease| time < lease.end);
        Ok((start, open.any(|lease| lease.has_empty)))
    }

    /// Returns the first time at `from` or later at which `mac` was excluded at `site`
    /// for its many `IPv6` addresses. The transaction conflicts with one that excludes
    /// it meanwhile.
    pub(super) fn excluded_after(&self, site: &str, mac: &str, from: i64) -> Result<Option<i64>> {
        let at = (self.customer, site, mac);
        self.dai.ndp_exclusion_after(self.txn, at, from)
    }

    /// Returns when the exclusion that ends the decision `step` at `site` was, if there
    /// is one.
    pub(super) fn holds_until(&self, site: &str, step: &NdpStep) -> Result<Option<i64>> {
        self.excluded_after(site, &mac_text(step.mac), step.seen)
    }

    /// Returns whom `decision` gives an address to at `time`, or `None` if that is no
    /// device. `mac` is the MAC of [`decision_mac`]. It does not ask whether an
    /// exclusion ended the decision.
    pub(super) fn claim_by<'m>(
        &self,
        decision: Decision,
        mac: Option<&'m str>,
        time: i64,
    ) -> Result<Option<Claim<'m>>> {
        match decision {
            Decision::Mac(choice) => mac.map_or(Ok(None), |mac| self.claim(choice, mac, time)),
            Decision::Endpoint(endpoint) => {
                let device = self.owner_of(&Identifier::endpoint(endpoint), time)?;
                Ok(device.map(|device| Claim {
                    device,
                    id: ClaimId::Endpoint(endpoint),
                    endpoint: None,
                    shared_mac: false,
                    by_ndp: false,
                }))
            }
            Decision::Ndp(ndp) => {
                let claim = mac.map_or(Ok(None), |mac| self.claim(Some(ndp.choice), mac, time))?;
                Ok(claim.map(|claim| Claim {
                    by_ndp: true,
                    ..claim
                }))
            }
        }
    }

    /// Returns whether `decision`, of the Reply `row`, gives a device at `time`.
    fn gives_device(&self, decision: Decision, row: &EvidenceRow, time: i64) -> Result<bool> {
        let mac = decision_mac(decision, row);
        Ok(self.claim_by(decision, mac.as_deref(), time)?.is_some())
    }

    /// Returns the decision in effect at `site` right before `until` in the lease of
    /// `last`, given the decision of that Reply: that, or the device the lease was
    /// switched to between the two.
    fn decision_at(
        &self,
        site: &str,
        evidence: &[StoredEvidence],
        last: &LeaseReply<'_>,
        until: OrderKey,
    ) -> Result<Option<Decision>> {
        let Some(Decision::Ndp(mut step)) = last.row.decision() else {
            return Ok(last.row.decision());
        };
        for (order, _, row) in evidence {
            if *order <= last.order || until <= *order || !has_switched(row) {
                continue;
            }
            // Once its MAC was excluded, what is switched is not the lease.
            let held = self
                .holds_until(site, &step)?
                .is_none_or(|end| order.time < end);
            if held && let Some(pair) = Pair::of(&row.body) {
                step = step_of(row, pair.mac_bytes());
            }
        }
        Ok(Some(Decision::Ndp(step)))
    }

    // ---- Step 3 ----

    /// Returns the O37 by which step 3 decides a Reply of `lease` at `time`, or a run of
    /// empty ones that starts with it, or `None` if none does. Of the O37s seen during
    /// the lease count those first seen after `after`, the time of the decided Reply
    /// before, and before `before`, the order key of the one after it. `bindings` are
    /// those of the address, given that the Reply is empty.
    ///
    /// An O37 that was excluded or capped does not count, nor one whose MAC was excluded
    /// between it and `time` or has no device then.
    fn shown(
        &self,
        (site, bindings): (&str, &Bindings),
        evidence: &[StoredEvidence],
        lease: &Lease<'_>,
        (after, before): (Option<i64>, Option<OrderKey>),
        time: i64,
    ) -> Result<Option<Shown>> {
        let holder = holder_at(bindings, lease.start);
        let mut sightings = None;
        for (order, last, row) in evidence {
            let Some(pair) = sighted(row) else {
                continue;
            };
            let counts = lease.overlaps((order.time, *last))
                && after.is_none_or(|after| after < order.time)
                && before.is_none_or(|before| *order < before);
            if !counts {
                continue;
            }
            let mac = pair.mac();
            if !self.is_usable(site, row, &mac, time)? {
                continue;
            }
            let Some(claim) = self.claim(row.choice, &mac, order.time)? else {
                continue;
            };
            let why = match pair.says {
                Says::Claimed | Says::Tentative => Shows::ByItself,
                _ if holder == Some(claim.device) => Shows::Holder(claim.device),
                Says::Confirmed { router: false } => {
                    if sightings.is_none() {
                        let since = after.map_or(lease.start, |after| after.max(lease.start));
                        let since = since.saturating_sub(2 * ARP_CANDIDATE_AGE);
                        sightings = Some(self.arp_sightings(evidence, since, None)?);
                    }
                    let own = (*order, row.slot_start);
                    let seen = sightings.as_deref().unwrap_or_default();
                    // As if it had come after the Reply.
                    let target = bindings.arp_target(order.time.max(lease.start), &claim);
                    let opens = matches!(
                        target,
                        ArpTarget::None
                            | ArpTarget::Own(_)
                            | ArpTarget::OwnReplaced(_)
                            | ArpTarget::Tentative(_)
                    );
                    if !(opens && confirmed_twice(seen, own, &claim)) {
                        continue;
                    }
                    Shows::Twice
                }
                Says::Confirmed { router: true } | Says::Arp => continue,
            };
            return Ok(Some(Shown {
                order: *order,
                step: step_of(row, pair.mac_bytes()),
                why,
            }));
        }
        Ok(None)
    }

    /// Returns whether the O37 `row` of `mac` can say something of a Reply at `time`:
    /// its MAC was not excluded between the two, and has a device then.
    fn is_usable(&self, site: &str, row: &EvidenceRow, mac: &str, time: i64) -> Result<bool> {
        let excluded = self.excluded_after(site, mac, row.first_seen)?;
        Ok(excluded.is_none_or(|end| time <= end) && self.claim(row.choice, mac, time)?.is_some())
    }

    /// Returns the decision of a Reply with the order key `reply` that `shown` decides,
    /// an O37 before it: later ones before the Reply can only have switched the device
    /// since, as if all of them had come after the Reply.
    fn switched_until(
        &self,
        site: &str,
        evidence: &[StoredEvidence],
        lease: &Lease<'_>,
        shown: &Shown,
        reply: OrderKey,
    ) -> Result<NdpStep> {
        let mut step = shown.step;
        let mut usable = Vec::new();
        for (order, last, row) in evidence {
            let Some(pair) = sighted(row).filter(|_| *order < reply) else {
                continue;
            };
            if lease.overlaps((order.time, *last))
                && self.is_usable(site, row, &pair.mac(), reply.time)?
            {
                usable.push((*order, *last, row.clone()));
            }
        }
        let sightings = self.arp_sightings(&usable, i64::MIN, None)?;
        let own = sightings.iter().find(|seen| seen.order == shown.order);
        let mut bound = own.and_then(|seen| seen.device);
        let mut is_lease = true;
        for (order, _, row) in usable.iter().filter(|(order, ..)| shown.order < *order) {
            let Some(pair) = Pair::of(&row.body).filter(|pair| pair.says == Says::Claimed) else {
                continue;
            };
            let mac = pair.mac();
            let (Some(device), Some(claim)) = (bound, self.claim(row.choice, &mac, order.time)?)
            else {
                continue;
            };
            let own = (*order, row.slot_start);
            let switched = claim.device != device
                && if is_lease {
                    takes_lease(&sightings, lease.start, own, &claim, device)
                } else {
                    seen_twice(&sightings, own, &claim, bound)
                };
            if switched {
                step = step_of(row, pair.mac_bytes());
                bound = Some(claim.device);
                is_lease = false;
            }
        }
        Ok(step)
    }

    // ---- A Reply ----

    /// Returns whose the Reply `row` is by steps 1 and 2, or `None` if neither gives a
    /// device.
    fn by_client(&self, row: &EvidenceRow, reply: &Reply<'_>) -> Result<Option<Decision>> {
        let by_mac = Decision::Mac(row.choice);
        if self.gives_device(by_mac, row, reply.time)? {
            return Ok(Some(by_mac));
        }
        let linked = self
            .dai
            .linked_endpoint_in(self.txn, self.customer, reply.duid)?
            .map(Decision::Endpoint);
        match linked {
            Some(linked) if self.gives_device(linked, row, reply.time)? => Ok(Some(linked)),
            _ => Ok(None),
        }
    }

    /// Returns whether the latest Reply `reply` of a lease, whose row is `row`, takes
    /// `decision` over at `site`, or has the steps decide instead.
    fn keeps(
        &self,
        site: &str,
        decision: Decision,
        row: &EvidenceRow,
        reply: &Reply<'_>,
    ) -> Result<bool> {
        if !self.gives_device(decision, row, reply.time)? {
            return Ok(false);
        }
        Ok(match decision {
            Decision::Mac(_) => true,
            Decision::Endpoint(endpoint) => {
                !self
                    .dai
                    .is_linked_otherwise(self.txn, self.customer, reply.duid, endpoint)?
            }
            Decision::Ndp(step) => {
                !self.is_excluded_before(site, &step, reply.time)?
                    && self.by_client(row, reply)?.is_none()
            }
        })
    }

    /// Returns whether the MAC of `step` was excluded at `site` after the O37 that
    /// decided it and before `time`.
    fn is_excluded_before(&self, site: &str, step: &NdpStep, time: i64) -> Result<bool> {
        Ok(self.holds_until(site, step)?.is_some_and(|end| end < time))
    }

    /// Decides the new Reply `indexed`, which `pending` is, at `address`, that of
    /// (`site`, `ip`), records that in its row, and applies it to the bindings. The
    /// caller stored it as an empty one.
    pub(super) fn decide_reply(
        &self,
        address: &mut Address,
        edits: &mut DeviceEdits,
        (site, ip): (&str, IpAddr),
        pending: &Pending<'_>,
        indexed: &mut Indexed,
    ) -> Result<()> {
        let body = indexed.row.body.clone();
        let Some(reply) = Reply::of(&body) else {
            return Ok(());
        };
        let own = pending.order;
        let late = address.lock.current.is_some_and(|latest| own < latest);
        let mut evidence = self.evidence_in_order(site, ip)?;
        let taken = self.take_over(site, &evidence, &indexed.row, (&reply, own))?;
        let decision = match taken {
            Taken::Decided(decision) => decision,
            Taken::Anew => self.by_client(&indexed.row, &reply)?,
        };
        self.write_decision(address, indexed, decision)?;
        self.bind_new_reply(
            address,
            (site, ip),
            &mut evidence,
            (own, &indexed.row),
            late,
        )?;
        if late && self.revise(address, edits, (site, ip), own)? {
            // It can have taken over what was decided anew.
            self.reread(indexed)?;
            evidence = self.evidence_in_order(site, ip)?;
        }
        if taken == Taken::Anew
            && decision.is_none()
            && let Some((step, is_later, until)) =
                self.shown_for((site, &address.bindings), &evidence, own)?
        {
            // Without a later Reply, what comes after the lease follows from it too.
            let is_last = last_reply_but(&evidence, own).is_none_or(|last| last < own.time);
            let window = LeaseWindow {
                from: own,
                until: if is_last { i64::MAX } else { until },
                anew: Anew::Afresh,
            };
            if is_last && is_later {
                // The O37 decides the empty ones before it too, as if it had come later.
                self.refill(address, edits, (site, ip), &[own])?;
                self.reread(indexed)?;
                self.rebind(address, edits, (site, ip), own.time, window)?;
            } else {
                self.write_decision(address, indexed, Some(Decision::Ndp(step)))?;
                if late {
                    self.rebind(address, edits, (site, ip), own.time, window)?;
                } else {
                    let row = (own, &indexed.row);
                    self.bind_new_reply(address, (site, ip), &mut evidence, row, late)?;
                }
            }
        }

        // What concerns the DUID.
        let row = &indexed.row;
        let (dai, txn, customer) = (self.dai, self.txn, self.customer);
        if !dai.has_device_by_mac(txn, customer, &reply, row)? {
            dai.sign_late_reply(txn, customer, &reply, self.now)?;
        }
        if row.duid_endpoint.is_some()
            && row.duid_endpoint == dai.linked_endpoint_in(txn, customer, reply.duid)?
        {
            dai.use_link(txn, customer, &reply)?;
        }
        Ok(())
    }

    /// Has `indexed`, whose decision may have changed since it was written, hold the stored
    /// row again.
    fn reread(&self, indexed: &mut Indexed) -> Result<()> {
        if let Some(row) = Dai::get_row(self.txn, &self.dai.evidence, &indexed.key)? {
            indexed.row = row;
        }
        Ok(())
    }

    /// Returns what step 3 decides the new Reply with the order key `own` to be, which is
    /// stored as an empty one among `evidence`, whether by an O37 after it, and the end of
    /// its lease, or `None` if it gives no device. `bindings` are those of the address at `site`.
    fn shown_for(
        &self,
        (site, bindings): (&str, &Bindings),
        evidence: &[StoredEvidence],
        own: OrderKey,
    ) -> Result<Option<(NdpStep, bool, i64)>> {
        let leases = leases_of(evidence);
        let Some(lease) = leases.iter().find(|lease| lease.has(own)) else {
            return Ok(None);
        };
        let mut before = lease.replies.iter().rev().filter(|reply| reply.order < own);
        let after = before
            .find(|reply| reply.is_decided())
            .map(|reply| reply.order.time);
        let Some(shown) = self.shown((site, bindings), evidence, lease, (after, None), own.time)?
        else {
            return Ok(None);
        };
        let is_later = own < shown.order;
        let step = if is_later {
            shown.step
        } else {
            self.switched_until(site, evidence, lease, &shown, own)?
        };
        Ok(Some((step, is_later, lease.end)))
    }

    /// Returns what the new Reply `reply` with the order key `own`, stored as the empty
    /// `row` among `evidence`, takes over, or is because a later Reply of its lease is
    /// decided.
    fn take_over(
        &self,
        site: &str,
        evidence: &[StoredEvidence],
        row: &EvidenceRow,
        (reply, own): (&Reply<'_>, OrderKey),
    ) -> Result<Taken> {
        let leases = leases_of(evidence);
        let Some(lease) = leases.iter().find(|lease| lease.has(own)) else {
            return Ok(Taken::Anew);
        };
        let before = lease.replies.iter().rev().find(|it| it.order < own);
        let after = lease.replies.iter().find(|it| own < it.order);
        let later_decided = lease
            .replies
            .iter()
            .any(|it| own < it.order && it.is_decided());
        let taken = match (before, after) {
            (Some(before), _) => self.decision_at(site, evidence, before, own)?,
            (None, Some(after)) => after.row.decision(),
            (None, None) => None,
        };
        if !later_decided {
            // By step 1 it goes by the result for its MAC at its own time.
            let taken = taken.map(|taken| match taken {
                Decision::Mac(_) => Decision::Mac(row.choice),
                other => other,
            });
            return Ok(match taken {
                Some(taken) if self.keeps(site, taken, row, reply)? => Taken::Decided(Some(taken)),
                _ => Taken::Anew,
            });
        }
        // The time has passed: no O37 decides it any more.
        Ok(Taken::Decided(match taken {
            // After an empty one. As the first of its lease it is empty like the next.
            None if before.is_some() => self.by_client(row, reply)?,
            None => None,
            Some(Decision::Ndp(step)) if self.is_excluded_before(site, &step, reply.time)? => None,
            Some(taken) if self.gives_device(taken, row, reply.time)? => Some(taken),
            Some(_) => self.by_client(row, reply)?,
        }))
    }

    /// Applies the new Reply with the given order key and row to the bindings of
    /// `address`, that of (`site`, `ip`), whose evidence is `evidence`, in which it
    /// replaces its row.
    fn bind_new_reply(
        &self,
        address: &mut Address,
        (site, ip): (&str, IpAddr),
        evidence: &mut [StoredEvidence],
        (own, row): (OrderKey, &EvidenceRow),
        late: bool,
    ) -> Result<()> {
        for (_, _, stored) in evidence.iter_mut().filter(|(order, ..)| *order == own) {
            stored.clone_from(row);
        }
        if late {
            return self.recompute_address(address, site, ip, own.time, None);
        }
        self.bind_dhcpv6(&mut address.bindings, site, row, false)?;
        address.lock.raise(own);
        Ok(())
    }

    /// Records `decision` in the row of the Reply `indexed`.
    fn write_decision(
        &self,
        address: &mut Address,
        indexed: &mut Indexed,
        decision: Option<Decision>,
    ) -> Result<()> {
        indexed.row.decide(decision);
        Dai::put_row(self.txn, &self.dai.evidence, &indexed.key, &indexed.row)?;
        address.wrote(&indexed.row);
        Ok(())
    }

    // ---- An O37 ----

    /// Has the O37 with the order key `own`, applied at `address`, that of (`site`,
    /// `ip`), and stored with its decision, fill the empty Replies it can, whether or
    /// not their lease ended since.
    ///
    /// It decides a whole run of empty Replies that no decided one interrupts, by the
    /// O37s between the decided ones next to it, or those of the run before the MAC was
    /// excluded. The O37 that decides is mostly the one applied, but it can also let one
    /// stored before decide: as the first of two `Confirmed`, or as what opened the
    /// binding that was open when the lease started.
    pub(super) fn fill_leases(
        &self,
        address: &mut Address,
        edits: &mut DeviceEdits,
        (site, ip): (&str, IpAddr),
        own: OrderKey,
    ) -> Result<()> {
        loop {
            let evidence = self.evidence_in_order(site, ip)?;
            let Some(filling) = self.next_fill((site, &address.bindings), &evidence, own)? else {
                return Ok(());
            };
            self.fill(address, edits, (site, ip), &evidence, &filling)?;
        }
    }

    /// Returns what the first run of empty Replies in `evidence` gets that the O37 with the
    /// order key `own` fills, as [`fill_leases`](Self::fill_leases) has it.
    fn next_fill(
        &self,
        at: (&str, &Bindings),
        evidence: &[StoredEvidence],
        own: OrderKey,
    ) -> Result<Option<Filling>> {
        let Some((_, own_last, own_row)) = evidence.iter().find(|(order, ..)| *order == own) else {
            return Ok(None);
        };
        let Some(own_pair) = sighted(own_row) else {
            return Ok(None);
        };
        let own_mac = own_pair.mac();
        for lease in leases_of(evidence) {
            if lease.end <= own.time {
                continue;
            }
            for run in empty_runs(&lease) {
                let Some(filling) = self.filling(at, evidence, &lease, &run)? else {
                    continue;
                };
                let shown = &filling.shown;
                let lies_in = lease.overlaps((own.time, *own_last))
                    && run.after.is_none_or(|after| after < own.time)
                    && run.before.is_none_or(|before| own < before);
                let has_a_part = match shown.why {
                    _ if lies_in => true,
                    Shows::ByItself => false,
                    Shows::Holder(device) => self
                        .claim(own_row.choice, &own_mac, own.time)?
                        .is_some_and(|claim| claim.device == device && own.time < lease.start),
                    Shows::Twice => {
                        let since = shown.order.time.saturating_sub(ARP_CANDIDATE_AGE);
                        own_pair.mac_bytes() == shown.step.mac
                            && (since..=shown.order.time).contains(&own.time)
                    }
                };
                if has_a_part {
                    return Ok(Some(filling));
                }
            }
        }
        Ok(None)
    }

    /// Returns what step 3 gives `run`, one of `lease`, or `None` if that is nothing. If
    /// the MAC was excluded since, only the Replies before that get it. `bindings` are
    /// those of the address at `site`, whose evidence in order is `evidence`.
    fn filling(
        &self,
        (site, bindings): (&str, &Bindings),
        evidence: &[StoredEvidence],
        lease: &Lease<'_>,
        run: &EmptyRun<'_, '_>,
    ) -> Result<Option<Filling>> {
        let Some(first) = run.replies.first() else {
            return Ok(None);
        };
        let between = (run.after, run.before);
        let time = first.order.time;
        let Some(shown) = self.shown((site, bindings), evidence, lease, between, time)? else {
            return Ok(None);
        };
        let end = self.holds_until(site, &shown.step)?;
        let replies: Vec<OrderKey> = run
            .replies
            .iter()
            .map(|reply| reply.order)
            .take_while(|order| end.is_none_or(|end| order.time < end))
            .collect();
        Ok((!replies.is_empty()).then(|| Filling {
            replies,
            shown,
            until: run.before.map_or(lease.end, |before| before.time),
        }))
    }

    /// Records in the empty Replies that `filling` names whose it says they are, and
    /// derives the bindings of `address`, that of (`site`, `ip`), again from them on.
    fn fill(
        &self,
        address: &mut Address,
        edits: &mut DeviceEdits,
        (site, ip): (&str, IpAddr),
        evidence: &[StoredEvidence],
        filling: &Filling,
    ) -> Result<()> {
        let Some(first) = filling.replies.first().copied() else {
            return Ok(());
        };
        let change = (&filling.replies[..], filling.shown.step);
        self.change_replies(address, edits, (site, ip), evidence, change)?;
        let window = LeaseWindow {
            from: first,
            until: filling.until,
            anew: Anew::Afresh,
        };
        self.rebind(address, edits, (site, ip), first.time, window)
    }

    // ---- An earlier end ----

    /// Decides anew what the O31 with the order key `own` made wrong, which was applied late
    /// at `address`, that of (`site`, `ip`), and returns whether that changed a Reply.
    ///
    /// If it ended a lease or moved its end to an earlier time, the Replies of the lease that
    /// an O37 first seen at the new end or later decided become empty, and the O37s seen
    /// during the lease fill them as any others. If it split a lease, this holds for each part
    /// whose own end moved, also for the one after it.
    ///
    /// The O37s after a Reply, or after such an end, recorded what they did to another
    /// binding, or with none open. The stored rows decide that again:
    ///
    /// - from the first Reply that became empty up to the end of its lease;
    /// - from the applied Reply, and from each such end, on, if no other Reply is stored then
    ///   or later, whether or not a Reply became empty. If one is, what the O37s recorded
    ///   stays.
    pub(super) fn revise(
        &self,
        address: &mut Address,
        edits: &mut DeviceEdits,
        (site, ip): (&str, IpAddr),
        own: OrderKey,
    ) -> Result<bool> {
        let evidence = self.evidence_in_order(site, ip)?;
        let shortened = shortened_by(&evidence, own);
        let mut changed = false;
        for Shortened { end, outlasted } in &shortened {
            if let Some(first) = outlasted.first().copied() {
                changed = true;
                self.empty_replies(address, (site, ip), &evidence, outlasted)?;
                let window = LeaseWindow {
                    from: first,
                    until: *end,
                    anew: Anew::Afresh,
                };
                self.rebind(address, edits, (site, ip), first.time, window)?;
                self.refill(address, edits, (site, ip), outlasted)?;
            }
        }
        let is_reply = |(order, _, row): &StoredEvidence| *order == own && row.reply.is_some();
        let given = evidence.iter().any(is_reply).then_some(own.time);
        let last = last_reply_but(&evidence, own);
        let from = given
            .into_iter()
            .chain(shortened.iter().map(|lease| lease.end))
            .filter(|from| last.is_none_or(|last| last < *from))
            .min();
        if let Some(from) = from {
            let window = LeaseWindow {
                from: OrderKey::first_of(from),
                until: i64::MAX,
                anew: Anew::Afresh,
            };
            self.rebind(address, edits, (site, ip), from, window)?;
        }
        Ok(changed)
    }

    /// Has the O37s stored at `address`, that of (`site`, `ip`), fill the runs of empty
    /// Replies that have one of `replies`.
    fn refill(
        &self,
        address: &mut Address,
        edits: &mut DeviceEdits,
        (site, ip): (&str, IpAddr),
        replies: &[OrderKey],
    ) -> Result<()> {
        loop {
            let evidence = self.evidence_in_order(site, ip)?;
            let at = (site, &address.bindings);
            let Some(filling) = self.next_refill(at, &evidence, replies)? else {
                return Ok(());
            };
            self.fill(address, edits, (site, ip), &evidence, &filling)?;
        }
    }

    /// Returns what step 3 gives the first run of empty Replies in `evidence` that has one
    /// of `replies` and that it gives something.
    fn next_refill(
        &self,
        at: (&str, &Bindings),
        evidence: &[StoredEvidence],
        replies: &[OrderKey],
    ) -> Result<Option<Filling>> {
        for lease in leases_of(evidence) {
            for run in empty_runs(&lease) {
                let mut orders = run.replies.iter().map(|reply| reply.order);
                if orders.any(|order| replies.contains(&order))
                    && let Some(filling) = self.filling(at, evidence, &lease, &run)?
                {
                    return Ok(Some(filling));
                }
            }
        }
        Ok(None)
    }

    /// Records in those of `evidence` that the order keys `replies` name, Replies for
    /// (`site`, `ip`), that nothing decides them.
    fn empty_replies(
        &self,
        address: &mut Address,
        (site, ip): (&str, IpAddr),
        evidence: &[StoredEvidence],
        replies: &[OrderKey],
    ) -> Result<()> {
        for (order, last, stored) in evidence {
            if !replies.contains(order) {
                continue;
            }
            let mut row = stored.clone();
            row.decide(None);
            let kind = body_kind(&row.body);
            let key = evidence_key(self.customer, site, ip, *last, kind, &order.hash);
            Dai::put_row(self.txn, &self.dai.evidence, &key, &row)?;
            address.wrote(&row);
        }
        Ok(())
    }

    // ---- A switch ----

    /// Records in the Replies after each of `switches`, which a recomputation of
    /// `address`, that of (`site`, `ip`), found in `window`, that their lease is of the
    /// device it switched to, and derives the bindings again.
    ///
    /// Those are the Replies of the lease before its next change of device that are by
    /// step 3 or empty. One is left empty if the MAC was excluded before it. The O37s
    /// after a switch meet another device than when they were applied, so that they can
    /// switch the lease in turn, also if there is no Reply after it yet.
    pub(super) fn follow_switches(
        &self,
        address: &mut Address,
        edits: &mut DeviceEdits,
        (site, ip): (&str, IpAddr),
        mut window: LeaseWindow,
        mut switches: Vec<NewSwitch>,
    ) -> Result<()> {
        while !switches.is_empty() {
            let evidence = self.evidence_in_order(site, ip)?;
            let leases = leases_of(&evidence);
            let mut changed: Vec<(Vec<OrderKey>, NdpStep)> = Vec::new();
            // The first switch of a lease, and the latest end of a lease with one.
            let mut followed: Option<(OrderKey, i64)> = None;
            for (order, step) in switches {
                let Some(lease) = leases.iter().find(|lease| lease.contains(order.time)) else {
                    continue;
                };
                let last = lease
                    .replies
                    .iter()
                    .rev()
                    .find(|reply| reply.order < order && reply.is_decided());
                let held = match last {
                    Some(last) => self.decision_at(site, &evidence, last, order)?,
                    None => None,
                };
                let Some(Decision::Ndp(held)) = held else {
                    continue;
                };
                if self
                    .holds_until(site, &held)?
                    .is_some_and(|end| end <= order.time)
                {
                    continue;
                }
                followed = Some(match followed {
                    None => (order, lease.end),
                    Some((first, end)) => (first.min(order), end.max(lease.end)),
                });
                let next = evidence
                    .iter()
                    .find(|(other, _, row)| order < *other && has_switched(row))
                    .map(|(other, ..)| *other);
                let end = self.holds_until(site, &step)?;
                let mut replies = Vec::new();
                for reply in lease.replies.iter().filter(|reply| order < reply.order) {
                    if next.is_some_and(|next| next < reply.order) {
                        break;
                    }
                    match reply.row.reply.and_then(|reply| reply.step) {
                        Some(LeaseStep::Ndp(own)) if own == step => {}
                        Some(LeaseStep::Ndp(own)) if own.seen <= order.time => {
                            replies.push(reply.order);
                        }
                        // The device was decided anew since.
                        Some(_) => break,
                        None if end.is_some_and(|end| end <= reply.order.time) => {}
                        None => replies.push(reply.order),
                    }
                }
                if !replies.is_empty() {
                    changed.push((replies, step));
                }
            }
            let Some((first, end)) = followed else {
                return Ok(());
            };
            if changed.is_empty() && window.anew != Anew::Added {
                return Ok(());
            }
            for (replies, step) in &changed {
                self.change_replies(address, edits, (site, ip), &evidence, (replies, *step))?;
            }
            window = LeaseWindow {
                from: window.from.min(first),
                until: window.until.max(end),
                anew: match window.anew {
                    Anew::Added => Anew::Following,
                    anew => anew,
                },
            };
            let time = window.from.time;
            switches = self.recompute_window(
                address,
                site,
                ip,
                time.saturating_sub(1),
                Some(window),
                None,
            )?;
        }
        Ok(())
    }

    /// Records the decision `step` in those of `evidence` that the order keys `replies`
    /// name, Replies for (`site`, `ip`), and touches the device it gives each.
    ///
    /// An empty one whose MAC a device got since counts as without a device by MAC from
    /// now on, so that its DUID can be linked, and leaves a sign if it is late.
    fn change_replies(
        &self,
        address: &mut Address,
        edits: &mut DeviceEdits,
        (site, ip): (&str, IpAddr),
        evidence: &[StoredEvidence],
        (replies, step): (&[OrderKey], NdpStep),
    ) -> Result<()> {
        let decision = Decision::Ndp(step);
        let end = self.holds_until(site, &step)?;
        for (order, last, stored) in evidence {
            if !replies.contains(order) {
                continue;
            }
            if let Some(reply) = Reply::of(&stored.body)
                && self
                    .dai
                    .has_device_by_mac(self.txn, self.customer, &reply, stored)?
            {
                self.dai
                    .sign_late_reply(self.txn, self.customer, &reply, self.now)?;
            }
            let mut row = stored.clone();
            row.decide(Some(decision));
            let kind = body_kind(&row.body);
            let key = evidence_key(self.customer, site, ip, *last, kind, &order.hash);
            Dai::put_row(self.txn, &self.dai.evidence, &key, &row)?;
            address.wrote(&row);
            self.note_recorded(address, *order);
            let mac = decision_mac(decision, &row);
            if end.is_none_or(|end| order.time < end)
                && let Some(claim) = self.claim_by(decision, mac.as_deref(), order.time)?
            {
                self.touch(edits, claim.device, order.time, order.time)?;
            }
        }
        Ok(())
    }

    /// Derives the bindings of `address`, that of (`site`, `ip`), again from the one
    /// before `time` on, which a Reply whose decision changed may have closed, and has
    /// the Replies follow the switches this finds in `window`.
    fn rebind(
        &self,
        address: &mut Address,
        edits: &mut DeviceEdits,
        (site, ip): (&str, IpAddr),
        time: i64,
        window: LeaseWindow,
    ) -> Result<()> {
        let before = time.saturating_sub(1);
        let switches = self.recompute_window(address, site, ip, before, Some(window), None)?;
        self.follow_switches(address, edits, (site, ip), window, switches)
    }
}

/// Returns the MAC `decision` of the Reply `row` goes by, if it goes by one.
pub(super) fn decision_mac(decision: Decision, row: &EvidenceRow) -> Option<String> {
    match decision {
        Decision::Mac(_) => Reply::of(&row.body)?.mac.map(mac_text),
        Decision::Endpoint(_) => None,
        Decision::Ndp(step) => Some(mac_text(step.mac)),
    }
}
