//! Deriving `dai duid sightings` from the evidence of the leases (see `duid_sighting`).
//!
//! What a lease shows is a function of the stored evidence of its address and of the
//! stored exclusions alone ([`Env::sightings_in`]), so that it does not depend on the
//! order in which Replies and O37s are applied. The bounds of the leases come from
//! `tables::dai::lease`, and how each Reply was decided from its row.
//!
//! An application notes the evidence of the leases of an address before it first changes
//! some ([`LeasedBefore`]). Once it has written all else, it compares that with what is
//! stored then, and writes the rows of each lease that is another one or has other
//! evidence, from all of its evidence ([`Env::record_sightings`]). A lease that starts
//! earlier, is split or joined, or whose results for a shared MAC were chosen again is
//! one of them. So is each lease, at whatever address of the site, that an O37 of a MAC
//! told something of which the application excluded, also if a switch took that back.
//!
//! One thing stays although the evidence no longer tells it: where the end of a lease
//! moved to an earlier time and no later lease results, as by a late Release after the
//! last Reply, what was recorded after the new end ([`Kept`]). Once the result of an O37
//! that this rests on is chosen again, the lease is written from the evidence within its
//! bounds like any other, and none of it stays.
//!
//! # What a lease shows
//!
//! - A Reply decided by step 1 or 2 shows its device in its slot, and so does one
//!   decided by step 3, unless the MAC was excluded since the O37 that decided.
//! - A `Claimed` O37 seen during the lease that is of another device than the last
//!   decided Reply before it, one by step 1 or 2, shows that device in its slot, unless
//!   its MAC was excluded since.
//! - One that switched the lease, decided by step 3, to its device shows that in its
//!   slot, and takes back whatever step 3 showed in the lease before.
//!
//! A client with an empty DUID cannot be told from any other such, and shows nothing.

use std::{
    cell::OnceCell,
    collections::{BTreeMap, BTreeSet, HashMap, hash_map::Entry},
    net::IpAddr,
};

use anyhow::Result;
use uuid::Uuid;

use super::{
    Address, Env, EvidenceFacts, StoredEvidence,
    arp::Says,
    lease::{decision_mac, has_switched, lease_spans, leases_of, sighted, step_of},
};
use crate::tables::dai::{
    FIVE_MINUTES,
    cursor::slot_floor,
    device::{ArpDecision, Identifier, IdentifierRow, OrderKey},
    duid_sighting::{Kept, LeaseChange, LeaseId, LeaseSightings, Reason, Sighting, Slots},
    lease::{Decision, Lease, LeaseRecord, LeaseReply, NdpStep},
    mac_choice::MacChoice,
    observed::mac_text,
};

/// The O31 rows and the `Claimed` O37 rows of an address in order, as they were before
/// the application changed one, once noted. An address without a Reply has none.
pub(super) type LeasedBefore = OnceCell<Vec<StoredEvidence>>;

/// An address whose leases may show something else than before.
pub(super) struct LeasedAddress {
    site: String,
    ip: IpAddr,
    before: Vec<StoredEvidence>,
    recorded: BTreeMap<OrderKey, u64>,
}

impl LeasedAddress {
    /// Returns that of `address`, that of (`site`, `ip`), or `None` if the application
    /// changed nothing of its leases, or it has none.
    pub(super) fn of(site: String, ip: IpAddr, address: Address) -> Option<Self> {
        let has_replies = address.facts.get().is_none_or(EvidenceFacts::has_replies);
        let before = address.leased.into_inner().filter(|_| has_replies)?;
        Some(Self {
            site,
            ip,
            before,
            recorded: address.recorded,
        })
    }
}

/// Returns those of `events`, evidence of one address in order, that decide what its
/// leases show.
pub(super) fn lease_evidence(events: &[StoredEvidence]) -> Vec<StoredEvidence> {
    let tells = |(.., row): &&StoredEvidence| {
        row.exclusion_end.is_none()
            && (LeaseRecord::of(&row.body).is_some()
                || sighted(row).is_some_and(|pair| pair.says == Says::Claimed))
    };
    events.iter().filter(tells).cloned().collect()
}

/// Returns the `Claimed` O37s among `evidence`, which [`lease_evidence`] returned, that
/// were seen during `lease`, in order.
fn seen_during<'e>(
    evidence: &'e [StoredEvidence],
    lease: &Lease<'_>,
) -> impl Iterator<Item = &'e StoredEvidence> {
    let (start, end) = (lease.start, lease.end);
    // One is last seen in the slot in which it was first seen.
    let since = start.saturating_sub(FIVE_MINUTES);
    let from = evidence.partition_point(|(order, ..)| order.time < since);
    evidence
        .iter()
        .skip(from)
        .take_while(move |(order, ..)| order.time < end)
        .filter(move |(_, last, row)| row.arp.is_some() && start <= *last)
}

/// Returns whether `evidence` has no O31 from before `lease`, one of those it has.
fn is_first(evidence: &[StoredEvidence], lease: &Lease<'_>) -> bool {
    evidence
        .iter()
        .find(|(.., row)| LeaseRecord::of(&row.body).is_some())
        .is_some_and(|(order, ..)| lease.has(*order))
}

/// Returns whether all of `part` are among `whole`, both in the same order.
fn is_part_of<T: PartialEq>(
    mut part: impl Iterator<Item = T>,
    mut whole: impl Iterator<Item = T>,
) -> bool {
    part.all(|one| whole.any(|other| other == one))
}

/// What of a Reply its lease goes by.
fn reply_mark(reply: &LeaseReply<'_>) -> (OrderKey, i64, Option<Decision>) {
    (reply.order, reply.row.slot_start, reply.row.decision())
}

/// What of an O37 a lease goes by.
fn o37_mark(
    (order, last, row): &StoredEvidence,
) -> (OrderKey, i64, Option<ArpDecision>, Option<MacChoice>) {
    (*order, *last, row.arp, row.choice)
}

/// Returns the MAC and the slot of each O37 whose result is another one in `after` than in
/// `before`, both evidence of one address that [`lease_evidence`] returned, in order.
fn chosen_again(before: &[StoredEvidence], after: &[StoredEvidence]) -> BTreeSet<([u8; 6], i64)> {
    let is_changed = |(order, _, row): &&StoredEvidence| {
        before
            .binary_search_by_key(order, |(order, ..)| *order)
            .ok()
            .and_then(|nth| before.get(nth))
            .is_some_and(|(.., earlier)| earlier.choice != row.choice)
    };
    after
        .iter()
        .filter(is_changed)
        .filter_map(|(.., row)| Some((sighted(row)?.mac_bytes(), row.slot_start)))
        .collect()
}

/// Returns whether `a` and `b` are of one client and started at one time.
fn is_same_lease(a: &Lease<'_>, b: &Lease<'_>) -> bool {
    a.start == b.start && a.client == b.client
}

/// What the last decided Reply of a lease, or a switch since, makes of it.
enum Held {
    /// Steps 1 and 2: the device, if there still is one, and whether that rests on a
    /// shared MAC.
    Client(Option<Uuid>, bool),
    /// Step 3.
    Shown(NdpStep),
}

/// The slots of what a lease shows, and the number of the observation that recorded each
/// last, if this application did.
#[derive(Default)]
struct Shown {
    rows: LeaseSightings,
    recorded: BTreeMap<Sighting, u64>,
}

impl Shown {
    fn add(&mut self, sighting: Sighting, slot: i64, recorded: Option<&u64>) {
        self.rows
            .entry(sighting)
            .and_modify(|slots| slots.add(slot))
            .or_insert_with(|| Slots::of(slot));
        if let Some(number) = recorded {
            let latest = self.recorded.entry(sighting).or_insert(*number);
            *latest = (*latest).max(*number);
        }
    }

    /// Takes back what step 3 showed.
    fn take_back(&mut self) {
        self.rows
            .retain(|sighting, _| sighting.reason != Reason::Shown);
        self.recorded
            .retain(|sighting, _| sighting.reason != Reason::Shown);
    }

    /// Returns what was recorded last, with the number of that observation.
    fn latest(&self) -> Option<(u64, BTreeSet<Sighting>)> {
        let latest = self.recorded.values().max()?;
        let mut sightings = BTreeSet::new();
        for (sighting, number) in &self.recorded {
            if number == latest {
                sightings.insert(*sighting);
            }
        }
        Some((*latest, sightings))
    }
}

/// What deriving sightings reads again and again.
#[derive(Default)]
struct Known {
    identifiers: HashMap<Identifier, Option<IdentifierRow>>,
    /// When each MAC was last excluded at each site.
    exclusions: HashMap<(String, [u8; 6]), Option<i64>>,
}

/// The leases to look at again at each address, by its site and IP, each with its DUID.
type ToldOf = BTreeMap<(String, IpAddr), Vec<(LeaseId, Vec<u8>)>>;
/// What became of the leases of each DUID.
type Changes = BTreeMap<Vec<u8>, BTreeMap<LeaseId, LeaseChange>>;

impl Env<'_> {
    /// Notes the evidence of the leases of `address`, that of (`site`, `ip`), unless that
    /// was done before. To be called before the application changes any.
    pub(super) fn note_leases(&self, address: &Address, site: &str, ip: IpAddr) -> Result<()> {
        if address.leased.get().is_some() {
            return Ok(());
        }
        let has_none = address
            .facts
            .get()
            .is_some_and(|facts| !facts.has_replies());
        let before = if has_none {
            Vec::new()
        } else {
            let mut stored = self.stored_evidence(site, ip)?;
            address.facts.get_or_init(|| stored.facts);
            if stored.facts.has_replies() {
                stored.replayed.sort_unstable_by_key(|(order, ..)| *order);
                address.leases.get_or_init(|| lease_spans(&stored.replayed));
                lease_evidence(&stored.replayed)
            } else {
                Vec::new()
            }
        };
        address.leased.get_or_init(|| before);
        Ok(())
    }

    /// Notes that the observation applied now recorded, or decided, the evidence with
    /// the order key `order` at `address`.
    pub(super) fn note_recorded(&self, address: &mut Address, order: OrderKey) {
        let number = self.applied.get();
        // Choosing again applies none.
        if number > 0 {
            address.recorded.insert(order, number);
        }
    }

    /// Writes what the leases that the application changed at `leased` show now, and
    /// those that a MAC it excluded told something of.
    pub(super) fn record_sightings(&self, leased: &[LeasedAddress]) -> Result<()> {
        let mut known = Known::default();
        let mut changes = Changes::new();
        for address in leased {
            self.changed_leases(address, &mut known, &mut changes)?;
        }
        self.leases_of_excluded(&mut known, &mut changes)?;
        for (duid, leases) in changes {
            let mut last = |site: &str, mac| self.last_exclusion(&mut known, site, mac);
            let of = (self.customer, duid.as_slice());
            self.dai
                .change_sightings(self.txn, of, leases, &mut last, self.now)?;
        }
        Ok(())
    }

    /// Returns the evidence of the leases of (`site`, `ip`) as it is now.
    fn lease_evidence_now(&self, site: &str, ip: IpAddr) -> Result<Vec<StoredEvidence>> {
        Ok(lease_evidence(&self.evidence_in_order(site, ip)?))
    }

    /// Adds to `changes` what became of the leases of `address`.
    fn changed_leases(
        &self,
        address: &LeasedAddress,
        known: &mut Known,
        changes: &mut Changes,
    ) -> Result<()> {
        let evidence = self.lease_evidence_now(&address.site, address.ip)?;
        let (old, new) = (leases_of(&address.before), leases_of(&evidence));
        let chosen_again = chosen_again(&address.before, &evidence);
        let id = |lease: &Lease<'_>| LeaseId {
            site: address.site.clone(),
            ip: address.ip,
            iaid: lease.client.1,
            start: lease.start,
        };
        for gone in &old {
            if !new.iter().any(|lease| is_same_lease(lease, gone)) {
                let of_duid = changes.entry(gone.client.0.to_vec()).or_default();
                of_duid.insert(id(gone), LeaseChange::default());
            }
        }
        for (nth, lease) in new.iter().enumerate() {
            let next = new.get(nth.saturating_add(1));
            let before = old.iter().find(|other| is_same_lease(other, lease));
            let mut stays = None;
            if let Some(before) = before {
                let replies = || lease.replies.iter().map(reply_mark);
                let seen = || seen_during(&evidence, lease).map(o37_mark);
                let seen_before = || seen_during(&address.before, lease).map(o37_mark);
                let is_cut = next.is_some_and(|next| next.start < before.end);
                let adds_only = is_part_of(before.replies.iter().map(reply_mark), replies())
                    && is_part_of(seen_before(), seen());
                if adds_only && !is_cut {
                    stays = Some(Kept {
                        chosen_again: chosen_again.clone(),
                        ..kept(lease, next)?
                    });
                }
                let is_next_new =
                    next.is_some_and(|next| !old.iter().any(|other| is_same_lease(other, next)));
                if stays.as_ref().is_some_and(|kept| !kept.is_chosen_again())
                    && !is_next_new
                    && lease.end <= before.end
                    && before.replies.len() == lease.replies.len()
                    && seen_before().count() == seen().count()
                    && !self.rests_on_excluded(&address.site, &evidence, lease)
                {
                    continue;
                }
            }
            let change = LeaseChange {
                kept: stays,
                ..self.sightings_in(&address.site, lease, (&evidence, &address.recorded), known)?
            };
            let of_duid = changes.entry(lease.client.0.to_vec()).or_default();
            of_duid.insert(id(lease), change);
        }
        Ok(())
    }

    /// Returns whether an O37 of a MAC that the application had excluded at `site` decided
    /// a Reply of `lease`, one of those `evidence` has, or was seen during it. No row need
    /// tell of that MAC, as a switch takes back what it showed.
    fn rests_on_excluded(
        &self,
        site: &str,
        evidence: &[StoredEvidence],
        lease: &Lease<'_>,
    ) -> bool {
        let excluded = self.excluded.borrow();
        if excluded.is_empty() {
            return false;
        }
        let decided = lease
            .replies
            .iter()
            .filter_map(|reply| reply.row.ndp_step());
        let seen = seen_during(evidence, lease).filter_map(|(.., row)| sighted(row));
        decided
            .map(|step| step.mac)
            .chain(seen.map(|pair| pair.mac_bytes()))
            .any(|mac| excluded.contains(&(site.to_owned(), mac)))
    }

    /// Adds to `changes` the leases that an O37 of a MAC told something of which the
    /// application had excluded at their site, unless they are among them.
    fn leases_of_excluded(&self, known: &mut Known, changes: &mut Changes) -> Result<()> {
        let mut told = ToldOf::new();
        for (site, mac) in self.excluded.borrow().iter() {
            let leases = self
                .dai
                .leases_shown_by(self.txn, self.customer, site, *mac)?;
            for (id, duid) in leases {
                let is_known = changes.get(&duid).is_some_and(|of| of.contains_key(&id));
                if !is_known {
                    let at = told.entry((id.site.clone(), id.ip)).or_default();
                    at.push((id, duid));
                }
            }
        }
        for ((site, ip), of_address) in told {
            // Evidence applied there meanwhile conflicts.
            self.dai.lock_ip_state(self.txn, self.customer, &site, ip)?;
            let evidence = self.lease_evidence_now(&site, ip)?;
            let leases = leases_of(&evidence);
            for (mut id, duid) in of_address {
                // Without its first Reply, whose evidence is gone, it starts later.
                let nth = leases.iter().position(|lease| {
                    lease.client == (duid.as_slice(), id.iaid) && id.start <= lease.start
                });
                let found = nth
                    .and_then(|nth| Some((nth, leases.get(nth)?)))
                    .filter(|(_, lease)| lease.start == id.start || is_first(&evidence, lease));
                let change = if let Some((nth, lease)) = found {
                    id.start = lease.start;
                    let next = leases.get(nth.saturating_add(1));
                    let recorded = BTreeMap::new();
                    LeaseChange {
                        kept: Some(kept(lease, next)?),
                        ..self.sightings_in(&site, lease, (&evidence, &recorded), known)?
                    }
                } else {
                    // Its evidence is gone.
                    LeaseChange {
                        kept: Some(Kept {
                            from: i64::MIN,
                            until: i64::MAX,
                            replies: BTreeSet::new(),
                            chosen_again: BTreeSet::new(),
                        }),
                        ..LeaseChange::default()
                    }
                };
                changes.entry(duid).or_default().entry(id).or_insert(change);
            }
        }
        Ok(())
    }

    /// Returns what `lease`, one at `site` of those `evidence` has, shows, given the
    /// evidence this application recorded.
    fn sightings_in(
        &self,
        site: &str,
        lease: &Lease<'_>,
        (evidence, recorded): (&[StoredEvidence], &BTreeMap<OrderKey, u64>),
        known: &mut Known,
    ) -> Result<LeaseChange> {
        let mut change = LeaseChange {
            is_first: is_first(evidence, lease),
            ..LeaseChange::default()
        };
        if lease.client.0.is_empty() {
            return Ok(change);
        }
        let mut shown = Shown::default();
        let mut held = None;
        let mut replies = lease.replies.iter().enumerate().peekable();
        for o37 in seen_during(evidence, lease).map(Some).chain([None]) {
            // One first seen before the lease was seen in it after its first Reply.
            while let Some((_, reply)) = replies.next_if(|(nth, reply)| {
                *nth == 0 || o37.is_none_or(|(order, ..)| reply.order < *order)
            }) {
                let recorded = recorded.get(&reply.order);
                if let Some(next) = self.show_reply(site, reply, recorded, (&mut shown, known))? {
                    held = Some(next);
                }
            }
            if let (Some(o37), Some(held)) = (o37, &mut held) {
                let is_in = lease.contains(o37.0.time);
                let recorded = recorded.get(&o37.0);
                self.show_o37(site, (o37, is_in, recorded), held, (&mut shown, known))?;
            }
        }
        change.recorded = shown.latest();
        change.rows = shown.rows;
        Ok(change)
    }

    /// Adds to `shown` what `reply`, one at `site`, shows, and returns what it makes of
    /// its lease, or `None` if that is as before, because it is empty.
    fn show_reply(
        &self,
        site: &str,
        reply: &LeaseReply<'_>,
        recorded: Option<&u64>,
        (shown, known): (&mut Shown, &mut Known),
    ) -> Result<Option<Held>> {
        let Some(decision) = reply.row.decision() else {
            return Ok(None);
        };
        let (id, reason, shared) = match decision {
            Decision::Mac(choice) => (
                decision_mac(decision, reply.row).map(|mac| identifier_of(choice, &mac)),
                Reason::Client,
                choice.is_some_and(MacChoice::is_shared),
            ),
            Decision::Endpoint(endpoint) => {
                (Some(Identifier::endpoint(endpoint)), Reason::Client, false)
            }
            Decision::Ndp(step) => (
                Some(identifier_of(Some(step.choice), &mac_text(step.mac))),
                Reason::Shown,
                step.choice.is_shared(),
            ),
        };
        let device = match id {
            Some(id) => self.owner(known, id, reply.order.time)?,
            None => None,
        };
        let (mac, held) = match decision {
            Decision::Mac(_) => (
                crate::tables::dai::duid_link::Reply::of(&reply.row.body).and_then(|it| it.mac),
                Held::Client(device, shared),
            ),
            Decision::Endpoint(_) => (None, Held::Client(device, shared)),
            Decision::Ndp(step) => (Some(step.mac), Held::Shown(step)),
        };
        let counts = match decision {
            Decision::Ndp(step) => !self.is_excluded_since(known, site, step.mac, step.seen)?,
            _ => true,
        };
        if let Some(device) = device.filter(|_| counts) {
            let sighting = Sighting {
                device,
                reason,
                mac,
                shared,
            };
            shown.add(sighting, reply.row.slot_start, recorded);
        }
        Ok(Some(held))
    }

    /// Adds to `shown` what a `Claimed` O37 at `site` shows that was seen during a lease
    /// of which `held` tells, which it changes if it switches the lease. `is_in` tells
    /// whether it was first seen during it.
    fn show_o37(
        &self,
        site: &str,
        ((order, _, row), is_in, recorded): (&StoredEvidence, bool, Option<&u64>),
        held: &mut Held,
        (shown, known): (&mut Shown, &mut Known),
    ) -> Result<()> {
        let Some(pair) = sighted(row) else {
            return Ok(());
        };
        let (reason, shared) = match held {
            Held::Client(Some(holder), shared) => {
                (Reason::Disagreement { holder: *holder }, *shared)
            }
            Held::Client(None, _) => return Ok(()),
            Held::Shown(step) => {
                // Once the MAC was excluded, what it switched is not the lease.
                let switches = is_in
                    && has_switched(row)
                    && self
                        .holds_until(site, step)?
                        .is_none_or(|end| order.time < end);
                if !switches {
                    return Ok(());
                }
                *held = Held::Shown(step_of(row, pair.mac_bytes()));
                shown.take_back();
                (Reason::Shown, false)
            }
        };
        let id = identifier_of(row.choice, &pair.mac());
        let Some(device) = self.owner(known, id, order.time)? else {
            return Ok(());
        };
        if reason == (Reason::Disagreement { holder: device })
            || self.is_excluded_since(known, site, pair.mac_bytes(), row.first_seen)?
        {
            return Ok(());
        }
        let sighting = Sighting {
            device,
            reason,
            mac: Some(pair.mac_bytes()),
            shared: shared || row.choice.is_some_and(MacChoice::is_shared),
        };
        shown.add(sighting, row.slot_start, recorded);
        Ok(())
    }

    /// Returns the device that held `id` at `time`, if one did.
    fn owner(&self, known: &mut Known, id: Identifier, time: i64) -> Result<Option<Uuid>> {
        let row = match known.identifiers.entry(id) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let row = self
                    .dai
                    .identifier_in(self.txn, self.customer, entry.key())?;
                entry.insert(row)
            }
        };
        Ok(row.as_ref().and_then(|row| row.owner_at(time)))
    }

    /// Returns whether `mac` was excluded at `site` at `seen` or later.
    fn is_excluded_since(
        &self,
        known: &mut Known,
        site: &str,
        mac: [u8; 6],
        seen: i64,
    ) -> Result<bool> {
        let last = self.last_exclusion(known, site, mac)?;
        Ok(last.is_some_and(|last| seen <= last))
    }

    /// Returns when `mac` was last excluded at `site`, if it was.
    fn last_exclusion(&self, known: &mut Known, site: &str, mac: [u8; 6]) -> Result<Option<i64>> {
        Ok(match known.exclusions.entry((site.to_owned(), mac)) {
            Entry::Occupied(entry) => *entry.get(),
            Entry::Vacant(entry) => {
                let at = (self.customer, site, mac_text(mac));
                let last = self.dai.last_ndp_exclusion(self.txn, (at.0, at.1, &at.2))?;
                *entry.insert(last)
            }
        })
    }
}

/// Returns the identifier whose holder evidence with `mac` and the result `choice` is of.
fn identifier_of(choice: Option<MacChoice>, mac: &str) -> Identifier {
    match choice {
        Some(MacChoice::Endpoint(endpoint)) => Identifier::endpoint(endpoint),
        Some(MacChoice::NotShared | MacChoice::Undecided) | None => Identifier::mac(mac),
    }
}

/// Returns what was recorded of `lease` after its end that stays, given the lease after
/// it.
fn kept(lease: &Lease<'_>, next: Option<&Lease<'_>>) -> Result<Kept> {
    let from = slot_floor(lease.end)?;
    Ok(Kept {
        from,
        until: next.map_or(Ok(i64::MAX), |next| slot_floor(next.start))?,
        replies: lease
            .replies
            .iter()
            .rev()
            .map(|reply| reply.row.slot_start)
            .take_while(|slot| from <= *slot)
            .collect(),
        chosen_again: BTreeSet::new(),
    })
}

#[cfg(test)]
impl crate::tables::dai::Dai<'_> {
    /// Writes the rows of every lease of (`customer`, `site`, `ip`) again at `now`, as if
    /// all of the evidence there had just been applied.
    pub(in crate::tables::dai) fn derive_sightings(
        &self,
        customer: u32,
        (site, ip): (&str, IpAddr),
        now: i64,
    ) -> Result<()> {
        self.write(|txn| {
            Env::for_replay(self, txn, customer, now)?.record_sightings(&[LeasedAddress {
                site: site.to_owned(),
                ip,
                before: Vec::new(),
                recorded: BTreeMap::new(),
            }])
        })
    }
}
