//! Whose evidence that carries a MAC is, as an application and a recomputation
//! use it, and choosing again for the evidence of the last hour.
//!
//! See `mac_choice` for the results and what decides them. An application stores
//! the result with the evidence ([`Env::choose`]), and whatever uses the evidence
//! asks for its [`Claim`]. The processing of endpoints chooses again
//! ([`Dai::choose_again`]) once it learns something of an endpoint that could
//! have changed a result: a report and an interface table can arrive after the
//! evidence of the same time was applied.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use anyhow::{Context, Result};
use review_protocol::types::{DaiObservationBody, DaiObservationKind};
use rocksdb::{Direction, IteratorMode};
use uuid::Uuid;

use super::{Addresses, Claim, DeviceEdits, Env, arp::Pair, lease::LeaseWindow};
use crate::tables::dai::{
    Dai, DaiEndpointReportTimes, DaiRead, FIVE_MINUTES, Txn,
    binding::ClaimId,
    cursor::slot_floor,
    device::{
        EvidenceRow, Identifier, address_key, decode_evidence_key, evidence_key,
        evidence_key_prefix,
    },
    host::within,
    lease::{Decision, NdpStep},
    mac_choice::{MacChoice, Subject},
    observation::IdHash,
    radius::{RadiusSession, session_prefix},
};

/// How long before "now" the evidence is at most that is chosen again for: 1 hour.
const CHOOSE_AGAIN_AGE: i64 = 12 * FIVE_MINUTES;

/// What was known of an endpoint when its processing last looked whether to choose
/// again.
#[derive(Clone, Default, Eq, PartialEq)]
pub(in crate::tables::dai) struct ChoiceSeen {
    device: Option<Uuid>,
    /// The MACs it ever reported.
    macs: BTreeSet<String>,
    /// The address and the first time of each period of the hour before.
    periods: BTreeSet<(IpAddr, i64)>,
}

impl std::fmt::Debug for ChoiceSeen {
    /// Shows how many MACs there are and none of them, as no log may hold one.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChoiceSeen")
            .field("device", &self.device)
            .field("macs", &self.macs.len())
            .field("periods", &self.periods)
            .finish()
    }
}

/// Returns whether evidence of `kind` that can have a result has its time in its
/// body, which can be after its last seen time.
fn has_time_in_body(kind: DaiObservationKind) -> bool {
    matches!(
        kind,
        DaiObservationKind::DhcpLease
            | DaiObservationKind::RadiusSession
            | DaiObservationKind::Dhcpv6Lease
    )
}

/// The addresses to choose again at, each with the MACs whose evidence is looked at.
type Targets = BTreeMap<IpAddr, BTreeSet<String>>;

impl Env<'_> {
    /// Returns the result of an observation of `body` first seen at `first_seen`,
    /// which is applied for the first time, or `None` if it has none.
    pub(super) fn choose(
        &self,
        body: &DaiObservationBody,
        first_seen: i64,
    ) -> Result<Option<MacChoice>> {
        Subject::of(body, first_seen)
            .map(|subject| self.dai.choose_endpoint(self.txn, self.customer, &subject))
            .transpose()
    }

    /// Returns whom the evidence that carries `mac` with the result `choice` at
    /// `time` binds its address to, or `None` if that is no device.
    pub(super) fn claim<'m>(
        &self,
        choice: Option<MacChoice>,
        mac: &'m str,
        time: i64,
    ) -> Result<Option<Claim<'m>>> {
        self.claim_of(choice, mac, time, || self.mac_owner(mac, time))
    }

    /// Does as [`claim`](Self::claim), given the device `holder` returns as the
    /// holder of the MAC then.
    pub(super) fn claim_of<'m>(
        &self,
        choice: Option<MacChoice>,
        mac: &'m str,
        time: i64,
        holder: impl FnOnce() -> Result<Option<Uuid>>,
    ) -> Result<Option<Claim<'m>>> {
        let endpoint = match choice {
            Some(MacChoice::Endpoint(endpoint)) => Some(endpoint),
            _ => None,
        };
        let device = match endpoint {
            Some(endpoint) => self.owner_of(&Identifier::endpoint(endpoint), time)?,
            None => holder()?,
        };
        Ok(device.map(|device| Claim {
            device,
            id: ClaimId::Mac(mac),
            endpoint,
            shared_mac: choice == Some(MacChoice::Undecided),
            by_ndp: false,
        }))
    }

    /// Returns the device holding `mac` at `time`, if any.
    pub(super) fn mac_owner(&self, mac: &str, time: i64) -> Result<Option<Uuid>> {
        self.owner_of(&Identifier::mac(mac), time)
    }

    /// Returns the device holding `id` at `time`, if any, writing back, unchanged,
    /// the identifier row of an earlier owner it returns: retention keeps one only
    /// while it has a binding that goes by the identifier, so that its removal
    /// conflicts with evidence binding it.
    pub(super) fn owner_of(&self, id: &Identifier, time: i64) -> Result<Option<Uuid>> {
        let Some(row) = self.dai.identifier_in(self.txn, self.customer, id)? else {
            return Ok(None);
        };
        let owner = row.owner_at(time);
        if owner.is_some() && owner != row.device {
            self.dai.put_identifier(self.txn, self.customer, id, &row)?;
        }
        Ok(owner)
    }

    // ---- Choosing again ----

    /// Chooses again for the evidence of the last hour at `targets`, at every site
    /// of the customer, and has the bindings of each address where a result changed
    /// derived again from that evidence on. Returns whether one did.
    fn choose_again(&self, targets: &Targets) -> Result<bool> {
        let mut changed: BTreeMap<(String, IpAddr), i64> = BTreeMap::new();
        let mut addresses = Addresses::default();
        for site in self.dai.sites_in(self.txn, self.customer)? {
            for (&ip, macs) in targets {
                for (hash, last_seen, row) in self.results_to_change(&site.token, ip, macs)? {
                    let addresses = if matches!(row.body, DaiObservationBody::RadiusSession { .. })
                    {
                        self.change_session_result(&site.token, &hash, &row)?
                    } else {
                        let key = evidence_key(
                            self.customer,
                            &site.token,
                            ip,
                            last_seen,
                            crate::tables::dai::observation::body_kind(&row.body),
                            &hash,
                        );
                        let address = self.address(&mut addresses, &site.token, ip)?;
                        self.note_leases(address, &site.token, ip)?;
                        Dai::put_row(self.txn, &self.dai.evidence, &key, &row)?;
                        address.wrote(&row);
                        vec![ip]
                    };
                    for ip in addresses {
                        changed
                            .entry((site.token.clone(), ip))
                            .and_modify(|from| *from = row.time().min(*from))
                            .or_insert(row.time());
                    }
                }
            }
        }
        if changed.is_empty() {
            return Ok(false);
        }
        for ((site, ip), from) in changed {
            let address = self.address(&mut addresses, &site, ip)?;
            address.written = true;
            address.chosen_from = Some(from);
            // From the binding before: the evidence may have closed it and must not
            // any more, or have switched it.
            let window = LeaseWindow::chosen_from(from);
            let before = from.saturating_sub(1);
            let switches = self.recompute_window(address, &site, ip, before, Some(window), None)?;
            // When a device was last seen stays, as all that is not a binding.
            let mut unwritten = DeviceEdits::default();
            self.follow_switches(address, &mut unwritten, (&site, ip), window, switches)?;
        }
        self.flush(addresses)?;
        Ok(true)
    }

    /// Returns the evidence of the last hour at (`site`, `ip`) that carries one of
    /// `macs` and whose result is another one now, with its identifier hash, its
    /// last seen time and its row with that.
    ///
    /// An O27 is stored at every address of its session, so one framed for another
    /// address than `ip` can be among them: it is chosen for by its own address. An
    /// O31 whose DUID was linked to an endpoint goes by that, and is left out. One whose
    /// device an O37 decided goes by the result of that O37, whatever MAC its DUID
    /// holds, and is among them if that is another one now.
    ///
    /// The rows are keyed by their last seen time. That of an O1, an O27 or an O31
    /// can be before the time in its body, but is in the same slot, so those last
    /// seen from the start of the slot on that holds the start of the hour are read.
    /// No other row last seen before the hour is.
    fn results_to_change(
        &self,
        site: &str,
        ip: IpAddr,
        macs: &BTreeSet<String>,
    ) -> Result<Vec<(IdHash, i64, EvidenceRow)>> {
        let since = self.now.saturating_sub(CHOOSE_AGAIN_AGE);
        // Before the scan, so that evidence applied meanwhile conflicts.
        self.dai.lock_ip_state(self.txn, self.customer, site, ip)?;
        let mut recent = Vec::new();
        for entry in self.txn.iter_rows(
            &self.dai.evidence,
            within(&address_key(self.customer, site, ip)),
            IteratorMode::From(
                &evidence_key_prefix(self.customer, site, ip, slot_floor(since)?),
                Direction::Forward,
            ),
        ) {
            let (key, value) = entry.context("cannot read DAI evidence")?;
            let decoded = decode_evidence_key(&key)?;
            if decoded.last_seen < since && !has_time_in_body(decoded.kind) {
                continue;
            }
            let row: EvidenceRow = crate::tables::deserialize(&value)?;
            recent.push((decoded.hash, decoded.last_seen, row));
        }
        // The O37s, each with its identifier hash, slot, first seen time and MAC.
        let o37s: Vec<(IdHash, i64, i64, [u8; 6])> = recent
            .iter()
            .filter(|(.., row)| row.exclusion_end.is_none())
            .filter_map(|(hash, _, row)| {
                let pair = Pair::of(&row.body).filter(Pair::is_o37)?;
                Some((*hash, row.slot_start, row.first_seen, pair.mac_bytes()))
            })
            .collect();
        let mut found = Vec::new();
        let mut shown = Vec::new();
        for (hash, last_seen, row) in recent {
            if row.exclusion_end.is_some() || row.duid_endpoint.is_some() {
                continue;
            }
            if row.ndp_step().is_some() {
                shown.push((hash, last_seen, row));
                continue;
            }
            let Some(subject) = Subject::of(&row.body, row.first_seen) else {
                continue;
            };
            if subject.time < since || !macs.contains(&subject.mac) {
                continue;
            }
            let choice = self
                .dai
                .choose_endpoint(self.txn, self.customer, &subject)?;
            if row.choice != Some(choice) {
                let row = EvidenceRow {
                    choice: Some(choice),
                    ..row
                };
                found.push((hash, last_seen, row));
            }
        }
        for (hash, last_seen, mut row) in shown {
            let Some(step) = row.ndp_step().copied() else {
                continue;
            };
            // Of several O37s of the MAC in the slot, the one that decided.
            let mut of_slot = o37s
                .iter()
                .filter(|(_, slot, _, mac)| *slot == step.slot_start && *mac == step.mac);
            let decided = of_slot
                .clone()
                .find(|(_, _, first_seen, _)| *first_seen == step.seen)
                .or_else(|| of_slot.next());
            let changed = decided.and_then(|(hash, slot, ..)| {
                let mut changed = found.iter();
                changed.find(|(other, _, row)| other == hash && row.slot_start == *slot)
            });
            if row.time() >= since
                && let Some(choice) = changed.and_then(|(.., other)| other.choice)
            {
                row.decide(Some(Decision::Ndp(NdpStep { choice, ..step })));
                found.push((hash, last_seen, row));
            }
        }
        Ok(found)
    }

    /// Stores the result of `row`, the O27 at `site` with the identifier hash
    /// `hash`, in every copy of the record, and returns the addresses of its
    /// session, each of which has one.
    fn change_session_result(
        &self,
        site: &str,
        hash: &IdHash,
        row: &EvidenceRow,
    ) -> Result<Vec<IpAddr>> {
        let prefix = session_prefix(self.customer, site, &row.body)
            .context("an O27 has no RADIUS session")?;
        for (key, _) in Dai::scan(&self.dai.radius_sessions, self.txn, &prefix)? {
            let Some(mut session) =
                Dai::get_row::<RadiusSession>(self.txn, &self.dai.radius_sessions, &key)?
            else {
                continue;
            };
            let Some(record) = session
                .records
                .iter_mut()
                .chain(session.closing.iter_mut())
                .find(|record| record.is_of(hash, row.slot_start))
            else {
                continue;
            };
            record.evidence.choice = row.choice;
            let record = record.clone();
            Dai::put_row(self.txn, &self.dai.radius_sessions, &key, &session)?;
            for ip in &session.ips {
                self.dai.lock_ip_state(self.txn, self.customer, site, *ip)?;
                let key = evidence_key(
                    self.customer,
                    site,
                    *ip,
                    record.last_seen,
                    DaiObservationKind::RadiusSession,
                    hash,
                );
                Dai::put_row(self.txn, &self.dai.evidence, &key, &record.evidence)?;
            }
            return Ok(session.ips);
        }
        // The state of a session is kept as long as its latest record.
        Ok(Vec::new())
    }
}

impl Dai<'_> {
    /// Chooses again, within `txn` at `now`, for the evidence of the last hour that
    /// what is new of `endpoints` can decide otherwise. Those are the endpoints that
    /// reported, each with the device it was on when this processing began; `followed`
    /// are those whose tables or device changed since `times` had them. Returns
    /// what is to be recorded in `times` once `txn` is committed, and whether a
    /// result changed.
    ///
    /// New is, since `times` last had the endpoint:
    ///
    /// - a MAC it reports for the first time, or every one if its device is another
    ///   than then, be it its first or not, if that is shared now;
    /// - a period of an address that started, if any MAC of it is shared.
    ///
    /// Without a record, a MAC or a period first seen in the last hour is new. The
    /// evidence looked at is that at every address the endpoint reported in the
    /// last hour that carries a MAC of it: what is new of it decides no other.
    pub(in crate::tables::dai) fn choose_again(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        endpoints: &BTreeMap<Uuid, Option<Uuid>>,
        followed: &BTreeSet<Uuid>,
        times: &DaiEndpointReportTimes,
        now: i64,
    ) -> Result<(Vec<(Uuid, ChoiceSeen)>, bool)> {
        let since = now.saturating_sub(CHOOSE_AGAIN_AGE);
        let mut seen = Vec::with_capacity(endpoints.len());
        let mut news = Vec::new();
        for (&endpoint, &device_before) in endpoints {
            let known = times.choice_seen(customer, endpoint);
            let device = self.endpoint_device_in(txn, customer, endpoint)?;
            let periods: BTreeSet<(IpAddr, i64)> = self
                .address_periods_in(txn, customer, endpoint)?
                .into_iter()
                .filter(|period| period.last_seen >= since)
                .map(|period| (period.ip, period.first_seen))
                .collect();
            let changed_device =
                device.is_some() && device != known.map_or(device_before, |known| known.device);
            let has_new_period = periods.iter().any(|period| match known {
                Some(known) => !known.periods.contains(period),
                None => period.1 >= since,
            });
            let seen_now = ChoiceSeen {
                device,
                macs: known.map_or_else(BTreeSet::new, |known| known.macs.clone()),
                periods,
            };
            // Its MACs are as before if nothing says otherwise.
            if known.is_none() || followed.contains(&endpoint) || changed_device || has_new_period {
                news.push((endpoint, changed_device || has_new_period, seen_now));
            } else {
                seen.push((endpoint, seen_now));
            }
        }
        if news.is_empty() {
            return Ok((seen, false));
        }

        let ids = news.iter().map(|(endpoint, ..)| *endpoint).collect();
        let mut macs = self.macs_of_endpoints(txn, customer, &ids)?;
        let mut targets = Targets::new();
        for (endpoint, any_mac, mut seen_now) in news {
            let macs = macs.remove(&endpoint).unwrap_or_default();
            seen_now.macs = macs.iter().map(|(mac, _)| mac.clone()).collect();
            let known = times.choice_seen(customer, endpoint);
            let decides = |(mac, first): (&String, i64)| -> Result<bool> {
                let is_new = any_mac
                    || match known {
                        Some(known) => !known.macs.contains(mac),
                        None => first >= since,
                    };
                // What an endpoint has at any time of the hour, it has at its start.
                Ok(is_new
                    && (self.is_mac_shared(txn, customer, mac, since)?
                        || self.is_mac_shared(txn, customer, mac, now)?))
            };
            let mut chooses = false;
            for (mac, row) in &macs {
                chooses = chooses || decides((mac, row.first))?;
            }
            if chooses {
                for (ip, _) in &seen_now.periods {
                    let of_ip = targets.entry(*ip).or_default();
                    of_ip.extend(seen_now.macs.iter().cloned());
                }
            }
            seen.push((endpoint, seen_now));
        }
        let changed = !targets.is_empty()
            && Env::for_replay(self, txn, customer, now)?.choose_again(&targets)?;
        Ok((seen, changed))
    }
}
