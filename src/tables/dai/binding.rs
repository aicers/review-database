//! The bindings of one (customer, site, IP) in memory, and the rules that
//! start, extend and close them.
//!
//! A binding is *open* at a time `t` when it started at or before `t`, has
//! no end at or before `t` other than one retention estimated, and `t` is
//! before its last strong evidence time plus its inactivity time. An
//! estimated end retention wrote is never by itself a reason for a binding
//! not to be open, and past its last strong evidence time plus its
//! inactivity time a binding counts as ended at that instant whether
//! retention wrote the end or not; so every rule here reads
//! [`BindingRow::effective_end`] and none reads an estimated end. The close
//! of an O20 or O37 exclusion is the one estimated end that ends a binding. A
//! binding is *in effect* over `[start, effective_end)`.
//!
//! A binding's evidence kind is that of the strongest evidence holding it:
//! O1 (DHCP), O27 (RADIUS) and O31 (`DHCPv6`) bindings are *strong*, and an
//! O20 (ARP) or O37 (neighbor discovery) binding is weak, which strong evidence
//! replaces rather than extends. O20 gives `IPv4` addresses and O37 `IPv6` ones,
//! so the two do not meet at an address.
//!
//! An O37 binding is *tentative* ([`BindingRow::tentative`]) as long as its device
//! only checked whether the address is free.
//!
//! A *self-report binding* is started by a report of an endpoint, the statement
//! of the host that it has the address. It says nothing of the network the
//! address is in, so all evidence of the sensors replaces it, that of the same
//! device included, except that an O20 or O37 of another device has to switch
//! it like an O20 or O37 binding, and that of the O37s only a `Claimed`
//! replaces it. A report changes a binding of the sensors only to say that it
//! still holds ([`Bindings::report`]).
//!
//! A binding is *marked* ([`BindingRow::shared_mac`]) if the evidence that
//! started it carried a MAC endpoints of several devices had, none of which could
//! be chosen (see `mac_choice`). Evidence that carries a MAC extends a binding of
//! its device only if both are marked or neither is, and otherwise replaces it,
//! so that such evidence does not make the time before and after it uncertain.
//!
//! An O31 that goes to the device of the endpoint its DUID was linked to (see
//! `duid_link`) does what one with a MAC of that device does. A binding it starts
//! has the endpoint as its evidence identifier and is never marked.
//!
//! An O31 whose device neighbor discovery showed (see `apply::lease`) starts a binding
//! *by neighbor discovery* ([`BindingRow::device_by_ndp`]), with the MAC that showed
//! it as its evidence identifier. It is an O31 binding, which O37s of another device
//! switch all the same, and which ends where its MAC is excluded. Only another such
//! O31 of the same device, MAC and client extends it; any other of the device replaces
//! it, so that the certainty of the time before stays and each lease has its own.

use std::{collections::BTreeMap, net::IpAddr};

use review_protocol::types::DaiObservationKind;
use uuid::Uuid;

use super::cursor::DAY;
use super::device::{BindingRow, Identifier};
use super::host_evidence::{REPORTING_AGE, Reporting};
use super::kind_number;

/// How long after its last report a self-report binding ends: 60 minutes, as
/// long as the endpoint counts as reporting the address.
const REPORT_INACTIVITY: i64 = REPORTING_AGE;
/// The age past which a self-report binding stays when another device reports
/// the address confirmed too: 24 hours.
const SETTLED_AGE: i64 = DAY;
/// The kinds of the bindings of its own device a confirmed report extends.
///
/// An O27 binding is not among them: its session closes it 24 hours after its
/// last record, and a Stop days later would leave those days empty.
const REPORT_EXTENDED_KINDS: [DaiObservationKind; 4] = [
    DaiObservationKind::DhcpLease,
    DaiObservationKind::ArpPair,
    DaiObservationKind::Dhcpv6Lease,
    DaiObservationKind::NeighborDiscovery,
];

/// The binding open at the time of an O20 or O37, as the device of that sees it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ArpTarget {
    /// No binding is open.
    None,
    /// The device's own O20 or O37 binding, starting at this time, is open.
    Own(i64),
    /// A strong binding is open; `same` tells whether it is the device's.
    Strong { same: bool },
    /// The device's own self-report binding, starting at this time, is open.
    OwnReport(i64),
    /// An O20 or O37 binding of the device that is marked as resting on a shared
    /// MAC where the evidence is not or the reverse, starting at this time, is
    /// open: the evidence replaces it.
    OwnReplaced(i64),
    /// Another device's O20, self-report or O37 binding that is not tentative,
    /// starting at this time, is open.
    Other(i64),
    /// Another device's tentative O37 binding, starting at this time, is open.
    Tentative(i64),
    /// An O31 binding by neighbor discovery, starting at `start`, is open; `same`
    /// tells whether it is the device's. An O20 meets it as a strong one.
    Lease { start: i64, same: bool },
}

/// The bindings of one address, keyed by start, and its declared shared
/// intervals. History is retained permanently so every evidence replay sees it.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Bindings(
    pub(crate) BTreeMap<i64, BindingRow>,
    pub(crate) Vec<(i64, Option<i64>)>,
);

/// By what identifier evidence binds its address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ClaimId<'a> {
    /// The MAC it carries.
    Mac(&'a str),
    /// The endpoint its DUID was linked to, whether or not that holds a MAC (see
    /// `duid_link`).
    Endpoint(Uuid),
}

impl ClaimId<'_> {
    fn identifier(self) -> Identifier {
        match self {
            Self::Mac(mac) => Identifier::mac(mac),
            Self::Endpoint(endpoint) => Identifier::endpoint(endpoint),
        }
    }
}

/// Whom evidence that carries a MAC, or an O31 whose DUID was linked to an
/// endpoint, binds its address to, and by what.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Claim<'a> {
    pub(crate) device: Uuid,
    pub(crate) id: ClaimId<'a>,
    /// The endpoint chosen as the one that was using the MAC, if it was shared.
    pub(crate) endpoint: Option<Uuid>,
    /// Whether the MAC was shared and no endpoint could be chosen.
    pub(crate) shared_mac: bool,
    /// Whether it is that of an O31 whose device neighbor discovery showed, by the MAC
    /// `id` holds.
    pub(crate) by_ndp: bool,
}

impl Claim<'_> {
    /// Returns whether `row` is a binding of the device that the evidence extends
    /// if its kind does: both are marked, or neither is.
    pub(crate) fn matches(&self, row: &BindingRow) -> bool {
        row.device == self.device && row.shared_mac == self.shared_mac
    }

    /// Returns the binding the evidence, of `kind`, starts at `time`.
    pub(crate) fn binding(
        &self,
        kind: DaiObservationKind,
        time: i64,
        inactivity: i64,
    ) -> BindingRow {
        BindingRow {
            end: None,
            device: self.device,
            evidence_kind: kind_number(kind),
            evidence_identifier: self.id.identifier(),
            endpoint: self.endpoint,
            shared_mac: self.shared_mac,
            server_id: None,
            last_strong: time,
            inactivity,
            end_estimated: false,
            exclusion_close: false,
            lease_end: None,
            dhcpv6_client: None,
            tentative: false,
            device_by_ndp: self.by_ndp,
        }
    }

    /// Returns whether an O31 of the claim and of the client `client` extends the open
    /// O31 binding `row`: it is one of the device, and both are by neighbor discovery
    /// through one MAC and of one client, or neither is by neighbor discovery.
    fn renews(&self, row: &BindingRow, client: (&[u8], u32)) -> bool {
        self.matches(row)
            && row.device_by_ndp == self.by_ndp
            && (!self.by_ndp
                || row.evidence_identifier == self.id.identifier() && is_of_client(row, client))
    }
}

/// Returns whether the latest O31 Reply of the binding `row` is of the client `client`,
/// a DUID and an IAID.
fn is_of_client(row: &BindingRow, client: (&[u8], u32)) -> bool {
    row.dhcpv6_client
        .as_ref()
        .is_some_and(|(duid, iaid)| (duid.as_slice(), *iaid) == client)
}

/// A binding a rule starts.
pub(crate) struct NewBinding<'a> {
    pub(crate) claim: Claim<'a>,
    pub(crate) server_id: Option<IpAddr>,
    pub(crate) lease_end: Option<i64>,
}

impl Bindings {
    pub(crate) fn suppressed(&self, time: i64) -> bool {
        self.1
            .iter()
            .any(|(start, end)| *start <= time && end.is_none_or(|end| time < end))
    }

    pub(crate) fn enforce_shared(&mut self) {
        for &(declaration, end) in &self.1 {
            self.0.retain(|start, row| {
                if *start >= declaration && end.is_none_or(|end| *start < end) {
                    return false;
                }
                if *start < declaration && row.effective_end() > declaration {
                    row.end = Some(declaration);
                    row.end_estimated = false;
                    row.exclusion_close = false;
                }
                true
            });
        }
    }

    /// Returns the start of the binding open at `time`, if any.
    pub(crate) fn open_at(&self, time: i64) -> Option<i64> {
        self.0
            .range(..=time)
            .rev()
            .find(|(_, row)| time < row.effective_end())
            .map(|(start, _)| *start)
    }

    /// Returns the start of the binding in effect over the whole of
    /// `[first, last]`, if any.
    pub(crate) fn covering(&self, first: i64, last: i64) -> Option<i64> {
        self.0
            .range(..=first)
            .rev()
            .find(|(_, row)| last < row.effective_end())
            .map(|(start, _)| *start)
    }

    pub(crate) fn get(&self, start: i64) -> Option<&BindingRow> {
        self.0.get(&start)
    }

    /// Closes the binding starting at `start` at `time`: a binding closed at
    /// its own start is removed, so no new binding's key collides with it,
    /// and any other gets `time` as its end, replacing an estimated one.
    pub(crate) fn close(&mut self, start: i64, time: i64) {
        if time <= start {
            self.0.remove(&start);
        } else if let Some(row) = self.0.get_mut(&start) {
            row.end = Some(time);
            row.end_estimated = false;
            row.exclusion_close = false;
        }
    }

    /// Closes the binding starting at `start` at `time` as an exclusion of its MAC
    /// does: like [`close`](Self::close), but the end stays marked as
    /// estimated.
    pub(crate) fn close_estimated(&mut self, start: i64, time: i64) {
        if time <= start {
            self.0.remove(&start);
        } else if let Some(row) = self.0.get_mut(&start) {
            row.end = Some(time);
            row.end_estimated = true;
            row.exclusion_close = true;
        }
    }

    /// Moves the last strong evidence time of the binding starting at
    /// `start` to `time` if that is later; extending a binding removes an
    /// estimated end retention wrote, which it writes again once the new one
    /// passes.
    pub(crate) fn extend(&mut self, start: i64, time: i64) {
        self.extend_seen(start, time, time);
    }

    /// Extends a binding for evidence whose application time is `first`
    /// and whose latest sighting is `last`. O20 and O37 use their first seen time
    /// for suppression even when its last sighting crosses a declaration;
    /// the declaration still caps the binding's end.
    pub(crate) fn extend_seen(&mut self, start: i64, first: i64, last: i64) {
        if self.suppressed(first) {
            return;
        }
        if let Some(row) = self.0.get_mut(&start) {
            row.last_strong = row.last_strong.max(last);
            if row.end_estimated && !row.exclusion_close {
                row.end = None;
                row.end_estimated = false;
            }
        }
        // Evidence arriving before a declaration can revive a binding that
        // was inactive when the declaration was written.
        self.enforce_shared();
    }

    /// Returns the binding open at `time` as an O20 or O37 of `claim` sees it.
    pub(crate) fn arp_target(&self, time: i64, claim: &Claim<'_>) -> ArpTarget {
        let Some((start, row)) = self
            .open_at(time)
            .and_then(|start| self.0.get(&start).map(|row| (start, row)))
        else {
            return ArpTarget::None;
        };
        let same = row.device == claim.device;
        if row.device_by_ndp {
            return ArpTarget::Lease { start, same };
        }
        let report = is_self_report(row);
        match (report || is_weak(row), same) {
            (true, true) if report => ArpTarget::OwnReport(start),
            (true, true) if claim.matches(row) => ArpTarget::Own(start),
            (true, true) => ArpTarget::OwnReplaced(start),
            (true, false) if row.tentative => ArpTarget::Tentative(start),
            (true, false) => ArpTarget::Other(start),
            (false, _) => ArpTarget::Strong { same },
        }
    }

    /// Returns whether the last binding before `time`, at which none is open, was
    /// an O37 binding of `device` that ended by inactivity. Bindings that ended
    /// while tentative do not count as the last one: their device may never have
    /// had the address.
    pub(crate) fn has_lapsed_ndp(&self, time: i64, device: Uuid) -> bool {
        self.last_not_tentative(time).is_some_and(|row| {
            row.device == device
                && row.evidence_kind == kind_number(DaiObservationKind::NeighborDiscovery)
                && row.effective_end() == row.last_strong.saturating_add(row.inactivity)
        })
    }

    /// Returns the last binding starting at or before `time` that is not tentative.
    pub(crate) fn last_not_tentative(&self, time: i64) -> Option<&BindingRow> {
        let mut before = self.0.range(..=time).rev().map(|(_, row)| row);
        before.find(|row| !row.tentative)
    }

    /// Returns the start of the first binding that is not tentative.
    pub(crate) fn first_not_tentative(&self) -> Option<i64> {
        let mut bindings = self.0.iter();
        bindings
            .find(|(_, row)| !row.tentative)
            .map(|(start, _)| *start)
    }

    /// Returns the start of the binding before the one that starts at `start`, if
    /// something at that very time closed it.
    pub(crate) fn displaced_at(&self, start: i64) -> Option<i64> {
        self.0
            .range(..start)
            .next_back()
            .filter(|(_, row)| row.end == Some(start) && !row.end_estimated)
            .map(|(start, _)| *start)
    }

    /// Applies the report of `endpoint`, on `device`, at `time`, given whether
    /// it is confirmed and the devices that report the address then, `device`
    /// among them.
    ///
    /// - With nothing open it opens a self-report binding, if no other device
    ///   reports the address or only this one does so confirmed.
    /// - A self-report binding of the device is extended.
    /// - One of another device is closed, and one opened by the rule above,
    ///   unless that device still reports the address and is the only one of the
    ///   two to do so confirmed, or both do and the binding is more than 24
    ///   hours old. So while two devices report the address, and neither or both
    ///   confirmed, it is no one's.
    /// - An O1, O20, O31 or O37 binding of the device is extended by a confirmed
    ///   report, up to the end of its lease. Any other binding of a sensor stays
    ///   as it is.
    pub(crate) fn report(
        &mut self,
        time: i64,
        (device, endpoint): (Uuid, Uuid),
        confirmed: bool,
        reporting: &Reporting,
    ) {
        if self.suppressed(time) {
            return;
        }
        let is_confirmed = |device: &Uuid| reporting.get(device).copied().unwrap_or_default();
        if let Some(start) = self.open_at(time) {
            let Some(row) = self.0.get(&start) else {
                return;
            };
            if row.device == device || !is_self_report(row) {
                self.extend_by_report(time, device, confirmed);
                return;
            }
            let settled = time.saturating_sub(start) > SETTLED_AGE;
            if is_confirmed(&row.device) && (!is_confirmed(&device) || settled) {
                return;
            }
            self.close(start, time);
        }
        let mut others = reporting.keys().filter(|other| **other != device);
        let alone = others.clone().next().is_none();
        if alone || is_confirmed(&device) && !others.any(is_confirmed) {
            self.0.insert(
                time,
                BindingRow {
                    end: None,
                    device,
                    evidence_kind: kind_number(DaiObservationKind::EndpointReport),
                    evidence_identifier: Identifier::endpoint(endpoint),
                    endpoint: None,
                    shared_mac: false,
                    server_id: None,
                    last_strong: time,
                    inactivity: REPORT_INACTIVITY,
                    end_estimated: false,
                    exclusion_close: false,
                    lease_end: None,
                    dhcpv6_client: None,
                    tentative: false,
                    device_by_ndp: false,
                },
            );
            self.enforce_shared();
        }
    }

    /// Extends the binding of `device` open at `time` to its report then, if a
    /// report extends it, opening and closing nothing.
    ///
    /// Bindings of an address never overlap: one extended ends at the latest
    /// where the next one starts.
    pub(crate) fn extend_by_report(&mut self, time: i64, device: Uuid, confirmed: bool) {
        let Some(start) = self.open_at(time) else {
            return;
        };
        let Some(row) = self.0.get(&start).filter(|row| row.device == device) else {
            return;
        };
        let until = if is_self_report(row) {
            time
        } else if confirmed
            && REPORT_EXTENDED_KINDS
                .into_iter()
                .any(|kind| row.evidence_kind == kind_number(kind))
        {
            row.lease_end.map_or(time, |end| end.min(time))
        } else {
            return;
        };
        if until > row.last_strong {
            self.extend(start, until);
        }
        let next = self
            .0
            .range(start.saturating_add(1)..)
            .next()
            .map(|(next, _)| *next);
        if let Some(next) = next
            && self
                .0
                .get(&start)
                .is_some_and(|row| next < row.effective_end())
        {
            self.close(start, next);
        }
    }

    /// Closes the self-report binding of `device` open at `time`, when its
    /// endpoint has the address at another site.
    pub(crate) fn leave(&mut self, time: i64, device: Uuid) {
        if let Some(start) = self.open_at(time)
            && self
                .0
                .get(&start)
                .is_some_and(|row| row.device == device && is_self_report(row))
        {
            self.close(start, time);
        }
    }

    /// Returns whether a binding of a sensor for another device than `device` is
    /// open at `time`, so that a report of `device` then is not used.
    pub(crate) fn is_held_against(&self, device: Uuid, time: i64) -> bool {
        self.open_at(time)
            .and_then(|start| self.0.get(&start))
            .is_some_and(|row| row.device != device && !is_self_report(row))
    }

    /// Starts an O20 binding of `claim` at `time`, last strong at `last`, with the
    /// inactivity time `inactivity`.
    pub(crate) fn open_arp(&mut self, time: i64, last: i64, claim: &Claim<'_>, inactivity: i64) {
        if self.suppressed(time) {
            return;
        }
        self.0.insert(
            time,
            claim.binding(DaiObservationKind::ArpPair, last.max(time), inactivity),
        );
        self.enforce_shared();
    }

    /// Starts an O37 binding of `claim` at `time`, last strong at `last`, with the
    /// inactivity time `inactivity`, tentative or not.
    pub(crate) fn open_ndp(
        &mut self,
        time: i64,
        last: i64,
        claim: &Claim<'_>,
        inactivity: i64,
        tentative: bool,
    ) {
        if self.suppressed(time) {
            return;
        }
        self.0.insert(
            time,
            BindingRow {
                tentative,
                ..claim.binding(
                    DaiObservationKind::NeighborDiscovery,
                    last.max(time),
                    inactivity,
                )
            },
        );
        self.enforce_shared();
    }

    /// Removes the tentative mark of the binding starting at `start`.
    pub(crate) fn settle(&mut self, start: i64) {
        if let Some(row) = self.0.get_mut(&start) {
            row.tentative = false;
        }
    }

    /// Applies an ACK with a valid MAC at `time` that binds the device of
    /// `new.claim`: extends the device's open binding, or closes another device's
    /// open binding, the device's own O20, O27, O37 or self-report binding, its O31
    /// binding by neighbor discovery or one that is marked where the ACK is not or the
    /// reverse, and starts a new one, or
    /// starts a new one. `inactivity` gives a new binding's
    /// inactivity time.
    pub(crate) fn ack(
        &mut self,
        time: i64,
        new: &NewBinding<'_>,
        inactivity: impl FnOnce() -> i64,
    ) {
        if self.suppressed(time) {
            return;
        }
        if let Some(start) = self.open_at(time) {
            if self.0.get(&start).is_some_and(|row| {
                new.claim.matches(row)
                    && !is_weak(row)
                    && row.evidence_kind != kind_number(DaiObservationKind::RadiusSession)
                    && !is_self_report(row)
                    && !row.device_by_ndp
            }) {
                self.extend(start, time);
                if let Some(row) = self.0.get_mut(&start) {
                    row.server_id = new.server_id;
                    row.lease_end = new.lease_end;
                }
                return;
            }
            self.close(start, time);
        }
        self.0.insert(
            time,
            BindingRow {
                server_id: new.server_id,
                lease_end: new.lease_end,
                ..new
                    .claim
                    .binding(DaiObservationKind::DhcpLease, time, inactivity())
            },
        );
        self.enforce_shared();
    }

    /// Applies a positive O31 Reply, replacing any binding except the
    /// same device's O31 binding, and that too if it is marked where the Reply is
    /// not or the reverse, or if one of the two is by neighbor discovery and the other
    /// is not, or both are and by another MAC or of another client. The latest Reply
    /// supplies the close key. A binding by neighbor discovery ends at `until`, if given,
    /// when the MAC was excluded; that is after `time`.
    pub(crate) fn reply_v6(
        &mut self,
        time: i64,
        new: &NewBinding<'_>,
        client: (&[u8], u32),
        until: Option<i64>,
        inactivity: i64,
    ) {
        let kind = kind_number(DaiObservationKind::Dhcpv6Lease);
        if self.suppressed(time) {
            return;
        }
        if let Some(start) = self.open_at(time) {
            if self
                .0
                .get(&start)
                .is_some_and(|row| new.claim.renews(row, client) && row.evidence_kind == kind)
            {
                self.extend(start, time);
                if let Some(row) = self.0.get_mut(&start) {
                    row.lease_end = new.lease_end;
                    row.dhcpv6_client = Some((client.0.to_vec(), client.1));
                    if row.device_by_ndp {
                        row.end = until;
                        row.end_estimated = until.is_some();
                        row.exclusion_close = until.is_some();
                    }
                }
                self.enforce_shared();
                return;
            }
            self.close(start, time);
        }
        self.0.insert(
            time,
            BindingRow {
                end: until,
                end_estimated: until.is_some(),
                exclusion_close: until.is_some(),
                lease_end: new.lease_end,
                dhcpv6_client: Some((client.0.to_vec(), client.1)),
                ..new
                    .claim
                    .binding(DaiObservationKind::Dhcpv6Lease, time, inactivity)
            },
        );
        self.enforce_shared();
    }

    /// Applies a positive O31 Reply that binds nothing: it closes an O31 binding whose
    /// latest Reply is of another client, as the server gave the address away, and
    /// leaves any other binding alone.
    pub(crate) fn empty_reply_v6(&mut self, time: i64, client: (&[u8], u32)) {
        if let Some(start) = self.open_at(time)
            && self.0.get(&start).is_some_and(|row| {
                row.evidence_kind == kind_number(DaiObservationKind::Dhcpv6Lease)
                    && !is_of_client(row, client)
            })
        {
            self.close(start, time);
        }
    }

    /// Closes only an O31 binding whose latest Reply has this DUID and IAID.
    pub(crate) fn release_v6(&mut self, time: i64, duid: &[u8], iaid: u32) {
        if let Some(start) = self.open_at(time)
            && self.0.get(&start).is_some_and(|row| {
                row.evidence_kind == kind_number(DaiObservationKind::Dhcpv6Lease)
                    && row
                        .dhcpv6_client
                        .as_ref()
                        .is_some_and(|(d, i)| d == duid && *i == iaid)
            })
        {
            self.close(start, time);
        }
    }

    /// Applies an ACK with an invalid `chaddr` at `time`: closes the binding
    /// open then, of any device.
    pub(crate) fn invalid_ack(&mut self, time: i64) {
        if let Some(start) = self.open_at(time) {
            self.close(start, time);
        }
    }

    /// Applies a RELEASE or DECLINE at `time`: closes the binding open then
    /// whose evidence MAC is `mac` and whose `server_id` is `server_id`
    /// (`None` matching only `None`). Otherwise nothing changes.
    pub(crate) fn release(&mut self, time: i64, mac: Option<&str>, server_id: Option<IpAddr>) {
        let Some(mac) = mac else {
            return;
        };
        let Some(start) = self.open_at(time) else {
            return;
        };
        if self.0.get(&start).is_some_and(|row| {
            row.evidence_identifier == Identifier::mac(mac) && row.server_id == server_id
        }) {
            self.close(start, time);
        }
    }

    /// Returns the start of the replay of a late observation at `time`: the
    /// start of the binding in effect at `time`, else of the latest binding
    /// starting before it, else `time`.
    pub(crate) fn replay_start(&self, time: i64) -> i64 {
        self.open_at(time)
            .or_else(|| self.0.range(..=time).next_back().map(|(start, _)| *start))
            .unwrap_or(time)
    }

    /// Removes the bindings starting at or after `from` and returns them, keyed by
    /// (start, device, evidence kind).
    ///
    /// The evidence kind is part of the key so that a replayed binding keeps
    /// the inactivity of the binding it derives again, and never that of a
    /// binding of another kind which started at the same time for the same
    /// device: an ACK replayed where an O20 binding started takes the
    /// ACK's inactivity.
    pub(crate) fn split_off(&mut self, from: i64) -> BTreeMap<(i64, Uuid, u8), BindingRow> {
        self.0
            .split_off(&from)
            .into_iter()
            .map(|(start, row)| ((start, row.device, row.evidence_kind), row))
            .collect()
    }
}

/// Returns whether a report of an endpoint started `row`.
fn is_self_report(row: &BindingRow) -> bool {
    row.evidence_kind == kind_number(DaiObservationKind::EndpointReport)
}

/// Returns whether an O20 or O37 started `row`.
fn is_weak(row: &BindingRow) -> bool {
    [
        DaiObservationKind::ArpPair,
        DaiObservationKind::NeighborDiscovery,
    ]
    .into_iter()
    .any(|kind| row.evidence_kind == kind_number(kind))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC_A: &str = "02:00:00:00:00:0a";
    const MAC_B: &str = "02:00:00:00:00:0b";

    fn device(n: u8) -> Uuid {
        Uuid::from_bytes([n; 16])
    }

    fn claim(n: u8, mac: &str) -> Claim<'_> {
        Claim {
            device: device(n),
            id: ClaimId::Mac(mac),
            endpoint: None,
            shared_mac: false,
            by_ndp: false,
        }
    }

    fn new(n: u8, mac: &str) -> NewBinding<'_> {
        NewBinding {
            claim: claim(n, mac),
            server_id: None,
            lease_end: None,
        }
    }

    #[test]
    fn ack_extends_closes_and_starts() {
        let mut set = Bindings::default();
        set.ack(10, &new(1, MAC_A), || 100);
        set.ack(20, &new(1, MAC_A), || 100);
        assert_eq!(set.0.len(), 1);
        assert_eq!(set.get(10).unwrap().last_strong, 20);
        set.ack(30, &new(2, MAC_B), || 100);
        assert_eq!(set.get(10).unwrap().end, Some(30));
        assert_eq!(set.get(30).unwrap().device, device(2));
        // Past last strong + inactivity, the same device starts anew.
        set.ack(200, &new(2, MAC_B), || 100);
        assert_eq!(set.get(30).unwrap().end, None);
        assert_eq!(set.get(200).unwrap().device, device(2));
        assert_eq!(set.0.len(), 3);
    }

    #[test]
    fn same_time_acks_leave_the_later() {
        let mut set = Bindings::default();
        set.ack(10, &new(1, MAC_A), || 100);
        set.ack(10, &new(2, MAC_B), || 100);
        assert_eq!(set.0.len(), 1);
        assert_eq!(set.get(10).unwrap().device, device(2));
    }

    #[test]
    fn release_matches_mac_and_server_id() {
        let server: IpAddr = "10.0.0.254".parse().unwrap();
        let mut set = Bindings::default();
        set.ack(
            10,
            &NewBinding {
                claim: claim(1, MAC_A),
                server_id: Some(server),
                lease_end: None,
            },
            || 100,
        );
        set.release(20, Some(MAC_B), Some(server));
        set.release(20, Some(MAC_A), None);
        set.release(20, None, Some(server));
        assert_eq!(set.get(10).unwrap().end, None);
        set.release(20, Some(MAC_A), Some(server));
        assert_eq!(set.get(10).unwrap().end, Some(20));
        // Closed, it is no longer open.
        set.release(25, Some(MAC_A), Some(server));
        assert_eq!(set.get(10).unwrap().end, Some(20));
    }

    #[test]
    fn estimated_ends_do_not_end_bindings() {
        let mut set = Bindings::default();
        set.ack(10, &new(1, MAC_A), || 100);
        let row = set.0.get_mut(&10).unwrap();
        row.end = Some(110);
        row.end_estimated = true;
        assert_eq!(set.open_at(50), Some(10));
        assert_eq!(set.open_at(110), None);
        set.ack(50, &new(1, MAC_A), || 100);
        let row = set.get(10).unwrap();
        assert_eq!(
            (row.end, row.end_estimated, row.last_strong),
            (None, false, 50)
        );
        let row = set.0.get_mut(&10).unwrap();
        row.end = Some(150);
        row.end_estimated = true;
        set.release(60, Some(MAC_A), None);
        let row = set.get(10).unwrap();
        assert_eq!((row.end, row.end_estimated), (Some(60), false));
    }

    #[test]
    fn an_ack_replaces_the_devices_own_o20_binding() {
        let mut set = Bindings::default();
        set.open_arp(10, 12, &claim(1, MAC_A), 100);
        set.ack(20, &new(1, MAC_A), || 50);
        let old = set.get(10).unwrap();
        assert_eq!((old.end, old.end_estimated), (Some(20), false));
        let row = set.get(20).unwrap();
        assert_eq!(
            (
                row.device,
                row.evidence_kind,
                row.inactivity,
                row.last_strong
            ),
            (
                device(1),
                kind_number(DaiObservationKind::DhcpLease),
                50,
                20
            )
        );
        // The O1 binding is extended by the next ACK of the device.
        set.ack(30, &new(1, MAC_A), || 50);
        assert_eq!(set.0.len(), 2);
        assert_eq!(set.get(20).unwrap().last_strong, 30);
        // An O20 binding replaced at its own start is gone.
        let mut set = Bindings::default();
        set.open_arp(10, 10, &claim(1, MAC_A), 100);
        set.ack(10, &new(1, MAC_A), || 50);
        assert_eq!(set.0.len(), 1);
        assert_eq!(
            set.get(10).unwrap().evidence_kind,
            kind_number(DaiObservationKind::DhcpLease)
        );
    }

    #[test]
    fn an_exclusion_close_ends_a_binding_with_an_estimated_end() {
        let mut set = Bindings::default();
        set.open_arp(10, 10, &claim(1, MAC_A), 100);
        set.close_estimated(10, 40);
        let row = set.get(10).unwrap();
        assert_eq!(
            (row.end, row.end_estimated, row.effective_end()),
            (Some(40), true, 40)
        );
        assert_eq!(set.open_at(39), Some(10));
        assert_eq!(set.open_at(40), None);
        // Extending it does not reopen it.
        set.extend(10, 30);
        assert_eq!(set.get(10).unwrap().end, Some(40));
        assert_eq!(set.open_at(45), None);
        // An observed close before it replaces it.
        set.close(10, 20);
        let row = set.get(10).unwrap();
        assert_eq!((row.end, row.end_estimated), (Some(20), false));
        // Closed at its own start, it is removed.
        set.open_arp(50, 50, &claim(1, MAC_A), 100);
        set.close_estimated(50, 50);
        assert_eq!(set.get(50), None);
    }

    #[test]
    fn arp_targets() {
        let mut set = Bindings::default();
        assert_eq!(set.arp_target(10, &claim(1, MAC_A)), ArpTarget::None);
        set.open_arp(10, 10, &claim(1, MAC_A), 100);
        assert_eq!(set.arp_target(20, &claim(1, MAC_A)), ArpTarget::Own(10));
        assert_eq!(set.arp_target(20, &claim(2, MAC_A)), ArpTarget::Other(10));
        assert_eq!(set.arp_target(110, &claim(1, MAC_A)), ArpTarget::None);
        set.ack(120, &new(2, MAC_B), || 100);
        assert_eq!(
            set.arp_target(130, &claim(2, MAC_A)),
            ArpTarget::Strong { same: true }
        );
        assert_eq!(
            set.arp_target(130, &claim(1, MAC_A)),
            ArpTarget::Strong { same: false }
        );
    }

    #[test]
    fn only_evidence_marked_alike_extends_a_binding() {
        let marked = Claim {
            shared_mac: true,
            ..claim(1, MAC_A)
        };
        let decided = Claim {
            endpoint: Some(device(9)),
            ..claim(1, MAC_B)
        };
        let ack = |claim| NewBinding {
            claim,
            ..new(1, "")
        };
        let client = (&[1_u8][..], 1);
        for v6 in [false, true] {
            let mut set = Bindings::default();
            for (time, claim) in [
                (10, claim(1, MAC_A)),
                (20, decided),
                (30, marked),
                (40, marked),
                (50, decided),
            ] {
                if v6 {
                    set.reply_v6(time, &ack(claim), client, None, 100);
                } else {
                    set.ack(time, &ack(claim), || 100);
                }
            }
            let rows: Vec<_> = set
                .0
                .iter()
                .map(|(start, row)| (*start, row.end, row.last_strong, row.shared_mac))
                .collect();
            assert_eq!(
                rows,
                [
                    (10, Some(30), 20, false),
                    (30, Some(50), 40, true),
                    (50, None, 50, false)
                ]
            );
            // The first one goes with its MAC, the last one with the endpoint.
            assert_eq!(set.get(10).unwrap().carrier(), Identifier::mac(MAC_A));
            let last = set.get(50).unwrap();
            assert_eq!(last.carrier(), Identifier::endpoint(device(9)));
            assert_eq!(last.evidence_identifier, Identifier::mac(MAC_B));
        }
        let mut set = Bindings::default();
        set.open_arp(10, 10, &marked, 100);
        assert_eq!(set.arp_target(20, &marked), ArpTarget::Own(10));
        assert_eq!(set.arp_target(20, &decided), ArpTarget::OwnReplaced(10));
        assert_eq!(set.arp_target(20, &claim(2, MAC_A)), ArpTarget::Other(10));
    }

    #[test]
    fn only_a_lease_by_the_same_mac_extends_one_by_neighbor_discovery() {
        let by_ndp = |mac| Claim {
            by_ndp: true,
            ..claim(1, mac)
        };
        let lease = |claim| NewBinding {
            claim,
            ..new(1, "")
        };
        let client = (&[1_u8][..], 1);
        let mut set = Bindings::default();
        for (time, claim, until) in [
            (10, by_ndp(MAC_A), None),
            (20, by_ndp(MAC_A), None),
            (30, by_ndp(MAC_B), None),
            (40, claim(1, MAC_B), None),
            (50, by_ndp(MAC_B), Some(70)),
            (60, by_ndp(MAC_B), Some(70)),
        ] {
            set.reply_v6(time, &lease(claim), client, until, 100);
        }
        let rows = |set: &Bindings| -> Vec<_> {
            let rows = set.0.iter();
            rows.map(|(start, row)| (*start, row.effective_end(), row.device_by_ndp))
                .collect()
        };
        let mut expected = vec![(10, 30, true), (30, 40, true), (40, 50, false)];
        expected.push((50, 70, true));
        assert_eq!(rows(&set), expected);
        for (n, same) in [(1, true), (2, false)] {
            let target = ArpTarget::Lease { start: 50, same };
            assert_eq!(set.arp_target(65, &claim(n, MAC_A)), target);
        }
        // An empty Reply of the client leaves it, and one of another closes it.
        set.empty_reply_v6(65, client);
        assert_eq!(rows(&set), expected);
        set.empty_reply_v6(65, (&[1], 2));
        assert_eq!(rows(&set).last(), Some(&(50, 65, true)));
        // One of another client by the same MAC starts its own.
        let mut other = Bindings::default();
        other.reply_v6(10, &lease(by_ndp(MAC_A)), client, None, 100);
        other.reply_v6(20, &lease(by_ndp(MAC_A)), (&[1], 2), None, 100);
        assert_eq!(rows(&other), [(10, 20, true), (20, 120, true)]);
        // An ACK of the device replaces it.
        set.reply_v6(80, &lease(by_ndp(MAC_A)), client, None, 100);
        set.empty_reply_v6(85, client);
        set.ack(90, &new(1, MAC_A), || 100);
        assert_eq!(rows(&set)[4..], [(80, 90, true), (90, 190, false)]);
    }

    #[test]
    fn invalid_ack_closes_any_device() {
        let mut set = Bindings::default();
        set.ack(10, &new(1, MAC_A), || 100);
        set.invalid_ack(15);
        assert_eq!(set.get(10).unwrap().end, Some(15));
        set.invalid_ack(16);
        assert_eq!(set.0.len(), 1);
    }

    #[test]
    fn covering_needs_the_whole_range() {
        let mut set = Bindings::default();
        set.ack(10, &new(1, MAC_A), || 100);
        set.close(10, 50);
        assert_eq!(set.covering(10, 49), Some(10));
        assert_eq!(set.covering(10, 50), None);
        assert_eq!(set.covering(9, 20), None);
    }

    #[test]
    fn replay_starts() {
        let mut set = Bindings::default();
        assert_eq!(set.replay_start(5), 5);
        set.ack(10, &new(1, MAC_A), || 100);
        set.close(10, 30);
        set.ack(50, &new(1, MAC_A), || 100);
        assert_eq!(set.replay_start(20), 10);
        assert_eq!(set.replay_start(40), 10);
        assert_eq!(set.replay_start(60), 50);
        assert_eq!(set.replay_start(5), 5);
        let removed = set.split_off(10);
        assert_eq!(removed.len(), 2);
        assert!(set.0.is_empty());
    }
}
