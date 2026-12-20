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
//! of an ARP exclusion is the one estimated end that ends a binding. A
//! binding is *in effect* over `[start, effective_end)`.
//!
//! A binding's evidence kind is that of the strongest evidence holding it:
//! O1 (DHCP), O27 (RADIUS) and O31 (`DHCPv6`) bindings are *strong*, and an
//! O20 (ARP) binding is weak, which strong evidence replaces rather than
//! extends.

use std::{collections::BTreeMap, net::IpAddr};

use review_protocol::types::DaiObservationKind;
use uuid::Uuid;

use super::device::{BindingRow, Identifier};
use super::kind_number;

/// The binding open at the time of an O20, as the O20's device sees it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ArpTarget {
    /// No binding is open.
    None,
    /// The device's own O20 binding, starting at this time, is open.
    Own(i64),
    /// A strong binding is open; `same` tells whether it is the device's.
    Strong { same: bool },
    /// Another device's O20 binding, starting at this time, is open.
    Other(i64),
}

/// The bindings of one address, keyed by start, and its declared shared
/// intervals. History is retained permanently so every evidence replay sees it.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Bindings(
    pub(crate) BTreeMap<i64, BindingRow>,
    pub(crate) Vec<(i64, Option<i64>)>,
);

/// A binding a rule starts.
pub(crate) struct NewBinding<'a> {
    pub(crate) device: Uuid,
    pub(crate) mac: &'a str,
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

    /// Closes the binding starting at `start` at `time` as an ARP exclusion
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
    /// and whose latest sighting is `last`. O20 uses its first seen time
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

    /// Returns the binding open at `time` as an O20 of `device` sees it.
    pub(crate) fn arp_target(&self, time: i64, device: Uuid) -> ArpTarget {
        let Some((start, row)) = self
            .open_at(time)
            .and_then(|start| self.0.get(&start).map(|row| (start, row)))
        else {
            return ArpTarget::None;
        };
        let same = row.device == device;
        match (
            row.evidence_kind == kind_number(DaiObservationKind::ArpPair),
            same,
        ) {
            (true, true) => ArpTarget::Own(start),
            (true, false) => ArpTarget::Other(start),
            (false, _) => ArpTarget::Strong { same },
        }
    }

    /// Starts an O20 binding of `device` by `mac` at `time`, last strong at
    /// `last`, with the inactivity time `inactivity`.
    pub(crate) fn open_arp(
        &mut self,
        time: i64,
        last: i64,
        device: Uuid,
        mac: &str,
        inactivity: i64,
    ) {
        if self.suppressed(time) {
            return;
        }
        self.0.insert(
            time,
            BindingRow {
                end: None,
                device,
                evidence_kind: kind_number(DaiObservationKind::ArpPair),
                evidence_identifier: Identifier::mac(mac),
                server_id: None,
                last_strong: last.max(time),
                inactivity,
                end_estimated: false,
                exclusion_close: false,
                lease_end: None,
                dhcpv6_client: None,
            },
        );
        self.enforce_shared();
    }

    /// Applies an ACK with a valid MAC at `time` that binds `new.device`:
    /// extends the device's open binding, or closes another device's open
    /// binding or the device's own O20 or O27 binding and starts a new one, or
    /// starts a new one. `inactivity` gives a new binding's inactivity time.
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
                row.device == new.device
                    && row.evidence_kind != kind_number(DaiObservationKind::ArpPair)
                    && row.evidence_kind != kind_number(DaiObservationKind::RadiusSession)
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
                end: None,
                device: new.device,
                evidence_kind: kind_number(DaiObservationKind::DhcpLease),
                evidence_identifier: Identifier::mac(new.mac),
                server_id: new.server_id,
                last_strong: time,
                inactivity: inactivity(),
                end_estimated: false,
                exclusion_close: false,
                lease_end: new.lease_end,
                dhcpv6_client: None,
            },
        );
        self.enforce_shared();
    }

    /// Applies a positive O31 Reply, replacing any binding except the
    /// same device's O31 binding. The latest Reply supplies the close key.
    pub(crate) fn reply_v6(
        &mut self,
        time: i64,
        new: &NewBinding<'_>,
        client: (&[u8], u32),
        inactivity: impl FnOnce() -> i64,
    ) {
        let kind = kind_number(DaiObservationKind::Dhcpv6Lease);
        if self.suppressed(time) {
            return;
        }
        if let Some(start) = self.open_at(time) {
            if self
                .0
                .get(&start)
                .is_some_and(|row| row.device == new.device && row.evidence_kind == kind)
            {
                self.extend(start, time);
                if let Some(row) = self.0.get_mut(&start) {
                    row.lease_end = new.lease_end;
                    row.dhcpv6_client = Some((client.0.to_vec(), client.1));
                }
                return;
            }
            self.close(start, time);
        }
        self.0.insert(
            time,
            BindingRow {
                end: None,
                device: new.device,
                evidence_kind: kind,
                evidence_identifier: Identifier::mac(new.mac),
                server_id: None,
                last_strong: time,
                inactivity: inactivity(),
                end_estimated: false,
                exclusion_close: false,
                lease_end: new.lease_end,
                dhcpv6_client: Some((client.0.to_vec(), client.1)),
            },
        );
        self.enforce_shared();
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

    /// Removes the bindings starting at or after `from` and returns the
    /// inactivity time of each, keyed by (start, device, evidence kind).
    ///
    /// The evidence kind is part of the key so that a replayed binding keeps
    /// the inactivity of the binding it derives again, and never that of a
    /// binding of another kind which started at the same time for the same
    /// device: an ACK replayed where an O20 binding started takes the
    /// ACK's inactivity.
    pub(crate) fn split_off(&mut self, from: i64) -> BTreeMap<(i64, Uuid, u8), i64> {
        self.0
            .split_off(&from)
            .into_iter()
            .map(|(start, row)| ((start, row.device, row.evidence_kind), row.inactivity))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC_A: &str = "02:00:00:00:00:0a";
    const MAC_B: &str = "02:00:00:00:00:0b";

    fn device(n: u8) -> Uuid {
        Uuid::from_bytes([n; 16])
    }

    fn new(n: u8, mac: &str) -> NewBinding<'_> {
        NewBinding {
            device: device(n),
            mac,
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
                device: device(1),
                mac: MAC_A,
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
        set.open_arp(10, 12, device(1), MAC_A, 100);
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
        set.open_arp(10, 10, device(1), MAC_A, 100);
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
        set.open_arp(10, 10, device(1), MAC_A, 100);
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
        set.open_arp(50, 50, device(1), MAC_A, 100);
        set.close_estimated(50, 50);
        assert_eq!(set.get(50), None);
    }

    #[test]
    fn arp_targets() {
        let mut set = Bindings::default();
        assert_eq!(set.arp_target(10, device(1)), ArpTarget::None);
        set.open_arp(10, 10, device(1), MAC_A, 100);
        assert_eq!(set.arp_target(20, device(1)), ArpTarget::Own(10));
        assert_eq!(set.arp_target(20, device(2)), ArpTarget::Other(10));
        assert_eq!(set.arp_target(110, device(1)), ArpTarget::None);
        set.ack(120, &new(2, MAC_B), || 100);
        assert_eq!(
            set.arp_target(130, device(2)),
            ArpTarget::Strong { same: true }
        );
        assert_eq!(
            set.arp_target(130, device(1)),
            ArpTarget::Strong { same: false }
        );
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
