//! Tests of applying O37 (neighbor discovery) as binding evidence, where it differs
//! from O20: what each claim does to the bindings, the exclusion by `IPv6`
//! addresses, what a recomputation makes of the recorded decisions, and the O37
//! state's retention, deletion and backup.

use review_protocol::types::{
    DaiAcctStatus,
    DaiNeighborClaim::{Claimed, Confirmed, Tentative},
};

use super::super::apply::{
    arp::{ArpCandidate, ArpMacRow, arp_mac_key},
    ndp::{NDP_EXCLUSION_IPS, NDP_MAC_IPS, NdpExclusion},
};
use super::super::binding::Bindings;
use super::super::device::{ArpDecision, decode_address_key};
use super::arp_tests::arp;
use super::*;
use crate::DaiSharedIpEntry;
use crate::tables::{
    DAI_ARP_CREATIONS, DAI_ARP_IPS, DAI_ARP_MACS, DAI_EVIDENCE, DAI_NDP_EXCLUSIONS, DAI_NDP_MACS,
};

/// Every claim of an O37.
pub(super) const CLAIMS: [DaiNeighborClaim; 3] = [Claimed, Confirmed, Tentative];
/// The address most tests are about.
const V: &str = "fd00::1";

/// Returns an O37 body of MAC `n` at `addr` with `claim`, of no router and with no
/// VLAN.
pub(super) fn ndp(n: u8, addr: &str, claim: DaiNeighborClaim) -> DaiObservationBody {
    DaiObservationBody::NeighborDiscovery {
        mac: [0x02, 0, 0, 0, 0, n],
        ip: ip(addr),
        vlan: None,
        claim,
        router: false,
    }
}

/// Returns `body`, an O37, as seen on `vlan`, another observation than without one.
fn on_vlan(mut body: DaiObservationBody, on: u16) -> DaiObservationBody {
    if let DaiObservationBody::NeighborDiscovery { vlan, .. } = &mut body {
        *vlan = Some(on);
    }
    body
}

/// Returns `body`, an O37, as a router answers.
fn of_router(mut body: DaiObservationBody) -> DaiObservationBody {
    if let DaiObservationBody::NeighborDiscovery { router, .. } = &mut body {
        *router = true;
    }
    body
}

/// Returns the temporary address `i`.
fn temporary(i: i64) -> String {
    format!("fd00:0:0:1::{i:x}")
}

/// A binding: its start and its effective end in minutes, the number of the MAC that
/// started it, and whether it is tentative.
type Held = (i64, i64, u8, bool);

impl Fixture {
    /// Returns what happens at `addr`.
    fn at(&self, addr: &str) -> Case<'_> {
        Case {
            f: self,
            addr: addr.to_string(),
        }
    }

    /// Applies an O37 of MAC `n` at [`V`] with `claim` at minute `time`.
    fn ndp(&self, n: u8, claim: DaiNeighborClaim, time: i64) {
        self.at(V).ndp(n, claim, time);
    }

    /// Returns the bindings at `addr`, all of O37 and of the holders of their MACs.
    fn held_at(&self, addr: &str) -> Vec<Held> {
        let minute = |time: i64| {
            assert_eq!((time - NOON) % MINUTE, 0, "not a whole minute");
            (time - NOON) / MINUTE
        };
        self.binding_rows(CUSTOMER)
            .into_iter()
            .filter(|(_, at, ..)| *at == ip(addr))
            .map(|(_, _, start, row)| {
                assert_eq!(row.evidence_kind, kind_number(Kind::NeighborDiscovery));
                let value = &row.evidence_identifier.value;
                let n = u8::from_str_radix(&value[value.len() - 2..], 16).unwrap();
                assert_eq!(row.evidence_identifier, mac_id(n));
                assert_eq!(row.device, self.owner(n));
                let end = minute(row.effective_end());
                (minute(start), end, n, row.tentative)
            })
            .collect()
    }

    /// Returns the bindings at [`V`].
    fn held(&self) -> Vec<Held> {
        self.held_at(V)
    }

    /// Returns the decision of each O37 of MAC `n` at `addr`, by its first seen time.
    fn decisions(&self, n: u8, addr: &str) -> Vec<ArpDecision> {
        let mut found: Vec<_> = self
            .rows_of(DAI_EVIDENCE, CUSTOMER)
            .into_iter()
            .filter_map(|(key, value)| {
                let key = decode_evidence_key(&key).unwrap();
                let row: EvidenceRow = super::super::super::deserialize(&value).unwrap();
                let ours = matches!(
                    row.body,
                    DaiObservationBody::NeighborDiscovery { mac, .. } if mac[5] == n
                );
                (key.ip == ip(addr) && ours && row.exclusion_end.is_none())
                    .then(|| (row.first_seen, key.hash, row.arp.unwrap()))
            })
            .collect();
        found.sort_unstable_by_key(|(time, hash, _)| (*time, *hash));
        found.into_iter().map(|(.., decision)| decision).collect()
    }

    /// Returns the MAC number, slot start and times of each stored exclusion.
    fn exclusions(&self) -> Vec<(String, i64, NdpExclusion)> {
        self.rows_of(DAI_NDP_EXCLUSIONS, CUSTOMER)
            .into_iter()
            .map(|(key, value)| {
                let mut reader = KeyReader::new(&key);
                reader.u32().unwrap();
                reader.str().unwrap();
                let mac = reader.str().unwrap();
                let slot = reader.i64().unwrap();
                reader.finish().unwrap();
                (mac, slot, super::super::super::deserialize(&value).unwrap())
            })
            .collect()
    }

    /// Returns the addresses at which an exclusion closed an O37 binding.
    fn closed_by_exclusion(&self) -> Vec<IpAddr> {
        self.rows_of(DAI_EVIDENCE, CUSTOMER)
            .into_iter()
            .filter_map(|(key, value)| {
                let key = decode_evidence_key(&key).unwrap();
                let row: EvidenceRow = super::super::super::deserialize(&value).unwrap();
                row.exclusion_end.map(|_| {
                    assert_eq!(key.kind, Kind::NeighborDiscovery);
                    key.ip
                })
            })
            .collect()
    }

    fn was_excluded(&self, n: u8, from: i64, to: i64) -> bool {
        let site = self.store.ensure_default_site(CUSTOMER).unwrap();
        let dai = self.dai();
        let at = (CUSTOMER, site.as_str(), mac_id(n).value);
        dai.read(|txn| dai.was_ndp_excluded(txn, (at.0, at.1, &at.2), (from, to)))
            .unwrap()
    }

    /// Asserts that a recomputation of `addr` from the earliest evidence, from each of
    /// its bindings and from between them, each done twice, gives the same bindings and
    /// decisions, also after the counts and switch candidates have changed.
    fn assert_keeps(&self, addr: &str) {
        let site = self.store.ensure_default_site(CUSTOMER).unwrap();
        let dai = self.dai();
        let rows = |f: &Self| (f.binding_rows(CUSTOMER), f.evidence());
        let before = rows(self);
        let state = [DAI_NDP_MACS, DAI_ARP_IPS];
        let saved = state.map(|family| self.rows(family));
        for n in 1..4 {
            let seen: ArpMacRow = (0..80).map(|i| (ip(&temporary(i)), m(0))).collect();
            let key = arp_mac_key(CUSTOMER, &site, &mac_id(n).value, None);
            self.put(DAI_NDP_MACS, &key, &seen);
        }
        let candidate = ArpCandidate {
            mac: mac_id(2).value,
            slot_start: NOON - HOUR,
            written: m(0),
        };
        let key = address_key(CUSTOMER, &site, ip(addr));
        self.put(DAI_ARP_IPS, &key, &candidate);
        let starts = before.0.iter().filter(|(_, at, ..)| *at == ip(addr));
        let mut times: Vec<i64> = starts
            .flat_map(|(_, _, start, _)| [*start, start + 1])
            .collect();
        times.push(i64::MIN);
        for time in times {
            for _ in 0..2 {
                dai.write(|txn| {
                    let lock = dai.lock_ip_state(txn, CUSTOMER, &site, ip(addr))?;
                    let stored = dai.bindings_in(txn, CUSTOMER, &site, ip(addr))?;
                    let mut current = Bindings(stored.clone(), Vec::new());
                    let at = (site.as_str(), ip(addr));
                    dai.replay_bindings(txn, CUSTOMER, at, &mut current, time, NOON)?;
                    dai.write_bindings(txn, CUSTOMER, &site, ip(addr), &stored, &current.0)?;
                    dai.write_ip_state(txn, &lock)
                })
                .unwrap();
                assert_eq!(rows(self), before, "from {time}");
            }
        }
        for (family, saved) in state.into_iter().zip(saved) {
            let cf = self.db().cf_handle(family).unwrap();
            for (key, _) in self.rows(family) {
                self.db().delete_cf(cf, key).unwrap();
            }
            for (key, value) in saved {
                self.db().put_cf(cf, key, value).unwrap();
            }
        }
    }
}

/// An address of a fixture, so that the cases of a test can share one.
struct Case<'f> {
    f: &'f Fixture,
    addr: String,
}

impl Case<'_> {
    /// Applies an O37 of MAC `n` with `claim` at minute `time`.
    fn ndp(&self, n: u8, claim: DaiNeighborClaim, time: i64) {
        self.observed(&ndp(n, &self.addr, claim), time);
    }

    /// Applies `body`, seen at minute `time`.
    fn observed(&self, body: &DaiObservationBody, time: i64) {
        self.f.observed(A, body, m(time), m(time));
    }

    fn held(&self) -> Vec<Held> {
        self.f.held_at(&self.addr)
    }

    fn decisions(&self, n: u8) -> Vec<ArpDecision> {
        self.f.decisions(n, &self.addr)
    }

    /// Returns whether the address has a switch candidate.
    fn has_candidate(&self) -> bool {
        let rows = self.f.rows_of(DAI_ARP_IPS, CUSTOMER);
        let mut at = rows
            .iter()
            .map(|(key, _)| decode_address_key(key).unwrap().2);
        at.any(|at| at == ip(&self.addr))
    }

    fn assert_keeps(&self) {
        self.f.assert_keeps(&self.addr);
    }
}

/// Returns a fixture with a default site.
fn office() -> Fixture {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f
}

/// Returns an [`office`] whose bindings without a lease end after a day.
fn office_of_days() -> Fixture {
    let f = office();
    f.update_settings(|settings| settings.no_lease_inactivity_secs = 86_400);
    f
}

const EVIDENCE: ArpDecision = ArpDecision::Evidence { switched: false };
const SWITCHED: ArpDecision = ArpDecision::Evidence { switched: true };
const CONFIRMED: ArpDecision = ArpDecision::Confirmed { opened: false };
const OPENED: ArpDecision = ArpDecision::Confirmed { opened: true };

// ---- Grouping ----

#[test]
fn an_ipv4_and_three_ipv6_addresses_of_one_mac_are_one_device() {
    for claim in CLAIMS {
        let f = office();
        f.observed(A, &ndp(1, &temporary(1), claim), m(0), m(0));
        f.observed(A, &arp(1, "10.0.0.1"), m(1), m(1));
        for i in 2..=3 {
            f.observed(A, &ndp(1, &temporary(i), Claimed), m(i), m(i));
        }
        // Each claim creates the device of a MAC nobody holds, bound or not.
        let device = f.owner(1);
        assert_eq!(f.devices().len(), 1, "{claim:?}");
        let created = f.device(device);
        assert_eq!((created.created, created.last_seen), (m(0), Some(m(3))));
        let bound = f.binding_rows(CUSTOMER);
        let expected = if claim == Confirmed { 3 } else { 4 };
        assert_eq!(bound.len(), expected, "{claim:?}");
        assert!(bound.iter().all(|(.., row)| row.device == device));
    }
}

#[test]
fn thirty_days_of_temporary_addresses_stay_one_device_with_its_recent_ones() {
    let f = office_of_days();
    for day in 0..30 {
        let start = m(0) + day * DAY;
        let new = temporary(day + 1);
        f.observed(A, &ndp(1, &new, Tentative), start, start);
        for hour in [0, 8, 16] {
            let time = start + hour * HOUR + MINUTE;
            f.observed(A, &ndp(1, V, Claimed), time, time);
            f.observed(A, &ndp(1, &new, Claimed), time, time);
        }
    }
    let device = f.owner(1);
    assert_eq!(f.devices().len(), 1);
    assert_eq!(f.exclusions(), []);
    let now = m(0) + 29 * DAY + 17 * HOUR;
    let history = f
        .store
        .dai_device(CUSTOMER, device, now)
        .unwrap()
        .unwrap()
        .ip_history;
    assert_eq!(history.len(), 31);
    let mut current: Vec<IpAddr> = history
        .iter()
        .filter(|binding| binding.end.is_none())
        .map(|binding| binding.ip)
        .collect();
    current.sort_unstable();
    // The one of the day before was last seen 25 hours ago.
    assert_eq!(current, [ip(V), ip(&temporary(30))]);
}

#[test]
fn an_address_declared_shared_is_bound_by_no_claim() {
    for claim in CLAIMS {
        let f = office();
        f.ndp(1, Claimed, 0);
        let site = f.store.ensure_default_site(CUSTOMER).unwrap();
        let entry = DaiSharedIpEntry {
            site,
            ip: ip(V),
            memo: String::new(),
            owner_device: None,
        };
        let revision = f.store.dai_shared_ips(CUSTOMER).unwrap().revision;
        f.dai()
            .replace_shared_ips(CUSTOMER, revision, &[entry], m(10))
            .unwrap();
        for time in [15, 20] {
            f.ndp(1, claim, time);
        }
        assert_eq!(f.held(), [(0, 10, 1, false)], "{claim:?}");
        // The device is seen all the same.
        assert_eq!(f.device(f.owner(1)).last_seen, Some(m(20)), "{claim:?}");
        f.assert_keeps(V);
    }
}

// ---- The exclusion ----

/// Applies an O37 of MAC `n` at each of the temporary addresses `which`, its claims
/// in turn, one a second from second `from` on.
fn sweep(f: &Fixture, n: u8, which: std::ops::RangeInclusive<i64>, from: i64) {
    for (at, i) in (from..).zip(which) {
        let claim = CLAIMS[usize::try_from(i).unwrap() % 3];
        f.enqueue(A, &ndp(n, &temporary(i), claim), t(at), t(at));
    }
    f.apply(A, slot_floor(t(from)).unwrap());
}

#[test]
fn the_sixty_fourth_address_closes_the_o37_bindings_only() {
    assert_eq!((NDP_EXCLUSION_IPS, NDP_MAC_IPS), (64, 128));
    let f = office_of_days();
    f.observed(A, &arp(1, "10.0.0.1"), t(0), t(0));
    // Every claim counts, and a single `Confirmed` opens no binding.
    sweep(&f, 1, 1..=62, 1);
    f.ndp(1, Claimed, 2);
    let open = |f: &Fixture| {
        let rows = f.binding_rows(CUSTOMER);
        let open = rows.into_iter().filter(|(.., row)| row.end.is_none());
        open.map(|(_, at, ..)| at).collect::<Vec<_>>()
    };
    let bound = open(&f);
    let confirmed = (1..=62).filter(|i| i % 3 == 1).count();
    assert_eq!(bound.len(), 1 + 63 - confirmed);
    assert_eq!(f.exclusions(), []);
    assert_eq!(f.closed_by_exclusion().len(), 0);

    let crossing = m(3);
    f.observed(A, &ndp(1, &temporary(63), Claimed), crossing, crossing);
    assert_eq!(open(&f), [ip("10.0.0.1")]);
    for (_, at, _, row) in f.binding_rows(CUSTOMER) {
        if at != ip("10.0.0.1") {
            assert_eq!((row.end, row.exclusion_close), (Some(crossing), true));
        }
    }
    assert_eq!(f.closed_by_exclusion().len(), bound.len() - 1);
    assert_eq!(f.decisions(1, &temporary(63)), [ArpDecision::Threshold]);
    let times = NdpExclusion {
        earliest: crossing,
        latest: crossing,
    };
    assert_eq!(f.exclusions(), [(mac_id(1).value, NOON, times)]);
    f.assert_keeps(V);

    // The MAC is excluded for O37 only, and what comes then writes no time.
    f.ndp(1, Claimed, 6);
    f.observed(A, &arp(1, "10.0.0.2"), m(6), m(6));
    assert_eq!(open(&f), [ip("10.0.0.1"), ip("10.0.0.2")]);
    assert_eq!(f.exclusions().len(), 1);

    // Below the limit again, later O37s bind, and a closed binding is not reopened by
    // a `Confirmed`, as one that ended by inactivity is.
    let later = crossing + DAY + HOUR;
    f.observed(A, &ndp(1, &temporary(2), Confirmed), later, later);
    assert_eq!(f.decisions(1, &temporary(2)).last(), Some(&CONFIRMED));
    assert_eq!(f.spans(&temporary(2)), [(t(2), Some(crossing))]);
    f.observed(A, &ndp(1, &temporary(3), Claimed), later, later);
    assert_eq!(
        f.spans(&temporary(3)),
        [(t(3), Some(crossing)), (later, None)]
    );
}

#[test]
fn o20_and_o37_exclude_a_mac_apart() {
    let f = office();
    let v4 = |i: i64| format!("10.0.3.{i}");
    for i in 1..=15 {
        f.enqueue(A, &arp(1, &v4(i)), t(i), t(i));
        f.enqueue(A, &ndp(1, &temporary(i), Claimed), t(i), t(i));
    }
    f.apply(A, NOON);
    let open = |f: &Fixture, kind| {
        let rows = f.binding_rows(CUSTOMER);
        let of_kind = rows
            .iter()
            .filter(|(.., row)| row.evidence_kind == kind_number(kind) && row.end.is_none());
        of_kind.count()
    };
    let both = |f: &Fixture| (open(f, Kind::ArpPair), open(f, Kind::NeighborDiscovery));
    assert_eq!(both(&f), (15, 15));
    // The 16th IPv4 address leaves the IPv6 ones.
    f.observed(A, &arp(1, &v4(16)), t(20), t(20));
    assert_eq!(both(&f), (0, 15));
    assert_eq!(f.exclusions(), []);
    f.observed(A, &ndp(1, &temporary(16), Claimed), t(21), t(21));
    assert_eq!(both(&f), (0, 16));
}

#[test]
fn a_mac_with_more_than_128_addresses_keeps_the_latest() {
    let f = office();
    sweep(&f, 1, 1..=140, 1);
    let rows = f.rows_of(DAI_NDP_MACS, CUSTOMER);
    let [(_, value)] = &rows[..] else {
        panic!("one MAC and no VLAN");
    };
    let seen: ArpMacRow = super::super::super::deserialize(value).unwrap();
    let expected: ArpMacRow = (13..=140).map(|i| (ip(&temporary(i)), t(i))).collect();
    assert_eq!(seen, expected);
    assert_eq!(f.exclusions().len(), 1);
    // One seen earlier than all of them counts, and is not kept.
    f.observed(A, &ndp(1, V, Claimed), t(5), t(5));
    let rows = f.rows_of(DAI_NDP_MACS, CUSTOMER);
    let seen: ArpMacRow = super::super::super::deserialize(&rows[0].1).unwrap();
    assert_eq!(seen, expected);
}

#[test]
fn virtual_router_macs_of_ipv6_bind_nothing() {
    let f = office();
    for (i, claim) in (0..).zip(CLAIMS) {
        let mut body = ndp(1, &temporary(i), claim);
        if let DaiObservationBody::NeighborDiscovery { mac, .. } = &mut body {
            *mac = [0x00, 0x05, 0x73, 0xa0, 0x0f, 1];
        }
        f.observed(A, &body, m(i), m(i));
        let decision = f.decisions(1, &temporary(i));
        assert_eq!(decision, [ArpDecision::VirtualMac]);
    }
    assert!(f.devices().is_empty());
    assert_eq!(f.bindings(), []);
    assert_eq!(f.count(DAI_NDP_MACS), 0);
}

#[test]
fn an_exclusion_is_stored_with_and_without_an_open_binding() {
    // A router answers for 64 addresses: nothing of it is ever bound.
    let f = office();
    for i in 1..=64 {
        let body = of_router(ndp(1, &temporary(i), Confirmed));
        f.enqueue(A, &body, t(i), t(i));
    }
    f.apply(A, NOON);
    assert_eq!((f.bindings().len(), f.closed_by_exclusion().len()), (0, 0));
    let once = |time| NdpExclusion {
        earliest: time,
        latest: time,
    };
    assert_eq!(f.exclusions(), [(mac_id(1).value, NOON, once(t(64)))]);
    for (from, to, expected) in [
        (t(0), t(64) - 1, false),
        (t(0), t(64), true),
        (t(64), t(64), true),
        (t(64), m(90), true),
        (t(64) + 1, m(90), false),
        (m(90), t(0), false),
    ] {
        assert_eq!(f.was_excluded(1, from, to), expected, "{from} {to}");
        assert!(!f.was_excluded(2, from, to));
    }
}

#[test]
fn the_exclusions_of_a_slot_are_one_row() {
    let f = office();
    // Three VLANs, whose addresses count apart, reach the limit in one slot and a
    // fourth one in the next.
    for (vlan, last, slot) in [(7, 200, 0), (8, 100, 0), (9, 290, 0), (10, 400, 300)] {
        for i in 1..=64 {
            let body = on_vlan(ndp(1, &temporary(i), Claimed), vlan);
            f.enqueue(A, &body, t(last - 64 + i), t(last - 64 + i));
        }
        f.apply(A, t(slot));
    }
    let mac = mac_id(1).value;
    let first = NdpExclusion {
        earliest: t(100),
        latest: t(290),
    };
    let second = NdpExclusion {
        earliest: t(400),
        latest: t(400),
    };
    assert_eq!(
        f.exclusions(),
        [(mac.clone(), NOON, first), (mac, m(5), second)]
    );
    // Between the earliest and the latest counts too.
    assert!(f.was_excluded(1, t(150), t(160)));
    assert!(!f.was_excluded(1, t(291), t(399)));
}

#[test]
fn a_late_exclusion_is_stored_at_its_own_time() {
    let f = office();
    sweep(&f, 1, 1..=62, 1);
    f.ndp(1, Claimed, 3);
    // Another device's check of the address much later.
    f.observed(A, &ndp(2, V, Tentative), m(40), m(40));
    f.observed(A, &ndp(1, &temporary(63), Claimed), m(12), m(12));
    let times = NdpExclusion {
        earliest: m(12),
        latest: m(12),
    };
    assert_eq!(f.exclusions(), [(mac_id(1).value, m(10), times)]);
    // The address is recomputed from the close on.
    assert_eq!(f.held(), [(3, 12, 1, false), (40, 100, 2, true)]);
    f.assert_keeps(V);
}

#[test]
fn a_mac_above_the_limit_for_days_is_excluded_once() {
    let f = office();
    for round in 0..12 {
        sweep(&f, 1, 1..=70, round * 6 * 3600);
    }
    assert_eq!(f.exclusions().len(), 1);
    assert!(f.bindings_of(CUSTOMER).iter().all(|bound| bound.2 < t(70)));
}

// ---- `Claimed` ----

#[test]
fn only_claimed_in_two_slots_takes_the_address_of_another_device() {
    let f = office();
    f.ndp(1, Claimed, 0);
    f.ndp(2, Claimed, 1);
    // The same slot, on another VLAN.
    let again = on_vlan(ndp(2, V, Claimed), 7);
    f.observed(A, &again, m(3), m(3));
    assert_eq!(f.held(), [(0, 60, 1, false)]);
    assert_eq!(f.count(DAI_ARP_IPS), 1);
    // Other claims from another slot do not count.
    f.ndp(2, Confirmed, 6);
    f.ndp(2, Tentative, 6);
    assert_eq!(f.held(), [(0, 60, 1, false)]);
    f.ndp(2, Claimed, 12);
    assert_eq!(f.held(), [(0, 12, 1, false), (12, 72, 2, false)]);
    assert_eq!(f.count(DAI_ARP_IPS), 0);
    assert_eq!(f.decisions(2, V).last(), Some(&SWITCHED));
    f.assert_keeps(V);
}

#[test]
fn neither_confirmed_nor_tentative_counts_toward_a_switch() {
    let f = office();
    for (case, claim) in (0..).zip([Confirmed, Tentative]) {
        let c = f.at(&temporary(case));
        c.ndp(1, Claimed, 0);
        c.ndp(2, claim, 1);
        assert!(!c.has_candidate(), "{claim:?}");
        c.ndp(2, Claimed, 6);
        assert_eq!(c.held(), [(0, 60, 1, false)], "{claim:?}");
    }
}

#[test]
fn any_o37_of_the_bound_device_in_between_prevents_a_switch() {
    let f = office();
    for (case, claim) in (0..).zip(CLAIMS) {
        let c = f.at(&temporary(case));
        c.ndp(1, Claimed, 0);
        c.ndp(2, Claimed, 1);
        c.ndp(1, claim, 6);
        assert!(!c.has_candidate(), "{claim:?}");
        c.ndp(2, Claimed, 11);
        assert_eq!(c.held(), [(0, 66, 1, false)], "{claim:?}");
        c.ndp(2, Claimed, 16);
        assert_eq!(c.held(), [(0, 16, 1, false), (16, 76, 2, false)]);
        c.assert_keeps();
    }
}

#[test]
fn a_merged_o37_of_each_claim_extends_what_it_bound() {
    for claim in CLAIMS {
        let f = office();
        f.ndp(1, Claimed, 0);
        f.ndp(2, Claimed, 1);
        f.observed(A, &ndp(1, V, claim), m(2), m(2));
        f.observed(A, &ndp(2, V, Claimed), m(3), m(3));
        // Again, seen longer, by another sensor.
        f.observed(B, &ndp(1, V, claim), m(3), m(4));
        assert_eq!(f.held(), [(0, 64, 1, false)], "{claim:?}");
        assert_eq!(f.count(DAI_ARP_IPS), 0, "{claim:?}");
        assert_eq!(f.device(f.owner(1)).last_seen, Some(m(4)));
        f.assert_keeps(V);
    }
}

// ---- `Confirmed` ----

#[test]
fn a_server_that_only_answers_stays_bound_and_is_bound_again_after_a_silence() {
    let f = office_of_days();
    let hours = |n: i64| 60 * n;
    f.ndp(1, Claimed, 0);
    for n in 1..=8 {
        f.ndp(1, Confirmed, hours(10 * n));
    }
    assert_eq!(f.held(), [(0, hours(104), 1, false)]);
    // Silent for 30 hours: one answer is enough, from its own time on, also of a host
    // that sets the router flag.
    let answer = of_router(ndp(1, V, Confirmed));
    f.observed(A, &answer, m(hours(110)), m(hours(110)));
    let held = [
        (0, hours(104), 1, false),
        (hours(110), hours(134), 1, false),
    ];
    assert_eq!(f.held(), held);
    // That rests on the bindings, not on an earlier `Confirmed`.
    assert_eq!(f.decisions(1, V).last(), Some(&CONFIRMED));
    f.assert_keeps(V);

    // Not after the address was another device's.
    f.ndp(2, Claimed, hours(140));
    f.ndp(1, Confirmed, hours(170));
    assert_eq!(f.held().len(), 3);
    assert_eq!(f.held()[2], (hours(140), hours(164), 2, false));
    f.assert_keeps(V);
}

#[test]
fn a_binding_outlives_the_retention_of_what_opened_it() {
    let f = office_of_days();
    f.update_settings(|settings| settings.history_retention_days = Some(90));
    let hours = |n: i64| 60 * n;
    let (silent, checked, twice) = (temporary(1), temporary(2), temporary(3));
    // One opened after a silence, one after another device's check, and one by a second
    // answer. The first ones had a binding before.
    f.at(&silent).ndp(1, Claimed, 0);
    f.at(&checked).ndp(1, Claimed, 0);
    f.at(&checked).ndp(2, Tentative, hours(25));
    f.at(&twice).ndp(1, Confirmed, hours(30) - 6);
    for n in 0..120 {
        for addr in [&silent, &checked, &twice] {
            f.at(addr).ndp(1, Confirmed, hours(30 + 20 * n));
        }
    }
    let end = hours(30 + 20 * 119 + 24);
    assert_eq!(f.held_at(&silent).len(), 2);
    assert_eq!(f.held_at(&checked).len(), 3);
    f.retention(m(hours(24 * 98)));
    for addr in [&silent, &checked, &twice] {
        assert_eq!(f.held_at(addr), [(hours(30), end, 1, false)]);
        f.assert_keeps(addr);
        // Late evidence of another device changes nothing either.
        f.at(addr).ndp(3, Tentative, hours(24 * 97));
        assert_eq!(f.held_at(addr), [(hours(30), end, 1, false)]);
    }
}

#[test]
fn an_address_never_claimed_takes_confirmed_in_two_slots() {
    let f = office();
    f.ndp(1, Confirmed, 1);
    let again = on_vlan(ndp(1, V, Confirmed), 7);
    f.observed(A, &again, m(3), m(3));
    assert_eq!(f.held(), []);
    // The device is there, and was not seen using the address since.
    assert_eq!(f.device(f.owner(1)).last_seen, Some(m(1)));
    // Another MAC does not count, nor does another claim of the same.
    f.ndp(2, Confirmed, 6);
    assert_eq!(f.held(), []);
    f.ndp(1, Confirmed, 7);
    assert_eq!(f.held(), [(7, 67, 1, false)]);
    assert_eq!(f.decisions(1, V), [CONFIRMED, CONFIRMED, OPENED]);
    f.assert_keeps(V);

    // Up to an hour apart.
    for (case, (time, binds)) in (0..).zip([(61, true), (62, false)]) {
        let c = f.at(&temporary(case));
        c.ndp(1, Confirmed, 1);
        c.ndp(1, Confirmed, time);
        assert_eq!(!c.held().is_empty(), binds, "{time}");
    }
}

#[test]
fn a_router_that_answers_for_another_is_never_bound() {
    let f = office();
    for time in [1, 6, 11] {
        let body = of_router(ndp(1, V, Confirmed));
        f.observed(A, &body, m(time), m(time));
    }
    assert_eq!(f.held(), []);
    // Nor do its answers count for one without the flag.
    f.ndp(1, Confirmed, 16);
    assert_eq!(f.held(), []);
    f.ndp(1, Confirmed, 21);
    assert_eq!(f.held(), [(21, 81, 1, false)]);

    // Nor does an answer with the flag open one after an answer without it.
    let c = f.at(&temporary(1));
    c.ndp(1, Confirmed, 1);
    c.observed(&of_router(ndp(1, &c.addr, Confirmed)), 6);
    assert_eq!(c.held(), []);
    c.ndp(1, Confirmed, 11);
    assert_eq!(c.held(), [(11, 71, 1, false)]);
    c.assert_keeps();
}

#[test]
fn confirmed_never_replaces_an_unmarked_binding_of_another_device() {
    let f = office();
    f.ndp(1, Claimed, 0);
    for time in [5, 10, 15, 20] {
        f.ndp(2, Confirmed, time);
    }
    assert_eq!(f.held(), [(0, 60, 1, false)]);
    assert_eq!(f.decisions(2, V), [CONFIRMED; 4]);
    assert_eq!(f.device(f.owner(2)).last_seen, Some(m(5)));
}

#[test]
fn confirmed_closes_a_tentative_binding_of_another_device() {
    let f = office();
    // MAC 1 never had the address.
    let c = f.at(&temporary(1));
    c.ndp(2, Tentative, 0);
    c.ndp(1, Confirmed, 5);
    assert_eq!(c.held(), [(0, 5, 2, true)]);
    c.ndp(1, Confirmed, 10);
    assert_eq!(c.held(), [(0, 5, 2, true), (10, 70, 1, false)]);
    c.assert_keeps();

    // It had it before, and gets it back at once: the tentative binding does not
    // count as the last one.
    let c = f.at(&temporary(2));
    c.ndp(1, Claimed, 0);
    c.ndp(2, Tentative, 70);
    c.ndp(1, Confirmed, 75);
    let held = [(0, 60, 1, false), (70, 75, 2, true), (75, 135, 1, false)];
    assert_eq!(c.held(), held);
    assert_eq!(c.decisions(1), [EVIDENCE, CONFIRMED]);
    c.assert_keeps();

    // So it does if it comes at the very time of the other's check, or before.
    let c = f.at(&temporary(3));
    c.ndp(1, Claimed, 0);
    c.ndp(2, Tentative, 70);
    c.ndp(1, Confirmed, 70);
    let held = c.held();
    assert_eq!((held[0], held.len()), ((0, 60, 1, false), 2));
    assert_eq!(held[1], (70, 130, 1, false));
    c.assert_keeps();
}

// ---- `Tentative` ----

#[test]
fn a_binding_only_tentative_opened_goes_to_the_first_claimed() {
    let f = office();
    f.ndp(1, Tentative, 0);
    assert_eq!(f.held(), [(0, 60, 1, true)]);
    // Another check changes nothing, and does not count for one that claims.
    f.ndp(2, Tentative, 1);
    assert_eq!(f.held(), [(0, 60, 1, true)]);
    f.ndp(1, Tentative, 5);
    assert_eq!(f.held(), [(0, 65, 1, true)]);
    f.ndp(2, Claimed, 6);
    assert_eq!(f.held(), [(0, 6, 1, true), (6, 66, 2, false)]);
    // No earlier sighting decided it.
    assert_eq!(f.decisions(2, V), [EVIDENCE; 2]);
    assert_eq!(f.count(DAI_ARP_IPS), 0);
    f.assert_keeps(V);
    // It has the address for good: no claim of the first one takes it at once.
    for claim in CLAIMS {
        f.ndp(1, claim, 10);
    }
    assert_eq!(f.held(), [(0, 6, 1, true), (6, 66, 2, false)]);
}

#[test]
fn claimed_and_confirmed_remove_the_tentative_mark() {
    let f = office();
    let claims = [(Claimed, false), (Confirmed, false), (Tentative, true)];
    for (case, (claim, tentative)) in (0..).zip(claims) {
        let c = f.at(&temporary(case));
        c.ndp(1, Tentative, 0);
        c.ndp(1, claim, 5);
        assert_eq!(c.held(), [(0, 65, 1, tentative)], "{claim:?}");
        // A `Tentative` after it leaves the mark as it is.
        c.ndp(1, Tentative, 6);
        assert_eq!(c.held(), [(0, 66, 1, tentative)], "{claim:?}");
        c.ndp(2, Claimed, 7);
        assert_eq!(c.held().len(), if tentative { 2 } else { 1 }, "{claim:?}");
        c.assert_keeps();
    }
}

// ---- Bindings of other kinds ----

/// The addresses the tests with strong evidence share a fixture over.
const CASES: [&str; 6] = [
    "fd00::11", "fd00::12", "fd00::13", "fd00::14", "fd00::15", "fd00::16",
];

/// Returns the strong evidence `nth` of MAC 9 at `addr` at minute `time`, an O27 in a
/// session of its own.
fn strong(nth: usize, addr: &'static str, time: i64) -> DaiObservationBody {
    match nth {
        0 => Lease {
            secs: Some(3600),
            ..Lease::ack(m(time), addr, 9)
        }
        .body(),
        1 => kind_tests::dhcpv6(m(time), addr, None),
        _ => {
            let mut body = radius_tests::radius(m(time), DaiAcctStatus::Start, Some(addr));
            if let DaiObservationBody::RadiusSession {
                calling_mac,
                session_id,
                ..
            } = &mut body
            {
                *session_id = addr.to_string();
                *calling_mac = Some([0x02, 0, 0, 0, 0, 9]);
            }
            body
        }
    }
}

const STRONG_KINDS: [Kind; 3] = [Kind::DhcpLease, Kind::Dhcpv6Lease, Kind::RadiusSession];

#[test]
fn no_claim_changes_a_strong_binding() {
    for (nth, kind) in (0..).zip(STRONG_KINDS) {
        let f = office();
        // The device of MAC 9.
        f.applied(A, &Lease::ack(m(-20), "10.0.0.9", 9));
        let cases = CLAIMS
            .into_iter()
            .flat_map(|claim| [(claim, 9), (claim, 2)]);
        for (addr, (claim, n)) in CASES.into_iter().zip(cases) {
            let c = f.at(addr);
            c.observed(&strong(nth, addr, 0), 0);
            let before = f.binding(addr, m(0));
            assert_eq!(before.evidence_kind, kind_number(kind));
            for time in [6, 12, 18] {
                c.ndp(n, claim, time);
            }
            let context = format!("{kind:?} {claim:?} {n}");
            assert_eq!(f.binding(addr, m(0)), before, "{context}");
            assert_eq!(f.spans(addr).len(), 1, "{context}");
            c.assert_keeps();
        }
        // Its own device was seen, another one not since it was created.
        assert_eq!(f.device(f.owner(9)).last_seen, Some(m(18)));
        assert_eq!(f.device(f.owner(2)).last_seen, Some(m(6)));
    }
}

#[test]
fn strong_evidence_replaces_an_o37_binding() {
    for (nth, kind) in (0..).zip(STRONG_KINDS) {
        let f = office();
        f.applied(A, &Lease::ack(m(-20), "10.0.0.9", 9));
        let cases = [Claimed, Tentative]
            .into_iter()
            .flat_map(|claim| [(claim, 9), (claim, 2)]);
        for (addr, (claim, n)) in CASES.into_iter().zip(cases) {
            let c = f.at(addr);
            c.ndp(n, claim, 0);
            c.observed(&strong(nth, addr, 6), 6);
            assert_eq!(f.spans(addr), [(m(0), Some(m(6))), (m(6), None)]);
            let row = f.binding(addr, m(6));
            assert_eq!(row.evidence_kind, kind_number(kind));
            assert_eq!((row.device, row.tentative), (f.owner(9), false));
            c.assert_keeps();
        }
    }
}

#[test]
fn a_verified_o4_neither_attaches_to_an_o37_binding_nor_extends_it() {
    for claim in [Claimed, Tentative] {
        let f = office();
        f.ndp(1, claim, 0);
        f.observed(A, &verified(V, "host1$"), m(5), m(6));
        assert_eq!(f.held(), [(0, 60, 1, claim == Tentative)]);
        let device = f.device(f.owner(1));
        assert_eq!(device.identifiers, [mac_id(1)]);
        assert_eq!(device.last_seen, Some(m(6)));
        f.assert_keeps(V);
    }
}

// ---- Recomputation ----

#[test]
fn late_evidence_replays_a_recorded_switch() {
    // Before the switch, between its two sightings, and after it.
    let f = office();
    let evidence = [
        (0, Tentative),
        (3, Tentative),
        (8, Confirmed),
        (14, Tentative),
    ];
    for (case, (late, claim)) in (0..).zip(evidence) {
        let c = f.at(&temporary(case));
        c.ndp(1, Claimed, 1);
        c.ndp(2, Claimed, 6);
        c.ndp(2, Claimed, 11);
        let held = [(1, 11, 1, false), (11, 71, 2, false)];
        assert_eq!(c.held(), held);
        c.ndp(3, claim, late);
        if late == 0 {
            // The new device checked the address first; the one that used it took it.
            assert_eq!(c.held()[0], (0, 1, 3, true));
            assert_eq!(c.held()[1..], held);
        } else {
            assert_eq!(c.held(), held, "{late}");
        }
        assert_eq!(c.decisions(2), [EVIDENCE, SWITCHED]);
        c.assert_keeps();
    }
}

#[test]
fn late_evidence_replays_a_binding_opened_by_two_confirmed() {
    let evidence = [
        // The last binding was tentative, or none.
        (0, Tentative, vec![(0, 1, 3, true), (6, 66, 1, false)]),
        (3, Tentative, vec![(3, 6, 3, true), (6, 66, 1, false)]),
        // Another device uses the address: it stays with that.
        (3, Claimed, vec![(3, 63, 3, false)]),
        (4, Confirmed, vec![(6, 66, 1, false)]),
        (9, Claimed, vec![(6, 66, 1, false)]),
    ];
    let f = office();
    for (case, (late, claim, held)) in (0..).zip(evidence) {
        let c = f.at(&temporary(case));
        c.ndp(1, Confirmed, 1);
        c.ndp(1, Confirmed, 6);
        assert_eq!(c.held(), [(6, 66, 1, false)]);
        c.ndp(3, claim, late);
        assert_eq!(c.held(), held, "{late} {claim:?}");
        // What was recorded stays.
        assert_eq!(c.decisions(1), [CONFIRMED, OPENED]);
        c.assert_keeps();
    }
}

#[test]
fn late_evidence_replays_an_exclusion() {
    for (late, binds) in [(1, true), (6, false)] {
        let f = office();
        f.ndp(1, Claimed, 2);
        sweep(&f, 1, 1..=62, 130);
        f.observed(A, &ndp(1, &temporary(63), Claimed), m(4), m(4));
        f.ndp(1, Claimed, 7);
        assert_eq!(f.held(), [(2, 4, 1, false)]);
        f.ndp(2, Tentative, late);
        let other = if binds {
            (1, 2, 2, true)
        } else {
            (6, 66, 2, true)
        };
        let mut expected = vec![(2, 4, 1, false), other];
        expected.sort_unstable();
        assert_eq!(f.held(), expected);
        f.assert_keeps(V);
    }
}

#[test]
fn a_late_o37_is_decided_in_its_place() {
    let f = office();
    for (case, claim) in (0..).zip(CLAIMS) {
        let c = f.at(&temporary(case));
        c.ndp(1, Claimed, 0);
        c.ndp(2, Claimed, 1);
        c.ndp(1, Claimed, 30);
        // The bound device's own, late, whatever it says.
        c.ndp(1, claim, 15);
        assert_eq!(c.held(), [(0, 90, 1, false)], "{claim:?}");
        c.assert_keeps();
    }
    // The second `Confirmed` arrives before the first.
    f.ndp(1, Confirmed, 6);
    f.ndp(1, Confirmed, 1);
    assert_eq!(f.held(), []);
    f.ndp(1, Confirmed, 11);
    assert_eq!(f.held(), [(11, 71, 1, false)]);
    f.assert_keeps(V);
}

#[test]
fn o37s_of_one_time_are_recomputed_alike() {
    // Their order is that of their hashes. A `Confirmed` that opens nothing is not taken
    // for what started the binding of the other one, also once that is not tentative.
    let f = office();
    let mut case = 0;
    for (n, claim) in (1..=8).flat_map(|n| CLAIMS.map(|claim| (n, claim))) {
        for confirmed_first in [true, false] {
            let c = f.at(&temporary(case));
            case += 1;
            let mut claims = [Confirmed, claim];
            if !confirmed_first {
                claims.reverse();
            }
            for (at, claim) in (7..).zip(claims) {
                c.observed(&on_vlan(ndp(n, &c.addr, claim), at), 0);
            }
            c.assert_keeps();
            let bound = c.held();
            if claim == Confirmed {
                assert_eq!(bound, []);
                continue;
            }
            assert_eq!(bound.len(), 1);
            c.ndp(n, Confirmed, 10);
            assert_eq!(c.held(), [(0, 70, n, false)]);
            c.assert_keeps();
            // A late `Claimed` of another device takes only what was tentative then.
            c.ndp(9, Claimed, 5);
            let taken = c.held().len() == 2;
            assert_eq!(taken, bound[0].3, "{n} {claim:?}");
            c.assert_keeps();
        }
    }
}

#[test]
fn an_o37_at_the_time_of_a_switch_is_recomputed_alike() {
    // The bound device is seen at the very time another one takes the address. Which
    // comes first goes by their hashes, and the evidence arrives in either order.
    let f = office();
    let cases = (1..=8).flat_map(|n| [(n, true), (n, false)]);
    for (case, (n, taker_first)) in (0..).zip(cases) {
        let c = f.at(&temporary(case));
        c.ndp(n, Claimed, 0);
        c.ndp(9, Claimed, 6);
        let mut both = [9, n];
        if !taker_first {
            both.reverse();
        }
        for n in both {
            c.ndp(n, Claimed, 12);
        }
        c.assert_keeps();
    }
}

#[test]
fn any_sequence_of_o37s_is_recomputed_alike() {
    let f = office();
    for case in 0..16 {
        let c = f.at(&temporary(case));
        let seed = u64::try_from(case).unwrap() + 1;
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut below = |limit: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % limit
        };
        let mut time = 0;
        for _ in 0..30 {
            // Mostly in order, sometimes up to half an hour late.
            time += [0, 1, 4, 5, 9, 70][usize::try_from(below(6)).unwrap()];
            let late = if below(4) == 0 { below(30) } else { 0 };
            let at = (time - i64::try_from(late).unwrap()).max(0);
            let claim = CLAIMS[usize::try_from(below(3)).unwrap()];
            let n = u8::try_from(1 + below(3)).unwrap();
            let mut body = ndp(n, &c.addr, claim);
            if claim == Confirmed && below(4) == 0 {
                body = of_router(body);
            }
            c.observed(&body, at);
        }
        assert_ne!(c.held(), []);
        c.assert_keeps();
    }
}

// ---- The creation cap ----

#[test]
fn o20_and_o37_share_the_creation_cap() {
    let f = office();
    let mac = |i: u8| [0x02, 0, 0, 1, 0, i];
    let of = |i: u8, by_arp: bool| {
        if by_arp {
            return DaiObservationBody::ArpPair {
                mac: mac(i),
                ip: ip(&format!("10.1.0.{i}")),
                vlan: None,
                gratuitous: false,
            };
        }
        let mut body = ndp(1, &temporary(i.into()), CLAIMS[usize::from(i) % 3]);
        if let DaiObservationBody::NeighborDiscovery { mac: of, .. } = &mut body {
            *of = mac(i);
        }
        body
    };
    for i in 1..=200 {
        f.enqueue(A, &of(i, i % 2 == 0), t(i.into()), t(i.into()));
    }
    f.apply(A, NOON);
    assert_eq!(f.devices().len(), 200);
    assert_eq!(f.counter(CUSTOMER, DaiCounterKind::ArpDeviceCapExceeded), 0);
    for i in 201..=206 {
        f.enqueue(A, &of(i, i > 203), t(i.into()), t(i.into()));
    }
    f.apply(A, NOON);
    assert_eq!(f.devices().len(), 200);
    assert_eq!(f.counter(CUSTOMER, DaiCounterKind::ArpDeviceCapExceeded), 6);
    for i in 201..=203 {
        let decision = f.decisions(i, &temporary(i.into()));
        assert_eq!(decision, [ArpDecision::Capped]);
        assert_eq!(f.spans(&temporary(i.into())), []);
    }
}

// ---- Retention, deletion and backup ----

#[test]
fn retention_expires_the_o37_state() {
    let f = office();
    f.observed(A, &ndp(1, V, Claimed), m(0), m(0));
    f.observed(A, &ndp(1, &temporary(200), Claimed), m(9), m(9));
    let counted = |f: &Fixture| -> usize {
        let rows = f.rows_of(DAI_NDP_MACS, CUSTOMER);
        let of = |value: &[u8]| super::super::super::deserialize::<ArpMacRow>(value).unwrap();
        rows.iter().map(|(_, value)| of(value).len()).sum()
    };
    f.retention(m(0) + DAY);
    assert_eq!(counted(&f), 2);
    f.retention(m(0) + DAY + 1);
    assert_eq!(counted(&f), 1);
    f.retention(m(9) + DAY + 1);
    assert_eq!(f.count(DAI_NDP_MACS), 0);

    // An exclusion is kept for the history period of the customer, by its latest
    // time.
    drop(f);
    let f = office();
    f.update_settings(|settings| settings.history_retention_days = Some(90));
    for (vlan, last) in [(7, 100), (8, 200)] {
        for i in 1..=64 {
            let body = on_vlan(ndp(1, &temporary(i), Claimed), vlan);
            f.enqueue(A, &body, t(last - 64 + i), t(last - 64 + i));
        }
    }
    f.apply(A, NOON);
    assert_eq!(f.exclusions().len(), 1);
    f.retention(t(200) + 90 * DAY);
    assert_eq!(f.exclusions().len(), 1);
    f.retention(t(200) + 90 * DAY + 1);
    assert_eq!(f.exclusions(), []);
}

#[test]
fn a_customer_deletion_erases_the_o37_state_also_what_is_written_meanwhile() {
    let f = office();
    let state = [DAI_NDP_MACS, DAI_NDP_EXCLUSIONS];
    sweep(&f, 1, 1..=64, 1);
    let written = state.map(|family| f.rows_of(family, CUSTOMER));
    assert!(written.iter().all(|rows| rows.len() == 1));
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert!(state.iter().all(|family| f.count(family) == 0));

    // Rows a writer adds after its first pass go with the last one.
    let cf = |family| f.db().cf_handle(family).unwrap();
    for (family, rows) in state.iter().zip(&written) {
        for (key, value) in rows {
            f.db().put_cf(cf(family), key, value).unwrap();
        }
    }
    f.dai().delete_remaining_device_rows(CUSTOMER).unwrap();
    assert!(state.iter().all(|family| f.count(family) == 0));
}

#[test]
fn a_backup_keeps_the_o37_state() {
    let mut f = office();
    sweep(&f, 1, 1..=64, 1);
    f.ndp(2, Claimed, 2);
    f.ndp(3, Claimed, 3);
    let families = [
        DAI_NDP_MACS,
        DAI_NDP_EXCLUSIONS,
        DAI_ARP_IPS,
        DAI_ARP_CREATIONS,
    ];
    let before = families.map(|family| f.rows(family));
    assert!(before.iter().all(|rows| !rows.is_empty()));
    assert_eq!(f.count(DAI_ARP_MACS), 0);
    Rc::get_mut(&mut f.store).unwrap().backup(true, 1).unwrap();
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert!(families.iter().all(|family| f.count(family) == 0));
    Rc::get_mut(&mut f.store)
        .unwrap()
        .restore_from_latest_backup()
        .unwrap();
    assert_eq!(families.map(|family| f.rows(family)), before);
}
