//! Tests of the bindings the reports of endpoints make: which addresses count
//! and when, the stored rows, what confirms them, the rules of the bindings, and
//! what late evidence, merges, splits and detachments make of them.

use review_protocol::types::{DaiAcctStatus, DaiDhcpv6Msg, DaiNeighborClaim};

use super::super::super::super::super::{
    binding::Bindings,
    device::{ArpDecision, EvidenceRow, decode_evidence_key},
    endpoint_binding::APPLY_DELAY,
    host_evidence::{HostEvidenceBody, HostEvidenceRow, Report, RowEnd, decode_host_evidence_key},
    mac_choice::MacChoice,
    observation::DaiCounterKind,
};
use super::super::super::super::{
    arp_tests::arp,
    kind_tests::dhcpv6,
    ndp_tests::{CLAIMS, ndp},
    radius_tests::radius,
};
use super::*;
use crate::{
    DaiDeviceDetail, DaiResolveOptions, DaiSharedIpEntry, HostNetworkGroup,
    tables::{DAI_EVIDENCE, DAI_HOST_EVIDENCE, DAI_IP_STATE},
};

mod answer_tests;
mod duid_tests;
mod late_tests;
mod neighbor_tests;
mod resolve_tests;
mod shared_tests;
mod step_tests;

/// The address most tests are about.
const X: &str = "10.0.0.50";
/// Another one.
const Y: &str = "10.0.0.51";
/// The number of an `EndpointReport`.
const SELF: Kind = Kind::EndpointReport;

// ---- Helpers ----

/// An interface of an endpoint: its type, the number of its MAC and address, and
/// whether that is given by DHCP and on the default route.
#[derive(Clone, Copy)]
struct Nic {
    kind: &'static str,
    mac: u8,
    address: &'static str,
    dhcp: Option<bool>,
    default_route: Option<bool>,
}

/// A wired interface with an address of DHCP.
const fn wired(mac: u8, address: &'static str) -> Nic {
    Nic {
        kind: LAN,
        mac,
        address,
        dhcp: Some(true),
        default_route: Some(true),
    }
}

/// A wired interface with a static address.
const fn fixed(mac: u8, address: &'static str) -> Nic {
    Nic {
        dhcp: Some(false),
        ..wired(mac, address)
    }
}

fn nic_rows(rows: &[Nic]) -> DaiHostRows {
    DaiHostRows::Interface(
        (0..)
            .zip(rows)
            .map(|(nth, nic)| DaiHostInterfaceRow {
                name: format!("if{nth}"),
                r#type: Some(nic.kind.to_string()),
                mac: Some(if nic.kind == WLAN {
                    wlan(nic.mac)
                } else {
                    lan(nic.mac)
                }),
                up: Some(true),
                address: Some(ip(nic.address)),
                prefix_len: Some(24),
                dhcp: nic.dhcp,
                default_route: nic.default_route,
            })
            .collect(),
    )
}

/// A stored row: its endpoint, first and last minute, whether it is confirmed,
/// and why it is not continued.
type Row = (u128, i64, i64, bool, Option<RowEnd>);

/// A binding: its start and effective end in minutes, the kind of its evidence,
/// and its device.
type Held = (i64, i64, Kind, Uuid);

fn minute(time: i64) -> i64 {
    assert_eq!((time - NOON) % MINUTE, 0, "not a whole minute");
    (time - NOON) / MINUTE
}

/// Returns [`world`] with a default site and `10.0.0.0/8`, `192.168.0.0/16` and
/// `fd00::/8` as the internal networks of [`CUSTOMER`].
fn office() -> World {
    let w = world();
    w.store.ensure_default_site(CUSTOMER).unwrap();
    let networks = ["10.0.0.0/8", "192.168.0.0/16", "fd00::/8"];
    let group = HostNetworkGroup::new(
        Vec::new(),
        networks.map(|net| net.parse().unwrap()).to_vec(),
        Vec::new(),
    );
    let network = OwnedNetwork {
        name: "intranet".to_string(),
        network_type: NetworkType::Intranet,
        group,
    };
    w.store
        .customer_networks_map()
        .replace(CUSTOMER, 1, vec![network])
        .unwrap();
    w
}

impl World {
    fn site(&self) -> String {
        self.store.ensure_default_site(CUSTOMER).unwrap()
    }

    /// Stores the interface table of endpoint `n` taken at minute `time`.
    fn nics(&self, n: u128, rows: &[Nic], time: i64) {
        store_table(
            &self.dai(),
            &table_of(n, nic_rows(rows), "", m(time)),
            m(time),
        );
    }

    /// Makes endpoint `n` a device with the interfaces `rows` at minute `time`,
    /// before it reports any address.
    fn joins(&mut self, n: u128, rows: &[Nic], time: i64) -> Uuid {
        self.nics(n, rows, time);
        self.alive(n, m(time));
        self.device_of(n).unwrap()
    }

    /// Makes endpoint `n` a Windows server with the static address [`X`].
    fn server(&mut self, n: u128, mac: u8, time: i64) -> Uuid {
        self.os_table(n, "member_server", "corp.example", "srv", m(time));
        self.joins(n, &[fixed(mac, X)], time)
    }

    /// Has endpoint `n` confirm its interface table at minute `time`.
    fn same_nics(&self, n: u128, time: i64) {
        self.confirmed(n, DaiHostTable::Interface, m(time));
    }

    /// Records that endpoint `n` reported `addr` from minute `from` to `to`.
    fn told(&self, n: u128, addr: &str, from: i64, to: i64) {
        self.had(n, addr, m(from), m(to));
    }

    /// Processes the endpoints at the minute at which reports of `time` apply.
    fn apply_at(&mut self, endpoints: &[u128], time: i64) {
        self.process(endpoints, m(time) + APPLY_DELAY);
    }

    /// Has endpoint `n` report `addr` every five minutes from minute `from` to
    /// `to`, each report being applied 15 minutes later, in time.
    fn reports(&mut self, n: u128, addr: &str, from: i64, to: i64) {
        self.reports_since(n, addr, from, from, to);
    }

    /// Continues the period of `addr` that began at minute `first` from minute
    /// `from` on.
    fn reports_since(&mut self, n: u128, addr: &str, first: i64, from: i64, to: i64) {
        for time in (from..=to).step_by(5) {
            self.told(n, addr, first, time);
            self.apply_at(&[n], time);
        }
    }

    /// Applies an ARP observation of MAC `mac` at `addr` at minute `time`.
    fn arp(&self, mac: u8, addr: &str, time: i64) {
        self.observed(A, &arp(mac, addr), m(time), m(time));
    }

    fn rows_at(&self, addr: &str) -> Vec<Row> {
        self.rows_of(DAI_HOST_EVIDENCE, CUSTOMER)
            .into_iter()
            .filter_map(|(key, value)| {
                let (_, _, at, first) = decode_host_evidence_key(&key).unwrap();
                let row: HostEvidenceRow = deserialize(&value).unwrap();
                let HostEvidenceBody::EndpointReport {
                    endpoint,
                    confirmed,
                    end,
                    ..
                } = row.body
                else {
                    return None;
                };
                (at == ip(addr)).then(|| {
                    let n = endpoint.as_u128();
                    (n, minute(first), minute(row.last), confirmed, end)
                })
            })
            .collect()
    }

    fn held(&self, addr: &str) -> Vec<Held> {
        let held: Vec<Held> = self
            .binding_rows(CUSTOMER)
            .into_iter()
            .filter(|(_, at, ..)| *at == ip(addr))
            .map(|(_, _, start, row)| {
                let kind = kind_from_number(row.evidence_kind).unwrap();
                (minute(start), minute(row.effective_end()), kind, row.device)
            })
            .collect();
        assert!(
            held.windows(2).all(|pair| pair[0].1 <= pair[1].0),
            "{held:?}"
        );
        held
    }

    /// Returns the kind and the device of the binding in effect at a minute.
    fn holder_at(&self, addr: &str, time: i64) -> Option<(Kind, Uuid)> {
        self.held(addr)
            .into_iter()
            .find(|(start, end, ..)| (*start..*end).contains(&time))
            .map(|(_, _, kind, device)| (kind, device))
    }

    fn device_at(&self, addr: &str, time: i64) -> Option<Uuid> {
        self.holder_at(addr, time).map(|(_, device)| device)
    }

    /// Recomputes the bindings of `addr` at the default site from the start.
    fn recompute_at(&self, addr: &str) {
        self.recompute_from(addr, i64::MIN);
    }

    /// Recomputes the bindings of `addr` at the default site as for late evidence at
    /// `time`.
    fn recompute_from(&self, addr: &str, time: i64) {
        let site = self.site();
        let dai = self.dai();
        dai.write(|txn| {
            let lock = dai.lock_ip_state(txn, CUSTOMER, &site, ip(addr))?;
            let stored = dai.bindings_in(txn, CUSTOMER, &site, ip(addr))?;
            let mut current = Bindings(stored.clone(), Vec::new());
            let address = (site.as_str(), ip(addr));
            dai.replay_bindings(txn, CUSTOMER, address, &mut current, time, NOON)?;
            dai.write_bindings(txn, CUSTOMER, &site, ip(addr), &stored, &current.0)?;
            dai.write_ip_state(txn, &lock)
        })
        .unwrap();
    }

    /// Asserts that a recomputation gives the same bindings, moving no boundary
    /// by more than 15 minutes.
    fn assert_recomputes(&self, addr: &str) {
        let before = self.held(addr);
        self.recompute_at(addr);
        let after = self.held(addr);
        assert_alike(&before, &after);
        self.recompute_at(addr);
        assert_eq!(self.held(addr), after, "a second recomputation");
    }

    /// Returns the minute and `switched` of each O20 of MAC `mac` at `addr`.
    fn switched(&self, mac: u8, addr: &str) -> Vec<(i64, bool)> {
        self.rows_of(DAI_EVIDENCE, CUSTOMER)
            .into_iter()
            .filter_map(|(key, value)| {
                let key = decode_evidence_key(&key).unwrap();
                let row: EvidenceRow = deserialize(&value).unwrap();
                let ours = key.ip == ip(addr) && row.body == arp(mac, addr);
                match row.arp {
                    Some(ArpDecision::Evidence { switched }) if ours => {
                        Some((minute(row.first_seen), switched))
                    }
                    _ => None,
                }
            })
            .collect()
    }

    /// Returns the minute, the kind and the result of each evidence row at `addr`,
    /// by time.
    fn results(&self, addr: &str) -> Vec<(i64, Kind, Option<MacChoice>)> {
        let mut results: Vec<_> = self
            .rows_of(DAI_EVIDENCE, CUSTOMER)
            .into_iter()
            .filter_map(|(key, value)| {
                let key = decode_evidence_key(&key).unwrap();
                let row: EvidenceRow = deserialize(&value).unwrap();
                (key.ip == ip(addr) && row.exclusion_end.is_none())
                    .then(|| (minute(row.time()), key.kind, row.choice))
            })
            .collect();
        results.sort_by_key(|(time, ..)| *time);
        results
    }

    /// Returns the answer for `addr` over the minutes `from` to `to` as of minute
    /// `now`, with an explanation, which is all that differs without one.
    fn answered(&self, addr: &str, (from, to): (i64, i64), now: i64) -> DaiResolveAnswer {
        let item = window(None, addr, m(from), m(to));
        let [explained, plain] = [true, false].map(|with_explanation| {
            let options = DaiResolveOptions {
                with_explanation,
                ..DaiResolveOptions::default()
            };
            self.store
                .dai_resolve(CUSTOMER, std::slice::from_ref(&item), options, m(now))
                .unwrap()
                .remove(0)
                .unwrap()
        });
        let without = DaiResolveAnswer {
            explanation: None,
            ..explained.clone()
        };
        assert_eq!(plain, without);
        explained
    }

    /// Returns the detail of `device` as of `now`.
    fn detail_at(&self, device: Uuid, now: i64) -> DaiDeviceDetail {
        self.store
            .dai_device(CUSTOMER, device, now)
            .unwrap()
            .unwrap()
    }

    /// Returns the start minute of each binding of `device` at `addr`, by start, and
    /// whether the detail of the device marks it.
    fn marks_of(&self, device: Uuid, addr: &str) -> Vec<(i64, bool)> {
        let history = self.detail_at(device, NOON).ip_history;
        let of_addr = history.iter().rev().filter(|it| it.ip == ip(addr));
        of_addr
            .map(|it| (minute(it.start), it.shared_adapter))
            .collect()
    }

    fn unused(&self) -> u64 {
        self.dai()
            .counter(CUSTOMER, DaiCounterKind::ReportNotUsed, today())
    }

    fn share(&self, addrs: &[&str], time: i64) {
        let entries: Vec<_> = addrs
            .iter()
            .map(|addr| DaiSharedIpEntry {
                site: self.site(),
                ip: ip(addr),
                memo: String::new(),
                owner_device: None,
            })
            .collect();
        let revision = self.store.dai_shared_ips(CUSTOMER).unwrap().revision;
        self.dai()
            .replace_shared_ips(CUSTOMER, revision, &entries, m(time))
            .unwrap();
    }
}

fn today() -> i32 {
    date_of(NOON).unwrap()
}

/// Asserts that `a` and `b` have the same bindings, with no boundary more than 15
/// minutes apart.
fn assert_alike(a: &[Held], b: &[Held]) {
    let same = a.len() == b.len()
        && a.iter().zip(b).all(|(a, b)| {
            (a.2, a.3) == (b.2, b.3) && (a.0 - b.0).abs() <= 15 && (a.1 - b.1).abs() <= 15
        });
    assert!(same, "{a:?}\n{b:?}");
}

/// Returns an O31 Reply for MAC `mac` with a lifetime of `secs`.
fn reply(mac: u8, addr: &str, time: i64, secs: u32) -> DaiObservationBody {
    let mut body = dhcpv6(m(time), addr, None);
    if let DaiObservationBody::Dhcpv6Lease {
        msg,
        duid_mac,
        valid_lifetime,
        ..
    } = &mut body
    {
        *msg = DaiDhcpv6Msg::Reply;
        *duid_mac = Some(lan(mac));
        *valid_lifetime = secs;
    }
    body
}

/// Returns an O27 for MAC `mac`.
fn session(mac: u8, addr: &str, time: i64, status: DaiAcctStatus) -> DaiObservationBody {
    let mut body = radius(m(time), status, Some(addr));
    if let DaiObservationBody::RadiusSession { calling_mac, .. } = &mut body {
        *calling_mac = Some(lan(mac));
    }
    body
}

/// Returns an O1 ACK for MAC `mac` with a lease of `secs`.
fn lease(mac: u8, addr: &'static str, time: i64, secs: u32) -> Lease {
    Lease {
        secs: Some(secs),
        ..Lease::ack(m(time), addr, mac)
    }
}

// ---- The bindings ----

#[test]
fn reports_bind_an_address_nothing_else_covers() {
    let mut w = office();
    let device = w.joins(1, &[wired(1, X)], 0);
    w.reports(1, X, 10, 100);
    // No sensor saw it, and it is no server.
    assert_eq!(w.rows_at(X), [(1, 10, 90, false, None)]);
    assert_eq!(w.held(X), [(10, 150, SELF, device)]);
    let site = w.site();
    let row = w.binding(X, m(10));
    assert_eq!(row.evidence_identifier, endpoint_id(1));
    assert_eq!((row.end, row.lease_end, row.server_id), (None, None, None));
    assert_eq!(w.bindings()[0].0, site);
    w.assert_recomputes(X);
    // Retention gives it an estimated end, and a report removes that again.
    w.retention(m(151));
    let row = w.binding(X, m(10));
    assert_eq!((row.end, row.end_estimated), (Some(m(150)), true));
    w.told(1, X, 10, 145);
    w.apply_at(&[1], 145);
    assert_eq!(w.held(X), [(10, 205, SELF, device)]);
    assert_eq!(w.binding(X, m(10)).end, None);
}

#[test]
fn a_confirmed_report_extends_the_binding_of_a_sensor_up_to_its_lease() {
    // The minute the binding ends without the report, and with it.
    let cases: [(&str, u32, i64, i64); 3] = [
        ("dhcp", 3600, 130, 130 + 20),
        ("arp", 0, 70, 90),
        ("dhcpv6", 3600, 130, 150),
    ];
    for (kind, secs, without, with) in cases {
        for confirmed in [true, false] {
            let mut w = office();
            // The endpoint is a device by MAC 1, which makes its MAC known.
            let device = w.joins(1, &[wired(1, X)], 0);
            match kind {
                "dhcp" => w.applied(A, &lease(1, X, 10, secs)),
                "arp" => w.arp(1, X, 10),
                _ => w.observed(A, &reply(1, X, 10, secs), m(10), m(10)),
            }
            let evidence = w.held(X);
            assert_eq!(evidence[0].1, without, "{kind}");
            if !confirmed {
                // Without the MAC nothing confirms the report.
                let dai = w.dai();
                dai.delete_prefix(&dai.host_macs, &customer_key(CUSTOMER))
                    .unwrap();
            }
            w.told(1, X, 10, 30);
            w.apply_at(&[1], 30);
            assert_eq!(w.rows_at(X), [(1, 30, 30, confirmed, None)]);
            let end = if confirmed { with } else { without };
            let expected = (10, end, evidence[0].2, device);
            assert_eq!(w.held(X), [expected], "{kind} {confirmed}");
            w.assert_recomputes(X);
            assert_eq!(w.unused(), 0);
        }
    }

    // Not past the end of the lease.
    let mut w = office();
    let device = w.joins(1, &[wired(1, X)], 0);
    w.applied(A, &lease(1, X, 10, 600));
    assert_eq!(w.held(X), [(10, 30, Kind::DhcpLease, device)]);
    w.told(1, X, 10, 28);
    w.apply_at(&[1], 28);
    assert_eq!(w.binding(X, m(10)).last_strong, m(20));
    assert_eq!(w.held(X), [(10, 40, Kind::DhcpLease, device)]);
    // When it ends, the next report opens one of its own.
    w.reports_since(1, X, 10, 33, 63);
    let held = w.held(X);
    assert_eq!(held[0], (10, 40, Kind::DhcpLease, device));
    assert_eq!((held.len(), held[1].2, held[1].3), (2, SELF, device));
    assert!((40..=55).contains(&held[1].0), "{held:?}");
    w.assert_recomputes(X);
}

#[test]
fn a_radius_binding_is_never_extended() {
    let mut w = office();
    let device = w.joins(1, &[wired(1, X)], 0);
    let start = session(1, X, 10, DaiAcctStatus::Start);
    w.observed(A, &start, m(10), m(10));
    assert_eq!(w.held(X), [(10, 70, Kind::RadiusSession, device)]);
    w.told(1, X, 10, 30);
    w.apply_at(&[1], 30);
    assert_eq!(w.rows_at(X), [(1, 30, 30, true, None)]);
    assert_eq!(w.held(X), [(10, 70, Kind::RadiusSession, device)]);
    w.assert_recomputes(X);
}

#[test]
fn a_radius_session_of_days_leaves_the_address_with_the_device() {
    let mut w = office();
    w.update_settings(|update| update.no_lease_inactivity_secs = 86_400);
    let device = w.joins(1, &[wired(1, X)], 0);
    let day = 24 * 60;
    let start = session(1, X, 10, DaiAcctStatus::Start);
    w.observed(A, &start, m(10), m(10));
    for hour in 0..=(3 * 24) {
        let time = 20 + hour * 60;
        w.same_nics(1, time);
        w.told(1, X, 20, time);
        w.apply_at(&[1], time);
    }
    let check = |w: &World| {
        let held = w.held(X);
        assert_eq!(held[0], (10, 10 + day, Kind::RadiusSession, device));
        assert_eq!((held.len(), held[1].2, held[1].3), (2, SELF, device));
        assert!(held[1].0 - (10 + day) <= 65, "{held:?}");
        for time in (11 + day + 65)..(20 + 3 * day) {
            assert_eq!(w.device_at(X, time), Some(device), "{time}");
        }
    };
    check(&w);
    let time = 20 + 3 * day;
    let stop = session(1, X, time, DaiAcctStatus::Stop);
    w.observed(A, &stop, m(time), m(time));
    check(&w);
    w.recompute_at(X);
    check(&w);
}

#[test]
fn a_report_is_not_used_while_a_sensor_gives_the_address_to_another() {
    for kind in 0..4 {
        let mut w = office();
        w.joins(1, &[wired(1, X)], 0);
        // The device of MAC 2, which only the sensors know.
        w.applied(A, &lease(2, Y, 1, 86_400));
        let other = w.owner(2);
        match kind {
            0 => w.applied(A, &lease(2, X, 10, 3600)),
            1 => w.arp(2, X, 10),
            2 => w.observed(A, &reply(2, X, 10, 3600), m(10), m(10)),
            _ => {
                let start = session(2, X, 10, DaiAcctStatus::Start);
                w.observed(A, &start, m(10), m(10));
            }
        }
        let held = w.held(X);
        assert_eq!((held.len(), held[0].3), (1, other));
        assert_eq!(w.unused(), 0);
        w.told(1, X, 10, 30);
        w.apply_at(&[1], 30);
        assert_eq!(w.held(X), held, "{kind}");
        // It is stored all the same, and counted once.
        assert_eq!(w.rows_at(X), [(1, 30, 30, false, None)]);
        assert_eq!(w.unused(), 1);
        w.apply_at(&[1], 30);
        assert_eq!(w.unused(), 1);
        w.recompute_at(X);
        assert_eq!((w.held(X), w.unused()), (held, 1));
    }
    let w = office();
    let status = |w: &World| {
        w.store
            .dai_host_collection_status(CUSTOMER, NOON)
            .unwrap()
            .reports_not_used
    };
    assert_eq!(status(&w), []);
    let dai = w.dai();
    dai.write(|txn| dai.add_counter(txn, CUSTOMER, DaiCounterKind::ReportNotUsed, NOON, 3))
        .unwrap();
    let count = crate::DaiDailyCount {
        date: today(),
        count: 3,
    };
    assert_eq!(status(&w), [count]);
}

#[test]
fn evidence_of_a_sensor_replaces_a_self_report_binding() {
    // By the MAC of the same device and of another one.
    for (mac, kind) in [1, 2].into_iter().flat_map(|n| (0..4).map(move |k| (n, k))) {
        let mut w = office();
        let own = w.joins(1, &[wired(1, X)], 0);
        w.applied(A, &lease(2, Y, 1, 86_400));
        let device = w.owner(mac);
        w.reports(1, X, 10, 40);
        assert_eq!(w.held(X), [(10, 90, SELF, own)]);
        let evidence = match kind {
            0 => {
                w.applied(A, &lease(mac, X, 45, 3600));
                Kind::DhcpLease
            }
            1 => {
                w.observed(A, &reply(mac, X, 45, 3600), m(45), m(45));
                Kind::Dhcpv6Lease
            }
            2 => {
                let start = session(mac, X, 45, DaiAcctStatus::Start);
                w.observed(A, &start, m(45), m(45));
                Kind::RadiusSession
            }
            _ => {
                w.arp(mac, X, 45);
                Kind::ArpPair
            }
        };
        let held = w.held(X);
        if (mac, kind) == (2, 3) {
            // One sighting of another device does not take it.
            assert_eq!(held, [(10, 90, SELF, own)]);
        } else {
            assert_eq!(held[0], (10, 45, SELF, own));
            assert_eq!((held.len(), held[1].0), (2, 45));
            assert_eq!((held[1].2, held[1].3), (evidence, device));
            assert!(!w.binding(X, m(10)).end_estimated);
        }
        w.recompute_at(X);
        assert_eq!(w.held(X), held, "{mac} {kind}");
    }
}

#[test]
fn a_verified_o4_attaches_to_a_self_report_binding_and_extends_it() {
    let mut w = office();
    let device = w.joins(1, &[wired(1, X)], 0);
    w.reports(1, X, 10, 40);
    w.observed(A, &verified(X, "pc1$"), m(60), m(60));
    let account = account_id("PC1$@CORP.EXAMPLE");
    assert_eq!(w.holder(&account), Some(device));
    assert_eq!(w.held(X), [(10, 120, SELF, device)]);
    w.assert_recomputes(X);
}

#[test]
fn no_self_report_binding_is_made_at_a_shared_address() {
    let mut w = office();
    let device = w.joins(1, &[wired(1, X)], 0);
    w.reports(1, X, 10, 40);
    w.share(&[X], 45);
    assert_eq!(w.held(X), [(10, 45, SELF, device)]);
    w.reports_since(1, X, 10, 45, 100);
    assert_eq!(w.held(X), [(10, 45, SELF, device)]);
    // The reports are stored, and count again once it is not shared any more.
    assert_eq!(w.rows_at(X).len(), 1);
    w.share(&[], 101);
    w.reports_since(1, X, 10, 105, 140);
    let held = w.held(X);
    assert_eq!(held.len(), 2, "{held:?}");
    assert!((101..=116).contains(&held[1].0), "{held:?}");
    assert_eq!(held[1].3, device);
}

// ---- Two devices, one address ----

/// Returns an office where MACs 1 and 2 are the devices of endpoints 1 and 2, both
/// with the address [`X`], and the devices. The reports of those in `servers`
/// are confirmed.
fn two(servers: &[u128]) -> (World, [Uuid; 2]) {
    let mut w = office();
    let devices = [(1, 1), (2, 2)].map(|(n, mac)| {
        if servers.contains(&n) {
            w.server(n, mac, 0)
        } else {
            w.joins(n, &[wired(mac, X)], 0)
        }
    });
    (w, devices)
}

#[test]
fn of_two_devices_with_one_address_the_confirmed_one_has_it() {
    // Who is confirmed, and who has the address before and after both report it.
    let cases: [(&[u128], Option<usize>); 4] = [
        (&[], None),
        (&[1], Some(0)),
        (&[2], Some(1)),
        (&[1, 2], None),
    ];
    for (servers, winner) in cases {
        // The second one comes later, or both at once in either order.
        for (order, second) in [([1, 2], 40), ([1, 2], 10), ([2, 1], 10)] {
            let (mut w, devices) = two(servers);
            if second > 10 {
                w.reports(1, X, 10, second - 5);
                assert_eq!(w.device_at(X, second - 1), Some(devices[0]));
            }
            for time in (second..=second + 60).step_by(5) {
                for n in order {
                    let from = if n == 1 { 10 } else { second };
                    w.told(n, X, from, time);
                }
                for n in order {
                    w.apply_at(&[n], time);
                }
            }
            for time in second..=second + 60 {
                let expected = winner.map(|n| devices[n]);
                assert_eq!(
                    w.device_at(X, time),
                    expected,
                    "{servers:?} {order:?} {second} {time}: {:?}",
                    w.held(X)
                );
            }
            w.assert_recomputes(X);
        }
    }
}

#[test]
fn reports_at_the_same_time_bind_alike_in_any_order() {
    for servers in [&[][..], &[1], &[2], &[1, 2]] {
        let mut found = Vec::new();
        for order in [&[&[1, 2][..]][..], &[&[1], &[2]], &[&[2], &[1]]] {
            let (mut w, devices) = two(servers);
            w.told(1, X, 10, 60);
            w.told(2, X, 10, 60);
            // The devices by the numbers of their endpoints.
            let state = |w: &World| -> (Vec<Row>, Vec<_>) {
                let mut rows = w.rows_at(X);
                rows.sort_unstable_by_key(|row| (row.1, row.0));
                let held = w.held(X).into_iter().map(|(start, end, kind, device)| {
                    let n = devices.iter().position(|it| *it == device).unwrap();
                    (start, end, kind, n)
                });
                (rows, held.collect())
            };
            for time in [20, 36, 52] {
                for endpoints in order {
                    w.apply_at(endpoints, time);
                }
                found.push(state(&w));
            }
            w.recompute_at(X);
            assert_eq!(state(&w).1.len(), found.last().unwrap().1.len());
        }
        let (first, rest) = found.split_at(3);
        for others in rest.chunks(3) {
            assert_eq!(first, others, "{servers:?}");
        }
    }
}

#[test]
fn a_settled_binding_stays_when_another_device_is_confirmed_too() {
    // Both sides of 24 hours.
    let day = 24 * 60;
    for (second, stays) in [(10 + day, false), (11 + day, true)] {
        let (mut w, devices) = two(&[1, 2]);
        for time in (10..second).step_by(30).chain([second - 5]) {
            w.same_nics(1, time);
            w.told(1, X, 10, time);
            w.apply_at(&[1], time);
        }
        assert_eq!(w.held(X).len(), 1);
        w.same_nics(1, second);
        w.same_nics(2, second);
        w.told(1, X, 10, second);
        w.told(2, X, second, second);
        w.apply_at(&[2, 1], second);
        let expected = stays.then_some(devices[0]);
        assert_eq!(w.device_at(X, second), expected, "{second}");
        w.recompute_at(X);
        assert_eq!(w.device_at(X, second), expected, "{second}");
    }
}

#[test]
fn an_address_goes_over_when_its_device_stops_reporting_it() {
    let (mut w, [a, b]) = two(&[1]);
    // B also reports it, unconfirmed, and A stops at minute 60.
    for time in (10..=200).step_by(5) {
        w.told(2, X, 10, time);
        if time <= 60 {
            w.told(1, X, 10, time);
        }
        w.apply_at(&[1, 2], time);
    }
    let held = w.held(X);
    assert_eq!(held.len(), 2, "{held:?}");
    assert_eq!((held[0].0, held[0].3, held[1].3), (10, a, b));
    // B gets it once A has not reported it for an hour.
    assert!((120..=140).contains(&held[1].0), "{held:?}");
    w.assert_recomputes(X);

    // If the other one stops, the binding stays as it is.
    drop(w);
    let (mut w, [a, _]) = two(&[1]);
    for time in (10..=200).step_by(5) {
        w.told(1, X, 10, time);
        if time <= 60 {
            w.told(2, X, 10, time);
        }
        w.apply_at(&[1, 2], time);
    }
    let held = w.held(X);
    assert_eq!((held.len(), held[0].0, held[0].3), (1, 10, a), "{held:?}");
    w.assert_recomputes(X);
}

#[test]
fn two_endpoints_of_one_device_share_its_binding() {
    let mut w = office();
    let device = w.joins(1, &[wired(1, X)], 0);
    w.report(2, own_hw(2), m(0));
    w.put_on(2, device, m(0));
    w.nics(2, &[wired(1, X)], 0);
    w.reports(1, X, 10, 40);
    w.reports(2, X, 45, 100);
    let held = w.held(X);
    assert_eq!(held.len(), 1, "{held:?}");
    assert_eq!((held[0].0, held[0].3), (10, device));
    assert_eq!(w.binding(X, m(10)).evidence_identifier, endpoint_id(1));
    w.assert_recomputes(X);
}

// ---- The order of evidence ----

#[test]
fn an_ack_and_a_report_after_it_never_overlap() {
    for same in [true, false] {
        let mut found = Vec::new();
        for ack_first in [true, false] {
            let mut w = office();
            w.joins(1, &[wired(1, X)], -30);
            w.applied(A, &lease(2, Y, -20, 86_400));
            let mac = if same { 1 } else { 2 };
            let ack = lease(mac, X, -3, 3600);
            w.told(1, X, 0, 0);
            if ack_first {
                w.applied(A, &ack);
            }
            w.apply_at(&[1], 0);
            if !ack_first {
                assert_eq!(w.held(X), [(0, 60, SELF, w.device_of(1).unwrap())]);
                w.applied(A, &ack);
            }
            let held = w.held(X);
            let end = if same { 120 } else { 117 };
            assert_eq!(held, [(-3, end, Kind::DhcpLease, w.owner(mac))]);
            let rows: Vec<_> = w.rows_at(X);
            assert_eq!(rows, [(1, 0, 0, same, None)]);
            found.push((held[0].0, held[0].1));
        }
        assert_eq!(found[0], found[1]);
    }
}

#[test]
fn an_office_device_seen_after_a_pc_at_home_has_the_address() {
    let mut w = office();
    w.joins(1, &[wired(1, X)], -30);
    w.told(1, X, 0, 5);
    // Seen at 10:03, applied at 10:11; the reports of 10:00 apply from 10:15 on.
    w.process(&[1], m(10));
    w.arp(2, X, 3);
    let office = w.owner(2);
    for time in (10..=60).step_by(5) {
        w.told(1, X, 0, time);
        w.process(&[1], m(time + 5));
    }
    let held = w.held(X);
    assert_eq!(held, [(3, 63, Kind::ArpPair, office)]);
    w.recompute_at(X);
    assert_eq!(w.held(X), held);
}

#[test]
fn a_single_arp_does_not_take_an_address_and_two_do() {
    let mut w = office();
    let server = w.server(1, 1, 0);
    w.reports(1, X, 10, 40);
    w.arp(2, X, 41);
    let other = w.owner(2);
    assert_eq!(w.held(X), [(10, 90, SELF, server)]);
    // Again in the same slot.
    let again = arp_in(2, X, Some(7));
    w.observed(A, &again, m(42), m(42));
    assert_eq!(w.held(X).len(), 1);
    // Another slot, more than an hour later.
    w.reports_since(1, X, 10, 45, 100);
    w.arp(2, X, 103);
    assert_eq!(w.held(X).len(), 1);
    // Another slot exactly an hour later: the confirmed reports do not matter.
    w.reports_since(1, X, 10, 105, 160);
    w.arp(2, X, 163);
    let held = w.held(X);
    assert_eq!(held[0], (10, 163, SELF, server));
    assert_eq!(held[1], (163, 223, Kind::ArpPair, other));
    assert_eq!(w.switched(2, X), [(41, false), (103, false), (163, true)]);
    w.recompute_at(X);
    assert_eq!(w.held(X), held);
    assert_eq!(w.switched(2, X), [(41, false), (103, false), (163, true)]);
    // The candidate of the switch is not used.
    assert_eq!(w.count(crate::tables::DAI_ARP_IPS), 0);
}

/// Returns an O20 of MAC `mac` in `vlan`, another observation than one without.
fn arp_in(mac: u8, addr: &str, vlan: Option<u16>) -> DaiObservationBody {
    let mut body = arp(mac, addr);
    if let DaiObservationBody::ArpPair { vlan: at, .. } = &mut body {
        *at = vlan;
    }
    body
}

#[test]
fn a_dhcp_server_far_away_changes_nothing_at_an_address_without_reports() {
    // The candidate of an O20 is still what switches it.
    let w = office();
    w.arp(1, X, 0);
    w.arp(2, X, 6);
    assert_eq!(w.count(crate::tables::DAI_ARP_IPS), 1);
    w.arp(2, X, 12);
    assert_eq!(w.count(crate::tables::DAI_ARP_IPS), 0);
    let held = w.held(X);
    assert_eq!((held.len(), held[1].0, held[1].3), (2, 12, w.owner(2)));
    // A late O20 of the first one does not undo it, as before.
    w.arp(1, X, 9);
    assert_eq!(w.switched(2, X), [(6, false), (12, true)]);
    assert_eq!(w.count(DAI_HOST_EVIDENCE), 0);
    assert_eq!(w.count(DAI_IP_STATE), 1);
}
