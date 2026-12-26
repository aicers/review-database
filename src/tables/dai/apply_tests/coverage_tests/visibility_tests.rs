//! Tests of the visibility of `IPv6` networks: what decides it, what it changes in
//! the coverage, its alert and its subnets, and the networks that lack evidence.

use super::*;
use crate::{DAI_IPV6_NETWORKS_MAX, DaiIpv6Network, DaiIpv6Visibility as Visibility};

/// The /64 most tests use.
const NET: &str = "fd00::/64";

/// What a test makes of an address: bound by the kind, or left as it is.
type Binding = Option<Kind>;

/// Returns address `n` of the `IPv6` network `net`.
fn host(net: &str, n: u16) -> IpAddr {
    let net: ipnet::Ipv6Net = net.parse().unwrap();
    (u128::from(net.network()) + u128::from(n))
        .to_be_bytes()
        .into()
}

fn row(kind: Kind, end: Option<i64>, start: i64) -> BindingRow {
    BindingRow {
        end,
        device: Uuid::nil(),
        evidence_kind: kind_number(kind),
        evidence_identifier: mac_id(1),
        server_id: None,
        last_strong: start,
        inactivity: 100 * DAY,
        end_estimated: false,
        exclusion_close: false,
        tentative: false,
        device_by_ndp: false,
        lease_end: None,
        dhcpv6_client: None,
        endpoint: None,
        shared_mac: false,
    }
}

/// Returns the number of IPs in all fields of `counts`.
fn sum(counts: &DaiCoverageCounts) -> u64 {
    counts.base() + counts.shared + counts.account_only + counts.ipv6_not_visible
}

impl Fixture {
    /// Binds `addr` of `site` by `kind` from `start` to `end`.
    fn bind_by(&self, site: &str, addr: IpAddr, kind: Kind, (start, end): (i64, Option<i64>)) {
        self.put(
            super::super::super::super::DAI_BINDINGS,
            &binding_key(CUSTOMER, site, addr, start),
            &row(kind, end, start),
        );
    }

    /// Makes addresses of `net` at `site` last seen at [`START`], one for each of
    /// `bindings`, bound by its kind since a day before.
    fn network(&self, site: &str, net: &str, bindings: impl IntoIterator<Item = Binding>) {
        for (n, binding) in (1..).zip(bindings) {
            let addr = host(net, n);
            self.seen(CUSTOMER, site, addr, START);
            if let Some(kind) = binding {
                self.bind_by(site, addr, kind, (START - DAY, None));
            }
        }
    }

    fn fix(&self, site: &str, addr: IpAddr) {
        self.put(FIXED, &address_key(CUSTOMER, site, addr), &Uuid::nil());
    }

    /// Returns the network, visibility, active count and bound count of each network
    /// of `site` that lacks evidence at `now`.
    fn lacking(&self, site: &str, now: i64) -> Vec<(String, Visibility, u64, u64)> {
        self.store
            .dai_ipv6_networks(CUSTOMER, site, now)
            .unwrap()
            .into_iter()
            .map(|found| {
                assert_eq!(found.site, site);
                (
                    found.network.to_string(),
                    found.visibility,
                    found.active_count,
                    found.bound_count,
                )
            })
            .collect()
    }

    /// Asserts that `site` has the one active `IPv6` network [`NET`] at `now`, with
    /// `visibility` and, unless it is visible, the counts `(active, bound)`.
    fn assert_net(&self, site: &str, now: i64, visibility: Visibility, counts: (u64, u64)) {
        let is_visible = visibility == Visibility::Visible;
        let expected = if is_visible {
            Vec::new()
        } else {
            vec![(NET.to_string(), visibility, counts.0, counts.1)]
        };
        assert_eq!(self.lacking(site, now), expected);
        let listed: Vec<_> = self
            .subnets(site, now)
            .into_iter()
            .filter(|subnet| subnet.network.addr().is_ipv6())
            .map(|subnet| subnet.network.to_string())
            .collect();
        assert_eq!(listed, if is_visible { vec![NET] } else { Vec::new() });
        let found = self.counts(site, now);
        assert_eq!(is_visible, found.ipv6_not_visible == 0 && sum(&found) > 0);
    }
}

fn times(binding: Binding, count: usize) -> impl Iterator<Item = Binding> {
    std::iter::repeat_n(binding, count)
}

// ---- What decides it ----

#[test]
fn a_network_is_visible_if_half_of_its_addresses_are_bound() {
    for kind in [Kind::Dhcpv6Lease, Kind::NeighborDiscovery] {
        for (bound, active, visibility) in [
            (1, 1, Visibility::Visible),
            (1, 2, Visibility::Visible),
            (1, 3, Visibility::Partial),
            (5, 10, Visibility::Visible),
            (4, 10, Visibility::Partial),
            (5, 11, Visibility::Partial),
            (6, 11, Visibility::Visible),
            (0, 3, Visibility::None),
        ] {
            let f = setup();
            let site = f.default_site();
            let addrs = times(Some(kind), bound).chain(times(None, active - bound));
            f.network(&site, NET, addrs);
            let (bound, active) = (bound as u64, active as u64);
            f.assert_net(&site, START, visibility, (active, bound));
            let found = f.counts(&site, START);
            let expected = if visibility == Visibility::Visible {
                (bound, active, 0)
            } else {
                (0, 0, active)
            };
            assert_eq!(
                (found.resolved(), found.base(), found.ipv6_not_visible),
                expected,
                "{kind:?} {bound} of {active}"
            );
        }
    }
}

#[test]
fn both_kinds_count_together_and_other_sensor_kinds_do_not() {
    let f = setup();
    let site = f.default_site();
    let bound = [Some(Kind::Dhcpv6Lease), Some(Kind::NeighborDiscovery)];
    // An address RADIUS bound is active, and not bound here.
    let others = [Some(Kind::RadiusSession), None];
    f.network(&site, NET, bound.into_iter().chain(others));
    f.assert_net(&site, START, Visibility::Visible, (4, 2));
    f.network(&site, NET, bound.into_iter().chain(others).chain([None]));
    f.assert_net(&site, START, Visibility::Partial, (5, 2));
}

#[test]
fn what_sensors_do_not_see_decides_nothing() {
    // Endpoint reports only.
    let f = setup();
    let site = f.default_site();
    f.network(&site, NET, times(Some(Kind::EndpointReport), 90));
    f.assert_net(&site, START, Visibility::None, (0, 0));
    let found = f.counts(&site, START);
    assert_eq!((found.resolved(), found.base()), (0, 0));
    assert_eq!((found.percent(), found.ipv6_not_visible), (None, 90));
    // With 10 leases beside them, all of them count.
    for n in 91..=100 {
        let addr = host(NET, n);
        f.seen(CUSTOMER, &site, addr, START);
        f.bind_by(&site, addr, Kind::Dhcpv6Lease, (START - DAY, None));
    }
    f.assert_net(&site, START, Visibility::Visible, (10, 10));
    let found = f.counts(&site, START);
    assert_eq!((found.endpoint_report, found.dhcpv6), (90, 10));
    assert_eq!(
        (found.resolved(), found.base(), sum(&found)),
        (100, 100, 100)
    );
    drop(f);

    // Fixed IPs only.
    let f = setup();
    let site = f.default_site();
    f.network(&site, NET, times(None, 2));
    f.fix(&site, host(NET, 1));
    f.fix(&site, host(NET, 2));
    f.assert_net(&site, START, Visibility::None, (0, 0));
    assert_eq!(f.counts(&site, START).ipv6_not_visible, 2);
    assert_eq!(f.counts(&site, START).resolved(), 0);
    // One of them is bound too, which comes first.
    f.bind_by(&site, host(NET, 1), Kind::NeighborDiscovery, (START, None));
    f.assert_net(&site, START, Visibility::Visible, (1, 1));
    assert_eq!(f.counts(&site, START).resolved(), 2);
}

#[test]
fn shared_and_account_only_addresses_keep_their_fields_in_every_network() {
    let f = setup();
    let site = f.default_site();
    let (shared, pool) = ("fd00::1", "fd00::2");
    // Shared although it is bound.
    f.bind_by(&site, ip(shared), Kind::Dhcpv6Lease, (t(0), None));
    f.observed(
        A,
        &vpn("pool", t(10), DaiAcctStatus::Start, pool),
        t(10),
        t(10),
    );
    f.share(&site, &[shared], t(20));
    let now = m(5);
    for addr in [shared, pool] {
        f.seen(CUSTOMER, &site, ip(addr), t(60));
    }
    let left_out = DaiCoverageCounts {
        shared: 1,
        account_only: 1,
        ..DaiCoverageCounts::default()
    };
    assert_eq!(f.counts(&site, now), left_out);
    assert_eq!(
        f.lacking(&site, now),
        [(NET.to_string(), Visibility::None, 0, 0)]
    );
    assert_eq!(f.subnets(&site, now), []);

    // Beside an unresolved address, and then a bound one too.
    f.seen(CUSTOMER, &site, ip("fd00::3"), t(60));
    let not_visible = DaiCoverageCounts {
        ipv6_not_visible: 1,
        ..left_out
    };
    assert_eq!(f.counts(&site, now), not_visible);
    f.assert_net(&site, now, Visibility::None, (1, 0));
    f.seen(CUSTOMER, &site, ip("fd00::4"), t(60));
    f.bind_by(&site, ip("fd00::4"), Kind::Dhcpv6Lease, (t(0), None));
    let visible = DaiCoverageCounts {
        dhcpv6: 1,
        unresolved: 1,
        ..left_out
    };
    assert_eq!(f.counts(&site, now), visible);
    assert_eq!(f.subnets(&site, now)[0].counts, visible);
    assert_eq!(f.lacking(&site, now), []);
}

#[test]
fn the_binding_at_the_last_seen_time_decides() {
    let (seen, change) = (START - 2 * HOUR, START - HOUR);
    let report = Kind::EndpointReport;
    for kind in [Kind::Dhcpv6Lease, Kind::NeighborDiscovery] {
        // Ended after the address was last seen.
        let f = setup();
        let site = f.default_site();
        let addr = host(NET, 1);
        f.seen(CUSTOMER, &site, addr, seen);
        let before = (START - DAY, Some(change));
        f.bind_by(&site, addr, kind, before);
        f.assert_net(&site, START, Visibility::Visible, (1, 1));
        assert_eq!(f.counts(&site, START).resolved(), 1);
        // And then followed by a report.
        f.bind_by(&site, addr, report, (change, None));
        f.assert_net(&site, START, Visibility::Visible, (1, 1));
        assert_eq!(f.counts(&site, START).endpoint_report, 0);
        // Seen again, it counts by the report.
        f.seen(CUSTOMER, &site, addr, START);
        f.assert_net(&site, START, Visibility::None, (0, 0));

        // The other way round.
        let addr = host("fd00:0:0:1::/64", 1);
        f.seen(CUSTOMER, &site, addr, seen);
        f.bind_by(&site, addr, report, before);
        f.bind_by(&site, addr, kind, (change, None));
        let lacking = f.lacking(&site, START);
        assert_eq!(lacking.len(), 2);
        assert_eq!((lacking[1].1, lacking[1].2), (Visibility::None, 0));
        f.seen(CUSTOMER, &site, addr, change);
        assert_eq!(f.lacking(&site, START).len(), 1);
    }
}

#[test]
fn each_network_of_each_site_is_decided_by_itself() {
    let f = setup();
    let (site, east) = (f.default_site(), f.new_site("east"));
    let next = "fd00:0:0:1::/64";
    f.network(&site, NET, times(Some(Kind::NeighborDiscovery), 2));
    f.network(&site, next, times(None, 3));
    f.network(&east, NET, times(None, 4));
    let not_visible = |n| (Visibility::None, n, 0);
    let (none, three, _) = not_visible(3);
    assert_eq!(
        f.lacking(&site, START),
        [(next.to_string(), none, three, 0)]
    );
    assert_eq!(
        f.lacking(&east, START),
        [(NET.to_string(), Visibility::None, 4, 0)]
    );
    let of = |site: &str| {
        let found = f.counts(site, START);
        (found.ndp, found.unresolved, found.ipv6_not_visible)
    };
    assert_eq!((of(&site), of(&east)), ((2, 0, 3), (0, 0, 4)));
    let listed: Vec<_> = f.subnets(&site, START).iter().map(|s| s.network).collect();
    assert_eq!(listed, [NET.parse().unwrap()]);
    assert_eq!(f.subnets(&east, START), []);
}

// ---- The coverage ----

#[test]
fn addresses_behind_a_router_do_not_lower_the_coverage() {
    let f = setup();
    let site = f.default_site();
    f.covered_of(CUSTOMER, &site, 90, 100, t(60));
    // One lease is seen by a sensor, for one of 200 addresses.
    f.applied(A, &Lease::ack(t(10), "10.7.0.99", 9));
    f.observed(A, &dhcpv6(t(20), "fd00::1", None), t(20), t(20));
    for n in 1..=200 {
        f.seen(CUSTOMER, &site, host(NET, n), t(60));
    }
    let now = m(5);
    let expected = DaiCoverageCounts {
        ipv6_not_visible: 200,
        ..counts(90, 10)
    };
    let found = f.counts(&site, now);
    assert_eq!(found, expected);
    assert_eq!((found.percent(), sum(&found)), (Some(90), 300));
    assert_eq!(
        f.lacking(&site, now),
        [(NET.to_string(), Visibility::Partial, 200, 1)]
    );
    // An evaluation stores the same.
    f.evaluate(now);
    assert_eq!(f.daily(CUSTOMER)[0].2, expected);
    assert_eq!(f.site_coverage(&site, now).days[0].counts, expected);
}

#[test]
fn a_network_that_loses_its_neighbor_discovery_leaves_the_coverage() {
    let f = setup();
    let site = f.default_site();
    f.covered_of(CUSTOMER, &site, 20, 20, START);
    let end = START + HOUR;
    let see = |time| {
        for n in 1..=30 {
            f.seen(CUSTOMER, &site, host(NET, n), time);
        }
    };
    for n in 1..=30 {
        let of_n = (START - DAY, Some(end));
        f.bind_by(&site, host(NET, n), Kind::NeighborDiscovery, of_n);
    }
    see(START);
    assert_eq!(f.counts(&site, START).ndp, 30);
    // The bindings have ended, and the addresses stay active.
    see(end);
    let expected = DaiCoverageCounts {
        ipv6_not_visible: 30,
        ..counts(20, 0)
    };
    assert_eq!(f.counts(&site, end), expected);
    f.assert_net(&site, end, Visibility::None, (30, 0));
}

#[test]
fn addresses_without_evidence_open_no_alert() {
    let f = setup();
    let site = f.default_site();
    for hour in 0..4 {
        f.covered_of(CUSTOMER, &site, 20, 20, h(hour));
        for n in 1..=100 {
            f.seen(CUSTOMER, &site, host(NET, n), h(hour));
        }
        f.evaluate(h(hour));
    }
    assert_eq!((f.count(STATE), f.feed()), (0, Vec::new()));
    // Alone, they are no base.
    for hour in 4..8 {
        f.covered_of(CUSTOMER, &site, 0, 0, h(hour));
        f.evaluate(h(hour));
    }
    assert_eq!((f.count(STATE), f.feed()), (0, Vec::new()));
    assert_eq!(f.counts(&site, h(7)).ipv6_not_visible, 100);
}

// ---- The subnets and the networks without evidence ----

#[test]
fn every_active_network_is_in_one_of_the_two_lists() {
    let f = setup();
    let site = f.default_site();
    let ndp = Some(Kind::NeighborDiscovery);
    let networks: [(&str, usize, usize); 6] = [
        ("fd00:0:0:6::/64", 0, 2),
        ("fd00:0:0:5::/64", 2, 5),
        ("fd00:0:0:4::/64", 2, 2),
        ("fd00:0:0:3::/64", 1, 3),
        ("fd00:0:0:2::/64", 0, 7),
        ("fd00:0:0:1::/64", 1, 0),
    ];
    for (net, bound, unbound) in networks {
        f.network(&site, net, times(ndp, bound).chain(times(None, unbound)));
    }
    // One `IPv4` subnet with the same coverage and base as an `IPv6` one.
    for n in 1..=4 {
        f.seen(CUSTOMER, &site, IpAddr::from([10, 0, 0, n]), START);
        if n < 3 {
            f.fix(&site, IpAddr::from([10, 0, 0, n]));
        }
    }
    let listed: Vec<_> = f
        .subnets(&site, START)
        .into_iter()
        .map(|subnet| (subnet.network.to_string(), subnet.counts.percent()))
        .collect();
    let expected = [
        ("10.0.0.0/24", Some(50)),
        ("fd00:0:0:4::/64", Some(50)),
        ("fd00:0:0:1::/64", Some(100)),
    ];
    assert_eq!(listed, expected.map(|(net, of)| (net.to_string(), of)));
    // By the number that is not bound, not by the number of addresses, and then by
    // network.
    let of = |net: &str, visibility, active, bound| (net.to_string(), visibility, active, bound);
    f.network(
        &site,
        "fd00:0:0:7::/64",
        times(ndp, 1).chain(times(None, 2)),
    );
    assert_eq!(
        f.lacking(&site, START),
        [
            of("fd00:0:0:2::/64", Visibility::None, 7, 0),
            of("fd00:0:0:5::/64", Visibility::Partial, 7, 2),
            of("fd00:0:0:3::/64", Visibility::Partial, 4, 1),
            of("fd00:0:0:6::/64", Visibility::None, 2, 0),
            of("fd00:0:0:7::/64", Visibility::Partial, 3, 1),
        ]
    );
}

#[test]
fn at_most_256_networks_without_evidence_are_returned() {
    let f = setup();
    let site = f.default_site();
    let net = |n: u16| format!("fd00:0:1:{n:x}::/64");
    for n in 1..=300 {
        f.network(&site, &net(n), times(None, if n <= 290 { 1 } else { 2 }));
    }
    let found = f.lacking(&site, START);
    assert_eq!(DAI_IPV6_NETWORKS_MAX, 256);
    let expected: Vec<_> = (291..=300).chain(1..=246).map(net).collect();
    let networks: Vec<_> = found.into_iter().map(|row| row.0).collect();
    assert_eq!(networks, expected);
    // They push no `IPv4` subnet out of the other list.
    f.seen(CUSTOMER, &site, ip("10.0.0.1"), START);
    assert_eq!(f.subnets(&site, START).len(), 1);
    assert_eq!(f.counts(&site, START).ipv6_not_visible, 310);
}

#[test]
fn networks_of_an_unknown_site_and_old_addresses_are_not_returned() {
    let f = setup();
    let site = f.default_site();
    f.network("removed0", NET, times(None, 1));
    assert_eq!(f.lacking("removed0", START), []);
    assert_eq!(f.lacking("nosite00", START), []);
    let read = |customer| f.store.dai_ipv6_networks(customer, &site, START).unwrap();
    assert_eq!(read(OTHER), []);
    for (time, active) in [
        (START - DAY - 1, false),
        (START - DAY, true),
        (START, true),
        (START + 1, false),
    ] {
        f.seen(CUSTOMER, &site, host(NET, 1), time);
        assert_eq!(read(CUSTOMER).len(), usize::from(active), "{time}");
    }
    // It answers with device identification off, and writes nothing.
    f.seen(CUSTOMER, &site, host(NET, 1), START);
    f.save(NOON, |update| update.device_account_identification = false);
    let rows = |f: &Fixture| (f.rows(DAILY), f.rows(STATE), f.rows(ACTIVITY));
    let before = rows(&f);
    assert_eq!(
        read(CUSTOMER),
        [DaiIpv6Network {
            site: site.clone(),
            network: NET.parse().unwrap(),
            visibility: Visibility::None,
            active_count: 1,
            bound_count: 0,
        }]
    );
    assert_eq!(rows(&f), before);
}
