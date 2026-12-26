//! Tests of the addresses without a device by family and by `IPv6` network.

use super::*;
use crate::{DaiIpFamily, DaiIpOnlyNetwork, DaiIpv6Visibility as Visibility};

/// A (site, network) key of a page.
type Key = (String, IpNet);

fn net(text: &str) -> IpNet {
    text.parse().unwrap()
}

/// Returns the networks of `filter`, all on one page.
fn networks(f: &Fixture, filter: &DaiIpDeviceFilter) -> Vec<DaiIpOnlyNetwork> {
    let page = f
        .store
        .dai_ip_only_networks(CUSTOMER, filter, &forward(None, 1_000), NOW)
        .unwrap();
    assert_eq!((page.total, page.has_more), (page.rows.len(), false));
    page.rows
}

/// Returns the network, number of addresses and visibility of each of `rows`.
fn brief(rows: &[DaiIpOnlyNetwork]) -> Vec<(String, usize, Option<Visibility>)> {
    rows.iter()
        .map(|row| (row.network.to_string(), row.address_count, row.visibility))
        .collect()
}

fn total(f: &Fixture, filter: &DaiIpDeviceFilter) -> usize {
    f.store
        .dai_ip_only_devices(CUSTOMER, filter, &forward(None, 1), NOW)
        .unwrap()
        .total
}

/// Asserts that each network of `filter`, which names none, has as many addresses
/// as the list of the addresses in it.
fn assert_counts(f: &Fixture, filter: &DaiIpDeviceFilter) {
    let rows = networks(f, filter);
    assert!(!rows.is_empty(), "{filter:?} has no network");
    for row in &rows {
        let in_network = DaiIpDeviceFilter {
            sites: Some(vec![row.site.clone()]),
            network: Some(row.network),
            ..filter.clone()
        };
        assert_eq!(total(f, &in_network), row.address_count, "{row:?}");
    }
    let of_v6 = DaiIpDeviceFilter {
        family: Some(DaiIpFamily::V6),
        ..filter.clone()
    };
    let sum: usize = rows.iter().map(|row| row.address_count).sum();
    assert_eq!(total(f, &of_v6), sum);
}

/// Binds `addr` of `site` by neighbor discovery from `m(0)` on.
fn bind(f: &Fixture, site: &str, addr: &str) {
    f.put(
        super::super::super::super::DAI_BINDINGS,
        &binding_key(CUSTOMER, site, ip(addr), m(0)),
        &BindingRow {
            end: None,
            device: Uuid::nil(),
            evidence_kind: kind_number(Kind::NeighborDiscovery),
            evidence_identifier: mac_id(1),
            server_id: None,
            last_strong: m(0),
            inactivity: DAY,
            end_estimated: false,
            exclusion_close: false,
            tentative: false,
            device_by_ndp: false,
            lease_end: None,
            dhcpv6_client: None,
            endpoint: None,
            shared_mac: false,
        },
    );
}

/// A store with addresses in the default site and in a second one, and their
/// tokens in order.
fn populated() -> (Fixture, [String; 2]) {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let east = f
        .dai()
        .create_site(CUSTOMER, "east", &[], &[], &(NOON - HOUR));
    let mut sites = [default, east.unwrap()];
    sites.sort_unstable();
    let [first, second] = &sites;
    for (site, addr, from, to) in [
        (first, "10.0.0.1", m(1), m(2)),
        (first, "10.0.0.2", m(1), m(2)),
        // 2 of 3 are bound, so it is visible.
        (first, "fd00::1", m(1), m(2)),
        (first, "fd00::2", m(1), m(2)),
        (first, "fd00::ffff:0:0:1", m(3), m(4)),
        // None is.
        (first, "fd00:0:0:1::1", m(5), m(20)),
        (first, "fd00:0:0:1::2", m(1), m(10)),
        (first, "fd00:0:0:1:8000::1", m(7), m(8)),
        (second, "fd00::1", m(1), m(2)),
        (second, "10.0.0.1", m(1), m(2)),
    ] {
        set_activity(&f, site, addr, from, to);
    }
    bind(&f, first, "fd00::1");
    bind(&f, first, "fd00::2");
    (f, sites)
}

#[test]
fn the_family_filter_limits_the_addresses() {
    let (f, _) = populated();
    let addrs = |family| {
        let filter = DaiIpDeviceFilter {
            family,
            ..DaiIpDeviceFilter::default()
        };
        let page = f
            .store
            .dai_ip_only_devices(CUSTOMER, &filter, &forward(None, 100), NOW)
            .unwrap();
        assert_eq!(page.total, page.rows.len());
        page.rows
    };
    let (all, v4, v6) = (
        addrs(None),
        addrs(Some(DaiIpFamily::V4)),
        addrs(Some(DaiIpFamily::V6)),
    );
    assert_eq!((all.len(), v4.len(), v6.len()), (8, 3, 5));
    assert!(v4.iter().all(|row| row.ip.is_ipv4()));
    assert!(v6.iter().all(|row| row.ip.is_ipv6()));
    let mut both = [v4, v6].concat();
    both.sort_unstable_by(|a, b| (&a.site, a.ip).cmp(&(&b.site, b.ip)));
    assert_eq!(both, all);
    // With a network of the other family it matches none.
    let filter = DaiIpDeviceFilter {
        family: Some(DaiIpFamily::V6),
        network: Some(net("10.0.0.0/8")),
        ..DaiIpDeviceFilter::default()
    };
    assert_eq!(total(&f, &filter), 0);
}

#[test]
fn networks_group_the_addresses_of_a_site() {
    let (f, [first, second]) = populated();
    let none = DaiIpDeviceFilter::default();
    let rows = networks(&f, &none);
    let row = |site: &str, network, address_count, (first_seen, last_seen), visibility| {
        DaiIpOnlyNetwork {
            site: site.to_string(),
            network: net(network),
            address_count,
            first_seen,
            last_seen,
            visibility: Some(visibility),
        }
    };
    let expected = [
        // Two of its three addresses are bound, and not among those grouped.
        row(&first, "fd00::/64", 1, (m(3), m(4)), Visibility::Visible),
        row(
            &first,
            "fd00:0:0:1::/64",
            3,
            (m(1), m(20)),
            Visibility::None,
        ),
        row(&second, "fd00::/64", 1, (m(1), m(2)), Visibility::None),
    ];
    assert_eq!(rows, expected);
    assert_counts(&f, &none);

    let family = |family| DaiIpDeviceFilter {
        family: Some(family),
        ..DaiIpDeviceFilter::default()
    };
    assert_eq!(networks(&f, &family(DaiIpFamily::V6)), expected);
    assert_none(&networks(&f, &family(DaiIpFamily::V4)));
    // Neither device identification nor a write is needed.
    let before = f.rows(super::super::super::super::DAI_IP_ACTIVITY);
    f.update_settings(|update| update.device_account_identification = false);
    assert_eq!(networks(&f, &none), expected);
    assert_eq!(f.rows(super::super::super::super::DAI_IP_ACTIVITY), before);
    let other = f
        .store
        .dai_ip_only_networks(OTHER, &none, &forward(None, 10), NOW)
        .unwrap();
    assert_eq!((other.total, other.rows.len()), (0, 0));
}

#[test]
fn a_filter_limits_what_is_grouped_but_not_the_network() {
    let (f, [first, second]) = populated();
    let of_site = DaiIpDeviceFilter {
        sites: Some(vec![second]),
        ..DaiIpDeviceFilter::default()
    };
    assert_eq!(networks(&f, &of_site).len(), 1);
    assert_counts(&f, &of_site);

    let in_network = |network| {
        brief(&networks(
            &f,
            &DaiIpDeviceFilter {
                sites: Some(vec![first.clone()]),
                network: Some(net(network)),
                ..DaiIpDeviceFilter::default()
            },
        ))
    };
    let of = |network: &str, count, visibility| (network.to_string(), count, Some(visibility));
    let both = [
        of("fd00::/64", 1, Visibility::Visible),
        of("fd00:0:0:1::/64", 3, Visibility::None),
    ];
    assert_eq!(in_network("fd00::/48"), both);
    assert_eq!(in_network("fd00:0:0:1::/64"), both[1..]);
    // Narrower than a /64: the visibility is still that of all its addresses.
    assert_eq!(
        in_network("fd00:0:0:1:8000::/65"),
        [of("fd00:0:0:1::/64", 1, Visibility::None)]
    );
    assert_eq!(
        in_network("fd00::ffff:0:0:0/80"),
        [of("fd00::/64", 1, Visibility::Visible)]
    );
    assert_none(&in_network("fd00::1/128"));
    assert_none(&in_network("10.0.0.0/8"));

    let seen = DaiIpDeviceFilter {
        seen: Some(DaiTimeRange {
            from: m(9),
            to: m(30),
        }),
        ..DaiIpDeviceFilter::default()
    };
    let rows = networks(&f, &seen);
    assert_eq!(brief(&rows), [of("fd00:0:0:1::/64", 2, Visibility::None)]);
    assert_eq!((rows[0].first_seen, rows[0].last_seen), (m(1), m(20)));
    assert_counts(&f, &seen);
}

#[test]
fn a_network_without_an_active_address_has_no_visibility() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    for (addr, last) in [
        // In the last 24 hours, just before them, and more than 30 days ago.
        ("fd00:0:0:1::1", NOW - DAY),
        ("fd00:0:0:2::1", NOW - DAY - 1),
        ("fd00:0:0:3::1", NOW - 30 * DAY),
        ("fd00:0:0:4::1", NOW - 30 * DAY - 1),
        // An old one beside an active one that is bound.
        ("fd00:0:0:5::1", NOW - 2 * DAY),
        ("fd00:0:0:5::2", NOW),
        ("fd00:0:0:6::1", NOW + 1),
    ] {
        set_activity(&f, &site, addr, last - HOUR, last);
    }
    bind(&f, &site, "fd00:0:0:5::2");
    let of = |network: &str, visibility| (network.to_string(), 1, visibility);
    assert_eq!(
        brief(&networks(&f, &DaiIpDeviceFilter::default())),
        [
            of("fd00:0:0:1::/64", Some(Visibility::None)),
            of("fd00:0:0:2::/64", None),
            of("fd00:0:0:3::/64", None),
            of("fd00:0:0:5::/64", Some(Visibility::Visible)),
        ]
    );
    assert_counts(&f, &DaiIpDeviceFilter::default());
}

#[test]
fn networks_are_paged_by_site_and_network_both_ways() {
    let (f, [first, second]) = populated();
    let read = |request: DaiPageRequest<Key>| {
        let page = f
            .store
            .dai_ip_only_networks(CUSTOMER, &DaiIpDeviceFilter::default(), &request, NOW)
            .unwrap();
        // The number of networks, not of addresses, on every page.
        assert_eq!(page.total, 3);
        let keys: Vec<Key> = page
            .rows
            .into_iter()
            .map(|row| (row.site, row.network))
            .collect();
        (keys, page.has_more)
    };
    let all = [
        (first.clone(), net("fd00::/64")),
        (first, net("fd00:0:0:1::/64")),
        (second, net("fd00::/64")),
    ];
    assert_eq!(read(forward(None, 2)), (all[..2].to_vec(), true));
    let last = Some(all[1].clone());
    assert_eq!(read(forward(last.clone(), 2)), (all[2..].to_vec(), false));
    assert_eq!(read(backward(None, 2)), (all[1..].to_vec(), true));
    assert_eq!(read(backward(last, 2)), (all[..1].to_vec(), false));
    let end = Some(all[2].clone());
    assert_eq!(read(backward(end, 1)), (all[1..2].to_vec(), true));
}
