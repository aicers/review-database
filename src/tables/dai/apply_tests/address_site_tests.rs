//! Tests of the network-to-site table, the rules that decide the site of an
//! address an endpoint reports, endpoint ids in the sensors of a resolve item
//! and the recorded addresses without a site.

use ipnet::IpNet;
use review_protocol::types::{DaiAcctStatus, DaiDhcpv6Msg};

use super::super::address_site::{AddressSite, AddressSource, SiteRules};
use super::super::device::{ArpDecision, ArpExclusionEnd, evidence_key_prefix, valid_mac};
use super::arp_tests::arp;
use super::kind_tests::dhcpv6;
use super::ndp_tests::{CLAIMS, ndp};
use super::radius_tests::radius;
use super::*;
use crate::{
    DAI_NETWORK_SITES_MAX_ROWS, DAI_UNKNOWN_SITE_MAX_NETWORKS, DaiNetworkSite, DaiNetworkSites,
    DaiResolveAnswer, DaiResolveItem, DaiResolveItemError, DaiResolveOptions, DaiResolveWhen,
    HostNetworkGroup, OwnedNetwork, SentaEndpoint, event::NetworkType,
};

/// The endpoints of [`CUSTOMER`].
const E1: Uuid = Uuid::from_u128(1);
const E2: Uuid = Uuid::from_u128(2);
/// The endpoint of [`OTHER`].
const E3: Uuid = Uuid::from_u128(3);
/// An endpoint without a row.
const UNKNOWN: Uuid = Uuid::from_u128(9);
/// An internal address.
const X: &str = "10.0.0.5";
/// An address in no internal network.
const EXTERNAL: &str = "203.0.113.5";
/// The families of this module's rows.
const SITE_FAMILIES: [&str; 2] = [
    super::super::super::DAI_NETWORK_SITES,
    super::super::super::DAI_UNKNOWN_SITE_ADDRESSES,
];

/// The site tokens of [`CUSTOMER`].
struct Sites {
    /// The default site, which has the sensor [`A`].
    default: String,
    /// The site of the sensor [`B`].
    east: String,
    /// A site without a sensor.
    west: String,
}

/// Returns [`setup`] with the endpoints, the default site of both customers
/// and `10.0.0.0/8` and `fd00::/8` as their internal networks. Each customer
/// has one site in use.
fn single_setup() -> (Fixture, String) {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    f.store.ensure_default_site(OTHER).unwrap();
    for customer in [CUSTOMER, OTHER] {
        let group = HostNetworkGroup::new(
            Vec::new(),
            vec![net("10.0.0.0/8"), net("fd00::/8")],
            Vec::new(),
        );
        let network = OwnedNetwork {
            name: "intranet".to_string(),
            network_type: NetworkType::Intranet,
            group,
        };
        f.store
            .customer_networks_map()
            .replace(customer, 1, vec![network])
            .unwrap();
    }
    for (endpoint, customer) in [(E1, CUSTOMER), (E2, CUSTOMER), (E3, OTHER)] {
        put_endpoint(&f, endpoint, customer);
    }
    (f, default)
}

/// Returns [`single_setup`] with [`CUSTOMER`] at three sites, two in use.
fn multi_setup() -> (Fixture, Sites) {
    let (f, default) = single_setup();
    let create = |name: &str, sensors: &[&str]| {
        let sensors: Vec<String> = sensors.iter().map(ToString::to_string).collect();
        f.dai()
            .create_site(CUSTOMER, name, &sensors, &[], &(NOON - DAY))
            .unwrap()
    };
    let (east, west) = (create("east", &[B]), create("west", &[]));
    (
        f,
        Sites {
            default,
            east,
            west,
        },
    )
}

fn put_endpoint(f: &Fixture, endpoint_id: Uuid, customer_id: u32) {
    let txn = f.db().transaction();
    f.store
        .senta_endpoint_map()
        .write_row(
            &txn,
            &SentaEndpoint {
                endpoint_id,
                customer_id,
                customer_endpoint_id: Uuid::nil(),
                spki_hash: [0; 32],
                standing: "active".to_string(),
                host_name: "host".to_string(),
                os: "linux".to_string(),
                senta_version: "1.0.0".to_string(),
                bundle: "bundle".to_string(),
                enrolled_at: 1,
                last_connected_at: 1,
                connected: true,
            },
        )
        .unwrap();
    txn.commit().unwrap();
}

fn net(cidr: &str) -> IpNet {
    cidr.parse().unwrap()
}

fn row(cidr: &str, server: Option<Uuid>, site: &str) -> DaiNetworkSite {
    DaiNetworkSite {
        network: net(cidr),
        server,
        site: site.to_string(),
    }
}

fn config_error(error: &anyhow::Error) -> &DaiConfigError {
    error
        .downcast_ref::<DaiConfigError>()
        .unwrap_or_else(|| panic!("not a DAI configuration error: {error:#}"))
}

fn site(token: &str) -> AddressSite {
    AddressSite::Site(token.to_string())
}

fn mac_n(n: u8) -> [u8; 6] {
    [0x02, 0, 0, 0, 0, n]
}

/// Returns `macs` as an endpoint's rows hold them: only those that identify a
/// host.
fn mac_set(macs: &[[u8; 6]]) -> BTreeSet<String> {
    macs.iter().filter_map(|mac| valid_mac(mac)).collect()
}

impl Fixture {
    fn table(&self) -> DaiNetworkSites {
        self.store.dai_network_sites(CUSTOMER).unwrap()
    }

    /// Replaces [`CUSTOMER`]'s table, whatever its revision.
    fn set_table(&self, rows: &[DaiNetworkSite]) {
        let revision = self.table().revision;
        self.store
            .replace_dai_network_sites(CUSTOMER, revision, rows)
            .unwrap();
    }

    fn site_dump(&self) -> Vec<Vec<RawRow>> {
        SITE_FAMILIES.map(|family| self.rows(family)).into()
    }

    /// Runs `decide` with the rules of [`CUSTOMER`] in a transaction.
    fn with_rules<T>(&self, decide: impl Fn(&Dai<'_>, &Txn<'_>, &SiteRules) -> Result<T>) -> T {
        let dai = self.dai();
        dai.write(|txn| decide(&dai, txn, &dai.site_rules_in(txn, CUSTOMER)?))
            .unwrap()
    }

    fn record_site(&self, endpoint: Uuid, addr: &str) -> AddressSite {
        self.with_rules(|_, _, rules| Ok(rules.record_site(endpoint, ip(addr))))
    }

    /// Returns what the own address rule decides of [`X`], which [`E1`] with
    /// the MACs `macs` reported at `time`.
    fn own_site(&self, macs: &[[u8; 6]], time: i64) -> AddressSite {
        self.own_site_of(macs, X, time)
    }

    fn own_site_of(&self, macs: &[[u8; 6]], addr: &str, time: i64) -> AddressSite {
        self.with_rules(|dai, txn, rules| {
            dai.own_address_site(txn, rules, E1, &mac_set(macs), ip(addr), time)
        })
    }

    fn record_unknown(&self, customer: u32, source: AddressSource, addr: &str, now: i64) {
        let dai = self.dai();
        dai.write(|txn| {
            let rules = dai.site_rules_in(txn, customer)?;
            dai.record_unknown_site(txn, &rules, source, ip(addr), now)
        })
        .unwrap();
    }

    /// Returns the networks without a site of the endpoints' own addresses
    /// and of those in servers' records at `now`.
    fn unknown_networks(&self, now: i64) -> [Vec<(String, usize)>; 2] {
        let status = self
            .store
            .dai_host_collection_status(CUSTOMER, now)
            .unwrap();
        [
            status.unknown_site_endpoint_networks,
            status.unknown_site_record_networks,
        ]
        .map(|networks| {
            networks
                .into_iter()
                .map(|found| (found.network.to_string(), found.addresses))
                .collect()
        })
    }

    fn resolve(&self, item: DaiResolveItem) -> Result<DaiResolveAnswer, DaiResolveItemError> {
        let options = DaiResolveOptions {
            with_explanation: true,
            with_accounts: true,
            with_past_ips: true,
        };
        self.store
            .dai_resolve(CUSTOMER, &[item], options, m(60))
            .unwrap()
            .remove(0)
    }

    /// Returns the site at which `addr` seen by `sensors` is resolved.
    fn resolved(&self, sensors: &[&str], addr: &str) -> Result<String, DaiResolveItemError> {
        self.resolve(item(sensors, addr, DaiResolveWhen::At(m(5))))
            .map(|answer| answer.site)
    }
}

fn item(sensors: &[&str], addr: &str, when: DaiResolveWhen) -> DaiResolveItem {
    DaiResolveItem {
        site: None,
        sensors: sensors.iter().map(ToString::to_string).collect(),
        channels: Vec::new(),
        ip: ip(addr),
        when,
    }
}

// ---- The table ----

#[test]
fn a_table_is_replaced_whole_and_read_back_with_its_revision() {
    let (f, sites) = multi_setup();
    assert_eq!(f.table(), DaiNetworkSites::default());
    let given = [
        row("fd00:1::1:2:3/64", Some(E1), &sites.west),
        row("10.1.2.3/24", Some(E2), &sites.east),
        row("0.0.0.0/0", None, &sites.default),
        row("10.1.2.7/32", None, &sites.west),
        row("10.1.2.0/24", None, &sites.west),
        row("::/0", None, &sites.east),
        row("10.1.2.0/24", Some(E1), &sites.default),
    ];
    assert_eq!(
        f.store
            .replace_dai_network_sites(CUSTOMER, 0, &given)
            .unwrap(),
        1
    );
    let expected = vec![
        row("0.0.0.0/0", None, &sites.default),
        row("10.1.2.0/24", None, &sites.west),
        row("10.1.2.0/24", Some(E1), &sites.default),
        row("10.1.2.0/24", Some(E2), &sites.east),
        row("10.1.2.7/32", None, &sites.west),
        row("::/0", None, &sites.east),
        row("fd00:1::/64", Some(E1), &sites.west),
    ];
    assert_eq!(
        f.table(),
        DaiNetworkSites {
            rows: expected,
            revision: 1
        }
    );
    // Another customer's is its own, and an empty one has a revision too.
    assert_eq!(
        f.store.dai_network_sites(OTHER).unwrap(),
        DaiNetworkSites::default()
    );
    f.set_table(&[]);
    assert_eq!(
        f.table(),
        DaiNetworkSites {
            rows: Vec::new(),
            revision: 2
        }
    );
}

#[test]
fn a_table_has_at_most_1000_rows() {
    let (f, sites) = multi_setup();
    let rows: Vec<DaiNetworkSite> = (0..=DAI_NETWORK_SITES_MAX_ROWS)
        .map(|n| {
            row(
                &format!("10.{}.{}.0/24", n / 256, n % 256),
                None,
                &sites.east,
            )
        })
        .collect();
    let most = &rows[1..];
    assert_eq!(most.len(), 1_000);
    f.set_table(most);
    assert_eq!(f.table().rows, most);
    let error = f
        .store
        .replace_dai_network_sites(CUSTOMER, 1, &rows)
        .unwrap_err();
    assert_eq!(
        config_error(&error),
        &DaiConfigError::TooManyNetworkSites { count: 1_001 }
    );
    assert_eq!((f.table().revision, f.table().rows.len()), (1, 1_000));
}

#[test]
fn a_refused_table_changes_nothing() {
    let (f, sites) = multi_setup();
    let others = f.store.ensure_default_site(OTHER).unwrap();
    f.set_table(&[row("10.0.0.0/8", None, &sites.east)]);
    let before = f.site_dump();
    let good = row("10.2.0.0/16", None, &sites.east);
    let duplicate = |server| DaiConfigError::DuplicateNetworkSite {
        network: net("10.1.2.0/24"),
        server,
    };
    let unknown_site = |site: &str| DaiConfigError::UnknownNetworkSite {
        network: net("10.1.2.0/24"),
        server: None,
        site: site.to_string(),
    };
    let not_endpoint = |server| DaiConfigError::NotEndpointOfCustomer {
        network: net("10.1.2.0/24"),
        server,
    };
    let cases = [
        (0, vec![], DaiConfigError::StaleRevision { stored: 1 }),
        (2, vec![], DaiConfigError::StaleRevision { stored: 1 }),
        (
            1,
            vec![
                row("10.1.2.3/24", None, &sites.east),
                row("10.1.2.4/24", None, &sites.west),
            ],
            duplicate(None),
        ),
        (
            1,
            vec![
                row("10.1.2.0/24", Some(E1), &sites.east),
                row("10.1.2.0/24", Some(E1), &sites.east),
            ],
            duplicate(Some(E1)),
        ),
        (
            1,
            vec![row("10.1.2.3/24", None, "unknown0")],
            unknown_site("unknown0"),
        ),
        (
            1,
            vec![row("10.1.2.3/24", None, &others)],
            unknown_site(&others),
        ),
        (
            1,
            vec![row("10.1.2.3/24", Some(E3), &sites.east)],
            not_endpoint(E3),
        ),
        (
            1,
            vec![row("10.1.2.3/24", Some(UNKNOWN), &sites.east)],
            not_endpoint(UNKNOWN),
        ),
    ];
    for (revision, bad, expected) in cases {
        let mut rows = vec![good.clone()];
        rows.extend(bad);
        let error = f
            .store
            .replace_dai_network_sites(CUSTOMER, revision, &rows)
            .unwrap_err();
        assert_eq!(config_error(&error), &expected);
        assert_eq!(f.site_dump(), before, "{expected}");
    }
    // The message names the row.
    assert_eq!(
        duplicate(Some(E1)).to_string(),
        format!("the row of network 10.1.2.0/24 and server {E1} is listed twice")
    );
}

#[test]
fn a_table_is_apart_from_the_settings_and_the_sensors() {
    let (f, sites) = multi_setup();
    let epochs = || [A, B].map(|sensor| f.store.dai_sensor_config_epoch(sensor).unwrap());
    let (settings, before) = (f.store.dai_settings(CUSTOMER).unwrap(), epochs());
    f.set_table(&[row("10.0.0.0/8", None, &sites.east)]);
    assert_eq!(f.store.dai_settings(CUSTOMER).unwrap(), settings);
    assert_eq!(epochs(), before);
    // A save, one that turns device identification off included, keeps it.
    let table = f.table();
    f.update_settings(|update| update.device_account_identification = false);
    assert_eq!(f.table(), table);
    // Nor does it age.
    f.retention(NOON + 400 * DAY);
    assert_eq!(f.table(), table);
    // The next replacement still goes by the revision read before the save.
    assert_eq!(
        f.store.replace_dai_network_sites(CUSTOMER, 1, &[]).unwrap(),
        2
    );
}

#[test]
fn of_two_replacements_with_one_revision_one_is_refused() {
    let (f, sites) = multi_setup();
    let (mine, theirs) = (
        [row("10.1.0.0/16", None, &sites.east)],
        [row("10.2.0.0/16", None, &sites.west)],
    );
    let racing = theirs.clone();
    set_after_checks_hook(Box::new(move |db| {
        open_dai(db)
            .replace_network_sites(CUSTOMER, 0, &racing)
            .unwrap();
    }));
    let error = f
        .store
        .replace_dai_network_sites(CUSTOMER, 0, &mine)
        .unwrap_err();
    assert_eq!(
        config_error(&error),
        &DaiConfigError::StaleRevision { stored: 1 }
    );
    assert_eq!(
        f.table(),
        DaiNetworkSites {
            rows: theirs.into(),
            revision: 1
        }
    );
}

#[test]
fn a_read_during_replacements_has_the_rows_of_its_revision() {
    let (f, sites) = multi_setup();
    let (store, east): (&Store, &str) = (&f.store, &sites.east);
    // The table of revision n has n rows.
    let rows: Vec<DaiNetworkSite> = (0..100)
        .map(|n| row(&format!("10.{n}.0.0/16"), None, east))
        .collect();
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            for n in 1..=rows.len() {
                let revision = u64::try_from(n - 1).unwrap();
                store
                    .replace_dai_network_sites(CUSTOMER, revision, &rows[..n])
                    .unwrap();
            }
        });
        while !writer.is_finished() {
            let read = store.dai_network_sites(CUSTOMER).unwrap();
            assert_eq!(u64::try_from(read.rows.len()).unwrap(), read.revision);
        }
    });
    assert_eq!(f.table().revision, 100);
}

#[test]
fn a_site_that_a_row_names_is_not_removed() {
    let (f, sites) = multi_setup();
    let west = sites.west.as_str();
    f.set_table(&[
        row("10.0.0.0/8", None, &sites.east),
        row("10.1.0.0/16", Some(E1), west),
    ]);
    let error = f.store.remove_dai_site(CUSTOMER, west).unwrap_err();
    assert_eq!(
        config_error(&error),
        &DaiConfigError::SiteInNetworkTable {
            token: west.to_string()
        }
    );
    assert!(f.store.dai_site(CUSTOMER, west).unwrap().is_some());
    f.set_table(&[row("10.0.0.0/8", None, &sites.east)]);
    f.store.remove_dai_site(CUSTOMER, west).unwrap();
    assert_eq!(f.store.dai_site(CUSTOMER, west).unwrap(), None);
}

#[test]
fn a_replacement_and_a_removal_of_its_site_racing_leave_no_row_of_it() {
    // The removal commits first.
    let (f, sites) = multi_setup();
    let west = sites.west.clone();
    let rows = [row("10.0.0.0/8", None, &west)];
    let token = west.clone();
    set_after_checks_hook(Box::new(move |db| {
        open_dai(db).remove_site(CUSTOMER, &token, &NOON).unwrap();
    }));
    let error = f
        .store
        .replace_dai_network_sites(CUSTOMER, 0, &rows)
        .unwrap_err();
    assert!(matches!(
        config_error(&error),
        DaiConfigError::UnknownNetworkSite { .. }
    ));
    assert_eq!(f.table(), DaiNetworkSites::default());
    drop(f);

    // The replacement commits first.
    let (f, sites) = multi_setup();
    let rows = [row("10.0.0.0/8", None, &sites.west)];
    set_after_checks_hook(Box::new(move |db| {
        open_dai(db)
            .replace_network_sites(CUSTOMER, 0, &rows)
            .unwrap();
    }));
    let error = f.store.remove_dai_site(CUSTOMER, &sites.west).unwrap_err();
    assert!(matches!(
        config_error(&error),
        DaiConfigError::SiteInNetworkTable { .. }
    ));
    assert!(f.store.dai_site(CUSTOMER, &sites.west).unwrap().is_some());
}

#[test]
fn the_lookup_prefers_the_rows_of_the_endpoint_and_then_the_longest_prefix() {
    let table = DaiNetworkSites {
        rows: vec![
            row("10.0.0.0/8", Some(E1), "e1-8"),
            row("10.1.0.0/16", Some(E1), "e1-16"),
            row("10.0.0.0/8", None, "all-8"),
            row("10.1.0.0/16", None, "all-16"),
            row("10.1.1.0/24", None, "all-24"),
            row("10.1.1.1/32", None, "all-32"),
            row("172.16.0.0/12", Some(E2), "e2-12"),
            row("172.16.0.0/16", None, "all-172"),
            row("fd00::/8", None, "all-v6"),
        ],
        revision: 1,
    };
    for (endpoint, addr, expected) in [
        // A row of the endpoint wins over one with a longer prefix.
        (E1, "10.1.1.1", Some("e1-16")),
        (E1, "10.2.0.1", Some("e1-8")),
        (E2, "10.1.1.1", Some("all-32")),
        (E2, "10.1.1.2", Some("all-24")),
        (E2, "10.1.2.1", Some("all-16")),
        (E2, "10.2.0.1", Some("all-8")),
        // A row of another endpoint decides nothing.
        (E1, "172.16.0.1", Some("all-172")),
        (E1, "172.17.0.1", None),
        (E2, "172.17.0.1", Some("e2-12")),
        (E1, "fd00::1", Some("all-v6")),
        (E1, "fe80::1", None),
        (E1, "192.168.0.1", None),
    ] {
        assert_eq!(table.site_of(endpoint, ip(addr)), expected, "{addr}");
    }
    // The networks of one family have no address of the other.
    let everything = |cidr: &str| DaiNetworkSites {
        rows: vec![row(cidr, None, "all")],
        revision: 1,
    };
    assert_eq!(everything("0.0.0.0/0").site_of(E1, ip("::1")), None);
    assert_eq!(everything("::/0").site_of(E1, ip("10.0.0.1")), None);
    assert_eq!(everything("0.0.0.0/0").site_of(E1, ip(X)), Some("all"));
}

// ---- An address in a server's record ----

#[test]
fn an_address_in_a_record_is_at_the_one_site_or_that_of_the_lookup() {
    let anywhere = |f: &Fixture, addr: &str| {
        f.with_rules(|_, _, rules| {
            Ok(rules
                .record_site_anywhere(E1, ip(addr))
                .map(ToString::to_string))
        })
    };
    let (f, default) = single_setup();
    let west = f
        .dai()
        .create_site(CUSTOMER, "west", &[], &[], &(NOON - DAY))
        .unwrap();
    f.set_table(&[row("0.0.0.0/0", None, &west)]);
    // The one site in use comes before the table.
    assert_eq!(f.record_site(E1, X), site(&default));
    assert_eq!(f.record_site(UNKNOWN, X), site(&default));
    assert_eq!(f.record_site(E1, EXTERNAL), AddressSite::NotInternal);
    assert_eq!(anywhere(&f, EXTERNAL), Some(default));
    drop(f);

    let (f, sites) = multi_setup();
    assert_eq!(f.record_site(E1, X), AddressSite::Unknown);
    assert_eq!(anywhere(&f, X), None);
    f.set_table(&[
        row("10.0.0.0/8", None, &sites.east),
        row("10.0.0.0/8", Some(E1), &sites.west),
        row("203.0.113.0/24", None, &sites.east),
    ]);
    assert_eq!(f.record_site(E1, X), site(&sites.west));
    assert_eq!(f.record_site(E2, X), site(&sites.east));
    assert_eq!(f.record_site(E1, "fd00::1"), AddressSite::Unknown);
    assert_eq!(f.record_site(E1, EXTERNAL), AddressSite::NotInternal);
    assert_eq!(anywhere(&f, EXTERNAL), Some(sites.east));
    assert_eq!(anywhere(&f, "198.51.100.1"), None);
}

// ---- An endpoint's own address ----

#[test]
fn an_address_a_sensor_just_saw_is_at_its_site() {
    let (f, sites) = multi_setup();
    let ours = [mac_n(1)];
    f.observed(B, &arp(1, X), m(0), m(2));
    // Both edges of the hour, and evidence that starts after the report.
    assert_eq!(f.own_site(&ours, m(62)), site(&sites.east));
    assert_eq!(f.own_site(&ours, m(62) + 1), AddressSite::Unknown);
    assert_eq!(f.own_site(&ours, m(0)), site(&sites.east));
    assert_eq!(f.own_site(&ours, m(0) - 1), AddressSite::Unknown);
    // Other MACs, and any of several.
    assert_eq!(f.own_site(&[mac_n(2)], m(3)), AddressSite::Unknown);
    assert_eq!(f.own_site(&[], m(3)), AddressSite::Unknown);
    assert_eq!(f.own_site(&[mac_n(2), mac_n(1)], m(3)), site(&sites.east));
    assert_eq!(f.own_site_of(&ours, "10.0.0.6", m(3)), AddressSite::Unknown);
    // Seen at two sites, it is decided by the next step; once one of them is
    // out of the hour, by the other.
    f.observed(A, &arp(1, X), m(3), m(3));
    assert_eq!(f.own_site(&ours, m(10)), AddressSite::Unknown);
    f.set_table(&[row("10.0.0.0/8", None, &sites.west)]);
    assert_eq!(f.own_site(&ours, m(10)), site(&sites.west));
    assert_eq!(f.own_site(&ours, m(62) + 1), site(&sites.default));
}

#[test]
fn evidence_of_every_kind_with_a_mac_tells_where_an_address_was_just_seen() {
    let (f, sites) = multi_setup();
    let lease = |msg| Lease::new(msg, m(0), X, 9).body();
    let release_v6 = {
        let mut body = dhcpv6(m(0), "fd00::5", None);
        if let DaiObservationBody::Dhcpv6Lease { msg, .. } = &mut body {
            *msg = DaiDhcpv6Msg::Release;
        }
        body
    };
    let duid_mac = |body: &DaiObservationBody| match body {
        DaiObservationBody::Dhcpv6Lease { duid_mac, .. } => duid_mac.unwrap(),
        _ => unreachable!(),
    };
    let v6_mac = duid_mac(&release_v6);
    let virtual_mac = [0x00, 0x00, 0x5e, 0x00, 0x01, 0x07];
    let virtual_arp = DaiObservationBody::ArpPair {
        mac: virtual_mac,
        ip: ip(X),
        vlan: None,
        gratuitous: false,
    };
    // At a time after the lease of 5 minutes, so that no binding decides.
    let time = m(30);
    for (body, mac, addr) in [
        (lease(DaiDhcpMsg::Ack), mac_n(9), X),
        (lease(DaiDhcpMsg::InformAck), mac_n(9), X),
        (lease(DaiDhcpMsg::Release), mac_n(9), X),
        (lease(DaiDhcpMsg::Decline), mac_n(9), X),
        (arp(9, X), mac_n(9), X),
        (virtual_arp, virtual_mac, X),
        (
            radius(m(0), DaiAcctStatus::Start, Some(X)),
            [0, 0, 0, 0, 0, 9],
            X,
        ),
        (release_v6, v6_mac, "fd00::5"),
    ] {
        f.observed(B, &body, m(0), m(0));
        assert_eq!(f.own_site_of(&[mac], addr, time), site(&sites.east));
        assert_eq!(
            f.own_site_of(&[mac_n(77)], addr, time),
            AddressSite::Unknown
        );
        let dai = f.dai();
        for map in [&dai.evidence, &dai.bindings, &dai.ip_state] {
            dai.delete_prefix(map, &customer_key(CUSTOMER)).unwrap();
        }
    }
    // Evidence without a MAC tells nothing, nor does a MAC of no host.
    f.observed(B, &verified(X, "PC01$"), m(0), m(0));
    let zero = Lease {
        chaddr: vec![0; 6],
        ..Lease::ack(m(0), X, 0)
    };
    f.applied(B, &zero);
    assert_eq!(f.evidence().len(), 2);
    assert_eq!(f.own_site(&[mac_n(9), [0; 6]], time), AddressSite::Unknown);
}

#[test]
fn arp_evidence_counts_whatever_it_decided_but_an_exclusion_end_does_not() {
    let (f, sites) = multi_setup();
    f.observed(B, &arp(1, X), m(0), m(0));
    let (key, value) = f.rows(super::super::super::DAI_EVIDENCE).remove(0);
    let stored: EvidenceRow = super::super::super::deserialize(&value).unwrap();
    for decision in [
        ArpDecision::VirtualMac,
        ArpDecision::Threshold,
        ArpDecision::Capped,
        ArpDecision::Evidence { switched: false },
    ] {
        let row = EvidenceRow {
            arp: Some(decision),
            ..stored.clone()
        };
        f.put(super::super::super::DAI_EVIDENCE, &key, &row);
        assert_eq!(f.own_site(&[mac_n(1)], m(1)), site(&sites.east));
    }
    let end = EvidenceRow {
        arp: None,
        exclusion_end: Some(ArpExclusionEnd {
            mac: mac_id(1).value,
            crossing: Vec::new(),
        }),
        ..stored
    };
    f.put(super::super::super::DAI_EVIDENCE, &key, &end);
    assert_eq!(f.own_site(&[mac_n(1)], m(1)), AddressSite::Unknown);
}

#[test]
fn an_o37_of_any_claim_tells_the_site() {
    for claim in CLAIMS {
        let (f, sites) = multi_setup();
        f.observed(B, &ndp(1, X, claim), m(0), m(0));
        assert_eq!(f.own_site(&[mac_n(1)], m(1)), site(&sites.east));
        assert_eq!(f.own_site(&[mac_n(2)], m(1)), AddressSite::Unknown);
    }
}

#[test]
fn no_evidence_last_seen_before_the_hour_is_read() {
    let (f, sites) = multi_setup();
    f.observed(B, &arp(1, X), m(0), m(0));
    // A value that cannot be read fails whatever reads it.
    let corrupt = |last_seen| {
        let mut key = evidence_key_prefix(CUSTOMER, &sites.east, ip(X), last_seen);
        key.push(kind_number(Kind::ArpPair));
        key.extend([0; 16]);
        let family = super::super::super::DAI_EVIDENCE;
        f.db()
            .put_cf(f.db().cf_handle(family).unwrap(), key, b"")
            .unwrap();
    };
    let time = m(30);
    corrupt(time - HOUR - 1);
    assert_eq!(f.own_site(&[mac_n(1)], time), site(&sites.east));
    corrupt(time - HOUR);
    let dai = f.dai();
    let read = dai.write(|txn| {
        let rules = dai.site_rules_in(txn, CUSTOMER)?;
        dai.own_address_site(txn, &rules, E1, &mac_set(&[mac_n(1)]), ip(X), time)
    });
    assert!(read.is_err());
}

#[test]
fn a_binding_of_an_endpoint_in_its_lease_tells_the_site() {
    let (f, sites) = multi_setup();
    let ours = [mac_n(1)];
    // A lease of 2 hours, so the binding is in effect for 4.
    let lease = Lease {
        secs: Some(7200),
        ..Lease::ack(m(0), X, 1)
    };
    f.applied(B, &lease);
    assert_eq!(f.own_site(&ours, m(120)), site(&sites.east));
    assert_eq!(f.own_site(&ours, m(120) + 1), AddressSite::Unknown);
    assert_eq!(f.own_site(&[mac_n(2)], m(120)), AddressSite::Unknown);
    assert_eq!(f.own_site(&[], m(120)), AddressSite::Unknown);

    // By the kind and the lease end, before and after the lease of 2 hours.
    let key = binding_key(CUSTOMER, &sites.east, ip(X), m(0));
    let stored = f.binding(X, m(0));
    let with = |kind, lease_end| {
        let binding = BindingRow {
            evidence_kind: kind_number(kind),
            lease_end,
            ..stored.clone()
        };
        f.put(super::super::super::DAI_BINDINGS, &key, &binding);
        [m(120), m(120) + 1, m(240)].map(|time| f.own_site(&ours, time) == site(&sites.east))
    };
    let end = Some(m(120));
    assert_eq!(with(Kind::DhcpLease, end), [true, false, false]);
    assert_eq!(with(Kind::Dhcpv6Lease, end), [true, false, false]);
    // Not if neighbor discovery showed the device.
    let binding = BindingRow {
        evidence_kind: kind_number(Kind::Dhcpv6Lease),
        lease_end: end,
        device_by_ndp: true,
        ..stored.clone()
    };
    f.put(super::super::super::DAI_BINDINGS, &key, &binding);
    assert_eq!(f.own_site(&ours, m(100)), AddressSite::Unknown);
    assert_eq!(with(Kind::RadiusSession, None), [true, true, false]);
    assert_eq!(with(Kind::ArpPair, None), [false; 3]);
    assert_eq!(with(Kind::ArpPair, end), [false; 3]);
    assert_eq!(with(Kind::EndpointReport, end), [false; 3]);
    // The server gave no time.
    assert_eq!(with(Kind::DhcpLease, None), [false; 3]);
    assert_eq!(with(Kind::DhcpLease, end), [true, false, false]);

    // Bindings at two sites decide nothing, and the table comes after them.
    f.set_table(&[row("10.0.0.0/8", None, &sites.west)]);
    assert_eq!(f.own_site(&ours, m(110)), site(&sites.east));
    f.applied(A, &lease);
    assert_eq!(f.own_site(&ours, m(110)), site(&sites.west));
    // One of them closed, the other decides.
    f.applied(A, &Lease::release(m(30), X, 1));
    assert_eq!(f.own_site(&ours, m(110)), site(&sites.east));
    f.applied(B, &Lease::release(m(31), X, 1));
    assert_eq!(f.own_site(&ours, m(110)), site(&sites.west));
}

#[test]
fn a_radius_session_tells_the_site_of_its_address() {
    let (f, sites) = multi_setup();
    f.update_settings(|update| update.no_lease_inactivity_secs = 2 * 3600);
    let body = radius(m(0), DaiAcctStatus::Start, Some(X));
    f.observed(B, &body, m(0), m(0));
    let calling = [0, 0, 0, 0, 0, 9];
    assert!(in_effect(&f, m(61)));
    assert_eq!(f.own_site(&[calling], m(61)), site(&sites.east));
    assert_eq!(f.own_site(&[mac_n(9)], m(61)), AddressSite::Unknown);
}

/// Returns whether the one binding of [`X`] is in effect at `time`.
fn in_effect(f: &Fixture, time: i64) -> bool {
    let binding = f.binding(X, m(0));
    m(0) <= time && time < binding.effective_end()
}

#[test]
fn evidence_just_seen_at_another_site_wins_over_an_office_binding() {
    let (f, sites) = multi_setup();
    let day = Lease {
        secs: Some(86_400),
        ..Lease::ack(m(0), X, 1)
    };
    f.applied(A, &day);
    assert_eq!(f.own_site(&[mac_n(1)], m(200)), site(&sites.default));
    f.observed(B, &arp(1, X), m(180), m(180));
    assert_eq!(f.own_site(&[mac_n(1)], m(200)), site(&sites.east));
    assert!(in_effect(&f, m(200)));
}

#[test]
fn the_one_site_comes_after_the_just_seen_one_and_before_a_binding() {
    let (f, default) = single_setup();
    let ours = [mac_n(1)];
    let east = f
        .dai()
        .create_site(CUSTOMER, "east", &[B.to_string()], &[], &(NOON - DAY))
        .unwrap();
    let day = Lease {
        secs: Some(86_400),
        ..Lease::ack(m(0), X, 1)
    };
    f.applied(B, &day);
    assert_eq!(f.own_site(&ours, m(61)), site(&east));
    f.dai()
        .update_site(CUSTOMER, &east, &site_update("east", &[]), &m(1))
        .unwrap();
    f.set_table(&[row("10.0.0.0/8", None, &east)]);
    assert_eq!(f.own_site(&ours, m(60)), site(&east));
    assert_eq!(f.own_site(&ours, m(61)), site(&default));
    assert_eq!(f.own_site(&[], m(60)), site(&default));
}

#[test]
fn an_address_that_is_not_internal_is_not_decided() {
    let (f, sites) = multi_setup();
    f.observed(B, &arp(1, EXTERNAL), m(0), m(0));
    f.set_table(&[row("0.0.0.0/0", None, &sites.east)]);
    assert_eq!(
        f.own_site_of(&[mac_n(1)], EXTERNAL, m(1)),
        AddressSite::NotInternal
    );
    assert_eq!(f.own_site_of(&[mac_n(1)], X, m(1)), site(&sites.east));
}

#[test]
fn a_decision_racing_new_evidence_of_the_address_is_made_again() {
    let (f, sites) = multi_setup();
    let dai = f.dai();
    let race = Cell::new(true);
    let decided = dai
        .write(|txn| {
            let rules = dai.site_rules_in(txn, CUSTOMER)?;
            let decided =
                dai.own_address_site(txn, &rules, E1, &mac_set(&[mac_n(1)]), ip(X), m(1))?;
            if race.replace(false) {
                assert_eq!(decided, AddressSite::Unknown);
                f.observed(B, &arp(1, X), m(0), m(0));
            }
            dai.record_unknown_site(txn, &rules, AddressSource::Endpoint, ip(X), m(1))?;
            Ok(decided)
        })
        .unwrap();
    assert_eq!(decided, site(&sites.east));
}

// ---- Resolve ----

#[test]
fn an_endpoint_id_gives_the_one_site_in_use() {
    let (f, default) = single_setup();
    f.applied(A, &Lease::ack(m(0), X, 1));
    let ids = [E1, E3, UNKNOWN].map(|id| id.to_string());
    for id in &ids {
        for addr in [X, EXTERNAL, "fd00::1"] {
            for when in [
                DaiResolveWhen::At(m(2)),
                DaiResolveWhen::Window {
                    from: m(-5),
                    to: m(2),
                },
            ] {
                for sensors in [&[id.as_str()][..], &[A, id]] {
                    let mut before = sensors.to_vec();
                    // As every such entry was answered: an unknown sensor.
                    *before.last_mut().unwrap() = "unknown.example";
                    let answer = f.resolve(item(sensors, addr, when));
                    assert_eq!(answer, f.resolve(item(&before, addr, when)));
                    assert_eq!(answer.unwrap().site, default);
                }
            }
        }
    }
    // One site in use other than the default one.
    let all = [A, B, SHARED].map(String::from);
    let east = f
        .dai()
        .create_site(CUSTOMER, "east", &all, &[], &(NOON - DAY))
        .unwrap();
    assert_eq!(f.resolved(&[&ids[2]], X), Ok(east));
    assert_eq!(f.resolved(&[&ids[2]], EXTERNAL), Ok(default));
}

#[test]
fn an_endpoint_id_gives_the_site_of_the_lookup_at_several_sites() {
    let (f, sites) = multi_setup();
    let [e1, e2, e3, unknown] = [E1, E2, E3, UNKNOWN].map(|id| id.to_string());
    let none = Err(DaiResolveItemError::NoSite);
    let ambiguous = Err(DaiResolveItemError::SiteAmbiguous);
    // Never the default site, without a table and with one.
    for id in [&e1, &e3, &unknown] {
        assert_eq!(f.resolved(&[id], X), none);
        assert_eq!(f.resolved(&[A, id], X), none);
    }
    f.set_table(&[
        row("10.0.0.0/8", None, &sites.east),
        row("10.0.0.0/16", Some(E2), &sites.default),
        row("10.9.0.0/16", Some(E1), &sites.west),
    ]);
    let ok = |site: &str| Ok(site.to_string());
    assert_eq!(f.resolved(&[&e1], X), ok(&sites.east));
    assert_eq!(f.resolved(&[&e1.to_uppercase()], X), ok(&sites.east));
    assert_eq!(f.resolved(&[&e1], "10.9.0.1"), ok(&sites.west));
    // A row names the default site.
    assert_eq!(f.resolved(&[&e2], X), ok(&sites.default));
    assert_eq!(f.resolved(&[&e1], "fd00::1"), none);
    assert_eq!(f.resolved(&[&e3], X), none);
    assert_eq!(f.resolved(&[&unknown], X), none);

    // With sensors and other endpoints, in any order.
    assert_eq!(f.resolved(&[&e1, B], X), ok(&sites.east));
    assert_eq!(f.resolved(&[A, &e1], X), ambiguous);
    assert_eq!(f.resolved(&[A, &e2], X), ok(&sites.default));
    assert_eq!(f.resolved(&[&e1, &e2], "10.8.0.1"), ok(&sites.east));
    assert_eq!(f.resolved(&[&e1, &e2], X), ambiguous);
    for sensors in [[&e1, &e2, &unknown], [&unknown, &e1, &e2]] {
        assert_eq!(f.resolved(&sensors.map(String::as_str), X), none);
    }

    // The current table decides, whatever time or window is asked about.
    for when in [
        DaiResolveWhen::At(m(-9000)),
        DaiResolveWhen::Window {
            from: m(-9000),
            to: m(50),
        },
    ] {
        let answer = f.resolve(item(&[&e1], X, when)).unwrap();
        assert_eq!(answer.site, sites.east);
        assert_eq!(answer.site_name.as_deref(), Some("east"));
        assert_eq!(answer.subject, format!("ip:{}/{X}", sites.east));
    }
}

#[test]
fn the_items_of_one_call_are_answered_apart() {
    let (f, sites) = multi_setup();
    f.set_table(&[
        row("10.0.0.0/8", None, &sites.east),
        row("10.0.0.0/8", Some(E2), &sites.west),
    ]);
    let [e1, e2, e3] = [E1, E2, E3].map(|id| id.to_string());
    let items = [
        (&e3, X),
        (&e1, X),
        // E3 is an endpoint id in the first item and an unknown sensor here.
        (&e3, EXTERNAL),
        (&e2, X),
        (&e2, "fd00::1"),
    ]
    .map(|(id, addr)| item(&[id], addr, DaiResolveWhen::At(m(5))));
    let answers: Vec<Result<String, DaiResolveItemError>> = f
        .store
        .dai_resolve(CUSTOMER, &items, DaiResolveOptions::default(), m(60))
        .unwrap()
        .into_iter()
        .map(|answer| answer.map(|answer| answer.site))
        .collect();
    assert_eq!(
        answers,
        [
            Err(DaiResolveItemError::NoSite),
            Ok(sites.east),
            Ok(sites.default),
            Ok(sites.west),
            Err(DaiResolveItemError::NoSite),
        ]
    );
}

#[test]
fn an_endpoint_id_names_the_device_at_its_site() {
    let (f, sites) = multi_setup();
    f.applied(A, &Lease::ack(m(4), X, 1));
    f.applied(B, &Lease::ack(m(4), X, 2));
    f.set_table(&[
        row("10.0.0.0/8", None, &sites.east),
        row("10.0.0.0/8", Some(E2), &sites.default),
    ]);
    for (endpoint, n) in [(E1, 2), (E2, 1)] {
        let id = endpoint.to_string();
        let answer = f
            .resolve(item(&[&id], X, DaiResolveWhen::At(m(5))))
            .unwrap();
        assert_eq!(answer.devices, [f.owner(n)]);
    }
}

#[test]
fn an_endpoint_id_changes_nothing_for_other_items() {
    let (f, sites) = multi_setup();
    let id = E1.to_string();
    f.set_table(&[row("0.0.0.0/0", None, &sites.east)]);
    // An address that is not internal.
    for sensors in [&[id.as_str()][..], &[id.as_str(), A], &[B, id.as_str()]] {
        let unknown: Vec<&str> = sensors
            .iter()
            .map(|name| if *name == id { "unknown.example" } else { name })
            .collect();
        let when = DaiResolveWhen::At(m(5));
        assert_eq!(
            f.resolve(item(sensors, EXTERNAL, when)),
            f.resolve(item(&unknown, EXTERNAL, when))
        );
    }
    let answer = f
        .resolve(item(&[&id], EXTERNAL, DaiResolveWhen::At(m(5))))
        .unwrap();
    assert_eq!(answer.site, sites.default);
    assert_eq!(answer.subject, format!("ip:{EXTERNAL}"));
    // An unknown sensor with an ordinary name.
    assert_eq!(
        f.resolved(&["unknown.example"], X),
        Ok(sites.default.clone())
    );
    // An item with a site, with both and with neither.
    let mut with_site = item(&[], X, DaiResolveWhen::At(m(5)));
    assert_eq!(
        f.resolve(with_site.clone()),
        Err(DaiResolveItemError::SiteRequired)
    );
    with_site.site = Some(sites.west.clone());
    assert_eq!(f.resolve(with_site.clone()).unwrap().site, sites.west);
    with_site.sensors.push(id);
    assert_eq!(
        f.resolve(with_site),
        Err(DaiResolveItemError::SiteAndSensors)
    );
}

#[test]
fn an_endpoint_id_chooses_the_site_with_device_identification_off() {
    let off = |f: &Fixture| {
        f.update_settings(|update| update.device_account_identification = false);
    };
    let [e1, e2, e3, unknown] = [E1, E2, E3, UNKNOWN].map(|id| id.to_string());
    let rows = |all: &str, of_e2: &str| {
        [
            row("10.0.0.0/8", None, all),
            row("10.0.0.0/8", Some(E2), of_e2),
        ]
    };
    let subject = |f: &Fixture, sensors: &[&str], addr: &str| {
        f.resolve(item(sensors, addr, DaiResolveWhen::At(m(5))))
            .map(|answer| {
                assert_eq!(answer.kind, crate::DaiSubjectKind::Ip);
                (answer.site, answer.subject)
            })
    };

    let (f, sites) = multi_setup();
    f.applied(B, &Lease::ack(m(4), X, 1));
    off(&f);
    let none = Err(DaiResolveItemError::NoSite);
    assert_eq!(subject(&f, &[&e1], X), none);
    f.set_table(&rows(&sites.east, &sites.west));
    let at_site = |site: &str| Ok((site.to_string(), format!("ip:{site}/{X}")));
    assert_eq!(subject(&f, &[&e1], X), at_site(&sites.east));
    assert_eq!(subject(&f, &[&e1, B], X), at_site(&sites.east));
    assert_eq!(subject(&f, &[&e2], X), at_site(&sites.west));
    for id in [&e1, &e2] {
        assert_eq!(subject(&f, &[id], "fd00::1"), none);
    }
    for id in [&e3, &unknown] {
        assert_eq!(subject(&f, &[id], X), none);
    }
    assert_eq!(
        subject(&f, &[A, &e1], X),
        Err(DaiResolveItemError::SiteAmbiguous)
    );
    assert_eq!(
        subject(&f, &[&e1], EXTERNAL),
        Ok((sites.default, format!("ip:{EXTERNAL}")))
    );
    drop(f);

    // With one site in use the table does not matter.
    let (f, default) = single_setup();
    let unused = f
        .dai()
        .create_site(CUSTOMER, "unused", &[], &[], &(NOON - DAY))
        .unwrap();
    off(&f);
    for table in [&[][..], &rows(&unused, &unused)] {
        f.set_table(table);
        for id in [&e1, &e2, &e3, &unknown] {
            assert_eq!(
                subject(&f, &[id], X),
                Ok((default.clone(), format!("ip:{X}")))
            );
        }
    }
}

#[test]
fn a_sensor_whose_name_is_a_uuid_is_no_endpoint() {
    let (f, sites) = multi_setup();
    f.set_table(&[row("10.0.0.0/8", None, &sites.default)]);
    let name = E1.to_string();
    let put = |customer_id| {
        f.put(
            super::super::super::DAI_SENSOR_SITE_HISTORY,
            &sensor_site_key(&name, m(0), customer_id),
            &sensor_only(&sites.west),
        );
    };
    // The history of another customer's sensor does not make it one of ours.
    put(OTHER);
    assert_eq!(f.resolved(&[&name], X), Ok(sites.default.clone()));
    put(CUSTOMER);
    assert_eq!(f.resolved(&[&name], X), Ok(sites.west.clone()));
    // One the customer has now, without history.
    let listed = Uuid::from_u128(77).to_string();
    assert_eq!(f.resolved(&[&listed], X), Err(DaiResolveItemError::NoSite));
    f.put(
        super::super::super::DAI_CUSTOMER_SITES,
        &site_key(CUSTOMER, &sites.east),
        &SiteValue {
            name: "east".to_string(),
            sensors: vec![B.to_string(), listed.clone()],
            channels: Vec::new(),
            is_default: false,
        },
    );
    assert_eq!(f.resolved(&[&listed], X), Ok(sites.default));
}

// ---- Addresses without a site ----

#[test]
fn an_address_without_a_site_counts_once_per_source_for_24_hours() {
    use AddressSource::{Endpoint, ServerRecord};
    let (f, sites) = multi_setup();
    assert_eq!(f.unknown_networks(NOON), [vec![], vec![]]);
    for (source, addr, time) in [
        (Endpoint, "10.0.0.1", m(0)),
        (Endpoint, "10.0.0.1", m(9)),
        // An earlier decision committed later keeps the later time.
        (Endpoint, "10.0.0.1", m(5)),
        (Endpoint, "10.0.0.2", m(5)),
        (Endpoint, "10.0.1.1", m(0)),
        (ServerRecord, "10.0.0.1", m(0)),
        (ServerRecord, "fd00::1", m(0)),
        (ServerRecord, "fd00::2:0:0:1", m(0)),
        (ServerRecord, "fd00:0:0:1::1", m(0)),
        // Not internal, so nothing is unknown about it.
        (Endpoint, EXTERNAL, m(0)),
        (ServerRecord, EXTERNAL, m(0)),
    ] {
        f.record_unknown(CUSTOMER, source, addr, time);
    }
    f.record_unknown(OTHER, Endpoint, "10.0.0.3", m(0));
    let of = |networks: &[(&str, usize)]| -> Vec<(String, usize)> {
        networks
            .iter()
            .map(|(network, count)| (network.to_string(), *count))
            .collect()
    };
    let all = [
        of(&[("10.0.0.0/24", 2), ("10.0.1.0/24", 1)]),
        of(&[("fd00::/64", 2), ("10.0.0.0/24", 1), ("fd00:0:0:1::/64", 1)]),
    ];
    assert_eq!(f.unknown_networks(m(10)), all);
    // A table with a row for them removes none.
    f.set_table(&[row("0.0.0.0/0", None, &sites.east)]);
    assert_eq!(f.unknown_networks(m(0) + DAY)[1], all[1]);

    // Both sides of 24 hours, in the counts and in the retention.
    for (now, expected) in [
        (m(0) + DAY + 1, of(&[("10.0.0.0/24", 2)])),
        (m(5) + DAY, of(&[("10.0.0.0/24", 2)])),
        (m(5) + DAY + 1, of(&[("10.0.0.0/24", 1)])),
        (m(9) + DAY, of(&[("10.0.0.0/24", 1)])),
        (m(9) + DAY + 1, of(&[])),
    ] {
        assert_eq!(f.unknown_networks(now), [expected.clone(), vec![]]);
    }
    let family = super::super::super::DAI_UNKNOWN_SITE_ADDRESSES;
    for (now, rows) in [
        // The seven counted before and the other customer's.
        (m(0) + DAY, 8),
        (m(0) + DAY + 1, 2),
        (m(5) + DAY, 2),
        (m(5) + DAY + 1, 1),
        (m(9) + DAY, 1),
        (m(9) + DAY + 1, 0),
    ] {
        f.retention(now);
        assert_eq!(f.count(family), rows, "{}", now - m(0) - DAY);
    }
}

#[test]
fn the_100_networks_with_the_most_addresses_are_listed() {
    let (f, _) = multi_setup();
    let dai = f.dai();
    dai.write(|txn| {
        let rules = dai.site_rules_in(txn, CUSTOMER)?;
        for n in 0..=DAI_UNKNOWN_SITE_MAX_NETWORKS {
            // The last network has two addresses, and all others one.
            for host in 1..=1 + n / DAI_UNKNOWN_SITE_MAX_NETWORKS {
                let addr = ip(&format!("10.0.{n}.{host}"));
                dai.record_unknown_site(txn, &rules, AddressSource::Endpoint, addr, NOON)?;
            }
        }
        Ok(())
    })
    .unwrap();
    let [networks, records] = f.unknown_networks(NOON);
    assert_eq!(networks.len(), 100);
    assert_eq!(networks[0], ("10.0.100.0/24".to_string(), 2));
    assert_eq!(networks[1], ("10.0.0.0/24".to_string(), 1));
    assert_eq!(networks[99], ("10.0.98.0/24".to_string(), 1));
    assert_eq!(records, []);
}

// ---- Deletion and backup ----

/// Gives both customers a table and a recorded address of each source.
fn fill(f: &Fixture) {
    for (customer, endpoint) in [(CUSTOMER, E1), (OTHER, E3)] {
        let default = f.store.ensure_default_site(customer).unwrap();
        f.store
            .replace_dai_network_sites(customer, 0, &[row("10.0.0.0/8", Some(endpoint), &default)])
            .unwrap();
        for source in [AddressSource::Endpoint, AddressSource::ServerRecord] {
            f.record_unknown(customer, source, X, NOON);
        }
    }
    assert_eq!(
        f.site_dump().iter().map(Vec::len).collect::<Vec<_>>(),
        [2, 4]
    );
}

#[test]
fn deleting_a_customer_removes_its_table_and_recorded_addresses_only() {
    let (f, _) = multi_setup();
    fill(&f);
    let others = SITE_FAMILIES.map(|family| f.rows_of(family, OTHER));
    // An address recorded while the deletion runs goes as well.
    set_before_commit_hook(Box::new(|db| {
        let dai = open_dai(db);
        dai.write(|txn| {
            let rules = dai.site_rules_in(txn, CUSTOMER)?;
            dai.record_unknown_site(txn, &rules, AddressSource::Endpoint, ip("10.0.0.7"), NOON)
        })
        .unwrap();
    }));
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert_eq!(f.site_dump(), others);
    assert_eq!(f.table(), DaiNetworkSites::default());
    // Once it is deleted, nothing of it is recorded.
    f.record_unknown(CUSTOMER, AddressSource::Endpoint, X, NOON);
    assert_eq!(f.site_dump(), others);
}

#[test]
fn a_replacement_and_a_deletion_of_the_customer_racing_leave_no_table() {
    // The deletion commits first: the retry finds revision 0, as expected, and
    // must not store the table again, not even an empty one.
    for with_row in [false, true] {
        let (f, sites) = multi_setup();
        let rows: Vec<DaiNetworkSite> = with_row
            .then(|| row("10.0.0.0/8", None, &sites.east))
            .into_iter()
            .collect();
        set_after_checks_hook(Box::new(|db| {
            open_dai(db).delete_customer(CUSTOMER, &[]).unwrap();
        }));
        let error = f
            .store
            .replace_dai_network_sites(CUSTOMER, 0, &rows)
            .unwrap_err();
        if with_row {
            assert!(matches!(
                config_error(&error),
                DaiConfigError::UnknownNetworkSite { .. }
            ));
        } else {
            assert_eq!(config_error(&error), &DaiConfigError::NoStoredSite);
        }
        assert_eq!(f.store.dai_sites(CUSTOMER).unwrap(), []);
        assert!(f.site_dump().iter().all(Vec::is_empty));
        assert_eq!(f.table(), DaiNetworkSites::default());
    }

    // The replacement commits first: the deletion runs again and removes it.
    let (f, _) = multi_setup();
    set_before_commit_hook(Box::new(|db| {
        assert_eq!(
            open_dai(db)
                .replace_network_sites(CUSTOMER, 0, &[])
                .unwrap(),
            1
        );
    }));
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert!(f.site_dump().iter().all(Vec::is_empty));
}

#[test]
fn a_backup_keeps_the_table_and_the_recorded_addresses() {
    let (mut f, _) = multi_setup();
    fill(&f);
    let before = f.site_dump();
    Rc::get_mut(&mut f.store).unwrap().backup(true, 1).unwrap();
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert_ne!(f.site_dump(), before);
    Rc::get_mut(&mut f.store)
        .unwrap()
        .restore_from_latest_backup()
        .unwrap();
    assert_eq!(f.site_dump(), before);
}
