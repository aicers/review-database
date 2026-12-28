//! Tests of the candidate ranges that come of the addresses endpoints report,
//! alone and together with the blocks and the advertised prefixes of the sensors.

use review_protocol::types::DaiRangeEvidence;

use super::super::super::range::{BlockRow, block_key, subnet_key};
use super::*;
use crate::{
    DaiRangeCandidate, DaiRangeCandidateEvidence as Candidate,
    tables::{DAI_RANGE_BLOCKS, DAI_RANGE_SUBNETS},
};

/// The day of the reads, after that of [`NOON`]. Their window is from day 1 to 14.
const TODAY: i64 = 15;
const HOSTS: [Evidence; 3] = [Evidence::DcLog, Evidence::Logon, Evidence::HostState];
const RANGE: &str = "10.1.0.0/24";

// ---- Helpers ----

/// Returns the values of a candidate without router advertisements, in the order
/// of the evidences.
fn values(sensor: u64, dc_log: u64, logon: u64, host_state: u64) -> BTreeMap<Candidate, u64> {
    BTreeMap::from([
        (Candidate::Sensor, sensor),
        (Candidate::DcLog, dc_log),
        (Candidate::Logon, logon),
        (Candidate::HostState, host_state),
        (Candidate::RouterAdvertisement, 0),
    ])
}

/// Returns the first `count` addresses of `range`.
fn addrs_of(range: &str, count: usize) -> BTreeSet<IpAddr> {
    net(range).hosts().take(count).collect()
}

impl Fixture {
    /// Returns the candidates on the day `today`, whose number the collection status
    /// has too.
    fn candidates_on(&self, today: i64) -> Vec<DaiRangeCandidate> {
        let candidates = self.store.dai_range_candidates(CUSTOMER, d(today)).unwrap();
        let status = self.store.dai_collection_status(CUSTOMER, d(today));
        assert_eq!(status.unwrap().candidate_ranges, candidates.len());
        candidates
    }

    fn candidates(&self) -> Vec<DaiRangeCandidate> {
        self.candidates_on(TODAY)
    }

    fn found_ranges(&self) -> Vec<String> {
        let candidates = self.candidates().into_iter();
        candidates.map(|found| found.range.to_string()).collect()
    }

    /// Stores a row of `evidence` for `range` on each of `days`, changed by
    /// `change`.
    fn put_ranges(
        &self,
        evidence: Evidence,
        range: &str,
        days: &[i32],
        change: impl Fn(&mut HostRangeRow),
    ) {
        for day in days {
            let key = HostRangeKey {
                date: date_of(NOON).unwrap() + day,
                evidence,
                range: net(range),
            };
            let mut row = HostRangeRow {
                addrs: addrs_of(range, 1),
                count: 1,
                ..HostRangeRow::default()
            };
            change(&mut row);
            self.put(DAI_HOST_RANGES, &key.encode(CUSTOMER), &row);
        }
    }

    fn put_range(&self, evidence: Evidence, range: &str, days: &[i32]) {
        self.put_ranges(evidence, range, days, |_| {});
    }

    /// Stores a block that `sensor` saw `addrs` addresses of on each of `days`.
    fn put_blocks(&self, sensor: &str, block: &str, days: &[i32], addrs: u32) {
        self.put_day_blocks(DaiRangeEvidence::Sensor, sensor, block, days, addrs);
    }

    /// Stores a prefix that `sensor` saw `routers` routers advertise on each of
    /// `days`.
    fn put_adverts(&self, sensor: &str, prefix: &str, days: &[i32], routers: u32) {
        let evidence = DaiRangeEvidence::RouterAdvertisement;
        self.put_day_blocks(evidence, sensor, prefix, days, routers);
    }

    fn put_day_blocks(
        &self,
        evidence: DaiRangeEvidence,
        sensor: &str,
        block: &str,
        days: &[i32],
        distinct_addrs: u32,
    ) {
        for day in days {
            let date = date_of(NOON).unwrap() + day;
            let key = block_key(CUSTOMER, sensor, date, evidence, net(block));
            let row = BlockRow {
                version: 1,
                distinct_addrs,
                conns: 1,
                saturated: false,
            };
            self.put(DAI_RANGE_BLOCKS, &key, &row);
        }
    }
}

// ---- The threshold ----

#[test]
fn each_evidence_alone_makes_a_candidate_on_3_dates() {
    // From the records and the tables themselves.
    for evidence in HOSTS {
        let f = fixture();
        let default = f.store.ensure_default_site(CUSTOMER).unwrap();
        let count = |day: i64| match evidence {
            Evidence::DcLog => f.host(&ticket(DC, "10.1.0.1", d(day))),
            Evidence::Logon => f.host(&ssh(LIN, "10.1.0.1", d(day))),
            Evidence::HostState if day == 1 => {
                f.put_interfaces(LIN, &[ethernet("10.1.0.1")], d(1));
            }
            Evidence::HostState => f.confirm_table(LIN, DaiHostTable::Interface, d(day)),
        };
        count(1);
        count(2);
        assert_eq!(f.candidates(), [], "{evidence:?}");
        count(5);
        let mut values = values(0, 0, 0, 0);
        values.insert(evidence.into(), 3);
        let expected = DaiRangeCandidate {
            range: net(RANGE),
            seen_addrs: 1,
            seen_addrs_at_least: false,
            router_count: 0,
            values,
            first_date: date_of(d(1)).unwrap(),
            last_date: date_of(d(5)).unwrap(),
            sites: vec![default],
            site_unknown: false,
            cgnat: false,
        };
        assert_eq!(f.candidates(), [expected]);
    }
}

#[test]
fn dates_of_different_evidences_do_not_add_up() {
    let f = fixture();
    f.put_range(Evidence::DcLog, RANGE, &[1, 2]);
    for (days, evidence) in [(&[3][..], Evidence::Logon), (&[3, 4], Evidence::HostState)] {
        f.put_range(evidence, RANGE, days);
        assert_eq!(f.candidates(), []);
    }
    f.put_blocks(A, RANGE, &[5, 6], 1);
    assert_eq!(f.candidates(), []);
    // With one that has 3, all of them show.
    f.put_range(Evidence::Logon, RANGE, &[2, 9]);
    let [found] = f.candidates().try_into().unwrap();
    assert_eq!(found.values, values(2, 2, 3, 2));
    let dates = [found.first_date, found.last_date].map(|date| date - date_of(NOON).unwrap());
    assert_eq!(dates, [1, 9]);
}

#[test]
fn only_the_dates_of_the_window_count() {
    let f = fixture();
    f.put_range(Evidence::Logon, RANGE, &[0, 1, 14, 15, 16]);
    assert_eq!(f.candidates(), []);
    // Today's is complete tomorrow, when day 1 is out.
    assert_eq!(f.candidates_on(TODAY + 1), []);
    f.put_range(Evidence::Logon, RANGE, &[7]);
    let [found] = f.candidates().try_into().unwrap();
    assert_eq!(found.values, values(0, 0, 3, 0));
    let dates = [found.first_date, found.last_date].map(|date| date - date_of(NOON).unwrap());
    assert_eq!(dates, [1, 14]);
}

// ---- Ranges ----

#[test]
fn equal_ranges_are_one_candidate_and_others_stay_apart() {
    let f = fixture();
    let days = [1, 2, 3];
    f.put_blocks(A, RANGE, &days, 5);
    f.put_range(Evidence::HostState, RANGE, &days);
    f.put_range(Evidence::HostState, "10.1.0.0/16", &days);
    f.put_range(Evidence::DcLog, "10.1.7.0/24", &days);
    let found: Vec<_> = f
        .candidates()
        .into_iter()
        .map(|found| (found.range.to_string(), found.values, found.seen_addrs))
        .collect();
    // The /16 widens no block.
    assert_eq!(
        found,
        [
            ("10.1.0.0/16".to_string(), values(0, 0, 0, 3), 1),
            (RANGE.to_string(), values(3, 0, 0, 3), 5),
            ("10.1.7.0/24".to_string(), values(0, 3, 0, 0), 1),
        ]
    );
    // A subnet a sensor saw widens its blocks, and no host range.
    let date = date_of(NOON).unwrap() + 1;
    let subnet = subnet_key(CUSTOMER, A, date, net("10.1.0.0/20"));
    f.put(DAI_RANGE_SUBNETS, &subnet, &());
    let ranges = ["10.1.0.0/16", "10.1.0.0/20", RANGE, "10.1.7.0/24"];
    assert_eq!(f.found_ranges(), ranges);
}

#[test]
fn a_public_range_is_a_candidate_without_its_sensor_blocks() {
    let public = "203.0.113.0/24";
    let f = fixture();
    let days = [1, 2, 3];
    f.put_blocks(A, public, &[1, 2, 3, 4], 90);
    assert_eq!(f.candidates(), []);
    f.put_range(Evidence::DcLog, public, &days);
    f.put_range(Evidence::HostState, "2001:db8::/64", &days);
    let [v4, v6] = f.candidates().try_into().unwrap();
    assert_eq!((v4.range, v6.range), (net(public), net("2001:db8::/64")));
    assert_eq!((v4.values, v4.seen_addrs), (values(0, 3, 0, 0), 1));
    assert_eq!(v4.last_date, date_of(d(3)).unwrap());
    // That of the sensor is not shown either.
    assert_eq!(v4.sites, Vec::<String>::new());
}

#[test]
fn registered_and_ignored_ranges_are_left_out() {
    let f = fixture();
    let days = [1, 2, 3];
    f.put_range(Evidence::DcLog, "203.0.113.0/24", &days);
    f.put_range(Evidence::Logon, "100.64.1.0/24", &days);
    f.put_range(Evidence::HostState, "10.200.0.0/14", &days);
    let all = ["10.200.0.0/14", "100.64.1.0/24", "203.0.113.0/24"];
    assert_eq!(f.found_ranges(), all);
    assert!(f.candidates()[1].cgnat);
    f.store
        .ignore_dai_range(CUSTOMER, net("203.0.113.0/24"), "alice", NOON)
        .unwrap();
    assert_eq!(f.found_ranges(), all[..2]);

    // Registered after the addresses were counted, as an IP range.
    let range = ip("100.64.0.0")..=ip("100.64.9.255");
    let group = HostNetworkGroup::new(Vec::new(), Vec::new(), vec![range]);
    let networks = vec![network(NetworkType::Extranet, group)];
    let map = f.store.customer_networks_map();
    let revision = map.get(CUSTOMER).unwrap().unwrap().revision;
    map.replace(CUSTOMER, revision + 1, networks).unwrap();
    assert_eq!(f.found_ranges(), all[..1]);
}

// ---- Fields ----

#[test]
fn the_seen_addresses_are_the_most_of_one_evidence_on_a_date() {
    let f = fixture();
    let wide = "10.1.0.0/16";
    let with = |count, left_out| {
        move |row: &mut HostRangeRow| {
            row.addrs = addrs_of(wide, count);
            row.addrs_left_out = left_out;
        }
    };
    let seen = |f: &Fixture| {
        let [found] = f.candidates().try_into().unwrap();
        (found.seen_addrs, found.seen_addrs_at_least)
    };
    f.put_ranges(Evidence::DcLog, wide, &[1, 2, 3], with(3, false));
    f.put_ranges(Evidence::Logon, wide, &[1], with(256, false));
    assert_eq!(seen(&f), (256, false));
    f.put_ranges(Evidence::HostState, wide, &[2], with(256, true));
    assert_eq!(seen(&f), (256, true));
    drop(f);

    // More of a sensor are exact.
    let f = fixture();
    f.put_ranges(Evidence::DcLog, RANGE, &[1, 2, 3], |row| {
        row.addrs_left_out = true;
    });
    assert_eq!(seen(&f), (1, true));
    f.put_blocks(A, RANGE, &[1], 200);
    assert_eq!(seen(&f), (200, false));
    // As many leave it a lower bound.
    f.put_blocks(A, RANGE, &[1], 1);
    assert_eq!(seen(&f), (1, true));
}

#[test]
fn a_257th_address_makes_the_number_a_lower_bound() {
    let f = fixture();
    let table = |addrs: &[String]| {
        let wide = |addr| (Some("ethernet"), addr, Some(16), None);
        let rows: Vec<_> = addrs.iter().map(|addr| wide(addr.as_str())).collect();
        interface_rows(&rows)
    };
    let addrs: Vec<String> = (0..257)
        .map(|n| format!("10.1.{}.{}", n / 256, n % 256))
        .collect();
    for day in 1..=3 {
        store_in(
            &f.dai(),
            &table_of(LIN, table(&addrs[..256]), d(day), false),
            d(day),
        );
    }
    let seen = |f: &Fixture| {
        let [found] = f.candidates().try_into().unwrap();
        (found.seen_addrs, found.seen_addrs_at_least)
    };
    assert_eq!(seen(&f), (256, false));
    store_in(&f.dai(), &table_of(LIN, table(&addrs), d(4), false), d(4));
    assert_eq!(seen(&f), (256, true));
}

#[test]
fn a_candidate_has_the_sites_stored_and_whether_one_was_unknown() {
    let (f, [default, east, west]) = multi();
    let sites = |f: &Fixture| {
        let [found] = f.candidates().try_into().unwrap();
        (found.sites, found.site_unknown)
    };
    let sorted = |sites: &[&String]| {
        let mut sites: Vec<String> = sites.iter().map(ToString::to_string).collect();
        sites.sort_unstable();
        sites
    };
    // Without a row of the table, an address is not at the default site.
    for day in 1..=3 {
        f.host(&ssh(LIN, "10.1.0.1", d(day)));
    }
    assert_eq!(sites(&f), (Vec::new(), true));
    // One evidence that is below the threshold adds its site.
    f.put_sites(&[("10.1.0.0/24", None, &west)]);
    f.host(&ticket(DC, "10.1.0.1", d(4)));
    assert_eq!(sites(&f), (sorted(&[&west]), true));
    // Sensors add theirs, as they do alone.
    f.put_blocks(A, RANGE, &[1], 1);
    f.put_blocks(B, RANGE, &[2], 1);
    assert_eq!(sites(&f), (sorted(&[&default, &east, &west]), true));

    // Nothing later changes what is stored: not the table, nor that the site is
    // removed.
    f.put_sites(&[]);
    f.store.remove_dai_site(CUSTOMER, &west).unwrap();
    assert_eq!(sites(&f), (sorted(&[&default, &east, &west]), true));
    // Once the dates with an unknown site are out of the window, it is known.
    f.put_sites(&[("10.1.0.0/24", None, &east)]);
    for day in 5..=7 {
        f.host(&ssh(LIN, "10.1.0.1", d(day)));
    }
    let [found] = f.candidates_on(18).try_into().unwrap();
    assert_eq!(
        (found.sites, found.site_unknown),
        (sorted(&[&east, &west]), false)
    );
}

// ---- Router advertisements ----

#[test]
fn dates_of_router_advertisements_and_hosts_do_not_add_up() {
    let f = fixture();
    let prefix = "fd00:1::/64";
    f.put_adverts(A, prefix, &[1, 2], 1);
    for evidence in HOSTS {
        f.put_range(evidence, prefix, &[3, 4]);
        assert_eq!(f.candidates(), [], "{evidence:?}");
    }
    f.put_blocks(A, prefix, &[5], 1);
    assert_eq!(f.candidates(), []);
    // With one that has 3, all of them show, the router count of too few dates
    // included.
    f.put_range(Evidence::Logon, prefix, &[9]);
    let [found] = f.candidates().try_into().unwrap();
    let mut expected = values(1, 2, 3, 2);
    expected.insert(Candidate::RouterAdvertisement, 2);
    assert_eq!((found.values, found.router_count), (expected, 1));
    let dates = [found.first_date, found.last_date].map(|date| date - date_of(NOON).unwrap());
    assert_eq!(dates, [1, 9]);
}

#[test]
fn a_range_of_every_evidence_counts_addresses_and_routers_apart() {
    let f = fixture();
    let [private, public] = ["fd00:1::/64", "2001:db8::/64"];
    for range in [private, public] {
        f.put_adverts(A, range, &[1, 2], 300);
        f.put_adverts(B, range, &[2], 400);
        f.put_blocks(A, range, &[3, 4, 5], 20);
        f.put_ranges(Evidence::DcLog, range, &[1, 2, 3], |row| {
            row.addrs = addrs_of(range, 7);
            row.addrs_left_out = true;
        });
    }
    let [public, private] = f.candidates().try_into().unwrap();
    let with_routers = |mut values: BTreeMap<Candidate, u64>| {
        values.insert(Candidate::RouterAdvertisement, 3);
        values
    };
    assert_eq!(private.values, with_routers(values(3, 3, 0, 0)));
    assert_eq!((private.seen_addrs, private.router_count), (20, 400));
    assert!(!private.seen_addrs_at_least);
    // What the sensor saw of the public one is left out, the routers are not.
    assert_eq!(public.values, with_routers(values(0, 3, 0, 0)));
    assert_eq!((public.seen_addrs, public.router_count), (7, 400));
    assert!(public.seen_addrs_at_least);
    assert_eq!(public.last_date, date_of(d(3)).unwrap());
}

// ---- Device identification off ----

#[test]
fn while_identification_is_off_only_sensors_count() {
    let f = fixture();
    let days = [1, 2, 3];
    f.put_blocks(A, RANGE, &days, 1);
    f.put_blocks(A, "10.2.0.0/24", &[1, 2], 1);
    f.put_adverts(A, "2001:db8::/64", &days, 2);
    let alone = f.candidates();
    assert_eq!(f.found_ranges(), [RANGE, "2001:db8::/64"]);
    for evidence in HOSTS {
        for range in [RANGE, "10.2.0.0/24", "10.3.0.0/24"] {
            f.put_ranges(evidence, range, &days, |row| row.site_unknown = true);
        }
    }
    let all = [RANGE, "10.2.0.0/24", "10.3.0.0/24", "2001:db8::/64"];
    assert_eq!(f.found_ranges(), all);
    f.update_settings(|update| update.device_account_identification = false);
    assert_eq!(f.candidates(), alone);
    f.update_settings(|update| update.device_account_identification = true);
    assert_eq!(f.found_ranges(), all);
}
