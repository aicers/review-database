//! Tests of the range days and candidates of the evidence
//! `RouterAdvertisement`, alone and beside those of `Sensor`.

use super::*;

const RA: Evidence = Evidence::RouterAdvertisement;
/// Both evidences, in the order they are listed.
const BOTH: [Evidence; 2] = [Evidence::Sensor, RA];
/// A public /64.
const PUBLIC: &str = "2001:db8:1:2::/64";
/// A private /64.
const PRIVATE: &str = "fd00:1:2:3::/64";

fn unit_of(evidence: Evidence, sensor: &str, date: i32) -> DaiRangeUnit {
    DaiRangeUnit {
        evidence,
        ..unit(sensor, date)
    }
}

/// Returns `prefix` as `routers` routers advertised it.
fn advert(prefix: &str, routers: u32) -> DaiRangeBlock {
    block(prefix, routers, u64::from(routers) * 100, false)
}

/// Returns the values of a range of sensors with `sensor` values of `Sensor` and
/// `routers` of `RouterAdvertisement`.
fn both_values(sensor: u64, routers: u64) -> BTreeMap<DaiRangeCandidateEvidence, u64> {
    let mut values = sensor_values(sensor);
    values.insert(DaiRangeCandidateEvidence::RouterAdvertisement, routers);
    values
}

impl Fixture {
    fn grant_of(&self, evidence: Evidence, sensor: &str, date: i32, now: i64) -> (u64, u64) {
        granted(
            self.store
                .begin_dai_range_day(&unit_of(evidence, sensor, date), self.generation(), now)
                .unwrap(),
        )
    }

    /// Returns a range day of `evidence` with the current check values.
    fn day_of(
        &self,
        evidence: Evidence,
        sensor: &str,
        date: i32,
        (version, token): (u64, u64),
        blocks: Vec<DaiRangeBlock>,
        subnets: &[&str],
    ) -> DaiRangeDay {
        let mut day = self.day(sensor, date, version, token, blocks, subnets);
        day.unit.evidence = evidence;
        day
    }

    /// Grants a round of the unit at `now` and stores its result, returning the
    /// version and the token.
    fn store_day_of(
        &self,
        evidence: Evidence,
        sensor: &str,
        date: i32,
        blocks: Vec<DaiRangeBlock>,
        subnets: &[&str],
        now: i64,
    ) -> (u64, u64) {
        let grant = self.grant_of(evidence, sensor, date, now);
        let day = self.day_of(evidence, sensor, date, grant, blocks, subnets);
        self.stored(&day, now);
        grant
    }

    /// Stores, on each of `dates`, that `sensor` saw `routers` routers advertise
    /// `prefix`.
    fn advertise(&self, sensor: &str, dates: &[i32], prefix: &str, routers: u32) {
        for date in dates {
            let blocks = vec![advert(prefix, routers)];
            self.store_day_of(RA, sensor, *date, blocks, &[], NOW);
        }
    }

    /// Reports late records, of 1 hour, of the unit.
    fn mark_late(&self, evidence: Evidence, sensor: &str, date: i32) -> DaiRangeMark {
        let mut report = late_report(self.generation(), sensor, &[(date, HOUR)], &[]);
        report.late_days[0].evidence = evidence;
        let marks = self.store.report_dai_range_late(&report, NOW).unwrap();
        let [mark] = marks.try_into().unwrap();
        mark
    }

    fn router_blocks(&self, sensor: &str, date: i32) -> Vec<IpNet> {
        let blocks = self.blocks_of(RA, CUSTOMER, sensor, date);
        blocks.into_iter().map(|(block, _)| block).collect()
    }

    /// Replaces the networks of [`CUSTOMER`] with `nets`.
    fn register(&self, nets: &[&str]) {
        let map = self.store.customer_networks_map();
        let revision = map.get(CUSTOMER).unwrap().unwrap().revision;
        let networks = vec![OwnedNetwork {
            name: "intranet".to_string(),
            network_type: NetworkType::Intranet,
            group: HostNetworkGroup::new(
                Vec::new(),
                nets.iter().map(|text| net(text)).collect(),
                Vec::new(),
            ),
        }];
        map.replace(CUSTOMER, revision + 1, networks).unwrap();
    }
}

// ---- Blocks ----

#[test]
fn an_advertised_prefix_has_48_to_64_bits() {
    let f = setup();
    let date = TODAY - 1;
    let grant = f.grant_of(RA, A, date, NOW);
    let before = f.dump();
    let invalid = [
        "2001:db8::/47",
        "2001:db8::/65",
        "2001:db8::/128",
        "::/0",
        // Host bits.
        "2001:db8::1/64",
        "2001:db8:0:1::/48",
        // IPv4, also of a length that sensors send or an IPv6 prefix can have.
        "10.1.0.0/24",
        "10.1.0.0/16",
    ];
    for text in invalid {
        let blocks = vec![advert(PUBLIC, 1), advert(text, 1)];
        let day = f.day_of(RA, A, date, grant, blocks, &[]);
        let error = f.store.send_dai_range_day(&day, NOW).unwrap_err();
        let expected = DaiRangeError::InvalidBlock { block: net(text) };
        assert_eq!(range_error(&error), &expected);
        assert_eq!(f.dump(), before, "{text}");
    }
    let blocks = vec![advert(PUBLIC, 1), advert(PRIVATE, 1), advert(PUBLIC, 2)];
    let day = f.day_of(RA, A, date, grant, blocks, &[]);
    let error = f.store.send_dai_range_day(&day, NOW).unwrap_err();
    let expected = DaiRangeError::DuplicateBlock { block: net(PUBLIC) };
    assert_eq!(range_error(&error), &expected);
    assert_eq!(f.dump(), before);

    // Prefixes of one address and different lengths are different blocks.
    let valid = ["2001:db8::/48", "2001:db8::/60", "2001:db8::/64", PRIVATE];
    let blocks = valid.iter().map(|text| advert(text, 1)).collect();
    f.stored(&f.day_of(RA, A, date, grant, blocks, &[]), NOW);
    assert_eq!(f.router_blocks(A, date), valid.map(net));
}

#[test]
fn the_message_of_an_invalid_block_names_what_each_evidence_takes() {
    let error = DaiRangeError::InvalidBlock {
        block: net("2001:db8::/47"),
    };
    assert_eq!(
        error.to_string(),
        "range block 2001:db8::/47 is not a network address its evidence takes: an IPv4 /24 or \
         IPv6 /64 seen by a sensor, or an IPv6 /48 to /64 advertised by a router"
    );
}

// ---- Units ----

#[test]
fn the_units_of_two_evidences_have_their_own_versions_leases_and_marks() {
    let f = setup();
    let date = TODAY - 1;
    f.cursors(&[A], NOW - 40 * DAY);
    let listed = |now| -> Vec<(Evidence, Option<u64>, Option<u64>)> {
        let days = f.range_days(&[A], now).into_iter();
        days.filter(|day| day.date == date)
            .map(|day| (day.evidence, day.mark, day.stored_version))
            .collect()
    };
    assert_eq!(listed(NOW), BOTH.map(|evidence| (evidence, None, None)));

    // A lease of one evidence does not hold up the other.
    f.grant_of(Evidence::Sensor, A, date, NOW - LEASE);
    let sensor = f.grant_of(Evidence::Sensor, A, date, NOW);
    let routers = f.grant_of(RA, A, date, NOW);
    assert_eq!((sensor.0, routers.0), (2, 1));
    let unit = unit_of(RA, A, date);
    assert_eq!(
        f.store
            .begin_dai_range_day(&unit, f.generation(), NOW + 1)
            .unwrap(),
        Some(DaiRangeGrant::InProgress {
            lease_expires_at: NOW + LEASE
        })
    );
    // Nor is a token of one accepted for the other.
    let renew = |token| f.store.renew_dai_range_day(&unit, token, NOW + MINUTE);
    assert_eq!(renew(sensor.1).unwrap(), None);
    assert_eq!(renew(routers.1).unwrap(), Some(NOW + MINUTE + LEASE));
    let lease_end = |evidence| f.day_row_of(evidence, A, date).unwrap().lease_end;
    assert_eq!(lease_end(Evidence::Sensor), Some(NOW + LEASE));
    let before = f.dump();
    let wrong = f.day_of(RA, A, date, (1, sensor.1), vec![advert(PUBLIC, 1)], &[]);
    f.stored(&wrong, NOW);
    assert_eq!(f.dump(), before);

    let day = f.day_of(RA, A, date, routers, vec![advert(PUBLIC, 1)], &[]);
    f.stored(&day, NOW);
    assert_eq!(listed(NOW), [(Evidence::Sensor, None, None)]);

    // A mark of one evidence lists that one, and its result clears no other.
    let mark = f.mark_late(RA, A, date);
    assert_eq!((mark.date, mark.evidence), (date, RA));
    let sensor_mark = f.mark_late(Evidence::Sensor, A, date);
    assert_eq!(sensor_mark.mark, mark.mark + 1);
    assert_eq!(
        listed(NOW),
        [
            (Evidence::Sensor, Some(sensor_mark.mark), None),
            (RA, Some(mark.mark), Some(1)),
        ]
    );
    let mut wrong = day.clone();
    wrong.mark = Some(sensor_mark.mark);
    f.stored(&wrong, NOW);
    assert_eq!(listed(NOW).len(), 2);
    let grant = f.grant_of(RA, A, date, NOW + 2 * LEASE);
    assert_eq!(grant.0, 2);
    let mut again = f.day_of(RA, A, date, grant, Vec::new(), &[]);
    again.mark = Some(mark.mark);
    f.stored(&again, NOW + 2 * LEASE);
    assert_eq!(
        listed(NOW),
        [(Evidence::Sensor, Some(sensor_mark.mark), None)]
    );
    assert_eq!(f.router_blocks(A, date), []);
}

#[test]
fn a_late_report_of_both_evidences_marks_each_unit() {
    let f = setup();
    let date = TODAY - 1;
    let next = f.sensor_state(A).next_mark;
    let days = [(date, HOUR), (date, 2 * HOUR), (date, 3 * HOUR)];
    let mut report = late_report(f.generation(), A, &days, &[(date, "fd00:1:2::/60")]);
    report.late_days[1].evidence = RA;
    let marks = f.store.report_dai_range_late(&report, NOW).unwrap();
    let mark = |evidence, mark| DaiRangeMark {
        date,
        evidence,
        mark,
    };
    assert_eq!(marks, [mark(Evidence::Sensor, next), mark(RA, next + 1)]);
    let row = |evidence| f.day_row_of(evidence, A, date).unwrap();
    assert_eq!(row(Evidence::Sensor).longest_delay, 3 * HOUR);
    assert_eq!(row(RA).longest_delay, 2 * HOUR);
    // The late subnet is one of the sensor evidence.
    let late = BTreeMap::from([(CUSTOMER, BTreeSet::from([net("fd00:1:2::/60")]))]);
    assert_eq!(row(Evidence::Sensor).late_subnets, late);
    assert_eq!(row(RA).late_subnets, BTreeMap::new());
}

#[test]
fn a_request_with_routers_is_checked_as_one_with_addresses() {
    let f = setup();
    let date = TODAY - 1;
    let generation = f.generation();
    let ahead = unit_of(RA, A, TODAY + 2);
    let error = f
        .store
        .begin_dai_range_day(&ahead, generation, NOW)
        .unwrap_err();
    let expected = DaiRangeError::FutureDate {
        date: TODAY + 2,
        today: TODAY,
    };
    assert_eq!(range_error(&error), &expected);
    for sensor in [SHARED, UNKNOWN] {
        let unit = unit_of(RA, sensor, date);
        let begun = f.store.begin_dai_range_day(&unit, generation, NOW);
        assert_eq!(begun.unwrap(), None);
        let day = f.day_of(RA, sensor, date, (1, 1), vec![advert("::/0", 1)], &[]);
        let outcome = DaiStoreOutcome::NotCollected {
            restore_generation: generation,
        };
        assert_eq!(f.send(&day, NOW), outcome);
    }
    let begun = f
        .store
        .begin_dai_range_day(&unit_of(RA, A, date), generation ^ 1, NOW);
    assert_eq!(begun.unwrap(), Some(DaiRangeGrant::Resync));

    // Of an outdated send, not even the blocks are checked.
    let (version, token) = f.grant_of(RA, A, date, NOW);
    let before = f.dump();
    let mut day = f.day_of(RA, A, date, (version, token), vec![advert("::/0", 1)], &[]);
    day.network_digest ^= 1;
    let resync = DaiStoreOutcome::Resync {
        restore_generation: generation,
    };
    assert_eq!(f.send(&day, NOW), resync);
    for (version, expected) in [
        (0, DaiRangeError::ZeroVersion),
        (
            2,
            DaiRangeError::UngrantedVersion {
                version: 2,
                last_granted: 1,
            },
        ),
    ] {
        let day = f.day_of(RA, A, date, (version, token), Vec::new(), &[]);
        let error = f.store.send_dai_range_day(&day, NOW).unwrap_err();
        assert_eq!(range_error(&error), &expected);
    }
    assert_eq!(f.dump(), before);
}

#[test]
fn a_day_of_one_evidence_leaves_what_the_other_stored() {
    // Whichever is stored first, and also if the days of routers list subnets,
    // which they never should.
    for first in BOTH {
        for router_subnets in [&[][..], &["fd00:9::/48", "fd00:1:2::/60"]] {
            let f = setup();
            let date = TODAY - 1;
            let store = |evidence, prefix: &str, count, now| {
                let subnets = match evidence {
                    Evidence::Sensor => &["fd00:1:2::/56"][..],
                    RA => router_subnets,
                };
                let blocks = vec![block(prefix, count, 1, false)];
                f.store_day_of(evidence, A, date, blocks, subnets, now)
            };
            let stored = |evidence| f.blocks_of(evidence, CUSTOMER, A, date);
            let row = |evidence| f.day_row_of(evidence, A, date);
            let second = BOTH.into_iter().find(|other| *other != first).unwrap();

            // The same block in both, with other counts.
            store(first, PRIVATE, 7, NOW);
            let of_first = (stored(first), row(first));
            let grant = store(second, PRIVATE, 9, NOW);
            assert_eq!((stored(first), row(first)), of_first);
            assert_eq!(stored(second)[0].1.distinct_addrs, 9);
            let subnets = [net("fd00:1:2::/56")];
            assert_eq!(f.subnets(CUSTOMER, A, date), subnets);

            // A resend and a replace.
            let blocks = vec![block(PRIVATE, 4, 5, false), advert("fd00:5::/64", 2)];
            let resent = match second {
                Evidence::Sensor => &["fd00:1:2::/56"][..],
                RA => router_subnets,
            };
            f.stored(&f.day_of(second, A, date, grant, blocks, resent), NOW);
            let counts: Vec<(IpNet, u32, u64)> = stored(second)
                .into_iter()
                .map(|(block, row)| (block, row.distinct_addrs, row.conns))
                .collect();
            let merged = [(net(PRIVATE), 9, 5), (net("fd00:5::/64"), 2, 200)];
            assert_eq!(counts, merged);
            store(second, "fd00:6::/64", 1, NOW + LEASE);
            assert_eq!(stored(second).len(), 1);
            assert_eq!((stored(first), row(first)), of_first);
            assert_eq!(f.subnets(CUSTOMER, A, date), subnets);

            // A replace of the first leaves the second.
            let of_second = (stored(second), row(second));
            store(first, "fd00:7::/64", 1, NOW + LEASE);
            assert_eq!(stored(first).len(), 1);
            assert_eq!((stored(second), row(second)), of_second);
            assert_eq!(f.subnets(CUSTOMER, A, date), subnets);
        }
    }
}

#[test]
fn a_day_of_routers_up_to_that_of_the_move_is_not_stored() {
    let f = setup();
    let moved = TODAY - 2;
    f.advertise(C, &[moved - 1], PUBLIC, 1);
    change_node(&f, "c", OTHER, i64::from(moved) * DAY + 12 * HOUR);
    f.advertise(C, &[moved, moved + 1], PUBLIC, 1);
    let stored = |customer, date| f.blocks_of(RA, customer, C, date).len();
    assert_eq!(stored(CUSTOMER, moved - 1), 1);
    assert_eq!((stored(CUSTOMER, moved), stored(OTHER, moved)), (0, 0));
    assert_eq!(stored(OTHER, moved + 1), 1);
    let mut report = late_report(f.generation(), C, &[(moved, 0)], &[]);
    report.late_days[0].evidence = RA;
    let marks = f.store.report_dai_range_late(&report, NOW).unwrap();
    assert_eq!(marks, []);
}

#[test]
fn a_restore_marks_the_days_of_each_evidence_by_its_own_delay() {
    let f = setup();
    let dates: Vec<i32> = (1..=6).rev().map(|days| TODAY - days).collect();
    let tokens: Vec<_> = BOTH
        .into_iter()
        .flat_map(|evidence| dates.iter().map(move |date| (evidence, *date)))
        .map(|(evidence, date)| {
            let grant = f.store_day_of(evidence, A, date, Vec::new(), &[], NOW);
            (evidence, date, grant.1)
        })
        .collect();
    // Records of a router 4 days late.
    let mut report = late_report(f.generation(), A, &[(TODAY, 4 * DAY)], &[]);
    report.late_days[0].evidence = RA;
    f.store.report_dai_range_late(&report, NOW).unwrap();
    let dai = f.dai();
    dai.write(|txn| {
        let row = CursorRow {
            cursor: NOW,
            ..CursorRow::default()
        };
        dai.put_cursor(txn, A, Kind::DnsName, &row)
    })
    .unwrap();
    dai.after_restore(NOW).unwrap();

    let mut marks = BTreeSet::new();
    for (evidence, date, token) in tokens {
        let row = f.day_row_of(evidence, A, date).unwrap();
        assert_ne!(row.lease_token, Some(token));
        assert_eq!(row.lease_end, Some(NOW));
        let from = match evidence {
            Evidence::Sensor => TODAY - 1,
            RA => TODAY - 4,
        };
        assert_eq!(row.mark.is_some(), date >= from, "{evidence:?} {date}");
        marks.extend(row.mark);
        assert_eq!(f.grant_of(evidence, A, date, NOW).0, 2);
    }
    assert_eq!(marks.len(), 5, "the marks are distinct");
}

#[test]
fn retention_and_a_customers_deletion_remove_the_days_of_routers() {
    let f = setup();
    f.advertise(A, &[TODAY - 31, TODAY - 30, TODAY - 1], PUBLIC, 1);
    f.advertise(D, &[TODAY - 1], PUBLIC, 1);
    f.store.dai().apply_whole_retention(NOW).unwrap();
    let days = |sensor| -> Vec<i32> {
        f.rows(super::super::super::DAI_RANGE_DAYS)
            .iter()
            .map(|(key, _)| decode_day_key(key).unwrap())
            .filter(|(name, ..)| name == sensor)
            .map(|(_, date, _)| date)
            .collect()
    };
    assert_eq!(days(A), [TODAY - 30, TODAY - 1]);
    assert_eq!(f.router_blocks(A, TODAY - 31), []);
    assert_eq!(f.router_blocks(A, TODAY - 30), [net(PUBLIC)]);

    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert_eq!(days(A), Vec::<i32>::new());
    assert_eq!(f.router_blocks(A, TODAY - 1), []);
    assert_eq!(days(D), [TODAY - 1]);
    assert_eq!(f.blocks_of(RA, OTHER, D, TODAY - 1).len(), 1);
}

// ---- Candidates ----
//
// Device identification is off for the customers of these tests.

#[test]
fn a_public_prefix_is_a_candidate_by_routers_and_not_by_addresses() {
    let f = setup();
    assert!(
        !f.store
            .dai_settings(CUSTOMER)
            .unwrap()
            .device_account_identification
    );
    store_on(&f, A, &WINDOW, &[(PUBLIC, 5)], &[]);
    assert_eq!(f.candidates(CUSTOMER), []);
    f.advertise(A, &WINDOW[..2], PUBLIC, 2);
    assert_eq!(f.candidates(CUSTOMER), []);
    f.advertise(A, &WINDOW[2..], PUBLIC, 1);
    f.advertise(A, &WINDOW.map(|date| date - 3), PRIVATE, 1);
    let default = f.store.dai_sites(CUSTOMER).unwrap()[0].token.clone();
    let candidate = |range, router_count, first_date| DaiRangeCandidate {
        range: net(range),
        seen_addrs: 0,
        seen_addrs_at_least: false,
        router_count,
        values: both_values(0, 3),
        first_date,
        last_date: first_date + 2,
        sites: vec![default.clone()],
        site_unknown: false,
        cgnat: false,
    };
    assert_eq!(
        f.candidates(CUSTOMER),
        [
            candidate(PUBLIC, 2, TODAY - 3),
            candidate(PRIVATE, 1, TODAY - 6)
        ]
    );
}

#[test]
fn dates_of_routers_and_of_addresses_do_not_add_up() {
    let f = setup();
    f.advertise(A, &[TODAY - 1], PRIVATE, 3);
    store_on(&f, A, &[TODAY - 3, TODAY - 2], &[(PRIVATE, 5)], &[]);
    assert_eq!(f.candidates(CUSTOMER), []);
    f.advertise(A, &[TODAY - 4], PRIVATE, 1);
    assert_eq!(f.candidates(CUSTOMER), []);
    // Two sensors on one date make one date, and those out of the window none.
    f.advertise(B, &[TODAY - 1, TODAY, TODAY - 15], PRIVATE, 1);
    assert_eq!(f.candidates(CUSTOMER), []);

    // With 3 dates of the addresses, the routers show too.
    store_on(&f, A, &[TODAY - 5], &[(PRIVATE, 4)], &[]);
    let [found] = f.candidates(CUSTOMER).try_into().unwrap();
    assert_eq!(found.values, both_values(3, 3));
    assert_eq!((found.seen_addrs, found.router_count), (5, 3));
    assert_eq!((found.first_date, found.last_date), (TODAY - 5, TODAY - 1));
}

#[test]
fn the_router_count_is_the_most_of_one_sensor_on_a_date() {
    let f = setup();
    f.advertise(A, &WINDOW[..2], PRIVATE, 200);
    f.advertise(A, &WINDOW[2..], PRIVATE, 300);
    f.advertise(B, &WINDOW, PRIVATE, 250);
    // Out of the window.
    f.advertise(B, &[TODAY], PRIVATE, 900);
    for date in WINDOW {
        let blocks = vec![block(PRIVATE, 6, 1, false)];
        f.store_day(A, date, blocks, &[], NOW);
    }
    let [found] = f.candidates(CUSTOMER).try_into().unwrap();
    assert_eq!(found.values, both_values(3, 6));
    assert_eq!((found.seen_addrs, found.router_count), (6, 300));
    assert!(!found.seen_addrs_at_least);
}

#[test]
fn an_advertised_prefix_is_not_widened_and_widens_nothing() {
    let f = setup();
    let inside = "fd00:1:2:4::/64";
    // The sensor sees a DHCP subnet around the /64, by its day and a late one.
    f.advertise(A, &WINDOW, PRIVATE, 1);
    store_on(&f, A, &WINDOW, &[(inside, 1)], &["fd00:1:2::/60"]);
    f.late(A, &[], &[(TODAY - 4, "fd00:1:2::/56")]);
    // A prefix around the blocks of the other sensor.
    f.advertise(B, &WINDOW, "fd00:1:2::/48", 1);
    store_on(&f, B, &WINDOW, &[(inside, 1)], &[]);
    let found: Vec<_> = f
        .candidates(CUSTOMER)
        .into_iter()
        .map(|found| (found.range, found.values))
        .collect();
    assert_eq!(
        found,
        [
            (net("fd00:1:2::/48"), both_values(0, 3)),
            (net("fd00:1:2::/56"), both_values(3, 0)),
            (net(PRIVATE), both_values(0, 3)),
            (net(inside), both_values(3, 0)),
        ]
    );
}

#[test]
fn an_ignored_or_registered_prefix_is_no_candidate() {
    let f = setup();
    let wide = "2001:db8:1::/48";
    f.advertise(A, &WINDOW, wide, 1);
    f.advertise(B, &WINDOW, PUBLIC, 1);
    let found = || ranges(&f.candidates(CUSTOMER));
    assert_eq!(found(), [net(wide), net(PUBLIC)]);

    f.store
        .ignore_dai_range(CUSTOMER, net(PUBLIC), "alice", NOW)
        .unwrap();
    assert_eq!(found(), [net(wide)]);
    assert!(f.store.unignore_dai_range(CUSTOMER, net(PUBLIC)).unwrap());
    assert_eq!(found(), [net(wide), net(PUBLIC)]);

    // The same network leaves the wider prefix, of which it is a part.
    f.register(&[PUBLIC]);
    assert_eq!(found(), [net(wide)]);
    f.register(&[wide]);
    assert_eq!(found(), []);
    f.register(&["2001:db8::/32"]);
    assert_eq!(found(), []);
    f.register(&["10.0.0.0/8"]);
    assert_eq!(found(), [net(wide), net(PUBLIC)]);
}

#[test]
fn a_prefix_has_the_sites_of_the_sensors_that_saw_it_advertised() {
    let f = setup();
    let default = f.store.dai_sites(CUSTOMER).unwrap()[0].token.clone();
    // A is at a site before the window, and C moves to one at 12:05 on the middle
    // date.
    let move_to = |name: &str, sensor: &str, date: i32| {
        let time = i64::from(date) * DAY + 12 * HOUR;
        f.dai()
            .create_site(CUSTOMER, name, &[sensor.to_string()], &[], &time)
            .unwrap()
    };
    let east = move_to("east", A, TODAY - 9);
    let west = move_to("west", C, TODAY - 2);
    let other = "2001:db8:7::/64";
    f.advertise(A, &WINDOW, PUBLIC, 1);
    f.advertise(C, &WINDOW, other, 1);
    // The addresses B saw, at the default site, count for no public range.
    store_on(&f, B, &WINDOW, &[(PUBLIC, 1)], &[]);
    let found: Vec<_> = f
        .candidates(CUSTOMER)
        .into_iter()
        .map(|found| (found.range, found.sites))
        .collect();
    let mut both = vec![default, west];
    both.sort_unstable();
    assert_eq!(found, [(net(PUBLIC), vec![east]), (net(other), both)]);
}
