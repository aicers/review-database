//! Tests of the site map of a customer: its rows around the cutoff, the sensors
//! and policies it lists, and the one moment it is of.

use std::cell::Cell;

use review_protocol::types::SiteMap;

use super::{
    channel_tests::{P0, P1, channel, move_node},
    *,
};

/// The time between the cutoff of a map and the time it is read at.
pub(super) const RANGE: i64 = 30 * 24 * 60 * 60 * NS;
/// A third customer.
pub(super) const THIRD_CUSTOMER: u32 = 4;

/// A row of a sensor: its time, its site and its channels, each an input port, a
/// tag and a site.
type Row = (i64, String, Vec<(String, Option<u16>, String)>);

fn row(from: i64, site: &str, channels: &[(&str, Option<u16>, &str)]) -> Row {
    let channels = channels
        .iter()
        .map(|(port, vlan, site)| ((*port).to_string(), *vlan, (*site).to_string()))
        .collect();
    (from, site.to_string(), channels)
}

/// The rows of `sensor` in `map`.
fn rows_of(map: &SiteMap, sensor: &str) -> Vec<Row> {
    let entry = map.sensors.iter().find(|entry| entry.sensor == sensor);
    entry
        .unwrap_or_else(|| panic!("{sensor} is not in the map"))
        .rows
        .iter()
        .map(|row| {
            let channels = row.channels.iter();
            (
                row.from,
                row.site.clone(),
                channels
                    .map(|c| (c.input_port.clone(), c.channel_vlan, c.site.clone()))
                    .collect(),
            )
        })
        .collect()
}

/// The rows of the policy `id` in `map`.
fn policy_rows(map: &SiteMap, id: u32) -> Vec<(i64, &str)> {
    let entry = map.policies.iter().find(|entry| entry.id == id);
    entry
        .unwrap_or_else(|| panic!("policy {id} is not in the map"))
        .rows
        .iter()
        .map(|row| (row.from, row.site.as_str()))
        .collect()
}

pub(super) fn listed(map: &SiteMap) -> Vec<&str> {
    map.sensors
        .iter()
        .map(|entry| entry.sensor.as_str())
        .collect()
}

pub(super) fn remove_node(f: &Fixture, name: &str) {
    let nodes = f.store.node_map();
    let id = nodes
        .iter(rocksdb::Direction::Forward, None)
        .map(Result::unwrap)
        .find(|node| node.name == name)
        .unwrap()
        .id;
    nodes.remove(id).unwrap();
}

/// Adds a node that gives `customer` the sensor `piglet.<name>.example`.
fn add_node(f: &Fixture, node_name: &str, name: &str, customer: u32) {
    let agents = vec![agent("piglet", AgentKind::Sensor)];
    let node = node(node_name, customer, &format!("{name}.example"), agents);
    f.store.node_map().put(&node).unwrap();
}

impl Fixture {
    /// Reads the map whose cutoff is `cutoff`, after checking that a second read
    /// is equal, that nothing is written, and what holds for every map.
    pub(super) fn map_from(&self, customer: u32, cutoff: i64) -> SiteMap {
        let before = self.dump();
        let written = self.db().latest_sequence_number();
        let map = self.store.dai_site_map(customer, cutoff + RANGE).unwrap();
        assert_eq!(
            self.store.dai_site_map(customer, cutoff + RANGE).unwrap(),
            map
        );
        assert_eq!(self.dump(), before);
        // The closed periods are the same whenever they are read.
        for now in [i64::MIN, i64::MAX] {
            let other = self.store.dai_site_map(customer, now).unwrap();
            assert_eq!(other.closed_periods, map.closed_periods);
        }
        assert_eq!(self.db().latest_sequence_number(), written);

        let times = |from: &mut dyn Iterator<Item = i64>| {
            let from: Vec<i64> = from.collect();
            assert_eq!(from.first(), Some(&i64::MIN));
            assert!(from.is_sorted_by(|a, b| a < b));
            assert!(from.iter().skip(1).all(|from| *from > cutoff));
        };
        for sensor in &map.sensors {
            times(&mut sensor.rows.iter().map(|row| row.from));
            for row in &sensor.rows {
                assert!(row.channels.is_sorted_by(|a, b| {
                    (&a.input_port, a.channel_vlan) < (&b.input_port, b.channel_vlan)
                }));
            }
        }
        for policy in &map.policies {
            times(&mut policy.rows.iter().map(|row| row.from));
        }
        assert!(map.sensors.is_sorted_by(|a, b| a.sensor < b.sensor));
        assert!(map.policies.is_sorted_by(|a, b| a.id < b.id));
        // Of one sensor, no two periods overlap or touch.
        assert!(
            map.closed_periods
                .is_sorted_by(|a, b| (&a.sensor, a.end) < (&b.sensor, b.start))
        );
        assert!(map.closed_periods.iter().all(|of| of.start < of.end));
        map
    }

    /// Asserts that `map`, with the cutoff `cutoff`, gives every listed sensor,
    /// its channels and every policy the site this crate's own reads give them,
    /// each minute from the cutoff on, and right before each.
    fn assert_agrees(&self, map: &SiteMap, customer: u32, cutoff: i64) {
        let times: Vec<i64> = (0..45)
            .flat_map(|minute| [at(minute, 0) - 1, at(minute, 0)])
            .chain([cutoff, i64::MAX])
            .filter(|time| *time >= cutoff)
            .collect();
        for &time in &times {
            for sensor in listed(map) {
                for (port, vlan) in [
                    (P0, None),
                    (P0, Some(1)),
                    (P0, Some(2)),
                    (P1, None),
                    (P1, Some(1)),
                    ("", None),
                    ("", Some(1)),
                ] {
                    assert_eq!(
                        map.site_of(sensor, port, vlan, time).map(str::to_string),
                        self.store
                            .dai_channel_site(customer, sensor, port, vlan, time)
                            .unwrap(),
                        "{sensor} {port:?} {vlan:?} at {time}"
                    );
                }
            }
            for policy in &map.policies {
                let history = self.policy(policy.id).site_history;
                let in_effect = history.iter().rfind(|row| row.effective_time <= time);
                assert_eq!(
                    map.policy_site_of(policy.id, time),
                    in_effect.map(|row| row.site.as_str())
                );
            }
        }
    }
}

// ---- Rows ----

#[test]
fn the_rows_start_with_the_value_at_the_cutoff() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let id = f.save("p", &[B], None).unwrap();
    // A, and B with its policy: Seoul at 12:05, Busan at 12:15, Seoul at 12:30.
    // A channel of A: listed in Busan at 12:10 and nowhere at 12:20.
    let seoul = f.create("Seoul", &[A, B], at(1, 0)).unwrap();
    let busan = f
        .create_with("Busan", &[], &[channel(A, P0, Some(1))], at(6, 0))
        .unwrap();
    f.update(&busan, "Busan", &[A, B], at(11, 0)).unwrap();
    f.set_channels(&busan, &[], at(16, 0)).unwrap();
    f.update(&seoul, "Seoul", &[A, B], at(26, 0)).unwrap();

    let history = [
        row(at(5, 0), &seoul, &[]),
        row(at(10, 0), &seoul, &[(P0, Some(1), &busan)]),
        row(at(15, 0), &busan, &[(P0, Some(1), &busan)]),
        row(at(20, 0), &busan, &[]),
        row(at(30, 0), &seoul, &[]),
    ];
    let policy_history = f.policy(id).site_history;
    let times: Vec<i64> = policy_history
        .iter()
        .map(|row| row.effective_time)
        .collect();
    assert_eq!(times, [i64::MIN, at(5, 0), at(15, 0), at(30, 0)]);

    // Just before, exactly at and just after each row, and far from all.
    let cutoffs = history
        .iter()
        .flat_map(|(from, ..)| [from - 1, *from, from + 1])
        .chain([at(-60, 0), at(600, 0)]);
    for cutoff in cutoffs {
        let map = f.map_from(CUSTOMER, cutoff);
        assert_eq!(map.default_site.as_ref(), Some(&default));

        let (before, after): (Vec<_>, Vec<_>) =
            history.iter().cloned().partition(|row| row.0 <= cutoff);
        let mut expected = vec![row(i64::MIN, &default, &[])];
        if let Some((_, site, channels)) = before.last() {
            expected = vec![(i64::MIN, site.clone(), channels.clone())];
        }
        expected.extend(after);
        assert_eq!(rows_of(&map, A), expected, "cutoff {cutoff}");

        let (before, after): (Vec<_>, Vec<_>) = policy_history
            .iter()
            .map(|row| (row.effective_time, row.site.as_str()))
            .partition(|row| row.0 <= cutoff);
        let mut expected = vec![(i64::MIN, before.last().unwrap().1)];
        expected.extend(after);
        assert_eq!(policy_rows(&map, id), expected, "cutoff {cutoff}");

        f.assert_agrees(&map, CUSTOMER, cutoff);
    }
}

#[test]
fn a_sensor_never_assigned_has_only_the_base_row() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let map = f.map_from(CUSTOMER, at(0, 0));
    assert_eq!(listed(&map), [A, B, C]);
    for sensor in [A, B, C] {
        assert_eq!(rows_of(&map, sensor), [row(i64::MIN, &default, &[])]);
    }
    f.assert_agrees(&map, CUSTOMER, at(0, 0));
}

#[test]
fn a_first_move_keeps_the_site_before_it_until_it_passes_the_cutoff() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let moving = f.save("moving", &[A], None).unwrap();
    let staying = f.save("staying", &[B], None).unwrap();
    let seoul = f.create("Seoul", &[A], at(1, 0)).unwrap();
    let boundary = at(5, 0);
    // While the row is scheduled, when it takes effect, and 30 days later but 1
    // ns.
    for now in [at(1, 0), boundary, boundary + RANGE - 1] {
        let map = f.map_from(CUSTOMER, now - RANGE);
        assert_eq!(
            rows_of(&map, A),
            [row(i64::MIN, &default, &[]), row(boundary, &seoul, &[])]
        );
        assert_eq!(
            policy_rows(&map, moving),
            [(i64::MIN, default.as_str()), (boundary, seoul.as_str())]
        );
        assert_eq!(policy_rows(&map, staying), [(i64::MIN, default.as_str())]);
    }
    // More than 30 days after the move, the sensor and its policy agree on the
    // new site.
    let map = f.map_from(CUSTOMER, boundary);
    assert_eq!(rows_of(&map, A), [row(i64::MIN, &seoul, &[])]);
    assert_eq!(policy_rows(&map, moving), [(i64::MIN, seoul.as_str())]);
}

#[test]
fn a_policy_and_its_sensor_that_moved_together_agree_at_every_time() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    let id = f.save("p", &[A], None).unwrap();
    let seoul = f.create("Seoul", &[A], at(1, 0)).unwrap();
    let busan = f.create("Busan", &[A], at(11, 0)).unwrap();
    f.update(&seoul, "Seoul", &[A], at(21, 0)).unwrap();
    assert_eq!(f.policy(id).site_history.len(), 4);
    for cutoff in (-1..30).map(|minute| at(minute, 0)) {
        let map = f.map_from(CUSTOMER, cutoff);
        for time in (0..40).map(|minute| cutoff + minute * 60 * NS) {
            assert_eq!(map.site_of(A, P0, None, time), map.policy_site_of(id, time));
        }
    }
    assert_ne!(seoul, busan);
}

#[test]
fn a_sensor_with_only_a_channel_assigned_stays_in_the_default_site() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    // Given out of order.
    let channels = [
        channel(A, P1, None),
        channel(A, P0, Some(2)),
        channel(A, P0, None),
    ];
    let seoul = f.create_with("Seoul", &[], &channels, at(1, 0)).unwrap();
    let assigned = [
        (P0, None, seoul.as_str()),
        (P0, Some(2), &seoul),
        (P1, None, &seoul),
    ];
    let map = f.map_from(CUSTOMER, at(0, 0));
    assert_eq!(
        rows_of(&map, A),
        [
            row(i64::MIN, &default, &[]),
            row(at(5, 0), &default, &assigned)
        ]
    );
    f.assert_agrees(&map, CUSTOMER, at(0, 0));

    // Taken out again at 12:15: within the 30 days both rows are there, and
    // after them nothing of it is.
    f.set_channels(&seoul, &[], at(11, 0)).unwrap();
    let map = f.map_from(CUSTOMER, at(5, 0));
    assert_eq!(
        rows_of(&map, A),
        [
            row(i64::MIN, &default, &assigned),
            row(at(15, 0), &default, &[])
        ]
    );
    f.assert_agrees(&map, CUSTOMER, at(5, 0));
    let map = f.map_from(CUSTOMER, at(15, 0));
    assert_eq!(rows_of(&map, A), [row(i64::MIN, &default, &[])]);
}

#[test]
fn a_row_can_name_a_removed_site() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let seoul = f.create("Seoul", &[A], at(1, 0)).unwrap();
    f.update(&seoul, "Seoul", &[], at(6, 0)).unwrap();
    f.dai().remove_site(CUSTOMER, &seoul, &at(20, 0)).unwrap();
    let map = f.map_from(CUSTOMER, at(5, 0));
    assert_eq!(
        rows_of(&map, A),
        [row(i64::MIN, &seoul, &[]), row(at(10, 0), &default, &[])]
    );
    f.assert_agrees(&map, CUSTOMER, at(5, 0));
}

// ---- Sensors ----

#[test]
fn a_sensor_is_listed_once_whatever_names_it() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    // A is known only from its node, as one stored before names had entries.
    let entries = Map::open(f.db(), super::super::super::SENSOR_CUSTOMERS).unwrap();
    assert!(entries.get(A.as_bytes()).unwrap().is_some());
    entries.delete(A.as_bytes()).unwrap();
    // B is known only from the latest entry of its name: it was never assigned,
    // and its node is gone.
    remove_node(&f, "b");
    // C is known from everything.
    let port = channel(C, P0, None);
    f.create_with("Seoul", &[C], &[port], at(1, 0)).unwrap();
    // The others have neither a node nor an entry.
    let (site_only, channel_only, row_only) = ("only.site", "only.channel", "only.row");
    let dai = f.dai();
    dai.write(|txn| {
        let mut site = new_site(&[], false);
        site.name = "Busan".to_string();
        site.sensors = names(&[site_only]);
        site.channels = vec![channel(channel_only, P0, None)];
        dai.put_site(txn, CUSTOMER, &site)?;
        let assignment = sensor_only(&default);
        let key = sensor_site_key(row_only, at(5, 0), CUSTOMER);
        Dai::put_row(txn, &dai.sensor_sites, &key, &assignment)
    })
    .unwrap();
    let map = f.map_from(CUSTOMER, at(0, 0));
    assert_eq!(listed(&map), [channel_only, row_only, site_only, A, B, C]);
    // The other customer has a site, but nothing of these.
    f.store.ensure_default_site(OTHER_CUSTOMER).unwrap();
    assert_eq!(listed(&f.map_from(OTHER_CUSTOMER, at(0, 0))), [D]);
}

#[test]
fn only_the_customer_that_has_a_sensor_now_lists_it() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let other_default = f.store.ensure_default_site(OTHER_CUSTOMER).unwrap();
    let third_default = f.store.ensure_default_site(THIRD_CUSTOMER).unwrap();
    let has = |customer| listed(&f.map_from(customer, at(0, 0))).contains(&A);
    let who = || [CUSTOMER, OTHER_CUSTOMER, THIRD_CUSTOMER].map(has);
    let seoul = f
        .create_with("Seoul", &[A], &[channel(A, P0, None)], at(1, 0))
        .unwrap();
    assert_eq!(who(), [true, false, false]);

    // A site of CUSTOMER still lists A and its channel.
    move_node(&f, "a", OTHER_CUSTOMER);
    assert_eq!(who(), [false, true, false]);
    let map = f.map_from(OTHER_CUSTOMER, at(0, 0));
    assert_eq!(rows_of(&map, A), [row(i64::MIN, &other_default, &[])]);

    // Both have history rows of it.
    let other = f
        .dai()
        .create_site(OTHER_CUSTOMER, "Other", &names(&[A]), &[], &at(6, 0))
        .unwrap();
    assert_eq!(who(), [false, true, false]);
    let map = f.map_from(OTHER_CUSTOMER, at(0, 0));
    assert_eq!(
        rows_of(&map, A),
        [
            row(i64::MIN, &other_default, &[]),
            row(at(10, 0), &other, &[])
        ]
    );
    f.assert_agrees(&map, OTHER_CUSTOMER, at(0, 0));

    // Back, it shows only the rows of CUSTOMER.
    move_node(&f, "a", CUSTOMER);
    assert_eq!(who(), [true, false, false]);
    let map = f.map_from(CUSTOMER, at(0, 0));
    assert_eq!(
        rows_of(&map, A),
        [
            row(i64::MIN, &default, &[]),
            row(at(5, 0), &seoul, &[(P0, None, &seoul)])
        ]
    );
    f.assert_agrees(&map, CUSTOMER, at(0, 0));

    // Without a node, it is that of the last customer that had it.
    move_node(&f, "a", OTHER_CUSTOMER);
    remove_node(&f, "a");
    assert_eq!(who(), [false, true, false]);

    // The same name on a new node of a third customer, and without it.
    add_node(&f, "new", "a", THIRD_CUSTOMER);
    assert_eq!(who(), [false, false, true]);
    let map = f.map_from(THIRD_CUSTOMER, at(0, 0));
    assert_eq!(rows_of(&map, A), [row(i64::MIN, &third_default, &[])]);
    remove_node(&f, "new");
    assert_eq!(who(), [false, false, true]);
}

#[test]
fn a_removed_sensor_stays_until_another_customer_has_it() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    f.store.ensure_default_site(OTHER_CUSTOMER).unwrap();
    // A was assigned and is no longer listed by a site; B was never assigned.
    let seoul = f.create("Seoul", &[A], at(1, 0)).unwrap();
    f.update(&seoul, "Seoul", &[], at(6, 0)).unwrap();
    remove_node(&f, "a");
    remove_node(&f, "b");
    let map = f.map_from(CUSTOMER, at(0, 0));
    assert_eq!(listed(&map), [A, B, C]);
    assert_eq!(
        rows_of(&map, A),
        [
            row(i64::MIN, &default, &[]),
            row(at(5, 0), &seoul, &[]),
            row(at(10, 0), &default, &[])
        ]
    );
    assert_eq!(listed(&f.map_from(OTHER_CUSTOMER, at(0, 0))), [D]);
    add_node(&f, "new-a", "a", OTHER_CUSTOMER);
    add_node(&f, "new-b", "b", OTHER_CUSTOMER);
    assert_eq!(listed(&f.map_from(CUSTOMER, at(0, 0))), [C]);
    assert_eq!(listed(&f.map_from(OTHER_CUSTOMER, at(0, 0))), [A, B, D]);
}

#[test]
fn no_map_lists_a_sensor_whose_last_customer_was_deleted() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.store.ensure_default_site(OTHER_CUSTOMER).unwrap();
    // CUSTOMER still lists A and has a history row of it.
    f.create("Seoul", &[A], at(1, 0)).unwrap();
    move_node(&f, "a", OTHER_CUSTOMER);
    remove_node(&f, "a");
    assert_eq!(listed(&f.map_from(OTHER_CUSTOMER, at(0, 0))), [A, D]);
    remove_node(&f, "d");
    f.store
        .sensor_customers_map()
        .forget_customer(OTHER_CUSTOMER)
        .unwrap();
    f.store
        .delete_dai_customer(OTHER_CUSTOMER, &names(&[A, D]))
        .unwrap();
    assert_eq!(listed(&f.map_from(CUSTOMER, at(0, 0))), [B, C]);
    assert_eq!(f.map_from(OTHER_CUSTOMER, at(0, 0)), SiteMap::default());
    f.store.ensure_default_site(OTHER_CUSTOMER).unwrap();
    assert_eq!(
        f.map_from(OTHER_CUSTOMER, at(0, 0)).sensors,
        Vec::new(),
        "a new default site brings no sensor back"
    );
}

#[test]
fn a_name_that_nodes_of_two_customers_give_is_in_no_map() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.store.ensure_default_site(OTHER_CUSTOMER).unwrap();
    f.create("Seoul", &[A], at(1, 0)).unwrap();
    // No write of a node lets two share a hostname, so the row of D's node is
    // written as is.
    let nodes = Map::open(f.db(), super::super::super::NODES).unwrap();
    let stored = nodes.get(b"d").unwrap().unwrap();
    let mut inner: crate::tables::InnerNode = crate::tables::deserialize(stored.as_ref()).unwrap();
    inner.profile.as_mut().unwrap().hostname = "a.example".to_string();
    let row = crate::tables::serialize(&inner).unwrap();
    nodes.put(b"d", &row).unwrap();
    let given = f
        .store
        .node_map()
        .sensor_names_in_snapshot(&f.db().snapshot())
        .unwrap();
    for customer in [CUSTOMER, OTHER_CUSTOMER] {
        assert!(given.contains(&(customer, A.to_string())));
        assert!(!listed(&f.map_from(customer, at(0, 0))).contains(&A));
    }
}

#[test]
fn a_name_whose_stored_history_is_empty_has_no_entry() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.create("Seoul", &[A], at(1, 0)).unwrap();
    move_node(&f, "a", OTHER_CUSTOMER);
    remove_node(&f, "a");
    assert_eq!(listed(&f.map_from(CUSTOMER, at(0, 0))), [B, C]);
    // No write stores a history without an entry, so it is written as is.
    let histories = Map::open(f.db(), super::super::super::SENSOR_CUSTOMERS).unwrap();
    let empty = crate::tables::serialize(&Vec::<(i64, Option<u32>)>::new()).unwrap();
    histories.put(A.as_bytes(), &empty).unwrap();
    assert_eq!(listed(&f.map_from(CUSTOMER, at(0, 0))), [A, B, C]);
}

#[test]
fn a_row_that_cannot_be_decoded_fails_the_map() {
    use super::super::super::{SENSOR_CUSTOMERS, TIME_SERIES_GENERATION_POLICY};

    // Without the row, the map could list a sensor of another customer or lack
    // a policy, so no answer leaves it out.
    for (table, key) in [
        (SENSOR_CUSTOMERS, A.as_bytes()),
        (TIME_SERIES_GENERATION_POLICY, b"broken"),
    ] {
        let f = setup();
        f.store.ensure_default_site(CUSTOMER).unwrap();
        f.store.dai_site_map(CUSTOMER, at(0, 0)).unwrap();
        Map::open(f.db(), table).unwrap().put(key, &[0xff]).unwrap();
        assert!(f.store.dai_site_map(CUSTOMER, at(0, 0)).is_err(), "{table}");
    }
}

// ---- Policies ----

#[test]
fn the_policies_of_the_customer_are_listed_drafts_included() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    // The ids are not in the order of the names.
    let fixed = f.save("z", &[A], None).unwrap();
    f.store
        .time_series_generation_policy_map()
        .fix(fixed)
        .unwrap();
    let draft = f.save("y", &[A], None).unwrap();
    let mut new = policy("x", &[D]);
    new.customer_id = OTHER_CUSTOMER;
    let other = f.insert_policy(new).unwrap();
    let last = f.save("a", &[B], None).unwrap();
    // Both policies of A follow it, and the site of the draft is then edited.
    let seoul = f.create("Seoul", &[A], at(1, 0)).unwrap();
    let busan = f
        .create_with("Busan", &[], &[channel(A, P0, None)], at(1, 0))
        .unwrap();
    f.change(draft, |new| new.site = Some(busan.clone()))
        .unwrap();

    let map = f.map_from(CUSTOMER, at(0, 0));
    let ids: Vec<u32> = map.policies.iter().map(|policy| policy.id).collect();
    assert_eq!(ids, [fixed, draft, last]);
    assert_eq!(
        policy_rows(&map, fixed),
        [(i64::MIN, default.as_str()), (at(5, 0), seoul.as_str())]
    );
    assert_eq!(policy_rows(&map, draft), [(i64::MIN, busan.as_str())]);
    assert_eq!(policy_rows(&map, last), [(i64::MIN, default.as_str())]);
    f.assert_agrees(&map, CUSTOMER, at(0, 0));

    let map = f.map_from(OTHER_CUSTOMER, at(0, 0));
    let ids: Vec<u32> = map.policies.iter().map(|policy| policy.id).collect();
    assert_eq!(ids, [other]);
}

// ---- The whole map ----

#[test]
fn a_customer_without_a_stored_site_gets_an_empty_map() {
    let f = setup();
    // CUSTOMER has nodes, EMPTY_CUSTOMER nothing, and the last is unknown.
    for customer in [CUSTOMER, EMPTY_CUSTOMER, u32::MAX] {
        assert_eq!(f.map_from(customer, at(0, 0)), SiteMap::default());
        assert_eq!(f.store.dai_sites(customer).unwrap(), []);
    }
}

#[test]
fn the_map_is_the_same_with_device_identification_on_and_off() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.save("p", &[A], None).unwrap();
    f.create_with("Seoul", &[A], &[channel(B, P0, None)], at(1, 0))
        .unwrap();
    let map = f.map_from(CUSTOMER, at(0, 0));
    for (revision, enabled) in [(0, true), (1, false)] {
        f.dai()
            .set_settings(CUSTOMER, revision, &settings_update(enabled), &at(2, 0))
            .unwrap();
        assert_eq!(f.map_from(CUSTOMER, at(0, 0)), map);
    }
}

#[test]
fn a_time_near_the_smallest_has_a_map() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let seoul = f.create("Seoul", &[A], at(1, 0)).unwrap();
    let map = f.store.dai_site_map(CUSTOMER, i64::MIN).unwrap();
    assert_eq!(
        rows_of(&map, A),
        [row(i64::MIN, &default, &[]), row(at(5, 0), &seoul, &[])]
    );
}

#[test]
fn a_map_is_of_one_moment_and_disturbs_no_write() {
    // A write that commits before each of the reads of a map in turn.
    let mut reads = 1;
    let mut nth = 0;
    while nth < reads {
        let f = setup();
        f.store.ensure_default_site(CUSTOMER).unwrap();
        f.store.ensure_default_site(OTHER_CUSTOMER).unwrap();
        let id = f.save("p", &[A], None).unwrap();
        let seoul = f.create("Seoul", &[], at(0, 0)).unwrap();
        // Without a node, C goes by the latest entry of its name.
        remove_node(&f, "c");
        let before = f.map_from(CUSTOMER, at(0, 0));
        assert_eq!(listed(&before), [A, B, C]);
        assert_eq!(before.closed_periods, []);

        let count = Cell::new(0);
        let clock = SequenceClock::new(&[at(1, 0)]);
        let read = f
            .dai()
            .site_map_with(CUSTOMER, at(0, 0) + RANGE, || {
                if count.replace(count.get() + 1) == nth {
                    // The site write moves the policy too.
                    let sensors = names(&[A]);
                    f.dai()
                        .update_site(CUSTOMER, &seoul, &site_update("Seoul", &sensors), &clock)
                        .unwrap();
                    move_node(&f, "b", OTHER_CUSTOMER);
                    add_node(&f, "new-c", "c", OTHER_CUSTOMER);
                }
            })
            .unwrap();
        assert_eq!(read, before, "write before read {nth}");
        assert_eq!(clock.samples(), 1, "the site write was not retried");

        let after = f.map_from(CUSTOMER, at(0, 0));
        assert_eq!(listed(&after), [A]);
        let lost: Vec<&str> = after
            .closed_periods
            .iter()
            .map(|period| period.sensor.as_str())
            .collect();
        assert_eq!(lost, [B, C]);
        assert_eq!(rows_of(&after, A).last(), Some(&row(at(5, 0), &seoul, &[])));
        assert_eq!(
            policy_rows(&after, id).last(),
            Some(&(at(5, 0), seoul.as_str()))
        );
        reads = count.get();
        nth += 1;
    }
    assert_eq!(reads, 5);
}
