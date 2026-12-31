//! Tests of the closed periods in the site map of a customer: the times in which
//! a sensor was not that customer's.

use review_protocol::types::SiteMap;

use super::{
    site_map_tests::{RANGE, THIRD_CUSTOMER, listed, remove_node},
    *,
};
use crate::NodeUpdate;

const MIN: i64 = i64::MIN;
const MAX: i64 = i64::MAX;
/// The sensor of the host `h.example`.
const H: &str = "piglet.h.example";
/// The sensor of the host `h2.example`.
const H2: &str = "piglet.h2.example";

/// How a test moves a sensor to another customer.
#[derive(Clone, Copy, Debug)]
enum Move {
    /// The node gets another customer.
    Change,
    /// The node is removed, and one of the same name added.
    Replace,
}

/// A store in which three customers have a default site and no node has a sensor
/// agent, as the data of a customer is deleted only after its nodes.
fn setup_sites() -> Fixture {
    let f = setup();
    for name in ["a", "b", "c", "d"] {
        remove_node(&f, name);
    }
    for customer in [CUSTOMER, OTHER_CUSTOMER, THIRD_CUSTOMER] {
        f.store.ensure_default_site(customer).unwrap();
    }
    f
}

/// Returns the closed periods of `map`, each a sensor, a start and an end.
fn closed(map: &SiteMap) -> Vec<(&str, i64, i64)> {
    map.closed_periods
        .iter()
        .map(|period| (period.sensor.as_str(), period.start, period.end))
        .collect()
}

impl Fixture {
    /// Returns the node table with its clock at `time`.
    fn nodes_at(&self, time: i64) -> crate::NodeTable<'_> {
        let mut nodes = self.store.node_map();
        nodes.set_clock(time);
        nodes
    }

    /// Adds, at `time`, a node of `customer` with a sensor agent.
    fn add(&self, time: i64, hostname: &str, customer: u32) -> u32 {
        let agents = vec![agent("piglet", AgentKind::Sensor)];
        let node = node(hostname, customer, &format!("{hostname}.example"), agents);
        self.nodes_at(time).put(&node).unwrap()
    }

    fn remove(&self, time: i64, id: u32) {
        self.nodes_at(time).remove(id).unwrap();
    }

    /// Gives the node `id`, at `time`, the customer and the hostname.
    fn change_host(&self, time: i64, id: u32, customer: u32, hostname: &str) {
        let mut nodes = self.nodes_at(time);
        let stored = nodes.get_by_id(id).unwrap().unwrap().0;
        let old = NodeUpdate::from(stored.clone());
        let mut new = NodeUpdate::from(stored);
        new.profile = Some(NodeProfile {
            customer_id: customer,
            description: String::new(),
            hostname: format!("{hostname}.example"),
        });
        nodes.update(id, &old, &new).unwrap();
    }

    /// Moves the sensor [`H`] of the node `id` to `customer`, and returns the ID
    /// of its node from then on.
    fn move_h(&self, how: Move, time: i64, id: u32, customer: u32) -> u32 {
        match how {
            Move::Change => {
                self.change_host(time, id, customer, "h");
                id
            }
            Move::Replace => {
                self.remove(time, id);
                self.add(time, "h", customer)
            }
        }
    }

    fn forget(&self, customer: u32) {
        self.store
            .sensor_customers_map()
            .forget_customer(customer)
            .unwrap();
    }

    /// Asserts which closed periods the map of `customer` has, and whether it
    /// lists the sensor [`H`].
    fn assert_closed(&self, customer: u32, lists_h: bool, expected: &[(&str, i64, i64)]) {
        let map = self.map_from(customer, at(0, 0));
        assert_eq!(closed(&map), expected, "customer {customer}");
        assert_eq!(listed(&map).contains(&H), lists_h, "customer {customer}");
    }
}

#[test]
fn a_sensor_that_never_moved_has_no_closed_period() {
    let f = setup_sites();
    let id = f.add(at(0, 0), "h", CUSTOMER);
    f.assert_closed(CUSTOMER, true, &[]);
    f.assert_closed(OTHER_CUSTOMER, false, &[]);
    // Without its node, and with one again, it is still the customer's.
    f.remove(at(1, 0), id);
    f.assert_closed(CUSTOMER, true, &[]);
    f.add(at(2, 0), "h", CUSTOMER);
    f.assert_closed(CUSTOMER, true, &[]);
}

#[test]
fn a_move_there_and_back_closes_the_time_of_the_other_customer() {
    for how in [Move::Change, Move::Replace] {
        let f = setup_sites();
        let (moved, back) = (at(10, 0), at(20, 0));
        let id = f.add(at(0, 0), "h", CUSTOMER);
        let id = f.move_h(how, moved, id, OTHER_CUSTOMER);
        f.assert_closed(CUSTOMER, false, &[(H, moved, MAX)]);
        f.assert_closed(OTHER_CUSTOMER, true, &[(H, MIN, moved)]);
        f.assert_closed(THIRD_CUSTOMER, false, &[]);

        // 1 ns before the move and exactly at it.
        let first = f.map_from(CUSTOMER, at(0, 0));
        let second = f.map_from(OTHER_CUSTOMER, at(0, 0));
        for (time, is_first) in [(MIN, true), (moved - 1, true), (moved, false), (MAX, false)] {
            // A period excludes its end, so none has the last nanosecond.
            let time = time.min(MAX - 1);
            assert_eq!(first.is_closed(H, time, time), !is_first, "{time}");
            assert_eq!(second.is_closed(H, time, time), is_first, "{time}");
        }
        assert!(first.is_closed(H, moved - 1, moved));
        assert!(second.is_closed(H, moved - 1, moved));

        f.move_h(how, back, id, CUSTOMER);
        f.assert_closed(CUSTOMER, true, &[(H, moved, back)]);
        f.assert_closed(OTHER_CUSTOMER, false, &[(H, MIN, moved), (H, back, MAX)]);
    }
}

#[test]
fn each_of_three_customers_has_the_time_of_the_others_closed() {
    for how in [Move::Change, Move::Replace] {
        let f = setup_sites();
        let (second, third) = (at(10, 0), at(20, 0));
        let id = f.add(at(0, 0), "h", CUSTOMER);
        let id = f.move_h(how, second, id, OTHER_CUSTOMER);
        f.move_h(how, third, id, THIRD_CUSTOMER);
        let check = || {
            f.assert_closed(CUSTOMER, false, &[(H, second, MAX)]);
            f.assert_closed(THIRD_CUSTOMER, true, &[(H, MIN, third)]);
        };
        check();
        f.assert_closed(OTHER_CUSTOMER, false, &[(H, MIN, second), (H, third, MAX)]);
        // Forgetting the one in between changes nothing for the two others.
        f.forget(OTHER_CUSTOMER);
        check();
        f.assert_closed(OTHER_CUSTOMER, false, &[]);
    }
}

#[test]
fn a_lost_sensor_stays_listed_without_its_node_and_its_later_customer() {
    let f = setup_sites();
    let moved = at(10, 0);
    let id = f.add(at(0, 0), "h", CUSTOMER);
    // A site of the earlier customer keeps listing the sensor.
    f.create("Seoul", &[H], at(1, 0)).unwrap();
    f.change_host(moved, id, OTHER_CUSTOMER, "h");
    let sites = f.store.dai_sites(CUSTOMER).unwrap();
    assert!(sites.iter().any(|site| site.sensors == [H]));
    let lost = [(H, moved, MAX)];
    f.assert_closed(CUSTOMER, false, &lost);
    f.remove(at(20, 0), id);
    f.assert_closed(CUSTOMER, false, &lost);
    f.assert_closed(OTHER_CUSTOMER, true, &[(H, MIN, moved)]);
    f.forget(OTHER_CUSTOMER);
    f.assert_closed(CUSTOMER, false, &lost);
    f.assert_closed(OTHER_CUSTOMER, false, &[]);
}

#[test]
fn the_time_of_a_forgotten_first_customer_is_closed_for_everyone() {
    let f = setup_sites();
    let (moved, back) = (at(10, 0), at(20, 0));
    let id = f.add(at(0, 0), "h", CUSTOMER);
    f.change_host(moved, id, OTHER_CUSTOMER, "h");
    f.forget(CUSTOMER);
    f.assert_closed(CUSTOMER, false, &[]);
    f.assert_closed(OTHER_CUSTOMER, true, &[(H, MIN, moved)]);
    // The first customer does not get its earlier time back either.
    f.change_host(back, id, CUSTOMER, "h");
    f.assert_closed(CUSTOMER, true, &[(H, MIN, back)]);
    f.assert_closed(OTHER_CUSTOMER, false, &[(H, MIN, moved), (H, back, MAX)]);
}

#[test]
fn a_sensor_a_forgotten_customer_still_has_is_closed_until_its_next_write() {
    let f = setup_sites();
    let id = f.add(at(0, 0), "h", CUSTOMER);
    f.forget(CUSTOMER);
    f.assert_closed(CUSTOMER, true, &[(H, MIN, MAX)]);
    let saved = at(10, 0);
    f.change_host(saved, id, CUSTOMER, "h");
    f.assert_closed(CUSTOMER, true, &[(H, MIN, saved)]);
}

#[test]
fn periods_older_than_the_cutoff_are_listed_in_full() {
    let f = setup_sites();
    // Both moves are long before the cutoff of the maps.
    let (moved, back) = (at(0, 0) - 3 * RANGE, at(0, 0) - 2 * RANGE);
    let id = f.add(moved - RANGE, "h", CUSTOMER);
    f.change_host(moved, id, OTHER_CUSTOMER, "h");
    f.assert_closed(CUSTOMER, false, &[(H, moved, MAX)]);
    f.assert_closed(OTHER_CUSTOMER, true, &[(H, MIN, moved)]);
    f.change_host(back, id, CUSTOMER, "h");
    f.assert_closed(CUSTOMER, true, &[(H, moved, back)]);
    f.assert_closed(OTHER_CUSTOMER, false, &[(H, MIN, moved), (H, back, MAX)]);
}

#[test]
fn a_sensor_from_before_the_history_is_closed_only_after_a_move() {
    let f = setup_sites();
    let id = f.add(at(0, 0), "h", CUSTOMER);
    let entries = Map::open(f.db(), super::super::super::SENSOR_CUSTOMERS).unwrap();
    entries.delete(H.as_bytes()).unwrap();
    f.assert_closed(CUSTOMER, true, &[]);
    f.assert_closed(OTHER_CUSTOMER, false, &[]);
    // The move stores an entry from the beginning of time for the customer.
    let moved = at(10, 0);
    f.change_host(moved, id, OTHER_CUSTOMER, "h");
    f.assert_closed(CUSTOMER, false, &[(H, moved, MAX)]);
    f.assert_closed(OTHER_CUSTOMER, true, &[(H, MIN, moved)]);
}

#[test]
fn a_new_hostname_has_the_periods_its_history_gives() {
    let f = setup_sites();
    let (moved, renamed, back) = (at(10, 0), at(20, 0), at(30, 0));
    let id = f.add(at(0, 0), "h", CUSTOMER);
    f.change_host(moved, id, OTHER_CUSTOMER, "h");
    f.change_host(renamed, id, OTHER_CUSTOMER, "h2");
    // The old name stays that of its last customer.
    f.assert_closed(CUSTOMER, false, &[(H, moved, MAX), (H2, moved, MAX)]);
    f.assert_closed(OTHER_CUSTOMER, true, &[(H, MIN, moved), (H2, MIN, moved)]);
    f.change_host(back, id, CUSTOMER, "h2");
    f.assert_closed(CUSTOMER, false, &[(H, moved, MAX), (H2, moved, back)]);
    let other = [(H, MIN, moved), (H2, MIN, moved), (H2, back, MAX)];
    f.assert_closed(OTHER_CUSTOMER, true, &other);
}

#[test]
fn a_new_hostname_and_customer_in_one_write_close_the_old_name() {
    let f = setup_sites();
    let moved = at(10, 0);
    let id = f.add(at(0, 0), "h", CUSTOMER);
    f.change_host(moved, id, OTHER_CUSTOMER, "h2");
    // The new name has the history of the old one, so the customer lost both.
    f.assert_closed(CUSTOMER, false, &[(H, moved, MAX), (H2, moved, MAX)]);
    f.assert_closed(OTHER_CUSTOMER, false, &[(H2, MIN, moved)]);
    assert!(listed(&f.map_from(OTHER_CUSTOMER, at(0, 0))).contains(&H2));
}

#[test]
fn a_box_replaced_over_a_temporary_hostname_closes_nothing() {
    let f = setup_sites();
    let old = f.add(at(0, 0), "h", CUSTOMER);
    f.remove(at(10, 0), old);
    let new = f.add(at(20, 0), "temporary", CUSTOMER);
    f.assert_closed(CUSTOMER, true, &[]);
    f.change_host(at(30, 0), new, CUSTOMER, "h");
    f.assert_closed(CUSTOMER, true, &[]);
    f.assert_closed(OTHER_CUSTOMER, false, &[]);
}

#[test]
fn a_name_two_customers_give_is_not_lost_to_that_of_its_latest_entry() {
    let f = setup_sites();
    let moved = at(10, 0);
    let id = f.add(at(0, 0), "h", OTHER_CUSTOMER);
    f.change_host(moved, id, CUSTOMER, "h");
    f.assert_closed(CUSTOMER, true, &[(H, MIN, moved)]);
    // No write of a node lets two share a hostname, so the row of the second
    // node is written as is.
    f.add(at(20, 0), "h2", OTHER_CUSTOMER);
    let nodes = Map::open(f.db(), super::super::super::NODES).unwrap();
    let stored = nodes.get(b"h2").unwrap().unwrap();
    let mut inner: crate::tables::InnerNode = crate::tables::deserialize(stored.as_ref()).unwrap();
    inner.profile.as_mut().unwrap().hostname = "h.example".to_string();
    let row = crate::tables::serialize(&inner).unwrap();
    nodes.put(b"h2", &row).unwrap();
    // Neither map lists the name now, but only the earlier customer lost it.
    f.assert_closed(CUSTOMER, false, &[]);
    f.assert_closed(OTHER_CUSTOMER, false, &[(H, moved, MAX)]);
}

#[test]
fn a_customer_without_a_stored_site_gets_no_closed_period() {
    let f = setup();
    let id = f.add(at(0, 0), "h", CUSTOMER);
    f.change_host(at(10, 0), id, OTHER_CUSTOMER, "h");
    for customer in [CUSTOMER, OTHER_CUSTOMER, u32::MAX] {
        assert_eq!(f.map_from(customer, at(0, 0)), SiteMap::default());
    }
}

#[test]
fn marked_sensors_are_omitted_from_site_maps_and_current_ownership() {
    let f = setup_sites();
    let id = f.add(at(0, 0), "h", CUSTOMER);
    f.add(at(0, 0), "h2", CUSTOMER);
    let mark_time = at(10, 0);
    f.dai()
        .write(|tx| {
            f.store
                .sensor_customers_map()
                .mark_sensor(tx, H, Some(mark_time))
        })
        .unwrap();
    f.assert_closed(CUSTOMER, false, &[(H, mark_time, MAX)]);
    assert!(listed(&f.map_from(CUSTOMER, at(0, 0))).contains(&H2));
    assert_eq!(f.store.current_sensors_of_customer(CUSTOMER).unwrap(), [H2]);
    let snapshot = f.store.states.db().snapshot();
    let given = f
        .store
        .node_map()
        .sensor_names_in_snapshot(&snapshot)
        .unwrap();
    let owners = f.dai().sensor_owners_in(&snapshot, given).unwrap();
    assert!(owners.belongs_to(H2, CUSTOMER));
    for customer in [CUSTOMER, OTHER_CUSTOMER, THIRD_CUSTOMER] {
        assert!(!owners.belongs_to(H, customer));
        assert_eq!(owners.belongs_to(H2, customer), customer == CUSTOMER);
    }
    f.change_host(at(20, 0), id, OTHER_CUSTOMER, "h");
    f.assert_closed(CUSTOMER, false, &[(H, mark_time, MAX)]);
    f.assert_closed(OTHER_CUSTOMER, true, &[(H, MIN, mark_time)]);
}
