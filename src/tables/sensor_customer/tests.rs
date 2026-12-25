use std::cell::Cell;

use super::*;
use crate::{
    Agent, AgentKind, AgentStatus, Lifecycle, Node, NodeProfile, NodeUpdate, Store,
    test::{DbGuard, acquire_db_permit},
};

const A: u32 = 1;
const B: u32 = 2;
const C: u32 = 3;
const ALL: Range<i64> = i64::MIN..i64::MAX;

/// Which of the two methods that update a node a test uses.
#[derive(Clone, Copy)]
enum Via {
    Update,
    EngineDocuments,
}

struct Fixture {
    store: Store,
    _data: tempfile::TempDir,
    _backup: tempfile::TempDir,
    _permit: DbGuard<'static>,
}

impl Fixture {
    fn new() -> Self {
        let permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        Self {
            store: Store::new(data.path(), backup.path(), None).unwrap(),
            _data: data,
            _backup: backup,
            _permit: permit,
        }
    }

    fn table(&self) -> SensorCustomerTable<'_> {
        self.store.sensor_customers_map()
    }

    /// Returns the node table with its clock at `time`.
    fn nodes(&self, time: i64) -> NodeTable<'_> {
        let mut nodes = self.store.node_map();
        nodes.set_clock(time);
        nodes
    }

    fn put(&self, time: i64, node: &Node) -> u32 {
        self.nodes(time).put(node).unwrap()
    }

    fn remove(&self, time: i64, id: u32) {
        self.nodes(time).remove(id).unwrap();
    }

    fn stored(&self, id: u32) -> Node {
        self.store.node_map().get_by_id(id).unwrap().unwrap().0
    }

    /// Returns the node `id` as it is and with `edit` made.
    fn edited(&self, id: u32, edit: impl FnOnce(&mut Node)) -> (NodeUpdate, NodeUpdate) {
        let old = self.stored(id);
        let mut new = old.clone();
        edit(&mut new);
        (old.into(), new.into())
    }

    fn edit(&self, time: i64, id: u32, edit: impl FnOnce(&mut Node)) {
        let (old, new) = self.edited(id, edit);
        self.nodes(time).update(id, &old, &new).unwrap();
    }

    fn move_to(&self, time: i64, id: u32, customer_id: u32) {
        self.edit(time, id, |node| profile(node).customer_id = customer_id);
    }

    fn rename(&self, time: i64, id: u32, hostname: &str) {
        self.edit(time, id, |node| profile(node).hostname = hostname.into());
    }

    /// Changes the customer and the hostname of a node in one write.
    fn move_and_rename(&self, time: i64, id: u32, customer_id: u32, hostname: &str) {
        self.edit(time, id, |node| {
            node.profile = Some(profile_of(customer_id, hostname));
        });
    }

    /// Gives the node named `name` an applied profile without the checks of the
    /// node writes, which let no two nodes share a hostname.
    fn write_profile(&self, name: &str, profile: NodeProfile) {
        let nodes = Map::open(self.table().map.db, crate::tables::NODES).unwrap();
        let row = nodes.get(name.as_bytes()).unwrap().unwrap();
        let mut inner: crate::tables::InnerNode = crate::tables::deserialize(row.as_ref()).unwrap();
        inner.profile = Some(profile);
        let row = crate::tables::serialize(&inner).unwrap();
        nodes.put(name.as_bytes(), &row).unwrap();
    }

    /// Replaces the stored row of the sensor agent of a node, and returns the
    /// one it had.
    fn write_sensor_row(&self, id: u32, row: &[u8]) -> Vec<u8> {
        let mut key = id.to_be_bytes().to_vec();
        key.extend(b"piglet");
        let agents = self.store.agents_map();
        let stored = agents.raw().get(&key).unwrap().unwrap().as_ref().to_vec();
        agents.raw().put(&key, row).unwrap();
        stored
    }

    /// Returns the entries of the sensor name of `hostname`.
    fn history(&self, hostname: &str) -> Vec<(i64, Option<u32>)> {
        let table = self.table();
        let key = sensor(hostname);
        let row = table.map.get(key.as_bytes()).unwrap();
        row.map_or_else(Vec::new, |row| {
            decode(key.as_bytes(), row.as_ref())
                .unwrap()
                .into_iter()
                .map(|entry| (entry.time, entry.customer_id))
                .collect()
        })
    }

    /// Returns the start and the end of each part of `range`.
    fn parts_of(&self, customer_id: u32, hostname: &str, range: Range<i64>) -> Vec<(i64, i64)> {
        self.table()
            .parts(customer_id, &sensor(hostname), range)
            .unwrap()
            .parts
            .into_iter()
            .map(|part| (part.start, part.end))
            .collect()
    }

    /// Returns the parts of all time.
    fn parts(&self, customer_id: u32, hostname: &str) -> Vec<(i64, i64)> {
        self.parts_of(customer_id, hostname, ALL)
    }

    fn registered_since(&self, hostname: &str) -> Option<i64> {
        self.table()
            .parts(A, &sensor(hostname), ALL)
            .unwrap()
            .registered_since
    }

    /// Stores a node as one stored before the table existed.
    fn put_before_the_table(&self, node: &Node) -> u32 {
        let id = self.put(1, node);
        self.lose_history(node);
        id
    }

    /// Removes the history of the name of `node`.
    fn lose_history(&self, node: &Node) {
        let name = sensor(&node.profile.as_ref().unwrap().hostname);
        self.table().map.delete(name.as_bytes()).unwrap();
    }
}

fn sensor(hostname: &str) -> String {
    format!("piglet.{hostname}")
}

fn profile(node: &mut Node) -> &mut NodeProfile {
    node.profile.as_mut().unwrap()
}

fn profile_of(customer_id: u32, hostname: &str) -> NodeProfile {
    NodeProfile {
        customer_id,
        description: String::new(),
        hostname: hostname.to_string(),
    }
}

fn agent(key: &str, kind: AgentKind) -> Agent {
    Agent {
        node_id: 0,
        key: key.to_string(),
        kind,
        status: AgentStatus::Enabled,
        config: None,
        draft: None,
        installed_version: None,
        installed_commit: None,
        lifecycle: Lifecycle::NotInstalled,
        bound_addrs: Vec::new(),
        instance: None,
        run_as_root: false,
        run_as_root_draft: None,
        privilege_profile: None,
    }
}

/// A node named as its hostname, with a sensor agent.
fn node(customer_id: u32, hostname: &str) -> Node {
    Node {
        id: 0,
        name: hostname.to_string(),
        name_draft: None,
        profile: Some(profile_of(customer_id, hostname)),
        profile_draft: None,
        agents: vec![agent("piglet", AgentKind::Sensor)],
        external_services: Vec::new(),
        creation_time: jiff::Timestamp::UNIX_EPOCH,
        host_address: None,
    }
}

fn node_without_sensor(customer_id: u32, hostname: &str) -> Node {
    Node {
        agents: vec![agent("hog", AgentKind::SemiSupervised)],
        ..node(customer_id, hostname)
    }
}

fn add_sensor(node: &mut Node) {
    node.agents.push(agent("piglet", AgentKind::Sensor));
}

#[test]
fn a_new_name_belongs_to_its_customer_from_its_addition_on() {
    let f = Fixture::new();
    f.put(100, &node(A, "h"));
    assert_eq!(f.history("h"), [(100, Some(A))]);
    assert_eq!(f.parts(A, "h"), [(100, i64::MAX)]);
    assert_eq!(f.parts(B, "h"), []);
    assert_eq!(f.registered_since("h"), Some(100));
    assert_eq!(f.parts_of(A, "h", 0..100), []);
    assert_eq!(f.parts_of(A, "h", 99..101), [(100, 101)]);
}

#[test]
fn the_same_host_under_a_new_name_starts_anew() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.remove(200, id);
    f.put(300, &node(B, "h2"));
    assert_eq!(f.parts(B, "h2"), [(300, i64::MAX)]);
    assert_eq!(f.parts(A, "h2"), []);
    assert_eq!(f.registered_since("h2"), Some(300));
    assert_eq!(f.history("h"), [(100, Some(A))]);
}

#[test]
fn a_move_splits_a_range_at_its_time() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.move_to(200, id, B);
    // Spans the move.
    assert_eq!(f.parts_of(A, "h", 150..250), [(150, 200)]);
    assert_eq!(f.parts_of(B, "h", 150..250), [(200, 250)]);
    // Ends at it.
    assert_eq!(f.parts_of(A, "h", 150..200), [(150, 200)]);
    assert_eq!(f.parts_of(B, "h", 150..200), []);
    // Starts at it.
    assert_eq!(f.parts_of(A, "h", 200..250), []);
    assert_eq!(f.parts_of(B, "h", 200..250), [(200, 250)]);
    // The nanoseconds beside it.
    assert_eq!(f.parts_of(A, "h", 199..201), [(199, 200)]);
    assert_eq!(f.parts_of(B, "h", 199..201), [(200, 201)]);
    // Empty and reversed.
    #[allow(clippy::reversed_empty_ranges)] // What the call has to take.
    for range in [150..150, 200..200, 250..150] {
        assert_eq!(f.parts_of(A, "h", range.clone()), []);
        assert_eq!(f.parts_of(B, "h", range), []);
    }
}

#[test]
fn a_move_back_gives_no_time_in_between() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.move_to(200, id, B);
    f.move_to(300, id, A);
    assert_eq!(f.parts(A, "h"), [(100, 200), (300, i64::MAX)]);
    assert_eq!(f.parts(B, "h"), [(200, 300)]);
    assert_eq!(f.parts_of(A, "h", 150..350), [(150, 200), (300, 350)]);
    assert_eq!(f.registered_since("h"), Some(100));

    f.move_to(400, id, C);
    f.move_to(500, id, A);
    assert_eq!(
        f.parts_of(A, "h", 0..600),
        [(100, 200), (300, 400), (500, 600)],
        "a range over several moves"
    );
}

#[test]
fn removing_and_adding_a_node_is_a_move_only_for_another_customer() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.remove(150, id);
    assert_eq!(f.history("h"), [(100, Some(A))], "a removal alone");
    let id = f.put(160, &node(A, "h"));
    assert_eq!(f.history("h"), [(100, Some(A))], "the same customer again");
    f.remove(170, id);
    f.put(200, &node(B, "h"));

    let moved = f.put(100, &node(A, "moved"));
    f.move_to(200, moved, B);
    assert_eq!(f.history("h"), [(100, Some(A)), (200, Some(B))]);
    assert_eq!(f.history("h"), f.history("moved"));
}

#[test]
fn both_update_methods_record_a_move() {
    let f = Fixture::new();
    for (hostname, via) in [("a", Via::Update), ("b", Via::EngineDocuments)] {
        let id = f.put(100, &node(A, hostname));
        let (old, new) = f.edited(id, |node| profile(node).customer_id = B);
        let mut nodes = f.nodes(200);
        match via {
            Via::Update => nodes.update(id, &old, &new),
            Via::EngineDocuments => nodes.update_with_engine_documents(id, &old, &new, &[]),
        }
        .unwrap();
        assert_eq!(f.history(hostname), [(100, Some(A)), (200, Some(B))]);
    }
}

#[test]
fn a_new_hostname_takes_over_the_history() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.move_to(200, id, B);
    f.rename(300, id, "h2");
    assert_eq!(f.history("h2"), [(100, Some(A)), (200, Some(B))]);
    assert_eq!(f.history("h"), f.history("h2"), "the old entries stay");
    assert_eq!(f.registered_since("h2"), Some(100));
}

#[test]
fn a_new_hostname_and_customer_in_one_write_give_only_the_time_from_it_on() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h1"));
    f.move_and_rename(200, id, B, "h2");
    assert_eq!(f.parts(B, "h2"), [(200, i64::MAX)]);
    assert_eq!(f.parts(A, "h2"), [(100, 200)]);
    // The old name is closed, so what the sensor still sends under it is
    // nobody's.
    assert_eq!(f.history("h1"), [(100, Some(A)), (200, None)]);
    assert_eq!(f.parts(A, "h1"), [(100, 200)]);
    assert_eq!(f.parts(B, "h1"), []);
    assert_eq!(f.registered_since("h1"), Some(100));
    assert_eq!(f.history("h2"), [(100, Some(A)), (200, Some(B))]);
}

#[test]
fn a_hostname_and_a_customer_changed_in_two_writes_close_nothing() {
    let f = Fixture::new();
    // The customer first: the old name is the later customer's from then on.
    let id = f.put(100, &node(A, "h1"));
    f.move_to(200, id, B);
    f.rename(300, id, "h2");
    assert_eq!(f.history("h1"), [(100, Some(A)), (200, Some(B))]);
    assert_eq!(f.history("h2"), f.history("h1"));

    // The hostname first, and the customer first without a sensor agent: the
    // old name stays with the earlier customer.
    let id = f.put(100, &node(A, "g1"));
    f.rename(200, id, "g2");
    f.move_to(300, id, B);
    assert_eq!(f.history("g1"), [(100, Some(A))]);
    assert_eq!(f.history("g2"), [(100, Some(A)), (300, Some(B))]);
    let id = f.put(100, &node(A, "k1"));
    f.edit(150, id, |node| node.agents.clear());
    f.move_to(200, id, B);
    f.rename(300, id, "k2");
    assert_eq!(f.history("k1"), [(100, Some(A))]);
    assert_eq!(f.history("k2"), [(100, Some(A))]);

    // A write that leaves no hostname gives no other one.
    let id = f.put(100, &node(A, "m1"));
    f.move_and_rename(200, id, B, "");
    f.rename(300, id, "m2");
    assert_eq!(f.history("m1"), [(100, Some(A))]);
    assert_eq!(f.history("m2"), [(300, Some(B))]);
}

#[test]
fn a_closed_name_belongs_to_the_next_customer_only_from_its_write_on() {
    let f = Fixture::new();
    for (customer, name) in [(A, "a"), (B, "b"), (C, "c")] {
        for renamed in [false, true] {
            let h1 = &format!("{name}-{renamed}");
            let id = f.put(100, &node(A, h1));
            f.move_and_rename(200, id, B, &format!("{h1}-2"));
            if renamed {
                let id = f.put(250, &node(customer, &format!("{h1}-3")));
                f.rename(300, id, h1);
            } else {
                // The first node still has the hostname as its own name.
                let mut next = node(customer, h1);
                next.name = format!("{h1}-next");
                f.put(300, &next);
            }
            assert_eq!(
                f.history(h1),
                [(100, Some(A)), (200, None), (300, Some(customer))]
            );
        }
    }
}

#[test]
fn hostname_and_customer_changed_there_and_back_close_both_names_in_turn() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h1"));
    f.move_and_rename(200, id, B, "h2");
    f.move_and_rename(300, id, A, "h1");
    assert_eq!(
        f.history("h1"),
        [(100, Some(A)), (200, None), (300, Some(A))]
    );
    assert_eq!(
        f.history("h2"),
        [(100, Some(A)), (200, Some(B)), (300, None)]
    );
}

#[test]
fn an_old_name_that_another_node_gives_is_not_closed() {
    let f = Fixture::new();
    for customer in [A, B, C] {
        let other = format!("other-{customer}");
        f.put(100, &node(customer, &other));
        let h1 = format!("h1-{customer}");
        let id = f.put(100, &node(A, &h1));
        f.write_profile(&other, profile_of(customer, &h1));
        f.move_and_rename(200, id, B, &format!("h2-{customer}"));
        assert_eq!(f.history(&h1), [(100, Some(A))]);
        assert_eq!(
            f.history(&format!("h2-{customer}")),
            [(100, Some(A)), (200, Some(B))]
        );
    }

    // From before the table: only the entry from the beginning of time.
    f.put(100, &node(C, "other"));
    let id = f.put_before_the_table(&node(A, "old"));
    f.write_profile("other", profile_of(C, "old"));
    f.move_and_rename(200, id, B, "new");
    assert_eq!(f.history("old"), [(i64::MIN, Some(A))]);
}

#[test]
fn another_node_without_a_readable_sensor_agent_keeps_no_name_open() {
    let f = Fixture::new();
    // No sensor agent.
    f.put(100, &node_without_sensor(A, "bare"));
    let id = f.put(100, &node(A, "h1"));
    f.write_profile("bare", profile_of(A, "h1"));
    f.move_and_rename(200, id, B, "h2");
    assert_eq!(f.history("h1"), [(100, Some(A)), (200, None)]);

    // One that cannot be decoded, of a node with the name and of one without.
    let id = f.put(100, &node(A, "g1"));
    for hostname in ["g1", "elsewhere"] {
        let name = format!("broken-{hostname}");
        let other = f.put(100, &node(A, &name));
        f.write_sensor_row(other, &[0; 3]);
        f.write_profile(&name, profile_of(A, hostname));
    }
    f.move_and_rename(200, id, B, "g2");
    assert_eq!(f.history("g1"), [(100, Some(A)), (200, None)]);
}

#[test]
fn an_old_name_that_was_not_the_earlier_customers_is_not_closed() {
    let f = Fixture::new();
    // Closed already.
    let id = f.put(100, &node(A, "h1"));
    f.table().forget_customer(A).unwrap();
    f.move_and_rename(200, id, B, "h2");
    assert_eq!(f.history("h1"), [(100, None)]);

    // That of another customer: the node had no sensor agent when it moved.
    let id = f.put(100, &node(A, "g1"));
    f.edit(150, id, |node| node.agents.clear());
    f.move_to(200, id, B);
    f.move_and_rename(300, id, C, "g2");
    assert_eq!(f.history("g1"), [(100, Some(A))]);
}

#[test]
fn an_old_name_is_closed_without_a_sensor_agent_too() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h1"));
    f.edit(150, id, |node| node.agents.clear());
    f.move_and_rename(200, id, B, "h2");
    assert_eq!(f.history("h1"), [(100, Some(A)), (200, None)]);
    assert_eq!(f.history("h2"), [(100, Some(A))]);

    // The write itself removes the agent.
    let id = f.put_before_the_table(&node(A, "g1"));
    f.edit(200, id, |node| {
        node.profile = Some(profile_of(B, "g2"));
        node.agents.clear();
    });
    assert_eq!(f.history("g1"), [(i64::MIN, Some(A)), (200, None)]);
    assert_eq!(f.history("g2"), [(i64::MIN, Some(A))]);

    // A name without an entry that the node did not give stays without one.
    let id = f.put(100, &node_without_sensor(A, "bare"));
    f.move_and_rename(200, id, B, "bare2");
    assert_eq!(f.history("bare"), []);
    assert_eq!(f.history("bare2"), []);
}

#[test]
fn both_update_methods_close_an_old_name_when_they_apply_a_draft() {
    let f = Fixture::new();
    for (name, via) in [("a", Via::Update), ("b", Via::EngineDocuments)] {
        for drafted in [false, true] {
            let h1 = &format!("{name}-{drafted}");
            let h2 = &format!("{h1}-2");
            let id = f.put(100, &node(A, h1));
            if drafted {
                f.edit(150, id, |node| node.profile_draft = Some(profile_of(B, h2)));
                assert_eq!(f.history(h1), [(100, Some(A))], "only the draft");
            }
            let (old, new) = f.edited(id, |node| {
                node.profile = Some(profile_of(B, h2));
                node.profile_draft = None;
            });
            let mut nodes = f.nodes(200);
            match via {
                Via::Update => nodes.update(id, &old, &new),
                Via::EngineDocuments => nodes.update_with_engine_documents(id, &old, &new, &[]),
            }
            .unwrap();
            assert_eq!(f.history(h1), [(100, Some(A)), (200, None)]);
            assert_eq!(f.history(h2), [(100, Some(A)), (200, Some(B))]);
        }
    }
}

#[test]
fn an_old_name_can_be_given_to_another_node_only_after_it_was_closed() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h1"));
    let other = f.put(250, &node(C, "other"));
    let (old, new) = f.edited(id, |node| node.profile = Some(profile_of(B, "h2")));
    let mut nodes = f.nodes(200);
    nodes.set_before_commit_hook(Some(Box::new(|| {
        let (old, new) = f.edited(other, |node| profile(node).hostname = "h1".into());
        f.nodes(300).update(other, &old, &new).unwrap_err();
        let mut another = node(C, "h1");
        another.name = "another".into();
        let refused = f.nodes(300).put(&another).unwrap_err();
        assert!(refused.to_string().contains("already in use"));
        Ok(())
    })));
    nodes.update(id, &old, &new).unwrap();
    f.rename(300, other, "h1");
    assert_eq!(
        f.history("h1"),
        [(100, Some(A)), (200, None), (300, Some(C))]
    );
}

#[test]
fn a_sensor_agent_another_node_gets_meanwhile_keeps_the_old_name_open() {
    let f = Fixture::new();
    let other = f.put(100, &node(A, "other"));
    let id = f.put(100, &node(A, "h1"));
    f.write_profile("other", profile_of(A, "h1"));
    let sensor_row = f.write_sensor_row(other, &[0; 3]);
    let (old, new) = f.edited(id, |node| node.profile = Some(profile_of(B, "h2")));
    let attempts = Cell::new(0);
    let mut nodes = f.nodes(200);
    nodes.set_before_commit_hook(Some(Box::new(|| {
        attempts.set(attempts.get() + 1);
        if attempts.get() == 1 {
            f.write_sensor_row(other, &sensor_row);
        }
        Ok(())
    })));
    nodes.update(id, &old, &new).unwrap();
    assert_eq!(attempts.get(), 2, "the write retried");
    assert_eq!(f.history("h1"), [(100, Some(A))]);
}

#[test]
fn hostnames_there_and_back_with_moves_in_between_mix_no_time() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.rename(200, id, "h2");
    f.move_to(300, id, B);
    f.rename(400, id, "h");
    assert_eq!(
        f.history("h"),
        [(100, Some(A)), (300, None), (400, Some(B))]
    );
    f.move_to(500, id, A);
    // The disk was that of B from 300 to 500.
    assert_eq!(f.parts(A, "h"), [(100, 300), (500, i64::MAX)]);
    assert_eq!(f.parts(B, "h"), [(400, 500)]);
    assert_eq!(f.parts(A, "h2"), [(100, 300)]);
    assert_eq!(f.parts(B, "h2"), [(300, i64::MAX)]);
}

#[test]
fn a_hostname_another_node_had_gives_no_time_of_another_customer() {
    let f = Fixture::new();
    let other = f.put(150, &node(A, "h2"));
    f.move_to(250, other, B);
    f.move_to(350, other, A);
    f.remove(400, other);
    let id = f.put(100, &node(A, "h"));
    f.rename(500, id, "h2");
    assert_eq!(f.parts(A, "h2"), [(150, 250), (350, i64::MAX)]);
    assert_eq!(f.parts(B, "h2"), []);
    assert_eq!(f.registered_since("h2"), Some(150));

    // A name that never had a sensor closes nothing.
    let bare = f.put(600, &node_without_sensor(A, "bare"));
    let other = f.put(600, &node(A, "h3"));
    f.remove(700, other);
    f.edit(800, bare, |node| {
        profile(node).hostname = "h3".into();
        add_sensor(node);
    });
    assert_eq!(f.history("h3"), [(600, Some(A))]);
}

#[test]
fn a_customer_that_replaces_a_box_over_a_temporary_hostname_keeps_its_time() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "sensor1"));
    f.remove(200, id);
    let id = f.put(300, &node(A, "tmp"));
    f.rename(400, id, "sensor1");
    assert_eq!(f.history("sensor1"), [(100, Some(A))]);
    assert_eq!(f.parts(A, "sensor1"), [(100, i64::MAX)]);
    assert_eq!(f.registered_since("sensor1"), Some(100));
    assert_eq!(f.history("tmp"), [(300, Some(A))], "the old entries stay");

    // The name had its time from before the table existed.
    let old = node(A, "sensor2");
    let id = f.put_before_the_table(&old);
    f.remove(200, id);
    let id = f.put(300, &node(A, "tmp2"));
    f.rename(400, id, "sensor2");
    assert_eq!(f.history("sensor2"), [(i64::MIN, Some(A))]);
}

#[test]
fn an_older_box_of_the_same_customer_closes_nothing() {
    let f = Fixture::new();
    let older = f.put(50, &node(A, "older"));
    let id = f.put(100, &node(A, "sensor1"));
    f.remove(200, id);
    f.rename(300, older, "sensor1");
    assert_eq!(f.history("sensor1"), [(100, Some(A))]);
    assert_eq!(f.registered_since("sensor1"), Some(100));
}

#[test]
fn a_host_that_comes_back_to_its_name_for_another_customer_leaves_the_earlier_time() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.remove(200, id);
    let id = f.put(300, &node(B, "h2"));
    f.rename(400, id, "h");
    assert_eq!(
        f.history("h"),
        [(100, Some(A)), (300, None), (400, Some(B))]
    );
    assert_eq!(f.parts(A, "h"), [(100, 300)]);
    assert_eq!(f.parts(B, "h"), [(400, i64::MAX)]);
}

#[test]
fn time_of_another_customer_under_the_old_name_is_closed_under_the_new_one() {
    let f = Fixture::new();
    // After the first entry of the new name.
    let id = f.put(50, &node(A, "h"));
    f.remove(80, id);
    let id = f.put(100, &node(B, "h2"));
    f.move_to(200, id, A);
    f.rename(300, id, "h");
    assert_eq!(f.history("h"), [(50, Some(A)), (100, None), (200, Some(A))]);
    assert_eq!(f.parts(A, "h"), [(50, 100), (200, i64::MAX)]);
    assert_eq!(f.parts(B, "h"), []);

    // Before it. The time from 200 on, which was A's, cannot be unregistered
    // after closed time.
    let id = f.put(300, &node(A, "g"));
    f.remove(350, id);
    let id = f.put(100, &node(B, "g2"));
    f.move_to(200, id, A);
    f.rename(400, id, "g");
    assert_eq!(f.history("g"), [(100, None), (300, Some(A))]);
    assert_eq!(f.parts(A, "g"), [(300, i64::MAX)]);
    assert_eq!(f.parts(B, "g"), []);
    assert_eq!(f.registered_since("g"), Some(100));

    // Before it, after time of the customer of that entry, which stays
    // unregistered.
    let id = f.put(300, &node(A, "k"));
    f.remove(350, id);
    let id = f.put(50, &node(A, "k2"));
    f.move_to(100, id, B);
    f.move_to(200, id, A);
    f.rename(400, id, "k");
    assert_eq!(f.history("k"), [(100, None), (300, Some(A))]);
}

#[test]
fn time_closed_under_either_name_stays_closed_after_a_change_of_the_hostname() {
    let f = Fixture::new();
    // Closed under the old name: before, and after, the first entry of the new.
    let before = f.put(100, &node(C, "old1"));
    f.move_to(200, before, A);
    let after = f.put(150, &node(C, "old2"));
    f.move_to(200, after, A);
    for (time, hostname) in [(180, "new1"), (120, "new2")] {
        let id = f.put(time, &node(A, hostname));
        f.remove(250, id);
    }
    // Closed under the new name, also by its first entry.
    let id = f.put(100, &node(C, "new3"));
    f.move_to(200, id, A);
    f.remove(250, id);
    let same = f.put(50, &node(A, "old3"));
    f.table().forget_customer(C).unwrap();

    f.rename(300, before, "new1");
    assert_eq!(f.history("new1"), [(100, None), (200, Some(A))]);
    f.rename(300, after, "new2");
    assert_eq!(
        f.history("new2"),
        [(120, Some(A)), (150, None), (200, Some(A))]
    );
    // The time before 100 was A's under the old name, but the first entry of the
    // new one names nobody, so it is closed too.
    f.rename(300, same, "new3");
    assert_eq!(f.history("new3"), [(50, None), (200, Some(A))]);
    for hostname in ["new1", "new2", "new3"] {
        assert_eq!(f.parts(C, hostname), []);
    }
}

#[test]
fn a_hostname_changes_the_history_without_a_sensor_agent_too() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.edit(200, id, |node| node.agents.clear());
    f.rename(300, id, "h2");
    assert_eq!(f.history("h2"), [(100, Some(A))]);
    f.move_to(400, id, B);
    assert_eq!(f.history("h2"), [(100, Some(A))], "no node gives the name");
    f.edit(500, id, add_sensor);
    assert_eq!(f.history("h2"), [(100, Some(A)), (500, Some(B))]);

    // The old name has no history, so it closes nothing.
    let other = f.put(100, &node(B, "h3"));
    f.remove(200, other);
    let bare = f.put(300, &node_without_sensor(B, "bare"));
    f.rename(400, bare, "h3");
    assert_eq!(f.history("h3"), [(100, Some(B))]);
    f.edit(500, bare, add_sensor);
    assert_eq!(f.history("h3"), [(100, Some(B))]);
    // Also for another customer, which gets only the time from its write on.
    let bare = f.put(300, &node_without_sensor(A, "bare2"));
    let id = f.put(100, &node(B, "h4"));
    f.remove(200, id);
    f.rename(400, bare, "h4");
    f.edit(500, bare, add_sensor);
    assert_eq!(f.history("h4"), [(100, Some(B)), (500, Some(A))]);

    // Without any history there is nothing to take over.
    let bare = f.put(100, &node_without_sensor(A, "none"));
    f.rename(200, bare, "none2");
    assert_eq!(f.history("none2"), []);
    f.edit(300, bare, add_sensor);
    assert_eq!(f.history("none2"), [(300, Some(A))]);
}

#[test]
fn only_the_applied_profile_and_a_sensor_agent_make_a_name() {
    let f = Fixture::new();
    // No applied profile, then one.
    let mut drafted = node(A, "h");
    drafted.profile_draft = drafted.profile.take();
    let id = f.put(100, &drafted);
    assert_eq!(f.history("h"), []);
    f.edit(200, id, |node| node.profile = node.profile_draft.take());
    assert_eq!(f.history("h"), [(200, Some(A))]);

    // Without a sensor agent, then with one, then with a second.
    let id = f.put(100, &node_without_sensor(A, "bare"));
    assert_eq!(f.history("bare"), []);
    f.edit(200, id, add_sensor);
    assert_eq!(f.history("bare"), [(200, Some(A))]);
    f.edit(300, id, |node| {
        node.agents.push(agent("piglet-2", AgentKind::Sensor));
    });
    f.edit(400, id, |node| {
        node.agents.retain(|agent| agent.key != "piglet");
    });
    assert_eq!(f.history("bare"), [(200, Some(A))]);
    f.move_to(500, id, B);
    assert_eq!(f.history("bare"), [(200, Some(A)), (500, Some(B))]);
}

#[test]
fn other_changes_add_no_entry() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.edit(200, id, |node| {
        node.profile_draft = Some(profile_of(B, "h2"));
    });
    f.edit(300, id, |node| node.name = "renamed".into());
    f.edit(400, id, |node| {
        node.agents.push(agent("hog", AgentKind::SemiSupervised));
    });
    f.edit(500, id, |node| {
        for agent in &mut node.agents {
            if agent.kind == AgentKind::Sensor {
                agent.config = Some("a = 1".to_string().try_into().unwrap());
            }
        }
    });
    f.edit(600, id, |node| {
        profile(node).description = "described".into();
    });
    f.edit(700, id, |node| node.agents.clear());
    f.edit(800, id, add_sensor);
    assert_eq!(f.history("h"), [(100, Some(A))]);
    assert_eq!(f.history("h2"), []);
}

#[test]
fn a_node_from_before_the_table_keeps_all_its_time() {
    let f = Fixture::new();
    // Read.
    let id = f.put_before_the_table(&node(A, "h"));
    assert_eq!(f.parts(A, "h"), [(i64::MIN, i64::MAX)]);
    assert_eq!(f.parts(B, "h"), []);
    assert_eq!(f.registered_since("h"), None);
    assert_eq!(f.parts(A, "unknown"), []);
    // Moved.
    f.move_to(200, id, B);
    assert_eq!(f.parts(A, "h"), [(i64::MIN, 200)]);
    assert_eq!(f.parts(B, "h"), [(200, i64::MAX)]);
    assert_eq!(f.registered_since("h"), None);

    // Removed, and added for another customer.
    let id = f.put_before_the_table(&node(A, "removed"));
    f.remove(150, id);
    assert_eq!(f.history("removed"), [(i64::MIN, Some(A))]);
    f.put(200, &node(B, "removed"));
    assert_eq!(f.history("removed"), f.history("h"));

    // Moved under another hostname.
    let id = f.put_before_the_table(&node(A, "old"));
    f.move_and_rename(200, id, B, "new");
    assert_eq!(f.history("old"), [(i64::MIN, Some(A)), (200, None)]);
    assert_eq!(f.parts(A, "old"), [(i64::MIN, 200)]);
    assert_eq!(f.registered_since("old"), None);
    assert_eq!(f.history("new"), f.history("h"));

    // Its sensor agent removed.
    let id = f.put_before_the_table(&node(A, "bare"));
    f.edit(200, id, |node| node.agents.clear());
    assert_eq!(f.history("bare"), [(i64::MIN, Some(A))]);
}

#[test]
fn a_node_from_before_the_table_opens_no_time_of_another_customer() {
    let f = Fixture::new();
    let other = f.put(150, &node(A, "h2"));
    f.move_to(250, other, B);
    f.remove(300, other);
    let id = f.put_before_the_table(&node(A, "h"));
    f.rename(400, id, "h2");
    assert_eq!(f.history("h"), [(i64::MIN, Some(A))]);
    assert_eq!(
        f.history("h2"),
        [(150, Some(A)), (250, None), (400, Some(A))]
    );
}

#[test]
fn a_name_without_an_entry_that_two_customers_give_belongs_to_nobody() {
    let f = Fixture::new();
    f.put_before_the_table(&node(A, "h"));
    f.put_before_the_table(&node(B, "other"));
    f.write_profile("other", profile_of(B, "h"));
    assert_eq!(f.parts(A, "h"), []);
    assert_eq!(f.parts(B, "h"), []);
}

#[test]
fn a_time_not_after_the_latest_entry_is_put_after_it() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.move_to(200, id, B);
    f.move_to(200, id, A);
    f.move_to(50, id, B);
    let expected = [
        (100, Some(A)),
        (200, Some(B)),
        (201, Some(A)),
        (202, Some(B)),
    ];
    assert_eq!(f.history("h"), expected);
    assert_eq!(f.parts(A, "h"), [(100, 200), (201, 202)]);

    // Also after the latest entry of either name when the hostname changes.
    f.move_and_rename(60, id, A, "h2");
    assert_eq!(f.history("h2").last(), Some(&(203, Some(A))));
    assert_eq!(f.history("h").last(), Some(&(203, None)));
    let other = f.put(900, &node(A, "h3"));
    f.remove(901, other);
    f.move_and_rename(70, id, B, "h3");
    assert_eq!(f.history("h3").last(), Some(&(901, Some(B))));
    // The closed name goes by its own latest entry.
    assert_eq!(f.history("h2").last(), Some(&(204, None)));

    // Two writes of both at the same time.
    let id = f.put(100, &node(A, "g1"));
    f.move_and_rename(200, id, B, "g2");
    f.move_and_rename(200, id, C, "g3");
    assert_eq!(f.history("g1"), [(100, Some(A)), (200, None)]);
    assert_eq!(
        f.history("g2"),
        [(100, Some(A)), (200, Some(B)), (201, None)]
    );
    assert_eq!(
        f.history("g3"),
        [(100, Some(A)), (200, Some(B)), (201, Some(C))]
    );
}

#[test]
fn a_refused_or_failed_write_leaves_the_history() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.put(100, &node(A, "used"));
    let unchanged = |f: &Fixture| {
        assert_eq!(f.history("h"), [(100, Some(A))]);
        assert_eq!(f.history("used"), [(100, Some(A))]);
        assert_eq!(f.history("new"), []);
    };

    // A hostname in use.
    f.nodes(200).put(&node(B, "h")).unwrap_err();
    let (old, new) = f.edited(id, |node| node.profile = Some(profile_of(B, "used")));
    f.nodes(200).update(id, &old, &new).unwrap_err();
    unchanged(&f);

    // An outdated `old`.
    let (mut old, new) = f.edited(id, |node| profile(node).customer_id = B);
    old.name_draft = Some("outdated".into());
    f.nodes(200).update(id, &old, &new).unwrap_err();
    f.nodes(200)
        .update_with_engine_documents(id, &old, &new, &[])
        .unwrap_err();
    f.nodes(200).remove(id + 100).unwrap_err();
    unchanged(&f);

    // Each write, failing before its commit.
    let (old, new) = f.edited(id, |node| node.profile = Some(profile_of(B, "new")));
    let mut nodes = f.nodes(200);
    nodes.set_before_commit_hook(Some(Box::new(|| anyhow::bail!("stopped"))));
    nodes.put(&node(B, "new")).unwrap_err();
    nodes.update(id, &old, &new).unwrap_err();
    nodes
        .update_with_engine_documents(id, &old, &new, &[])
        .unwrap_err();
    unchanged(&f);
    f.lose_history(&node(A, "h"));
    nodes.update(id, &old, &new).unwrap_err();
    nodes.remove(id).unwrap_err();
    assert_eq!(f.history("h"), []);
    assert_eq!(f.history("new"), []);
}

#[test]
fn of_two_concurrent_moves_only_the_stored_one_is_recorded() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    let (old, new) = f.edited(id, |node| profile(node).customer_id = B);
    let attempts = Cell::new(0);
    let mut nodes = f.nodes(200);
    nodes.set_before_commit_hook(Some(Box::new(|| {
        attempts.set(attempts.get() + 1);
        f.move_to(300, id, C);
        Ok(())
    })));
    nodes.update(id, &old, &new).unwrap_err();
    assert_eq!(attempts.get(), 1, "the retry is refused as outdated");
    assert_eq!(f.history("h"), [(100, Some(A)), (300, Some(C))]);
}

#[test]
fn a_retried_write_takes_its_time_again() {
    let f = Fixture::new();
    let samples = Cell::new(0);
    let attempts = Cell::new(0);
    let mut nodes = f.store.node_map();
    nodes.set_clock(|| {
        samples.set(samples.get() + 1);
        Ok(100 * samples.get())
    });
    nodes.set_before_commit_hook(Some(Box::new(|| {
        attempts.set(attempts.get() + 1);
        if attempts.get() == 1 {
            f.put(150, &node(B, "other"));
        }
        Ok(())
    })));
    nodes.put(&node(A, "h")).unwrap();
    assert_eq!((attempts.get(), samples.get()), (2, 2), "once per attempt");
    assert_eq!(f.history("h"), [(200, Some(A))]);
}

#[test]
fn an_agent_that_cannot_be_decoded_does_not_keep_a_node_from_removal() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.write_sensor_row(id, &[0; 3]);
    f.remove(200, id);
    assert_eq!(f.history("h"), [(100, Some(A))]);
}

#[test]
fn a_forgotten_customer_leaves_closed_time() {
    let f = Fixture::new();
    f.put(100, &node(A, "now"));
    let earlier = f.put(100, &node(A, "earlier"));
    f.move_to(200, earlier, B);
    let both = f.put(100, &node(A, "both"));
    f.move_to(200, both, B);
    f.move_to(300, both, A);
    f.put(100, &node(C, "other"));
    f.put_before_the_table(&node(A, "old"));
    f.put_before_the_table(&node(B, "old of b"));

    for _ in 0..2 {
        f.table().forget_customer(A).unwrap();
        assert_eq!(f.history("now"), [(100, None)]);
        assert_eq!(f.history("earlier"), [(100, None), (200, Some(B))]);
        assert_eq!(
            f.history("both"),
            [(100, None), (200, Some(B)), (300, None)]
        );
        assert_eq!(f.history("other"), [(100, Some(C))]);
        assert_eq!(f.history("old"), [(i64::MIN, None)]);
        assert_eq!(f.history("old of b"), []);
        for hostname in ["now", "earlier", "both", "old"] {
            assert_eq!(f.parts(A, hostname), []);
        }
        assert_eq!(f.registered_since("now"), Some(100));
        assert_eq!(f.registered_since("old"), None);
        assert_eq!(f.parts(B, "both"), [(200, 300)]);
        assert_eq!(f.parts(B, "old of b"), [(i64::MIN, i64::MAX)]);
    }
    // One that has none.
    f.table().forget_customer(99).unwrap();

    // Removing the node of a forgotten customer does not name it again.
    f.remove(400, both);
    f.put(400, &node(C, "both"));
    assert_eq!(
        f.history("both"),
        [(100, None), (200, Some(B)), (300, None), (400, Some(C))]
    );
    // Closed time stays closed to the next customer.
    assert_eq!(f.parts(C, "both"), [(400, i64::MAX)]);
}

#[test]
fn forgetting_a_customer_finds_an_entry_copied_meanwhile() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.move_to(200, id, B);
    // The hostname changes after the scan and before the commit.
    let commits = Cell::new(0);
    f.table()
        .forget_customer_with(
            A,
            || (),
            || {
                commits.set(commits.get() + 1);
                if commits.get() == 1 {
                    f.rename(300, id, "h2");
                }
                Ok(())
            },
        )
        .unwrap();
    let forgotten = [(100, None), (200, Some(B))];
    assert_eq!(f.history("h"), forgotten);
    assert_eq!(f.history("h2"), forgotten);

    // The customer is forgotten before a change of the hostname commits.
    let id = f.put(100, &node(A, "g"));
    f.move_to(200, id, B);
    let (old, new) = f.edited(id, |node| profile(node).hostname = "g2".into());
    let attempts = Cell::new(0);
    let mut nodes = f.nodes(300);
    nodes.set_before_commit_hook(Some(Box::new(|| {
        attempts.set(attempts.get() + 1);
        if attempts.get() == 1 {
            f.table().forget_customer(A)?;
        }
        Ok(())
    })));
    nodes.update(id, &old, &new).unwrap();
    assert_eq!(attempts.get(), 2, "the write retried");
    assert_eq!(f.history("g2"), forgotten);
}

#[test]
fn forgetting_a_customer_finds_the_first_entry_stored_between_its_scans() {
    // Forgets A while `write` changes, between the two scans, the node of A that
    // was stored before the table existed.
    let forget_during = |write: fn(&Fixture, u32)| {
        let f = Fixture::new();
        let id = f.put_before_the_table(&node(A, "h"));
        let scans = Cell::new(0);
        f.table()
            .forget_customer_with(
                A,
                || {
                    scans.set(scans.get() + 1);
                    if scans.get() == 1 {
                        assert_eq!(f.history("h"), []);
                        write(&f, id);
                        assert_eq!(f.history("h").first(), Some(&(i64::MIN, Some(A))));
                    }
                },
                || Ok(()),
            )
            .unwrap();
        assert_eq!(f.parts(A, "h"), []);
        assert_eq!(f.registered_since("h"), None);
        f
    };

    let f = forget_during(|f, id| f.move_to(100, id, B));
    assert_eq!(f.history("h"), [(i64::MIN, None), (100, Some(B))]);

    let f = forget_during(|f, id| f.remove(100, id));
    assert_eq!(f.history("h"), [(i64::MIN, None)]);

    let f = forget_during(|f, id| {
        f.edit(100, id, |node| *profile(node) = profile_of(B, "h2"));
    });
    assert_eq!(f.history("h"), [(i64::MIN, None), (100, None)]);
    assert_eq!(f.history("h2"), [(i64::MIN, None), (100, Some(B))]);
}

#[test]
fn parts_that_touch_are_joined() {
    let f = Fixture::new();
    let history = [(100, A), (200, A), (300, B), (400, A)].map(|(time, customer)| Entry {
        time,
        customer_id: Some(customer),
    });
    let row = crate::tables::serialize(&history.to_vec()).unwrap();
    f.table().map.put(sensor("h").as_bytes(), &row).unwrap();
    assert_eq!(f.parts(A, "h"), [(100, 300), (400, i64::MAX)]);
}
