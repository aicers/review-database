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

    /// Returns the start and the end of each part of `range`, after checking that
    /// [`SensorCustomerTable::owners`] gives the same.
    fn parts_of(&self, customer_id: u32, hostname: &str, range: Range<i64>) -> Vec<(i64, i64)> {
        let parts: Vec<_> = self
            .table()
            .parts(customer_id, &sensor(hostname), range.clone())
            .unwrap()
            .parts
            .into_iter()
            .map(|part| (part.start, part.end))
            .collect();
        let owned: Vec<_> = self
            .owners(hostname, range)
            .into_iter()
            .filter(|(_, _, owner)| *owner == Some(customer_id))
            .map(|(start, end, _)| (start, end))
            .collect();
        assert_eq!(owned, parts);
        parts
    }

    /// Returns the start, the end and the owner of each part of `range`, after
    /// checking that they cover it without a gap.
    fn owners(&self, hostname: &str, range: Range<i64>) -> Vec<(i64, i64, Option<u32>)> {
        let parts: Vec<_> = self
            .table()
            .owners(&sensor(hostname), range.clone())
            .unwrap()
            .into_iter()
            .map(|part| (part.times.start, part.times.end, part.customer_id))
            .collect();
        if range.is_empty() {
            assert_eq!(parts, []);
        } else {
            assert_eq!(parts.first().unwrap().0, range.start);
            assert_eq!(parts.last().unwrap().1, range.end);
        }
        assert!(parts.iter().all(|(start, end, _)| start < end));
        for (earlier, later) in parts.iter().zip(parts.iter().skip(1)) {
            assert_eq!(earlier.1, later.0);
            assert_ne!(earlier.2, later.2);
        }
        parts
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

    /// Returns the sensors of `customer_id`, after checking that the read for
    /// one name gives the same for every name there is.
    fn sensors(&self, customer_id: u32) -> Vec<CustomerSensor> {
        let sensors = self.store.sensors_of_customer(customer_id).unwrap();
        assert!(sensors.is_sorted_by(|a, b| a.sensor < b.sensor));
        let table = self.table();
        let mut names: BTreeSet<String> = table
            .map
            .db
            .iterator_cf(table.map.cf, IteratorMode::Start)
            .map(|row| String::from_utf8(row.unwrap().0.into()).unwrap())
            .collect();
        let snapshot = table.map.db.snapshot();
        let given = table
            .nodes()
            .unwrap()
            .sensor_names_in_snapshot(&snapshot)
            .unwrap();
        names.extend(given.into_iter().map(|(_, name)| name));
        for listed in &sensors {
            assert!(names.contains(&listed.sensor));
        }
        for name in names {
            let one = table.parts(customer_id, &name, ALL).unwrap();
            let Some(listed) = sensors.iter().find(|listed| listed.sensor == name) else {
                assert_eq!(one.parts, [], "{name} is not listed");
                continue;
            };
            let parts: Vec<Range<i64>> = listed
                .parts
                .iter()
                .map(|part| part.start.unwrap_or(ALL.start)..part.end.unwrap_or(ALL.end))
                .collect();
            assert_eq!(parts, one.parts, "{name}");
            assert_eq!(listed.registered, one.registered_since, "{name}");
        }
        sensors
    }

    /// Stores a node of `customer_id` that gives the name of `hostname`, which
    /// may be in use, without a history. No write of a node lets two share a
    /// hostname, so the row is written as is.
    fn put_sharing(&self, customer_id: u32, name: &str, hostname: &str) {
        self.put_before_the_table(&node(customer_id, name));
        self.write_profile(name, profile_of(customer_id, hostname));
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

/// The entry of a sensor in the answer for a customer, its parts as their
/// starts and ends.
fn listed(
    hostname: &str,
    current: bool,
    registered: Option<i64>,
    parts: &[(Option<i64>, Option<i64>)],
) -> CustomerSensor {
    CustomerSensor {
        sensor: sensor(hostname),
        current,
        registered,
        parts: parts
            .iter()
            .map(|&(start, end)| CustomerSensorPart { start, end })
            .collect(),
    }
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
fn the_owners_of_a_range_are_its_parts_with_a_customer_or_none() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.move_to(200, id, B);
    f.move_and_rename(300, id, C, "h2");
    let added = Node {
        name: "new".to_string(),
        ..node(A, "h")
    };
    f.put(400, &added);
    // Before the registration, a move, closed time and a new owner.
    let all = [
        (50, 100, None),
        (100, 200, Some(A)),
        (200, 300, Some(B)),
        (300, 400, None),
        (400, 500, Some(A)),
    ];
    assert_eq!(f.owners("h", 50..500), all);
    assert_eq!(f.owners("h", 150..350)[0], (150, 200, Some(A)));
    assert_eq!(f.owners("h", 150..350).len(), 3);
    assert_eq!(f.owners("h", 100..200), [(100, 200, Some(A))]);
    assert_eq!(f.owners("h", 99..100), [(99, 100, None)]);
    assert_eq!(f.owners("h", 350..350), []);
    assert_eq!(f.owners("h", Range { start: 9, end: 3 }), []);
    assert_eq!(f.owners("h", ALL).len(), 5);
    for customer_id in [A, B, C] {
        for range in [50..500, 150..350, 0..100, 300..400, ALL] {
            f.parts_of(customer_id, "h", range);
        }
    }
    // A name nobody had, and one that only a node gives.
    assert_eq!(f.owners("x", 0..10), [(0, 10, None)]);
    f.put_before_the_table(&node(B, "y"));
    assert_eq!(f.owners("y", 0..10), [(0, 10, Some(B))]);

    // Closed time of a forgotten customer joins the time before the registration.
    f.table().forget_customer(A).unwrap();
    assert_eq!(
        f.owners("h", 50..500),
        [(50, 200, None), (200, 300, Some(B)), (300, 500, None)]
    );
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
    for move_time in [Some(200), None] {
        let f = Fixture::new();
        f.put_before_the_table(&node(A, "h"));
        f.put_sharing(B, "other", "h");
        f.restore_record(300, 200);
        assert_eq!(f.parts(A, "h"), []);
        assert_eq!(f.parts(B, "h"), []);
        let owners = f.owners("h", ALL);
        assert_eq!(owners, [(i64::MIN, i64::MAX, None)]);
        f.mark("h", move_time);
        assert_eq!(f.parts(A, "h"), []);
        assert_eq!(f.parts(B, "h"), []);
        assert_eq!(f.parts(C, "h"), []);
        assert_eq!(f.owners("h", ALL), owners);
        let f = f.reopen();
        assert_eq!(f.parts(A, "h"), []);
        assert_eq!(f.parts(B, "h"), []);
        assert_eq!(f.owners("h", ALL), owners);
    }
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
    drop(f);

    let f = forget_during(|f, id| f.remove(100, id));
    assert_eq!(f.history("h"), [(i64::MIN, None)]);
    drop(f);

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

#[test]
fn closed_periods_are_all_time_but_that_of_the_customer() {
    const MIN: i64 = i64::MIN;
    const MAX: i64 = i64::MAX;
    let closed = |history: &[(i64, Option<u32>)], customer_id| -> Vec<(i64, i64)> {
        let entries = history
            .iter()
            .map(|&(time, customer_id)| Entry { time, customer_id })
            .collect();
        SensorHistory(entries)
            .closed_periods(customer_id)
            .into_iter()
            .map(|period| (period.start, period.end))
            .collect()
    };

    // Entries of others and of nobody that follow one another are one period,
    // and so are two entries of the customer.
    let history = [
        (100, Some(A)),
        (200, Some(A)),
        (300, Some(B)),
        (400, None),
        (500, Some(C)),
        (600, Some(A)),
    ];
    assert_eq!(closed(&history, A), [(300, 600)]);
    assert_eq!(closed(&history, B), [(MIN, 300), (400, MAX)]);
    assert_eq!(closed(&history, C), [(MIN, 500), (600, MAX)]);
    assert_eq!(closed(&history, 99), [(MIN, MAX)]);

    // The time before an entry without a customer is closed for everyone.
    let history = [(100, None), (200, Some(B))];
    assert_eq!(closed(&history, B), [(MIN, 200)]);
    assert_eq!(closed(&history[..1], A), [(MIN, MAX)]);

    // Entries at either end of time leave no empty period.
    let history = [(MIN, Some(A)), (100, Some(B)), (MAX, Some(A))];
    assert_eq!(closed(&history, A), [(100, MAX)]);
    assert_eq!(closed(&history, B), [(MIN, 100)]);
}

/// How a test moves a sensor to another customer. Together they use each of the
/// four writes of nodes.
#[derive(Clone, Copy, Debug)]
enum Move {
    Update,
    EngineDocuments,
    RemoveAndPut,
}

impl Fixture {
    /// Moves the sensor of node `id` to `customer_id`, and returns the ID of its
    /// node from then on.
    fn move_by(&self, how: Move, time: i64, id: u32, customer_id: u32) -> u32 {
        match how {
            Move::Update => self.move_to(time, id, customer_id),
            Move::EngineDocuments => {
                let (old, new) = self.edited(id, |node| profile(node).customer_id = customer_id);
                self.nodes(time)
                    .update_with_engine_documents(id, &old, &new, &[])
                    .unwrap();
            }
            Move::RemoveAndPut => {
                let hostname = self.stored(id).profile.unwrap().hostname;
                self.remove(time, id);
                return self.put(time, &node(customer_id, &hostname));
            }
        }
        id
    }
}

#[test]
fn each_customer_lists_a_moved_sensor_with_its_own_time() {
    for how in [Move::Update, Move::EngineDocuments, Move::RemoveAndPut] {
        let f = Fixture::new();
        let id = f.put(100, &node(A, "h"));
        let new = |current, parts: &[_]| [listed("h", current, Some(100), parts)];
        assert_eq!(f.sensors(A), new(true, &[(Some(100), None)]), "{how:?}");
        assert_eq!(f.sensors(B), [], "{how:?}");

        let id = f.move_by(how, 200, id, B);
        let first = (Some(100), Some(200));
        assert_eq!(f.sensors(A), new(false, &[first]), "{how:?}");
        assert_eq!(f.sensors(B), new(true, &[(Some(200), None)]), "{how:?}");

        let id = f.move_by(how, 300, id, A);
        let second = (Some(200), Some(300));
        assert_eq!(f.sensors(A), new(true, &[first, (Some(300), None)]));
        assert_eq!(f.sensors(B), new(false, &[second]), "{how:?}");

        // Several times more.
        let id = f.move_by(how, 400, id, B);
        let id = f.move_by(how, 500, id, A);
        f.move_by(how, 600, id, B);
        assert_eq!(
            f.sensors(A),
            new(
                false,
                &[first, (Some(300), Some(400)), (Some(500), Some(600))]
            ),
            "{how:?}"
        );
        assert_eq!(
            f.sensors(B),
            new(true, &[second, (Some(400), Some(500)), (Some(600), None)]),
            "{how:?}"
        );
        assert_eq!(f.sensors(C), [], "{how:?}");
    }
}

#[test]
fn the_range_of_a_removed_sensor_goes_on_until_another_customer_gets_it() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.remove(200, id);
    let gone = |end| [listed("h", false, Some(100), &[(Some(100), end)])];
    assert_eq!(f.sensors(A), gone(None));
    f.put(300, &node(B, "h"));
    assert_eq!(f.sensors(A), gone(Some(300)));

    drop(f);

    // The node stays, but without its sensor agent or its applied profile.
    let edits: [fn(&mut Node); 2] = [
        |node| node.agents.clear(),
        |node| {
            node.profile_draft = node.profile.take();
        },
    ];
    for edit in edits {
        let f = Fixture::new();
        let id = f.put(100, &node(A, "h"));
        f.edit(200, id, edit);
        assert_eq!(f.sensors(A), gone(None));
    }
}

#[test]
fn a_renamed_host_is_listed_under_both_names() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.move_to(200, id, B);
    f.rename(300, id, "g");
    let earlier = [(Some(100), Some(200))];
    assert_eq!(
        f.sensors(A),
        [
            listed("g", false, Some(100), &earlier),
            listed("h", false, Some(100), &earlier),
        ]
    );
    f.move_to(400, id, A);
    assert_eq!(
        f.sensors(B),
        [
            listed("g", false, Some(100), &[(Some(200), Some(400))]),
            listed("h", false, Some(100), &[(Some(200), None)]),
        ]
    );
    assert_eq!(
        f.sensors(A),
        [
            listed("g", true, Some(100), &[earlier[0], (Some(400), None)]),
            listed("h", false, Some(100), &earlier),
        ]
    );
}

#[test]
fn a_name_closed_by_a_change_of_hostname_and_customer_is_listed_with_an_end() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.move_and_rename(200, id, B, "g");
    let earlier = [(Some(100), Some(200))];
    // No other customer has the old name, but it is closed.
    assert_eq!(
        f.sensors(A),
        [
            listed("g", false, Some(100), &earlier),
            listed("h", false, Some(100), &earlier),
        ]
    );
    assert_eq!(
        f.sensors(B),
        [listed("g", true, Some(100), &[(Some(200), None)])]
    );
}

#[test]
fn a_sensor_from_before_the_table_is_listed_without_start_and_end() {
    let f = Fixture::new();
    f.put(100, &node(A, "z"));
    f.put(100, &node(A, "b"));
    let id = f.put_before_the_table(&node(A, "m"));
    // Sorted among the names that have a history.
    assert_eq!(
        f.sensors(A),
        [
            listed("b", true, Some(100), &[(Some(100), None)]),
            listed("m", true, None, &[(None, None)]),
            listed("z", true, Some(100), &[(Some(100), None)]),
        ]
    );
    assert_eq!(f.sensors(B), []);

    f.move_to(200, id, B);
    assert_eq!(
        f.sensors(A).get(1),
        Some(&listed("m", false, None, &[(None, Some(200))]))
    );
    assert_eq!(
        f.sensors(B),
        [listed("m", true, None, &[(Some(200), None)])]
    );
}

#[test]
fn a_shared_name_is_listed_only_by_its_history() {
    let f = Fixture::new();
    f.put_before_the_table(&node(A, "h"));
    f.put_sharing(B, "other", "h");
    f.put(100, &node(B, "b"));
    assert_eq!(f.sensors(A), []);
    assert_eq!(
        f.sensors(B),
        [listed("b", true, Some(100), &[(Some(100), None)])]
    );

    // Two nodes of one customer leave no doubt.
    f.put_before_the_table(&node(C, "c"));
    f.put_sharing(C, "c2", "c");
    assert_eq!(f.sensors(C), [listed("c", true, None, &[(None, None)])]);

    // With a history, that decides.
    f.put(100, &node(A, "a"));
    f.put_sharing(B, "b2", "a");
    assert_eq!(
        f.sensors(A),
        [listed("a", true, Some(100), &[(Some(100), None)])]
    );
    assert_eq!(
        f.sensors(B).first(),
        Some(&listed("a", true, Some(100), &[]))
    );
}

#[test]
fn a_forgotten_customer_lists_only_what_its_nodes_still_give() {
    let f = Fixture::new();
    f.put(100, &node(A, "now"));
    let earlier = f.put(100, &node(A, "earlier"));
    f.move_to(200, earlier, B);
    let removed = f.put(100, &node(A, "removed"));
    f.remove(200, removed);
    f.put_before_the_table(&node(A, "old"));
    let back = f.put(100, &node(B, "back"));
    f.move_to(200, back, A);
    f.put(100, &node(C, "other"));
    f.put_before_the_table(&node(C, "old of c"));
    assert_eq!(f.sensors(A).len(), 5);
    let others = (f.sensors(B), f.sensors(C));
    assert_eq!((others.0.len(), others.1.len()), (2, 2));

    f.table().forget_customer(A).unwrap();
    assert_eq!(
        f.sensors(A),
        [
            listed("back", true, Some(100), &[]),
            listed("now", true, Some(100), &[]),
            listed("old", true, None, &[]),
        ]
    );
    assert_eq!((f.sensors(B), f.sensors(C)), others);

    // The next write of the node gives the customer time again.
    f.edit(300, back, |node| profile(node).description = "x".into());
    assert_eq!(
        f.sensors(A).first(),
        Some(&listed("back", true, Some(100), &[(Some(300), None)]))
    );
}

#[test]
fn a_customer_without_a_sensor_lists_none() {
    let f = Fixture::new();
    assert_eq!(f.sensors(A), []);
    f.put(100, &node(A, "h"));
    f.put(100, &node_without_sensor(B, "bare"));
    let mut drafted = node(B, "drafted");
    drafted.profile_draft = drafted.profile.take();
    f.put(100, &drafted);
    assert_eq!(f.sensors(B), []);
    assert_eq!(f.sensors(99), []);
}

#[test]
fn the_sensors_of_a_customer_are_read_as_of_one_moment() {
    let writes: [fn(&Fixture, u32, u32); 3] = [
        |f, id, old| {
            f.move_to(200, id, B);
            f.move_to(200, old, B);
        },
        |f, id, old| {
            f.remove(200, id);
            f.remove(200, old);
            f.put(300, &node(B, "h"));
            f.put(300, &node(B, "old"));
        },
        |f, id, old| {
            f.rename(200, id, "h2");
            f.edit(200, old, |node| node.profile = Some(profile_of(B, "old2")));
            f.put(200, &node(A, "new"));
        },
    ];
    for write in writes {
        // Before the scan of the nodes, and between it and that of the histories.
        for at in 1..=2 {
            let f = Fixture::new();
            let id = f.put(100, &node(A, "h"));
            let old = f.put_before_the_table(&node(A, "old"));
            let before = f.sensors(A);
            let scans = Cell::new(0);
            let during = f
                .table()
                .sensors_of_customer_with(A, || {
                    scans.set(scans.get() + 1);
                    if scans.get() == at {
                        write(&f, id, old);
                    }
                })
                .unwrap();
            assert_eq!(scans.get(), 2);
            assert_eq!(during, before);
            assert_ne!(f.sensors(A), before);
        }
    }
}

#[test]
fn listing_the_sensors_of_a_customer_writes_nothing() {
    let f = Fixture::new();
    f.put(100, &node(A, "h"));
    f.put_before_the_table(&node(A, "old"));
    let sequence = f.table().map.db.latest_sequence_number();
    f.store.sensors_of_customer(A).unwrap();
    assert_eq!(f.table().map.db.latest_sequence_number(), sequence);
}

#[test]
fn a_history_that_cannot_be_decoded_fails_the_list_of_every_customer() {
    let f = Fixture::new();
    f.put(100, &node(A, "h"));
    f.put(100, &node(B, "broken"));
    let name = sensor("broken");
    f.table().map.put(name.as_bytes(), &[0xff]).unwrap();
    // Whose the time of the name was is unknown, so no answer leaves it out.
    for customer_id in [A, B, C] {
        let error = f.store.sensors_of_customer(customer_id).unwrap_err();
        assert!(error.to_string().contains(&name), "{error}");
    }
}

mod deletion_tests;

impl Fixture {
    fn mark(&self, hostname: &str, time: Option<i64>) {
        super::super::txn::write(self.table().map.db, |tx| {
            self.table().mark_sensor(tx, &sensor(hostname), time)
        })
        .unwrap();
    }

    fn restore_record(&self, restored: i64, backup: i64) {
        self.store
            .record_restore(
                jiff::Timestamp::from_nanosecond(i128::from(restored)).unwrap(),
                jiff::Timestamp::from_nanosecond(i128::from(backup)).unwrap(),
            )
            .unwrap();
    }
}

#[test]
fn confirmation_answers_are_independent_and_reset_by_restore() {
    use crate::{InvalidSensorMoveTime, SensorAnswer};
    let f = Fixture::new();
    f.put(100, &node(A, "h"));
    f.put(100, &node(A, "other"));
    assert!(
        f.store
            .answer_sensor(&sensor("h"), SensorAnswer::Correct)
            .is_err()
    );
    f.restore_record(300, 200);
    assert!(
        f.store
            .answer_sensor(&sensor("missing"), SensorAnswer::Correct)
            .is_err()
    );
    for time in [199, i64::MAX] {
        assert!(
            f.store
                .answer_sensor(&sensor("h"), SensorAnswer::Moved(Some(time)))
                .unwrap_err()
                .downcast_ref::<InvalidSensorMoveTime>()
                .is_some()
        );
    }
    for answer in [
        SensorAnswer::Correct,
        SensorAnswer::Moved(None),
        SensorAnswer::Moved(Some(200)),
        SensorAnswer::Correct,
    ] {
        f.store.answer_sensor(&sensor("h"), answer).unwrap();
        let list = f.store.sensor_confirmations().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(
            list.iter()
                .find(|s| s.sensor == sensor("h"))
                .unwrap()
                .answer,
            Some(answer)
        );
        assert_eq!(
            list.iter()
                .find(|s| s.sensor == sensor("other"))
                .unwrap()
                .answer,
            None
        );
        assert_eq!(f.history("h"), [(100, Some(A))]);
        assert_eq!(
            f.store.marked_sensors().unwrap(),
            Vec::<crate::MarkedSensor>::new()
        );
    }
    f.store
        .answer_sensor(
            &sensor("h"),
            SensorAnswer::Moved(Some(super::super::now_nanos().unwrap())),
        )
        .unwrap();
    f.mark("h", Some(250));
    f.store
        .answer_sensor(&sensor("h"), SensorAnswer::Correct)
        .unwrap();
    assert_eq!(f.history("h"), [(100, Some(A)), (250, None)]);
    f.restore_record(300, 400);
    f.store
        .answer_sensor(&sensor("h"), SensorAnswer::Moved(Some(300)))
        .unwrap();
    assert!(
        f.store
            .answer_sensor(&sensor("h"), SensorAnswer::Moved(Some(299)))
            .is_err()
    );
    f.restore_record(300, 200);
    assert!(
        f.store
            .sensor_confirmations()
            .unwrap()
            .iter()
            .all(|s| s.answer.is_none())
    );
    assert_eq!(f.store.marked_sensors().unwrap().len(), 1);
    for confirmation in f.store.sensor_confirmations().unwrap() {
        if confirmation.answer.is_none() {
            f.store
                .answer_sensor(&confirmation.sensor, crate::SensorAnswer::Correct)
                .unwrap();
        }
    }
    f.store.release_confirmation_mode().unwrap();
    assert!(
        f.store
            .answer_sensor(&sensor("h"), SensorAnswer::Correct)
            .is_err()
    );
}

#[test]
fn confirmation_answer_conflicts_with_release() {
    let f = Fixture::new();
    f.put(100, &node(A, "h"));
    f.restore_record(300, 200);
    f.store
        .answer_sensor(&sensor("h"), crate::SensorAnswer::Correct)
        .unwrap();
    super::super::txn::hook::before_next_commit(|db| {
        super::super::confirmation_release::begin(db).unwrap();
    });
    assert!(
        f.store
            .answer_sensor(&sensor("h"), crate::SensorAnswer::Correct)
            .is_err()
    );
    super::super::txn::hook::assert_ran();
    assert!(
        f.store
            .sensor_confirmations()
            .unwrap()
            .iter()
            .all(|s| s.answer == Some(crate::SensorAnswer::Correct))
    );
}

#[test]
fn confirmation_answer_rechecks_the_backup_after_a_concurrent_restore() {
    let f = Fixture::new();
    f.put(100, &node(A, "h"));
    f.restore_record(300, 200);
    super::super::txn::hook::before_next_commit(|db| {
        super::super::restore_record::write(
            db,
            jiff::Timestamp::from_nanosecond(500).unwrap(),
            jiff::Timestamp::from_nanosecond(400).unwrap(),
            None,
        )
        .unwrap();
    });
    let error = f
        .store
        .answer_sensor(&sensor("h"), crate::SensorAnswer::Moved(Some(250)))
        .unwrap_err();
    super::super::txn::hook::assert_ran();
    assert!(
        error
            .downcast_ref::<crate::InvalidSensorMoveTime>()
            .is_some()
    );
    assert!(f.only_answer().is_none());
    assert_eq!(f.history("h"), [(100, Some(A))]);
}

#[test]
fn an_aborted_mark_leaves_ownership_and_confirmation_state_unchanged() {
    let f = Fixture::new();
    f.put(100, &node(A, "h"));
    f.restore_record(300, 200);
    f.store
        .answer_sensor(&sensor("h"), crate::SensorAnswer::Correct)
        .unwrap();
    let db = f.table().map.db;
    {
        let tx = db.transaction();
        f.table().mark_sensor(&tx, &sensor("h"), None).unwrap();
        tx.rollback().unwrap();
    }
    assert_eq!(f.history("h"), [(100, Some(A))]);
    assert_eq!(f.store.marked_sensors().unwrap(), []);
    assert_eq!(f.only_answer(), Some(crate::SensorAnswer::Correct));
    assert_eq!(
        f.store.current_sensors_of_customer(A).unwrap(),
        [sensor("h")]
    );
}

#[test]
fn marks_close_later_entries_and_replacing_them_never_opens_time() {
    for explicit in [false, true] {
        let f = Fixture::new();
        let id = f.put(100, &node(A, "h"));
        f.move_to(500, id, B);
        f.restore_record(300, 200);
        f.mark("h", explicit.then_some(250));
        let boundary = if explicit { 250 } else { 200 };
        assert_eq!(f.parts(A, "h"), [(100, boundary)]);
        assert_eq!(f.parts(B, "h"), []);
        assert_eq!(f.parts(C, "h"), []);
        f.mark("h", Some(350));
        assert_eq!(f.parts(A, "h"), [(100, boundary)]);
        f.mark("h", None);
        assert_eq!(f.parts(A, "h"), [(100, 200)]);
        assert_eq!(
            f.store.marked_sensors().unwrap().first().unwrap().since,
            200
        );
    }
    let f = Fixture::new();
    f.put(500, &node(A, "h"));
    f.mark("h", Some(200));
    assert_eq!(f.history("h"), [(200, None)]);
    assert_eq!(f.parts(A, "h"), []);
    assert_eq!(f.sensors(A), [listed("h", false, Some(200), &[])]);
}

#[test]
fn marked_nodes_stay_closed_through_settings_agents_and_renames() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.put(100, &node(A, "unmarked"));
    f.restore_record(300, 200);
    f.mark("h", None);
    f.edit(400, id, |n| n.name_draft = Some("draft".into()));
    f.edit(500, id, |n| n.agents.clear());
    f.edit(600, id, add_sensor);
    assert_eq!(
        f.store.current_sensors_of_customer(A).unwrap(),
        [sensor("unmarked")]
    );
    assert!(
        !f.sensors(A)
            .iter()
            .find(|s| s.sensor == sensor("h"))
            .unwrap()
            .current
    );
    super::super::txn::write(f.table().map.db, |tx| {
        assert!(
            !f.nodes(600)
                .is_sensor_name_in_transaction(tx, A, &sensor("h"))?
        );
        assert!(
            f.nodes(600)
                .is_sensor_name_in_transaction(tx, A, &sensor("unmarked"))?
        );
        Ok(())
    })
    .unwrap();
    f.rename(700, id, "new");
    assert_eq!(f.parts(A, "h"), [(100, 200)]);
    assert_eq!(f.parts(A, "new"), [(100, 200)]);
    assert_eq!(
        f.store.marked_sensors().unwrap().first().unwrap().sensor,
        sensor("new")
    );
    f.move_to(800, id, B);
    assert_eq!(
        f.store.marked_sensors().unwrap(),
        Vec::<crate::MarkedSensor>::new()
    );
    assert_eq!(f.parts(B, "new"), [(800, i64::MAX)]);
    assert_eq!(f.parts(A, "new"), [(100, 200)]);
    assert_eq!(f.parts(C, "new"), []);
}

#[test]
fn ending_marks_uses_move_time_and_respects_existing_name_rename_boundary() {
    for existing in [false, true] {
        for same_write in [false, true] {
            let f = Fixture::new();
            let id = f.put(100, &node(A, "h"));
            if existing {
                let other = f.put(50, &node(C, "new"));
                f.remove(80, other);
            }
            f.mark("h", Some(200));
            if same_write {
                f.move_and_rename(400, id, B, "new");
            } else {
                f.rename(300, id, "new");
                f.move_to(400, id, B);
            }
            let start = if existing {
                if same_write { 400 } else { 300 }
            } else {
                200
            };
            assert_eq!(f.parts(B, "new"), [(start, i64::MAX)]);
            for customer in [A, C] {
                assert!(f.parts(customer, "new").iter().all(|(_, end)| *end <= 200));
                assert!(f.parts(customer, "h").iter().all(|(_, end)| *end <= 200));
            }
        }
    }
}

#[test]
fn consecutive_marked_renames_use_the_current_names_history_boundary() {
    for existing_first in [false, true] {
        let f = Fixture::new();
        let id = f.put(100, &node(A, "h"));
        let other = f.put(50, &node(C, "existing"));
        f.remove(80, other);
        f.mark("h", Some(200));
        let (first, last, start) = if existing_first {
            ("existing", "fresh", 200)
        } else {
            ("fresh", "existing", 400)
        };
        f.rename(300, id, first);
        f.rename(400, id, last);
        for name in ["h", first, last] {
            assert_eq!(f.owners(name, 200..600), [(200, 600, None)]);
        }
        let f = f.reopen();
        f.move_to(500, id, B);
        assert_eq!(f.parts(B, last), [(start, i64::MAX)]);
        if start > 200 {
            assert_eq!(f.owners(last, 200..start), [(200, start, None)]);
        }
        for name in ["h", first] {
            assert_eq!(f.owners(name, 200..600), [(200, 600, None)]);
        }
        for customer in [A, C] {
            assert_eq!(f.parts_of(customer, last, 200..600), []);
        }
        assert_eq!(
            f.store.marked_sensors().unwrap(),
            Vec::<crate::MarkedSensor>::new()
        );
    }
}

#[test]
fn forgetting_and_removing_marked_nodes_keeps_closed_time() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.mark("h", Some(200));
    f.table().forget_customer(A).unwrap();
    assert_eq!(f.store.marked_sensors().unwrap().len(), 1);
    f.remove(300, id);
    assert_eq!(
        f.store.marked_sensors().unwrap(),
        Vec::<crate::MarkedSensor>::new()
    );
    assert_eq!(f.parts(A, "h"), []);
    f.put(400, &node(B, "h"));
    assert_eq!(f.parts(B, "h"), [(400, i64::MAX)]);
}

#[test]
fn confirmation_state_survives_reopening_and_corruption_is_an_error() {
    let f = Fixture::new();
    f.put(100, &node(A, "h"));
    f.restore_record(300, 200);
    f.mark("h", None);
    f.store
        .answer_sensor(&sensor("h"), crate::SensorAnswer::Moved(Some(200)))
        .unwrap();
    let Fixture {
        store,
        _data: data,
        _backup: backup,
        _permit,
    } = f;
    drop(store);
    let store = Store::new(data.path(), backup.path(), None).unwrap();
    assert_eq!(
        store
            .sensor_confirmations()
            .unwrap()
            .first()
            .unwrap()
            .answer,
        Some(crate::SensorAnswer::Moved(Some(200)))
    );
    assert_eq!(store.marked_sensors().unwrap().first().unwrap().since, 200);
    let meta = super::super::sensor_confirmation::meta(store.states.db()).unwrap();
    meta.put(b"sensor confirmation answers", b"broken").unwrap();
    assert!(store.sensor_confirmations().is_err());
    assert!(
        store
            .answer_sensor(&sensor("h"), crate::SensorAnswer::Correct)
            .is_err()
    );
    meta.put(b"sensor ownership marks", b"broken").unwrap();
    assert!(store.marked_sensors().is_err());
    assert!(store.current_sensors_of_customer(A).is_err());
    assert!(store.node_map().put(&node(B, "another")).is_err());
}

#[test]
fn corrupt_name_reuse_state_refuses_writes_without_changing_the_mark() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.mark("h", Some(200));
    f.rename(300, id, "");
    let meta = super::super::sensor_confirmation::meta(f.table().map.db).unwrap();
    let marks = meta
        .get(b"sensor ownership marks")
        .unwrap()
        .unwrap()
        .as_ref()
        .to_vec();
    meta.put(b"reused inactive sensor names", b"broken")
        .unwrap();
    let f = f.reopen();
    let before = f.stored(id);
    let history = f.history("h");
    let (old, new) = f.edited(id, |n| n.profile = Some(profile_of(B, "h")));
    let error = f.nodes(400).update(id, &old, &new).unwrap_err();
    assert!(
        format!("{error:#}").contains("cannot decode sensor confirmation state"),
        "{error:#}"
    );
    let mut other = node(B, "h");
    other.name = "temporary".into();
    let error = f.nodes(400).put(&other).unwrap_err();
    assert!(
        format!("{error:#}").contains("cannot decode sensor confirmation state"),
        "{error:#}"
    );
    assert_eq!(f.stored(id), before);
    assert_eq!(f.history("h"), history);
    let meta = super::super::sensor_confirmation::meta(f.table().map.db).unwrap();
    assert_eq!(
        meta.get(b"sensor ownership marks")
            .unwrap()
            .unwrap()
            .as_ref(),
        marks
    );
    meta.delete(b"reused inactive sensor names").unwrap();
    let f = f.reopen();
    f.move_and_rename(500, id, B, "h");
    assert_eq!(f.parts(B, "h"), [(200, i64::MAX)]);
}

#[test]
fn marking_legacy_sensors_preserves_time_before_the_boundary() {
    let f = Fixture::new();
    let id = f.put_before_the_table(&node(A, "h"));
    f.mark("h", Some(200));
    assert_eq!(f.parts(A, "h"), [(i64::MIN, 200)]);
    f.move_to(300, id, B);
    assert_eq!(f.parts(B, "h"), [(200, i64::MAX)]);
    assert_eq!(f.parts(A, "h"), [(i64::MIN, 200)]);
}

#[test]
fn marking_a_legacy_name_shared_by_one_customer_preserves_its_past() {
    let f = Fixture::new();
    f.put_before_the_table(&node(A, "h"));
    f.put_sharing(A, "other", "h");
    assert_eq!(f.parts(A, "h"), [(i64::MIN, i64::MAX)]);
    f.mark("h", Some(200));
    assert_eq!(f.parts(A, "h"), [(i64::MIN, 200)]);
    assert_eq!(f.parts(B, "h"), []);
    let f = f.reopen();
    assert_eq!(f.parts(A, "h"), [(i64::MIN, 200)]);
    assert_eq!(f.parts(B, "h"), []);
}

#[test]
fn default_mark_time_uses_restore_when_backup_clock_is_ahead() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.restore_record(300, 400);
    f.mark("h", None);
    assert_eq!(f.parts(A, "h"), [(100, 300)]);
    assert_eq!(
        f.store.marked_sensors().unwrap().first().unwrap().since,
        300
    );
    for confirmation in f.store.sensor_confirmations().unwrap() {
        if confirmation.answer.is_none() {
            f.store
                .answer_sensor(&confirmation.sensor, crate::SensorAnswer::Correct)
                .unwrap();
        }
    }
    f.store.release_confirmation_mode().unwrap();
    assert_eq!(
        f.store.marked_sensors().unwrap().first().unwrap().since,
        300
    );
    f.move_to(500, id, B);
    assert_eq!(f.parts(B, "h"), [(500, i64::MAX)]);
    assert_eq!(f.parts(A, "h"), [(100, 300)]);
}

#[test]
fn a_mark_follows_its_node_through_an_absent_profile_or_hostname() {
    for missing_profile in [false, true] {
        let f = Fixture::new();
        let id = f.put(100, &node(A, "h"));
        f.mark("h", Some(200));
        f.edit(300, id, |n| {
            if missing_profile {
                n.profile = None;
            } else {
                profile(n).hostname.clear();
            }
        });
        f.edit(400, id, |n| n.profile = Some(profile_of(A, "new")));
        assert_eq!(
            f.store.current_sensors_of_customer(A).unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(f.parts(A, "new"), [(100, 200)]);
        f.move_to(500, id, B);
        assert_eq!(f.parts(B, "new"), [(200, i64::MAX)]);
    }
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.mark("h", Some(200));
    f.edit(300, id, |n| n.profile = None);
    f.remove(400, id);
    assert_eq!(
        f.store.marked_sensors().unwrap(),
        Vec::<crate::MarkedSensor>::new()
    );
    f.put(500, &node(B, "h"));
    assert_eq!(f.parts(B, "h"), [(500, i64::MAX)]);
}

#[test]
fn returning_to_a_marked_name_keeps_its_move_time_and_earlier_rename_limit() {
    for missing_profile in [false, true] {
        for move_time in [None, Some(200)] {
            for same_write in [false, true] {
                for earlier_rename in [false, true] {
                    let f = Fixture::new();
                    let id = if earlier_rename {
                        let other = f.put(50, &node(C, "h"));
                        f.remove(80, other);
                        f.put(100, &node(A, "original"))
                    } else {
                        f.put(100, &node(A, "h"))
                    };
                    f.restore_record(300, 200);
                    f.mark(if earlier_rename { "original" } else { "h" }, move_time);
                    if earlier_rename {
                        f.rename(250, id, "h");
                    }
                    f.edit(300, id, |n| {
                        if missing_profile {
                            n.profile = None;
                        } else {
                            profile(n).hostname.clear();
                        }
                    });
                    assert_eq!(f.owners("h", 200..600), [(200, 600, None)]);
                    let f = f.reopen();
                    f.edit(400, id, |n| {
                        n.profile = Some(profile_of(if same_write { B } else { A }, "h"));
                    });
                    let f = f.reopen();
                    if !same_write {
                        assert_eq!(f.owners("h", 200..600), [(200, 600, None)]);
                        assert_eq!(
                            f.store.current_sensors_of_customer(A).unwrap(),
                            Vec::<String>::new()
                        );
                        f.move_to(500, id, B);
                    }
                    let start = move_time.map_or(if same_write { 400 } else { 500 }, |time| {
                        if earlier_rename { 250 } else { time }
                    });
                    let f = f.reopen();
                    assert_eq!(f.parts(B, "h"), [(start, i64::MAX)]);
                    assert_eq!(f.parts_of(A, "h", 200..600), []);
                    assert_eq!(f.parts_of(C, "h", 200..600), []);
                    if start > 200 {
                        assert_eq!(f.owners("h", 200..start), [(200, start, None)]);
                    }
                    assert_eq!(
                        f.store.current_sensors_of_customer(B).unwrap(),
                        [sensor("h")]
                    );
                    assert_eq!(f.store.marked_sensors().unwrap(), []);
                }
            }
        }
    }
}

#[test]
fn returning_to_a_marked_name_reused_by_another_node_keeps_the_return_limit() {
    for missing_profile in [false, true] {
        for move_time in [None, Some(200)] {
            for same_write in [false, true] {
                for earlier_rename in [false, true] {
                    let f = Fixture::new();
                    let id = if earlier_rename {
                        let other = f.put(50, &node(C, "h"));
                        f.remove(80, other);
                        f.put(100, &node(A, "original"))
                    } else {
                        f.put(100, &node(A, "h"))
                    };
                    f.restore_record(300, 200);
                    f.mark(if earlier_rename { "original" } else { "h" }, move_time);
                    if earlier_rename {
                        f.rename(250, id, "h");
                    }
                    f.edit(300, id, |n| {
                        if missing_profile {
                            n.profile = None;
                        } else {
                            profile(n).hostname.clear();
                        }
                    });
                    assert_eq!(f.owners("h", 200..600), [(200, 600, None)]);
                    let mut other = node(B, "h");
                    other.name = "temporary".into();
                    let other = f.put(350, &other);
                    let f = f.reopen();
                    assert_eq!(
                        f.owners("h", 200..600),
                        [(200, 350, None), (350, 600, Some(B))]
                    );
                    f.remove(375, other);
                    let f = f.reopen();
                    assert_eq!(f.parts(B, "h"), [(350, i64::MAX)]);
                    f.edit(400, id, |n| {
                        n.profile = Some(profile_of(if same_write { B } else { A }, "h"));
                    });
                    let f = f.reopen();
                    if !same_write {
                        assert_eq!(f.owners("h", 200..600), [(200, 600, None)]);
                        f.rename(425, id, "");
                        f.rename(450, id, "h");
                        f.move_to(500, id, B);
                    }
                    let start = if same_write || move_time.is_some() {
                        400
                    } else {
                        500
                    };
                    let f = f.reopen();
                    assert_eq!(f.parts(B, "h"), [(start, i64::MAX)]);
                    assert_eq!(f.owners("h", 200..start), [(200, start, None)]);
                    assert_eq!(f.parts_of(A, "h", 200..600), []);
                    assert_eq!(f.parts_of(C, "h", 200..600), []);
                    assert_eq!(f.store.marked_sensors().unwrap(), []);
                }
            }
        }
    }
}

#[test]
fn another_marked_node_can_pass_through_an_absent_name_without_reusing_it() {
    #[derive(Clone, Copy, Debug)]
    enum Departure {
        Removal,
        Rename,
        ProfileRemoval,
        SensorRemovalAndRename,
    }

    for departure in [
        Departure::Removal,
        Departure::Rename,
        Departure::ProfileRemoval,
        Departure::SensorRemovalAndRename,
    ] {
        for move_time in [None, Some(200)] {
            for same_write in [false, true] {
                let f = Fixture::new();
                let id = f.put(100, &node(A, "h"));
                let other = f.put(100, &node(C, "g"));
                f.restore_record(300, 200);
                f.mark("h", move_time);
                f.mark("g", Some(200));
                f.rename(300, id, "");
                f.rename(350, other, "h");
                match departure {
                    Departure::Removal => f.remove(380, other),
                    Departure::Rename => f.rename(380, other, "k"),
                    Departure::ProfileRemoval => f.edit(380, other, |n| n.profile = None),
                    Departure::SensorRemovalAndRename => {
                        f.edit(360, other, |n| n.agents.clear());
                        f.rename(380, other, "k");
                    }
                }
                assert_eq!(f.owners("h", 200..600), [(200, 600, None)]);
                let f = f.reopen();
                assert_eq!(f.owners("h", 200..600), [(200, 600, None)]);
                f.move_and_rename(400, id, if same_write { B } else { A }, "h");
                let f = f.reopen();
                if !same_write {
                    assert_eq!(f.owners("h", 200..600), [(200, 600, None)]);
                    f.move_to(500, id, B);
                }
                let start = move_time.unwrap_or(if same_write { 400 } else { 500 });
                let f = f.reopen();
                assert_eq!(f.parts(B, "h"), [(start, i64::MAX)], "{departure:?}");
                assert_eq!(f.parts_of(A, "h", 200..600), []);
                assert_eq!(f.parts_of(C, "h", 200..600), []);
                if start > 200 {
                    assert_eq!(f.owners("h", 200..start), [(200, start, None)]);
                }
            }
        }
    }
}

#[test]
fn ending_another_mark_without_a_sensor_records_name_reuse() {
    for forget_owner in [false, true] {
        let f = Fixture::new();
        let id = f.put(100, &node(A, "h"));
        let other = f.put(100, &node(C, "g"));
        f.mark("h", Some(200));
        f.mark("g", Some(200));
        f.rename(300, id, "");
        f.rename(350, other, "h");
        f.edit(360, other, |n| n.agents.clear());
        assert_eq!(f.owners("h", 200..600), [(200, 600, None)]);
        f.move_to(370, other, B);
        assert_eq!(
            f.owners("h", 200..600),
            [(200, 350, None), (350, 600, Some(B))]
        );
        f.remove(375, other);
        if forget_owner {
            f.table().forget_customer(B).unwrap();
            let mut coalescer = node(C, "coalescer");
            coalescer.agents.clear();
            let coalescer = f.put(380, &coalescer);
            f.rename(385, coalescer, "h");
            f.remove(390, coalescer);
            assert_eq!(f.owners("h", 200..600), [(200, 600, None)]);
        }
        let f = f.reopen();
        f.rename(400, id, "h");
        assert_eq!(f.owners("h", 200..600), [(200, 600, None)]);
        let f = f.reopen();
        f.move_to(500, id, B);
        let f = f.reopen();
        assert_eq!(f.parts(B, "h"), [(400, i64::MAX)]);
    }
}

#[test]
fn a_return_distinguishes_a_forgotten_owner_from_a_node_without_a_sensor() {
    for has_sensor in [false, true] {
        let f = Fixture::new();
        let id = f.put(100, &node(A, "h"));
        f.mark("h", Some(200));
        f.rename(300, id, "");
        let mut other = node(B, "other");
        if !has_sensor {
            other.agents.clear();
        }
        let other = f.put(320, &other);
        f.rename(350, other, "h");
        f.remove(375, other);
        f.table().forget_customer(B).unwrap();
        assert_eq!(f.owners("h", 200..600), [(200, 600, None)]);
        // A sensorless rename can coalesce the now-closed entries of the
        // intervening owner. It must not erase the fact that the name was given.
        let mut coalescer = node(C, "coalescer");
        coalescer.agents.clear();
        let coalescer = f.put(380, &coalescer);
        f.rename(385, coalescer, "h");
        f.remove(390, coalescer);
        let f = f.reopen();
        f.rename(400, id, "h");
        f.move_to(500, id, B);
        let f = f.reopen();
        let start = if has_sensor { 400 } else { 200 };
        assert_eq!(f.parts(B, "h"), [(start, i64::MAX)]);
    }
}

impl Fixture {
    fn only_answer(&self) -> Option<crate::SensorAnswer> {
        let sensors = self.store.sensor_confirmations().unwrap();
        assert_eq!(sensors.len(), 1);
        sensors.first().unwrap().answer
    }

    fn reopen(self) -> Self {
        let Self {
            store,
            _data: data,
            _backup: backup,
            _permit: permit,
        } = self;
        drop(store);
        let store = Store::new(data.path(), backup.path(), None).unwrap();
        Self {
            store,
            _data: data,
            _backup: backup,
            _permit: permit,
        }
    }
}

#[test]
fn answer_replacements_refusals_and_restore_reset_survive_reopening() {
    use crate::{InvalidSensorMoveTime, SensorAnswer};
    let mut f = Fixture::new();
    f.put(100, &node(A, "h"));
    f = f.reopen();
    assert!(
        f.store
            .answer_sensor(&sensor("h"), SensorAnswer::Correct)
            .is_err()
    );
    f.restore_record(300, 200);
    f = f.reopen();
    assert!(f.only_answer().is_none());
    for answer in [
        SensorAnswer::Correct,
        SensorAnswer::Moved(Some(200)),
        SensorAnswer::Moved(None),
    ] {
        f.store.answer_sensor(&sensor("h"), answer).unwrap();
        f = f.reopen();
        assert_eq!(f.only_answer(), Some(answer));
        assert_eq!(f.history("h"), [(100, Some(A))]);
    }
    for time in [199, i64::MAX] {
        assert!(
            f.store
                .answer_sensor(&sensor("h"), SensorAnswer::Moved(Some(time)))
                .unwrap_err()
                .downcast_ref::<InvalidSensorMoveTime>()
                .is_some()
        );
        f = f.reopen();
    }
    assert!(
        f.store
            .answer_sensor(&sensor("unknown"), SensorAnswer::Correct)
            .is_err()
    );
    f.restore_record(300, 400);
    f = f.reopen();
    assert!(f.only_answer().is_none());
    f.store
        .answer_sensor(&sensor("h"), SensorAnswer::Moved(Some(300)))
        .unwrap();
    f = f.reopen();
    assert!(
        f.store
            .answer_sensor(&sensor("h"), SensorAnswer::Moved(Some(299)))
            .unwrap_err()
            .downcast_ref::<InvalidSensorMoveTime>()
            .is_some()
    );
    f.store
        .answer_sensor(
            &sensor("h"),
            SensorAnswer::Moved(Some(super::super::now_nanos().unwrap())),
        )
        .unwrap();
    for confirmation in f.store.sensor_confirmations().unwrap() {
        if confirmation.answer.is_none() {
            f.store
                .answer_sensor(&confirmation.sensor, crate::SensorAnswer::Correct)
                .unwrap();
        }
    }
    f.store.release_confirmation_mode().unwrap();
    f = f.reopen();
    assert!(
        f.store
            .answer_sensor(&sensor("h"), SensorAnswer::Correct)
            .is_err()
    );
    f.mark("h", Some(250));
    f.restore_record(500, 400);
    f = f.reopen();
    assert!(f.only_answer().is_none());
    assert_eq!(
        f.store.marked_sensors().unwrap().first().unwrap().since,
        250
    );
}

#[test]
fn ending_a_mark_gives_no_old_period_of_an_existing_name_to_the_new_customer() {
    for same_write in [false, true] {
        let f = Fixture::new();
        let id = f.put(50, &node(B, "h"));
        f.move_to(100, id, A);
        let target = f.put(25, &node(B, "new"));
        f.remove(80, target);
        f.mark("h", Some(200));
        let renamed_at = if same_write {
            f.move_and_rename(400, id, B, "new");
            400
        } else {
            f.rename(300, id, "new");
            f.move_to(400, id, B);
            300
        };
        assert_eq!(f.parts(B, "new"), [(renamed_at, i64::MAX)]);
        assert_eq!(f.parts(B, "h"), [(50, 100)]);
        assert_eq!(f.parts(A, "h"), [(100, 200)]);
    }
}

#[test]
fn an_earlier_mark_follows_old_names_without_taking_a_later_nodes_time() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.mark("h", Some(250));
    f.rename(300, id, "new");
    f.put(
        400,
        &Node {
            name: "later".to_string(),
            ..node(C, "h")
        },
    );
    f.mark("new", Some(200));
    assert_eq!(f.parts(A, "h"), [(100, 200)]);
    assert_eq!(f.parts(A, "new"), [(100, 200)]);
    assert_eq!(f.parts(C, "h"), [(400, i64::MAX)]);
    assert_eq!(
        f.store.current_sensors_of_customer(C).unwrap(),
        [sensor("h")]
    );
    f.move_to(500, id, B);
    assert_eq!(f.parts(B, "new"), [(200, i64::MAX)]);
    assert_eq!(f.parts(C, "h"), [(400, i64::MAX)]);
}

#[test]
fn dormant_marks_do_not_hide_or_replace_marks_of_later_nodes() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.mark("h", Some(200));
    f.edit(300, id, |n| profile(n).hostname.clear());
    let later = f.put(
        400,
        &Node {
            name: "later".to_string(),
            ..node(C, "h")
        },
    );
    assert_eq!(
        f.store.current_sensors_of_customer(C).unwrap(),
        [sensor("h")]
    );
    f.mark("h", Some(450));
    f.edit(500, id, |n| profile(n).hostname = "new".to_string());
    let marked: Vec<_> = f
        .store
        .marked_sensors()
        .unwrap()
        .into_iter()
        .map(|mark| (mark.sensor, mark.customer_id))
        .collect();
    assert_eq!(marked, [(sensor("h"), C), (sensor("new"), A)]);
    f.mark("new", Some(150));
    assert_eq!(f.parts(A, "h"), [(100, 150)]);
    assert_eq!(f.parts(C, "h"), [(400, 450)]);
    f.move_to(600, id, B);
    assert_eq!(f.parts(B, "new"), [(150, i64::MAX)]);
    assert_eq!(f.store.marked_sensors().unwrap().len(), 1);
    f.move_to(700, later, B);
    assert_eq!(f.parts(B, "h"), [(450, i64::MAX)]);
}

#[test]
fn release_refuses_all_unanswered_names_without_changing_ownership() {
    let f = Fixture::new();
    f.put(100, &node(A, "h"));
    f.put(100, &node(B, "other"));
    f.restore_record(300, 200);
    let err = f.store.release_confirmation_mode().unwrap_err();
    assert_eq!(
        err.downcast_ref::<crate::UnansweredSensors>()
            .unwrap()
            .sensors,
        [sensor("h"), sensor("other")]
    );
    assert!(f.store.restore_record().unwrap().unwrap().confirmation_mode);
    assert_eq!(
        f.store.marked_sensors().unwrap(),
        Vec::<crate::MarkedSensor>::new()
    );
    f.store
        .answer_sensor(&sensor("other"), crate::SensorAnswer::Correct)
        .unwrap();
    assert_eq!(
        f.store
            .release_confirmation_mode()
            .unwrap_err()
            .downcast_ref::<crate::UnansweredSensors>()
            .unwrap()
            .sensors,
        [sensor("h")]
    );
    // A refused release has not frozen the answers.
    f.store
        .answer_sensor(&sensor("h"), crate::SensorAnswer::Moved(None))
        .unwrap();
    f.store.release_confirmation_mode().unwrap();
    assert_eq!(f.parts(A, "h"), [(100, 200)]);
    assert_eq!(f.parts(B, "other"), [(100, i64::MAX)]);
    f.store.release_confirmation_mode().unwrap();
}

#[test]
fn interrupted_release_freezes_answers_and_retries_after_reopening() {
    for step in [
        "plan",
        "policy snapshot",
        "events",
        "marks",
        "policies",
        "documents",
        "receipts",
        "pending",
    ] {
        let f = Fixture::new();
        f.put(100, &node(A, "h"));
        f.restore_record(300, 200);
        f.store
            .answer_sensor(&sensor("h"), crate::SensorAnswer::Moved(Some(250)))
            .unwrap();
        super::super::confirmation_release::fail_at(step);
        assert!(f.store.release_confirmation_mode().is_err(), "{step}");
        let f = f.reopen();
        assert!(f.store.restore_record().unwrap().unwrap().confirmation_mode);
        assert!(
            f.store
                .answer_sensor(&sensor("h"), crate::SensorAnswer::Correct)
                .is_err()
        );
        f.store.release_confirmation_mode().unwrap();
        assert!(!f.store.restore_record().unwrap().unwrap().confirmation_mode);
        assert_eq!(f.parts(A, "h"), [(100, 250)], "{step}");
        assert_eq!(f.store.marked_sensors().unwrap()[0].since, 250);
    }
}

#[test]
fn correct_answers_preserve_existing_marks_and_history_after_reopening() {
    let f = Fixture::new();
    f.put(100, &node(A, "h"));
    f.put(100, &node(B, "other"));
    f.mark("h", Some(200));
    f.restore_record(300, 250);
    let marks = f.store.marked_sensors().unwrap();
    let history = [f.history("h"), f.history("other")];
    for confirmation in f.store.sensor_confirmations().unwrap() {
        f.store
            .answer_sensor(&confirmation.sensor, crate::SensorAnswer::Correct)
            .unwrap();
    }
    f.store.release_confirmation_mode().unwrap();
    let f = f.reopen();
    assert!(!f.store.restore_record().unwrap().unwrap().confirmation_mode);
    assert_eq!(f.store.marked_sensors().unwrap(), marks);
    assert_eq!([f.history("h"), f.history("other")], history);
    f.store.release_confirmation_mode().unwrap();
    assert_eq!(f.store.marked_sensors().unwrap(), marks);
    assert_eq!([f.history("h"), f.history("other")], history);
}

#[test]
fn an_answer_committed_during_release_is_applied() {
    let f = Fixture::new();
    f.put(100, &node(A, "h"));
    f.restore_record(300, 200);
    f.store
        .answer_sensor(&sensor("h"), crate::SensorAnswer::Correct)
        .unwrap();
    super::super::txn::hook::before_next_commit(|db| {
        super::super::sensor_confirmation::answer(
            db,
            &sensor("h"),
            crate::SensorAnswer::Moved(Some(250)),
        )
        .unwrap();
    });
    f.store.release_confirmation_mode().unwrap();
    super::super::txn::hook::assert_ran();
    assert_eq!(f.parts(A, "h"), [(100, 250)]);
}

#[test]
fn release_uses_the_effective_backup_time_for_an_undated_move() {
    for (restored, backup, expected) in [(300, 200, 200), (300, 400, 300)] {
        let f = Fixture::new();
        f.put(100, &node(A, "h"));
        f.restore_record(restored, backup);
        f.store
            .answer_sensor(&sensor("h"), crate::SensorAnswer::Moved(None))
            .unwrap();
        f.store.release_confirmation_mode().unwrap();
        let f = f.reopen();
        assert_eq!(f.parts(A, "h"), [(100, expected)]);
        assert_eq!(f.store.marked_sensors().unwrap()[0].since, expected);
    }
}

#[test]
fn planned_sensor_node_changes_are_refused_until_release_finishes() {
    for interrupted in [false, true] {
        for via in [Via::Update, Via::EngineDocuments] {
            for change in [0, 1, 2] {
                let mut f = Fixture::new();
                let id = f.put(100, &node(A, "h"));
                f.restore_record(300, 200);
                f.store
                    .answer_sensor(&sensor("h"), crate::SensorAnswer::Moved(Some(250)))
                    .unwrap();
                if interrupted {
                    super::super::confirmation_release::fail_at("events");
                    assert!(f.store.release_confirmation_mode().is_err());
                    f = f.reopen();
                } else {
                    super::super::confirmation_release::begin(f.store.states.db()).unwrap();
                }
                let result = if change == 0 {
                    f.nodes(400).remove(id).map(|_| ())
                } else {
                    let (old, new) = f.edited(id, |n| {
                        if change == 1 {
                            profile(n).hostname = "renamed".into();
                        } else {
                            profile(n).customer_id = B;
                        }
                    });
                    match via {
                        Via::Update => f.nodes(400).update(id, &old, &new),
                        Via::EngineDocuments => {
                            f.nodes(400)
                                .update_with_engine_documents(id, &old, &new, &[])
                        }
                    }
                    .map(|_| ())
                };
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains("confirmation release is in progress")
                );
                assert_eq!(f.stored(id).profile.unwrap().customer_id, A);
                f.store.release_confirmation_mode().unwrap();
                assert_eq!(f.parts(A, "h"), [(100, 250)]);
                match change {
                    0 => f.remove(400, id),
                    1 => f.rename(400, id, "renamed"),
                    _ => f.move_to(400, id, B),
                }
            }
        }
    }
}

#[test]
fn node_changes_committed_during_release_planning_are_rechecked() {
    for via in [Via::Update, Via::EngineDocuments] {
        for rename in [false, true] {
            let f = Fixture::new();
            let id = f.put(100, &node(A, "h"));
            f.restore_record(300, 200);
            f.store
                .answer_sensor(&sensor("h"), crate::SensorAnswer::Moved(Some(250)))
                .unwrap();
            let (old, new) = f.edited(id, |n| {
                if rename {
                    profile(n).hostname = "renamed".into();
                } else {
                    profile(n).customer_id = B;
                }
            });
            super::super::txn::hook::before_next_commit(move |db| {
                let mut nodes = NodeTable::open(db).unwrap();
                nodes.set_clock(220);
                match via {
                    Via::Update => nodes.update(id, &old, &new),
                    Via::EngineDocuments => nodes.update_with_engine_documents(id, &old, &new, &[]),
                }
                .unwrap();
            });
            let result = super::super::confirmation_release::begin(f.store.states.db());
            super::super::txn::hook::assert_ran();
            if rename {
                let error = result.err().unwrap();
                assert_eq!(
                    error
                        .downcast_ref::<crate::UnansweredSensors>()
                        .unwrap()
                        .sensors,
                    [sensor("renamed")]
                );
                assert_eq!(f.store.marked_sensors().unwrap(), []);
                // A refused attempt leaves answers writable and can finish.
                f.store
                    .answer_sensor(&sensor("renamed"), crate::SensorAnswer::Moved(Some(250)))
                    .unwrap();
                f.store.release_confirmation_mode().unwrap();
            } else {
                let plan = result.unwrap().unwrap();
                assert_eq!(plan.moves.len(), 1);
                assert_eq!(plan.moves[0].customer, B);
                assert_eq!(plan.moves[0].sensor, sensor("h"));
                f.store.release_confirmation_mode().unwrap();
                let marks = f.store.marked_sensors().unwrap();
                assert_eq!(marks[0].customer_id, B);
                assert_eq!(marks[0].since, 250);
            }
            assert!(!f.store.restore_record().unwrap().unwrap().confirmation_mode);
            f.store.release_confirmation_mode().unwrap();
        }
    }
}

#[test]
fn sensor_inserted_during_release_planning_requires_an_answer() {
    let f = Fixture::new();
    f.put(100, &node(A, "h"));
    f.restore_record(300, 200);
    f.store
        .answer_sensor(&sensor("h"), crate::SensorAnswer::Moved(Some(250)))
        .unwrap();
    super::super::txn::hook::before_next_commit(|db| {
        let mut nodes = NodeTable::open(db).unwrap();
        nodes.set_clock(220);
        nodes.put(&node(B, "new")).unwrap();
    });
    let error = f.store.release_confirmation_mode().unwrap_err();
    super::super::txn::hook::assert_ran();
    assert_eq!(
        error
            .downcast_ref::<crate::UnansweredSensors>()
            .unwrap()
            .sensors,
        [sensor("new")]
    );
    assert_eq!(f.store.marked_sensors().unwrap(), []);
    f.store
        .answer_sensor(&sensor("new"), crate::SensorAnswer::Correct)
        .unwrap();
    f.store.release_confirmation_mode().unwrap();
}

#[test]
fn new_unanswered_sensor_blocks_resumed_and_final_release_until_first_answer() {
    for during_commit in [false, true] {
        for answer in [
            crate::SensorAnswer::Correct,
            crate::SensorAnswer::Moved(Some(260)),
        ] {
            let f = Fixture::new();
            f.put(100, &node(A, "h"));
            f.restore_record(300, 200);
            f.store
                .answer_sensor(&sensor("h"), crate::SensorAnswer::Moved(Some(250)))
                .unwrap();
            super::super::confirmation_release::fail_at("events");
            assert!(f.store.release_confirmation_mode().is_err());
            let f = f.reopen();
            if during_commit {
                // begin also commits, so install the final-commit hook from its hook.
                super::super::txn::hook::before_next_commit(|_| {
                    super::super::txn::hook::before_next_commit(|db| {
                        let mut nodes = NodeTable::open(db).unwrap();
                        nodes.set_clock(220);
                        nodes.put(&node(B, "new")).unwrap();
                    });
                });
            } else {
                f.put(220, &node(B, "new"));
            }
            let error = f.store.release_confirmation_mode().unwrap_err();
            assert_eq!(
                error
                    .downcast_ref::<crate::UnansweredSensors>()
                    .unwrap()
                    .sensors,
                [sensor("new")]
            );
            assert!(f.store.restore_record().unwrap().unwrap().confirmation_mode);
            assert!(
                f.store
                    .answer_sensor(&sensor("h"), crate::SensorAnswer::Correct)
                    .is_err()
            );
            f.store.answer_sensor(&sensor("new"), answer).unwrap();
            assert!(f.store.answer_sensor(&sensor("new"), answer).is_err());
            let f = f.reopen();
            f.store.release_confirmation_mode().unwrap();
            assert_eq!(f.parts(A, "h"), [(100, 250)]);
            assert_eq!(
                f.parts(B, "new"),
                [(
                    220,
                    if matches!(answer, crate::SensorAnswer::Moved(_)) {
                        260
                    } else {
                        i64::MAX
                    }
                )]
            );
        }
    }
}

#[test]
fn retained_moved_answer_is_applied_when_sensor_returns_after_planning() {
    for rename in [false, true] {
        for during_commit in [false, true] {
            let f = Fixture::new();
            let id = f.put(100, &node(A, "h"));
            f.restore_record(300, 200);
            f.store
                .answer_sensor(&sensor("h"), crate::SensorAnswer::Moved(Some(250)))
                .unwrap();
            f.remove(210, id);
            let other = f.put(220, &node(A, "other"));
            f.store
                .answer_sensor(&sensor("other"), crate::SensorAnswer::Correct)
                .unwrap();
            super::super::confirmation_release::fail_at("events");
            assert!(f.store.release_confirmation_mode().is_err());
            let f = f.reopen();
            let reintroduce = move |db: &rocksdb::OptimisticTransactionDB| {
                let mut nodes = NodeTable::open(db).unwrap();
                nodes.set_clock(230);
                if rename {
                    let old = nodes.get_by_id(other).unwrap().unwrap().0;
                    let mut new = old.clone();
                    profile(&mut new).hostname = "h".into();
                    nodes.update(other, &old.into(), &new.into()).unwrap();
                } else {
                    nodes.put(&node(A, "h")).unwrap();
                }
            };
            if during_commit {
                super::super::txn::hook::before_next_commit(move |_| {
                    super::super::txn::hook::before_next_commit(reintroduce);
                });
                let error = f.store.release_confirmation_mode().unwrap_err();
                assert!(error.to_string().contains("new moved sensors"), "{error:#}");
                super::super::txn::hook::assert_ran();
                assert!(f.store.restore_record().unwrap().unwrap().confirmation_mode);
                assert!(
                    f.store
                        .answer_sensor(&sensor("h"), crate::SensorAnswer::Correct)
                        .is_err()
                );
            } else {
                reintroduce(f.store.states.db());
            }
            let f = f.reopen();
            f.store.release_confirmation_mode().unwrap();
            let marks = f.store.marked_sensors().unwrap();
            assert_eq!(marks.len(), 1);
            assert_eq!(marks[0].since, 250);
            assert_eq!(marks[0].customer_id, A);
            assert_eq!(f.parts(A, "h"), [(100, 250)]);
            assert!(!f.store.restore_record().unwrap().unwrap().confirmation_mode);
        }
    }
}

#[test]
fn engine_insert_during_final_commit_is_rescanned_through_every_writer() {
    for via in 0..8 {
        let f = Fixture::new();
        f.put(100, &node(A, "h"));
        let other = f.put(100, &node(B, "other"));
        f.restore_record(300, 200);
        f.store
            .answer_sensor(&sensor("h"), crate::SensorAnswer::Moved(Some(250)))
            .unwrap();
        f.store
            .answer_sensor(&sensor("other"), crate::SensorAnswer::Correct)
            .unwrap();
        let mut engine = agent("hog", AgentKind::SemiSupervised);
        engine.node_id = other;
        engine.config = Some(
            "time_series_sources=['piglet.h','piglet.other']"
                .to_string()
                .try_into()
                .unwrap(),
        );
        engine.draft = engine.config.clone();
        let expected = engine.clone();
        // Install after begin so the new row wins just before the final commit.
        super::super::txn::hook::before_next_commit(move |_| {
            super::super::txn::hook::before_next_commit(move |db| {
                let agents = Table::<Agent>::open(db).unwrap();
                match via {
                    0 | 1 => {
                        let mut nodes = NodeTable::open(db).unwrap();
                        let old = nodes.get_by_id(other).unwrap().unwrap().0;
                        let mut new = old.clone();
                        new.agents.push(engine);
                        if via == 0 {
                            nodes.update(other, &old.into(), &new.into()).unwrap();
                        } else {
                            nodes
                                .update_with_engine_documents(other, &old.into(), &new.into(), &[])
                                .unwrap();
                        }
                    }
                    2 => agents.put(&engine).unwrap(),
                    3 => agents.insert(&engine).unwrap(),
                    4 | 5 => {
                        let tx = db.transaction();
                        if via == 4 {
                            agents.put_with_transaction(&engine, &tx).unwrap();
                        } else {
                            agents.insert_with_transaction(&engine, &tx).unwrap();
                        }
                        tx.commit().unwrap();
                    }
                    _ => {
                        let mut old = engine.clone();
                        old.key = "old".into();
                        agents.insert(&old).unwrap();
                        let old = agents.get(other, &old.key).unwrap().unwrap();
                        if via == 6 {
                            agents.update(&old, &engine).unwrap();
                        } else {
                            let tx = db.transaction();
                            agents.update_with_transaction(&old, &engine, &tx).unwrap();
                            tx.commit().unwrap();
                        }
                    }
                }
            });
        });
        f.store.release_confirmation_mode().unwrap();
        super::super::txn::hook::assert_ran();
        let stored = f
            .store
            .agents_map()
            .get(other, &expected.key)
            .unwrap()
            .unwrap();
        for text in [stored.config.unwrap(), stored.draft.unwrap()] {
            let document: toml::Table = text.as_ref().parse().unwrap();
            assert_eq!(
                document
                    .get("time_series_sources")
                    .unwrap()
                    .as_array()
                    .unwrap(),
                &[toml::Value::String(sensor("other"))],
                "writer {via}"
            );
        }
        assert!(!f.store.restore_record().unwrap().unwrap().confirmation_mode);
    }
}
