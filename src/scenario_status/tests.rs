//! Tests of the scenario statuses of the engines.

use std::cell::{Cell, RefCell};

use jiff::civil::date;
use review_protocol::types::{
    DetectionScenario, ScenarioDayCount, ScenarioError, ScenarioSample, ScenarioState,
    ScenarioStatus,
};

use super::*;
use crate::{
    AgentStatus, Node, NodeProfile,
    engine_instance::AFTER_CUSTOMER_READ,
    test::{DbGuard, acquire_db_permit},
};

type Hook = Box<dyn FnOnce(&Store)>;

thread_local! {
    static BEFORE_REMOVAL_COMMIT: RefCell<Option<Hook>> = const { RefCell::new(None) };
}

/// Runs the hook this thread set, if any, once.
pub(super) fn run_before_removal_commit(store: &Store) {
    if let Some(hook) = BEFORE_REMOVAL_COMMIT.take() {
        hook(store);
    }
}

const HOG: &str = "hog";
const OTHER_HOG: &str = "hog-2";
const ENGINE: &str = "reconverge";

struct TestStore {
    store: Store,
    _dirs: [tempfile::TempDir; 2],
    _permit: DbGuard<'static>,
}

fn setup_store() -> TestStore {
    let permit = acquire_db_permit();
    let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    TestStore {
        store: Store::new(dirs[0].path(), dirs[1].path(), None).unwrap(),
        _dirs: dirs,
        _permit: permit,
    }
}

fn at(secs: i64) -> Timestamp {
    Timestamp::from_second(secs).unwrap()
}

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

/// Stores the scenarios `ids` as the list of `customer_id`.
fn put_list(store: &Store, customer_id: u32, revision: u64, ids: &[u128]) {
    let scenarios = ids
        .iter()
        .map(|n| DetectionScenario {
            id: id(*n),
            revision: 1,
            name: format!("scenario {n}"),
            category: None,
            state: ScenarioState::On,
            rule: String::new(),
        })
        .collect();
    store
        .detection_scenarios_map()
        .replace(customer_id, revision, scenarios)
        .unwrap();
}

/// A report about the scenarios `ids`, with every field filled.
fn report(list_revision: u64, ids: &[u128]) -> ScenarioStatusReport {
    ScenarioStatusReport {
        list_revision,
        scenarios: ids
            .iter()
            .map(|n| ScenarioStatus {
                id: id(*n),
                revision: 4,
                state: ScenarioState::Trial,
                error: Some(ScenarioError::UnknownField(format!("field {n}"))),
                days: vec![ScenarioDayCount {
                    day: date(2026, 3, 14),
                    matched: 5,
                    detections: 6,
                    truncated: 7,
                    evicted_keys: 8,
                    dropped_records: 9,
                }],
                samples: vec![ScenarioSample {
                    source: Some("192.0.2.1".parse().unwrap()),
                    destination: Some("2001:db8::1".parse().unwrap()),
                    time: at(10),
                    observed: 11,
                    observed_capped: true,
                }],
            })
            .collect(),
    }
}

/// Inserts a node whose applied profile is of `customer_id`, or that has a
/// draft profile of customer 7 only.
fn insert_node(store: &Store, name: &str, customer_id: Option<u32>) -> Node {
    let profile = |customer_id| NodeProfile {
        customer_id,
        description: String::new(),
        hostname: format!("{name}.example"),
    };
    let agent = |key: &str, kind| {
        Agent::new(0, key.to_string(), kind, AgentStatus::Enabled, None, None).unwrap()
    };
    let mut node = Node {
        id: 0,
        host_address: None,
        name: name.to_string(),
        name_draft: None,
        profile: customer_id.map(profile),
        profile_draft: customer_id.is_none().then(|| profile(7)),
        agents: vec![
            agent(HOG, AgentKind::SemiSupervised),
            agent(OTHER_HOG, AgentKind::SemiSupervised),
            agent(ENGINE, AgentKind::Unsupervised),
            agent("piglet", AgentKind::Sensor),
        ],
        external_services: Vec::new(),
        creation_time: at(0),
    };
    node.id = store.node_map().put(&node).unwrap();
    for agent in &mut node.agents {
        agent.node_id = node.id;
    }
    node
}

/// Moves `node` to customer `customer_id`, returning it as stored.
fn move_node(store: &Store, node: &Node, customer_id: u32) -> Node {
    let mut moved = node.clone();
    moved.profile.as_mut().unwrap().customer_id = customer_id;
    store
        .node_map()
        .update(node.id, &node.clone().into(), &moved.clone().into())
        .unwrap();
    moved
}

fn instance(node: &Node, agent_key: &str) -> ModelInstance {
    ModelInstance {
        node_id: node.id,
        agent_key: agent_key.to_string(),
    }
}

fn status(
    node: &Node,
    agent_key: &str,
    report: ScenarioStatusReport,
    secs: i64,
) -> EngineScenarioStatus {
    EngineScenarioStatus {
        instance: instance(node, agent_key),
        report,
        received_at: at(secs),
    }
}

/// Every stored row, without the filters of the read by customer.
fn rows(store: &Store) -> Vec<Row> {
    let f = Families::open(store);
    f.db.iterator_cf(f.status, IteratorMode::Start)
        .map(|entry| decode(&entry.unwrap().1).unwrap())
        .collect()
}

fn customers_of_rows(store: &Store) -> Vec<u32> {
    rows(store).iter().map(|row| row.customer_id).collect()
}

/// The stored value of a row, written out by hand, so that a field that is
/// removed, added, moved or retyped shows here.
#[test]
fn a_row_has_its_pinned_bytes() {
    let row = Row {
        customer_id: 7,
        received_at: Timestamp::from_nanosecond(5).unwrap(),
        report: report(3, &[1]),
    };
    let expected = [
        // The customer, the time, the list revision and one scenario
        &[7, 10, 3, 1][..],
        &[16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        // Its revision, in trial, with an unknown field
        &[4, 0, 1, 0, 7],
        b"field 1",
        // One day
        &[1, 10],
        b"2026-03-14",
        &[5, 6, 7, 8, 9],
        // One sample: the source, the destination, the time and the count
        &[1, 1, 0, 192, 0, 2, 1],
        &[1, 1],
        &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        // 10^10 nanoseconds, zigzag encoded
        &[253],
        &20_000_000_000_u64.to_le_bytes(),
        &[11, 1],
    ]
    .concat();
    assert_eq!(serialize(&row).unwrap(), expected);
    assert_eq!(decode(&expected).unwrap(), row);
}

#[test]
fn a_report_reads_back_whole_and_replaces_the_one_before() {
    let t = setup_store();
    let store = &t.store;
    let node = insert_node(store, "node", Some(7));
    let hog = instance(&node, HOG);
    assert_eq!(store.scenario_statuses(7).unwrap(), Vec::new());

    put_list(store, 7, 1, &[1, 2, 3]);
    let first = report(1, &[3, 1]);
    store
        .set_scenario_status_report(&hog, &first, at(1))
        .unwrap();
    assert_eq!(
        store.scenario_statuses(7).unwrap(),
        [status(&node, HOG, first, 1)]
    );

    let second = report(2, &[2]);
    store
        .set_scenario_status_report(&hog, &second, at(2))
        .unwrap();
    let of_hog = status(&node, HOG, second, 2);
    assert_eq!(
        store.scenario_statuses(7).unwrap(),
        std::slice::from_ref(&of_hog)
    );
    assert_eq!(rows(store).len(), 1);

    // Another engine of the customer, on the same node and on another one.
    let node_2 = insert_node(store, "node-2", Some(7));
    let third = report(2, &[1, 2, 3]);
    for (n, key) in [(&node_2, HOG), (&node, OTHER_HOG)] {
        store
            .set_scenario_status_report(&instance(n, key), &third, at(3))
            .unwrap();
    }
    assert_eq!(
        store.scenario_statuses(7).unwrap(),
        [
            of_hog,
            status(&node, OTHER_HOG, third.clone(), 3),
            status(&node_2, HOG, third, 3),
        ]
    );
    assert_eq!(store.scenario_statuses(8).unwrap(), Vec::new());
}

/// The list is unchanged by the report that is checked against it.
#[test]
fn scenarios_that_are_not_listed_are_neither_stored_nor_read() {
    let t = setup_store();
    let store = &t.store;
    let node = insert_node(store, "node", Some(7));
    let hog = instance(&node, HOG);
    let send = |secs| {
        store
            .set_scenario_status_report(&hog, &report(9, &[1, 2, 3]), at(secs))
            .unwrap();
    };

    // Without a list, the rest of the report is stored.
    send(1);
    assert_eq!(rows(store)[0].report, report(9, &[]));
    assert_eq!(
        store.scenario_statuses(7).unwrap(),
        [status(&node, HOG, report(9, &[]), 1)]
    );

    put_list(store, 7, 1, &[3, 1, 4]);
    let list = store.detection_scenarios_map().get(7).unwrap();
    send(2);
    assert_eq!(store.detection_scenarios_map().get(7).unwrap(), list);
    assert_eq!(rows(store)[0].report, report(9, &[1, 3]));

    // A scenario that leaves the list later is left out by the read.
    put_list(store, 7, 2, &[1, 2]);
    assert_eq!(rows(store)[0].report, report(9, &[1, 3]));
    assert_eq!(
        store.scenario_statuses(7).unwrap(),
        [status(&node, HOG, report(9, &[1]), 2)]
    );
    store.detection_scenarios_map().remove(7).unwrap();
    assert_eq!(
        store.scenario_statuses(7).unwrap(),
        [status(&node, HOG, report(9, &[]), 2)]
    );
}

#[test]
fn a_report_of_a_node_without_an_applied_profile_is_not_stored() {
    let t = setup_store();
    let store = &t.store;
    let node = insert_node(store, "node", None);
    put_list(store, 7, 1, &[1]);
    store
        .set_scenario_status_report(&instance(&node, HOG), &report(1, &[1]), at(1))
        .unwrap();
    assert_eq!(rows(store), Vec::new());
    assert_eq!(store.scenario_statuses(7).unwrap(), Vec::new());
}

#[test]
fn a_report_of_another_or_a_missing_agent_is_refused() {
    let t = setup_store();
    let store = &t.store;
    let node = insert_node(store, "node", Some(7));
    // The agent decides before the profile does.
    let unapplied = insert_node(store, "unapplied", None);
    put_list(store, 7, 1, &[1]);
    let missing_node = ModelInstance {
        node_id: 99,
        agent_key: HOG.to_string(),
    };
    for refused in [
        instance(&node, ENGINE),
        instance(&node, "piglet"),
        instance(&node, "missing"),
        instance(&unapplied, ENGINE),
        missing_node,
    ] {
        let error = store
            .set_scenario_status_report(&refused, &report(1, &[1]), at(1))
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<EngineDocumentError>(),
            Some(&EngineDocumentError::NotSemiSupervisedAgent {
                node_id: refused.node_id,
                agent_key: refused.agent_key.clone(),
            })
        );
    }
    assert_eq!(rows(store), Vec::new());
}

#[test]
fn removing_the_agent_or_its_node_removes_its_status() {
    let t = setup_store();
    let store = &t.store;
    let node = insert_node(store, "node", Some(7));
    let kept = insert_node(store, "kept", Some(7));
    put_list(store, 7, 1, &[1]);
    for (n, key) in [
        (&node, HOG),
        (&node, OTHER_HOG),
        (&kept, HOG),
        (&kept, OTHER_HOG),
    ] {
        store
            .set_scenario_status_report(&instance(n, key), &report(1, &[1]), at(1))
            .unwrap();
    }
    let instances = || -> Vec<_> {
        assert_eq!(rows(store).len(), store.scenario_statuses(7).unwrap().len());
        let statuses = store.scenario_statuses(7).unwrap();
        statuses.into_iter().map(|s| s.instance).collect()
    };
    let of_kept = [instance(&kept, HOG), instance(&kept, OTHER_HOG)];

    let mut removed = node.clone();
    removed.agents.retain(|a| a.key != HOG);
    store
        .node_map()
        .update(node.id, &node.clone().into(), &removed.into())
        .unwrap();
    assert_eq!(
        instances(),
        [&[instance(&node, OTHER_HOG)][..], &of_kept].concat()
    );

    store.node_map().remove(node.id).unwrap();
    assert_eq!(instances(), of_kept);
}

#[test]
fn after_a_move_neither_customer_reads_the_other_ones_report() {
    let t = setup_store();
    let store = &t.store;
    let node = insert_node(store, "node", Some(7));
    let hog = instance(&node, HOG);
    put_list(store, 7, 5, &[1, 2]);
    // One ID is in both lists, which does not make a report the other's.
    put_list(store, 8, 1, &[2, 3]);
    store
        .set_scenario_status_report(&hog, &report(5, &[1, 2]), at(1))
        .unwrap();
    assert_eq!(store.scenario_statuses(7).unwrap().len(), 1);

    let node = move_node(store, &node, 8);
    assert_eq!(customers_of_rows(store), [7]);
    assert_eq!(store.scenario_statuses(7).unwrap(), Vec::new());
    assert_eq!(store.scenario_statuses(8).unwrap(), Vec::new());

    // A report the engine made for customer 7 and sent after the move.
    store
        .set_scenario_status_report(&hog, &report(5, &[1]), at(2))
        .unwrap();
    assert_eq!(customers_of_rows(store), [8]);
    assert_eq!(rows(store)[0].report, report(5, &[]));
    assert_eq!(store.scenario_statuses(7).unwrap(), Vec::new());
    assert_eq!(
        store.scenario_statuses(8).unwrap(),
        [status(&node, HOG, report(5, &[]), 2)]
    );

    // The next report is of the new customer's list.
    store
        .set_scenario_status_report(&hog, &report(1, &[2, 3]), at(3))
        .unwrap();
    assert_eq!(store.scenario_statuses(7).unwrap(), Vec::new());
    assert_eq!(
        store.scenario_statuses(8).unwrap(),
        [status(&node, HOG, report(1, &[2, 3]), 3)]
    );
}

#[test]
fn a_report_racing_the_move_of_its_node_is_stored_for_one_customer() {
    let t = setup_store();
    let store = &t.store;
    let node = insert_node(store, "node", Some(7));
    let hog = instance(&node, HOG);
    put_list(store, 7, 1, &[1]);
    put_list(store, 8, 1, &[2]);

    // The node moves after the report read its customer.
    let before_move = node.clone();
    AFTER_CUSTOMER_READ.set(Some(Box::new(move |store| {
        move_node(store, &before_move, 8);
    })));
    store
        .set_scenario_status_report(&hog, &report(1, &[1, 2]), at(1))
        .unwrap();
    assert_eq!(customers_of_rows(store), [8]);
    assert_eq!(rows(store)[0].report, report(1, &[2]));
}

/// A list that changes while a report is checked against it does not leave a
/// scenario behind that is no longer listed.
#[test]
fn a_report_racing_a_change_of_the_list_is_checked_against_the_new_one() {
    let t = setup_store();
    let store = &t.store;
    let node = insert_node(store, "node", Some(7));
    put_list(store, 7, 1, &[1, 2]);
    AFTER_CUSTOMER_READ.set(Some(Box::new(|store| put_list(store, 7, 2, &[2]))));
    store
        .set_scenario_status_report(&instance(&node, HOG), &report(1, &[1, 2]), at(1))
        .unwrap();
    assert_eq!(rows(store)[0].report, report(1, &[2]));
    let list = store.detection_scenarios_map().get(7).unwrap().unwrap();
    assert_eq!(list.revision, 2);
}

#[test]
fn removing_the_scenarios_of_a_customer_leaves_the_others() {
    let t = setup_store();
    let store = &t.store;
    let lists = store.detection_scenarios_map();
    let node = insert_node(store, "node", Some(7));
    let other = insert_node(store, "other", Some(8));
    let send = |n: &Node, ids: &[u128]| {
        store
            .set_scenario_status_report(&instance(n, HOG), &report(1, ids), at(1))
            .unwrap();
    };
    put_list(store, 8, 1, &[2]);
    send(&other, &[2]);
    let list_of_8 = lists.get(8).unwrap();
    let statuses_of_8 = store.scenario_statuses(8).unwrap();

    // Neither, a list only, statuses only, both, and each twice in a row.
    let remove = |expected| {
        assert_eq!(store.remove_customer_scenarios(7).unwrap(), expected);
        assert_eq!(lists.get(7).unwrap(), None);
        assert!(!customers_of_rows(store).contains(&7));
        assert_eq!(store.remove_customer_scenarios(7).unwrap(), (false, 0));
        assert_eq!(lists.get(8).unwrap(), list_of_8);
        assert_eq!(store.scenario_statuses(8).unwrap(), statuses_of_8);
    };
    remove((false, 0));
    put_list(store, 7, 1, &[1]);
    remove((true, 0));
    send(&node, &[1]);
    remove((false, 1));
    put_list(store, 7, 1, &[1]);
    send(&node, &[1]);
    store
        .set_scenario_status_report(&instance(&node, OTHER_HOG), &report(1, &[1]), at(1))
        .unwrap();
    remove((true, 2));
}

/// The data of a customer is removed also after an engine left it, whether or
/// not the engine sent a report with its scenarios since.
#[test]
fn removing_the_scenarios_of_a_customer_reaches_an_engine_that_moved_away() {
    for sent_after_the_move in [false, true] {
        let t = setup_store();
        let store = &t.store;
        let node = insert_node(store, "node", Some(7));
        let hog = instance(&node, HOG);
        put_list(store, 7, 1, &[1]);
        put_list(store, 8, 1, &[2]);
        store
            .set_scenario_status_report(&hog, &report(1, &[1]), at(1))
            .unwrap();
        let node = move_node(store, &node, 8);
        if sent_after_the_move {
            store
                .set_scenario_status_report(&hog, &report(1, &[1]), at(2))
                .unwrap();
        }

        let removed = store.remove_customer_scenarios(7).unwrap();
        assert_eq!(removed, (true, usize::from(!sent_after_the_move)));
        assert_eq!(store.detection_scenarios_map().get(7).unwrap(), None);
        assert!(store.detection_scenarios_map().get(8).unwrap().is_some());
        let left = store.scenario_statuses(8).unwrap();
        if sent_after_the_move {
            assert_eq!(left, [status(&node, HOG, report(1, &[]), 2)]);
        } else {
            assert_eq!(left, Vec::new());
            assert_eq!(rows(store), Vec::new());
        }
    }
}

/// The first report of an engine, stored between the scan of the removal and
/// its commit, is removed too.
#[test]
fn a_removal_racing_the_first_report_of_an_engine_leaves_nothing() {
    let t = setup_store();
    let store = &t.store;
    let node = insert_node(store, "node", Some(7));
    put_list(store, 7, 1, &[1]);
    let hog = instance(&node, HOG);
    BEFORE_REMOVAL_COMMIT.set(Some(Box::new(move |store| {
        store
            .set_scenario_status_report(&hog, &report(1, &[1]), at(1))
            .unwrap();
        assert_eq!(rows(store).len(), 1);
    })));
    assert_eq!(store.remove_customer_scenarios(7).unwrap(), (true, 1));
    assert_eq!(rows(store), Vec::new());
    assert_eq!(store.detection_scenarios_map().get(7).unwrap(), None);
}

/// A report that is being stored while its customer's data is removed keeps
/// no scenario of it.
#[test]
fn a_report_racing_the_removal_brings_no_scenario_back() {
    let t = setup_store();
    let store = &t.store;
    let node = insert_node(store, "node", Some(7));
    put_list(store, 7, 1, &[1]);
    AFTER_CUSTOMER_READ.set(Some(Box::new(|store| {
        assert_eq!(store.remove_customer_scenarios(7).unwrap(), (true, 0));
    })));
    store
        .set_scenario_status_report(&instance(&node, HOG), &report(1, &[1]), at(1))
        .unwrap();
    assert_eq!(rows(store)[0].report, report(1, &[]));
    assert_eq!(store.detection_scenarios_map().get(7).unwrap(), None);
}

/// A node update that is about to commit does not let a report through for
/// the customer the node leaves.
#[test]
fn a_move_racing_a_report_hides_it_from_both_customers() {
    let t = setup_store();
    let store = &t.store;
    let node = insert_node(store, "node", Some(7));
    let hog = instance(&node, HOG);
    put_list(store, 7, 1, &[1]);
    put_list(store, 8, 1, &[1]);
    let mut moved = node.clone();
    moved.profile.as_mut().unwrap().customer_id = 8;
    let sent = Cell::new(false);
    let mut nodes = store.node_map();
    nodes.set_before_commit_hook(Some(Box::new(|| {
        if !sent.replace(true) {
            store.set_scenario_status_report(&hog, &report(1, &[1]), at(1))?;
        }
        Ok(())
    })));
    nodes.update(node.id, &node.into(), &moved.into()).unwrap();
    assert!(sent.get());
    assert_eq!(customers_of_rows(store), [7]);
    for customer_id in [7, 8] {
        assert_eq!(store.scenario_statuses(customer_id).unwrap(), Vec::new());
    }
}
