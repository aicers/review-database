//! Tests of the periods the data deletion job of a customer keeps, and of the
//! writes of nodes while it is unfinished.

use std::{
    cell::RefCell,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use super::*;
use crate::{
    CustomerDataDeletionService, CustomerDataDeletionServiceResult, CustomerDataDeletionStatus,
    senta_endpoint::{HookPoint, Method},
};

type Period = (Option<i64>, Option<i64>);

const MOVES: [Move; 3] = [Move::Update, Move::EngineDocuments, Move::RemoveAndPut];

fn review(status: CustomerDataDeletionStatus) -> CustomerDataDeletionServiceResult {
    CustomerDataDeletionServiceResult {
        service: CustomerDataDeletionService::Review,
        host_fqdns: vec!["review.example".to_string()],
        status,
        requested_at: 1,
        completed_at: None,
        error: None,
    }
}

/// Returns the periods of each sensor of `job`, by name.
fn periods(job: &CustomerDataDeletionJob) -> Vec<(&str, Vec<Period>)> {
    job.sensor_periods
        .iter()
        .map(|of| {
            let periods = of.periods.iter().map(|period| (period.start, period.end));
            (of.sensor.as_str(), periods.collect())
        })
        .collect()
}

/// Asserts that a write of a node was refused because of the deletion of
/// `customer_id`.
#[track_caller]
fn assert_refused<T: std::fmt::Debug>(result: Result<T>, customer_id: u32, hostname: &str) {
    let error = result.unwrap_err();
    assert_eq!(
        error.downcast_ref(),
        Some(&CustomerDeletionInProgress {
            customer_id,
            sensor: sensor(hostname),
        }),
        "{error:#}"
    );
}

impl Fixture {
    /// Creates the job of a customer, unfinished, and returns it.
    fn job(&self, customer_id: u32) -> CustomerDataDeletionJob {
        let mut given = CustomerDataDeletionJob::new(
            customer_id,
            vec![review(CustomerDataDeletionStatus::InProgress)],
        );
        // What the caller gives is ignored.
        given.sensor_periods = vec![CustomerSensorPeriods {
            sensor: "given".to_string(),
            periods: Vec::new(),
        }];
        let created = self
            .store
            .create_customer_data_deletion_job(&given)
            .unwrap();
        assert_eq!(self.stored_job(customer_id), created);
        created
    }

    fn stored_job(&self, customer_id: u32) -> CustomerDataDeletionJob {
        let jobs = self.store.customer_data_deletion_map();
        jobs.get(customer_id).unwrap().unwrap()
    }

    fn finish_job(&self, customer_id: u32) {
        self.store
            .customer_data_deletion_map()
            .update_service(customer_id, &review(CustomerDataDeletionStatus::Succeeded))
            .unwrap();
    }

    fn try_put(&self, time: i64, node: &Node) -> Result<u32> {
        self.nodes(time).put(node)
    }

    fn try_edit(&self, time: i64, id: u32, edit: impl FnOnce(&mut Node)) -> Result<()> {
        let (old, new) = self.edited(id, edit);
        self.nodes(time).update(id, &old, &new).map(|_| ())
    }

    /// Runs `write` once at `point` of the next creation of a job.
    fn during_creation(&self, point: HookPoint, write: impl Fn(&Store) + Send + Sync + 'static) {
        let done = AtomicBool::new(false);
        self.store
            .set_senta_endpoint_hook(Some(Arc::new(move |store, at| {
                if at == point && !done.swap(true, Ordering::SeqCst) {
                    write(store);
                }
                Ok(())
            })));
    }
}

#[test]
fn a_refused_name_reuse_does_not_limit_a_marked_nodes_return() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.mark("h", Some(200));
    f.rename(300, id, "");
    f.job(B);
    let mut other = node(B, "h");
    other.name = "temporary".into();
    assert_refused(f.try_put(350, &other), B, "h");
    let f = f.reopen();
    assert_eq!(f.owners("h", 200..600), [(200, 600, None)]);
    f.rename(400, id, "h");
    f.move_to(500, id, C);
    let f = f.reopen();
    assert_eq!(f.parts(C, "h"), [(200, i64::MAX)]);
    assert_eq!(f.parts(B, "h"), []);
}

#[test]
fn a_job_holds_exactly_the_periods_of_its_customer() {
    for how in MOVES {
        let f = Fixture::new();
        let first = f.put(100, &node(A, "first"));
        let later = f.put(100, &node(B, "later"));
        let twice = f.put(100, &node(A, "twice"));
        f.put(100, &node(B, "never"));
        f.move_by(how, 200, first, B);
        f.move_by(how, 300, later, A);
        let twice = f.move_by(how, 200, twice, B);
        f.move_by(how, 300, twice, A);

        assert_eq!(
            periods(&f.job(A)),
            [
                ("piglet.first", vec![(None, Some(200))]),
                ("piglet.later", vec![(Some(300), None)]),
                ("piglet.twice", vec![(None, Some(200)), (Some(300), None)]),
            ],
            "{how:?}"
        );
        // The time before the registration is only in the job of the first one.
        assert_eq!(
            periods(&f.job(B)),
            [
                ("piglet.first", vec![(Some(200), None)]),
                ("piglet.later", vec![(None, Some(300))]),
                ("piglet.never", vec![(None, None)]),
                ("piglet.twice", vec![(Some(200), Some(300))]),
            ],
            "{how:?}"
        );
        // A customer without a sensor.
        assert_eq!(periods(&f.job(C)), []);
    }
}

#[test]
fn a_job_holds_sensors_without_a_node_or_a_history() {
    let f = Fixture::new();
    let gone = f.put(100, &node(A, "gone"));
    f.remove(200, gone);
    f.put_before_the_table(&node(A, "old"));
    let old_gone = f.put_before_the_table(&node(A, "old gone"));
    f.remove(200, old_gone);
    // Of a name that two customers give without a history it is not clear whose
    // it is.
    f.put_before_the_table(&node(A, "shared"));
    f.put_sharing(B, "b", "shared");
    // The time before the registration is not that of the second customer, also
    // if the first one was forgotten.
    let closed = f.put(100, &node(C, "closed"));
    f.move_to(200, closed, A);
    f.table().forget_customer(C).unwrap();

    let always = vec![(None, None)];
    assert_eq!(
        periods(&f.job(A)),
        [
            ("piglet.closed", vec![(Some(200), None)]),
            ("piglet.gone", always.clone()),
            ("piglet.old", always.clone()),
            ("piglet.old gone", always),
        ]
    );
    assert_eq!(periods(&f.job(B)), []);
    assert_eq!(periods(&f.job(C)), []);
}

#[test]
fn touching_periods_are_joined_and_nothing_is_cut_off() {
    let f = Fixture::new();
    let table = f.table();
    let put = |hostname: &str, entries: &[(i64, u32)]| {
        let history: Vec<Entry> = entries
            .iter()
            .map(|&(time, customer)| Entry {
                time,
                customer_id: Some(customer),
            })
            .collect();
        let row = crate::tables::serialize(&history).unwrap();
        table.map.put(sensor(hostname).as_bytes(), &row).unwrap();
    };
    put("h", &[(100, A), (200, A), (300, B), (400, A), (500, A)]);
    let long = "l".repeat(60_000);
    put(&long, &[(100, A)]);
    let often: Vec<_> = (0..1_000)
        .flat_map(|i| [(2 * i, A), (2 * i + 1, B)])
        .collect();
    put("often", &often);
    for i in 0..3_000 {
        put(&format!("n{i:04}"), &[(100, A)]);
    }

    let job = f.job(A);
    let all = periods(&job);
    let of = |hostname: &str| {
        let name = sensor(hostname);
        let found = all.iter().find(|(sensor, _)| *sensor == name);
        found.unwrap().1.clone()
    };
    assert_eq!(of("h"), [(None, Some(300)), (Some(400), None)]);
    assert_eq!(of(&long), [(None, None)]);
    assert_eq!(of("often").len(), 1_000);
    assert_eq!(all.len(), 3_003);
    assert!(all.is_sorted_by(|a, b| a.0 < b.0));
}

#[test]
fn a_job_keeps_its_periods_after_its_customer_left_the_history() {
    for how in MOVES {
        check_that_a_job_keeps_its_periods(how);
    }
}

fn check_that_a_job_keeps_its_periods(how: Move) {
    let f = Fixture::new();
    let moved = f.put(100, &node(A, "moved"));
    f.move_by(how, 200, moved, B);
    let kept = f.put(100, &node(A, "kept"));
    let job = f.job(A);
    assert_eq!(
        periods(&job),
        [
            ("piglet.kept", vec![(None, None)]),
            ("piglet.moved", vec![(None, Some(200))]),
        ],
        "{how:?}"
    );

    // What the deletion writes is not refused.
    f.remove(300, kept);
    f.table().forget_customer(A).unwrap();
    assert_eq!(f.sensors(A), []);
    assert_eq!(f.stored_job(A), job);

    // A retry reads the same ones, and writes them back.
    let jobs = f.store.customer_data_deletion_map();
    jobs.update_service(A, &review(CustomerDataDeletionStatus::Failed))
        .unwrap();
    let failed = f.stored_job(A);
    assert_eq!(failed.sensor_periods, job.sensor_periods);
    let mut again = failed.clone();
    again.service_results = vec![review(CustomerDataDeletionStatus::InProgress)];
    jobs.update(&failed, &again).unwrap();
    f.table().forget_customer(A).unwrap();
    assert_eq!(f.stored_job(A), again);
    assert_eq!(again.sensor_periods, job.sensor_periods);
}

#[test]
fn moves_from_and_to_a_customer_are_refused_until_its_deletion_is_finished() {
    let f = Fixture::new();
    let of_a = f.put(100, &node(A, "a"));
    let of_b = f.put(100, &node(B, "b"));
    let old_of_a = f.put_before_the_table(&node(A, "old a"));
    let old_of_b = f.put_before_the_table(&node(B, "old b"));
    let job = f.job(A);
    let writes = [
        (of_a, B, "a"),
        (of_b, A, "b"),
        (old_of_a, B, "old a"),
        (old_of_b, A, "old b"),
    ];
    let state = || {
        let names = ["a", "b", "old a", "old b", "new"];
        let nodes = writes.map(|(id, ..)| f.stored(id));
        (names.map(|name| f.history(name)), nodes)
    };
    let before = state();
    for (id, customer_id, hostname) in writes {
        let (old, new) = f.edited(id, |node| profile(node).customer_id = customer_id);
        assert_refused(f.nodes(200).update(id, &old, &new), A, hostname);
        let result = f
            .nodes(200)
            .update_with_engine_documents(id, &old, &new, &[]);
        assert_refused(result, A, hostname);
    }
    assert_refused(f.try_put(200, &node(A, "new")), A, "new");
    assert_eq!(state(), before);
    assert_eq!(f.stored_job(A), job);

    // The removal of a node is accepted, but not the second half of a move, nor
    // that A gets back a name it still has by the history.
    f.remove(200, of_a);
    f.remove(200, old_of_a);
    for hostname in ["a", "old a"] {
        for customer_id in [A, B] {
            let result = f.try_put(200, &node(customer_id, hostname));
            assert_refused(result, A, hostname);
        }
    }

    f.finish_job(A);
    f.put(300, &node(B, "a"));
    f.put(300, &node(B, "old a"));
    f.put(300, &node(A, "new"));
    f.move_to(300, of_b, A);
    f.move_to(300, old_of_b, A);
    assert_eq!(f.history("a"), [(100, Some(A)), (300, Some(B))]);
    assert_eq!(f.history("b"), [(100, Some(B)), (300, Some(A))]);
    assert_eq!(f.history("old b"), [(i64::MIN, Some(B)), (300, Some(A))]);
    assert_eq!(f.stored_job(A).sensor_periods, job.sensor_periods);
}

#[test]
fn other_writes_are_accepted_during_a_deletion() {
    for how in MOVES {
        let f = Fixture::new();
        let of_a = f.put(100, &node(A, "a"));
        let old_of_a = f.put_before_the_table(&node(A, "old a"));
        let id = f.put(100, &node(A, "h"));
        f.move_to(200, id, B);
        let job = f.job(A);
        assert_eq!(
            periods(&job).get(1),
            Some(&("piglet.h", vec![(None, Some(200))]))
        );

        // A sensor of another customer, which A had before, moves on.
        let id = f.move_by(how, 300, id, C);
        f.move_by(how, 400, id, B);
        f.put(400, &node(B, "new"));
        assert_eq!(f.parts(A, "h"), [(100, 200)]);

        // Changes that give A no sensor and take none from it.
        for id in [of_a, old_of_a] {
            f.edit(400, id, |node| profile(node).description = "x".into());
            f.edit(400, id, |node| node.agents.clear());
        }
        assert_refused(f.try_edit(400, of_a, add_sensor), A, "a");
        f.edit(400, old_of_a, |node| node.profile = None);
        f.put(400, &node_without_sensor(A, "bare"));

        assert_eq!(f.stored_job(A), job);
        f.finish_job(A);
        f.edit(500, of_a, add_sensor);
    }
}

#[test]
fn a_hostname_that_changes_the_periods_of_a_customer_is_refused() {
    let rename = |f: &Fixture, id| f.try_edit(200, id, |node| profile(node).hostname = "g".into());
    let rename_for_b =
        |f: &Fixture, id| f.try_edit(200, id, |node| node.profile = Some(profile_of(B, "g")));

    // The name of A's sensor changes, alone and with the customer.
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.job(A);
    assert_refused(rename(&f, id), A, "g");
    assert!(
        rename_for_b(&f, id)
            .unwrap_err()
            .is::<CustomerDeletionInProgress>()
    );
    assert_eq!(f.history("h"), [(100, Some(A))]);
    assert_eq!(f.history("g"), []);
    drop(f);

    // The new name of B's sensor would take over the time A had the old one.
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.move_to(200, id, B);
    f.job(A);
    assert_refused(rename(&f, id), A, "g");
    f.finish_job(A);
    rename(&f, id).unwrap();
    drop(f);

    // The new name of B's sensor is one A still has by the history.
    let f = Fixture::new();
    let gone = f.put(100, &node(A, "g"));
    f.remove(150, gone);
    let id = f.put(200, &node(B, "h"));
    f.job(A);
    assert_refused(rename(&f, id), A, "g");
    drop(f);

    // A write without a sensor agent closes the name A had, and the new name is
    // one of B already.
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.edit(150, id, |node| node.agents.clear());
    let gone = f.put(100, &node(B, "g"));
    f.remove(150, gone);
    f.job(A);
    assert_refused(rename_for_b(&f, id), A, "h");
}

/// A sensor whose name has a history or not, of `from`, and the ID of its node.
fn sensor_of(from: u32, with_history: bool) -> (Fixture, u32) {
    let f = Fixture::new();
    let id = f.put(100, &node(from, "h"));
    if !with_history {
        f.lose_history(&node(from, "h"));
    }
    (f, id)
}

#[test]
fn a_job_created_during_a_move_refuses_it() {
    for (from, to) in [(A, B), (B, A)] {
        let expected = if from == A {
            vec![("piglet.h", vec![(None, None)])]
        } else {
            Vec::new()
        };
        for (with_history, how) in [true, false]
            .into_iter()
            .flat_map(|with_history| MOVES.map(|how| (with_history, how)))
        {
            let (f, id) = sensor_of(from, with_history);
            let edited = f.edited(id, |node| profile(node).customer_id = to);
            if matches!(how, Move::RemoveAndPut) {
                f.remove(150, id);
            }
            let before = f.history("h");
            let jobs = RefCell::new(Vec::new());
            let mut nodes = f.nodes(200);
            nodes.set_before_commit_hook(Some(Box::new(|| {
                jobs.borrow_mut().push(f.job(A));
                Ok(())
            })));
            let (old, new) = &edited;
            let result = match how {
                Move::Update => nodes.update(id, old, new).map(|_| ()),
                Move::EngineDocuments => nodes
                    .update_with_engine_documents(id, old, new, &[])
                    .map(|_| ()),
                Move::RemoveAndPut => nodes.put(&node(to, "h")).map(|_| ()),
            };
            let case = format!("{how:?} from {from} with a history: {with_history}");
            assert_refused(result, A, "h");
            assert_eq!(f.history("h"), before, "{case}");
            let jobs = jobs.borrow();
            assert_eq!(jobs.len(), 1, "{case}");
            assert_eq!(periods(&jobs[0]), expected, "{case}");
            assert_eq!(f.stored_job(A), jobs[0], "{case}");
        }
    }
}

#[test]
fn a_write_of_a_node_during_the_creation_of_a_job_is_in_the_job() {
    let always = vec![(None, None)];
    for point in [
        HookPoint::DeletionJobBeforeScan,
        HookPoint::BeforeCommit(Method::CreateDeletionJob),
    ] {
        for (from, to, expected) in [(A, B, (None, Some(200))), (B, A, (Some(200), None))] {
            for (with_history, removes) in
                [(true, true), (true, false), (false, true), (false, false)]
            {
                let (f, id) = sensor_of(from, with_history);
                let (old, new) = f.edited(id, |node| profile(node).customer_id = to);
                f.during_creation(point, move |store| {
                    let mut nodes = store.node_map();
                    nodes.set_clock(200);
                    if removes {
                        nodes.remove(id).unwrap();
                        nodes.put(&node(to, "h")).unwrap();
                    } else {
                        nodes.update(id, &old, &new).unwrap();
                    }
                });
                assert_eq!(
                    periods(&f.job(A)),
                    [("piglet.h", vec![expected])],
                    "{point:?} from {from}, {with_history} {removes}"
                );
            }
        }

        // A name that had neither a row nor a node.
        let f = Fixture::new();
        f.during_creation(point, |store| {
            store.node_map().put(&node(A, "new")).unwrap();
        });
        assert_eq!(periods(&f.job(A)), [("piglet.new", always.clone())]);
        drop(f);

        // The removal of a node without a history leaves the sensor in the job.
        let (f, id) = sensor_of(A, false);
        f.during_creation(point, move |store| {
            store.node_map().remove(id).unwrap();
        });
        assert_eq!(periods(&f.job(A)), [("piglet.h", always.clone())]);
    }
}

#[test]
fn a_write_of_a_node_stores_no_job_and_changes_none() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    f.move_to(200, id, B);
    let jobs = f.store.customer_data_deletion_map();
    assert_eq!(jobs.iter(rocksdb::Direction::Forward, None).count(), 0);
    f.job(A);
    f.finish_job(A);
    let finished = f.stored_job(A);
    f.move_to(300, id, A);
    assert_eq!(f.stored_job(A), finished);
}

#[test]
fn a_forgotten_sensor_is_not_given_away_until_the_deletion_is_finished() {
    for how in MOVES {
        let f = Fixture::new();
        let id = f.put(100, &node(A, "h"));
        let gone = f.put_before_the_table(&node(A, "gone"));
        f.remove(150, gone);
        let past = f.put(100, &node(A, "past"));
        f.move_to(150, past, C);
        let job = f.job(A);
        f.table().forget_customer(A).unwrap();

        // The history does not name A any more, but the job still says that A
        // has the sensor, and a retry of the deletion goes by that.
        let (old, new) = f.edited(id, |node| profile(node).customer_id = B);
        let result = match how {
            Move::Update => f.nodes(200).update(id, &old, &new).map(|_| ()),
            Move::EngineDocuments => f
                .nodes(200)
                .update_with_engine_documents(id, &old, &new, &[])
                .map(|_| ()),
            Move::RemoveAndPut => {
                f.remove(200, id);
                f.try_put(200, &node(B, "h")).map(|_| ())
            }
        };
        assert_refused(result, A, "h");
        assert_refused(f.try_put(200, &node(B, "gone")), A, "gone");
        // A sensor A had only before goes on.
        f.move_by(how, 200, past, B);
        assert_eq!(f.stored_job(A), job);

        f.finish_job(A);
        f.put(300, &node(B, "gone"));
        if matches!(how, Move::RemoveAndPut) {
            f.put(300, &node(B, "h"));
        } else {
            f.move_to(300, id, B);
        }
        assert_eq!(f.history("h"), [(100, None), (300, Some(B))]);
    }
}

#[test]
fn marking_does_not_change_deletion_job_but_new_owner_is_checked() {
    let f = Fixture::new();
    let id = f.put(100, &node(A, "h"));
    let job = f.job(A);
    f.mark("h", Some(200));
    assert_eq!(f.stored_job(A), job);
    f.job(B);
    assert_refused(f.try_edit(300, id, |n| profile(n).customer_id = B), B, "h");
    assert_eq!(f.store.marked_sensors().unwrap().len(), 1);
    f.finish_job(B);
    f.move_to(400, id, B);
    assert_eq!(f.parts(B, "h"), [(200, i64::MAX)]);
    assert_eq!(f.stored_job(A), job);
}
