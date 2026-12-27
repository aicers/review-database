//! Tests of the deletion by age and for a customer.

use super::*;
use crate::{
    Agent, AgentKind, AgentStatus, CustomerSensorPart, CustomerSensorPeriods, Lifecycle, Node,
    NodeProfile, SensorOwnerPart,
};

/// Makes every step of a run by age, with small steps, and returns their number.
fn age(table: &MetricsTable<'_>, minutes_before: i64, hours_before: i64) -> usize {
    let mut run = MetricRetentionRun::new(minutes_before, hours_before).with_limits(7, 3);
    let mut steps = 1;
    while !table.retention_step(&mut run).unwrap() {
        steps += 1;
    }
    // A further call does nothing.
    assert!(table.retention_step(&mut run).unwrap());
    steps
}

fn delete_customer(table: &MetricsTable<'_>, customer: u32, sensors: &[CustomerSensorPeriods]) {
    let mut run = MetricCustomerDeletionRun::new(customer, sensors)
        .unwrap()
        .with_limits(7, 3);
    while !table.customer_deletion_step(&mut run).unwrap() {}
    assert!(table.customer_deletion_step(&mut run).unwrap());
}

fn periods(host: &str, periods: &[(Option<i64>, Option<i64>)]) -> CustomerSensorPeriods {
    CustomerSensorPeriods {
        sensor: format!("piglet.{host}"),
        periods: periods
            .iter()
            .map(|&(start, end)| CustomerSensorPart { start, end })
            .collect(),
    }
}

#[test]
fn deleting_by_age_removes_each_kind_before_its_own_time() {
    let f = Fixture::new();
    let table = f.table();
    let sources = [sensor("h", "a"), host("h"), data_store("h", "a"), host("i")];
    for source in &sources {
        for hour in 0..4 {
            put_minute(&table, source, BASE + hour * HOUR, Some(A));
            settle(&table, source, BASE + hour * HOUR, Some(A));
        }
        // Just before, at and after the time.
        for end in [-1, 1] {
            put_minute(&table, source, BASE + 2 * HOUR + end, Some(A));
        }
    }
    let limit = BASE + 2 * HOUR;
    assert!(age(&table, limit, BASE + HOUR) > 5);
    for source in &sources {
        assert_eq!(ends(&table, source), [limit, limit + 1, limit + HOUR]);
        assert_eq!(
            hour_ends(&table, source),
            [BASE + HOUR, limit, limit + HOUR]
        );
    }
    // The one-hour rows alone, and nothing is left of what tells repeats apart.
    age(&table, i64::MIN, i64::MAX);
    for source in &sources {
        assert_eq!(ends(&table, source).len(), 3);
        assert_eq!(hour_ends(&table, source), NO_TIMES);
    }
    age(&table, i64::MAX, i64::MIN);
    assert!(f.dump().iter().all(|(_, rows)| rows.is_empty()));
}

#[test]
fn deleting_by_age_marks_nothing_and_takes_the_mark_with_the_last_row() {
    let f = Fixture::new();
    let table = f.table();
    for source in [sensor("h", "a"), host("h")] {
        let hour = BASE + HOUR;
        for minute in 1..=10 {
            put_minute(&table, &source, BASE + minute * MINUTE, None);
        }
        // Settled, it is not marked by losing rows, and its row stays.
        settle(&table, &source, hour, None);
        age(&table, BASE + 4 * MINUTE, i64::MIN);
        assert_eq!(ends(&table, &source).len(), 7);
        assert_eq!(marks(&table), []);
        assert_eq!(hour_ends(&table, &source), [hour]);
        // Marked, it stays so as long as it has a row.
        put_minute(&table, &source, BASE + 11 * MINUTE, None);
        age(&table, BASE + 11 * MINUTE, i64::MIN);
        assert_eq!(marks(&table), [marked(&source, hour)]);
        assert_eq!(read(&table, &source, hour).minutes().len(), 1);
        let reading = read(&table, &source, hour);
        age(&table, BASE + 11 * MINUTE + 1, i64::MIN);
        assert_eq!(marks(&table), []);
        assert_eq!(
            table.settle_hour(&reading, None).unwrap(),
            MetricSettleOutcome::NotMarked
        );
        assert_eq!(hour_ends(&table, &source), [hour]);
    }
}

#[test]
fn a_run_by_age_keeps_to_its_limits_and_can_be_started_again() {
    let mut f = Fixture::new();
    let sources = [sensor("h", "a"), sensor("h", "b"), host("h")];
    for source in &sources {
        for minute in 0..20 {
            put_minute(&f.table(), source, BASE + minute * MINUTE, None);
        }
    }
    let limit = BASE + 15 * MINUTE;
    let left = |f: &Fixture| -> usize {
        let table = f.table();
        sources
            .iter()
            .map(|source| ends(&table, source).len())
            .sum()
    };
    let mut run = MetricRetentionRun::new(limit, limit).with_limits(100, 4);
    for step in 1..=5 {
        assert!(!f.table().retention_step(&mut run).unwrap());
        assert_eq!(left(&f), 60 - 4 * step);
        // Each step leaves the marks and what tells repeats in line.
        let table = f.table();
        let messages = table.db.iterator_cf(table.messages.cf, IteratorMode::Start);
        let sensors: usize = sources[..2].iter().map(|s| ends(&table, s).len()).sum();
        assert_eq!(messages.count(), sensors);
    }
    // A step visits no more rows than it may.
    let mut few = MetricRetentionRun::new(i64::MIN, i64::MIN).with_limits(1, 100);
    let mut steps = 0;
    while !f.table().retention_step(&mut few).unwrap() {
        steps += 1;
    }
    assert_eq!(steps, sources.len());

    // Rows are stored between the steps: a new one, and an old one behind the
    // place, which the next run finds.
    drop(run);
    f.reopen();
    let mut run = MetricRetentionRun::new(limit, limit).with_limits(100, 4);
    for _ in 0..4 {
        assert!(!f.table().retention_step(&mut run).unwrap());
    }
    put_minute(&f.table(), &sources[0], BASE + 30 * MINUTE, None);
    let behind = &host("a");
    put_minute(&f.table(), behind, BASE, None);
    while !f.table().retention_step(&mut run).unwrap() {}
    assert_eq!(left(&f), 16);
    assert_eq!(ends(&f.table(), behind), [BASE]);
    age(&f.table(), limit, limit);
    assert_eq!(ends(&f.table(), behind), NO_TIMES);
    assert_eq!(left(&f), 16);
}

/// More rows than one transaction and one step delete.
#[test]
fn a_run_with_its_own_limits_deletes_more_than_one_step() {
    let f = Fixture::new();
    let table = f.table();
    let source = data_store("h", "d");
    let rows: Vec<_> = (0..10_500)
        .map(|n| PolledMinute::DataStore {
            host: "h".to_string(),
            key: "d".to_string(),
            end: BASE + n * MINUTE,
            values: DataStoreMinute {
                customer_id: Some(A),
                answered: true,
            },
        })
        .collect();
    table.store_polled_minutes(&rows).unwrap();
    let mut run = MetricRetentionRun::new(BASE + 10_400 * MINUTE, 0);
    assert!(!table.retention_step(&mut run).unwrap());
    assert_eq!(ends(&table, &source).len(), 500);
    while !table.retention_step(&mut run).unwrap() {}
    assert_eq!(ends(&table, &source).len(), 100);
}

/// A restore puts rows back that the run is past.
#[test]
fn a_run_starts_anew_after_a_restore() {
    let mut f = Fixture::new();
    for name in ["a", "b", "c"] {
        put_minute(&f.table(), &host(name), BASE, Some(A));
    }
    f.store_mut().backup(true, 1).unwrap();
    let mut by_age = MetricRetentionRun::new(BASE + 1, 0).with_limits(100, 1);
    for _ in 0..2 {
        assert!(!f.table().retention_step(&mut by_age).unwrap());
    }
    f.store_mut().restore_from_latest_backup().unwrap();
    while !f.table().retention_step(&mut by_age).unwrap() {}
    assert_eq!(f.table().minute_sources(None).unwrap(), []);
}

/// Of two deletions that each see the last row of the other, the later one is
/// decided anew, so that no mark is left without a row.
#[test]
fn two_deletions_that_empty_an_hour_together_leave_no_mark() {
    for is_marked_before in [false, true] {
        let f = Fixture::new();
        let table = f.table();
        let source = host("h");
        put_minute(&table, &source, BASE - 1, None);
        put_minute(&table, &source, BASE, Some(A));
        if !is_marked_before {
            settle_without(&table, &source, BASE);
        }
        before_next_commit(|table| {
            let mut run = MetricRetentionRun::new(BASE, 0);
            while !table.retention_step(&mut run).unwrap() {}
        });
        delete_customer(&table, A, &[]);
        assert_hook_ran();
        assert_eq!(ends(&table, &source), NO_TIMES);
        assert_eq!(marks(&table), []);
    }
}

/// A row that arrives while the last ones of its hour are deleted.
#[test]
fn a_row_stored_just_before_the_commit_of_a_deletion_keeps_its_mark() {
    let f = Fixture::new();
    let table = f.table();
    let source = sensor("h", "a");
    put_minute(&table, &source, BASE - 1, None);
    before_next_commit(|table| put_minute(table, &sensor("h", "a"), BASE, None));
    age(&table, BASE, 0);
    assert_hook_ran();
    assert_eq!(ends(&table, &source), [BASE]);
    assert_eq!(marks(&table), [marked(&source, BASE)]);
    let last = table.last_stored_minute(&source).unwrap().unwrap();
    assert_eq!(last.end, BASE);
}

/// A sensor that moved from A to B in the middle of an hour, on a host with two
/// sensors.
#[test]
fn deleting_for_a_customer_keeps_the_time_of_the_next() {
    let f = Fixture::new();
    let table = f.table();
    let sources = [sensor("h", "a"), sensor("h", "b")];
    let moved = BASE + 30 * MINUTE;
    let hours = [BASE, BASE + HOUR, BASE + 2 * HOUR];
    for source in &sources {
        for minute in (-20..=80).step_by(10) {
            put_minute(&table, source, BASE + minute * MINUTE, None);
        }
        settle(&table, source, hours[0], None);
        // The hour of the move was settled with a row before it was known.
        settle(&table, source, hours[1], None);
        settle(&table, source, hours[2], None);
    }
    // Other hosts, of which one begins like it.
    let others = [sensor("h.x", "a"), sensor("g", "a"), host("h")];
    for other in &others {
        put_minute(&table, other, BASE + MINUTE, Some(B));
        settle(&table, other, hours[1], Some(B));
    }
    let of_a = [periods("h", &[(None, Some(moved))])];
    delete_customer(&table, A, &of_a);
    let kept: Vec<i64> = (30..=80)
        .step_by(10)
        .map(|minute| BASE + minute * MINUTE)
        .collect();
    let check = || {
        for source in &sources {
            // The minute that ends at the move is that of B.
            assert_eq!(ends(&table, source), kept);
            assert_eq!(hour_ends(&table, source), [hours[2]]);
        }
        for other in &others {
            assert_eq!(ends(&table, other), [BASE + MINUTE]);
            assert_eq!(hour_ends(&table, other), [hours[1]]);
        }
        let marks = marks(&table);
        assert_eq!(marks, sources.each_ref().map(|s| marked(s, hours[1])));
    };
    check();
    // A second run changes nothing, not even a revision.
    let before = f.dump();
    delete_customer(&table, A, &of_a);
    assert_eq!(f.dump(), before);
    // A message of A sent again is no repeat any more, that of B still is.
    assert_eq!(
        try_put(&table, &sources[0], moved, None),
        MetricStoreOutcome::Repeat
    );
    put_minute(&table, &sources[0], moved - 10 * MINUTE, None);
}

/// The one-hour rows outlast the one-minute rows they were computed from.
#[test]
fn deleting_for_a_customer_after_its_minutes_have_aged_out() {
    let f = Fixture::new();
    let table = f.table();
    let source = sensor("h", "a");
    let moved = BASE + 30 * MINUTE;
    for hour in -2..=3 {
        put_minute(&table, &source, BASE + hour * HOUR, None);
        settle(&table, &source, BASE + hour * HOUR, None);
    }
    age(&table, i64::MAX, i64::MIN);
    delete_customer(&table, A, &[periods("h", &[(None, Some(moved))])]);
    // The hour of the move holds values of both.
    let left = [2, 3].map(|hour| BASE + hour * HOUR);
    assert_eq!(hour_ends(&table, &source), left);
    assert_eq!(marks(&table), []);
}

/// An hour of which only the rows of the next customer are left loses its
/// one-hour row too, and is computed again.
#[test]
fn an_hour_row_that_overlaps_a_period_goes_and_its_hour_is_marked() {
    let f = Fixture::new();
    let table = f.table();
    let source = sensor("h", "a");
    let moved = BASE + 30 * MINUTE;
    for minute in [10, 40] {
        put_minute(&table, &source, BASE + minute * MINUTE, None);
    }
    settle(&table, &source, BASE + HOUR, None);
    age(&table, moved, i64::MIN);
    delete_customer(&table, A, &[periods("h", &[(None, Some(moved))])]);
    assert_eq!(ends(&table, &source), [BASE + 40 * MINUTE]);
    assert_eq!(hour_ends(&table, &source), NO_TIMES);
    assert_eq!(marks(&table), [marked(&source, BASE + HOUR)]);
}

#[test]
fn a_period_overlaps_an_hour_by_the_times_that_belong_to_it() {
    let hour = BASE;
    for (start, end, overlaps) in [
        // It ends with the last time of the hour before, or the first of this.
        (None, Some(hour - HOUR + 1), false),
        (None, Some(hour - HOUR + 2), true),
        // It starts with the last time of this hour, or the first of the next.
        (Some(hour), None, true),
        (Some(hour + 1), None, false),
        (Some(hour - 5), Some(hour - 4), true),
        (None, None, true),
    ] {
        let f = Fixture::new();
        let table = f.table();
        let source = sensor("h", "a");
        put_minute(&table, &source, hour, None);
        settle(&table, &source, hour, None);
        age(&table, i64::MAX, i64::MIN);
        delete_customer(&table, A, &[periods("h", &[(start, end)])]);
        assert_eq!(
            hour_ends(&table, &source).is_empty(),
            overlaps,
            "{start:?} {end:?}"
        );
    }
}

#[test]
fn deleting_a_sensor_with_two_periods_keeps_the_time_in_between() {
    let f = Fixture::new();
    let table = f.table();
    let source = sensor("h", "a");
    for hour in 0..100 {
        put_minute(&table, &source, BASE + hour * HOUR, None);
        settle(&table, &source, BASE + hour * HOUR, None);
    }
    let at = |hour: i64| BASE + hour * HOUR;
    let two = [periods(
        "h",
        &[(Some(at(10)), Some(at(20))), (Some(at(50)), None)],
    )];
    let expected: Vec<i64> = (0..10).chain(20..50).map(at).collect();
    delete_customer(&table, A, &two);
    assert_eq!(ends(&table, &source), expected);
    // The hour that ends at the start of the second period has one time of it,
    // the start itself. The one after the first period ends with that of B.
    assert_eq!(marks(&table), [marked(&source, at(20))]);
    assert_eq!(
        hour_ends(&table, &source),
        (0..10).chain(21..50).map(at).collect::<Vec<_>>()
    );
}

#[test]
fn deleting_for_a_customer_goes_by_the_customer_of_a_polled_row() {
    let f = Fixture::new();
    let table = f.table();
    // A host without a sensor moved from A to B, one has no customer, and one is
    // that of A.
    let moved = [host("h"), data_store("h", "d")];
    for source in &moved {
        for (minute, customer) in [(1, A), (2, A), (3, B), (4, B)] {
            put_minute(&table, source, BASE + minute * MINUTE, Some(customer));
        }
        put_minute(&table, source, BASE, Some(A));
        settle(&table, source, BASE, Some(A));
        settle_without(&table, source, BASE + HOUR);
    }
    let without = host("none");
    put_minute(&table, &without, BASE, None);
    settle(&table, &without, BASE, None);
    let own = host("own");
    put_minute(&table, &own, BASE, Some(A));
    // The sensor of a host named like the others is not that of A.
    let of_b = sensor("own", "a");
    put_minute(&table, &of_b, BASE, None);
    settle(&table, &of_b, BASE, None);

    // A customer without rows.
    let before = f.dump();
    delete_customer(&table, 3, &[periods("elsewhere", &[(None, None)])]);
    assert_eq!(f.dump(), before);

    delete_customer(&table, A, &[]);
    for source in &moved {
        assert_eq!(ends(&table, source), [BASE + 3 * MINUTE, BASE + 4 * MINUTE]);
        assert_eq!(hour_ends(&table, source), NO_TIMES);
        assert!(is_marked(&table, source, BASE + HOUR));
    }
    assert_eq!(marks(&table).len(), 2);
    assert_eq!(ends(&table, &without), [BASE]);
    assert_eq!(hour_ends(&table, &without), [BASE]);
    assert_eq!(ends(&table, &own), NO_TIMES);
    assert_eq!(hour_ends(&table, &of_b), [BASE]);
    assert!(!table.holds_customer(A).unwrap());
    assert!(table.holds_customer(B).unwrap());
    let before = f.dump();
    delete_customer(&table, A, &[]);
    assert_eq!(f.dump(), before);
}

/// The one-hour row of an hour goes with a one-minute row, whoever it holds.
#[test]
fn an_hour_row_goes_with_any_minute_of_its_hour() {
    let f = Fixture::new();
    let table = f.table();
    let source = host("h");
    put_minute(&table, &source, BASE - 1, Some(A));
    put_minute(&table, &source, BASE, Some(B));
    settle(&table, &source, BASE, Some(B));
    delete_customer(&table, A, &[]);
    assert_eq!(hour_ends(&table, &source), NO_TIMES);
    assert_eq!(marks(&table), [marked(&source, BASE)]);
}

#[test]
fn an_interrupted_deletion_for_a_customer_is_finished_by_another() {
    let mut f = Fixture::new();
    let sources = [sensor("h", "a"), host("h"), data_store("h", "d")];
    for source in &sources {
        for minute in 0..30 {
            put_minute(&f.table(), source, BASE + minute * MINUTE, Some(A));
        }
        settle(&f.table(), source, BASE, Some(A));
    }
    let of_a = [periods("h", &[(None, None)])];
    for steps in 1..10 {
        let mut run = MetricCustomerDeletionRun::new(A, &of_a)
            .unwrap()
            .with_limits(100, 2);
        for _ in 0..steps {
            f.table().customer_deletion_step(&mut run).unwrap();
        }
        f.reopen();
        // What is left is in line.
        for mark in marks(&f.table()) {
            let reading = read(&f.table(), &mark.source, mark.end);
            assert_ne!(reading.minutes().len(), 0);
        }
    }
    delete_customer(&f.table(), A, &of_a);
    assert!(f.dump().iter().all(|(_, rows)| rows.is_empty()));
}

#[test]
fn a_name_that_is_no_sensor_name_is_refused() {
    for name in ["", "h", "piglet.", "hog.h"] {
        let of = CustomerSensorPeriods {
            sensor: name.to_string(),
            periods: vec![CustomerSensorPart {
                start: None,
                end: None,
            }],
        };
        assert!(MetricCustomerDeletionRun::new(A, &[of]).is_err(), "{name}");
    }
}

/// A node of `customer_id` with a sensor agent.
fn node(customer_id: u32, hostname: &str) -> Node {
    Node {
        id: 0,
        name: hostname.to_string(),
        name_draft: None,
        profile: Some(NodeProfile {
            customer_id,
            description: String::new(),
            hostname: hostname.to_string(),
        }),
        profile_draft: None,
        agents: vec![Agent {
            node_id: 0,
            key: "piglet".to_string(),
            kind: AgentKind::Sensor,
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
        }],
        external_services: Vec::new(),
        creation_time: jiff::Timestamp::UNIX_EPOCH,
        host_address: None,
    }
}

impl Fixture {
    /// Stores a node at `time`, and returns its ID.
    fn put_node(&self, time: i64, node: &Node) -> u32 {
        let mut nodes = self.store().node_map();
        nodes.set_clock(time);
        nodes.put(node).unwrap()
    }

    /// Changes a node at `time`.
    fn edit_node(&self, time: i64, id: u32, edit: impl FnOnce(&mut Node)) {
        let mut nodes = self.store().node_map();
        nodes.set_clock(time);
        let old = nodes.get_by_id(id).unwrap().unwrap().0;
        let mut new = old.clone();
        edit(&mut new);
        nodes.update(id, &old.into(), &new.into()).unwrap();
    }

    fn owners(&self, hour: &MarkedMetricHour) -> Vec<Option<u32>> {
        self.store()
            .sensor_customers_map()
            .owners("piglet.h", hour.times())
            .unwrap()
            .into_iter()
            .map(|SensorOwnerPart { customer_id, .. }| customer_id)
            .collect()
    }

    /// Settles every marked hour of a sensor as the documentation says: without a
    /// row if the owner changed in it.
    fn settle_by_owner(&self) {
        let table = self.table();
        for hour in marks(&table) {
            if self.owners(&hour).len() > 1 {
                settle_without(&table, &hour.source, hour.end);
            } else {
                settle(&table, &hour.source, hour.end, None);
            }
        }
        assert_eq!(marks(&table), []);
    }
}

/// The hour in which a sensor was registered, moved or closed has no one-hour row,
/// and its one-minute rows stay. The deletion for the first customer takes the
/// rows from before the registration too.
#[test]
fn an_hour_in_which_the_owner_of_a_sensor_changed_has_no_row() {
    let f = Fixture::new();
    let table = f.table();
    let source = sensor("h", "a");
    let hours: Vec<i64> = (0..6).map(|n| BASE + n * HOUR).collect();
    // One in the middle of each hour, before and after what happens in it.
    let rows: Vec<i64> = hours
        .iter()
        .flat_map(|hour| [hour - 50 * MINUTE, hour - 10 * MINUTE])
        .collect();
    let half_past = |hour: usize| hours[hour] - 30 * MINUTE;

    // Before the registration was known, the hour of it was settled with a row.
    for end in &rows[..4] {
        put_minute(&table, &source, *end, None);
    }
    f.settle_by_owner();
    assert_eq!(hour_ends(&table, &source), hours[..2]);
    let id = f.put_node(half_past(1), &node(A, "h"));
    // A late row has the hour computed again.
    put_minute(&table, &source, hours[1], None);
    assert_eq!(f.owners(&marked(&source, hours[1])), [None, Some(A)]);
    f.settle_by_owner();
    assert_eq!(hour_ends(&table, &source), hours[..1]);
    assert_eq!(ends(&table, &source).len(), 5);

    // In the fourth hour the sensor moves to B. In the sixth its name is closed by
    // a write that gives the node another hostname and customer.
    f.edit_node(half_past(3), id, |node| {
        node.profile.as_mut().unwrap().customer_id = B;
    });
    f.edit_node(half_past(5), id, |node| {
        let profile = node.profile.as_mut().unwrap();
        (profile.customer_id, profile.hostname) = (3, "h2".to_string());
    });
    for end in &rows[4..] {
        put_minute(&table, &source, *end, None);
    }
    assert_eq!(f.owners(&marked(&source, hours[3])), [Some(A), Some(B)]);
    assert_eq!(f.owners(&marked(&source, hours[5])), [Some(B), None]);
    f.settle_by_owner();
    let with_rows = [hours[0], hours[2], hours[4]];
    assert_eq!(hour_ends(&table, &source), with_rows);
    assert_eq!(ends(&table, &source).len(), 13);

    let customers = f.store().sensor_customers_map();
    delete_customer(&table, A, &customers.periods_of_customer(A).unwrap());
    assert_eq!(ends(&table, &source), rows[7..]);
    assert_eq!(hour_ends(&table, &source), [hours[4]]);
    assert_eq!(marks(&table), [marked(&source, hours[3])]);
    // Now it has rows of B only, but B did not have the sensor in all of it.
    f.settle_by_owner();
    assert_eq!(hour_ends(&table, &source), [hours[4]]);

    // The deletion for B leaves what came after the name was closed.
    delete_customer(&table, B, &customers.periods_of_customer(B).unwrap());
    assert_eq!(ends(&table, &source), rows[11..]);
    assert_eq!(hour_ends(&table, &source), NO_TIMES);
    assert_eq!(marks(&table), [marked(&source, hours[5])]);
}
