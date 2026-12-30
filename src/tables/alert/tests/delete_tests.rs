//! The deletion of alerts by age and for a customer.

use super::*;

/// Runs steps of at most `rows` rows until none is left, with `between` after each
/// one, and returns how many there were.
fn run(table: &AlertTable<'_>, rule: Rule, rows: usize, mut between: impl FnMut()) -> usize {
    let mut steps = 1;
    while !table.deletion_step(rule, rows).unwrap() {
        steps += 1;
        between();
    }
    steps
}

/// Every key that is left of the alerts belongs to one of `kept`.
fn assert_nothing_else(test: &TestStore, kept: &[u64]) {
    let table = test.store().alerts_map();
    let filter = AlertFilter::new(AlertScope::all());
    let listed = table.list(&filter, Direction::Forward, None, usize::MAX);
    let mut listed = numbers(&listed.unwrap());
    listed.sort_unstable();
    assert_eq!(listed, kept);

    let mut events = 0;
    let mut closed = 0;
    for number in kept {
        let (alert, of) = table.get(*number).unwrap().unwrap();
        events += of.len();
        closed += usize::from(alert.closed.is_some());
    }
    assert_eq!(all_events(&table).len(), events);
    let rows = |family: &str| {
        test.dump()
            .iter()
            .filter(|(name, ..)| *name == family)
            .count()
    };
    assert_eq!(rows(crate::tables::ALERTS), kept.len());
    assert_eq!(rows(crate::tables::ALERT_EVENTS), events);
    // Two entries by opening, two by closing or one for the target, and the events.
    assert_eq!(
        rows(crate::tables::ALERT_INDEXES),
        3 * kept.len() + closed + events
    );
}

/// Alerts of customers 1 and 2 and of none, each closed at `T` + its number or open
/// if the number is a multiple of 4, with `changes` changes of the level.
fn fill(table: &AlertTable<'_>, count: u64, changes: i64) {
    for at in 1..=count {
        let customer_id = [None, Some(1), Some(2)][usize::try_from(at % 3).unwrap()];
        let number = open_at(table, &format!("h{at}"), customer_id, T);
        assert_eq!(number, at);
        for change in 0..changes {
            let to = [AlertLevel::Critical, AlertLevel::Warning];
            let to = to[usize::try_from(change % 2).unwrap()];
            table.change(number, T, &level(to)).unwrap();
        }
        if at % 4 != 0 {
            let time = T + i64::try_from(at).unwrap();
            table
                .close(number, time, AlertCloseReason::Recovered)
                .unwrap();
        }
    }
}

#[test]
fn age_deletes_what_closed_before_and_no_open_alert() {
    let test = TestStore::new();
    let table = test.store().alerts_map();
    fill(&table, 12, 1);
    // An open alert is kept, however old it is.
    let old = open_at(&table, "old", None, 0);
    assert!(table.retention_step(T + 6).unwrap());
    assert_nothing_else(&test, &[4, 6, 7, 8, 9, 10, 11, 12, old]);
    assert!(table.retention_step(T + 6).unwrap());
    assert!(table.retention_step(T + 7).unwrap());
    assert_nothing_else(&test, &[4, 7, 8, 9, 10, 11, 12, old]);
    assert!(table.retention_step(i64::MAX).unwrap());
    assert_nothing_else(&test, &[4, 8, 12, old]);
}

#[test]
fn age_deletes_alerts_about_the_backups() {
    let test = TestStore::new();
    let table = test.store().alerts_map();
    let conditions = [
        AlertCondition::BackupSetOverdue {
            last_completed: Some(T),
        },
        AlertCondition::BackupDeltaOverdue {
            last_completed: None,
        },
        incomplete("h", BackupData::Evidence, None),
    ];
    let open = || {
        conditions
            .clone()
            .map(|condition| table.open_alert(&new_alert(condition)).unwrap())
    };
    for number in open() {
        table
            .close(number, T + 1, AlertCloseReason::Recovered)
            .unwrap();
    }
    let kept = open();
    assert!(table.retention_step(T + 2).unwrap());
    assert_nothing_else(&test, &kept);
}

#[test]
fn a_customer_loses_all_its_alerts_and_no_other_does() {
    let test = TestStore::new();
    let table = test.store().alerts_map();
    fill(&table, 12, 1);
    assert!(table.customer_deletion_step(1).unwrap());
    assert_nothing_else(&test, &[2, 3, 5, 6, 8, 9, 11, 12]);
    assert!(table.customer_deletion_step(1).unwrap());
    assert!(table.customer_deletion_step(99).unwrap());
    assert_nothing_else(&test, &[2, 3, 5, 6, 8, 9, 11, 12]);
    // The target of an open alert that was deleted is free again.
    open_at(&table, "h4", Some(1), T);
}

#[test]
fn steps_are_bounded_and_let_others_write() {
    for rows in [1, 2, 7, 1_000] {
        for rule in [Rule::ClosedBefore(T + 100), Rule::OfCustomer(1)] {
            let test = TestStore::new();
            let table = test.store().alerts_map();
            fill(&table, 24, 5);
            let kept: Vec<_> = (1..=24)
                .filter(|number| match rule {
                    Rule::ClosedBefore(_) => number % 4 == 0,
                    Rule::OfCustomer(_) => number % 3 != 1,
                })
                .collect();
            let mut added = Vec::new();
            let before = test.dump().len();
            let steps = run(&table, rule, rows, || {
                if added.len() < 3 {
                    let host = format!("added{}", added.len());
                    added.push(open_at(&table, &host, Some(2), T));
                }
            });
            // An alert has its opening, five changes and mostly a closing.
            let deleted = 24 - kept.len();
            assert!(steps * rows >= deleted * 7, "{steps} steps of {rows}");
            assert!(test.dump().len() < before);
            assert_nothing_else(&test, &[kept, added].concat());
        }
    }
}

/// A step that ends inside the events of an alert leaves nothing of it to be read,
/// and whichever run comes next, also after a restart, deletes the rest.
#[test]
fn an_interrupted_run_is_finished_by_another() {
    let mut test = TestStore::new();
    let table = test.store().alerts_map();
    fill(&table, 6, 9);
    assert!(!table.deletion_step(Rule::OfCustomer(1), 4).unwrap());
    assert_eq!(table.get(1).unwrap(), None);
    let events = all_events(&table);
    assert!(events.iter().all(|event| event.alert != 1));
    let expected: HashSet<_> = (2..=6).collect();
    let alerts: HashSet<_> = events.iter().map(|event| event.alert).collect();
    assert_eq!(alerts, expected);
    // The limit counts only what is returned.
    assert_eq!(table.events(0, 3).unwrap(), events[..3]);

    test.reopen();
    let table = test.store().alerts_map();
    assert_eq!(all_events(&table), events);
    // The other run has nothing of its own to delete.
    run(&table, Rule::ClosedBefore(0), 4, || {});
    assert_nothing_else(&test, &[2, 3, 4, 5, 6]);
    run(&table, Rule::OfCustomer(1), 4, || {});
    assert_nothing_else(&test, &[2, 3, 5, 6]);
}

/// More events than one transaction deletes.
#[test]
fn an_alert_with_many_events_is_deleted() {
    let test = TestStore::new();
    let table = test.store().alerts_map();
    fill(&table, 1, 1_200);
    assert_eq!(all_events(&table).len(), 1_202);
    assert!(table.customer_deletion_step(1).unwrap());
    assert_nothing_else(&test, &[]);
}
