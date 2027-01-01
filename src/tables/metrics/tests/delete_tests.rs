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

#[derive(Clone, Copy, Debug)]
enum Damage {
    Truncated,
    Empty,
    UnknownRole,
}

const DAMAGES: [Damage; 3] = [Damage::Truncated, Damage::Empty, Damage::UnknownRole];

fn damage_sensor(table: &MetricsTable<'_>, source: &MetricSource, end: i64, damage: Damage) {
    let key = time_key(&key_of(source), end);
    let mut value = table.db.get_cf(table.minutes.cf, &key).unwrap().unwrap();
    match damage {
        Damage::Truncated => {
            value.pop();
        }
        Damage::Empty => value.clear(),
        Damage::UnknownRole => {
            // Sensor minutes have no version field. Use an unknown enum variant
            // in an otherwise complete value instead.
            let row: SensorMinute = crate::tables::deserialize(&value).unwrap();
            let metrics = row.metrics;
            let prefix = crate::tables::serialize(&(
                row.received,
                metrics.process_start,
                metrics.start,
                metrics.end,
                metrics.length,
                metrics.age,
            ))
            .unwrap();
            *value.get_mut(prefix.len()).unwrap() = 127;
        }
    }
    assert!(crate::tables::deserialize::<SensorMinute>(&value).is_err());
    table.db.put_cf(table.minutes.cf, key, value).unwrap();
}

/// Only the unreachable repeat records may remain after all rows have gone.
fn assert_only_repeat_records(f: &Fixture, count: usize) {
    for (family, rows) in f.dump() {
        assert_eq!(
            rows.len(),
            if family == crate::tables::METRIC_MESSAGES {
                count
            } else {
                0
            },
            "{family}"
        );
    }
}

#[test]
fn retention_deletes_unreadable_sensor_minutes_and_every_due_row_after_them() {
    for damage in DAMAGES {
        // First, middle, last, consecutive and the source's only row.
        for (rows, damaged) in [
            (3, vec![0]),
            (3, vec![1]),
            (3, vec![2]),
            (3, vec![0, 1, 2]),
            (1, vec![0]),
        ] {
            let f = Fixture::new();
            let table = f.table();
            let source = sensor("a", "a");
            for n in 0..rows {
                let end = BASE + n * HOUR;
                // The message's own time need not match the storage key.
                assert_eq!(
                    table
                        .store_sensor_minute("a", "a", end, &sensor_minute(7, end - 10 * HOUR))
                        .unwrap(),
                    MetricStoreOutcome::Stored { end }
                );
                settle(&table, &source, end, None);
                // Even a marked, previously settled hour loses its mark with
                // its last minute.
                table
                    .db
                    .put_cf(
                        table.marks.cf,
                        mark_key(&key_of(&source), end),
                        new_revision(),
                    )
                    .unwrap();
            }
            for n in &damaged {
                damage_sensor(&table, &source, BASE + n * HOUR, damage);
            }
            let later = [sensor("b", "a"), host("c"), data_store("c", "d")];
            for other in &later {
                put_minute(&table, other, BASE, Some(A));
                settle(&table, other, BASE, Some(A));
            }
            let mut run = MetricRetentionRun::new(i64::MAX, i64::MAX);
            assert_eq!(run.unreadable_rows_deleted(), 0);
            while !table.retention_step(&mut run).unwrap() {}
            assert_eq!(
                run.unreadable_rows_deleted(),
                u64::try_from(damaged.len()).unwrap()
            );
            assert!(table.retention_step(&mut run).unwrap());
            assert_eq!(
                run.unreadable_rows_deleted(),
                u64::try_from(damaged.len()).unwrap()
            );
            assert_only_repeat_records(&f, damaged.len());
            assert!(table.last_stored_minute(&source).unwrap().is_none());

            // Orphan records neither affect reads and later deletions nor a new
            // message of this sensor. A retained message is still a repeat.
            let end = BASE + 10 * HOUR;
            put_minute(&table, &source, end, None);
            assert_eq!(ends(&table, &source), [end]);
            assert_eq!(table.last_stored_minute(&source).unwrap().unwrap().end, end);
            assert_eq!(
                try_put(&table, &source, end, None),
                MetricStoreOutcome::Repeat
            );
            age(&table, i64::MAX, i64::MAX);
            assert_only_repeat_records(&f, damaged.len());
        }
    }
}

#[test]
fn orphan_repeat_records_allow_new_messages_at_the_deleted_storage_key() {
    for damage in DAMAGES {
        let f = Fixture::new();
        let table = f.table();
        let source = sensor("h", "a");
        let original = sensor_minute(7, BASE - HOUR);
        assert_eq!(
            table
                .store_sensor_minute("h", "a", BASE, &original)
                .unwrap(),
            MetricStoreOutcome::Stored { end: BASE }
        );
        put_minute(&table, &source, BASE + HOUR, None);
        damage_sensor(&table, &source, BASE, damage);
        let mut run = MetricRetentionRun::new(BASE + 1, i64::MIN);
        while !table.retention_step(&mut run).unwrap() {}
        assert_eq!(run.unreadable_rows_deleted(), 1);
        assert_eq!(ends(&table, &source), [BASE + HOUR]);
        assert_eq!(
            try_put(&table, &source, BASE + HOUR, None),
            MetricStoreOutcome::Repeat
        );
        // Only the original message remains a repeat after its row is gone.
        assert_eq!(
            table
                .store_sensor_minute("h", "a", BASE + 2 * HOUR, &original)
                .unwrap(),
            MetricStoreOutcome::Repeat
        );
        put_minute(&table, &source, BASE, None);
        assert_eq!(ends(&table, &source), [BASE, BASE + HOUR]);
        assert_eq!(
            table.last_stored_minute(&source).unwrap().unwrap().end,
            BASE
        );
        age(&table, i64::MAX, i64::MAX);
        assert_only_repeat_records(&f, 1);
    }
}

#[test]
fn retention_leaves_unreadable_sensor_minutes_that_are_not_due() {
    for damage in DAMAGES {
        let f = Fixture::new();
        let table = f.table();
        let source = sensor("h", "a");
        for end in [BASE - 1, BASE, BASE + 1] {
            put_minute(&table, &source, end, None);
        }
        damage_sensor(&table, &source, BASE, damage);
        damage_sensor(&table, &source, BASE + 1, damage);
        let key = time_key(&key_of(&source), BASE);
        let before = table.db.get_cf(table.minutes.cf, &key).unwrap();
        let mut run = MetricRetentionRun::new(BASE, i64::MIN);
        while !table.retention_step(&mut run).unwrap() {}
        assert_eq!(run.unreadable_rows_deleted(), 0);
        assert_eq!(table.db.get_cf(table.minutes.cf, key).unwrap(), before);
        assert!(
            table
                .db
                .get_cf(table.minutes.cf, time_key(&key_of(&source), BASE - 1))
                .unwrap()
                .is_none()
        );
        assert_eq!(
            try_put(&table, &source, BASE, None),
            MetricStoreOutcome::Repeat
        );
        // Finish deletion before attempting a read of the source.
        let mut run = MetricRetentionRun::new(BASE + 2, i64::MAX);
        while !table.retention_step(&mut run).unwrap() {}
        assert_eq!(run.unreadable_rows_deleted(), 2);
        assert_only_repeat_records(&f, 2);
    }
}

#[test]
fn retention_counts_unreadable_rows_across_transactions_and_commit_retries() {
    let f = Fixture::new();
    let table = f.table();
    let source = sensor("h", "a");
    for (n, damage) in (0..503).zip(DAMAGES.into_iter().cycle()) {
        let end = BASE + n * MINUTE;
        put_minute(&table, &source, end, None);
        damage_sensor(&table, &source, end, damage);
    }
    // Change a mark read for update to make the first commit conflict once.
    before_next_commit(|table| {
        table
            .db
            .put_cf(
                table.marks.cf,
                mark_key(&key_of(&sensor("h", "a")), BASE),
                new_revision(),
            )
            .unwrap();
    });
    let mut run = MetricRetentionRun::new(i64::MAX, i64::MAX);
    while !table.retention_step(&mut run).unwrap() {}
    assert_hook_ran();
    assert_eq!(run.unreadable_rows_deleted(), 503);
    assert_only_repeat_records(&f, 503);
}

#[test]
fn restarting_retention_after_any_step_deletes_unreadable_rows_consistently() {
    let mut expected = None;
    // Six minutes take three steps, followed by three for the hours.
    for stop_after in 0..=6 {
        let mut f = Fixture::new();
        for source in [sensor("h", "a"), sensor("i", "a"), host("j")] {
            for n in 0..2 {
                let end = BASE + n * HOUR;
                put_minute(&f.table(), &source, end, Some(A));
                settle(&f.table(), &source, end, Some(A));
                if matches!(source.kind, MetricSourceKind::Sensor(_)) {
                    damage_sensor(&f.table(), &source, end, Damage::Empty);
                }
            }
        }
        let mut run = MetricRetentionRun::new(i64::MAX, i64::MAX).with_limits(100, 2);
        for _ in 0..stop_after {
            f.table().retention_step(&mut run).unwrap();
        }
        let counted = run.unreadable_rows_deleted();
        drop(run);
        f.reopen();
        let mut run = MetricRetentionRun::new(i64::MAX, i64::MAX).with_limits(100, 2);
        while !f.table().retention_step(&mut run).unwrap() {}
        assert_eq!(counted + run.unreadable_rows_deleted(), 4);
        assert_only_repeat_records(&f, 4);
        let actual = f.dump();
        if let Some(expected) = &expected {
            assert_eq!(&actual, expected);
        } else {
            expected = Some(actual);
        }
    }
}

#[test]
fn customer_deletion_takes_unreadable_sensor_minutes_only_in_its_period() {
    for damage in DAMAGES {
        let f = Fixture::new();
        let table = f.table();
        let source = sensor("h", "a");
        for end in [BASE - 1, BASE] {
            put_minute(&table, &source, end, None);
        }
        settle(&table, &source, BASE, None);
        damage_sensor(&table, &source, BASE - 1, damage);
        delete_customer(&table, A, &[periods("h", &[(None, Some(BASE))])]);
        assert_eq!(ends(&table, &source), [BASE]);
        assert_eq!(hour_ends(&table, &source), NO_TIMES);
        assert_eq!(marks(&table), [marked(&source, BASE)]);
        assert_eq!(
            table.last_stored_minute(&source).unwrap().unwrap().end,
            BASE
        );
        assert_eq!(
            try_put(&table, &source, BASE, None),
            MetricStoreOutcome::Repeat
        );
        damage_sensor(&table, &source, BASE, damage);
        let before = f.dump();
        delete_customer(&table, A, &[periods("h", &[(None, Some(BASE))])]);
        assert_eq!(f.dump(), before);
        delete_customer(&table, B, &[periods("h", &[(Some(BASE), None)])]);
        assert_only_repeat_records(&f, 2);
        put_minute(&table, &source, BASE + MINUTE, None);
        assert_eq!(ends(&table, &source), [BASE + MINUTE]);
    }
}

#[test]
fn customer_deletion_still_fails_when_a_polled_customer_is_unreadable() {
    for source in [host("h"), data_store("h", "d")] {
        for hours in [false, true] {
            let f = Fixture::new();
            let table = f.table();
            put_minute(&table, &source, BASE, Some(A));
            settle(&table, &source, BASE, Some(A));
            if hours {
                age(&table, i64::MAX, i64::MIN);
            }
            let cf = if hours {
                table.hours.cf
            } else {
                table.minutes.cf
            };
            table
                .db
                .put_cf(cf, time_key(&key_of(&source), BASE), [])
                .unwrap();
            let before = f.dump();
            let mut run = MetricCustomerDeletionRun::new(A, &[]).unwrap();
            let error = loop {
                match table.customer_deletion_step(&mut run) {
                    Err(error) => break error,
                    Ok(finished) => assert!(!finished),
                }
            };
            assert!(error.to_string().contains("cannot read the customer"));
            assert_eq!(f.dump(), before);
        }
    }
}

#[test]
fn retention_counts_committed_unreadable_rows_before_an_error_in_the_same_step() {
    let f = Fixture::new();
    let table = f.table();
    let first = sensor("a", "s");
    let second = sensor("b", "s");
    for source in [&first, &second] {
        put_minute(&table, source, BASE, None);
        damage_sensor(&table, source, BASE, Damage::Empty);
    }
    table
        .db
        .put_cf(table.last_stored.cf, key_of(&second), [])
        .unwrap();
    let mut run = MetricRetentionRun::new(i64::MAX, i64::MAX);
    assert!(table.retention_step(&mut run).is_err());
    assert_eq!(run.unreadable_rows_deleted(), 1);
    assert!(
        table
            .db
            .get_cf(table.minutes.cf, time_key(&key_of(&first), BASE))
            .unwrap()
            .is_none()
    );
    assert!(
        table
            .db
            .get_cf(table.minutes.cf, time_key(&key_of(&second), BASE))
            .unwrap()
            .is_some()
    );
    table
        .db
        .put_cf(table.last_stored.cf, key_of(&second), time_value(BASE))
        .unwrap();
    while !table.retention_step(&mut run).unwrap() {}
    assert_eq!(run.unreadable_rows_deleted(), 2);
    assert_only_repeat_records(&f, 2);
}

#[test]
fn a_database_error_ends_retention_without_counting_uncommitted_deletions() {
    let f = Fixture::new();
    let table = f.table();
    let sources = [sensor("a", "s"), sensor("b", "s")];
    for source in &sources {
        put_minute(&table, source, BASE, None);
        damage_sensor(&table, source, BASE, Damage::Empty);
    }
    let mut run = MetricRetentionRun::new(i64::MAX, i64::MAX).with_limits(100, 1);
    assert!(!table.retention_step(&mut run).unwrap());
    assert_eq!(run.unreadable_rows_deleted(), 1);
    table.db.flush_cf(table.minutes.cf).unwrap();
    let file = table
        .db
        .live_files()
        .unwrap()
        .into_iter()
        .find(|file| file.column_family_name == crate::tables::METRIC_MINUTES)
        .unwrap();
    let path = table.db.path().join(file.name.trim_start_matches('/'));
    let bytes = std::fs::read(&path).unwrap();
    // Damage the database file, rather than a value returned successfully by it.
    std::fs::write(&path, []).unwrap();
    let expected = table
        .db
        .get_cf(
            table.minutes.cf,
            time_key(&key_of(sources.last().unwrap()), BASE),
        )
        .unwrap_err();
    let error = table.retention_step(&mut run).unwrap_err();
    assert_eq!(
        error.downcast_ref::<rocksdb::Error>().unwrap().kind(),
        expected.kind()
    );
    assert_eq!(run.unreadable_rows_deleted(), 1);
    // Restoring the file lets the same run finish and count the unreadable value.
    std::fs::write(&path, bytes).unwrap();
    while !table.retention_step(&mut run).unwrap() {}
    assert_eq!(run.unreadable_rows_deleted(), 2);
    assert_only_repeat_records(&f, 2);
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
